//! Local OSV.dev and optional custom advisory cache updater and staleness checker.
//!
//! Strictly pull-only (`GET`): never uploads source code, lockfiles, or repository metadata.

use crate::scanners::deps::OsvAdvisory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

/// Cache metadata file name inside the local OSV cache directory.
pub const META_FILE_NAME: &str = "meta.json";

/// Maximum cache age in days before WolfGate prints a staleness warning.
pub const STALE_AFTER_DAYS: u64 = 7;

const SECONDS_PER_DAY: u64 = 86_400;

/// Built-in OSV ecosystems and their local cache JSON filenames.
pub const OSV_ECOSYSTEMS: &[(&str, &str)] = &[
    ("crates.io", "crates-io.json"),
    ("npm", "npm.json"),
    ("PyPI", "pypi.json"),
    ("Go", "go.json"),
    ("RubyGems", "rubygems.json"),
    ("Packagist", "packagist.json"),
    ("Maven", "maven.json"),
    ("NuGet", "nuget.json"),
];

/// Resolves requested ecosystem names (or all built-in ecosystems when `selected` is empty).
pub fn resolve_ecosystems(
    selected: &[String],
) -> Result<Vec<(&'static str, &'static str)>, String> {
    if selected.is_empty() {
        return Ok(OSV_ECOSYSTEMS.to_vec());
    }
    let mut resolved = Vec::new();
    for name in selected {
        let trimmed = name.trim();
        let Some(&entry) = OSV_ECOSYSTEMS
            .iter()
            .find(|(eco, _)| eco.eq_ignore_ascii_case(trimmed))
        else {
            let supported: Vec<&str> = OSV_ECOSYSTEMS.iter().map(|(eco, _)| *eco).collect();
            return Err(format!(
                "unsupported ecosystem `{trimmed}` (supported: {})",
                supported.join(", ")
            ));
        };
        if !resolved.contains(&entry) {
            resolved.push(entry);
        }
    }
    Ok(resolved)
}

/// Returns the local cache JSON filename for a built-in OSV ecosystem name.
pub fn ecosystem_cache_file(ecosystem: &str) -> Option<&'static str> {
    OSV_ECOSYSTEMS
        .iter()
        .find(|(eco, _)| eco.eq_ignore_ascii_case(ecosystem))
        .map(|(_, file)| *file)
}

/// Returns true if `file_name` is one of the built-in ecosystem cache JSON files.
pub fn is_known_ecosystem_file(file_name: &str) -> bool {
    OSV_ECOSYSTEMS
        .iter()
        .any(|(_, file)| file.eq_ignore_ascii_case(file_name))
}
const MAX_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 60;

/// Metadata stored alongside downloaded OSV advisory bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMeta {
    pub updated_at_unix: u64,
    pub advisory_count: usize,
    pub sources: Vec<CacheSourceMeta>,
}

/// Verification record for a single downloaded advisory source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSourceMeta {
    pub url: String,
    pub file: String,
    pub advisory_count: usize,
    pub sha256: String,
}

/// Resolves the default local OSV cache directory.
pub fn default_cache_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("WOLFGATE_CACHE_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data).join("wolfgate").join("osv");
        }
    }
    if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME") {
        if !xdg_cache.trim().is_empty() {
            return PathBuf::from(xdg_cache).join("wolfgate").join("osv");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".cache")
                .join("wolfgate")
                .join("osv");
        }
    }
    PathBuf::from(".wolfgate-osv")
}

/// Redacts any embedded userinfo, query string, or fragment from a URL before logging or saving.
pub fn redact_url(url: &str) -> String {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (base, has_query) = match without_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (without_frag, false),
    };

    let sanitized_base = if let Some(scheme_end) = base.find("://") {
        let after_scheme = &base[scheme_end + 3..];
        let auth_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            format!(
                "{}****@{}",
                &base[..scheme_end + 3],
                &after_scheme[at_idx + 1..]
            )
        } else {
            base.to_string()
        }
    } else {
        base.to_string()
    };

    if has_query {
        format!("{sanitized_base}?****")
    } else {
        sanitized_base
    }
}

/// Validates that a feed URL uses HTTPS before issuing any network request.
pub fn validate_feed_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
        return Err(format!(
            "advisory feed URL must use https:// (got `{}`)",
            redact_url(trimmed)
        ));
    }
    Ok(())
}

/// Downloads and verifies OSV.dev ecosystem bundles plus an optional custom JSON feed.
pub fn update_cache(
    cache_dir: &Path,
    custom_feed: Option<&str>,
    ecosystems: &[String],
) -> Result<CacheMeta, String> {
    if let Some(feed_url) = custom_feed {
        validate_feed_url(feed_url)?;
    }
    let targets = resolve_ecosystems(ecosystems)?;

    fs::create_dir_all(cache_dir).map_err(|err| {
        format!(
            "failed to create cache directory {}: {err}",
            cache_dir.display()
        )
    })?;

    let mut sources = Vec::new();
    let mut total_advisories = 0usize;

    for (ecosystem, file_name) in targets {
        let url = format!("https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip");
        let bytes = fetch_https_bytes(&url)?;
        let source = ingest_osv_zip(cache_dir, &url, file_name, &bytes)?;
        total_advisories += source.advisory_count;
        sources.push(source);
    }

    if let Some(feed_url) = custom_feed {
        let bytes = fetch_https_bytes(feed_url)?;
        let source = ingest_json_feed(cache_dir, feed_url, "custom-feed.json", &bytes)?;
        total_advisories += source.advisory_count;
        sources.push(source);
    }

    let meta = CacheMeta {
        updated_at_unix: now_unix_secs(),
        advisory_count: total_advisories,
        sources,
    };
    write_meta(cache_dir, &meta)?;
    Ok(meta)
}

/// Extracts and validates OSV JSON entries from a ZIP bundle and writes them atomically.
pub fn ingest_osv_zip(
    cache_dir: &Path,
    source_url: &str,
    dest_file: &str,
    zip_bytes: &[u8],
) -> Result<CacheSourceMeta, String> {
    let safe_url = redact_url(source_url);
    let sha256 = sha256_hex(zip_bytes);
    let cursor = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|err| format!("invalid ZIP archive from {safe_url}: {err}"))?;

    let mut advisories = Vec::new();
    let mut total_decompressed: u64 = 0;
    let mut invalid_entries: usize = 0;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|err| format!("failed to read ZIP entry #{i} from {safe_url}: {err}"))?;
        let is_json = entry
            .name_raw()
            .last_chunk::<5>()
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".json"));
        if entry.is_dir() || !is_json {
            continue;
        }
        let remaining = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_decompressed);
        let read_limit = MAX_ZIP_ENTRY_BYTES.min(remaining);

        let mut buf = Vec::new();
        entry
            .take(read_limit + 1)
            .read_to_end(&mut buf)
            .map_err(|err| format!("failed to read ZIP entry #{i} in {safe_url}: {err}"))?;

        if buf.len() as u64 > MAX_ZIP_ENTRY_BYTES {
            return Err(format!(
                "ZIP entry #{i} in {safe_url} exceeded {MAX_ZIP_ENTRY_BYTES} byte limit"
            ));
        }
        total_decompressed = total_decompressed.saturating_add(buf.len() as u64);
        if total_decompressed > MAX_ZIP_TOTAL_BYTES {
            return Err(format!(
                "decompressed ZIP archive from {safe_url} exceeded {MAX_ZIP_TOTAL_BYTES} byte limit"
            ));
        }

        match serde_json::from_slice::<OsvAdvisory>(&buf) {
            Ok(adv) => advisories.push(adv),
            Err(err) => {
                invalid_entries += 1;
                if invalid_entries <= 5 {
                    eprintln!(
                        "wolfgate warning: skipping invalid OSV entry #{i} in {safe_url}: {err}"
                    );
                }
            }
        }
    }

    if invalid_entries > 5 {
        eprintln!(
            "wolfgate warning: skipped {invalid_entries} invalid OSV entries total in {safe_url}"
        );
    }

    if advisories.is_empty() {
        return Err(format!(
            "ZIP archive from {safe_url} contained no valid OSV advisories"
        ));
    }

    write_advisories_atomic(cache_dir, dest_file, &advisories)?;
    Ok(CacheSourceMeta {
        url: safe_url,
        file: dest_file.to_string(),
        advisory_count: advisories.len(),
        sha256,
    })
}

/// Parses and validates an OSV JSON feed (array or single advisory) and writes it atomically.
pub fn ingest_json_feed(
    cache_dir: &Path,
    source_url: &str,
    dest_file: &str,
    raw_bytes: &[u8],
) -> Result<CacheSourceMeta, String> {
    let safe_url = redact_url(source_url);
    let sha256 = sha256_hex(raw_bytes);
    let raw_str = std::str::from_utf8(raw_bytes)
        .map_err(|err| format!("advisory feed from {safe_url} is not valid UTF-8: {err}"))?;

    let advisories = if let Ok(list) = serde_json::from_str::<Vec<OsvAdvisory>>(raw_str) {
        list
    } else if let Ok(single) = serde_json::from_str::<OsvAdvisory>(raw_str) {
        vec![single]
    } else {
        return Err(format!(
            "advisory feed from {safe_url} is not valid OSV JSON"
        ));
    };

    write_advisories_atomic(cache_dir, dest_file, &advisories)?;
    Ok(CacheSourceMeta {
        url: safe_url,
        file: dest_file.to_string(),
        advisory_count: advisories.len(),
        sha256,
    })
}

/// Returns the cache age in whole days for an existing `cache_dir`, using `meta.json`
/// when valid and falling back to the directory modification time.
pub fn cache_age_days(cache_dir: &Path, now_unix: u64) -> Option<u64> {
    if !cache_dir.is_dir() {
        return None;
    }

    let meta_path = cache_dir.join(META_FILE_NAME);
    let from_meta = match fs::read_to_string(&meta_path) {
        Ok(raw) => match serde_json::from_str::<CacheMeta>(&raw) {
            Ok(meta) => Some(meta.updated_at_unix),
            Err(err) => {
                eprintln!("wolfgate warning: invalid {}: {err}", meta_path.display());
                None
            }
        },
        Err(_) => None,
    };

    let updated_at = from_meta.or_else(|| {
        fs::metadata(cache_dir)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    })?;

    let age_secs = now_unix.saturating_sub(updated_at);
    Some(age_secs / SECONDS_PER_DAY)
}

/// Returns `Some(age_days)` if `cache_dir` exists and is older than `STALE_AFTER_DAYS`.
pub fn check_cache_staleness(cache_dir: &Path, now_unix: u64) -> Option<u64> {
    let age_days = cache_age_days(cache_dir, now_unix)?;
    if age_days > STALE_AFTER_DAYS {
        Some(age_days)
    } else {
        None
    }
}

/// Emits a stderr warning if the local OSV cache exists and is older than 7 days.
pub fn warn_if_stale(cache_dir: &Path) {
    if let Some(age_days) = check_cache_staleness(cache_dir, now_unix_secs()) {
        eprintln!(
            "wolfgate warning: local OSV advisory cache ({}) is {age_days} day(s) old (> {STALE_AFTER_DAYS} days). Run `wolfgate db update` to refresh.",
            cache_dir.display()
        );
    }
}

fn fetch_https_bytes(url: &str) -> Result<Vec<u8>, String> {
    validate_feed_url(url)?;
    let trimmed = url.trim();
    let safe_url = redact_url(trimmed);
    let user_agent = format!("wolfgate/{}", crate::version());
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            &HTTP_TIMEOUT_SECS.to_string(),
            "--max-filesize",
            &MAX_DOWNLOAD_BYTES.to_string(),
            "-A",
            &user_agent,
            "--",
            trimmed,
        ])
        .output()
        .map_err(|err| format!("failed to run curl for {safe_url}: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).replace(trimmed, &safe_url);
        return Err(format!("failed to download {safe_url}: {}", stderr.trim()));
    }

    if output.stdout.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(format!(
            "advisory download from {safe_url} exceeded {MAX_DOWNLOAD_BYTES} byte safety limit"
        ));
    }
    Ok(output.stdout)
}

fn write_advisories_atomic(
    cache_dir: &Path,
    dest_file: &str,
    advisories: &[OsvAdvisory],
) -> Result<(), String> {
    fs::create_dir_all(cache_dir).map_err(|err| {
        format!(
            "failed to create cache directory {}: {err}",
            cache_dir.display()
        )
    })?;
    let json = serde_json::to_string(advisories)
        .map_err(|err| format!("failed to serialize advisories for {dest_file}: {err}"))?;
    let dest = cache_dir.join(dest_file);
    let tmp = cache_dir.join(format!("{dest_file}.tmp"));
    fs::write(&tmp, json)
        .map_err(|err| format!("failed to write temp file {}: {err}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|err| {
        format!(
            "failed to move {} to {}: {err}",
            tmp.display(),
            dest.display()
        )
    })
}

fn write_meta(cache_dir: &Path, meta: &CacheMeta) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(meta)
        .map_err(|err| format!("failed to serialize cache metadata: {err}"))?;
    json.push('\n');
    let dest = cache_dir.join(META_FILE_NAME);
    let tmp = cache_dir.join(format!("{META_FILE_NAME}.tmp"));
    fs::write(&tmp, json).map_err(|err| format!("failed to write {}: {err}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|err| format!("failed to update {}: {err}", dest.display()))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::deps::DepScanner;
    use crate::scanners::Scanner;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn temp_cache_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("wolfgate_{label}_{nanos}"))
    }

    #[test]
    fn rejects_non_https_feed_urls_and_redacts_url_secrets() {
        assert!(validate_feed_url("https://example.com/feed.json").is_ok());
        assert!(validate_feed_url("http://example.com/feed.json").is_err());
        assert!(validate_feed_url("file:///etc/passwd").is_err());
        assert!(validate_feed_url("https://").is_err());

        // wolfgate:ignore AUTH-003
        let redacted = redact_url("https://user:secretpass@feeds.acme.io/osv.json?token=abc#frag");
        assert_eq!(redacted, "https://****@feeds.acme.io/osv.json?****");
        assert!(!redacted.contains("secretpass"));
        assert!(!redacted.contains("abc"));
    }

    #[test]
    fn ingests_json_and_zip_feeds_offline_and_loads_in_dep_scanner() {
        assert!(OSV_ECOSYSTEMS
            .iter()
            .any(|(ecosystem, file)| *ecosystem == "Go" && *file == "go.json"));
        let dir = temp_cache_dir("db_ingest");
        let feed_json = br#"[{
            "id": "GHSA-custom-1",
            "summary": "Custom test advisory",
            "affected": [{
                "package": { "ecosystem": "PyPI", "name": "flask" },
                "versions": ["2.0.0"]
            }]
        }]"#;

        let src_meta = ingest_json_feed(
            &dir,
            "https://example.com/feed.json",
            "custom.json",
            feed_json,
        )
        .expect("ingest valid json feed");
        assert_eq!(src_meta.advisory_count, 1);
        assert_eq!(src_meta.sha256.len(), 64);

        // Invalid JSON must fail without touching the cache.
        assert!(
            ingest_json_feed(&dir, "https://example.com/bad.json", "bad.json", b"{bad").is_err()
        );

        // Build an in-memory ZIP containing one valid OSV JSON entry.
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut zip_buf);
            writer
                .start_file("RUSTSEC-2026-0001.JsOn", SimpleFileOptions::default())
                .expect("start zip entry");
            writer
                .write_all(
                    br#"{
                        "id": "RUSTSEC-2026-0001",
                        "summary": "Zip advisory",
                        "affected": [{
                            "package": { "ecosystem": "crates.io", "name": "demo" },
                            "versions": ["0.1.0"]
                        }]
                    }"#,
                )
                .expect("write zip entry");
            writer.finish().expect("finish zip");
        }
        let zip_meta = ingest_osv_zip(
            &dir,
            "https://example.com/crates.zip",
            "crates-io.json",
            zip_buf.get_ref(),
        )
        .expect("ingest zip");
        assert_eq!(zip_meta.advisory_count, 1);

        let meta = CacheMeta {
            updated_at_unix: 1_700_000_000,
            advisory_count: 2,
            sources: vec![src_meta, zip_meta],
        };
        write_meta(&dir, &meta).expect("write meta");

        let scanner = DepScanner::from_cache_dir(&dir);
        assert_eq!(
            scanner
                .scan_file(Path::new("requirements.txt"), "flask==2.0.0\n")
                .len(),
            1
        );
        assert_eq!(
            scanner
                .scan_file(
                    Path::new("Cargo.lock"),
                    "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
                )
                .len(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_stale_cache_over_seven_days() {
        let dir = temp_cache_dir("db_stale");
        fs::create_dir_all(&dir).expect("create dir");
        let base_ts = 1_700_000_000u64;
        write_meta(
            &dir,
            &CacheMeta {
                updated_at_unix: base_ts,
                advisory_count: 1,
                sources: Vec::new(),
            },
        )
        .expect("write meta");

        assert_eq!(
            check_cache_staleness(&dir, base_ts + 7 * SECONDS_PER_DAY),
            None
        );
        assert_eq!(
            check_cache_staleness(&dir, base_ts + 8 * SECONDS_PER_DAY),
            Some(8)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
