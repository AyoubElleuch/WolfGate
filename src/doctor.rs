//! Offline readiness checker (`wolfgate doctor`).

use crate::config::{Config, ConfigLoadResult, ConfigStatus};
use crate::db_update::{self, OSV_ECOSYSTEMS, STALE_AFTER_DAYS};
use crate::scanners::collect_files_with_excludes;
use crate::scanners::deps::{lockfile_ecosystem, DepScanner, EcosystemCoverage};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Presence of a built-in ecosystem cache file inside the OSV cache directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheFileStatus {
    Present,
    Empty,
    Missing,
}

impl CacheFileStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Empty => "empty",
            Self::Missing => "missing",
        }
    }
}

/// Inspected state of the local OSV cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheReport {
    pub path: PathBuf,
    pub exists: bool,
    pub age_days: Option<u64>,
    pub ecosystems: Vec<(&'static str, CacheFileStatus)>,
}

/// Detected lockfiles and advisory coverage for one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemLockfiles {
    pub ecosystem: String,
    pub files: Vec<String>,
    pub coverage: EcosystemCoverage,
}

/// Status of an optional configured custom rules directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesDirStatus {
    NotConfigured,
    Readable { path: PathBuf, yaml_files: usize },
    Unreadable { path: PathBuf, reason: String },
}

/// Availability and version string of a required external CLI tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolStatus {
    pub name: &'static str,
    pub version: Option<String>,
}

/// Complete offline readiness report produced by `wolfgate doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub target: PathBuf,
    pub config: ConfigLoadResult,
    pub cache: CacheReport,
    pub lockfiles: Vec<EcosystemLockfiles>,
    pub rules_dir: RulesDirStatus,
    pub tools: Vec<ToolStatus>,
}

impl DoctorReport {
    /// Returns the number of failing readiness checks.
    pub fn failure_count(&self) -> usize {
        usize::from(self.config_failed())
            + usize::from(self.cache_failed())
            + usize::from(self.lockfiles_failed())
            + usize::from(matches!(self.rules_dir, RulesDirStatus::Unreadable { .. }))
            + self.tools.iter().filter(|t| t.version.is_none()).count()
    }

    /// Returns true when every readiness check passes.
    pub fn is_healthy(&self) -> bool {
        self.failure_count() == 0
    }

    fn config_failed(&self) -> bool {
        matches!(
            self.config.status,
            ConfigStatus::ReadError(_) | ConfigStatus::ParseError(_)
        )
    }

    fn cache_failed(&self) -> bool {
        let stale = self.cache.exists && self.cache.age_days.is_some_and(|d| d > STALE_AFTER_DAYS);
        let missing_needed = !self.cache.exists && !self.lockfiles.is_empty();
        stale || missing_needed
    }

    fn lockfiles_failed(&self) -> bool {
        self.lockfiles
            .iter()
            .any(|item| item.coverage == EcosystemCoverage::Gap)
    }

    /// Renders a plain-text readiness summary (no secrets, no network calls).
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "WolfGate Doctor (target: {})\n", self.target.display());

        let tag = |failed: bool| if failed { "FAIL" } else { "OK  " };
        let cfg_detail = match &self.config.status {
            ConfigStatus::Loaded(_) => "loaded".to_string(),
            ConfigStatus::Missing => "not found, using defaults".to_string(),
            ConfigStatus::ReadError(err) => format!("read error: {err}"),
            ConfigStatus::ParseError(err) => format!("parse error: {err}"),
        };
        let _ = writeln!(
            out,
            "[{}] Config: {} ({cfg_detail})",
            tag(self.config_failed()),
            self.config.path.display()
        );

        let cache_detail = match (self.cache.exists, self.cache.age_days) {
            (false, _) if self.lockfiles.is_empty() => {
                "missing (no supported lockfiles detected)".to_string()
            }
            (false, _) => {
                "missing (supported lockfiles detected; run `wolfgate db update`)".to_string()
            }
            (true, Some(days)) if days > STALE_AFTER_DAYS => {
                format!("age: {days} day(s), stale (> {STALE_AFTER_DAYS} days); run `wolfgate db update`")
            }
            (true, Some(days)) => format!("age: {days} day(s)"),
            (true, None) => "age: unknown".to_string(),
        };
        let _ = writeln!(
            out,
            "[{}] OSV cache: {} ({cache_detail})",
            tag(self.cache_failed()),
            self.cache.path.display()
        );
        let eco_summary = self
            .cache
            .ecosystems
            .iter()
            .map(|(eco, st)| format!("{eco}={}", st.label()))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "       ecosystems: {eco_summary}");

        if self.lockfiles.is_empty() {
            let _ = writeln!(out, "[OK  ] Lockfiles: none detected");
        } else {
            let total: usize = self.lockfiles.iter().map(|e| e.files.len()).sum();
            let _ = writeln!(
                out,
                "[{}] Lockfiles: {total} detected across {} ecosystem(s)",
                tag(self.lockfiles_failed()),
                self.lockfiles.len()
            );
            for item in &self.lockfiles {
                let (label, hint) = match item.coverage {
                    EcosystemCoverage::Covered => ("covered", String::new()),
                    EcosystemCoverage::CustomOnly => ("custom-only", String::new()),
                    EcosystemCoverage::Gap => (
                        "gap",
                        format!(" (run `wolfgate db update --ecosystem {}`)", item.ecosystem),
                    ),
                };
                let _ = writeln!(
                    out,
                    "       - {}: {label} ({}){hint}",
                    item.ecosystem,
                    item.files.join(", ")
                );
            }
        }

        match &self.rules_dir {
            RulesDirStatus::NotConfigured => {
                let _ = writeln!(out, "[OK  ] Rules dir: not configured");
            }
            RulesDirStatus::Readable { path, yaml_files } => {
                let _ = writeln!(
                    out,
                    "[OK  ] Rules dir: {} (readable, {yaml_files} YAML file(s))",
                    path.display()
                );
            }
            RulesDirStatus::Unreadable { path, reason } => {
                let _ = writeln!(out, "[FAIL] Rules dir: {} ({reason})", path.display());
            }
        }

        for tool in &self.tools {
            match &tool.version {
                Some(ver) => {
                    let _ = writeln!(out, "[OK  ] Tool {}: {ver}", tool.name);
                }
                None => {
                    let _ = writeln!(out, "[FAIL] Tool {}: not found on PATH", tool.name);
                }
            }
        }

        let failures = self.failure_count();
        if failures == 0 {
            let _ = writeln!(out, "\nStatus: READY (all checks passed)");
        } else {
            let _ = writeln!(out, "\nStatus: ISSUES FOUND ({failures} check(s) failed)");
        }
        out
    }
}

/// Runs all offline readiness checks against `target`.
pub fn run_doctor(target: &Path) -> DoctorReport {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    inspect(
        target,
        now_unix,
        vec![probe_tool("git"), probe_tool("curl")],
    )
}

/// Inspects `target` using an explicit timestamp and pre-probed tool statuses.
pub fn inspect(target: &Path, now_unix: u64, tools: Vec<ToolStatus>) -> DoctorReport {
    let config_result = Config::load_with_status(target);
    let config = config_result.config();
    let cache_dir = config
        .osv_cache_dir
        .clone()
        .unwrap_or_else(db_update::default_cache_dir);

    DoctorReport {
        target: target.to_path_buf(),
        config: config_result,
        cache: inspect_cache(&cache_dir, now_unix),
        lockfiles: inspect_lockfiles(target, &config.exclude, &cache_dir),
        rules_dir: inspect_rules_dir(config.rules_dir.as_deref()),
        tools,
    }
}

fn inspect_cache(cache_dir: &Path, now_unix: u64) -> CacheReport {
    let exists = cache_dir.is_dir();
    let age_days = exists
        .then(|| db_update::cache_age_days(cache_dir, now_unix))
        .flatten();
    let ecosystems = OSV_ECOSYSTEMS
        .iter()
        .map(|(eco, file)| {
            let st = if exists {
                inspect_cache_file(&cache_dir.join(file))
            } else {
                CacheFileStatus::Missing
            };
            (*eco, st)
        })
        .collect();
    CacheReport {
        path: cache_dir.to_path_buf(),
        exists,
        age_days,
        ecosystems,
    }
}

fn inspect_cache_file(path: &Path) -> CacheFileStatus {
    let Ok(meta) = fs::metadata(path) else {
        return CacheFileStatus::Missing;
    };
    if !meta.is_file() {
        return CacheFileStatus::Missing;
    }
    if meta.len() == 0 {
        return CacheFileStatus::Empty;
    }
    if meta.len() <= 64 {
        if let Ok(mut file) = File::open(path) {
            let mut buf = String::new();
            if file.read_to_string(&mut buf).is_ok() {
                let trimmed = buf.trim();
                if trimmed.is_empty() || trimmed == "[]" {
                    return CacheFileStatus::Empty;
                }
            }
        }
    }
    CacheFileStatus::Present
}

fn inspect_lockfiles(
    target: &Path,
    excludes: &[String],
    cache_dir: &Path,
) -> Vec<EcosystemLockfiles> {
    let mut by_eco: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in collect_files_with_excludes(target, excludes) {
        let Some(eco) = lockfile_ecosystem(&path) else {
            continue;
        };
        let display = path
            .strip_prefix(target)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        by_eco.entry(eco.to_string()).or_default().push(display);
    }
    if by_eco.is_empty() {
        return Vec::new();
    }
    let scanner = DepScanner::from_cache_dir(cache_dir);
    by_eco
        .into_iter()
        .map(|(ecosystem, mut files)| {
            files.sort();
            let coverage = scanner.ecosystem_coverage(&ecosystem);
            EcosystemLockfiles {
                ecosystem,
                files,
                coverage,
            }
        })
        .collect()
}

fn inspect_rules_dir(rules_dir: Option<&Path>) -> RulesDirStatus {
    let Some(dir) = rules_dir else {
        return RulesDirStatus::NotConfigured;
    };
    if !dir.exists() {
        return RulesDirStatus::Unreadable {
            path: dir.to_path_buf(),
            reason: "directory does not exist".to_string(),
        };
    }
    if !dir.is_dir() {
        return RulesDirStatus::Unreadable {
            path: dir.to_path_buf(),
            reason: "not a directory".to_string(),
        };
    }
    match fs::read_dir(dir) {
        Ok(entries) => {
            let yaml_files = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                        })
                })
                .count();
            RulesDirStatus::Readable {
                path: dir.to_path_buf(),
                yaml_files,
            }
        }
        Err(err) => RulesDirStatus::Unreadable {
            path: dir.to_path_buf(),
            reason: format!("unreadable: {err}"),
        },
    }
}

fn probe_tool(name: &'static str) -> ToolStatus {
    let version = Command::new(name)
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| "available".to_string())
        });
    ToolStatus { name, version }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_update::{CacheMeta, META_FILE_NAME};

    fn fake_tools(git: bool, curl: bool) -> Vec<ToolStatus> {
        vec![
            ToolStatus {
                name: "git",
                version: git.then(|| "git version 2.45.0".to_string()),
            },
            ToolStatus {
                name: "curl",
                version: curl.then(|| "curl 8.7.1".to_string()),
            },
        ]
    }

    fn healthy_report() -> DoctorReport {
        DoctorReport {
            target: PathBuf::from("."),
            config: ConfigLoadResult {
                path: PathBuf::from(".wolfgate.toml"),
                status: ConfigStatus::Missing,
            },
            cache: CacheReport {
                path: PathBuf::from(".wolfgate-osv"),
                exists: false,
                age_days: None,
                ecosystems: vec![("crates.io", CacheFileStatus::Missing)],
            },
            lockfiles: Vec::new(),
            rules_dir: RulesDirStatus::NotConfigured,
            tools: fake_tools(true, true),
        }
    }

    #[test]
    fn pure_report_evaluates_all_failure_conditions() {
        let clean = healthy_report();
        assert!(clean.is_healthy());
        assert!(clean.render().contains("Status: READY"));

        let mut bad_cfg = healthy_report();
        bad_cfg.config.status = ConfigStatus::ParseError("expected `]`".to_string());
        assert_eq!(bad_cfg.failure_count(), 1);
        assert!(bad_cfg.render().contains("parse error"));

        let mut missing_cache_lock = healthy_report();
        missing_cache_lock.lockfiles.push(EcosystemLockfiles {
            ecosystem: "crates.io".to_string(),
            files: vec!["Cargo.lock".to_string()],
            coverage: EcosystemCoverage::Gap,
        });
        assert_eq!(missing_cache_lock.failure_count(), 2);

        let mut aged = healthy_report();
        aged.cache.exists = true;
        aged.cache.age_days = Some(7);
        assert!(aged.is_healthy());
        aged.cache.age_days = Some(8);
        assert_eq!(aged.failure_count(), 1);
        assert!(aged.render().contains("stale"));

        let mut custom_only = healthy_report();
        custom_only.cache.exists = true;
        custom_only.cache.age_days = Some(1);
        custom_only.lockfiles.push(EcosystemLockfiles {
            ecosystem: "PyPI".to_string(),
            files: vec!["requirements.txt".to_string()],
            coverage: EcosystemCoverage::CustomOnly,
        });
        assert!(custom_only.is_healthy());

        let mut bad_env = healthy_report();
        bad_env.rules_dir = RulesDirStatus::Unreadable {
            path: PathBuf::from("missing-rules"),
            reason: "directory does not exist".to_string(),
        };
        bad_env.tools = fake_tools(false, false);
        assert_eq!(bad_env.failure_count(), 3);
        let rendered = bad_env.render();
        assert!(rendered.contains("Tool git: not found"));
        assert!(rendered.contains("Tool curl: not found"));
    }

    #[test]
    fn inspect_evaluates_config_cache_lockfiles_and_rules_dir_offline() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wolfgate_doctor_unit_{nanos}"));
        let cache = root.join("osv-cache");
        let rules = root.join("custom-rules");
        fs::create_dir_all(&cache).expect("create cache dir");
        fs::create_dir_all(&rules).expect("create rules dir");

        fs::write(
            root.join(".wolfgate.toml"),
            "osv_cache_dir = \"osv-cache\"\nrules_dir = \"custom-rules\"\n",
        )
        .expect("write config");
        fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("write Cargo.lock");
        fs::write(rules.join("team.yml"), "id: CUST-1\n").expect("write rule yaml");
        fs::write(
            cache.join("crates-io.json"),
            r#"[{"id":"RUSTSEC-2026-0001","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"versions":["0.1.0"]}]}]"#,
        )
        .expect("write crates cache");
        let now = 1_700_000_000u64;
        let meta = CacheMeta {
            updated_at_unix: now - 2 * 86_400,
            advisory_count: 1,
            sources: Vec::new(),
        };
        fs::write(
            cache.join(META_FILE_NAME),
            serde_json::to_string(&meta).expect("serialize meta"),
        )
        .expect("write meta");

        let report = inspect(&root, now, fake_tools(true, true));
        assert!(report.is_healthy(), "{}", report.render());
        assert!(matches!(report.config.status, ConfigStatus::Loaded(_)));
        assert_eq!(report.cache.age_days, Some(2));
        assert_eq!(report.lockfiles[0].coverage, EcosystemCoverage::Covered);
        assert_eq!(
            report.rules_dir,
            RulesDirStatus::Readable {
                path: rules,
                yaml_files: 1,
            }
        );

        fs::write(root.join("requirements.txt"), "flask==2.0.0\n").expect("write requirements");
        let stale = inspect(&root, now + 6 * 86_400, fake_tools(true, true));
        assert_eq!(stale.cache.age_days, Some(8));
        assert_eq!(stale.failure_count(), 2);

        let _ = fs::remove_dir_all(&root);
    }
}
