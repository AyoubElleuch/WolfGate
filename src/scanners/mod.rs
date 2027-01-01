//! Scanner trait and parallel scan orchestration.

pub mod api;
pub mod cicd;
pub mod code;
pub mod custom;
pub mod db;
pub mod deps;
pub mod docker;
pub mod flow;
pub mod iac;
pub mod manifest;
pub mod project;
pub mod routes;
pub mod secrets;

use crate::config::matches_any_glob;
use crate::model::Finding;
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum file size scanned as text (2 MiB) to avoid reading large blobs.
const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;

const IGNORE_DIRECTIVE: &str = "wolfgate:ignore";

/// Common interface implemented by file-based static scanners.
pub trait Scanner: Send + Sync {
    /// Short human-readable scanner name.
    fn name(&self) -> &'static str;

    /// Scans a single UTF-8 file and returns any detected findings.
    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding>;
}

/// Collects regular files under `root`, respecting `.gitignore` and skipping `.git`.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    collect_files_with_excludes(root, &[])
}

/// Collects regular files under `root`, filtering out paths matching `excludes`.
pub fn collect_files_with_excludes(root: &Path, excludes: &[String]) -> Vec<PathBuf> {
    if root.is_file() {
        let within_limit = fs::metadata(root)
            .map(|meta| meta.len() <= MAX_SCAN_FILE_BYTES)
            .unwrap_or(false);
        return if within_limit {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        };
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();

    for result in walker {
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
        }
        let path = entry.into_path();
        if !excludes.is_empty() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            if matches_any_glob(&rel, excludes) {
                continue;
            }
        }
        files.push(path);
    }

    files.sort();
    files
}

/// An in-memory UTF-8 file to scan (for example, a Git index blob for `--staged`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryFile {
    pub path: PathBuf,
    pub content: String,
}

/// Resolves the canonical Git repository root and target path for Git-scoped scans.
fn resolve_git_target(root: &Path) -> Result<(PathBuf, PathBuf), String> {
    let git_dir = if root.is_file() {
        root.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        root
    };
    let top_output = Command::new("git")
        .arg("-C")
        .arg(git_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|err| format!("failed to run git: {err}"))?;
    if !top_output.status.success() {
        let stderr = String::from_utf8_lossy(&top_output.stderr);
        return Err(format!(
            "`--diff`/`--staged` requires a Git repository: {}",
            stderr.trim()
        ));
    }
    let repo_root_raw = String::from_utf8_lossy(&top_output.stdout)
        .trim()
        .to_string();
    let canon_repo_root = fs::canonicalize(&repo_root_raw)
        .map_err(|err| format!("failed to resolve git root `{repo_root_raw}`: {err}"))?;
    let canon_target = fs::canonicalize(root)
        .map_err(|err| format!("failed to resolve target `{}`: {err}", root.display()))?;
    Ok((canon_repo_root, canon_target))
}

/// Collects changed working-tree files from Git (`git diff <diff_ref>`) under `root`,
/// skipping symlinks, submodules, oversized files, and paths matching `excludes`.
///
/// Rejects `diff_ref` values that are empty or start with `-`, and returns an error when
/// `root` is outside a Git repository or `git` fails.
pub fn collect_git_diff_files(
    root: &Path,
    diff_ref: &str,
    excludes: &[String],
) -> Result<Vec<PathBuf>, String> {
    if diff_ref.is_empty() || diff_ref.starts_with('-') {
        return Err(format!(
            "invalid --diff ref `{diff_ref}`: must not be empty or start with `-`"
        ));
    }

    let (canon_repo_root, canon_target) = resolve_git_target(root)?;

    let diff_output = Command::new("git")
        .arg("-C")
        .arg(&canon_repo_root)
        .args([
            "diff",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
            diff_ref,
            "--",
        ])
        .output()
        .map_err(|err| format!("failed to run git diff: {err}"))?;
    if !diff_output.status.success() {
        let stderr = String::from_utf8_lossy(&diff_output.stderr);
        return Err(format!("git diff failed: {}", stderr.trim()));
    }

    let mut files = Vec::new();
    for entry in diff_output.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(rel_str) = std::str::from_utf8(entry) else {
            continue;
        };
        let mut abs = canon_repo_root.clone();
        for part in rel_str.split('/') {
            if !part.is_empty() {
                abs.push(part);
            }
        }
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_SCAN_FILE_BYTES
        {
            continue;
        }

        if canon_target.is_file() {
            if abs == canon_target {
                files.push(root.to_path_buf());
            }
            continue;
        }

        let Ok(rel_to_target) = abs.strip_prefix(&canon_target) else {
            continue;
        };
        if !excludes.is_empty() && matches_any_glob(&rel_to_target.to_string_lossy(), excludes) {
            continue;
        }
        files.push(root.join(rel_to_target));
    }

    files.sort();
    files.dedup();
    Ok(files)
}

/// Reads exact staged Git index blobs under `root` via `git cat-file --batch`,
/// skipping symlinks, submodules, deleted entries, oversized (>2 MiB), binary,
/// non-UTF-8 files, and paths matching `excludes`.
pub fn collect_git_staged_blobs(
    root: &Path,
    excludes: &[String],
) -> Result<Vec<InMemoryFile>, String> {
    let (canon_repo_root, canon_target) = resolve_git_target(root)?;
    let Ok(target_rel) = canon_target.strip_prefix(&canon_repo_root) else {
        return Ok(Vec::new());
    };
    let target_rel_slash = target_rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");

    let diff_output = Command::new("git")
        .arg("-C")
        .arg(&canon_repo_root)
        .args([
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-renames",
            "--no-abbrev",
            "--diff-filter=AMT",
        ])
        .output()
        .map_err(|err| format!("failed to run git diff --cached: {err}"))?;
    if !diff_output.status.success() {
        let stderr = String::from_utf8_lossy(&diff_output.stderr);
        return Err(format!("git diff --cached failed: {}", stderr.trim()));
    }

    let target_is_file = canon_target.is_file();
    let mut entries: Vec<(PathBuf, String)> = Vec::new();
    let mut parts = diff_output.stdout.split(|&b| b == 0);
    while let Some(meta_bytes) = parts.next() {
        if meta_bytes.is_empty() {
            continue;
        }
        let Some(path_bytes) = parts.next() else {
            break;
        };
        let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
            continue;
        };
        let Ok(git_rel) = std::str::from_utf8(path_bytes) else {
            continue;
        };

        // Raw format: ":<old_mode> <new_mode> <old_oid> <new_oid> <status>"
        let mut fields = meta_str.split_whitespace();
        let _old_mode = fields.next();
        let Some(new_mode) = fields.next() else {
            continue;
        };
        let _old_oid = fields.next();
        let Some(new_oid) = fields.next() else {
            continue;
        };
        // Keep regular files (100644 / 100755); skip symlinks (120000) and submodules (160000).
        if new_mode != "100644" && new_mode != "100755" {
            continue;
        }

        let display_path = if target_is_file {
            if git_rel != target_rel_slash {
                continue;
            }
            // Explicit single-file targets bypass directory exclude globs (matches full scan).
            root.to_path_buf()
        } else {
            let rel_to_target = if target_rel_slash.is_empty() {
                git_rel
            } else {
                let Some(stripped) = git_rel
                    .strip_prefix(&target_rel_slash)
                    .and_then(|rest| rest.strip_prefix('/'))
                else {
                    continue;
                };
                stripped
            };
            if !excludes.is_empty() && matches_any_glob(rel_to_target, excludes) {
                continue;
            }
            PathBuf::from(rel_to_target)
        };

        entries.push((display_path, new_oid.to_string()));
    }

    if entries.is_empty() {
        return Ok(Vec::new());
    }

    read_git_blobs_batch(&canon_repo_root, &entries)
}

fn read_git_blobs_batch(
    repo_root: &Path,
    entries: &[(PathBuf, String)],
) -> Result<Vec<InMemoryFile>, String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn git cat-file --batch: {err}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to open stdin for git cat-file --batch".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to open stdout for git cat-file --batch".to_string())?;

    let oids: Vec<String> = entries.iter().map(|(_, oid)| oid.clone()).collect();
    let writer = std::thread::spawn(move || -> io::Result<()> {
        for oid in oids {
            writeln!(stdin, "{oid}")?;
        }
        stdin.flush()
    });

    let mut reader = BufReader::new(stdout);
    let mut files = Vec::new();
    let mut header = String::new();
    let mut read_err: Option<String> = None;

    for (display_path, expected_oid) in entries {
        header.clear();
        match reader.read_line(&mut header) {
            Ok(0) => {
                read_err = Some(format!(
                    "unexpected EOF from git cat-file --batch while reading `{expected_oid}`"
                ));
                break;
            }
            Ok(_) => {}
            Err(err) => {
                read_err = Some(format!("failed to read git cat-file header: {err}"));
                break;
            }
        }

        let trimmed = header.trim_end_matches(['\r', '\n']);
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() == 2 && parts[1] == "missing" {
            continue;
        }
        if parts.len() < 3 {
            read_err = Some(format!("unexpected git cat-file header: `{trimmed}`"));
            break;
        }
        if !parts[0].eq_ignore_ascii_case(expected_oid) {
            read_err = Some(format!(
                "git cat-file OID mismatch: expected `{expected_oid}`, got `{}`",
                parts[0]
            ));
            break;
        }
        let obj_type = parts[1];
        let Ok(size) = parts[2].parse::<u64>() else {
            read_err = Some(format!("invalid git blob size in header: `{trimmed}`"));
            break;
        };

        // Check blob type and size BEFORE buffering content into memory.
        if obj_type != "blob" || size > MAX_SCAN_FILE_BYTES {
            if let Err(err) = io::copy(
                &mut reader.by_ref().take(size.saturating_add(1)),
                &mut io::sink(),
            ) {
                read_err = Some(format!("failed to skip oversized git blob: {err}"));
                break;
            }
            continue;
        }

        let mut buf = vec![0u8; size as usize];
        if let Err(err) = reader.read_exact(&mut buf) {
            read_err = Some(format!("failed to read git blob `{expected_oid}`: {err}"));
            break;
        }
        let mut nl = [0u8; 1];
        if let Err(err) = reader.read_exact(&mut nl) {
            read_err = Some(format!(
                "failed to read git blob terminator for `{expected_oid}`: {err}"
            ));
            break;
        }

        if buf.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(buf) else {
            continue;
        };
        files.push(InMemoryFile {
            path: display_path.clone(),
            content,
        });
    }

    drop(reader);
    let write_res = writer.join();
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait for git cat-file --batch: {err}"))?;

    if let Some(err) = read_err {
        return Err(err);
    }
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(format!("failed to write to git cat-file --batch: {err}")),
        Err(_) => return Err("git cat-file --batch writer thread panicked".to_string()),
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git cat-file --batch failed: {}", stderr.trim()));
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn scan_content(display_path: &Path, content: &str, scanners: &[Box<dyn Scanner>]) -> Vec<Finding> {
    let mut file_findings = Vec::new();
    for scanner in scanners {
        file_findings.extend(scanner.scan_file(display_path, content));
    }
    filter_ignored_findings(content, file_findings)
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Runs all provided scanners in parallel across collected files under `root`.
pub fn run_scanners(root: &Path, scanners: &[Box<dyn Scanner>]) -> Vec<Finding> {
    run_scanners_with_excludes(root, scanners, &[])
}

/// Runs all provided scanners in parallel across files under `root`, skipping `excludes`.
pub fn run_scanners_with_excludes(
    root: &Path,
    scanners: &[Box<dyn Scanner>],
    excludes: &[String],
) -> Vec<Finding> {
    let files = collect_files_with_excludes(root, excludes);
    run_scanners_on_files(root, &files, scanners)
}

/// Runs all provided scanners in parallel across an explicit list of files under `root`.
pub fn run_scanners_on_files(
    root: &Path,
    files: &[PathBuf],
    scanners: &[Box<dyn Scanner>],
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|path| {
            let Ok(bytes) = fs::read(path) else {
                return Vec::new();
            };
            if bytes.contains(&0) {
                return Vec::new();
            }
            let Ok(content) = String::from_utf8(bytes) else {
                return Vec::new();
            };

            let display_path = path
                .strip_prefix(root)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(path);
            scan_content(display_path, &content, scanners)
        })
        .collect();

    sort_findings(&mut findings);
    findings
}

/// Runs all provided scanners in parallel across in-memory files (such as Git index blobs).
pub fn run_scanners_on_memory_files(
    files: &[InMemoryFile],
    scanners: &[Box<dyn Scanner>],
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|file| scan_content(&file.path, &file.content, scanners))
        .collect();

    sort_findings(&mut findings);
    findings
}

/// Drops findings whose rule ID is skipped or whose category is outside `categories`.
///
/// An empty `categories` list keeps every category. Matching is case-insensitive.
pub fn filter_findings(
    findings: Vec<Finding>,
    ignore_rules: &[String],
    categories: &[String],
) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|finding| {
            let skipped_rule = ignore_rules
                .iter()
                .any(|rule| rule.eq_ignore_ascii_case(&finding.id));
            let category_allowed = categories.is_empty()
                || categories
                    .iter()
                    .any(|category| category.eq_ignore_ascii_case(&finding.category));
            !skipped_rule && category_allowed
        })
        .collect()
}

/// Drops findings suppressed by a commented `wolfgate:ignore <RULE-ID>` directive.
///
/// A directive on the finding's line may be a trailing comment. A directive on the
/// preceding line only counts when that line contains comments and whitespace, no code.
/// Multiple rule IDs may follow the directive separated by spaces or commas.
fn filter_ignored_findings(content: &str, findings: Vec<Finding>) -> Vec<Finding> {
    if findings.is_empty() || !content.contains(IGNORE_DIRECTIVE) {
        return findings;
    }

    let lines: Vec<&str> = content.lines().collect();
    let commented = commented_directives_by_line(&lines);
    findings
        .into_iter()
        .filter(|finding| {
            let Some(line_idx) = finding
                .location
                .line
                .and_then(|line_no| line_no.checked_sub(1))
            else {
                return true;
            };
            let same_line = commented
                .get(line_idx)
                .is_some_and(|line| line_contains_rule(line, &finding.id));
            let prev_line = line_idx
                .checked_sub(1)
                .and_then(|prev| commented.get(prev))
                .is_some_and(|line| line.comment_only && line_contains_rule(line, &finding.id));
            !same_line && !prev_line
        })
        .collect()
}

struct CommentedLine<'a> {
    rule_ids: Vec<&'a str>,
    comment_only: bool,
}

fn line_contains_rule(line: &CommentedLine<'_>, rule_id: &str) -> bool {
    line.rule_ids
        .iter()
        .any(|id| id.eq_ignore_ascii_case(rule_id))
}

#[derive(Default)]
struct CommentState {
    block_close: Option<&'static str>,
}

fn commented_directives_by_line<'a>(lines: &[&'a str]) -> Vec<CommentedLine<'a>> {
    let mut state = CommentState::default();
    lines
        .iter()
        .map(|line| {
            let mut rule_ids = Vec::new();
            let line_has_code = scan_line_comment_ids(line, &mut state, &mut rule_ids);
            CommentedLine {
                rule_ids,
                comment_only: !line_has_code,
            }
        })
        .collect()
}

/// Collects directive rule IDs from comments on `line` and returns whether any code
/// (non-whitespace outside comments) appeared on the line.
fn scan_line_comment_ids<'a>(
    line: &'a str,
    state: &mut CommentState,
    rule_ids: &mut Vec<&'a str>,
) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut line_has_code = false;
    while i < bytes.len() {
        let rest = &line[i..];
        if let Some(close) = state.block_close {
            if let Some(offset) = rest.find(close) {
                collect_comment_rule_ids(&rest[..offset], rule_ids);
                state.block_close = None;
                i += offset + close.len();
            } else {
                collect_comment_rule_ids(rest, rule_ids);
                break;
            }
            continue;
        }
        if rest.starts_with("/*") {
            state.block_close = Some("*/");
            i += 2;
        } else if rest.starts_with("<!--") {
            state.block_close = Some("-->");
            i += 4;
        } else if rest.starts_with("//") && !line[..i].ends_with(':') {
            collect_comment_rule_ids(&rest[2..], rule_ids);
            break;
        } else if starts_hash_or_dash_comment(line, rest, i) {
            collect_comment_rule_ids(rest, rule_ids);
            break;
        } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
            line_has_code = true;
            let quote = bytes[i];
            match quoted_len(&rest[1..], quote) {
                Some(consumed) => i += 1 + consumed,
                None => i += 1,
            }
        } else {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            if !ch.is_whitespace() {
                line_has_code = true;
            }
            i += ch.len_utf8();
        }
    }
    line_has_code
}

fn starts_hash_or_dash_comment(line: &str, rest: &str, i: usize) -> bool {
    let is_hash = rest.starts_with('#') && !rest.starts_with("#[");
    let is_dashes = rest.starts_with("--")
        && (i == 0
            || line[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace));
    is_hash || is_dashes
}

/// Returns bytes consumed through the closing quote. Unmatched double quotes and backticks
/// consume the rest of the line. An unmatched single quote returns `None` because it may be
/// a Rust lifetime rather than a string.
fn quoted_len(rest: &str, quote: u8) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    (quote != b'\'').then_some(bytes.len())
}

fn collect_comment_rule_ids<'a>(text: &'a str, rule_ids: &mut Vec<&'a str>) {
    let mut search_from = 0;
    while let Some(offset) = text[search_from..].find(IGNORE_DIRECTIVE) {
        let directive_idx = search_from + offset;
        let rest = &text[directive_idx + IGNORE_DIRECTIVE.len()..];
        rule_ids.extend(directive_rule_ids(rest));
        search_from = directive_idx + IGNORE_DIRECTIVE.len();
    }
}

fn directive_rule_ids(rest: &str) -> impl Iterator<Item = &str> {
    rest.split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(clean_rule_token)
}

fn clean_rule_token(token: &str) -> Option<&str> {
    let token = token.trim_matches(['[', ']']);
    let token = token.strip_suffix("*/").unwrap_or(token);
    let token = token.strip_suffix("-->").unwrap_or(token);
    let token = token.trim_end_matches(']').trim();
    (token.contains('-')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Location, Severity};

    fn test_finding(id: &str, line: usize) -> Finding {
        Finding {
            id: id.to_string(),
            fingerprint: String::new(),
            category: "test".to_string(),
            severity: Severity::High,
            title: String::new(),
            description: String::new(),
            remediation: String::new(),
            evidence: String::new(),
            location: Location {
                file: "src/sample.rs".to_string(),
                line: Some(line),
                column: None,
            },
        }
    }

    #[test]
    fn filters_findings_by_skipped_rules_and_categories() {
        let mut secret = test_finding("SEC-001", 1);
        secret.category = "secret".to_string();
        let mut docker = test_finding("DOC-001", 1);
        docker.category = "docker".to_string();
        let findings = vec![secret.clone(), docker.clone()];

        let skipped = filter_findings(findings.clone(), &["sec-001".to_string()], &[]);
        assert_eq!(skipped, vec![docker.clone()]);

        let only_secret = filter_findings(findings, &[], &["SECRET".to_string()]);
        assert_eq!(only_secret, vec![secret]);
    }

    #[test]
    fn filters_commented_ignore_directives_on_same_and_preceding_line() {
        let content = "\
const key = \"value\"; // wolfgate:ignore SEC-002 DB-004
// wolfgate:ignore AUTH-002
const cookie = \"value\";
/* wolfgate:ignore DB-004 */
const q = \"value\";
const uncommented = \"wolfgate:ignore API-001\";
# wolfgate:ignore DOC-003
FROM alpine:latest
const bare = \"value\"; // wolfgate:ignore
";
        let findings = vec![
            test_finding("SEC-002", 1),
            test_finding("DB-004", 1),
            test_finding("SEC-001", 1),
            test_finding("AUTH-002", 3),
            test_finding("SEC-002", 3),
            test_finding("AUTH-002", 4),
            test_finding("DB-004", 5),
            test_finding("API-001", 6),
            test_finding("DOC-003", 8),
            test_finding("DOC-002", 8),
            test_finding("API-001", 9),
        ];

        let kept: Vec<(String, Option<usize>)> = filter_ignored_findings(content, findings)
            .into_iter()
            .map(|f| (f.id, f.location.line))
            .collect();

        assert_eq!(
            kept,
            vec![
                ("SEC-001".to_string(), Some(1)),
                ("SEC-002".to_string(), Some(3)),
                ("AUTH-002".to_string(), Some(4)),
                ("API-001".to_string(), Some(6)),
                ("DOC-002".to_string(), Some(8)),
                ("API-001".to_string(), Some(9)),
            ]
        );
    }

    #[test]
    fn honors_directives_only_inside_actual_comments() {
        let content = "\
const url = \"https://api.acme.io/me?wolfgate:ignore AUTH-003\";
const hash = \"color: # wolfgate:ignore API-001\";
const dashes = \"a -- wolfgate:ignore DB-004\";
const escaped = \"a \\\" // wolfgate:ignore GHA-001\";
/* closed */ wolfgate:ignore API-002
/* wolfgate:ignore SEC-001 */ const x = 1; // API-003
/*
 * wolfgate:ignore DB-003 */
const y = 2; // wolfgate:ignore SEC-002
";
        let findings = vec![
            test_finding("AUTH-003", 1),
            test_finding("API-001", 2),
            test_finding("DB-004", 3),
            test_finding("GHA-001", 4),
            test_finding("API-002", 5),
            test_finding("API-002", 6),
            test_finding("SEC-001", 6),
            test_finding("API-003", 6),
            test_finding("DB-003", 9),
            test_finding("SEC-002", 9),
        ];

        let kept: Vec<(String, Option<usize>)> = filter_ignored_findings(content, findings)
            .into_iter()
            .map(|f| (f.id, f.location.line))
            .collect();

        assert_eq!(
            kept,
            vec![
                ("AUTH-003".to_string(), Some(1)),
                ("API-001".to_string(), Some(2)),
                ("DB-004".to_string(), Some(3)),
                ("GHA-001".to_string(), Some(4)),
                ("API-002".to_string(), Some(5)),
                ("API-002".to_string(), Some(6)),
                ("API-003".to_string(), Some(6)),
            ]
        );
    }

    #[test]
    fn trailing_comment_directive_does_not_ignore_next_line() {
        let content = "\
foo(); // wolfgate:ignore SEC-001
const key = \"value\";
";
        let findings = vec![test_finding("SEC-001", 1), test_finding("SEC-001", 2)];

        let kept: Vec<(String, Option<usize>)> = filter_ignored_findings(content, findings)
            .into_iter()
            .map(|f| (f.id, f.location.line))
            .collect();

        assert_eq!(kept, vec![("SEC-001".to_string(), Some(2))]);
    }

    #[test]
    fn run_scanners_with_excludes_applies_inline_directives() {
        use crate::scanners::secrets::SecretScanner;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wolfgate_ignore_e2e_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        let fake_aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        fs::write(
            dir.join("ignored.rs"),
            format!("let aws_key = \"{fake_aws}\"; // wolfgate:ignore SEC-001\n"),
        )
        .expect("write ignored fixture");
        fs::write(
            dir.join("flagged.rs"),
            format!("let aws_key = \"{fake_aws}\";\n"),
        )
        .expect("write flagged fixture");

        let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(SecretScanner::new())];
        let findings = run_scanners_with_excludes(&dir, &scanners, &[]);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-001");
        assert_eq!(findings[0].location.file, "flagged.rs");
    }
}
