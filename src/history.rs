//! Offline Git commit history secret scanner (`wolfgate history`).

use crate::model::{compute_fingerprint, Finding};
use crate::scanners::custom::CustomRuleScanner;
use crate::scanners::secrets::SecretScanner;
use crate::scanners::Scanner;
use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default maximum number of commits inspected on the current branch.
pub const DEFAULT_HISTORY_DEPTH: usize = 200;

/// Maximum bytes scanned per file diff before skipping the remainder of that file diff.
const MAX_FILE_DIFF_BYTES: usize = 2 * 1024 * 1024;

/// Maximum total diff bytes read across the entire `git log` stream before stopping early.
const MAX_TOTAL_DIFF_BYTES: usize = 64 * 1024 * 1024;

/// Maximum deduplicated findings collected before stopping early.
const MAX_HISTORY_FINDINGS: usize = 500;

const COMMIT_MARKER: &str = "WOLFGATE_COMMIT:";

/// Options controlling `wolfgate history`.
#[derive(Debug, Clone)]
pub struct HistoryOptions {
    pub depth: usize,
    pub all_refs: bool,
    pub rules_dir: Option<PathBuf>,
}

/// Configurable byte and finding limits (defaulting to 2 MiB / 64 MiB / 500).
#[derive(Debug, Clone, Copy)]
struct HistoryLimits {
    max_file_diff_bytes: usize,
    max_total_diff_bytes: usize,
    max_findings: usize,
}

impl Default for HistoryLimits {
    fn default() -> Self {
        Self {
            max_file_diff_bytes: MAX_FILE_DIFF_BYTES,
            max_total_diff_bytes: MAX_TOTAL_DIFF_BYTES,
            max_findings: MAX_HISTORY_FINDINGS,
        }
    }
}

/// Scans Git commit history under `target` for leaked secrets and custom-rule matches.
///
/// Streams `git log -p -U0 --no-merges --no-ext-diff --no-textconv --no-color`, skips
/// binary and oversized (>2 MiB) file diffs, enforces 64 MiB total diff and 500 finding
/// caps with a stderr notice, deduplicates `(rule, commit, path, line, masked_evidence)`, and
/// masks all evidence (including custom rules).
pub fn scan_history(target: &Path, options: &HistoryOptions) -> Result<Vec<Finding>, String> {
    scan_history_with_limits(target, options, HistoryLimits::default())
}

fn scan_history_with_limits(
    target: &Path,
    options: &HistoryOptions,
    limits: HistoryLimits,
) -> Result<Vec<Finding>, String> {
    if options.depth == 0 {
        return Err("invalid --depth `0`: must be at least 1".to_string());
    }

    let (repo_root, rel_subpath) = resolve_git_repo(target)?;
    if !repo_has_commits(&repo_root, options.all_refs)? {
        return Ok(Vec::new());
    }

    let secret_scanner = SecretScanner::new();
    let custom_scanner = options
        .rules_dir
        .as_deref()
        .map(CustomRuleScanner::from_dir)
        .filter(CustomRuleScanner::has_rules);

    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(&repo_root).args([
        "-c",
        "core.quotePath=false",
        "log",
        "-p",
        "-U0",
        "--no-merges",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        &format!("--format={COMMIT_MARKER}%H"),
        "-n",
        &options.depth.to_string(),
    ]);
    if options.all_refs {
        cmd.arg("--all");
    }
    if let Some(subpath) = &rel_subpath {
        cmd.arg("--").arg(subpath);
    }

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn git log: {err}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to open stdout for git log".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "failed to open stderr for git log".to_string())?;
    // Drain stderr concurrently (capped at 64 KiB) so git log cannot deadlock on a full pipe.
    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut cap = Vec::new();
        let mut stderr = stderr;
        let _ = stderr.by_ref().take(64 * 1024).read_to_end(&mut cap);
        let _ = io::copy(&mut stderr, &mut io::sink());
        cap
    });
    let mut reader = BufReader::new(stdout);

    let mut findings = Vec::new();
    let mut seen: HashSet<(String, String, String, usize, String)> = HashSet::new();
    let mut current_commit = String::new();
    let mut current_file: Option<String> = None;
    let mut current_line: usize = 0;
    let mut file_diff_bytes: usize = 0;
    let mut total_diff_bytes: usize = 0;
    let mut in_hunk = false;
    let mut skip_file = false;
    let mut skipped_oversized: usize = 0;
    let mut counted_oversized_for_file = false;
    let mut stopped_early = false;
    let mut read_err: Option<String> = None;
    let mut line_buf = Vec::new();

    let line_cap = limits.max_file_diff_bytes.max(128);
    loop {
        let (read_bytes, truncated_line) =
            match read_bounded_line(&mut reader, &mut line_buf, line_cap) {
                Ok(res) => res,
                Err(err) => {
                    read_err = Some(format!("failed to read git log stream: {err}"));
                    break;
                }
            };
        if read_bytes == 0 {
            break;
        }

        if let Some(commit_sha) = parse_commit_marker(&line_buf) {
            current_commit = commit_sha.to_string();
            current_file = None;
            current_line = 0;
            file_diff_bytes = 0;
            in_hunk = false;
            skip_file = false;
            counted_oversized_for_file = false;
            continue;
        }

        total_diff_bytes = total_diff_bytes.saturating_add(read_bytes);
        if total_diff_bytes > limits.max_total_diff_bytes {
            eprintln!(
                "wolfgate notice: history scan reached {} MiB total diff cap; stopping early",
                limits.max_total_diff_bytes / (1024 * 1024)
            );
            stopped_early = true;
            break;
        }

        if line_buf.starts_with(b"diff --git ") {
            current_file = None;
            current_line = 0;
            file_diff_bytes = read_bytes;
            in_hunk = false;
            skip_file = false;
            counted_oversized_for_file = false;
            continue;
        }

        file_diff_bytes = file_diff_bytes.saturating_add(read_bytes);
        if truncated_line || file_diff_bytes > limits.max_file_diff_bytes {
            if !counted_oversized_for_file {
                skipped_oversized = skipped_oversized.saturating_add(1);
                counted_oversized_for_file = true;
            }
            skip_file = true;
            continue;
        }

        if !in_hunk
            && (line_buf.starts_with(b"Binary files ") || line_buf.starts_with(b"GIT binary patch"))
        {
            skip_file = true;
            continue;
        }

        if !in_hunk && line_buf.starts_with(b"+++ ") {
            current_file = parse_diff_target_path(&line_buf);
            continue;
        }

        if line_buf.starts_with(b"@@ ") {
            if let Some(start) = parse_hunk_new_start(&line_buf) {
                current_line = start;
                in_hunk = true;
            }
            continue;
        }

        if !in_hunk || skip_file || !line_buf.starts_with(b"+") {
            continue;
        }

        let line_no = current_line.max(1);
        current_line = line_no.saturating_add(1);

        let Some(file_path) = current_file.as_deref() else {
            continue;
        };
        if current_commit.is_empty() || line_buf.contains(&0) {
            continue;
        }

        let content_bytes = trim_line_end(&line_buf[1..]);
        let Ok(added_line) = std::str::from_utf8(content_bytes) else {
            continue;
        };
        if added_line.trim().is_empty() {
            continue;
        }

        let path = Path::new(file_path);
        let short_commit = &current_commit[..current_commit.len().min(12)];

        let mut line_findings = secret_scanner.scan_file(path, added_line);
        if let Some(custom) = &custom_scanner {
            line_findings.extend(custom.scan_file_redacted(path, added_line));
        }

        for mut finding in line_findings {
            let dedupe_key = (
                finding.id.clone(),
                current_commit.clone(),
                file_path.to_string(),
                line_no,
                finding.evidence.clone(),
            );
            if !seen.insert(dedupe_key) {
                continue;
            }
            finding.location.file = file_path.to_string();
            finding.location.line = Some(line_no);
            finding.description = format!("[commit {short_commit}] {}", finding.description);
            finding.fingerprint = compute_fingerprint(
                &finding.id,
                &format!("{current_commit}:{file_path}"),
                &finding.evidence,
            );
            findings.push(finding);

            if findings.len() >= limits.max_findings {
                eprintln!(
                    "wolfgate notice: history scan reached {} findings cap; stopping early",
                    limits.max_findings
                );
                stopped_early = true;
                break;
            }
        }

        if stopped_early {
            break;
        }
    }

    drop(reader);
    if stopped_early || read_err.is_some() {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stderr_handle.join();
    } else {
        let status = child
            .wait()
            .map_err(|err| format!("failed to wait for git log: {err}"))?;
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            return Err(format!("git log failed: {}", stderr.trim()));
        }
    }
    if let Some(err) = read_err {
        return Err(err);
    }
    if skipped_oversized > 0 {
        eprintln!(
            "wolfgate notice: skipped {skipped_oversized} oversized file diff(s) in history scan"
        );
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(findings)
}

fn resolve_git_repo(target: &Path) -> Result<(PathBuf, Option<PathBuf>), String> {
    let git_dir = if target.is_file() {
        target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        target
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
            "`wolfgate history` requires a Git repository: {}",
            stderr.trim()
        ));
    }
    let repo_root_raw = String::from_utf8_lossy(&top_output.stdout)
        .trim()
        .to_string();
    let canon_repo = fs::canonicalize(&repo_root_raw)
        .map_err(|err| format!("failed to resolve git root `{repo_root_raw}`: {err}"))?;
    let canon_target = fs::canonicalize(target)
        .map_err(|err| format!("failed to resolve target `{}`: {err}", target.display()))?;
    let rel = canon_target
        .strip_prefix(&canon_repo)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    Ok((canon_repo, rel))
}

fn repo_has_commits(repo_root: &Path, all_refs: bool) -> Result<bool, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root);
    if all_refs {
        cmd.args(["rev-list", "-n", "1", "--all"]);
    } else {
        cmd.args(["rev-parse", "--verify", "HEAD"]);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to inspect git commits: {err}"))?;
    Ok(output.status.success() && !output.stdout.iter().all(|b| b.is_ascii_whitespace()))
}

/// Reads one `\n`-terminated line into `buf`, storing at most `max_len` bytes while
/// draining any overflow bytes until `\n` so memory stays bounded on huge lines.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<(usize, bool)> {
    buf.clear();
    let mut total_read = 0usize;
    let mut truncated = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok((total_read, truncated));
        }
        let (consume_len, found_nl) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        let remaining = max_len.saturating_sub(buf.len());
        let copy_len = consume_len.min(remaining);
        buf.extend_from_slice(&available[..copy_len]);
        if copy_len < consume_len {
            truncated = true;
        }
        total_read = total_read.saturating_add(consume_len);
        reader.consume(consume_len);
        if found_nl {
            return Ok((total_read, truncated));
        }
    }
}

fn trim_line_end(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    if end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    &bytes[..end]
}

fn parse_commit_marker(line: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(trim_line_end(line)).ok()?;
    let sha = text.strip_prefix(COMMIT_MARKER)?;
    if sha.len() >= 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

fn parse_diff_target_path(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(trim_line_end(line)).ok()?;
    let raw = text.strip_prefix("+++ ")?;
    // Git appends a trailing tab when the path contains spaces.
    let raw = raw.strip_suffix('\t').unwrap_or(raw);
    if raw == "/dev/null" {
        return None;
    }
    let path = raw.strip_prefix("b/").unwrap_or(raw);
    Some(path.to_string())
}

fn parse_hunk_new_start(line: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(trim_line_end(line)).ok()?;
    let plus_pos = text.find(" +")?;
    let rest = &text[plus_pos + 2..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_git(repo: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_temp_repo(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wolfgate_history_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp repo");
        run_git(&dir, &["init"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "WolfGate Test"]);
        dir
    }

    #[test]
    fn scans_historical_secrets_masks_custom_rules_and_respects_depth_and_all() {
        let repo = init_temp_repo("secrets");
        let rules_dir = repo.join(".custom-rules");
        fs::create_dir_all(&rules_dir).expect("create custom rules dir");
        fs::write(
            rules_dir.join("token.yml"),
            concat!(
                "id: CUSTOM-001\n",
                "category: custom\n",
                "severity: high\n",
                "title: Custom token leak\n",
                "pattern: 'MYAPP_TOKEN_[A-Za-z0-9]{12}'\n",
                "redact: false\n",
            ),
        )
        .expect("write custom rule");

        let aws_secret = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let custom_secret = ["MYAPP_TOKEN_", "AbCdEf123456"].concat();

        fs::write(
            repo.join("config.txt"),
            format!("++ /dev/null\naws_key = \"{aws_secret}\"\ntok = \"{custom_secret}\"\n"),
        )
        .expect("write first commit");
        run_git(&repo, &["add", "config.txt"]);
        run_git(&repo, &["commit", "-m", "add secrets"]);

        // Remove secrets in a follow-up commit so HEAD is clean.
        fs::write(repo.join("config.txt"), "aws_key = \"\"\n").expect("clean head");
        run_git(&repo, &["add", "config.txt"]);
        run_git(&repo, &["commit", "-m", "remove secrets"]);

        // Add a binary file commit to ensure binary diffs are skipped.
        fs::write(
            repo.join("blob.bin"),
            [b"\x00\x01".as_slice(), aws_secret.as_bytes()].concat(),
        )
        .expect("write binary");
        run_git(&repo, &["add", "blob.bin"]);
        run_git(&repo, &["commit", "-m", "add binary"]);

        // Depth 1 only inspects the binary commit (clean).
        let depth_one = scan_history(
            &repo,
            &HistoryOptions {
                depth: 1,
                all_refs: false,
                rules_dir: Some(rules_dir.clone()),
            },
        )
        .expect("depth 1 history scan");
        assert!(depth_one.is_empty());

        // Depth 10 catches both SEC-001 and CUSTOM-001 from commit 1, with all evidence masked.
        let full = scan_history(
            &repo,
            &HistoryOptions {
                depth: 10,
                all_refs: false,
                rules_dir: Some(rules_dir.clone()),
            },
        )
        .expect("full history scan");
        assert_eq!(full.len(), 2);
        let serialized = serde_json::to_string(&full).expect("serialize findings");
        assert!(!serialized.contains(&aws_secret));
        assert!(!serialized.contains(&custom_secret));
        assert!(full.iter().any(|f| f.id == "SEC-001"));
        assert!(full
            .iter()
            .any(|f| f.id == "CUSTOM-001" && f.evidence == "MYAP****56"));

        // Unmerged side branch commit (with spaces in filename) is only seen with `--all`.
        run_git(&repo, &["checkout", "-b", "side"]);
        let side_secret = ["ghp_", "1234567890abcdef1234567890abcdef1234"].concat();
        fs::write(
            repo.join("side file.txt"),
            format!("token = \"{side_secret}\"\n"),
        )
        .expect("write side secret");
        run_git(&repo, &["add", "side file.txt"]);
        run_git(&repo, &["commit", "-m", "side secret"]);
        run_git(&repo, &["checkout", "-"]);

        let branch_only = scan_history(
            &repo,
            &HistoryOptions {
                depth: 20,
                all_refs: false,
                rules_dir: None,
            },
        )
        .expect("current branch scan");
        assert_eq!(branch_only.len(), 1);

        let all_refs = scan_history(
            &repo,
            &HistoryOptions {
                depth: 20,
                all_refs: true,
                rules_dir: None,
            },
        )
        .expect("all refs scan");
        assert_eq!(all_refs.len(), 2);
        assert!(all_refs
            .iter()
            .any(|f| f.location.file == "side file.txt" && f.description.starts_with("[commit ")));
        let all_json = serde_json::to_string(&all_refs).expect("serialize all_refs");
        assert!(!all_json.contains(&side_secret));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn enforces_diff_size_and_finding_caps() {
        let repo = init_temp_repo("caps");
        let secret_a = ["AKIA", "1111222233334444"].concat();
        let secret_b = ["AKIA", "5555666677778888"].concat();
        fs::write(
            repo.join("keys.txt"),
            format!("a = \"{secret_a}\"\nb = \"{secret_b}\"\n"),
        )
        .expect("write keys");
        run_git(&repo, &["add", "keys.txt"]);
        run_git(&repo, &["commit", "-m", "two secrets"]);

        let capped_findings = scan_history_with_limits(
            &repo,
            &HistoryOptions {
                depth: 10,
                all_refs: false,
                rules_dir: None,
            },
            HistoryLimits {
                max_file_diff_bytes: 1024 * 1024,
                max_total_diff_bytes: 1024 * 1024,
                max_findings: 1,
            },
        )
        .expect("capped findings scan");
        assert_eq!(capped_findings.len(), 1);

        let capped_diff = scan_history_with_limits(
            &repo,
            &HistoryOptions {
                depth: 10,
                all_refs: false,
                rules_dir: None,
            },
            HistoryLimits {
                max_file_diff_bytes: 80,
                max_total_diff_bytes: 1024 * 1024,
                max_findings: 10,
            },
        )
        .expect("capped file diff scan");
        assert!(capped_diff.is_empty());

        let _ = fs::remove_dir_all(&repo);
    }
}
