//! Dockerfile and `.env` misconfiguration scanner.

use crate::config::matches_any_glob;
use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::project::ProjectContext;
use crate::scanners::Scanner;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, OnceLock};

const ENV_TEMPLATE_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist"];

const ENV_PLACEHOLDERS: &[&str] = &["changeme", "example", "placeholder", "your_", "dummy"];

/// Scans Dockerfiles and committed `.env` files for common misconfigurations.
#[derive(Debug, Default)]
pub struct DockerScanner {
    project: Option<Arc<ProjectContext>>,
}

impl DockerScanner {
    /// Creates a new Dockerfile and `.env` scanner.
    pub fn new() -> Self {
        Self { project: None }
    }

    /// Attaches a shared [`ProjectContext`] for build-context checks.
    pub fn with_project_context(mut self, project: Option<Arc<ProjectContext>>) -> Self {
        self.project = project;
        self
    }

    /// Returns the attached [`ProjectContext`], if any.
    pub fn project_context(&self) -> Option<&ProjectContext> {
        self.project.as_deref()
    }
}

impl Scanner for DockerScanner {
    fn name(&self) -> &'static str {
        "docker"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };

        let file_str = path.to_string_lossy().replace('\\', "/");
        if is_dockerfile(file_name) {
            scan_dockerfile(&file_str, content, self.project.as_deref())
        } else if is_committed_env(file_name) {
            scan_env_file(&file_str, content)
        } else {
            Vec::new()
        }
    }
}

fn is_dockerfile(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower == "dockerfile" || lower.starts_with("dockerfile.") || lower.ends_with(".dockerfile")
}

fn is_committed_env(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if !lower.starts_with(".env.") {
        return false;
    }
    !ENV_TEMPLATE_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn scan_dockerfile(
    file_str: &str,
    content: &str,
    project: Option<&ProjectContext>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stages: HashSet<String> = HashSet::new();
    let mut last_from_line: Option<(usize, String)> = None;
    let mut last_user: Option<(usize, String)> = None;

    for (line_num, logical, first_line) in join_dockerfile_instructions(content) {
        let trimmed = logical.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        let after_kw = trimmed[keyword.len()..].trim();

        if keyword.eq_ignore_ascii_case("FROM") {
            last_from_line = Some((line_num, first_line.clone()));
            last_user = None;

            if let Some(image) = extract_from_image(&rest) {
                let image_lower = image.to_ascii_lowercase();
                let is_scratch_or_stage = image_lower == "scratch"
                    || stages.contains(&image_lower)
                    || image.starts_with('$');

                if let Some(alias) = extract_stage_alias(&rest) {
                    stages.insert(alias.to_ascii_lowercase());
                }

                if !is_scratch_or_stage && is_unpinned_image(image) {
                    findings.push(Finding {
                        id: "DOC-002".to_string(),
                        fingerprint: compute_fingerprint("DOC-002", file_str, &first_line),
                        category: "docker".to_string(),
                        severity: Severity::Medium,
                        title: "Unpinned base image tag".to_string(),
                        description: String::from(
                            "Base image uses `:latest` or omits an explicit version/digest.",
                        ),
                        remediation: String::from(
                            "Pin the base image to an explicit version tag or SHA-256 digest.",
                        ),
                        evidence: first_line.clone(),
                        location: Location {
                            file: file_str.to_string(),
                            line: Some(line_num),
                            column: None,
                        },
                    });
                }
            }
        } else if keyword.eq_ignore_ascii_case("USER") {
            if let Some(user_spec) = rest.first() {
                last_user = Some((line_num, (*user_spec).to_string()));
            }
        } else if keyword.eq_ignore_ascii_case("ADD") {
            let has_remote_url = rest.iter().any(|arg| {
                let lower = arg.to_ascii_lowercase();
                lower.starts_with("http://") || lower.starts_with("https://")
            });
            if has_remote_url {
                findings.push(Finding {
                    id: "DOC-004".to_string(),
                    fingerprint: compute_fingerprint("DOC-004", file_str, &first_line),
                    category: "docker".to_string(),
                    severity: Severity::Medium,
                    title: "Dockerfile ADD fetches remote URL".to_string(),
                    description: String::from(
                        "Using `ADD` with a remote URL skips checksum verification.",
                    ),
                    remediation: String::from(
                        "Download with `curl`/`wget`, verify its SHA-256 hash, or use `COPY`.",
                    ),
                    evidence: first_line.clone(),
                    location: Location {
                        file: file_str.to_string(),
                        line: Some(line_num),
                        column: None,
                    },
                });
            }
        } else if keyword.eq_ignore_ascii_case("RUN") {
            if let Some(evidence) = detect_run_pipe_to_shell(after_kw) {
                findings.push(Finding {
                    id: "DOC-005".to_string(),
                    fingerprint: compute_fingerprint("DOC-005", file_str, &evidence),
                    category: "docker".to_string(),
                    severity: Severity::Medium,
                    title: "Dockerfile RUN pipes remote script to shell".to_string(),
                    description: String::from(
                        "Piping `curl` or `wget` output directly into a shell executes unverified remote code during image build.",
                    ),
                    remediation: String::from(
                        "Download the script, verify its SHA-256 checksum, then execute it.",
                    ),
                    evidence,
                    location: Location {
                        file: file_str.to_string(),
                        line: Some(line_num),
                        column: None,
                    },
                });
            }
        } else if keyword.eq_ignore_ascii_case("COPY") {
            if let Some(ctx) = project {
                check_copy_build_context(
                    file_str,
                    line_num,
                    after_kw,
                    &first_line,
                    ctx,
                    &mut findings,
                );
            }
        }
    }

    if let Some((from_line, from_text)) = last_from_line {
        let is_root = match &last_user {
            None => true,
            Some((_, user)) => is_root_user(user),
        };
        if is_root {
            let (line, evidence) = match &last_user {
                Some((u_line, u_val)) => (*u_line, format!("USER {u_val}")),
                None => (from_line, from_text),
            };
            findings.push(Finding {
                id: "DOC-001".to_string(),
                fingerprint: compute_fingerprint("DOC-001", file_str, &evidence),
                category: "docker".to_string(),
                severity: Severity::High,
                title: "Container runs as root".to_string(),
                description: String::from(
                    "Final container stage has no non-root USER instruction.",
                ),
                remediation: String::from(
                    "Add a non-root `USER` instruction before `CMD` or `ENTRYPOINT`.",
                ),
                evidence,
                location: Location {
                    file: file_str.to_string(),
                    line: Some(line),
                    column: None,
                },
            });
        }
    }

    findings
}

fn join_dockerfile_instructions(content: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    let mut cur_start: Option<usize> = None;
    let mut cur_first = String::new();
    let mut cur_buf = String::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw.trim();
        if cur_start.is_none() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            cur_start = Some(line_num);
            cur_first = trimmed.to_string();
        } else if trimmed.starts_with('#') {
            continue;
        }

        let trimmed_end = raw.trim_end();
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            if !cur_buf.is_empty() {
                cur_buf.push(' ');
            }
            cur_buf.push_str(without_slash.trim());
        } else {
            if !cur_buf.is_empty() {
                cur_buf.push(' ');
            }
            cur_buf.push_str(trimmed);
            if let Some(start) = cur_start.take() {
                out.push((
                    start,
                    std::mem::take(&mut cur_buf),
                    std::mem::take(&mut cur_first),
                ));
            }
        }
    }
    if let Some(start) = cur_start {
        out.push((start, cur_buf, cur_first));
    }
    out
}

fn detect_run_pipe_to_shell(after_run: &str) -> Option<String> {
    static PIPE_RE: OnceLock<Regex> = OnceLock::new();
    let pipe_re = PIPE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:curl|wget)\b[^;\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/[A-Za-z0-9_./-]+/)?(?:sh|bash|zsh|ash|dash)\b",
        )
        .expect("dockerfile pipe-to-shell regex valid")
    });

    let command_text = if after_run.starts_with('[') {
        serde_json::from_str::<Vec<String>>(after_run)
            .map(|items| items.join(" "))
            .unwrap_or_else(|_| after_run.to_string())
    } else {
        after_run.to_string()
    };

    let m = pipe_re.find(&command_text)?;
    Some(redact_urls_in_text(m.as_str().trim()))
}

fn redact_urls_in_text(text: &str) -> String {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| {
        Regex::new(r#"(?i)https?://[^\s"'`|;]+"#).expect("url redaction regex valid")
    });

    url_re
        .replace_all(text, |caps: &regex::Captures| {
            let url = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let Some(scheme_end) = url.find("://") else {
                return url.to_string();
            };
            let prefix = &url[..scheme_end + 3];
            let rest = &url[scheme_end + 3..];
            let (without_query, has_query) = match rest.split_once('?') {
                Some((before, _)) => (before, true),
                None => (rest, false),
            };
            let auth_end = without_query.find('/').unwrap_or(without_query.len());
            let authority = &without_query[..auth_end];
            let path = &without_query[auth_end..];
            let clean_auth = match authority.rfind('@') {
                Some(at) => format!("****@{}", &authority[at + 1..]),
                None => authority.to_string(),
            };
            if has_query {
                format!("{prefix}{clean_auth}{path}?****")
            } else {
                format!("{prefix}{clean_auth}{path}")
            }
        })
        .into_owned()
}

fn copy_instruction_copies_dot(after_copy: &str) -> bool {
    let mut tokens: Vec<String> = Vec::new();
    let mut rest = after_copy.trim();
    while rest.starts_with("--") {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let flag = &rest[..end];
        if flag.to_ascii_lowercase().starts_with("--from=") {
            return false;
        }
        rest = rest[end..].trim_start();
    }

    if rest.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(rest) {
            tokens = arr;
        }
    } else {
        tokens = rest.split_whitespace().map(str::to_string).collect();
    }

    if tokens.len() < 2 {
        return false;
    }
    tokens[..tokens.len() - 1]
        .iter()
        .any(|src| matches!(src.trim_matches('"').trim_matches('\''), "." | "./"))
}

fn check_copy_build_context(
    file_str: &str,
    line_num: usize,
    after_copy: &str,
    first_line: &str,
    project: &ProjectContext,
    findings: &mut Vec<Finding>,
) {
    if !copy_instruction_copies_dot(after_copy) {
        return;
    }

    let norm_file = file_str.replace('\\', "/");
    let dir_prefix = norm_file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let dockerignore_path = if dir_prefix.is_empty() {
        ".dockerignore".to_string()
    } else {
        format!("{dir_prefix}/.dockerignore")
    };
    let dockerignore = project.read(&dockerignore_path);

    let mut exposed_envs: Vec<String> = Vec::new();
    for rel in project.list_files() {
        let ctx_rel = if dir_prefix.is_empty() {
            rel.as_str()
        } else {
            let Some(stripped) = rel
                .strip_prefix(dir_prefix)
                .and_then(|r| r.strip_prefix('/'))
            else {
                continue;
            };
            stripped
        };
        let Some(name) = Path::new(ctx_rel).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_committed_env(name)
            && !dockerignore
                .as_deref()
                .is_some_and(|ig| dockerignore_excludes(ig, ctx_rel))
        {
            exposed_envs.push(ctx_rel.to_string());
        }
    }

    let exposed_git = dir_prefix.is_empty()
        && project.has_git_dir()
        && !dockerignore
            .as_deref()
            .is_some_and(|ig| dockerignore_excludes(ig, ".git"));

    if !exposed_envs.is_empty() {
        let evidence = first_line.to_string();
        findings.push(Finding {
            id: "DOC-006".to_string(),
            fingerprint: compute_fingerprint("DOC-006", file_str, &evidence),
            category: "docker".to_string(),
            severity: Severity::High,
            title: "Dockerfile COPY . exposes sensitive build context".to_string(),
            description: format!(
                "Build context contains committed env file(s) ({}) not excluded by `{dockerignore_path}`.",
                exposed_envs.join(", ")
            ),
            remediation: format!(
                "Add `.env*` (and `.git`) to `{dockerignore_path}` or copy only explicit build artifacts."
            ),
            evidence,
            location: Location {
                file: file_str.to_string(),
                line: Some(line_num),
                column: None,
            },
        });
    } else if exposed_git {
        let evidence = first_line.to_string();
        findings.push(Finding {
            id: "DOC-006".to_string(),
            fingerprint: compute_fingerprint("DOC-006", file_str, &evidence),
            category: "docker".to_string(),
            severity: Severity::Medium,
            title: "Dockerfile COPY . exposes .git directory".to_string(),
            description: format!(
                "Build context contains `.git` and `{dockerignore_path}` is missing or does not exclude it."
            ),
            remediation: format!(
                "Add `.git` to `{dockerignore_path}` or copy only explicit source directories."
            ),
            evidence,
            location: Location {
                file: file_str.to_string(),
                line: Some(line_num),
                column: None,
            },
        });
    }
}

fn dockerignore_excludes(content: &str, rel_path: &str) -> bool {
    let mut excluded = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, pat) = match line.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, line),
        };
        let norm_pat = pat
            .trim_start_matches("./")
            .trim_start_matches('/')
            .trim_end_matches('/');
        if norm_pat.is_empty() {
            continue;
        }
        if dockerignore_pattern_matches(norm_pat, rel_path) {
            excluded = !negated;
        }
    }
    excluded
}

fn dockerignore_pattern_matches(pattern: &str, rel_path: &str) -> bool {
    if rel_path == pattern
        || rel_path
            .strip_prefix(pattern)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    let globs = vec![pattern.to_string()];
    if matches_any_glob(rel_path, &globs) {
        return true;
    }
    // Check parent prefixes for directory globs (e.g. `secrets` or `*/.git`).
    let mut prefix = String::new();
    for seg in rel_path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if matches_any_glob(&prefix, &globs) {
            return true;
        }
    }
    false
}

fn extract_from_image<'a>(args: &[&'a str]) -> Option<&'a str> {
    args.iter().copied().find(|arg| !arg.starts_with("--"))
}

fn extract_stage_alias<'a>(args: &[&'a str]) -> Option<&'a str> {
    for window in args.windows(2) {
        if window[0].eq_ignore_ascii_case("AS") {
            return Some(window[1]);
        }
    }
    None
}

fn is_unpinned_image(image: &str) -> bool {
    if image.contains("@sha256:") {
        return false;
    }
    let after_slash = image.rsplit('/').next().unwrap_or(image);
    match after_slash.split_once(':') {
        None => true,
        Some((_, tag)) => tag.is_empty() || tag.eq_ignore_ascii_case("latest"),
    }
}

fn is_root_user(user_spec: &str) -> bool {
    let primary = user_spec.split(':').next().unwrap_or(user_spec).trim();
    primary.eq_ignore_ascii_case("root") || primary == "0"
}

fn scan_env_file(file_str: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((key, raw_val)) = stripped.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = raw_val.trim().trim_matches('"').trim_matches('\'').trim();

        if key.is_empty() || val.is_empty() || is_env_placeholder(val) {
            continue;
        }

        let masked = format!("{key}={}", redact_secret(val));
        findings.push(Finding {
            id: "DOC-003".to_string(),
            fingerprint: compute_fingerprint("DOC-003", file_str, &masked),
            category: "docker".to_string(),
            severity: Severity::High,
            title: "Committed .env file with non-empty value".to_string(),
            description: String::from(
                "Environment file contains non-empty runtime values committed to the repo.",
            ),
            remediation: String::from(
                "Add `.env` to `.gitignore`, rotate exposed values, and commit `.env.example`.",
            ),
            evidence: masked,
            location: Location {
                file: file_str.to_string(),
                line: Some(line_num),
                column: None,
            },
        });
    }

    findings
}

fn is_env_placeholder(val: &str) -> bool {
    if val.starts_with('$') || val.contains("${") {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    ENV_PLACEHOLDERS.iter().any(|p| lower.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_vulnerable_dockerfile_rules() {
        let scanner = DockerScanner::new();
        let content = "\
FROM ubuntu:latest
ADD https://example.com/install.sh /tmp/install.sh
CMD [\"/bin/bash\"]
";
        let findings = scanner.scan_file(Path::new("Dockerfile"), content);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"DOC-001"));
        assert!(ids.contains(&"DOC-002"));
        assert!(ids.contains(&"DOC-004"));
    }

    #[test]
    fn clean_multistage_dockerfile_has_no_findings() {
        let scanner = DockerScanner::new();
        let content = "\
FROM rust:1.85-alpine AS builder
WORKDIR /app
COPY . .

FROM alpine:3.21
COPY --from=builder /app/wolfgate /usr/local/bin/wolfgate
USER 10001:10001
ENTRYPOINT [\"wolfgate\"]
";
        let findings = scanner.scan_file(Path::new("Dockerfile.prod"), content);
        assert!(findings.is_empty());
    }

    #[test]
    fn flags_committed_env_with_masked_evidence_and_skips_example() {
        let scanner = DockerScanner::new();
        let env_content = "DB_PASSWORD=super_secret_prod_pass\n# comment\nEMPTY=\n";
        let findings = scanner.scan_file(Path::new(".env"), env_content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "DOC-003");
        assert_eq!(findings[0].evidence, "DB_PASSWORD=supe****ss");
        assert!(!findings[0].evidence.contains("super_secret_prod_pass"));

        let example_findings = scanner.scan_file(Path::new(".env.example"), env_content);
        assert!(example_findings.is_empty());
    }

    #[test]
    fn flags_doc_005_run_pipe_to_shell_with_continuations_exec_form_and_url_redaction() {
        let scanner = DockerScanner::new();
        let dockerfile = concat!(
            "FROM alpine:3.21\n",
            "RUN curl -fsSL \\\n",
            "  https://user:topsecret@example.com/install.sh?token=abc123 \\\n", // wolfgate:ignore AUTH-003
            "  | bash\n",
            "RUN [\"sh\", \"-c\", \"wget -qO- https://example.com/s.sh | sh\"]\n",
            "USER appuser\n",
        );
        let findings = scanner.scan_file(Path::new("Dockerfile"), dockerfile);
        let doc5: Vec<_> = findings.iter().filter(|f| f.id == "DOC-005").collect();
        assert_eq!(doc5.len(), 2);
        assert_eq!(doc5[0].severity, Severity::Medium);
        assert_eq!(doc5[0].location.line, Some(2));
        assert!(!doc5[0].evidence.contains("topsecret"));
        assert!(!doc5[0].evidence.contains("abc123"));
        assert!(doc5[0]
            .evidence
            .contains("****@example.com/install.sh?****"));
        assert_eq!(doc5[1].location.line, Some(5));
    }

    #[test]
    fn flags_doc_006_copy_dot_build_context_with_dockerignore_negation_git_and_subdir() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("wolfgate_doc006_{}_{nanos}", std::process::id()));
        fs::create_dir_all(dir.join(".git")).expect("create .git");
        fs::create_dir_all(dir.join("services/api")).expect("create subdir");

        let df = "FROM alpine:3.21\nCOPY . /app\nCOPY --from=builder . /out\nUSER app\n";
        let secret_val = format!("{}SecretValue999", "env");
        fs::write(dir.join("Dockerfile"), df).expect("write root Dockerfile");
        fs::write(dir.join(".env"), format!("API_KEY={secret_val}\n")).expect("write .env");

        // 1. No .dockerignore + .env -> High, evidence never contains .env contents.
        let s1 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let f1 = s1.scan_file(Path::new("Dockerfile"), df);
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].id, "DOC-006");
        assert_eq!(f1[0].severity, Severity::High);
        assert_eq!(f1[0].evidence, "COPY . /app");
        assert!(!f1[0].evidence.contains(&secret_val));

        // 2. .dockerignore with later negation `!.env` -> still flagged High.
        fs::write(dir.join(".dockerignore"), ".env*\n!.env\n.git\n").expect("write negation");
        let s2 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let f2 = s2.scan_file(Path::new("Dockerfile"), df);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].severity, Severity::High);

        // 3. .dockerignore excludes .env* and .git -> clean.
        fs::write(dir.join(".dockerignore"), "# ignore secrets\n.env*\n.git\n")
            .expect("write clean ignore");
        let s3 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        assert!(s3.scan_file(Path::new("Dockerfile"), df).is_empty());

        // 4. .git-only (remove .env and .dockerignore) -> Medium.
        let _ = fs::remove_file(dir.join(".env"));
        let _ = fs::remove_file(dir.join(".dockerignore"));
        let s4 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let f4 = s4.scan_file(Path::new("Dockerfile"), df);
        assert_eq!(f4.len(), 1);
        assert_eq!(f4[0].id, "DOC-006");
        assert_eq!(f4[0].severity, Severity::Medium);

        // 5. Subdirectory Dockerfile uses adjacent subdir .dockerignore.
        fs::write(dir.join("services/api/Dockerfile"), df).expect("write sub df");
        fs::write(dir.join("services/api/.env"), "TOKEN=abc\n").expect("write sub env");
        let s5 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let f5 = s5.scan_file(Path::new("services/api/Dockerfile"), df);
        assert_eq!(f5.len(), 1);
        assert_eq!(f5[0].severity, Severity::High);

        fs::write(dir.join("services/api/.dockerignore"), ".env*\n")
            .expect("write sub dockerignore");
        let s6 = DockerScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        assert!(s6
            .scan_file(Path::new("services/api/Dockerfile"), df)
            .is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
