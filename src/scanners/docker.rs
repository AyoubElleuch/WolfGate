//! Dockerfile and `.env` misconfiguration scanner.

use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::project::ProjectContext;
use crate::scanners::Scanner;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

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
            scan_dockerfile(&file_str, content)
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

fn scan_dockerfile(file_str: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stages: HashSet<String> = HashSet::new();
    let mut last_from_line: Option<(usize, String)> = None;
    let mut last_user: Option<(usize, String)> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();

        if keyword.eq_ignore_ascii_case("FROM") {
            last_from_line = Some((line_num, trimmed.to_string()));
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
                        fingerprint: compute_fingerprint("DOC-002", file_str, trimmed),
                        category: "docker".to_string(),
                        severity: Severity::Medium,
                        title: "Unpinned base image tag".to_string(),
                        description: String::from(
                            "Base image uses `:latest` or omits an explicit version/digest.",
                        ),
                        remediation: String::from(
                            "Pin the base image to an explicit version tag or SHA-256 digest.",
                        ),
                        evidence: trimmed.to_string(),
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
                    fingerprint: compute_fingerprint("DOC-004", file_str, trimmed),
                    category: "docker".to_string(),
                    severity: Severity::Medium,
                    title: "Dockerfile ADD fetches remote URL".to_string(),
                    description: String::from(
                        "Using `ADD` with a remote URL skips checksum verification.",
                    ),
                    remediation: String::from(
                        "Download with `curl`/`wget`, verify its SHA-256 hash, or use `COPY`.",
                    ),
                    evidence: trimmed.to_string(),
                    location: Location {
                        file: file_str.to_string(),
                        line: Some(line_num),
                        column: None,
                    },
                });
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
}
