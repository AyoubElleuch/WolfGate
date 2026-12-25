//! Static Infrastructure-as-Code scanner for Docker Compose and Kubernetes manifests.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use std::path::Path;

/// Scans Docker Compose and Kubernetes YAML manifests for risky runtime and RBAC settings.
pub struct IacScanner {
    privileged_regex: Regex,
    network_mode_host_regex: Regex,
    docker_sock_regex: Regex,
    run_as_root_regex: Regex,
    host_network_regex: Regex,
    host_pid_regex: Regex,
    rbac_inline_wildcard_regex: Regex,
    rbac_list_key_regex: Regex,
}

impl Default for IacScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl IacScanner {
    /// Creates an IaC scanner with compiled Docker Compose and Kubernetes checks.
    pub fn new() -> Self {
        Self {
            privileged_regex: Regex::new(r#"(?i)^\s*privileged\s*:\s*["']?true["']?\s*$"#)
                .expect("privileged regex must be valid"),
            network_mode_host_regex: Regex::new(r#"(?i)^\s*network_mode\s*:\s*["']?host["']?\s*$"#)
                .expect("network_mode regex must be valid"),
            docker_sock_regex: Regex::new(r"(?i)docker\.sock\b")
                .expect("docker.sock regex must be valid"),
            run_as_root_regex: Regex::new(r"^\s*runAsUser\s*:\s*0\s*$")
                .expect("runAsUser regex must be valid"),
            host_network_regex: Regex::new(r#"(?i)^\s*hostNetwork\s*:\s*["']?true["']?\s*$"#)
                .expect("hostNetwork regex must be valid"),
            host_pid_regex: Regex::new(r#"(?i)^\s*hostPID\s*:\s*["']?true["']?\s*$"#)
                .expect("hostPID regex must be valid"),
            rbac_inline_wildcard_regex: Regex::new(
                r#"(?i)^\s*(?:-\s+)?(?:apiGroups|resources|verbs)\s*:\s*\[(?:[^\]]*,)?\s*["']?\*["']?\s*(?:,[^\]]*)?\]"#,
            )
            .expect("rbac inline wildcard regex must be valid"),
            rbac_list_key_regex: Regex::new(
                r"(?i)^\s*(?:-\s+)?(?:apiGroups|resources|verbs)\s*:\s*$",
            )
            .expect("rbac list key regex must be valid"),
        }
    }

    fn scan_compose(&self, file_str: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = strip_yaml_comment(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let detail = if self.privileged_regex.is_match(line) {
                Some((
                    "Privileged Docker Compose service",
                    "Running a container with `privileged: true` grants full host device access.",
                    "Remove `privileged: true` and grant only required Linux capabilities.",
                ))
            } else if self.network_mode_host_regex.is_match(line) {
                Some((
                    "Host network mode in Docker Compose",
                    "`network_mode: host` shares the host network stack and bypasses container network isolation.",
                    "Use a dedicated bridge network and publish only required ports.",
                ))
            } else if self.docker_sock_regex.is_match(line) {
                Some((
                    "Docker socket mounted in Compose service",
                    "Mounting `docker.sock` gives the container root-equivalent control over the Docker host.",
                    "Remove the `docker.sock` mount or isolate behind a restricted proxy.",
                ))
            } else {
                None
            };

            if let Some((title, description, remediation)) = detail {
                findings.push(make_finding(
                    "IAC-001",
                    file_str,
                    idx + 1,
                    title,
                    description,
                    remediation,
                    trimmed,
                ));
            }
        }
        findings
    }

    fn scan_kubernetes(&self, file_str: &str, content: &str) -> Vec<Finding> {
        let lines: Vec<&str> = content.lines().collect();
        let mut findings = Vec::new();
        let mut doc_start = 0usize;

        for idx in 0..=lines.len() {
            let is_boundary = idx == lines.len() || lines[idx].trim() == "---";
            if !is_boundary {
                continue;
            }
            if doc_start < idx {
                self.scan_k8s_document(file_str, &lines[doc_start..idx], doc_start, &mut findings);
            }
            doc_start = idx + 1;
        }

        findings
    }

    fn scan_k8s_document(
        &self,
        file_str: &str,
        doc_lines: &[&str],
        line_offset: usize,
        findings: &mut Vec<Finding>,
    ) {
        let mut has_api_version = false;
        let mut kind: Option<String> = None;

        for raw_line in doc_lines {
            let line = strip_yaml_comment(raw_line);
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if let Some(val) = line.strip_prefix("apiVersion:") {
                if !val.trim().is_empty() {
                    has_api_version = true;
                }
            } else if let Some(val) = line.strip_prefix("kind:") {
                let k = val.trim().trim_matches(['"', '\'']);
                if !k.is_empty() {
                    kind = Some(k.to_string());
                }
            }
        }

        let Some(kind_name) = kind else {
            return;
        };
        if !has_api_version {
            return;
        }

        let is_rbac_role =
            kind_name.eq_ignore_ascii_case("Role") || kind_name.eq_ignore_ascii_case("ClusterRole");
        let mut rbac_list_indent: Option<usize> = None;

        for (rel_idx, raw_line) in doc_lines.iter().enumerate() {
            let line = strip_yaml_comment(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            let line_num = line_offset + rel_idx + 1;

            if let Some(key_indent) = rbac_list_indent {
                if indent < key_indent || (indent == key_indent && !trimmed.starts_with('-')) {
                    rbac_list_indent = None;
                } else if is_rbac_role && is_yaml_wildcard_item(trimmed) {
                    findings.push(make_finding(
                        "IAC-002",
                        file_str,
                        line_num,
                        "Wildcard Kubernetes RBAC permission",
                        "Granting `*` in RBAC `apiGroups`, `resources`, or `verbs` allows broad cluster or namespace takeover.",
                        "Replace `*` with explicit least-privilege API groups, resources, and verbs.",
                        trimmed,
                    ));
                    continue;
                }
            }

            if is_rbac_role && self.rbac_list_key_regex.is_match(line) {
                let key_indent = line
                    .find(|c: char| !c.is_whitespace() && c != '-')
                    .unwrap_or(indent);
                rbac_list_indent = Some(key_indent);
                continue;
            }

            let detail = if self.privileged_regex.is_match(line) {
                Some((
                    "Privileged Kubernetes container",
                    "`privileged: true` grants the container full host capabilities and device access.",
                    "Set `privileged: false` and drop unneeded Linux capabilities.",
                ))
            } else if self.run_as_root_regex.is_match(line) {
                Some((
                    "Kubernetes container runs as root (UID 0)",
                    "`runAsUser: 0` runs the container process as root.",
                    "Set `runAsNonRoot: true` and a non-zero `runAsUser`.",
                ))
            } else if self.host_network_regex.is_match(line) {
                Some((
                    "Kubernetes pod uses hostNetwork",
                    "`hostNetwork: true` exposes host network interfaces and bypasses NetworkPolicies.",
                    "Set `hostNetwork: false` unless host-level networking is strictly required.",
                ))
            } else if self.host_pid_regex.is_match(line) {
                Some((
                    "Kubernetes pod uses hostPID",
                    "`hostPID: true` shares the host process namespace with the container.",
                    "Set `hostPID: false` to isolate container processes from the host.",
                ))
            } else if is_rbac_role && self.rbac_inline_wildcard_regex.is_match(line) {
                Some((
                    "Wildcard Kubernetes RBAC permission",
                    "Granting `*` in RBAC `apiGroups`, `resources`, or `verbs` allows broad cluster or namespace takeover.",
                    "Replace `*` with explicit least-privilege API groups, resources, and verbs.",
                ))
            } else {
                None
            };

            if let Some((title, description, remediation)) = detail {
                findings.push(make_finding(
                    "IAC-002",
                    file_str,
                    line_num,
                    title,
                    description,
                    remediation,
                    trimmed,
                ));
            }
        }
    }
}

impl Scanner for IacScanner {
    fn name(&self) -> &'static str {
        "iac"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let file_str = path.to_string_lossy().replace('\\', "/");
        if is_skipped_path(&file_str) {
            return Vec::new();
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return Vec::new();
        };
        if !matches!(ext.to_ascii_lowercase().as_str(), "yml" | "yaml") {
            return Vec::new();
        }

        if is_compose_file(path) {
            self.scan_compose(&file_str, content)
        } else {
            self.scan_kubernetes(&file_str, content)
        }
    }
}

fn make_finding(
    id: &str,
    file_str: &str,
    line: usize,
    title: &str,
    description: &str,
    remediation: &str,
    evidence: &str,
) -> Finding {
    let fingerprint = compute_fingerprint(id, file_str, evidence);
    Finding {
        id: id.to_string(),
        fingerprint,
        category: "iac".to_string(),
        severity: Severity::High,
        title: title.to_string(),
        description: description.to_string(),
        remediation: remediation.to_string(),
        evidence: evidence.to_string(),
        location: Location {
            file: file_str.to_string(),
            line: Some(line),
            column: None,
        },
    }
}

fn is_skipped_path(normalized_path: &str) -> bool {
    normalized_path.starts_with("rules/")
        || normalized_path.contains("/rules/")
        || normalized_path.starts_with(".github/workflows/")
        || normalized_path.contains("/.github/workflows/")
}

fn is_compose_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("docker-compose") || lower.starts_with("compose"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

fn is_yaml_wildcard_item(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix('-') else {
        return false;
    };
    let item = rest.trim().trim_matches(['"', '\'']);
    item == "*"
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            prev_space = false;
            continue;
        }
        if ch == '#' && prev_space {
            return &line[..idx];
        }
        prev_space = ch.is_whitespace();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_docker_compose_runtime_risks_and_skips_clean_compose() {
        let scanner = IacScanner::new();
        let vuln_compose = "\
services:
  app:
    image: nginx:1.25
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
  # privileged: true
";
        let findings = scanner.scan_file(Path::new("docker-compose.yml"), vuln_compose);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.id == "IAC-001"));
        assert_eq!(findings[0].location.line, Some(4));
        assert_eq!(findings[1].location.line, Some(5));
        assert_eq!(findings[2].location.line, Some(7));

        let clean_compose = "\
services:
  app:
    image: nginx:1.25
    privileged: false
    network_mode: bridge
";
        assert!(scanner
            .scan_file(Path::new("compose.yaml"), clean_compose)
            .is_empty());
    }

    #[test]
    fn flags_kubernetes_runtime_and_rbac_wildcards_and_skips_safe_manifests() {
        let scanner = IacScanner::new();
        let manifests = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      containers:
        - name: app
          securityContext:
            privileged: true
            runAsUser: 0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: [\"\"]
    resources:
      - \"*\"
    verbs: [\"get\", \"*\"]
  - apiGroups: [\"*\"]
    resources: [\"pods\"]
    verbs: [\"get\"]
  - apiGroups:
      - \"*\"
    resources: [\"pods/*\"]
    verbs: [\"list\"]
---
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
spec:
  hostNetwork: false
  containers:
    - name: app
      securityContext:
        privileged: false
        runAsUser: 1000
";
        let findings = scanner.scan_file(Path::new("k8s/deploy.yaml"), manifests);
        assert_eq!(findings.len(), 8);
        assert!(findings.iter().all(|f| f.id == "IAC-002"));
        let lines: Vec<Option<usize>> = findings.iter().map(|f| f.location.line).collect();
        assert_eq!(
            lines,
            vec![
                Some(8),
                Some(9),
                Some(13),
                Some(14),
                Some(23),
                Some(24),
                Some(25),
                Some(29),
            ]
        );

        let non_k8s_yaml = "privileged: true\nrunAsUser: 0\n";
        assert!(scanner
            .scan_file(Path::new("config/settings.yml"), non_k8s_yaml)
            .is_empty());
    }
}
