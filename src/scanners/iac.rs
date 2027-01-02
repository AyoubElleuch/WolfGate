//! Static Infrastructure-as-Code scanner for Docker Compose, Kubernetes, and Terraform.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use std::path::Path;

const SENSITIVE_INGRESS_PORTS: &[i32] = &[22, 3389, 1433, 3306, 5432, 6379, 27017];
const DANGEROUS_CAPS: &[&str] = &["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "NET_ADMIN"];

/// Scans Docker Compose, Kubernetes YAML manifests, and Terraform `.tf` files for security risks.
pub struct IacScanner {
    privileged_regex: Regex,
    network_mode_host_regex: Regex,
    docker_sock_regex: Regex,
    compose_pid_host_regex: Regex,
    compose_ipc_host_regex: Regex,
    run_as_root_regex: Regex,
    host_network_regex: Regex,
    host_pid_regex: Regex,
    host_ipc_regex: Regex,
    allow_priv_esc_regex: Regex,
    rbac_inline_wildcard_regex: Regex,
    rbac_list_key_regex: Regex,
    tf_public_acl_regex: Regex,
    tf_unencrypted_storage_regex: Regex,
    tf_ingress_block_regex: Regex,
    tf_sg_rule_block_regex: Regex,
    tf_rule_type_regex: Regex,
    tf_port_regex: Regex,
    tf_open_cidr_regex: Regex,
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
            compose_pid_host_regex: Regex::new(r#"(?i)^\s*pid\s*:\s*["']?host["']?\s*$"#)
                .expect("compose pid host regex must be valid"),
            compose_ipc_host_regex: Regex::new(r#"(?i)^\s*ipc\s*:\s*["']?host["']?\s*$"#)
                .expect("compose ipc host regex must be valid"),
            run_as_root_regex: Regex::new(r"^\s*runAsUser\s*:\s*0\s*$")
                .expect("runAsUser regex must be valid"),
            host_network_regex: Regex::new(r#"(?i)^\s*hostNetwork\s*:\s*["']?true["']?\s*$"#)
                .expect("hostNetwork regex must be valid"),
            host_pid_regex: Regex::new(r#"(?i)^\s*hostPID\s*:\s*["']?true["']?\s*$"#)
                .expect("hostPID regex must be valid"),
            host_ipc_regex: Regex::new(r#"(?i)^\s*hostIPC\s*:\s*["']?true["']?\s*$"#)
                .expect("hostIPC regex must be valid"),
            allow_priv_esc_regex: Regex::new(
                r#"(?i)^\s*allowPrivilegeEscalation\s*:\s*["']?true["']?\s*$"#,
            )
            .expect("allowPrivilegeEscalation regex must be valid"),
            rbac_inline_wildcard_regex: Regex::new(
                r#"(?i)^\s*(?:-\s+)?(?:apiGroups|resources|verbs)\s*:\s*\[(?:[^\]]*,)?\s*["']?\*["']?\s*(?:,[^\]]*)?\]"#,
            )
            .expect("rbac inline wildcard regex must be valid"),
            rbac_list_key_regex: Regex::new(
                r"(?i)^\s*(?:-\s+)?(?:apiGroups|resources|verbs)\s*:\s*$",
            )
            .expect("rbac list key regex must be valid"),
            tf_public_acl_regex: Regex::new(
                r#"(?i)^\s*acl\s*=\s*"(?:public-read|public-read-write|authenticated-read)""#,
            )
            .expect("tf public acl regex must be valid"),
            tf_unencrypted_storage_regex: Regex::new(r"(?i)^\s*storage_encrypted\s*=\s*false\b")
                .expect("tf storage_encrypted regex must be valid"),
            tf_ingress_block_regex: Regex::new(r"^\s*ingress\s*\{")
                .expect("tf ingress block regex must be valid"),
            tf_sg_rule_block_regex: Regex::new(
                r#"^\s*resource\s+"aws_security_group_rule"\s+"[^"]+"\s*\{"#,
            )
            .expect("tf sg rule block regex must be valid"),
            tf_rule_type_regex: Regex::new(r#"(?i)^\s*type\s*=\s*"(ingress|egress)""#)
                .expect("tf rule type regex must be valid"),
            tf_port_regex: Regex::new(r"^\s*(from_port|to_port)\s*=\s*(-?\d+)\b")
                .expect("tf port regex must be valid"),
            tf_open_cidr_regex: Regex::new(r#""(?:0\.0\.0\.0/0|::/0)""#)
                .expect("tf open cidr regex must be valid"),
        }
    }

    fn scan_compose(&self, file_str: &str, content: &str) -> Vec<Finding> {
        enum ComposeList {
            CapAdd(usize),
            SecurityOpt(usize),
        }

        let mut findings = Vec::new();
        let mut active_list: Option<ComposeList> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line = strip_yaml_comment(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            let line_num = idx + 1;

            if let Some(ref list_state) = active_list {
                let key_indent = match *list_state {
                    ComposeList::CapAdd(i) | ComposeList::SecurityOpt(i) => i,
                };
                if indent < key_indent || (indent == key_indent && !trimmed.starts_with('-')) {
                    active_list = None;
                } else if let Some(item) = trimmed.strip_prefix('-') {
                    let val = item.trim();
                    match list_state {
                        ComposeList::CapAdd(_) if is_dangerous_cap(val) => {
                            findings.push(make_finding(
                                "IAC-005",
                                file_str,
                                line_num,
                                "Dangerous Linux capability added in Compose service",
                                "Granting high-privilege capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`) weakens container isolation.",
                                "Drop unused capabilities with `cap_drop: [ALL]` and add only minimal capabilities.",
                                trimmed,
                            ));
                            continue;
                        }
                        ComposeList::SecurityOpt(_) if is_unconfined_security_opt(val) => {
                            findings.push(make_finding(
                                "IAC-005",
                                file_str,
                                line_num,
                                "Unconfined seccomp/AppArmor profile in Compose service",
                                "Setting `seccomp:unconfined` or `apparmor:unconfined` disables kernel sandboxing for the container.",
                                "Use the default seccomp/AppArmor profile or a restrictive custom profile.",
                                trimmed,
                            ));
                            continue;
                        }
                        _ => continue,
                    }
                }
            }

            if let Some((key, val)) = split_yaml_key_val(trimmed) {
                if key.eq_ignore_ascii_case("cap_add") {
                    if val.is_empty() {
                        active_list = Some(ComposeList::CapAdd(indent));
                    } else if let Some(items) = extract_inline_yaml_list(val) {
                        if items.into_iter().any(is_dangerous_cap) {
                            findings.push(make_finding(
                                "IAC-005",
                                file_str,
                                line_num,
                                "Dangerous Linux capability added in Compose service",
                                "Granting high-privilege capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`) weakens container isolation.",
                                "Drop unused capabilities with `cap_drop: [ALL]` and add only minimal capabilities.",
                                trimmed,
                            ));
                        }
                    }
                    continue;
                }
                if key.eq_ignore_ascii_case("security_opt") {
                    if val.is_empty() {
                        active_list = Some(ComposeList::SecurityOpt(indent));
                    } else if let Some(items) = extract_inline_yaml_list(val) {
                        if items.into_iter().any(is_unconfined_security_opt) {
                            findings.push(make_finding(
                                "IAC-005",
                                file_str,
                                line_num,
                                "Unconfined seccomp/AppArmor profile in Compose service",
                                "Setting `seccomp:unconfined` or `apparmor:unconfined` disables kernel sandboxing for the container.",
                                "Use the default seccomp/AppArmor profile or a restrictive custom profile.",
                                trimmed,
                            ));
                        }
                    }
                    continue;
                }
            }

            let detail = if self.privileged_regex.is_match(line) {
                Some((
                    "IAC-001",
                    "Privileged Docker Compose service",
                    "Running a container with `privileged: true` grants full host device access.",
                    "Remove `privileged: true` and grant only required Linux capabilities.",
                ))
            } else if self.network_mode_host_regex.is_match(line) {
                Some((
                    "IAC-001",
                    "Host network mode in Docker Compose",
                    "`network_mode: host` shares the host network stack and bypasses container network isolation.",
                    "Use a dedicated bridge network and publish only required ports.",
                ))
            } else if self.docker_sock_regex.is_match(line) {
                Some((
                    "IAC-001",
                    "Docker socket mounted in Compose service",
                    "Mounting `docker.sock` gives the container root-equivalent control over the Docker host.",
                    "Remove the `docker.sock` mount or isolate behind a restricted proxy.",
                ))
            } else if self.compose_pid_host_regex.is_match(line) {
                Some((
                    "IAC-005",
                    "Host PID namespace shared in Compose service",
                    "`pid: host` exposes host processes to the container.",
                    "Remove `pid: host` to keep the container in an isolated PID namespace.",
                ))
            } else if self.compose_ipc_host_regex.is_match(line) {
                Some((
                    "IAC-005",
                    "Host IPC namespace shared in Compose service",
                    "`ipc: host` shares host inter-process communication memory with the container.",
                    "Remove `ipc: host` to isolate container shared memory from the host.",
                ))
            } else {
                None
            };

            if let Some((rule_id, title, description, remediation)) = detail {
                findings.push(make_finding(
                    rule_id,
                    file_str,
                    line_num,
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
        let mut k8s_caps_indent: Option<usize> = None;
        let mut k8s_caps_add_indent: Option<usize> = None;

        for (rel_idx, raw_line) in doc_lines.iter().enumerate() {
            let line = strip_yaml_comment(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            let line_num = line_offset + rel_idx + 1;

            if let Some(caps_indent) = k8s_caps_indent {
                if indent <= caps_indent {
                    k8s_caps_indent = None;
                    k8s_caps_add_indent = None;
                }
            }
            if let Some(add_indent) = k8s_caps_add_indent {
                if indent < add_indent || (indent == add_indent && !trimmed.starts_with('-')) {
                    k8s_caps_add_indent = None;
                } else if let Some(item) = trimmed.strip_prefix('-') {
                    if is_dangerous_cap(item.trim()) {
                        findings.push(make_finding(
                            "IAC-006",
                            file_str,
                            line_num,
                            "Dangerous Kubernetes Linux capability added",
                            "Adding high-privilege capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`) weakens pod isolation.",
                            "Drop all capabilities and add only minimal required capabilities.",
                            trimmed,
                        ));
                    }
                    continue;
                }
            }

            if let Some((key, val)) = split_yaml_key_val(trimmed) {
                if key.eq_ignore_ascii_case("capabilities") && val.is_empty() {
                    k8s_caps_indent = Some(indent);
                    k8s_caps_add_indent = None;
                    continue;
                }
                if k8s_caps_indent.is_some() && key.eq_ignore_ascii_case("add") {
                    if val.is_empty() {
                        k8s_caps_add_indent = Some(indent);
                    } else if let Some(items) = extract_inline_yaml_list(val) {
                        if items.into_iter().any(is_dangerous_cap) {
                            findings.push(make_finding(
                                "IAC-006",
                                file_str,
                                line_num,
                                "Dangerous Kubernetes Linux capability added",
                                "Adding high-privilege capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`) weakens pod isolation.",
                                "Drop all capabilities and add only minimal required capabilities.",
                                trimmed,
                            ));
                        }
                    }
                    continue;
                }
            }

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
                    "IAC-002",
                    "Privileged Kubernetes container",
                    "`privileged: true` grants the container full host capabilities and device access.",
                    "Set `privileged: false` and drop unneeded Linux capabilities.",
                ))
            } else if self.run_as_root_regex.is_match(line) {
                Some((
                    "IAC-002",
                    "Kubernetes container runs as root (UID 0)",
                    "`runAsUser: 0` runs the container process as root.",
                    "Set `runAsNonRoot: true` and a non-zero `runAsUser`.",
                ))
            } else if self.host_network_regex.is_match(line) {
                Some((
                    "IAC-002",
                    "Kubernetes pod uses hostNetwork",
                    "`hostNetwork: true` exposes host network interfaces and bypasses NetworkPolicies.",
                    "Set `hostNetwork: false` unless host-level networking is strictly required.",
                ))
            } else if self.host_pid_regex.is_match(line) {
                Some((
                    "IAC-002",
                    "Kubernetes pod uses hostPID",
                    "`hostPID: true` shares the host process namespace with the container.",
                    "Set `hostPID: false` to isolate container processes from the host.",
                ))
            } else if self.allow_priv_esc_regex.is_match(line) {
                Some((
                    "IAC-006",
                    "Kubernetes container allows privilege escalation",
                    "`allowPrivilegeEscalation: true` permits a process to gain more privileges than its parent.",
                    "Set `allowPrivilegeEscalation: false` in `securityContext`.",
                ))
            } else if self.host_ipc_regex.is_match(line) {
                Some((
                    "IAC-006",
                    "Kubernetes pod uses hostIPC",
                    "`hostIPC: true` shares the host IPC namespace and shared memory with the container.",
                    "Set `hostIPC: false` to isolate pod IPC from the host.",
                ))
            } else if is_rbac_role && self.rbac_inline_wildcard_regex.is_match(line) {
                Some((
                    "IAC-002",
                    "Wildcard Kubernetes RBAC permission",
                    "Granting `*` in RBAC `apiGroups`, `resources`, or `verbs` allows broad cluster or namespace takeover.",
                    "Replace `*` with explicit least-privilege API groups, resources, and verbs.",
                ))
            } else {
                None
            };

            if let Some((rule_id, title, description, remediation)) = detail {
                findings.push(make_finding(
                    rule_id,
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

    fn scan_terraform(&self, file_str: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut in_block_comment = false;
        let mut brace_depth: usize = 0;
        let mut active_block: Option<TfIngressBlock> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_num = idx + 1;
            let cleaned = strip_hcl_comments(raw_line, &mut in_block_comment);
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                continue;
            }

            if self.tf_public_acl_regex.is_match(&cleaned) {
                findings.push(make_finding(
                    "IAC-003",
                    file_str,
                    line_num,
                    "Public S3 bucket ACL in Terraform",
                    "Setting a public S3 ACL exposes bucket contents to the internet or all AWS accounts.",
                    "Use `acl = \"private\"` and enable `aws_s3_bucket_public_access_block`.",
                    trimmed,
                ));
            } else if self.tf_unencrypted_storage_regex.is_match(&cleaned) {
                findings.push(make_finding(
                    "IAC-003",
                    file_str,
                    line_num,
                    "Unencrypted Terraform storage resource",
                    "`storage_encrypted = false` leaves database or volume data unencrypted at rest.",
                    "Set `storage_encrypted = true` and configure a KMS key if required.",
                    trimmed,
                ));
            }

            let depth_before = brace_depth;
            if active_block.is_none() {
                if self.tf_ingress_block_regex.is_match(&cleaned) {
                    active_block = Some(TfIngressBlock::new(false, depth_before));
                } else if self.tf_sg_rule_block_regex.is_match(&cleaned) {
                    active_block = Some(TfIngressBlock::new(true, depth_before));
                }
            }

            if let Some(block) = active_block.as_mut() {
                if let Some(caps) = self.tf_rule_type_regex.captures(&cleaned) {
                    if let Some(rule_type) = caps.get(1) {
                        block.rule_type = Some(rule_type.as_str().to_ascii_lowercase());
                    }
                }
                if let Some(caps) = self.tf_port_regex.captures(&cleaned) {
                    if let (Some(field), Some(val)) = (caps.get(1), caps.get(2)) {
                        if let Ok(port) = val.as_str().parse::<i32>() {
                            if field.as_str() == "from_port" {
                                block.from_port = Some(port);
                            } else {
                                block.to_port = Some(port);
                            }
                        }
                    }
                }
                if block.open_cidr_line.is_none() && self.tf_open_cidr_regex.is_match(&cleaned) {
                    block.open_cidr_line = Some((line_num, trimmed.to_string()));
                }
            }

            let (opens, closes) = count_hcl_braces(&cleaned);
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

            if active_block
                .as_ref()
                .is_some_and(|block| brace_depth <= block.start_depth)
            {
                if let Some(block) = active_block.take() {
                    if block.is_open_sensitive_ingress() {
                        if let Some((cidr_line, evidence)) = block.open_cidr_line {
                            findings.push(make_finding(
                                "IAC-004",
                                file_str,
                                cidr_line,
                                "Open 0.0.0.0/0 ingress on sensitive port in Terraform",
                                "Allowing unrestricted internet ingress on SSH, RDP, or database ports exposes administrative services.",
                                "Restrict `cidr_blocks` to trusted office/VPN CIDRs or private security groups.",
                                &evidence,
                            ));
                        }
                    }
                }
            }
        }

        findings
    }
}

struct TfIngressBlock {
    is_standalone_rule: bool,
    start_depth: usize,
    rule_type: Option<String>,
    from_port: Option<i32>,
    to_port: Option<i32>,
    open_cidr_line: Option<(usize, String)>,
}

impl TfIngressBlock {
    fn new(is_standalone_rule: bool, start_depth: usize) -> Self {
        Self {
            is_standalone_rule,
            start_depth,
            rule_type: None,
            from_port: None,
            to_port: None,
            open_cidr_line: None,
        }
    }

    fn is_open_sensitive_ingress(&self) -> bool {
        let is_ingress = !self.is_standalone_rule
            || self
                .rule_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("ingress"));
        is_ingress
            && self.open_cidr_line.is_some()
            && ports_expose_sensitive_service(self.from_port, self.to_port)
    }
}

fn ports_expose_sensitive_service(from_port: Option<i32>, to_port: Option<i32>) -> bool {
    if (from_port.is_none() && to_port.is_none()) || (from_port == Some(0) && to_port == Some(0)) {
        return true;
    }
    let (Some(start), Some(end)) = (from_port.or(to_port), to_port.or(from_port)) else {
        return false;
    };
    if start > end {
        return false;
    }
    SENSITIVE_INGRESS_PORTS
        .iter()
        .any(|&port| port >= start && port <= end)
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
        match ext.to_ascii_lowercase().as_str() {
            "yml" | "yaml" => {
                if is_compose_file(path) {
                    self.scan_compose(&file_str, content)
                } else {
                    self.scan_kubernetes(&file_str, content)
                }
            }
            "tf" => self.scan_terraform(&file_str, content),
            _ => Vec::new(),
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
    let mut escaped = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = quote {
            if q == '"' {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            } else if ch == q {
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

fn strip_hcl_comments(line: &str, in_block_comment: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut in_string = false;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if *in_block_comment {
            if ch == '*' && chars.get(i + 1) == Some(&'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            out.push(ch);
            i += 1;
            if ch == '\\' {
                if let Some(&next) = chars.get(i) {
                    out.push(next);
                    i += 1;
                }
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if ch == '#' || (ch == '/' && chars.get(i + 1) == Some(&'/')) {
            break;
        }
        if ch == '"' {
            in_string = true;
        }
        out.push(ch);
        i += 1;
    }

    out
}

fn count_hcl_braces(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for ch in line.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => opens += 1,
            '}' => closes += 1,
            _ => {}
        }
    }

    (opens, closes)
}

fn split_yaml_key_val(trimmed: &str) -> Option<(&str, &str)> {
    let cleaned = trimmed
        .strip_prefix('-')
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let (key, val) = cleaned.split_once(':')?;
    let key = key.trim();
    if key.is_empty() || key.contains(' ') {
        return None;
    }
    Some((key, val.trim()))
}

fn extract_inline_yaml_list(val: &str) -> Option<Vec<&str>> {
    let inner = val.strip_prefix('[')?.strip_suffix(']')?;
    Some(
        inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

fn is_dangerous_cap(raw: &str) -> bool {
    let cleaned = raw
        .trim()
        .trim_matches(['"', '\''])
        .trim()
        .to_ascii_uppercase();
    let without_cap = cleaned.strip_prefix("CAP_").unwrap_or(&cleaned);
    DANGEROUS_CAPS.contains(&without_cap)
}

fn is_unconfined_security_opt(raw: &str) -> bool {
    let cleaned = raw
        .trim()
        .trim_matches(['"', '\''])
        .trim()
        .to_ascii_lowercase();
    matches!(
        cleaned.as_str(),
        "seccomp:unconfined" | "seccomp=unconfined" | "apparmor:unconfined" | "apparmor=unconfined"
    )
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

    #[test]
    fn flags_terraform_storage_and_sensitive_ingress_while_ignoring_egress_and_web_ports() {
        let scanner = IacScanner::new();
        let tf = r#"
resource "aws_s3_bucket_acl" "public" {
  bucket = "demo"
  acl    = "public-read"
}

resource "aws_db_instance" "main" {
  engine            = "postgres"
  storage_encrypted = false
}

resource "aws_security_group" "web_and_admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 80
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "db_open" {
  type        = "ingress"
  from_port   = 5432
  to_port     = 5432
  protocol    = "tcp"
  cidr_blocks = [
    "0.0.0.0/0",
  ]
}

resource "aws_security_group_rule" "db_egress" {
  type        = "egress"
  from_port   = 5432
  to_port     = 5432
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "all_ports_open" {
  type        = "ingress"
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}

# storage_encrypted = false
/* acl = "public-read-write" */
"#;
        let findings = scanner.scan_file(Path::new("infra/main.tf"), tf);
        let iac3: Vec<_> = findings.iter().filter(|f| f.id == "IAC-003").collect();
        let iac4: Vec<_> = findings.iter().filter(|f| f.id == "IAC-004").collect();
        assert_eq!(iac3.len(), 2);
        assert_eq!(iac4.len(), 3);
        assert_eq!(iac3[0].location.line, Some(4));
        assert_eq!(iac3[1].location.line, Some(9));
        assert_eq!(iac4[0].location.line, Some(17));
        assert_eq!(iac4[1].location.line, Some(41));
        assert_eq!(iac4[2].location.line, Some(55));
        assert_eq!(
            strip_yaml_comment(r#"key: "escaped \" # not comment" # real comment"#).trim_end(),
            r#"key: "escaped \" # not comment""#
        );
    }

    #[test]
    fn flags_iac_005_compose_and_iac_006_k8s_hardening_and_skips_clean_cases() {
        let scanner = IacScanner::new();

        let compose_vuln = "\
services:
  app:
    cap_add: [SYS_ADMIN]
    security_opt:
      - seccomp:unconfined
    pid: host
    ipc: host
  worker:
    cap_add:
      - NET_ADMIN
    # pid: host
    security_opt: [apparmor:unconfined]
";
        let compose_findings = scanner.scan_file(Path::new("docker-compose.yml"), compose_vuln);
        assert!(compose_findings.iter().all(|f| f.id == "IAC-005"));
        let compose_lines: Vec<Option<usize>> =
            compose_findings.iter().map(|f| f.location.line).collect();
        assert_eq!(
            compose_lines,
            vec![Some(3), Some(5), Some(6), Some(7), Some(10), Some(12)]
        );

        let compose_clean = "\
services:
  app:
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt:
      - no-new-privileges:true
";
        assert!(scanner
            .scan_file(Path::new("docker-compose.yml"), compose_clean)
            .is_empty());

        let k8s_vuln = "\
apiVersion: v1
kind: Pod
spec:
  hostIPC: true
  hostPID: true
  containers:
    - name: app
      securityContext:
        allowPrivilegeEscalation: true
        capabilities:
          drop: [ALL]
          add:
            - SYS_PTRACE
            - NET_BIND_SERVICE
    - name: sidecar
      securityContext:
        capabilities:
          add: [ALL]
";
        let k8s_findings = scanner.scan_file(Path::new("k8s/pod.yaml"), k8s_vuln);
        let iac6: Vec<Option<usize>> = k8s_findings
            .iter()
            .filter(|f| f.id == "IAC-006")
            .map(|f| f.location.line)
            .collect();
        let iac2: Vec<Option<usize>> = k8s_findings
            .iter()
            .filter(|f| f.id == "IAC-002")
            .map(|f| f.location.line)
            .collect();
        assert_eq!(iac6, vec![Some(4), Some(9), Some(13), Some(18)]);
        assert_eq!(iac2, vec![Some(5)]);

        let k8s_clean = "\
apiVersion: v1
kind: Pod
spec:
  hostIPC: false
  containers:
    - name: app
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
";
        assert!(scanner
            .scan_file(Path::new("k8s/clean.yaml"), k8s_clean)
            .is_empty());
    }
}
