//! Secret scanner using regex patterns, Shannon entropy, and mandatory masking.

use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const BUILTIN_RULES_YAML: &str = include_str!("../../rules/secrets.yml");
const MIN_ENTROPY_LEN: usize = 20;
const MAX_UNQUOTED_SECRET_LEN: usize = 512;
const MIN_SHANNON_ENTROPY: f64 = 3.8;

const UNQUOTED_CONFIG_EXTENSIONS: &[&str] =
    &["yml", "yaml", "toml", "ini", "conf", "properties", "cfg"];
const ENV_TEMPLATE_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist"];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "example",
    "changeme",
    "placeholder",
    "your_",
    "dummy",
    "replace_me",
    "redacted",
    "xxxx",
    "****",
];

#[derive(Debug, Deserialize)]
struct RawSecretRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    pattern: String,
}

struct CompiledSecretRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    regex: Regex,
}

/// Scans source files for known secret prefixes, private keys, and high-entropy assignments.
pub struct SecretScanner {
    rules: Vec<CompiledSecretRule>,
    assignment_regex: Regex,
    unquoted_config_regex: Regex,
    dockerfile_env_arg_regex: Regex,
    secret_key_regex: Regex,
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanner {
    /// Creates a secret scanner loaded with the built-in YAML rule set.
    pub fn new() -> Self {
        let raw_rules: Vec<RawSecretRule> =
            serde_yaml::from_str(BUILTIN_RULES_YAML).expect("built-in secrets.yml must be valid");

        let rules = raw_rules
            .into_iter()
            .map(|raw| {
                let regex = Regex::new(&raw.pattern).expect("built-in secret regex must be valid");
                CompiledSecretRule {
                    id: raw.id,
                    category: raw.category,
                    severity: raw.severity,
                    title: raw.title,
                    description: raw.description,
                    remediation: raw.remediation,
                    regex,
                }
            })
            .collect();

        let assignment_regex = Regex::new(
            r#"(?i)\b[a-z0-9_]*(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key)[a-z0-9_]*\b\s*[:=]\s*["']([^"'\s]{20,})["']"#,
        )
        .expect("assignment regex must be valid");
        let unquoted_config_regex = Regex::new(
            r#"(?i)^\s*(?:-\s+)?([a-z0-9_.-]*(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key)[a-z0-9_.-]*)\s*[:=]\s*([^\s"'#].*)$"#,
        )
        .expect("unquoted config regex must be valid");
        let dockerfile_env_arg_regex = Regex::new(r"(?i)^\s*(ENV|ARG)\s+(.+)$")
            .expect("dockerfile env/arg regex must be valid");
        let secret_key_regex = Regex::new(
            r"(?i)^[a-z0-9_.-]*(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key)[a-z0-9_.-]*$",
        )
        .expect("secret key regex must be valid");

        Self {
            rules,
            assignment_regex,
            unquoted_config_regex,
            dockerfile_env_arg_regex,
            secret_key_regex,
        }
    }
}

impl Scanner for SecretScanner {
    fn name(&self) -> &'static str {
        "secrets"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let file_str = path.to_string_lossy().replace('\\', "/");
        let mut findings = Vec::new();
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        let k8s_secret_data_lines = if is_yaml {
            collect_k8s_secret_data_lines(content)
        } else {
            HashSet::new()
        };
        let is_dockerfile = is_dockerfile_path(path);
        let is_unquoted_cfg = !is_committed_env_path(path) && is_unquoted_config_path(path);

        for (idx, line) in content.lines().enumerate() {
            let line_num = idx + 1;
            let mut matched_on_line = false;

            for rule in &self.rules {
                for m in rule.regex.find_iter(line) {
                    matched_on_line = true;
                    let evidence = if rule.id == "SEC-003" {
                        "-----BEGIN [REDACTED] PRIVATE KEY-----".to_string()
                    } else {
                        redact_secret(m.as_str())
                    };
                    let masked_line = line.replace(m.as_str(), &evidence);
                    let fingerprint = compute_fingerprint(&rule.id, &file_str, &masked_line);

                    findings.push(Finding {
                        id: rule.id.clone(),
                        fingerprint,
                        category: rule.category.clone(),
                        severity: rule.severity,
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        remediation: rule.remediation.clone(),
                        evidence,
                        location: Location {
                            file: file_str.clone(),
                            line: Some(line_num),
                            column: Some(m.start() + 1),
                        },
                    });
                }
            }

            if matched_on_line || k8s_secret_data_lines.contains(&idx) {
                continue;
            }

            if let Some(caps) = self.assignment_regex.captures(line) {
                if let Some(val_match) = caps.get(1) {
                    let candidate = val_match.as_str();
                    if is_high_entropy_secret(candidate) {
                        push_sec_002(
                            &mut findings,
                            &file_str,
                            line,
                            line_num,
                            val_match.start() + 1,
                            candidate,
                        );
                    }
                }
                continue;
            }

            if is_unquoted_cfg {
                if let Some((col, candidate)) = self.extract_unquoted_config_secret(line) {
                    push_sec_002(&mut findings, &file_str, line, line_num, col, candidate);
                }
            } else if is_dockerfile {
                for (col, candidate) in self.extract_dockerfile_unquoted_secrets(line) {
                    push_sec_002(&mut findings, &file_str, line, line_num, col, candidate);
                }
            }
        }

        findings
    }
}

impl SecretScanner {
    fn extract_unquoted_config_secret<'a>(&self, line: &'a str) -> Option<(usize, &'a str)> {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            return None;
        }
        let caps = self.unquoted_config_regex.captures(line)?;
        let val_match = caps.get(2)?;
        let raw_val = strip_inline_yaml_comment(val_match.as_str()).trim();
        if is_valid_unquoted_secret(raw_val) {
            Some((val_match.start() + 1, raw_val))
        } else {
            None
        }
    }

    fn extract_dockerfile_unquoted_secrets<'a>(&self, line: &'a str) -> Vec<(usize, &'a str)> {
        let mut out = Vec::new();
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            return out;
        }
        let Some(caps) = self.dockerfile_env_arg_regex.captures(line) else {
            return out;
        };
        let keyword = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let Some(rest_match) = caps.get(2) else {
            return out;
        };
        let rest = strip_inline_yaml_comment(rest_match.as_str()).trim();
        let rest_offset = rest_match.start();

        if rest
            .split_whitespace()
            .next()
            .is_some_and(|tok| tok.contains('='))
        {
            let mut search_from = 0usize;
            for token in rest.split_whitespace() {
                let rel = rest[search_from..].find(token).unwrap_or(0) + search_from;
                search_from = rel + token.len();
                let Some((key, val)) = token.split_once('=') else {
                    continue;
                };
                if val.starts_with('"') || val.starts_with('\'') {
                    continue;
                }
                if self.secret_key_regex.is_match(key) && is_valid_unquoted_secret(val) {
                    let col = rest_offset + rel + key.len() + 2;
                    out.push((col, val));
                }
            }
        } else if keyword.eq_ignore_ascii_case("ENV") {
            let mut parts = rest.split_whitespace();
            if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                if !val.starts_with('"')
                    && !val.starts_with('\'')
                    && self.secret_key_regex.is_match(key)
                    && is_valid_unquoted_secret(val)
                {
                    let val_rel = rest[key.len()..].find(val).unwrap_or(0) + key.len();
                    out.push((rest_offset + val_rel + 1, val));
                }
            }
        }
        out
    }
}

fn push_sec_002(
    findings: &mut Vec<Finding>,
    file_str: &str,
    line: &str,
    line_num: usize,
    col: usize,
    candidate: &str,
) {
    let evidence = redact_secret(candidate);
    let masked_line = line.replace(candidate, &evidence);
    let fingerprint = compute_fingerprint("SEC-002", file_str, &masked_line);

    findings.push(Finding {
        id: "SEC-002".to_string(),
        fingerprint,
        category: "secret".to_string(),
        severity: Severity::High,
        title: "High-entropy secret assignment".to_string(),
        description: String::from(
            "Detected a high-entropy string assigned to a secret-like variable.",
        ),
        remediation: String::from(
            "Rotate the credential and load it from env or a secret manager.",
        ),
        evidence,
        location: Location {
            file: file_str.to_string(),
            line: Some(line_num),
            column: Some(col),
        },
    });
}

fn is_dockerfile_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower == "dockerfile"
                || lower.starts_with("dockerfile.")
                || lower.ends_with(".dockerfile")
        })
}

fn is_committed_env_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            if lower == ".env" {
                return true;
            }
            lower.starts_with(".env.")
                && !ENV_TEMPLATE_SUFFIXES
                    .iter()
                    .any(|suffix| lower.ends_with(suffix))
        })
}

fn is_unquoted_config_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let lower = ext.to_ascii_lowercase();
            UNQUOTED_CONFIG_EXTENSIONS.contains(&lower.as_str())
        })
}

fn strip_inline_yaml_comment(val: &str) -> &str {
    let bytes = val.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace() {
            return &val[..i];
        }
    }
    val
}

fn is_valid_unquoted_secret(value: &str) -> bool {
    let len = value.len();
    if !(MIN_ENTROPY_LEN..=MAX_UNQUOTED_SECRET_LEN).contains(&len) {
        return false;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'.' | b'-'))
    {
        return false;
    }
    // Reject plain camelCase/PascalCase code identifiers and dotted property paths without digits.
    let has_digit = value.bytes().any(|b| b.is_ascii_digit());
    let has_token_sym = value
        .bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'));
    if !has_digit && !has_token_sym {
        return false;
    }
    if !has_digit
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'-')
    {
        return false;
    }
    is_high_entropy_secret(value)
}

fn collect_k8s_secret_data_lines(content: &str) -> HashSet<usize> {
    let lines: Vec<&str> = content.lines().collect();
    let mut skip = HashSet::new();
    let mut doc_start = 0usize;

    for idx in 0..=lines.len() {
        let is_boundary = idx == lines.len() || lines[idx].trim() == "---";
        if !is_boundary {
            continue;
        }
        if doc_start < idx {
            let doc = &lines[doc_start..idx];
            let mut has_api_version = false;
            let mut is_secret_kind = false;
            for raw in doc {
                let line = strip_inline_yaml_comment(raw).trim_end();
                if line.starts_with(' ') || line.starts_with('\t') {
                    continue;
                }
                if let Some(v) = line.strip_prefix("apiVersion:") {
                    if !v.trim().is_empty() {
                        has_api_version = true;
                    }
                } else if let Some(v) = line.strip_prefix("kind:") {
                    if v.trim()
                        .trim_matches(['"', '\''])
                        .eq_ignore_ascii_case("Secret")
                    {
                        is_secret_kind = true;
                    }
                }
            }
            if has_api_version && is_secret_kind {
                let mut data_indent: Option<usize> = None;
                for (rel_idx, raw) in doc.iter().enumerate() {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let indent = raw.len() - raw.trim_start_matches(' ').len();
                    if let Some(d_ind) = data_indent {
                        if indent <= d_ind {
                            data_indent = None;
                        } else {
                            skip.insert(doc_start + rel_idx);
                            continue;
                        }
                    }
                    let code = strip_inline_yaml_comment(trimmed).trim();
                    if code == "data:" {
                        data_indent = Some(indent);
                    }
                }
            }
        }
        doc_start = idx + 1;
    }

    skip
}

/// Computes Shannon entropy (in bits per character) for `value`.
pub fn shannon_entropy(value: &str) -> f64 {
    let total = value.chars().count();
    if total == 0 {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }

    let total_f = total as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / total_f;
        acc - p * p.log2()
    })
}

fn is_high_entropy_secret(value: &str) -> bool {
    if value.chars().count() < MIN_ENTROPY_LEN {
        return false;
    }
    if value.starts_with('$') || value.contains("${") || value.contains("://") {
        return false;
    }

    if is_screaming_snake_case(value) {
        return false;
    }

    let lower = value.to_ascii_lowercase();
    if PLACEHOLDER_TOKENS.iter().any(|tok| lower.contains(tok)) {
        return false;
    }

    shannon_entropy(value) >= MIN_SHANNON_ENTROPY
}

fn is_screaming_snake_case(value: &str) -> bool {
    value.contains('_')
        && value.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_key_prefix_and_masks_secret() {
        let scanner = SecretScanner::new();
        let fake_aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let content = format!("let aws_key = \"{fake_aws}\";\n");

        let findings = scanner.scan_file(Path::new("src/config.rs"), &content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-001");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].evidence, "AKIA****LE");
        assert!(!findings[0].evidence.contains(&fake_aws));
    }

    #[test]
    fn detects_high_entropy_assignment_and_skips_placeholders() {
        let scanner = SecretScanner::new();
        let fake_tok = format!("{}9xK2mP7vQ4nR8wL3zB6cF1jH", "v9");
        let content = format!(
            "api_token = \"{fake_tok}\"\n\
             password = \"changeme_placeholder_value\"\n\
             secret = \"${{MY_SECRET_VALUE_123456}}\"\n"
        );

        let findings = scanner.scan_file(Path::new("config.toml"), &content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-002");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].evidence, "v99x****jH");
        assert!(!findings[0].evidence.contains(&fake_tok));
    }

    #[test]
    fn detects_modern_provider_tokens_and_json_escaped_pem() {
        let scanner = SecretScanner::new();
        let body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
        let tokens = [
            format!("{}{}", "github_pat_", body),
            format!("{}{}", "sk-proj-", body),
            format!("{}{}", "sk-ant-api03-", body),
            format!("{}{}", "sk-ant-admin01-", body),
            format!("{}{}", "sk-or-v1-", body),
            format!("{}{}", "hf_", body),
            format!("{}{}{}{}", "SG.", "A1b2C3d4E5f6G7h8I9", ".", body),
            format!("{}{}", "npm_", body),
            format!("{}{}", "pypi-", body.repeat(2)),
            format!("{}{}", "sbp_", body),
            format!("{}{}", "dop_v1_", body),
            format!("{}{}", "glpat-", body),
        ];
        let content = tokens.join("\n") + "\n";
        let findings = scanner.scan_file(Path::new("src/config.ts"), &content);
        assert_eq!(findings.len(), tokens.len());
        for finding in &findings {
            assert_eq!(finding.id, "SEC-001");
            assert_eq!(finding.severity, Severity::Critical);
            assert!(!finding.evidence.contains(body));
        }

        let benign = "pypi-mirror-internal-service\nhf_short\n";
        assert!(scanner
            .scan_file(Path::new("src/config.ts"), benign)
            .is_empty());

        let pem_header = format!("-----BEGIN {} PRIVATE KEY-----", "RSA");
        let json_content = format!(
            "{{\n  \"private_key\": \"{pem_header}\\nMIIEowIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----\\n\"\n}}\n"
        );
        let pem_findings = scanner.scan_file(Path::new("service-account.json"), &json_content);
        assert_eq!(pem_findings.len(), 1);
        assert_eq!(pem_findings[0].id, "SEC-003");
        assert!(pem_findings[0].evidence.contains("[REDACTED]"));
    }

    #[test]
    fn detects_private_key_header() {
        let scanner = SecretScanner::new();
        let content = format!("-----BEGIN {} PRIVATE KEY-----\n", "OPENSSH");

        let findings = scanner.scan_file(Path::new("keys/id_ed25519"), &content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-003");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].evidence.contains("[REDACTED]"));
    }

    #[test]
    fn shannon_entropy_distinguishes_low_and_high_randomness() {
        assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaa") < 0.1);
        assert!(shannon_entropy("v99xK2mP7vQ4nR8wL3zB6cF1jH") >= MIN_SHANNON_ENTROPY);
    }

    #[test]
    fn detects_unquoted_config_and_dockerfile_secrets_with_boundaries_and_k8s_skip() {
        let scanner = SecretScanner::new();
        let alphabet = "aB3dE6gH9jK2mN5pQ8rT0uV4wX7yZ1cF";
        let s19 = &alphabet[..19];
        let s20 = &alphabet[..20];
        let s512 = alphabet.repeat(16);
        let s513 = format!("{s512}x");
        assert_eq!(s512.len(), 512);
        assert_eq!(s513.len(), 513);

        let yml = format!(
            concat!(
                "api_token: {s19}\n",
                "api_token: {s20} # trailing yaml comment\n",
                "db_password: {s512}\n",
                "db_password: {s513}\n",
                "password: someVeryLongIdentifier\n",
                "api_key: com.example.MyServiceHandler\n",
                "secret_ref: $MY_SECRET_VALUE_1234567890\n",
                "token_url: https://example.com/aB3dE6gH9jK2mN5pQ8rT\n",
                "display_label: {s20}\n",
            ),
            s19 = s19,
            s20 = s20,
            s512 = s512,
            s513 = s513
        );
        let yml_findings = scanner.scan_file(Path::new("config/app.yml"), &yml);
        let yml_lines: Vec<Option<usize>> = yml_findings.iter().map(|f| f.location.line).collect();
        assert_eq!(yml_lines, vec![Some(2), Some(3)]);
        assert!(!yml_findings[0].evidence.contains(s20));

        // Committed .env files are skipped by unquoted SEC-002 (covered by DOC-003).
        let env_txt = format!("API_TOKEN={s20}\n");
        assert!(scanner.scan_file(Path::new(".env"), &env_txt).is_empty());

        // Dockerfile ENV KEY=val, ARG KEY=val, and legacy ENV KEY val.
        let dockerfile = format!(
            "FROM alpine:3.21\nENV API_TOKEN={s20}\nARG DB_PASSWORD={s20}\nENV AUTH_SECRET {s20}==\n"
        );
        let df_findings = scanner.scan_file(Path::new("Dockerfile"), &dockerfile);
        assert_eq!(df_findings.len(), 3);
        assert!(df_findings
            .iter()
            .all(|f| f.id == "SEC-002" && !f.evidence.contains(s20)));

        // K8s Secret data: lines skip both quoted and unquoted SEC-002 (handled by SEC-004).
        let k8s_secret = format!(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  api_token: {s20}\n  db_password: \"{s20}\"\nstringData:\n  client_secret: {s20}\n"
        );
        let k8s_findings = scanner.scan_file(Path::new("k8s/secret.yaml"), &k8s_secret);
        assert_eq!(k8s_findings.len(), 1);
        assert_eq!(k8s_findings[0].location.line, Some(9));
    }
}
