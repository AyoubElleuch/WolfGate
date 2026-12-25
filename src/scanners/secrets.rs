//! Secret scanner using regex patterns, Shannon entropy, and mandatory masking.

use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

const BUILTIN_RULES_YAML: &str = include_str!("../../rules/secrets.yml");
const MIN_ENTROPY_LEN: usize = 20;
const MIN_SHANNON_ENTROPY: f64 = 3.8;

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

        Self {
            rules,
            assignment_regex,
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

            if matched_on_line {
                continue;
            }

            if let Some(caps) = self.assignment_regex.captures(line) {
                if let Some(val_match) = caps.get(1) {
                    let candidate = val_match.as_str();
                    if is_high_entropy_secret(candidate) {
                        let evidence = redact_secret(candidate);
                        let masked_line = line.replace(candidate, &evidence);
                        let fingerprint = compute_fingerprint("SEC-002", &file_str, &masked_line);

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
                                file: file_str.clone(),
                                line: Some(line_num),
                                column: Some(val_match.start() + 1),
                            },
                        });
                    }
                }
            }
        }

        findings
    }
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
}
