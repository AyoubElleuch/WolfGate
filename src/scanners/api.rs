//! Static API transport, CORS, rate-limit, JWT, and session hygiene scanner.

use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

const BUILTIN_API_RULES_YAML: &str = include_str!("../../rules/api.yml");

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "rb", "php", "cs", "yml",
    "yaml", "toml", "json", "conf", "nginx",
];

#[derive(Debug, Deserialize)]
struct RawApiRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    pattern: String,
    redact_match: bool,
}

struct CompiledApiRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    regex: Regex,
    redact_match: bool,
}

/// Scans application code and config files for API and token/session security issues.
pub struct ApiScanner {
    rules: Vec<CompiledApiRule>,
    plain_http_regex: Regex,
}

impl Default for ApiScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiScanner {
    /// Creates an API scanner loaded with the built-in YAML rule set.
    pub fn new() -> Self {
        let raw_rules: Vec<RawApiRule> =
            serde_yaml::from_str(BUILTIN_API_RULES_YAML).expect("built-in api.yml must be valid");

        let rules = raw_rules
            .into_iter()
            .map(|raw| {
                let regex = Regex::new(&raw.pattern).expect("built-in api regex must be valid");
                CompiledApiRule {
                    id: raw.id,
                    category: raw.category,
                    severity: raw.severity,
                    title: raw.title,
                    description: raw.description,
                    remediation: raw.remediation,
                    regex,
                    redact_match: raw.redact_match,
                }
            })
            .collect();

        let plain_http_regex = Regex::new(r#"http://([A-Za-z0-9.-]+(?::\d+)?(?:/[^\s"'`<>?#]*)?)"#)
            .expect("plain http regex must be valid");

        Self {
            rules,
            plain_http_regex,
        }
    }
}

impl Scanner for ApiScanner {
    fn name(&self) -> &'static str {
        "api"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let file_str = path.to_string_lossy().replace('\\', "/");
        if !is_scannable_file(path, &file_str) {
            return Vec::new();
        }

        let mut findings = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let line_num = idx + 1;

            for rule in &self.rules {
                for m in rule.regex.find_iter(line) {
                    let matched = m.as_str();
                    let evidence = if rule.redact_match {
                        mask_sensitive_match(matched)
                    } else {
                        matched.to_string()
                    };
                    let masked_line = line.replace(matched, &evidence);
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

            for caps in self.plain_http_regex.captures_iter(line) {
                let Some(full_match) = caps.get(0) else {
                    continue;
                };
                let Some(host_and_path) = caps.get(1) else {
                    continue;
                };
                let host = host_and_path
                    .as_str()
                    .split(['/', ':'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if is_safe_http_host(&host) {
                    continue;
                }

                let evidence = full_match.as_str().to_string();
                let fingerprint = compute_fingerprint("API-001", &file_str, &evidence);
                findings.push(Finding {
                    id: "API-001".to_string(),
                    fingerprint,
                    category: "api".to_string(),
                    severity: Severity::High,
                    title: "Unencrypted HTTP API endpoint".to_string(),
                    description: String::from(
                        "Plain `http://` URL transmits API traffic and credentials without TLS.",
                    ),
                    remediation: String::from(
                        "Switch the endpoint to `https://` and enforce TLS verification.",
                    ),
                    evidence,
                    location: Location {
                        file: file_str.clone(),
                        line: Some(line_num),
                        column: Some(full_match.start() + 1),
                    },
                });
            }
        }

        findings
    }
}

fn is_scannable_file(path: &Path, normalized_path: &str) -> bool {
    if normalized_path.starts_with("rules/") || normalized_path.contains("/rules/") {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    SCANNABLE_EXTENSIONS.contains(&lower.as_str())
}

fn is_safe_http_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "example.com"
        || host.ends_with(".example.com")
        || host == "www.w3.org"
        || host.starts_with("schemas.")
}

fn mask_sensitive_match(matched: &str) -> String {
    if let Some(idx) = matched.find(['=', ':']) {
        let (prefix, rest) = matched.split_at(idx);
        let sep = &rest[..1];
        let val = rest[1..].trim().trim_matches(['"', '\'']);
        return if sep == ":" {
            format!("{prefix}: {}", redact_secret(val))
        } else {
            format!("{prefix}={}", redact_secret(val))
        };
    }
    redact_secret(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_api_transport_cors_and_limit_rules() {
        let scanner = ApiScanner::new();
        let content = "\
const client = { rejectUnauthorized: false, origin: \"*\", timeout: 0 };
const url = \"http://api.production.acme.io/v1/users\";
";
        let findings = scanner.scan_file(Path::new("src/client.ts"), content);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"API-001"));
        assert!(ids.contains(&"API-002"));
        assert!(ids.contains(&"API-003"));
        assert_eq!(ids.iter().filter(|&&id| id == "API-001").count(), 2);
    }

    #[test]
    fn flags_auth_jwt_cookie_and_token_leak_rules() {
        let scanner = ApiScanner::new();
        let fake_jwt = format!("{}SecretSigningKey99", "myJwt");
        let fake_tok = format!("{}TokenValue123456", "live");
        let content = format!(
            "const JWT_SECRET = \"{fake_jwt}\";\n\
             const cookie = {{ httpOnly: false, sameSite: \"none\" }};\n\
             const req = \"https://api.acme.io/me?access_token={fake_tok}\";\n"
        );
        let findings = scanner.scan_file(Path::new("src/auth.ts"), &content);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"AUTH-001"));
        assert!(ids.contains(&"AUTH-002"));
        assert!(ids.contains(&"AUTH-003"));
        for finding in &findings {
            assert!(!finding.evidence.contains(&fake_jwt));
            assert!(!finding.evidence.contains(&fake_tok));
        }
    }

    #[test]
    fn skips_docs_and_clean_https_config() {
        let scanner = ApiScanner::new();
        let clean = "\
const devUrl = \"http://localhost:3000/api\";
const prodUrl = \"https://api.acme.io/v1\";
const cookie = { httpOnly: true, secure: true, sameSite: \"lax\" };
";
        assert!(scanner
            .scan_file(Path::new("src/server.ts"), clean)
            .is_empty());
        assert!(scanner
            .scan_file(Path::new("README.md"), "http://api.acme.io")
            .is_empty());
    }
}
