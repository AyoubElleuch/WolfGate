//! Static database TLS, exposure, privilege, SQL, and resilience scanner.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

const BUILTIN_DB_RULES_YAML: &str = include_str!("../../rules/db.yml");

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "rb", "php", "cs", "sql",
    "yml", "yaml", "toml", "json", "ini", "conf",
];

#[derive(Debug, Deserialize)]
struct RawDbRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    pattern: String,
}

struct CompiledDbRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    regex: Regex,
}

/// Scans code, SQL, and config files for database security misconfigurations.
pub struct DbScanner {
    rules: Vec<CompiledDbRule>,
    db_uri_regex: Regex,
}

impl Default for DbScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl DbScanner {
    /// Creates a database scanner loaded with the built-in YAML rule set.
    pub fn new() -> Self {
        let raw_rules: Vec<RawDbRule> =
            serde_yaml::from_str(BUILTIN_DB_RULES_YAML).expect("built-in db.yml must be valid");

        let rules = raw_rules
            .into_iter()
            .map(|raw| {
                let regex = Regex::new(&raw.pattern).expect("built-in db regex must be valid");
                CompiledDbRule {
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

        let db_uri_regex =
            Regex::new(r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb|redis)://[^\s"'`<>]+"#)
                .expect("db uri regex must be valid");

        Self {
            rules,
            db_uri_regex,
        }
    }
}

impl Scanner for DbScanner {
    fn name(&self) -> &'static str {
        "db"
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
                    let evidence = sanitize_evidence(m.as_str());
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

            for m in self.db_uri_regex.find_iter(line) {
                let uri = m.as_str();
                let sanitized = mask_uri_credentials(uri);
                let host = extract_uri_host(uri);
                if is_local_db_host(&host) {
                    continue;
                }

                if uri_lacks_tls(uri) {
                    let fingerprint = compute_fingerprint("DB-001", &file_str, &sanitized);
                    findings.push(Finding {
                        id: "DB-001".to_string(),
                        fingerprint,
                        category: "db".to_string(),
                        severity: Severity::High,
                        title: "Database connection missing TLS/SSL".to_string(),
                        description: String::from(
                            "Database URI disables or omits TLS encryption for a remote host.",
                        ),
                        remediation: String::from(
                            "Enforce TLS (e.g. `sslmode=require`/`verify-full`, `tls=true`, or `rediss://`).",
                        ),
                        evidence: sanitized.clone(),
                        location: Location {
                            file: file_str.clone(),
                            line: Some(line_num),
                            column: Some(m.start() + 1),
                        },
                    });
                }

                if uri_uses_admin_user(uri) {
                    let fingerprint = compute_fingerprint("DB-003", &file_str, &sanitized);
                    findings.push(Finding {
                        id: "DB-003".to_string(),
                        fingerprint,
                        category: "db".to_string(),
                        severity: Severity::High,
                        title: "Database connection uses admin/superuser role".to_string(),
                        description: String::from(
                            "Application connects to a remote database using a privileged root/admin user.",
                        ),
                        remediation: String::from(
                            "Create a dedicated least-privilege database role for application traffic.",
                        ),
                        evidence: sanitized,
                        location: Location {
                            file: file_str.clone(),
                            line: Some(line_num),
                            column: Some(m.start() + 1),
                        },
                    });
                }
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

fn sanitize_evidence(matched: &str) -> String {
    let lower = matched.to_ascii_lowercase();
    if lower.contains("password") {
        if let Some(idx) = matched.find(['=', ':']) {
            let (prefix, rest) = matched.split_at(idx);
            let sep = &rest[..1];
            return if sep == ":" {
                format!("{prefix}: ****")
            } else {
                format!("{prefix}=****")
            };
        }
    }
    matched.trim().to_string()
}

fn mask_uri_credentials(uri: &str) -> String {
    let masked_authority = if let Some(scheme_end) = uri.find("://") {
        let after_scheme = &uri[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];

        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = &authority[..at_idx];
            let masked_userinfo = match userinfo.split_once(':') {
                Some((user, _)) => format!("{user}:****"),
                None => "****".to_string(),
            };
            let prefix = &uri[..scheme_end + 3];
            let host_and_rest = &after_scheme[at_idx..];
            format!("{prefix}{masked_userinfo}{host_and_rest}")
        } else {
            uri.to_string()
        }
    } else {
        uri.to_string()
    };

    mask_uri_query_passwords(&masked_authority)
}

fn mask_uri_query_passwords(uri: &str) -> String {
    let Some((before_q, query_and_frag)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let (query, frag) = match query_and_frag.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query_and_frag, None),
    };

    let masked_params: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((key, _)) = pair.split_once('=') {
                let lower = key.to_ascii_lowercase();
                if matches!(lower.as_str(), "password" | "pwd" | "pass") {
                    return format!("{key}=****");
                }
            }
            pair.to_string()
        })
        .collect();

    match frag {
        Some(f) => format!("{before_q}?{}#{f}", masked_params.join("&")),
        None => format!("{before_q}?{}", masked_params.join("&")),
    }
}

fn extract_uri_host(uri: &str) -> String {
    let Some(scheme_end) = uri.find("://") else {
        return String::new();
    };
    let after_scheme = &uri[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_local_db_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

fn uri_lacks_tls(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    if lower.contains("sslmode=disable")
        || lower.contains("sslmode=allow")
        || lower.contains("sslmode=prefer")
        || lower.contains("ssl=false")
        || lower.contains("tls=false")
    {
        return true;
    }

    let has_tls = lower.contains("sslmode=require")
        || lower.contains("sslmode=verify-ca")
        || lower.contains("sslmode=verify-full")
        || lower.contains("ssl=true")
        || lower.contains("tls=true")
        || lower.contains("ssl-mode=required");

    !has_tls
}

fn uri_uses_admin_user(uri: &str) -> bool {
    let Some(scheme_end) = uri.find("://") else {
        return false;
    };
    let after_scheme = &uri[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let Some(at_idx) = authority.rfind('@') else {
        return false;
    };
    let user = authority[..at_idx]
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(user.as_str(), "postgres" | "root" | "admin" | "sa")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_db_tls_and_admin_role_with_masked_password() {
        let scanner = DbScanner::new();
        let fake_pass = format!("{}ProdPass9911", "db");
        let content =
            format!("DATABASE_URL = \"postgres://postgres:{fake_pass}@db.acme.io:5432/app\"\n");

        let findings = scanner.scan_file(Path::new("config.toml"), &content);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"DB-001"));
        assert!(ids.contains(&"DB-003"));
        for finding in &findings {
            assert!(!finding.evidence.contains(&fake_pass));
            assert!(finding.evidence.contains("postgres:****@db.acme.io"));
        }
    }

    #[test]
    fn flags_exposed_ports_privileges_sqli_and_timeouts() {
        let scanner = DbScanner::new();
        let compose = "ports:\n  - \"5432:5432\"\nPOSTGRES_PASSWORD: postgres\n";
        let sql = "GRANT ALL ON TABLE users TO public;\nstatement_timeout = 0\n";
        let code = "const q = `SELECT * FROM users WHERE id = ${userId}`;\n";

        let compose_ids: Vec<String> = scanner
            .scan_file(Path::new("docker-compose.yml"), compose)
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert!(compose_ids.iter().all(|id| id == "DB-002"));
        assert_eq!(compose_ids.len(), 2);

        let sql_ids: Vec<String> = scanner
            .scan_file(Path::new("migrations/001.sql"), sql)
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert!(sql_ids.contains(&"DB-003".to_string()));
        assert!(sql_ids.contains(&"DB-005".to_string()));

        let code_findings = scanner.scan_file(Path::new("src/repo.ts"), code);
        assert_eq!(code_findings.len(), 1);
        assert_eq!(code_findings[0].id, "DB-004");
    }

    #[test]
    fn skips_clean_tls_and_parameterized_queries() {
        let scanner = DbScanner::new();
        let clean = "\
const local = \"postgres://postgres:dev@localhost:5432/app\";
const prod = \"postgres://app_user:secret@db.acme.io:5432/app?sslmode=verify-full\";
const q = \"SELECT * FROM users WHERE id = $1\";
";
        assert!(scanner.scan_file(Path::new("src/db.ts"), clean).is_empty());
    }
}
