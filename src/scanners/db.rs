//! Static database TLS, exposure, privilege, SQL, and resilience scanner.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashSet;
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
///
/// For `.sql` migration files, `DB-003` also flags `CREATE TABLE` statements that lack a matching
/// `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY` in the same file (Postgres/Supabase-style RLS
/// heuristic; temporary tables are ignored).
pub struct DbScanner {
    rules: Vec<CompiledDbRule>,
    db_uri_regex: Regex,
    create_table_regex: Regex,
    enable_rls_regex: Regex,
    multiline_grant_all_regex: Regex,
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
        let create_table_regex = Regex::new(
            r#"(?i)\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\s*\.\s*)?["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?"#,
        )
        .expect("create table regex must be valid");
        let enable_rls_regex = Regex::new(
            r#"(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\s*\.\s*)?["`]?([A-Za-z_][A-Za-z0-9_]*)["`]?\s+(?:ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\b"#,
        )
        .expect("enable rls regex must be valid");
        let multiline_grant_all_regex =
            Regex::new(r"(?i)\bGRANT\s+ALL(?:\s+PRIVILEGES)?[ \t]*\r?\n\s*ON\b")
                .expect("multiline grant all regex must be valid");

        Self {
            rules,
            db_uri_regex,
            create_table_regex,
            enable_rls_regex,
            multiline_grant_all_regex,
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

        self.scan_sql_migrations(path, &file_str, content, &mut findings);

        findings
    }
}

impl DbScanner {
    fn scan_sql_migrations(
        &self,
        path: &Path,
        file_str: &str,
        content: &str,
        findings: &mut Vec<Finding>,
    ) {
        let is_sql = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"));
        if !is_sql {
            return;
        }

        let cleaned = strip_sql_comments(content);

        let mut rls_enabled: HashSet<String> = HashSet::new();
        for caps in self.enable_rls_regex.captures_iter(&cleaned) {
            let schema = caps.get(1).map(|m| m.as_str());
            let Some(table) = caps.get(2).map(|m| m.as_str()) else {
                continue;
            };
            rls_enabled.insert(normalize_sql_table(schema, table));
        }

        for caps in self.create_table_regex.captures_iter(&cleaned) {
            let Some(full_match) = caps.get(0) else {
                continue;
            };
            let schema = caps.get(1).map(|m| m.as_str());
            let Some(table) = caps.get(2).map(|m| m.as_str()) else {
                continue;
            };
            let key = normalize_sql_table(schema, table);
            if rls_enabled.contains(&key) {
                continue;
            }

            let display_name = match schema {
                Some(s) => format!("{s}.{table}"),
                None => table.to_string(),
            };
            let line_num = byte_offset_to_line(&cleaned, full_match.start());
            let evidence = full_match.as_str().trim().to_string();
            let fingerprint = compute_fingerprint("DB-003", file_str, &evidence);

            findings.push(Finding {
                id: "DB-003".to_string(),
                fingerprint,
                category: "db".to_string(),
                severity: Severity::High,
                title: "SQL table missing Row-Level Security (RLS)".to_string(),
                description: format!(
                    "Table `{display_name}` is created without an `ENABLE ROW LEVEL SECURITY` statement in this migration."
                ),
                remediation: format!(
                    "Add `ALTER TABLE {display_name} ENABLE ROW LEVEL SECURITY;` and define explicit least-privilege RLS policies."
                ),
                evidence,
                location: Location {
                    file: file_str.to_string(),
                    line: Some(line_num),
                    column: None,
                },
            });
        }

        for m in self.multiline_grant_all_regex.find_iter(&cleaned) {
            let line_num = byte_offset_to_line(&cleaned, m.start());
            let evidence = m
                .as_str()
                .split_whitespace()
                .collect::<Vec<&str>>()
                .join(" ");
            let fingerprint = compute_fingerprint("DB-003", file_str, &evidence);
            findings.push(Finding {
                id: "DB-003".to_string(),
                fingerprint,
                category: "db".to_string(),
                severity: Severity::High,
                title: "Overly broad database grant or disabled RLS".to_string(),
                description: String::from(
                    "SQL grants all privileges broadly across a table, schema, or database.",
                ),
                remediation: String::from(
                    "Grant least-privilege table permissions instead of `GRANT ALL`.",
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
}

fn strip_sql_comments(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut in_single_quote = false;

    while i < bytes.len() {
        if in_single_quote {
            if bytes[i] == b'\'' {
                out.push('\'');
                i += 1;
                if i < bytes.len() && bytes[i] == b'\'' {
                    out.push('\'');
                    i += 1;
                } else {
                    in_single_quote = false;
                }
                continue;
            }
            let ch = content[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'\'' {
            in_single_quote = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push(' ');
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = content[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn normalize_sql_table(schema: Option<&str>, table: &str) -> String {
    let t = table.to_ascii_lowercase();
    match schema {
        Some(s) if !s.eq_ignore_ascii_case("public") => {
            format!("{}.{t}", s.to_ascii_lowercase())
        }
        _ => t,
    }
}

fn byte_offset_to_line(text: &str, offset: usize) -> usize {
    text[..offset].bytes().filter(|&b| b == b'\n').count() + 1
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
        let content = format!(
            // wolfgate:ignore DB-001 DB-003
            "DATABASE_URL = \"postgres://postgres:{fake_pass}@db.acme.io:5432/app\"\n"
        );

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
        // wolfgate:ignore DB-002
        let compose = "ports:\n  - \"5432:5432\"\nPOSTGRES_PASSWORD: postgres\n";
        // The SQL literal's statement timeout also matches API-003.
        // wolfgate:ignore DB-003 API-003
        let sql = "GRANT ALL ON TABLE users TO public;\nstatement_timeout = 0\n";
        // wolfgate:ignore DB-004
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
    fn db_004_requires_sql_clause_context() {
        let scanner = DbScanner::new();
        let code = concat!(
            "const prose = `Please select a plan ${plan}`;\n",
            "const selectOnly = `SELECT * ${columns}`;\n",
            "const del = `DELETE FROM users WHERE id = ${id}`;\n", // wolfgate:ignore DB-004
            "const upd = f\"UPDATE users SET name = {name}\";\n",
            "const ins = format!(\"INSERT INTO users (name) VALUES ('{}')\", name);\n",
            "const selectCols = `SELECT ${columns} FROM users`;\n", // wolfgate:ignore DB-004
            "const updateTable = `UPDATE ${table} SET name = 'x'`;\n", // wolfgate:ignore DB-004
            "const fSelect = f\"SELECT {cols} FROM users\";\n",
            "const fmtUpdate = format!(\"UPDATE {} SET name = 'x'\", table);\n",
            "const interpFirst = `${prefix} SELECT * FROM users`;\n", // wolfgate:ignore DB-004
            "const proseUpdate = `Update ${name} from ${old}`;\n",
            "const proseSelect = `Please select ${plan} set up your account`;\n",
            "const fProse = f\"Update {name} from {old}\";\n",
            "const fmtProse = format!(\"Update {} from {}\", name, old);\n",
            "const noBoundary = `preselect ${cols} FROM users`;\n",
        );
        let lines: Vec<Option<usize>> = scanner
            .scan_file(Path::new("src/repo.ts"), code)
            .into_iter()
            .filter(|f| f.id == "DB-004")
            .map(|f| f.location.line)
            .collect();
        assert_eq!(
            lines,
            vec![
                Some(3),
                Some(4),
                Some(5),
                Some(6),
                Some(7),
                Some(8),
                Some(9),
                Some(10)
            ]
        );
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

    #[test]
    fn flags_missing_rls_and_multiline_grant_all_in_sql_migrations() {
        let scanner = DbScanner::new();
        let sql = "\
-- CREATE TABLE ignored_comment (id int);
CREATE TABLE public.accounts (id uuid PRIMARY KEY, note text DEFAULT '--keep');
CREATE TABLE public.orders (id uuid PRIMARY KEY);
CREATE TEMP TABLE scratch_ids (id int);
INSERT INTO accounts (note) VALUES ('--'); ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
GRANT ALL PRIVILEGES
  ON TABLE orders
  TO public;
";
        let findings = scanner.scan_file(Path::new("migrations/002_init.sql"), sql);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.id == "DB-003"));
        assert!(findings.iter().any(|f| f.location.line == Some(3)
            && f.title.contains("Row-Level Security")
            && f.description.contains("public.orders")));
        assert!(findings
            .iter()
            // wolfgate:ignore DB-003
            .any(|f| f.location.line == Some(6) && f.evidence.contains("GRANT ALL PRIVILEGES ON")));
    }
}
