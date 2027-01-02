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
    sql_clause_regex: Regex,
    py_percent_verb_regex: Regex,
    go_sprintf_regex: Regex,
    go_fmt_verb_regex: Regex,
    php_var_regex: Regex,
    ruby_interp_regex: Regex,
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
        let sql_clause_regex = Regex::new(
            r"(?i)(?:\bSELECT\b.*\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\b.*\bSET\b|\bDELETE\s+FROM\b)",
        )
        .expect("sql clause regex must be valid");
        let py_percent_verb_regex = Regex::new(
            r"%(?:\([^)]+\))?[#0\- +]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlL]?[diouxXeEfFgGcrsa]",
        )
        .expect("python percent format regex must be valid");
        let go_sprintf_regex =
            Regex::new(r"\bfmt\.Sprintf\s*\(").expect("go sprintf regex must be valid");
        let go_fmt_verb_regex =
            Regex::new(r"%[#0\- +]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[vTtbcdoqxXUeEfFgGsp]")
                .expect("go fmt verb regex must be valid");
        let php_var_regex = Regex::new(r"(?:^|[^\\])\{?\$[A-Za-z_][A-Za-z0-9_]*")
            .expect("php var interpolation regex must be valid");
        let ruby_interp_regex =
            Regex::new(r"(?:^|[^\\])#\{[^}]+\}").expect("ruby interpolation regex must be valid");

        Self {
            rules,
            db_uri_regex,
            create_table_regex,
            enable_rls_regex,
            multiline_grant_all_regex,
            sql_clause_regex,
            py_percent_verb_regex,
            go_sprintf_regex,
            go_fmt_verb_regex,
            php_var_regex,
            ruby_interp_regex,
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

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        let mut findings = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let line_num = idx + 1;
            let mut matched_db_004 = false;

            for rule in &self.rules {
                for m in rule.regex.find_iter(line) {
                    if rule.id == "DB-004" {
                        matched_db_004 = true;
                    }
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

            if !matched_db_004 {
                if let Some((col, matched)) = self.detect_string_built_sqli(line, &ext) {
                    let evidence = sanitize_evidence(&matched);
                    let masked_line = line.replace(&matched, &evidence);
                    let fingerprint = compute_fingerprint("DB-004", &file_str, &masked_line);

                    findings.push(Finding {
                        id: "DB-004".to_string(),
                        fingerprint,
                        category: "db".to_string(),
                        severity: Severity::Critical,
                        title: "String-built or interpolated SQL query".to_string(),
                        description: String::from(
                            "Building SQL statements via string interpolation, concatenation, or formatting risks SQL injection.",
                        ),
                        remediation: String::from(
                            "Use parameterized queries or prepared statements with bound parameters.",
                        ),
                        evidence,
                        location: Location {
                            file: file_str.clone(),
                            line: Some(line_num),
                            column: Some(col + 1),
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
    fn detect_string_built_sqli(&self, line: &str, ext: &str) -> Option<(usize, String)> {
        if !self.sql_clause_regex.is_match(line) {
            return None;
        }
        let trimmed = line.trim_start();
        let is_c_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("* ");
        match ext {
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "java" | "cs" if !is_c_comment => {
                self.detect_plus_concat_sqli(line, !matches!(ext, "java" | "cs"))
            }
            "py" if !trimmed.starts_with('#') => self.detect_python_format_sqli(line),
            "go" if !is_c_comment => self.detect_go_sprintf_sqli(line),
            "php" if !is_c_comment && !trimmed.starts_with('#') => {
                self.detect_double_quoted_interp_sqli(line, true, &self.php_var_regex)
            }
            "rb" if !trimmed.starts_with('#') => {
                self.detect_double_quoted_interp_sqli(line, false, &self.ruby_interp_regex)
            }
            _ => None,
        }
    }

    fn detect_plus_concat_sqli(&self, line: &str, allow_single: bool) -> Option<(usize, String)> {
        let (code, literals) = extract_code_literals(line, allow_single, true, false);
        if literals.is_empty() {
            return None;
        }
        let bytes = code.as_bytes();
        let mut group_start = 0;
        while group_start < literals.len() {
            let mut group_end = group_start + 1;
            while group_end < literals.len() {
                let gap = &code[literals[group_end - 1].1..literals[group_end].0];
                if gap_splits_expression(gap) {
                    break;
                }
                group_end += 1;
            }
            let group = &literals[group_start..group_end];
            let joined: String = group
                .iter()
                .map(|&(s, e)| &code[s + 1..e - 1])
                .collect::<Vec<_>>()
                .join(" ");
            if self.sql_clause_regex.is_match(&joined)
                && group
                    .iter()
                    .any(|&(s, e)| has_dynamic_plus_adjacent(bytes, s, e))
            {
                let start = group[0].0;
                return Some((start, code[start..].trim_end().to_string()));
            }
            group_start = group_end;
        }
        None
    }

    fn detect_python_format_sqli(&self, line: &str) -> Option<(usize, String)> {
        let (code, literals) = extract_code_literals(line, true, false, true);
        for (start, end) in literals {
            let inner = &code[start + 1..end - 1];
            if !self.sql_clause_regex.is_match(inner) {
                continue;
            }
            let rest = code[end..].trim_start();
            if let Some(after_pct) = rest.strip_prefix('%') {
                if !after_pct.starts_with('=')
                    && !after_pct.trim_start().is_empty()
                    && self
                        .py_percent_verb_regex
                        .is_match(&inner.replace("%%", ""))
                {
                    return Some((start, code[start..].trim_end().to_string()));
                }
            }
            if let Some(after_dot) = rest.strip_prefix('.') {
                if after_dot
                    .trim_start()
                    .strip_prefix("format")
                    .is_some_and(|s| s.trim_start().starts_with('('))
                    && inner.contains('{')
                    && inner.contains('}')
                {
                    return Some((start, code[start..].trim_end().to_string()));
                }
            }
        }
        None
    }

    fn detect_go_sprintf_sqli(&self, line: &str) -> Option<(usize, String)> {
        let (code, _) = extract_code_literals(line, false, true, false);
        for m in self.go_sprintf_regex.find_iter(code) {
            let after_paren = &code[m.end()..];
            let arg_start = m.end() + (after_paren.len() - after_paren.trim_start().len());
            let Some(&quote) = code.as_bytes().get(arg_start) else {
                continue;
            };
            if quote != b'"' && quote != b'`' {
                continue;
            }
            let Some(end) = find_closing_quote(code.as_bytes(), arg_start, quote == b'`') else {
                continue;
            };
            let inner = &code[arg_start + 1..end - 1];
            if self.sql_clause_regex.is_match(inner)
                && self.go_fmt_verb_regex.is_match(&inner.replace("%%", ""))
                && code[end..].trim_start().starts_with(',')
            {
                return Some((m.start(), code[m.start()..].trim_end().to_string()));
            }
        }
        None
    }

    fn detect_double_quoted_interp_sqli(
        &self,
        line: &str,
        slash_slash: bool,
        interp_regex: &Regex,
    ) -> Option<(usize, String)> {
        let (code, literals) = extract_code_literals(line, false, slash_slash, true);
        for (start, end) in literals {
            let inner = &code[start + 1..end - 1];
            if self.sql_clause_regex.is_match(inner) && interp_regex.is_match(inner) {
                return Some((start, code[start..end].to_string()));
            }
        }
        None
    }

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
    let base = if matched.contains("://") {
        mask_uri_credentials(matched)
    } else {
        matched.to_string()
    };
    let lower = base.to_ascii_lowercase();
    for key in ["password", "passwd", "secret", "token", "api_key", "apikey"] {
        if let Some(key_pos) = lower.find(key) {
            if let Some(rel_idx) = base[key_pos..].find(['=', ':']) {
                let idx = key_pos + rel_idx;
                let (prefix, rest) = base.split_at(idx);
                let sep = &rest[..1];
                return if sep == ":" {
                    format!("{prefix}: ****")
                } else {
                    format!("{prefix}=****")
                };
            }
        }
    }
    base.trim().to_string()
}

fn find_closing_quote(bytes: &[u8], start: usize, raw_backtick: bool) -> Option<usize> {
    let quote = *bytes.get(start)?;
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if !raw_backtick && b == b'\\' {
            escaped = true;
        } else if b == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn extract_code_literals(
    line: &str,
    include_single: bool,
    slash_slash: bool,
    hash: bool,
) -> (&str, Vec<(usize, usize)>) {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' || b == b'`' {
            let Some(end) = find_closing_quote(bytes, i, b == b'`') else {
                break;
            };
            if b == b'"' || (b == b'\'' && include_single) {
                out.push((i, end));
            }
            i = end;
            continue;
        }
        if (slash_slash && b == b'/' && bytes.get(i + 1) == Some(&b'/')) || (hash && b == b'#') {
            return (&line[..i], out);
        }
        i += 1;
    }
    (line, out)
}

fn gap_splits_expression(gap: &str) -> bool {
    let mut depth: usize = 0;
    for b in gap.bytes() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b';' => return true,
            b',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn has_dynamic_plus_adjacent(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut r = end;
    while r < bytes.len() && bytes[r].is_ascii_whitespace() {
        r += 1;
    }
    if bytes.get(r) == Some(&b'+') && bytes.get(r + 1) != Some(&b'+') {
        r += 1;
        while r < bytes.len() && bytes[r].is_ascii_whitespace() {
            r += 1;
        }
        if let Some(&first) = bytes.get(r) {
            if !matches!(first, b'"' | b'\'' | b'`' | b';' | b')' | b',' | b'}')
                && !first.is_ascii_digit()
            {
                return true;
            }
        }
    }

    let mut l = start;
    while l > 0 && bytes[l - 1].is_ascii_whitespace() {
        l -= 1;
    }
    if l > 0 && bytes[l - 1] == b'+' && !(l >= 2 && matches!(bytes[l - 2], b'+' | b'=')) {
        l -= 1;
        while l > 0 && bytes[l - 1].is_ascii_whitespace() {
            l -= 1;
        }
        if l > 0 {
            let last = bytes[l - 1];
            if !matches!(last, b'"' | b'\'' | b'`' | b'(' | b',' | b'=' | b';')
                && !last.is_ascii_digit()
            {
                return true;
            }
        }
    }
    false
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

    #[test]
    fn db_004_v2_flags_string_built_sqli_across_languages() {
        let scanner = DbScanner::new();
        let cases: &[(&str, &str)] = &[
            (
                "src/a.js",
                "const q = \"SELECT * FROM users WHERE id = \" + userId;\n", // wolfgate:ignore DB-004
            ),
            (
                "src/a.ts",
                "const q = 'SELECT ' + cols + ' FROM users';\n", // wolfgate:ignore DB-004
            ),
            (
                "src/A.java",
                "String q = \"DELETE FROM users WHERE id = \" + req.getParameter(\"id\");\n", // wolfgate:ignore DB-004
            ),
            (
                "src/A.cs",
                "var q = \"UPDATE users SET name = '\" + name + \"' WHERE id = 1\";\n", // wolfgate:ignore DB-004
            ),
            (
                "src/a.py",
                "cursor.execute(\"SELECT * FROM users WHERE id = %s\" % user_id)\n", // wolfgate:ignore DB-004
            ),
            (
                "src/b.py",
                "q = \"INSERT INTO users (name) VALUES ('{}')\".format(name)\n", // wolfgate:ignore DB-004
            ),
            (
                "src/a.go",
                "q := fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", userID)\n", // wolfgate:ignore DB-004
            ),
            (
                "src/a.php",
                "$q = \"SELECT * FROM users WHERE id = $id\";\n", // wolfgate:ignore DB-004
            ),
            (
                "src/a.rb",
                "q = \"DELETE FROM sessions WHERE token = '#{tok}'\"\n", // wolfgate:ignore DB-004
            ),
        ];

        for (file, code) in cases {
            let findings = scanner.scan_file(Path::new(file), code);
            assert!(
                findings.iter().any(|f| f.id == "DB-004"),
                "expected DB-004 for {file}: {code}"
            );
        }

        // Verify secret-like values in DB-004 evidence are masked.
        // wolfgate:ignore DB-004
        let secret_sql = "const q = \"SELECT * FROM users WHERE password = '\" + pass + \"'\";\n";
        let secret_findings = scanner.scan_file(Path::new("src/auth.ts"), secret_sql);
        assert_eq!(secret_findings.len(), 1);
        assert!(
            secret_findings[0].evidence.contains("password =****")
                || secret_findings[0].evidence.contains("password=****")
        );
        assert!(!secret_findings[0].evidence.contains("pass +"));
    }

    #[test]
    fn db_004_v2_ignores_parameterized_queries_static_concat_and_prose() {
        let scanner = DbScanner::new();
        let cases: &[(&str, &str)] = &[
            (
                "src/a.ts",
                concat!(
                    "const a = \"SELECT * FROM users \" + \"WHERE id = $1\";\n",
                    "const b = \"SELECT * FROM users WHERE id = ?\";\n",
                    "const c = \"Please select \" + plan;\n",
                    "db.query(\"SELECT * FROM users WHERE name LIKE $1\", [\"%\" + term + \"%\"]);\n",
                    "// const d = \"SELECT * FROM users WHERE id = \" + userId;\n",
                ),
            ),
            (
                "src/A.java",
                "String q = \"SELECT * FROM users WHERE id = ?\";\n",
            ),
            (
                "src/a.py",
                concat!(
                    "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))\n",
                    "cursor.execute(\"SELECT * FROM users WHERE id = :id\", {\"id\": uid})\n",
                    "msg = \"Please select %s\" % plan\n",
                    "msg2 = \"Update {} now\".format(name)\n",
                ),
            ),
            (
                "src/a.go",
                concat!(
                    "db.Query(\"SELECT * FROM users WHERE id = $1\", userID)\n",
                    "msg := fmt.Sprintf(\"Please select %s\", plan)\n",
                    "staticQ := fmt.Sprintf(\"SELECT * FROM users WHERE pct = 100%%\")\n",
                ),
            ),
            (
                "src/a.php",
                concat!(
                    "$a = 'SELECT * FROM users WHERE id = $id';\n",
                    "$b = \"SELECT * FROM users WHERE id = $1\";\n",
                    "$c = \"SELECT * FROM users WHERE id = :id\";\n",
                    "$d = \"Please select $plan\";\n",
                ),
            ),
            (
                "src/a.rb",
                concat!(
                    "a = 'SELECT * FROM users WHERE id = #{user_id}'\n",
                    "b = \"SELECT * FROM users WHERE id = $1\"\n",
                    "c = \"Please select #{plan}\"\n",
                ),
            ),
        ];

        for (file, code) in cases {
            let findings: Vec<_> = scanner
                .scan_file(Path::new(file), code)
                .into_iter()
                .filter(|f| f.id == "DB-004")
                .collect();
            assert!(
                findings.is_empty(),
                "unexpected DB-004 for {file}: {findings:?}"
            );
        }
    }
}
