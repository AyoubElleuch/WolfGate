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
///
/// Route auth-guard checks (`AUTH-004`) use single-file line-window heuristics for
/// Express/Fastify/Hono/Koa, FastAPI/Flask 2+ HTTP-method decorators (`@app.get`,
/// `@router.post`, etc.), Flask `@app.route(..., methods=...)` (single-line, multi-line,
/// list/tuple/set), and Next.js App Router `route.{ts,js}` exported handlers.
/// Router-level `.use()` / `APIRouter(dependencies=...)` / `before_request` guards in the
/// same file suppress per-route findings. External guards in another file—such as Next.js
/// `middleware.ts`—are not visible to single-file scanning; suppress intentional cases with
/// `// wolfgate:ignore AUTH-004`.
pub struct ApiScanner {
    rules: Vec<CompiledApiRule>,
    plain_http_regex: Regex,
    express_route_regex: Regex,
    py_route_regex: Regex,
    flask_route_start_regex: Regex,
    flask_route_path_regex: Regex,
    flask_methods_regex: Regex,
    nextjs_handler_regex: Regex,
    auth_guard_regex: Regex,
    file_guard_regex: Regex,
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
        let express_route_regex =
            Regex::new(r#"(?i)\b(?:app|router|server|api)\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]"#)
                .expect("express route regex must be valid");
        let py_route_regex =
            Regex::new(r#"(?i)@\s*(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']"#)
                .expect("python route regex must be valid");
        let flask_route_start_regex =
            Regex::new(r"(?i)@\s*(?:app|router|bp|blueprint)\.route\s*\(")
                .expect("flask route start regex must be valid");
        let flask_route_path_regex = Regex::new(r#"^\s*(?:rule\s*=\s*)?["']([^"']+)["']"#)
            .expect("flask route path regex must be valid");
        let flask_methods_regex = Regex::new(r"(?i)\bmethods\s*=\s*[\[\({]([^\]\)\}]*)[\]\)}]")
            .expect("flask methods regex must be valid");
        let nextjs_handler_regex = Regex::new(
            r"(?i)\bexport\s+(?:(?:async\s+)?function\s+|(?:const|let|var)\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b",
        )
        .expect("nextjs handler regex must be valid");
        let auth_guard_regex = Regex::new(
            r"(?i)(?:\b(?:require_?auth|authenticate(?:d)?|auth_?middleware|auth_?guard|with_?auth|check_?auth|is_?authenticated|verify_?token|verify_?jwt|jwt_?required|jwt_?auth|login_?required|permission_?required|requires_?auth|requires_?role|get_?server_?session|get_?session|get_?current_?user|current_?user|get_?user|require_?user|require_?admin|require_?role|check_?role|protect|auth_?required|validate_?token|session_?auth|api_?key_?auth|authorization|x-api-key)\b|Security\s*\(|Depends\s*\([^)]*(?:auth|user|token|session|perm)|\bauth\s*\(\s*\))",
        )
        .expect("auth guard regex must be valid");
        let file_guard_regex = Regex::new(
            r"(?i)(?:\b(?:app|router|server|api)\.use\s*\([^)]*(?:auth|jwt|passport|protect|guard|verify)|\bAPIRouter\s*\([^)]*dependencies\s*=|\bbefore_request\b)",
        )
        .expect("file guard regex must be valid");

        Self {
            rules,
            plain_http_regex,
            express_route_regex,
            py_route_regex,
            flask_route_start_regex,
            flask_route_path_regex,
            flask_methods_regex,
            nextjs_handler_regex,
            auth_guard_regex,
            file_guard_regex,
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

        self.scan_route_auth_guards(path, &file_str, content, &mut findings);

        findings
    }
}

impl ApiScanner {
    fn scan_route_auth_guards(
        &self,
        path: &Path,
        file_str: &str,
        content: &str,
        findings: &mut Vec<Finding>,
    ) {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return;
        };
        let lower_ext = ext.to_ascii_lowercase();
        let is_js_ts = matches!(
            lower_ext.as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs"
        );
        let is_py = lower_ext == "py";
        if !is_js_ts && !is_py {
            return;
        }

        let lines: Vec<&str> = content.lines().collect();
        if lines
            .iter()
            .filter(|l| !is_comment_line(l, is_py))
            .any(|l| self.file_guard_regex.is_match(l))
        {
            return;
        }

        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, is_py) {
                continue;
            }
            let (methods, route_path, match_start, decorator_end) = if is_py {
                if let Some(caps) = self.py_route_regex.captures(line) {
                    let Some(full) = caps.get(0) else {
                        continue;
                    };
                    let method = caps
                        .get(1)
                        .map(|m| m.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    let path = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                    (vec![method], path, full.start(), idx)
                } else if let Some((path, methods, start_col, end_idx)) =
                    self.parse_flask_route_decorator(&lines, idx)
                {
                    (methods, path, start_col, end_idx)
                } else {
                    continue;
                }
            } else if let Some(caps) = self.express_route_regex.captures(line) {
                let Some(full) = caps.get(0) else {
                    continue;
                };
                let method = caps
                    .get(1)
                    .map(|m| m.as_str())
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let path = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                (vec![method], path, full.start(), idx)
            } else {
                continue;
            };

            if !methods
                .iter()
                .any(|method| route_needs_auth(method, &route_path))
            {
                continue;
            }

            let start = if is_py {
                let mut s = idx;
                while s > 0 && idx - s < 3 {
                    let prev = lines[s - 1].trim();
                    if prev.starts_with('@') {
                        s -= 1;
                    } else {
                        break;
                    }
                }
                s
            } else {
                idx
            };

            let end = if !is_py && line.trim_end().ends_with(");") && !line.contains('{') {
                idx + 1
            } else {
                let limit = (decorator_end + 10).min(lines.len());
                let mut e = decorator_end + 1;
                let mut saw_py_def = false;
                while e < limit {
                    let next_line = lines[e];
                    let trimmed = next_line.trim_start();
                    let next_is_route = if is_py {
                        self.py_route_regex.is_match(next_line)
                            || self.flask_route_start_regex.is_match(next_line)
                    } else {
                        self.express_route_regex.is_match(next_line)
                    };
                    if next_is_route {
                        break;
                    }
                    if is_py {
                        if saw_py_def
                            && (trimmed.starts_with('@')
                                || trimmed.starts_with("def ")
                                || trimmed.starts_with("async def "))
                        {
                            break;
                        }
                        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
                            saw_py_def = true;
                        }
                    }
                    e += 1;
                }
                e
            };

            let window: String = lines[start..end]
                .iter()
                .filter(|l| !is_comment_line(l, is_py))
                .copied()
                .collect::<Vec<&str>>()
                .join("\n");

            if self.auth_guard_regex.is_match(&window) {
                continue;
            }

            let method_label = methods.join(", ");
            let evidence = if decorator_end == idx {
                line.trim().to_string()
            } else {
                format!("{} ({method_label}): {route_path}", line.trim())
            };
            push_route_finding(
                findings,
                file_str,
                idx + 1,
                match_start + 1,
                &route_path,
                &method_label,
                &evidence,
            );
        }

        if let Some(route_path) = nextjs_route_path(file_str) {
            self.scan_nextjs_route_handlers(file_str, &lines, &route_path, findings);
        }
    }

    fn parse_flask_route_decorator(
        &self,
        lines: &[&str],
        start_idx: usize,
    ) -> Option<(String, Vec<String>, usize, usize)> {
        let m = self.flask_route_start_regex.find(lines[start_idx])?;
        let (args_text, end_idx) = collect_balanced_parens(lines, start_idx, m.end(), 12)?;
        let path_caps = self.flask_route_path_regex.captures(&args_text)?;
        let path = path_caps.get(1)?.as_str().to_string();
        let rest = &args_text[path_caps.get(0)?.end()..];
        let methods = parse_flask_methods(rest, &self.flask_methods_regex);
        Some((path, methods, m.start(), end_idx))
    }

    fn scan_nextjs_route_handlers(
        &self,
        file_str: &str,
        lines: &[&str],
        route_path: &str,
        findings: &mut Vec<Finding>,
    ) {
        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, false) {
                continue;
            }
            let Some(caps) = self.nextjs_handler_regex.captures(line) else {
                continue;
            };
            let Some(full) = caps.get(0) else {
                continue;
            };
            let method = caps
                .get(1)
                .map(|m| m.as_str())
                .unwrap_or("")
                .to_ascii_uppercase();
            if !route_needs_auth(&method, route_path) {
                continue;
            }

            let limit = (idx + 20).min(lines.len());
            let mut end = idx + 1;
            while end < limit {
                if self.nextjs_handler_regex.is_match(lines[end]) {
                    break;
                }
                end += 1;
            }
            let window: String = lines[idx..end]
                .iter()
                .filter(|l| !is_comment_line(l, false))
                .copied()
                .collect::<Vec<&str>>()
                .join("\n");
            if self.auth_guard_regex.is_match(&window) {
                continue;
            }

            push_route_finding(
                findings,
                file_str,
                idx + 1,
                full.start() + 1,
                route_path,
                &method,
                line.trim(),
            );
        }
    }
}

fn push_route_finding(
    findings: &mut Vec<Finding>,
    file_str: &str,
    line: usize,
    column: usize,
    route_path: &str,
    method_label: &str,
    evidence: &str,
) {
    let fingerprint = compute_fingerprint("AUTH-004", file_str, evidence);
    findings.push(Finding {
        id: "AUTH-004".to_string(),
        fingerprint,
        category: "auth".to_string(),
        severity: Severity::High,
        title: "API route missing authentication guard".to_string(),
        description: format!(
            "Route `{}` ({}) has no visible authentication middleware, decorator, or session check.",
            route_path, method_label
        ),
        remediation: String::from(
            "Attach an authentication guard/middleware or verify the caller's session or token before handling the request.",
        ),
        evidence: evidence.to_string(),
        location: Location {
            file: file_str.to_string(),
            line: Some(line),
            column: Some(column),
        },
    });
}

fn collect_balanced_parens(
    lines: &[&str],
    start_idx: usize,
    start_col: usize,
    max_lines: usize,
) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let end_limit = (start_idx + max_lines).min(lines.len());

    for (line_idx, raw_line) in lines.iter().enumerate().take(end_limit).skip(start_idx) {
        let slice = if line_idx == start_idx {
            &raw_line[start_col..]
        } else {
            out.push('\n');
            raw_line
        };
        let mut chars = slice.chars();
        while let Some(ch) = chars.next() {
            if let Some(q) = quote {
                out.push(ch);
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else if ch == q {
                    quote = None;
                }
                continue;
            }
            if ch == '#' {
                break;
            }
            if ch == '"' || ch == '\'' {
                quote = Some(ch);
                out.push(ch);
                continue;
            }
            if ch == '(' {
                depth += 1;
                out.push(ch);
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    return Some((out, line_idx));
                }
                out.push(ch);
            } else {
                out.push(ch);
            }
        }
        quote = None;
    }

    None
}

fn parse_flask_methods(rest: &str, methods_regex: &Regex) -> Vec<String> {
    let mut methods: Vec<String> = methods_regex
        .captures(rest)
        .and_then(|caps| caps.get(1))
        .map(|m| {
            m.as_str()
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|token| !token.is_empty())
                .map(str::to_ascii_uppercase)
                .filter(|token| {
                    matches!(
                        token.as_str(),
                        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if methods.is_empty() {
        methods.push("GET".to_string());
    }
    methods
}

fn nextjs_route_path(file_str: &str) -> Option<String> {
    let normalized = file_str.replace('\\', "/");
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    let (file_name, parent_segments) = segments.split_last()?;
    if !matches!(
        file_name.to_ascii_lowercase().as_str(),
        "route.ts" | "route.tsx" | "route.js" | "route.jsx"
    ) {
        return None;
    }
    let app_idx = parent_segments
        .iter()
        .rposition(|segment| segment.eq_ignore_ascii_case("app"))?;
    let mut route_segments = Vec::new();
    for segment in &parent_segments[app_idx + 1..] {
        if segment.starts_with('(') && segment.ends_with(')') {
            continue;
        }
        route_segments.push(*segment);
    }
    if route_segments.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", route_segments.join("/")))
    }
}

fn is_comment_line(line: &str, is_py: bool) -> bool {
    let trimmed = line.trim_start();
    if is_py {
        return trimmed.starts_with('#');
    }
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("*/")
        || trimmed.starts_with("* ")
        || trimmed == "*"
}

fn route_needs_auth(method: &str, route_path: &str) -> bool {
    let lower_path = route_path.to_ascii_lowercase();
    let segments: Vec<&str> = lower_path.split('/').filter(|s| !s.is_empty()).collect();

    const PUBLIC_SEGMENTS: &[&str] = &[
        "health",
        "healthz",
        "ready",
        "readyz",
        "live",
        "livez",
        "ping",
        "status",
        "metrics",
        "version",
        "login",
        "signin",
        "sign-in",
        "signup",
        "sign-up",
        "register",
        "logout",
        "oauth",
        "callback",
        "forgot-password",
        "reset-password",
        "public",
        "static",
        "assets",
        "docs",
        "swagger",
        "openapi",
        "favicon",
        "webhook",
    ];
    if segments.iter().any(|seg| PUBLIC_SEGMENTS.contains(seg)) {
        return false;
    }

    if matches!(
        method.to_ascii_lowercase().as_str(),
        "post" | "put" | "patch" | "delete"
    ) {
        return true;
    }

    const SENSITIVE_GET_SEGMENTS: &[&str] = &[
        "admin",
        "internal",
        "private",
        "account",
        "profile",
        "users",
        "billing",
        "payments",
        "orders",
        "settings",
        "keys",
        "secrets",
        "tokens",
        "roles",
        "permissions",
    ];
    segments
        .iter()
        .any(|seg| SENSITIVE_GET_SEGMENTS.contains(seg))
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
        let content = concat!(
            // wolfgate:ignore API-001 API-003
            "const client = { rejectUnauthorized: false, origin: \"*\", timeout: 0 };\n",
            // wolfgate:ignore API-001
            "const url = \"http://api.production.acme.io/v1/users\";\n"
        );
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
            concat!(
                "const JWT_SECRET = \"{}\";\n",
                // wolfgate:ignore AUTH-002
                "const cookie = {{ httpOnly: false, sameSite: \"none\" }};\n",
                // wolfgate:ignore AUTH-003
                "const req = \"https://api.acme.io/me?access_token={}\";\n"
            ),
            fake_jwt, fake_tok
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
            .scan_file(Path::new("README.md"), "http://api.acme.io") // wolfgate:ignore API-001
            .is_empty());
    }

    #[test]
    fn flags_unguarded_routes_and_allows_guarded_or_public_routes() {
        let scanner = ApiScanner::new();
        let js_routes = "\
app.get(\"/health\", healthHandler);
app.post(\"/auth/login\", loginHandler);
app.delete(\"/api/users/:id\", deleteUser);
app.get(\"/admin/audit\", listAuditLogs);
app.post(\"/api/login-history\", recordLogin);
app.post(\"/api/orders\", requireAuth, createOrder);
app.get(\"/\", homeHandler);
";
        let js_findings = scanner.scan_file(Path::new("src/routes.ts"), js_routes);
        let auth4: Vec<_> = js_findings.iter().filter(|f| f.id == "AUTH-004").collect();
        assert_eq!(auth4.len(), 3);
        assert_eq!(auth4[0].location.line, Some(3));
        assert_eq!(auth4[1].location.line, Some(4));
        assert_eq!(auth4[2].location.line, Some(5));

        let py_routes = "\
@app.post(\"/api/items\")
def create_item(payload: dict):
    return payload

@login_required
@app.delete(\"/api/items/<id>\")
def delete_item(id: int):
    return id
";
        let py_findings = scanner.scan_file(Path::new("app/views.py"), py_routes);
        assert_eq!(py_findings.len(), 1);
        assert_eq!(py_findings[0].id, "AUTH-004");
        assert_eq!(py_findings[0].location.line, Some(1));

        let router_guarded = "\
router.use(authMiddleware);
router.delete(\"/api/users/:id\", deleteUser);
";
        assert!(scanner
            .scan_file(Path::new("src/admin.ts"), router_guarded)
            .is_empty());
    }

    #[test]
    fn flags_flask_route_decorators_and_nextjs_app_handlers() {
        let scanner = ApiScanner::new();
        let flask_routes = "\
@app.route(\"/health\", methods=[\"GET\"])
def health():
    return \"ok\"

@app.route(\"/api/items\", methods=[\"POST\"])
def create_item():
    return \"ok\"

@login_required
@app.route(\"/api/items/<id>\", methods=[\"DELETE\"])
def delete_item(id):
    return id

@app.route(\"/admin/users\", methods=[\"GET\", \"POST\"])
def admin_users():
    return \"ok\"
";
        let flask_findings = scanner.scan_file(Path::new("app/views.py"), flask_routes);
        let flask_auth4: Vec<_> = flask_findings
            .iter()
            .filter(|f| f.id == "AUTH-004")
            .collect();
        assert_eq!(flask_auth4.len(), 2);
        assert_eq!(flask_auth4[0].location.line, Some(5));
        assert_eq!(flask_auth4[1].location.line, Some(14));
        assert!(flask_auth4[1].description.contains("(GET, POST)"));

        let next_routes = "\
export async function POST(request: Request) {
  return Response.json({ ok: true });
}

export async function GET() {
  const session = await getServerSession();
  return Response.json(session);
}

export const DELETE = async () => {
  return new Response(null, { status: 204 });
};
";
        let next_findings = scanner.scan_file(Path::new("app/api/users/route.ts"), next_routes);
        let next_auth4: Vec<_> = next_findings
            .iter()
            .filter(|f| f.id == "AUTH-004")
            .collect();
        assert_eq!(next_auth4.len(), 2);
        assert_eq!(next_auth4[0].location.line, Some(1));
        assert!(next_auth4[0].description.contains("(POST)"));
        assert_eq!(next_auth4[1].location.line, Some(10));
        assert!(next_auth4[1].description.contains("(DELETE)"));

        let public_next = "\
export async function GET() {
  return Response.json({ ok: true });
}
";
        assert!(scanner
            .scan_file(Path::new("app/api/health/route.ts"), public_next)
            .is_empty());

        let root_get = "\
export async function GET() {
  return Response.json({ ok: true });
}
";
        assert!(scanner
            .scan_file(Path::new("app/route.ts"), root_get)
            .is_empty());

        let root_next = "\
export async function POST(request: Request) {
  return new Response(null, { status: 204 });
}
";
        let root_findings = scanner.scan_file(Path::new("app/route.ts"), root_next);
        let root_auth4: Vec<_> = root_findings
            .iter()
            .filter(|f| f.id == "AUTH-004")
            .collect();
        assert_eq!(root_auth4.len(), 1);
        assert_eq!(root_auth4[0].location.line, Some(1));
    }

    #[test]
    fn parses_flask_tuple_and_multiline_route_decorators() {
        let scanner = ApiScanner::new();
        let flask_routes = "\
@app.route(\"/api/items\", methods=(\"POST\",))
def create_item():
    return \"ok\"

@app.route(
    \"/api/orders\",  # endpoint (v1)
    methods=(\"PUT\", \"DELETE\"),
)
def update_order():
    return \"ok\"

@app.route(
    \"/api/guarded\",
    methods=(\"POST\",),
)
@login_required
def guarded_post():
    return \"ok\"

@app.route(
    \"/api/public\",
    methods=(\"GET\",),
)
def public_get():
    return \"ok\"
";
        let findings = scanner.scan_file(Path::new("app/views.py"), flask_routes);
        let auth4: Vec<_> = findings.iter().filter(|f| f.id == "AUTH-004").collect();
        assert_eq!(auth4.len(), 2);
        assert_eq!(auth4[0].location.line, Some(1));
        assert!(auth4[0].description.contains("(POST)"));
        assert_eq!(auth4[1].location.line, Some(5));
        assert!(auth4[1].description.contains("(PUT, DELETE)"));
    }
}
