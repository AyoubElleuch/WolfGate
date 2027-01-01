//! Backend API route authentication-guard scanner (`AUTH-004`).
//!
//! Covers Express/Fastify/Hono/Koa, FastAPI/Flask (`@app.get`, `@app.route`),
//! Next.js App Router (`app/**/route.{ts,js}`), Ruby on Rails (`skip_before_action`),
//! Go (`gin`, `echo`, `chi`), and PHP Laravel (`Route::*`).

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::project::ProjectContext;
use regex::Regex;
use std::path::Path;
use std::sync::Arc;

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

/// Single-file line-window route auth-guard analyzer (`AUTH-004`).
pub struct RouteGuardScanner {
    express_route_regex: Regex,
    py_route_regex: Regex,
    flask_route_start_regex: Regex,
    flask_route_path_regex: Regex,
    flask_methods_regex: Regex,
    nextjs_handler_regex: Regex,
    rails_skip_auth_regex: Regex,
    rails_only_actions_regex: Regex,
    go_route_regex: Regex,
    go_file_guard_regex: Regex,
    laravel_route_regex: Regex,
    laravel_file_guard_regex: Regex,
    laravel_inline_middleware_regex: Regex,
    auth_guard_regex: Regex,
    file_guard_regex: Regex,
    project: Option<Arc<ProjectContext>>,
}

impl Default for RouteGuardScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteGuardScanner {
    /// Creates a route auth-guard scanner with compiled framework patterns.
    pub fn new() -> Self {
        Self {
            express_route_regex: Regex::new(
                r#"(?i)\b(?:app|router|server|api)\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]"#,
            )
            .expect("express route regex must be valid"),
            py_route_regex: Regex::new(
                r#"(?i)@\s*(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']"#,
            )
            .expect("python route regex must be valid"),
            flask_route_start_regex: Regex::new(r"(?i)@\s*(?:app|router|bp|blueprint)\.route\s*\(")
                .expect("flask route start regex must be valid"),
            flask_route_path_regex: Regex::new(r#"^\s*(?:rule\s*=\s*)?["']([^"']+)["']"#)
                .expect("flask route path regex must be valid"),
            flask_methods_regex: Regex::new(r"(?i)\bmethods\s*=\s*[\[\({]([^\]\)\}]*)[\]\)}]")
                .expect("flask methods regex must be valid"),
            nextjs_handler_regex: Regex::new(
                r"(?i)\bexport\s+(?:(?:async\s+)?function\s+|(?:const|let|var)\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b",
            )
            .expect("nextjs handler regex must be valid"),
            rails_skip_auth_regex: Regex::new(
                r"(?i)\bskip_before_(?:action|filter)\s+:([a-z0-9_?!]*(?:auth|login|user|session|token|admin|role|perm|authenticity)[a-z0-9_?!]*)",
            )
            .expect("rails skip_before_action regex must be valid"),
            rails_only_actions_regex: Regex::new(r"(?i)\bonly\s*:\s*(?:\[([^\]]+)\]|(%i\[[^\]]+\])|:([a-z0-9_]+))")
                .expect("rails only actions regex must be valid"),
            go_route_regex: Regex::new(
                r#"\b[A-Za-z_][A-Za-z0-9_]*\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*["`](/[^"`]*)["`]"#,
            )
            .expect("go route regex must be valid"),
            go_file_guard_regex: Regex::new(
                r"(?i)\.(?:Use|Group)\s*\([^)]*(?:auth|jwt|token|session|guard|protect|verify|rbac|acl|login)",
            )
            .expect("go file guard regex must be valid"),
            laravel_route_regex: Regex::new(
                r#"(?i)\bRoute::(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]"#,
            )
            .expect("laravel route regex must be valid"),
            laravel_file_guard_regex: Regex::new(
                r#"(?i)\bRoute::middleware\s*\([^)]*(?:auth|sanctum|passport|jwt|verified|can:|role|permission)"#,
            )
            .expect("laravel file guard regex must be valid"),
            laravel_inline_middleware_regex: Regex::new(
                r#"(?i)(?:->\s*middleware\s*\([^)]*(?:auth|sanctum|passport|jwt|verified|can:|role|permission)|['"]middleware['"]\s*=>\s*[^;\n]*(?:auth|sanctum|passport|jwt|verified|can:|role|permission))"#,
            )
            .expect("laravel inline middleware regex must be valid"),
            auth_guard_regex: Regex::new(
                r"(?i)(?:\b(?:require_?(?:auth|access|session|admin|user|role)|require(?:_|[a-ce-z])[a-z0-9_]*(?:auth|access|session|admin|user|role)[a-z0-9_]*|authenticate(?:d)?|auth_?middleware|auth_?guard|with_?auth|check_?auth|is_?authenticated|get_?authenticated[a-z0-9_]*|verify_?[a-z0-9_]*auth[a-z0-9_]*|verify_?token|verify_?jwt|jwt_?required|jwt_?auth|login_?required|permission_?required|requires_?auth|requires_?role|get_?server_?session|get_?session|get_?current_?user|current_?user|get_?user|check_?role|protect|auth_?required|validate_?token|session_?auth|api_?key_?auth|authorization|x-api-key)\b|Security\s*\(|Depends\s*\([^)]*(?:auth|user|token|session|perm)|\bauth\s*\(\s*\))",
            )
            .expect("auth guard regex must be valid"),
            file_guard_regex: Regex::new(
                r"(?i)(?:\b(?:app|router|server|api)\.use\s*\([^)]*(?:auth|jwt|passport|protect|guard|verify)|\bAPIRouter\s*\([^)]*dependencies\s*=|\bbefore_request\b)",
            )
            .expect("file guard regex must be valid"),
            project: None,
        }
    }

    /// Attaches a shared [`ProjectContext`] for cross-file middleware and router checks.
    pub fn with_project_context(mut self, project: Option<Arc<ProjectContext>>) -> Self {
        self.project = project;
        self
    }

    /// Returns the attached [`ProjectContext`], if any.
    pub fn project_context(&self) -> Option<&ProjectContext> {
        self.project.as_deref()
    }

    /// Scans a single source file for unguarded API routes and appends `AUTH-004` findings.
    pub fn scan_file(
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
        let lines: Vec<&str> = content.lines().collect();

        match lower_ext.as_str() {
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
                self.scan_js_or_py_routes(file_str, &lines, false, findings);
                if let Some(route_path) = nextjs_route_path(file_str) {
                    self.scan_nextjs_route_handlers(file_str, &lines, &route_path, findings);
                }
            }
            "py" => self.scan_js_or_py_routes(file_str, &lines, true, findings),
            "rb" => self.scan_rails_routes(file_str, &lines, findings),
            "go" => self.scan_go_routes(file_str, &lines, findings),
            "php" => self.scan_laravel_routes(file_str, &lines, findings),
            _ => {}
        }
    }

    fn scan_js_or_py_routes(
        &self,
        file_str: &str,
        lines: &[&str],
        is_py: bool,
        findings: &mut Vec<Finding>,
    ) {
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
                    self.parse_flask_route_decorator(lines, idx)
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
        if lines
            .iter()
            .filter(|l| !is_comment_line(l, false))
            .any(|l| self.file_guard_regex.is_match(l))
        {
            return;
        }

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

    fn scan_rails_routes(&self, file_str: &str, lines: &[&str], findings: &mut Vec<Finding>) {
        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, true) {
                continue;
            }
            let Some(caps) = self.rails_skip_auth_regex.captures(line) else {
                continue;
            };
            let Some(full) = caps.get(0) else {
                continue;
            };
            let callback = caps.get(1).map(|m| m.as_str()).unwrap_or("auth");

            if let Some(only_caps) = self.rails_only_actions_regex.captures(line) {
                let raw_list = only_caps
                    .get(1)
                    .or_else(|| only_caps.get(2))
                    .or_else(|| only_caps.get(3))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                let actions: Vec<String> = raw_list
                    .trim_start_matches("%i[")
                    .trim_end_matches(']')
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect();
                if !actions.is_empty()
                    && actions
                        .iter()
                        .all(|action| PUBLIC_SEGMENTS.contains(&action.as_str()))
                {
                    continue;
                }
            }

            let trimmed = line.trim();
            let fingerprint = compute_fingerprint("AUTH-004", file_str, trimmed);
            findings.push(Finding {
                id: "AUTH-004".to_string(),
                fingerprint,
                category: "auth".to_string(),
                severity: Severity::High,
                title: "Rails controller skips authentication callback".to_string(),
                description: format!(
                    "`skip_before_action :{callback}` disables authentication checks on controller actions."
                ),
                remediation: String::from(
                    "Keep authentication callbacks enabled or scope `only:` strictly to public endpoints.",
                ),
                evidence: trimmed.to_string(),
                location: Location {
                    file: file_str.to_string(),
                    line: Some(idx + 1),
                    column: Some(full.start() + 1),
                },
            });
        }
    }

    fn scan_go_routes(&self, file_str: &str, lines: &[&str], findings: &mut Vec<Finding>) {
        if lines
            .iter()
            .filter(|l| !is_comment_line(l, false))
            .any(|l| self.go_file_guard_regex.is_match(l))
        {
            return;
        }

        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, false) {
                continue;
            }
            let Some(caps) = self.go_route_regex.captures(line) else {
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
            let route_path = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if !route_needs_auth(&method, route_path) {
                continue;
            }
            if self.auth_guard_regex.is_match(line) {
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

    fn scan_laravel_routes(&self, file_str: &str, lines: &[&str], findings: &mut Vec<Finding>) {
        if lines
            .iter()
            .filter(|l| !is_php_comment(l))
            .any(|l| self.laravel_file_guard_regex.is_match(l))
        {
            return;
        }

        for (idx, line) in lines.iter().enumerate() {
            if is_php_comment(line) {
                continue;
            }
            let Some(caps) = self.laravel_route_regex.captures(line) else {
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
            let route_path = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if !route_needs_auth(&method, route_path) {
                continue;
            }

            let limit = (idx + 4).min(lines.len());
            let mut end = idx + 1;
            while end < limit {
                if self.laravel_route_regex.is_match(lines[end]) {
                    break;
                }
                end += 1;
            }
            let window: String = lines[idx..end]
                .iter()
                .filter(|l| !is_php_comment(l))
                .copied()
                .collect::<Vec<&str>>()
                .join("\n");
            if self.laravel_inline_middleware_regex.is_match(&window)
                || self.auth_guard_regex.is_match(&window)
            {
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
    let end_limit = start_idx.saturating_add(max_lines).min(lines.len());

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

fn is_php_comment(line: &str) -> bool {
    is_comment_line(line, false) || line.trim_start().starts_with('#')
}

fn is_comment_line(line: &str, is_hash_lang: bool) -> bool {
    let trimmed = line.trim_start();
    if is_hash_lang {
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

    if segments.iter().any(|seg| PUBLIC_SEGMENTS.contains(seg)) {
        return false;
    }

    if matches!(
        method.to_ascii_lowercase().as_str(),
        "post" | "put" | "patch" | "delete"
    ) {
        return true;
    }

    segments
        .iter()
        .any(|seg| SENSITIVE_GET_SEGMENTS.contains(seg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_rails_go_and_laravel_unguarded_routes_with_suppression() {
        let scanner = RouteGuardScanner::new();

        let rails = "\
class UsersController < ApplicationController
  skip_before_action :authenticate_user!
  skip_before_action :authenticate_user!, only: [:login, :health]
end
";
        let mut rails_findings = Vec::new();
        scanner.scan_file(
            Path::new("app/controllers/users_controller.rb"),
            "app/controllers/users_controller.rb",
            rails,
            &mut rails_findings,
        );
        assert_eq!(rails_findings.len(), 1);
        assert_eq!(rails_findings[0].id, "AUTH-004");
        assert_eq!(rails_findings[0].location.line, Some(2));

        let go_unguarded = "\
package main
func register(r *gin.Engine) {
    r.GET(\"/health\", healthHandler)
    r.POST(\"/api/orders\", createOrder)
    r.Get(\"/admin/users\", listUsers)
    r.DELETE(\"/api/items/:id\", requireAuth, deleteItem)
}
";
        let mut go_findings = Vec::new();
        scanner.scan_file(
            Path::new("internal/routes.go"),
            "internal/routes.go",
            go_unguarded,
            &mut go_findings,
        );
        assert_eq!(go_findings.len(), 2);
        assert_eq!(go_findings[0].location.line, Some(4));
        assert_eq!(go_findings[1].location.line, Some(5));

        let go_guarded = "\
package main
func register(r *gin.Engine) {
    r.Use(authMiddleware())
    r.POST(\"/api/orders\", createOrder)
}
";
        let mut go_guarded_findings = Vec::new();
        scanner.scan_file(
            Path::new("internal/guarded.go"),
            "internal/guarded.go",
            go_guarded,
            &mut go_guarded_findings,
        );
        assert!(go_guarded_findings.is_empty());

        let laravel = "\
<?php
# Route::middleware(['auth:sanctum'])
Route::get('/health', [HealthController::class, 'index']);
Route::post('/api/orders', [OrderController::class, 'store'])->middleware('throttle:60,1');
Route::delete('/api/orders/{id}', [OrderController::class, 'destroy'])->middleware('auth:sanctum');
";
        let mut laravel_findings = Vec::new();
        scanner.scan_file(
            Path::new("routes/api.php"),
            "routes/api.php",
            laravel,
            &mut laravel_findings,
        );
        assert_eq!(laravel_findings.len(), 1);
        assert_eq!(laravel_findings[0].location.line, Some(4));

        let laravel_grouped = "\
<?php
Route::middleware(['auth:sanctum'])->group(function () {
    Route::post('/api/orders', [OrderController::class, 'store']);
});
";
        let mut laravel_grouped_findings = Vec::new();
        scanner.scan_file(
            Path::new("routes/protected.php"),
            "routes/protected.php",
            laravel_grouped,
            &mut laravel_grouped_findings,
        );
        assert!(laravel_grouped_findings.is_empty());
    }
}
