//! Backend API route authentication-guard scanner (`AUTH-004`).
//!
//! Covers Express/Fastify/Hono/Koa, FastAPI/Flask (`@app.get`, `@app.route`),
//! Next.js App Router (`app/**/route.{ts,js}`), Ruby on Rails (`skip_before_action`),
//! Go (`gin`, `echo`, `chi`), and PHP Laravel (`Route::*`).

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::project::ProjectContext;
use regex::Regex;
use std::path::Path;
use std::sync::{Arc, OnceLock};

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
                r#"(?i)\b(app|router|server|api|[a-z_$][a-z0-9_$]*router)\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]"#,
            )
            .expect("express route regex must be valid"),
            py_route_regex: Regex::new(
                r#"(?i)@\s*([a-z_][a-z0-9_]*)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']*)["']"#,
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
                r"(?i)\bbefore_request\b",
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
        if is_py
            && lines
                .iter()
                .filter(|l| !is_comment_line(l, true))
                .any(|l| self.file_guard_regex.is_match(l))
        {
            return;
        }

        let local_express_uses = if is_py {
            Vec::new()
        } else {
            let joined = lines.join("\n");
            let stripped = strip_js_comments(&joined, false);
            let stripped_lines: Vec<String> = stripped.lines().map(str::to_string).collect();
            let refs: Vec<&str> = stripped_lines.iter().map(String::as_str).collect();
            parse_express_uses(&refs)
        };
        let local_fastapi_routers = if is_py {
            parse_fastapi_routers(lines)
        } else {
            std::collections::HashMap::new()
        };
        let mut cross_file_mount_guarded: Option<bool> = None;
        let mut py_cross_file_cache: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();

        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, is_py) {
                continue;
            }
            let (receiver, methods, route_path, match_start, decorator_end) = if is_py {
                if let Some(caps) = self.py_route_regex.captures(line) {
                    let Some(full) = caps.get(0) else {
                        continue;
                    };
                    let recv = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                    let method = caps
                        .get(2)
                        .map(|m| m.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    let raw_path = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let path = combine_fastapi_prefix(
                        local_fastapi_routers
                            .get(&recv)
                            .and_then(|r| r.prefix.as_deref()),
                        raw_path,
                    );
                    (recv, vec![method], path, full.start(), idx)
                } else if let Some((path, methods, start_col, end_idx)) =
                    self.parse_flask_route_decorator(lines, idx)
                {
                    (String::new(), methods, path, start_col, end_idx)
                } else {
                    continue;
                }
            } else if let Some(caps) = self.express_route_regex.captures(line) {
                let Some(full) = caps.get(0) else {
                    continue;
                };
                let recv = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                let method = caps
                    .get(2)
                    .map(|m| m.as_str())
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let path = caps.get(3).map(|m| m.as_str()).unwrap_or("").to_string();
                (recv, vec![method], path, full.start(), idx)
            } else {
                continue;
            };

            if !methods
                .iter()
                .any(|method| route_needs_auth(method, &route_path))
            {
                continue;
            }

            if !is_py
                && express_route_guarded_locally(&local_express_uses, &receiver, &route_path, idx)
            {
                continue;
            }
            if is_py
                && local_fastapi_routers
                    .get(&receiver)
                    .is_some_and(|r| r.has_auth_dep)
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
                            || is_express_use_line(next_line)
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

            if !is_py {
                let mounted_guarded = *cross_file_mount_guarded.get_or_insert_with(|| {
                    self.project
                        .as_deref()
                        .is_some_and(|p| express_router_guarded_by_mounts(p, file_str))
                });
                if mounted_guarded {
                    continue;
                }
            } else if !receiver.is_empty() {
                let included_guarded =
                    *py_cross_file_cache
                        .entry(receiver.clone())
                        .or_insert_with(|| {
                            self.project.as_deref().is_some_and(|p| {
                                fastapi_router_guarded_by_includes(p, file_str, &receiver)
                            })
                        });
                if included_guarded {
                    continue;
                }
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
        if self.nextjs_middleware_guards_route(file_str, route_path) {
            return;
        }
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

    fn nextjs_middleware_guards_route(&self, file_str: &str, route_path: &str) -> bool {
        let Some(project) = self.project.as_deref() else {
            return false;
        };
        let Some(mw_content) = find_nextjs_middleware(project, file_str) else {
            return false;
        };
        if !middleware_has_concrete_auth(&mw_content) {
            return false;
        }
        middleware_matches_route(&mw_content, route_path)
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

struct FastApiRouterInfo {
    prefix: Option<String>,
    has_auth_dep: bool,
}

fn parse_fastapi_routers(lines: &[&str]) -> std::collections::HashMap<String, FastApiRouterInfo> {
    static ROUTER_DEF_RE: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();

    let def_re = ROUTER_DEF_RE.get_or_init(|| {
        Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:fastapi\.)?APIRouter\s*\(")
            .expect("fastapi router def regex valid")
    });
    let prefix_re = PREFIX_RE.get_or_init(|| {
        Regex::new(r#"\bprefix\s*=\s*["']([^"']*)["']"#).expect("fastapi prefix regex valid")
    });

    let mut routers = std::collections::HashMap::new();
    for (idx, line) in lines.iter().enumerate() {
        if is_comment_line(line, true) {
            continue;
        }
        let Some(caps) = def_re.captures(line) else {
            continue;
        };
        let Some(full) = caps.get(0) else {
            continue;
        };
        let var = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
        let Some((args, _)) = collect_balanced_parens(lines, idx, full.end(), 12) else {
            continue;
        };
        let prefix = prefix_re
            .captures(&args)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let has_auth_dep = fastapi_args_have_auth_dep(&args);
        routers.insert(
            var,
            FastApiRouterInfo {
                prefix,
                has_auth_dep,
            },
        );
    }
    routers
}

fn combine_fastapi_prefix(prefix: Option<&str>, route_path: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => {
            let p_trim = p.trim_end_matches('/');
            if route_path.is_empty() || route_path == "/" {
                if p_trim.is_empty() {
                    "/".to_string()
                } else {
                    p_trim.to_string()
                }
            } else if route_path.starts_with('/') {
                format!("{p_trim}{route_path}")
            } else {
                format!("{p_trim}/{route_path}")
            }
        }
        _ => route_path.to_string(),
    }
}

fn fastapi_args_have_auth_dep(args: &str) -> bool {
    static DEPS_RE: OnceLock<Regex> = OnceLock::new();
    static AUTH_DEP_RE: OnceLock<Regex> = OnceLock::new();

    let deps_re = DEPS_RE
        .get_or_init(|| Regex::new(r"\bdependencies\s*=\s*\[").expect("fastapi deps regex valid"));
    let Some(m) = deps_re.find(args) else {
        return false;
    };
    let rest = &args[m.end()..];
    let mut depth = 1usize;
    let mut end = rest.len();
    for (idx, b) in rest.bytes().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end = idx;
                    break;
                }
            }
            _ => {}
        }
    }
    let deps_body = &rest[..end];
    let auth_re = AUTH_DEP_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:Security\s*\(|Depends\s*\([^)]*(?:auth|user|token|session|perm|role|jwt|admin|login|guard|protect|verify|api_?key))",
        )
        .expect("fastapi auth dep regex valid")
    });
    auth_re.is_match(deps_body)
}

fn fastapi_router_guarded_by_includes(
    project: &ProjectContext,
    target_file: &str,
    router_var: &str,
) -> bool {
    static INCLUDE_RE: OnceLock<Regex> = OnceLock::new();
    let include_re = INCLUDE_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\.include_router\s*\(")
            .expect("fastapi include_router regex valid")
    });

    let norm_target = target_file.replace('\\', "/");
    let norm_target = norm_target.trim_start_matches("./");
    let mut guarded = 0usize;
    let mut unguarded = 0usize;

    for rel in project.list_files() {
        if rel == norm_target {
            continue;
        }
        if !Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
        {
            continue;
        }
        let Some(content) = project.read(rel) else {
            continue;
        };
        let refs = find_py_router_refs(rel, &content, norm_target, router_var);
        if refs.is_empty() {
            continue;
        }

        let lines: Vec<&str> = content.lines().collect();
        let parent_routers = parse_fastapi_routers(&lines);
        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line, true) {
                continue;
            }
            for caps in include_re.captures_iter(line) {
                let Some(full) = caps.get(0) else {
                    continue;
                };
                let parent_var = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let Some((args_body, _)) = collect_balanced_parens(&lines, idx, full.end(), 12)
                else {
                    continue;
                };
                let args = split_top_level_args(&args_body);
                let Some(first_arg) = args.first() else {
                    continue;
                };
                let target_expr = first_arg
                    .split_once('=')
                    .map(|(_, v)| v.trim())
                    .unwrap_or(first_arg.trim());
                if !refs.iter().any(|r| r == target_expr) {
                    continue;
                }
                let parent_guarded = parent_routers
                    .get(parent_var)
                    .is_some_and(|r| r.has_auth_dep);
                if fastapi_args_have_auth_dep(&args_body) || parent_guarded {
                    guarded += 1;
                } else {
                    unguarded += 1;
                }
            }
        }
    }

    guarded > 0 && unguarded == 0
}

fn find_py_router_refs(
    importer_rel: &str,
    content: &str,
    target_rel: &str,
    router_var: &str,
) -> Vec<String> {
    static FROM_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static IMPORT_MOD_RE: OnceLock<Regex> = OnceLock::new();
    let from_re = FROM_IMPORT_RE.get_or_init(|| {
        Regex::new(r"^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import\s+(.+)$")
            .expect("py from-import regex valid")
    });
    let mod_re = IMPORT_MOD_RE.get_or_init(|| {
        Regex::new(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?")
            .expect("py import regex valid")
    });

    let mut refs = Vec::new();
    for line in content.lines() {
        let code = line.split('#').next().unwrap_or("");
        if let Some(caps) = from_re.captures(code) {
            let module = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let items = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let items = items.trim().trim_matches(|c| c == '(' || c == ')');

            if py_module_resolves_to(importer_rel, module, target_rel) {
                for item in items.split(',') {
                    let (orig, alias) = match item.split_once(" as ") {
                        Some((o, a)) => (o.trim(), a.trim()),
                        None => (item.trim(), item.trim()),
                    };
                    if orig == router_var && !alias.is_empty() {
                        refs.push(alias.to_string());
                    }
                }
            } else {
                // Handle `from .routes import users` -> `users.<router_var>`.
                for item in items.split(',') {
                    let (orig, alias) = match item.split_once(" as ") {
                        Some((o, a)) => (o.trim(), a.trim()),
                        None => (item.trim(), item.trim()),
                    };
                    let joined = if module.ends_with('.') {
                        format!("{module}{orig}")
                    } else {
                        format!("{module}.{orig}")
                    };
                    if !orig.is_empty()
                        && !alias.is_empty()
                        && py_module_resolves_to(importer_rel, &joined, target_rel)
                    {
                        refs.push(format!("{alias}.{router_var}"));
                    }
                }
            }
        } else if let Some(caps) = mod_re.captures(code) {
            let module = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let alias = caps.get(2).map(|m| m.as_str()).unwrap_or(module);
            if py_module_resolves_to(importer_rel, module, target_rel) {
                refs.push(format!("{alias}.{router_var}"));
            }
        }
    }
    refs
}

fn py_module_resolves_to(importer_rel: &str, module: &str, target_rel: &str) -> bool {
    let target_no_ext = target_rel
        .strip_suffix("/__init__.py")
        .or_else(|| target_rel.strip_suffix(".py"))
        .unwrap_or(target_rel);

    let leading_dots = module.bytes().take_while(|&b| b == b'.').count();
    let rest = &module[leading_dots..];

    let resolved = if leading_dots > 0 {
        let mut parts: Vec<&str> = importer_rel
            .rsplit_once('/')
            .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        for _ in 1..leading_dots {
            if parts.pop().is_none() {
                return false;
            }
        }
        for seg in rest.split('.').filter(|s| !s.is_empty()) {
            parts.push(seg);
        }
        parts.join("/")
    } else {
        rest.replace('.', "/")
    };

    if resolved.is_empty() {
        return false;
    }
    resolved == target_no_ext
        || target_no_ext
            .strip_suffix(&resolved)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

struct ExpressUseCall {
    line_idx: usize,
    receiver: String,
    prefix: Option<String>,
    args: Vec<String>,
    has_auth: bool,
}

fn parse_express_uses(lines: &[&str]) -> Vec<ExpressUseCall> {
    static USE_RE: OnceLock<Regex> = OnceLock::new();
    let use_re = USE_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.use\s*\(").expect("express use regex valid")
    });

    let mut uses = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if is_comment_line(line, false) {
            continue;
        }
        for caps in use_re.captures_iter(line) {
            let Some(full) = caps.get(0) else {
                continue;
            };
            let receiver = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
            let Some((raw_args, _)) = collect_balanced_parens(lines, idx, full.end(), 6) else {
                continue;
            };
            let args = split_top_level_args(&raw_args);
            if args.is_empty() {
                continue;
            }
            let (prefix, mw_args) = match extract_js_string_literal(&args[0]) {
                Some(p) if p.starts_with('/') => (Some(p), &args[1..]),
                _ => (None, &args[..]),
            };
            let has_auth = mw_args.iter().any(|a| is_express_auth_middleware(a));
            uses.push(ExpressUseCall {
                line_idx: idx,
                receiver,
                prefix,
                args: mw_args.to_vec(),
                has_auth,
            });
        }
    }
    uses
}

fn split_top_level_args(raw: &str) -> Vec<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q != b'`' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let part = raw[start..i].trim();
                if !part.is_empty() {
                    out.push(part.to_string());
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = raw[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn is_express_use_line(line: &str) -> bool {
    static USE_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let re = USE_LINE_RE.get_or_init(|| {
        Regex::new(r"\b[A-Za-z_$][A-Za-z0-9_$]*\.use\s*\(").expect("express use line regex valid")
    });
    !is_comment_line(line, false) && re.is_match(line)
}

fn is_express_auth_middleware(arg: &str) -> bool {
    static AUTH_MW_RE: OnceLock<Regex> = OnceLock::new();
    static ROUTER_IDENT_RE: OnceLock<Regex> = OnceLock::new();

    // Inspect only the middleware callee/identifier before any `(` argument list so
    // non-auth calls like `cors({ allowedHeaders: ['Authorization'] })` never match.
    let callee = arg.split('(').next().unwrap_or("").trim();
    if callee.is_empty() {
        return false;
    }
    let lower = callee.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "session" | "cookiesession" | "expresssession" | "passport.initialize" | "passport.session"
    ) {
        return false;
    }
    let router_re = ROUTER_IDENT_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|\.)[a-z0-9_$]*(?:router|routes)$").expect("router ident regex valid")
    });
    if router_re.is_match(callee) {
        return false;
    }
    let re = AUTH_MW_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bpassport\.authenticate\b|\b(?:require_?(?:auth|access|session|admin|user|role|login|permission|jwt|token)|ensure_?(?:auth|authenticated|user|admin|login)|check_?(?:auth|role|permission|session|jwt|token)|verify_?(?:auth|jwt|token|session)|validate_?(?:auth|jwt|token|session)|auth_?middleware|auth_?guard|auth_?required|jwt_?(?:auth|guard|middleware|verify|required)|with_?auth|is_?authenticated|authenticate(?:d)?|protect|guard|rbac|acl)[a-z0-9_]*\b)",
        )
        .expect("express auth middleware regex valid")
    });
    re.is_match(callee)
}

fn path_matches_segment_prefix(route_path: &str, prefix: &str) -> bool {
    let norm_route = route_path.trim_end_matches('/');
    let norm_route = if norm_route.is_empty() {
        "/"
    } else {
        norm_route
    };
    let norm_prefix = prefix.trim_end_matches('/');
    if norm_prefix.is_empty() {
        return true;
    }
    norm_route == norm_prefix
        || norm_route
            .strip_prefix(norm_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn express_route_guarded_locally(
    uses: &[ExpressUseCall],
    receiver: &str,
    route_path: &str,
    route_line: usize,
) -> bool {
    uses.iter().any(|u| {
        u.line_idx < route_line
            && u.receiver == receiver
            && u.has_auth
            && match &u.prefix {
                None => true,
                Some(p) => path_matches_segment_prefix(route_path, p),
            }
    })
}

fn express_router_guarded_by_mounts(project: &ProjectContext, target_file: &str) -> bool {
    let norm_target = target_file.replace('\\', "/");
    let norm_target = norm_target.trim_start_matches("./");
    let mut guarded_mounts = 0usize;
    let mut unguarded_mounts = 0usize;

    for rel in project.list_files() {
        if rel == norm_target {
            continue;
        }
        let is_js = matches!(
            Path::new(rel).extension().and_then(|e| e.to_str()),
            Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
        );
        if !is_js {
            continue;
        }
        let Some(content) = project.read(rel) else {
            continue;
        };
        let imported_names = find_js_imports_of_target(rel, &content, norm_target);
        if imported_names.is_empty() {
            continue;
        }

        let stripped = strip_js_comments(&content, false);
        let lines: Vec<&str> = stripped.lines().collect();
        let uses = parse_express_uses(&lines);

        for u in &uses {
            for (arg_idx, arg) in u.args.iter().enumerate() {
                if !imported_names.iter().any(|name| name == arg.trim()) {
                    continue;
                }
                let inline_guarded = u.args[..arg_idx]
                    .iter()
                    .any(|mw| is_express_auth_middleware(mw));
                let mount_path = u.prefix.as_deref().unwrap_or("/");
                let prior_guarded =
                    express_route_guarded_locally(&uses, &u.receiver, mount_path, u.line_idx);
                if inline_guarded || prior_guarded {
                    guarded_mounts += 1;
                } else {
                    unguarded_mounts += 1;
                }
            }
        }
    }

    guarded_mounts > 0 && unguarded_mounts == 0
}

fn find_js_imports_of_target(importer_rel: &str, content: &str, target_rel: &str) -> Vec<String> {
    static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
    let import_re = IMPORT_RE.get_or_init(|| {
        Regex::new(
            r#"\bimport\s+(?:([A-Za-z_$][A-Za-z0-9_$]*)|\{\s*([^}]+)\s*\})\s+from\s+["'](\.[^"']+)["']"#,
        )
        .expect("js import regex valid")
    });
    let require_re = REQUIRE_RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:const|let|var)\s+(?:([A-Za-z_$][A-Za-z0-9_$]*)|\{\s*([^}]+)\s*\})\s*=\s*require\s*\(\s*["'](\.[^"']+)["']\s*\)"#,
        )
        .expect("js require regex valid")
    });

    let stripped = strip_js_comments(content, false);
    let mut names = Vec::new();
    for re in [import_re, require_re] {
        for caps in re.captures_iter(&stripped) {
            let Some(spec) = caps.get(3).map(|m| m.as_str()) else {
                continue;
            };
            if !js_import_resolves_to(importer_rel, spec, target_rel) {
                continue;
            }
            if let Some(def) = caps.get(1) {
                names.push(def.as_str().to_string());
            }
            if let Some(named) = caps.get(2) {
                for item in named.as_str().split(',') {
                    let local = item
                        .split_once(" as ")
                        .map(|(_, alias)| alias)
                        .or_else(|| item.split_once(':').map(|(_, alias)| alias))
                        .unwrap_or(item)
                        .trim();
                    if !local.is_empty() {
                        names.push(local.to_string());
                    }
                }
            }
        }
    }
    names
}

fn js_import_resolves_to(importer_rel: &str, spec: &str, target_rel: &str) -> bool {
    let mut parts: Vec<&str> = importer_rel
        .rsplit_once('/')
        .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            other => parts.push(other),
        }
    }
    let resolved = parts.join("/");
    if resolved == target_rel {
        return true;
    }
    for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
        if format!("{resolved}.{ext}") == target_rel
            || format!("{resolved}/index.{ext}") == target_rel
        {
            return true;
        }
    }
    false
}

fn find_nextjs_middleware(project: &ProjectContext, file_str: &str) -> Option<String> {
    let normalized = file_str.replace('\\', "/");
    let segments: Vec<&str> = normalized.split('/').collect();
    let app_idx = segments.iter().rposition(|&s| s == "app")?;
    let prefix = &segments[..app_idx];

    let mut candidates = Vec::new();
    let base = prefix.join("/");
    for name in ["middleware.ts", "middleware.js"] {
        candidates.push(if base.is_empty() {
            name.to_string()
        } else {
            format!("{base}/{name}")
        });
    }
    if prefix.last() == Some(&"src") {
        let parent = prefix[..prefix.len() - 1].join("/");
        for name in ["middleware.ts", "middleware.js"] {
            candidates.push(if parent.is_empty() {
                name.to_string()
            } else {
                format!("{parent}/{name}")
            });
        }
    }

    for rel in candidates {
        if let Some(content) = project.read(&rel) {
            return Some(content);
        }
    }
    None
}

fn strip_js_comments(src: &str, strip_strings: bool) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            out.push(quote as char);
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = bytes[i];
                if escaped {
                    let ch = src[i..].chars().next().unwrap();
                    if !strip_strings || ch == '\n' {
                        out.push(ch);
                    }
                    i += ch.len_utf8();
                    escaped = false;
                    continue;
                }
                if c == b'\\' {
                    escaped = true;
                    if !strip_strings {
                        out.push('\\');
                    }
                    i += 1;
                    continue;
                }
                if c == quote {
                    out.push(quote as char);
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next().unwrap();
                if !strip_strings {
                    out.push(ch);
                } else if ch == '\n' {
                    out.push('\n');
                }
                i += ch.len_utf8();
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn middleware_has_concrete_auth(mw_content: &str) -> bool {
    static DIRECT_AUTH: OnceLock<Regex> = OnceLock::new();
    static COOKIE_READ: OnceLock<Regex> = OnceLock::new();
    static REDIRECT_OR_401: OnceLock<Regex> = OnceLock::new();

    let code = strip_js_comments(mw_content, true);
    let direct_auth = DIRECT_AUTH.get_or_init(|| {
        Regex::new(
            r"\b(?:getServerSession|getToken|jwtVerify|verifyJwt|verifyToken|verifySession|authMiddleware|clerkMiddleware|withAuth|createMiddlewareClient|createServerClient|updateSession|requireAuth|authenticate)\s*\(|\bauth(?:\s*\(\s*\))?\.protect\s*\(",
        )
        .expect("nextjs direct auth regex must be valid")
    });
    if direct_auth.is_match(&code) {
        return true;
    }

    let reads_session_cookie = COOKIE_READ.get_or_init(|| {
        Regex::new(r"\b(?:cookies|headers)\.get\s*\(").expect("cookie read regex must be valid")
    });
    let blocks_or_redirects = REDIRECT_OR_401.get_or_init(|| {
        Regex::new(r"\b(?:NextResponse|Response)\.redirect\s*\(|\bstatus\s*:\s*40[13]\b")
            .expect("redirect or 401/403 regex must be valid")
    });
    reads_session_cookie.is_match(&code) && blocks_or_redirects.is_match(&code)
}

fn middleware_matches_route(mw_content: &str, route_path: &str) -> bool {
    static MATCHER_RE: OnceLock<Regex> = OnceLock::new();
    let code = strip_js_comments(mw_content, false);
    let matcher_re = MATCHER_RE
        .get_or_init(|| Regex::new(r"\bmatcher\s*:").expect("matcher regex must be valid"));
    let Some(m) = matcher_re.find(&code) else {
        // Next.js middleware without config.matcher runs on all routes.
        return true;
    };

    let rest = code[m.end()..].trim_start();
    let patterns = extract_matcher_patterns(rest);
    if patterns.is_empty() {
        return false;
    }
    patterns
        .iter()
        .any(|pat| nextjs_matcher_covers_route(pat, route_path))
}

fn extract_matcher_patterns(rest: &str) -> Vec<String> {
    let bytes = rest.as_bytes();
    let Some(&first) = bytes.first() else {
        return Vec::new();
    };
    if first == b'"' || first == b'\'' {
        return extract_js_string_literal(rest).into_iter().collect();
    }
    if first != b'[' {
        return Vec::new();
    }

    // Extract string literals from the top-level `[...]` matcher array (including `{ source: "..." }`).
    let mut out = Vec::new();
    let mut i = 1;
    let mut bracket_depth = 1usize;
    let mut brace_depth = 0usize;
    let mut expect_source_val = false;
    while i < bytes.len() && bracket_depth > 0 {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            if let Some((val, end)) = extract_js_string_with_end(&rest[i..]) {
                if brace_depth == 0 || expect_source_val {
                    out.push(val);
                    expect_source_val = false;
                }
                i += end;
                continue;
            }
            break;
        }
        if brace_depth > 0 && b == b's' && rest[i..].starts_with("source") {
            let after = &rest[i + 6..];
            if after.trim_start().starts_with(':') {
                expect_source_val = true;
            }
        }
        match b {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                expect_source_val = false;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn extract_js_string_literal(s: &str) -> Option<String> {
    extract_js_string_with_end(s).map(|(v, _)| v)
}

fn extract_js_string_with_end(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let quote = *bytes.first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            return Some((s[1..i].to_string(), i + 1));
        }
        i += 1;
    }
    None
}

fn nextjs_matcher_covers_route(pattern: &str, route_path: &str) -> bool {
    if !pattern.starts_with('/') {
        return false;
    }
    // Complex regex matchers stay unsuppressed.
    if pattern.chars().any(|c| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '?' | '+' | '^' | '$' | '|' | '\\'
        )
    }) {
        return false;
    }

    let (base, is_prefix) = if let Some(stripped) = pattern.strip_suffix("/*") {
        (stripped, true)
    } else if let Some((head, tail)) = pattern.rsplit_once("/:") {
        if let Some(param) = tail.strip_suffix('*') {
            if !param.is_empty() && param.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                (head, true)
            } else {
                return false;
            }
        } else {
            return false;
        }
    } else {
        (pattern, false)
    };

    if base.contains('*') || base.contains(':') {
        return false;
    }

    let norm_route = route_path.trim_end_matches('/');
    let norm_route = if norm_route.is_empty() {
        "/"
    } else {
        norm_route
    };
    let norm_base = base.trim_end_matches('/');

    if is_prefix {
        if norm_base.is_empty() {
            return true;
        }
        norm_route == norm_base
            || norm_route
                .strip_prefix(norm_base)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        let exact = if norm_base.is_empty() { "/" } else { norm_base };
        norm_route == exact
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

    #[test]
    fn nextjs_middleware_aware_auth_004_checks_segment_boundaries_and_fallbacks() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("wolfgate_nextjs_mw_{}_{nanos}", std::process::id()));
        let route_src = "export async function POST() { return Response.json({ ok: true }); }\n";

        // 1. Auth middleware with prefix matcher `/admin/:path*`: guards `/admin` and `/admin/users`,
        //    but NOT `/administrator` (segment boundary check).
        fs::create_dir_all(dir.join("app/admin")).expect("create admin dir");
        fs::create_dir_all(dir.join("app/administrator")).expect("create administrator dir");
        fs::write(
            dir.join("middleware.ts"),
            "export async function middleware(req) { const t = await getToken({ req }); if (!t) return NextResponse.redirect('/login'); }\nexport const config = { matcher: ['/admin/:path*'] };\n",
        )
        .expect("write mw");
        fs::write(dir.join("app/admin/route.ts"), route_src).expect("write admin route");
        fs::write(dir.join("app/administrator/route.ts"), route_src)
            .expect("write administrator route");

        let ctx = ProjectContext::for_working_tree(&dir).map(Arc::new);
        let scanner = RouteGuardScanner::new().with_project_context(ctx);
        let mut admin_findings = Vec::new();
        scanner.scan_file(
            Path::new("app/admin/route.ts"),
            "app/admin/route.ts",
            route_src,
            &mut admin_findings,
        );
        assert!(admin_findings.is_empty());

        let mut sibling_findings = Vec::new();
        scanner.scan_file(
            Path::new("app/administrator/route.ts"),
            "app/administrator/route.ts",
            route_src,
            &mut sibling_findings,
        );
        assert_eq!(sibling_findings.len(), 1);
        assert_eq!(sibling_findings[0].id, "AUTH-004");

        // 2. Single-file fallback (no ProjectContext) stays flagged.
        let single_scanner = RouteGuardScanner::new();
        let mut single_findings = Vec::new();
        single_scanner.scan_file(
            Path::new("app/admin/route.ts"),
            "app/admin/route.ts",
            route_src,
            &mut single_findings,
        );
        assert_eq!(single_findings.len(), 1);

        // 3. No matcher = guards all routes.
        fs::write(
            dir.join("middleware.ts"),
            "export function middleware(req) { const s = req.cookies.get('sid'); if (!s) return NextResponse.redirect('/login'); }\n",
        )
        .expect("write global mw");
        let global_scanner = RouteGuardScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let mut global_findings = Vec::new();
        global_scanner.scan_file(
            Path::new("app/administrator/route.ts"),
            "app/administrator/route.ts",
            route_src,
            &mut global_findings,
        );
        assert!(global_findings.is_empty());

        // 4. Complex regex matcher stays unsuppressed.
        fs::write(
            dir.join("middleware.ts"),
            "export async function middleware(req) { await getServerSession(); }\nexport const config = { matcher: ['/((?!_next/static|favicon.ico).*)'] };\n",
        )
        .expect("write regex mw");
        let regex_scanner = RouteGuardScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let mut regex_findings = Vec::new();
        regex_scanner.scan_file(
            Path::new("app/admin/route.ts"),
            "app/admin/route.ts",
            route_src,
            &mut regex_findings,
        );
        assert_eq!(regex_findings.len(), 1);

        // 5. Middleware with only commented/string auth never suppresses.
        fs::write(
            dir.join("middleware.ts"),
            "// getServerSession()\nexport function middleware() { const note = 'jwtVerify()'; return NextResponse.next(); }\n",
        )
        .expect("write no-auth mw");
        let noauth_scanner = RouteGuardScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));
        let mut noauth_findings = Vec::new();
        noauth_scanner.scan_file(
            Path::new("app/admin/route.ts"),
            "app/admin/route.ts",
            route_src,
            &mut noauth_findings,
        );
        assert_eq!(noauth_findings.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn express_scope_aware_guards_and_cross_file_router_mounts() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wolfgate_express_scope_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("routes")).expect("create routes dir");

        // 1. Local scoping: prefix segment boundary, receiver separation, non-auth/commented
        //    middleware, and multi-line route before `.use(requireAuth)`.
        let local_src = "\
app.use(cors({ allowedHeaders: ['Authorization'] }));
app.use(session({ secret: 'x' }));
app.use(authRouter);
app.use(/* requireAuth */ logger);
app.post('/early', (req, res) => {
  res.json({ ok: true });
});
app.use('/admin', requireAuth);
router.use(requireAuth);
app.delete('/admin/users', delAdmin);
app.delete('/administrator', delSibling);
app.post('/orders', createOrder);
router.delete('/items/:id', delItem);
server.use(requireAuth);
server.post('/billing', bill);
";
        let local_scanner = RouteGuardScanner::new();
        let mut local_findings = Vec::new();
        local_scanner.scan_file(
            Path::new("app.ts"),
            "app.ts",
            local_src,
            &mut local_findings,
        );
        let local_lines: Vec<Option<usize>> =
            local_findings.iter().map(|f| f.location.line).collect();
        // Line 5 (/early before .use), Line 11 (/administrator), Line 12 (/orders) flagged.
        assert_eq!(local_lines, vec![Some(5), Some(11), Some(12)]);

        // 2. Cross-file single-hop ES import + CommonJS require mounts.
        let guarded_router = "const usersRouter = express.Router();\nusersRouter.delete('/:id', delUser);\nexport default usersRouter;\n";
        let conflict_router = "const router = express.Router();\nrouter.post('/items', addItem);\nmodule.exports = router;\n";
        let unmounted_router = "const router = express.Router();\nrouter.delete('/orphan', delOrphan);\nexport default router;\n";
        let app_entry = "\
import usersRouter from './routes/users';
const itemsRouter = require('./routes/items');
app.use('/api', requireAuth, usersRouter);
app.use('/api/items', requireAuth, itemsRouter);
app.use('/public-items', cors(), itemsRouter);
";
        fs::write(dir.join("routes/users.ts"), guarded_router).expect("write users");
        fs::write(dir.join("routes/items.js"), conflict_router).expect("write items");
        fs::write(dir.join("routes/orphan.ts"), unmounted_router).expect("write orphan");
        fs::write(dir.join("app.ts"), app_entry).expect("write app");

        let scanner = RouteGuardScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));

        let mut users_findings = Vec::new();
        scanner.scan_file(
            Path::new("routes/users.ts"),
            "routes/users.ts",
            guarded_router,
            &mut users_findings,
        );
        assert!(users_findings.is_empty());

        let mut items_findings = Vec::new();
        scanner.scan_file(
            Path::new("routes/items.js"),
            "routes/items.js",
            conflict_router,
            &mut items_findings,
        );
        assert_eq!(items_findings.len(), 1);

        let mut orphan_findings = Vec::new();
        scanner.scan_file(
            Path::new("routes/orphan.ts"),
            "routes/orphan.ts",
            unmounted_router,
            &mut orphan_findings,
        );
        assert_eq!(orphan_findings.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastapi_per_router_scoping_and_cross_file_include_router() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wolfgate_fastapi_scope_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("app/routes")).expect("create routes dir");

        // 1. Local per-router scoping: arbitrary var names, non-auth dep does not suppress,
        //    guarded router does not mask sibling unguarded router in the same file.
        let local_py = "\
admin_api = APIRouter(prefix='/admin', dependencies=[Depends(require_auth)])
db_api = APIRouter(prefix='/items', dependencies=[Depends(get_db)])

@admin_api.delete('/users')
def del_user():
    return {'ok': True}

@db_api.post('/create')
def create_item():
    return {'ok': True}

@db_api.delete('/safe')
def safe_del(user = Depends(get_current_user)):
    return {'ok': True}
";
        let local_scanner = RouteGuardScanner::new();
        let mut local_findings = Vec::new();
        local_scanner.scan_file(
            Path::new("app/routes/local.py"),
            "app/routes/local.py",
            local_py,
            &mut local_findings,
        );
        assert_eq!(local_findings.len(), 1);
        assert_eq!(local_findings[0].location.line, Some(8));

        // 2. Cross-file include_router: guarded router suppressed, conflicting router flagged.
        let users_py = "users_router = APIRouter(prefix='/users')\n\n@users_router.delete('/{uid}')\ndef delete_user(uid: int):\n    return uid\n";
        let orders_py = "orders_router = APIRouter()\n\n@orders_router.post('/orders')\ndef create_order():\n    return {}\n";
        let main_py = "\
from app.routes.users import users_router as u_router
from app.routes import orders

app.include_router(u_router, dependencies=[Depends(require_auth)])
app.include_router(orders.orders_router, dependencies=[Depends(require_auth)])
app.include_router(orders.orders_router)
";
        fs::write(dir.join("app/routes/users.py"), users_py).expect("write users.py");
        fs::write(dir.join("app/routes/orders.py"), orders_py).expect("write orders.py");
        fs::write(dir.join("app/main.py"), main_py).expect("write main.py");

        let scanner = RouteGuardScanner::new()
            .with_project_context(ProjectContext::for_working_tree(&dir).map(Arc::new));

        let mut users_findings = Vec::new();
        scanner.scan_file(
            Path::new("app/routes/users.py"),
            "app/routes/users.py",
            users_py,
            &mut users_findings,
        );
        assert!(users_findings.is_empty());

        let mut orders_findings = Vec::new();
        scanner.scan_file(
            Path::new("app/routes/orders.py"),
            "app/routes/orders.py",
            orders_py,
            &mut orders_findings,
        );
        assert_eq!(orders_findings.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
