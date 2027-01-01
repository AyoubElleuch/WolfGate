//! Static API transport, CORS, rate-limit, JWT, and session hygiene scanner.

use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::project::ProjectContext;
use crate::scanners::routes::RouteGuardScanner;
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;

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
/// Route auth-guard checks (`AUTH-004`) are delegated to [`RouteGuardScanner`].
pub struct ApiScanner {
    rules: Vec<CompiledApiRule>,
    plain_http_regex: Regex,
    route_scanner: RouteGuardScanner,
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
            route_scanner: RouteGuardScanner::new(),
        }
    }

    /// Attaches a shared [`ProjectContext`] to the underlying route auth-guard scanner.
    pub fn with_project_context(mut self, project: Option<Arc<ProjectContext>>) -> Self {
        self.route_scanner = self.route_scanner.with_project_context(project);
        self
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
        let skip_plain_http = is_localization_json(&file_str);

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

            if !skip_plain_http {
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
        }

        self.route_scanner
            .scan_file(path, &file_str, content, &mut findings);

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

fn is_localization_json(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    if !lower.ends_with(".json") {
        return false;
    }
    [
        ("i18n/", "/i18n/"),
        ("locales/", "/locales/"),
        ("locale/", "/locale/"),
        ("translations/", "/translations/"),
    ]
    .iter()
    .any(|(prefix, segment)| lower.starts_with(prefix) || lower.contains(segment))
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
