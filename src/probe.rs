//! Optional read-only live URL probe (DAST) for authorized targets only.
//!
//! Performs a single non-destructive `GET` request (discarding the response body,
//! no fuzzing or exploitation) and inspects TLS, `CSP`/`HSTS`, CORS, `Set-Cookie` flags,
//! and optional `401`/`403` authentication gating.

use crate::db_update::redact_url;
use crate::model::{compute_fingerprint, Finding, Location, Severity};
use std::process::Command;

const PROBE_TIMEOUT_SECS: u64 = 10;
const PROBE_ORIGIN: &str = "https://untrusted.example";

/// Parsed HTTP status, effective URL, and response headers from a single read-only probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResponse {
    pub effective_url: String,
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
}

/// Validates that `url` uses `http://` or `https://`.
pub fn validate_probe_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let valid_http = trimmed.starts_with("http://") && trimmed.len() > "http://".len();
    let valid_https = trimmed.starts_with("https://") && trimmed.len() > "https://".len();
    if !valid_http && !valid_https {
        return Err(format!(
            "probe URL must start with http:// or https:// (got `{}`)",
            redact_url(trimmed)
        ));
    }
    Ok(())
}

/// Runs a single read-only HTTP probe against an authorized URL and returns findings.
pub fn probe_url(url: &str, expect_auth: bool) -> Result<Vec<Finding>, String> {
    validate_probe_url(url)?;
    let trimmed = url.trim();
    let safe_url = redact_url(trimmed);
    let user_agent = format!("wolfgate/{}", crate::version());

    let output = Command::new("curl")
        .args([
            "-sS",
            "-L",
            "--max-redirs",
            "3",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--max-time",
            &PROBE_TIMEOUT_SECS.to_string(),
            "-D",
            "-",
            "-o",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "-H",
            &format!("Origin: {PROBE_ORIGIN}"),
            "-A",
            &user_agent,
            "--",
            trimmed,
        ])
        .output()
        .map_err(|err| format!("failed to run curl for {safe_url}: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).replace(trimmed, &safe_url);
        return Err(format!(
            "live probe failed for {safe_url}: {}",
            stderr.trim()
        ));
    }

    let raw_headers = String::from_utf8_lossy(&output.stdout);
    let response = parse_http_headers(trimmed, &raw_headers)?;
    Ok(analyze_response(&response, expect_auth))
}

/// Parses raw HTTP response header blocks (including redirect chains) and returns the final block
/// along with the resolved effective URL.
pub fn parse_http_headers(initial_url: &str, raw: &str) -> Result<ProbeResponse, String> {
    let mut final_status: Option<u16> = None;
    let mut final_headers: Vec<(String, String)> = Vec::new();
    let mut current_headers: Vec<(String, String)> = Vec::new();
    let mut current_status: Option<u16> = None;
    let mut effective_url = initial_url.trim().to_string();

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("HTTP/") {
            if let Some(code) = line
                .split_whitespace()
                .nth(1)
                .and_then(|tok| tok.parse::<u16>().ok())
            {
                current_status = Some(code);
                current_headers.clear();
            }
            continue;
        }
        if line.is_empty() {
            if let Some(code) = current_status.take() {
                if (300..400).contains(&code) {
                    if let Some((_, loc)) = current_headers.iter().find(|(k, _)| k == "location") {
                        effective_url = resolve_redirect_url(&effective_url, loc);
                    }
                }
                final_status = Some(code);
                final_headers = std::mem::take(&mut current_headers);
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            current_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }

    if let Some(code) = current_status {
        final_status = Some(code);
        final_headers = current_headers;
    }

    let status_code = final_status
        .ok_or_else(|| "probe response did not contain a valid HTTP status line".to_string())?;
    Ok(ProbeResponse {
        effective_url,
        status_code,
        headers: final_headers,
    })
}

fn resolve_redirect_url(base_url: &str, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    let scheme = if base_url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if loc.starts_with("//") {
        return format!("{scheme}:{loc}");
    }
    let origin = base_url
        .find("://")
        .map(|idx| {
            let after = &base_url[idx + 3..];
            let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
            &base_url[..idx + 3 + auth_end]
        })
        .unwrap_or(base_url);
    if loc.starts_with('/') {
        format!("{origin}{loc}")
    } else {
        format!("{origin}/{loc}")
    }
}

/// Evaluates TLS, security headers, CORS, cookie flags, and optional auth gating on a response.
pub fn analyze_response(response: &ProbeResponse, expect_auth: bool) -> Vec<Finding> {
    let url = response.effective_url.as_str();
    let safe_url = redact_url(url);
    let is_https = url.trim().starts_with("https://");
    let mut findings = Vec::new();

    if !is_https && !is_local_probe_url(url) {
        findings.push(make_finding(
            "API-001",
            "api",
            Severity::High,
            "Live endpoint served over unencrypted HTTP",
            "Target URL uses plain `http://` without TLS encryption.",
            "Serve the endpoint over HTTPS and redirect HTTP traffic to HTTPS.",
            &safe_url,
            &safe_url,
        ));
    }

    if is_https && !has_header(response, "strict-transport-security") {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::Medium,
            "Missing Strict-Transport-Security (HSTS) header",
            "HTTPS response does not set `Strict-Transport-Security`, allowing downgrade attacks.",
            "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            "missing Strict-Transport-Security",
            &safe_url,
        ));
    }

    if !has_header(response, "content-security-policy") {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::Medium,
            "Missing Content-Security-Policy (CSP) header",
            "Response omits `Content-Security-Policy`, increasing XSS and script-injection exposure.",
            "Add a restrictive `Content-Security-Policy` header appropriate for this application.",
            "missing Content-Security-Policy",
            &safe_url,
        ));
    }

    if !header_values(response, "x-content-type-options").any(|v| v.eq_ignore_ascii_case("nosniff"))
    {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::Medium,
            "Missing X-Content-Type-Options: nosniff header",
            "Response does not disable MIME-type sniffing via `X-Content-Type-Options: nosniff`.",
            "Add `X-Content-Type-Options: nosniff` to all HTTP responses.",
            "missing X-Content-Type-Options: nosniff",
            &safe_url,
        ));
    }

    check_cors(response, &safe_url, &mut findings);
    check_cookies(response, is_https, &safe_url, &mut findings);

    if expect_auth && (200..300).contains(&response.status_code) {
        findings.push(make_finding(
            "AUTH-004",
            "auth",
            Severity::High,
            "Protected endpoint returned 2xx without authentication",
            &format!(
                "Unauthenticated GET request returned HTTP {} instead of 401/403.",
                response.status_code
            ),
            "Enforce authentication on this endpoint and return HTTP 401 or 403 for unauthenticated requests.",
            &format!("HTTP {} without credentials", response.status_code),
            &safe_url,
        ));
    }

    findings
}

fn check_cors(response: &ProbeResponse, safe_url: &str, findings: &mut Vec<Finding>) {
    let allow_origin = header_values(response, "access-control-allow-origin").next();
    let allow_creds = header_values(response, "access-control-allow-credentials")
        .any(|v| v.eq_ignore_ascii_case("true"));

    let Some(origin) = allow_origin else {
        return;
    };

    if origin == "*" && allow_creds {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::High,
            "Wildcard CORS combined with credentials",
            "Response sets `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.",
            "Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.",
            "Access-Control-Allow-Origin: * + Credentials: true",
            safe_url,
        ));
    } else if origin.eq_ignore_ascii_case(PROBE_ORIGIN) && allow_creds {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::High,
            "Arbitrary CORS origin reflected with credentials",
            "Server reflected an untrusted `Origin` header with `Access-Control-Allow-Credentials: true`.",
            "Validate `Origin` against a strict server-side allowlist before echoing it.",
            "reflected untrusted Origin with Credentials: true",
            safe_url,
        ));
    } else if origin == "*" {
        findings.push(make_finding(
            "API-002",
            "api",
            Severity::Medium,
            "Permissive wildcard CORS header",
            "Response sets `Access-Control-Allow-Origin: *`, allowing any origin to read responses.",
            "Restrict `Access-Control-Allow-Origin` to trusted origins if this endpoint is not strictly public.",
            "Access-Control-Allow-Origin: *",
            safe_url,
        ));
    }
}

fn check_cookies(
    response: &ProbeResponse,
    is_https: bool,
    safe_url: &str,
    findings: &mut Vec<Finding>,
) {
    for raw_cookie in header_values(response, "set-cookie") {
        let lower = raw_cookie.to_ascii_lowercase();
        let attrs: Vec<&str> = lower.split(';').skip(1).map(str::trim).collect();
        let has_httponly = attrs.contains(&"httponly");
        let has_secure = attrs.contains(&"secure");
        let has_samesite = attrs.iter().any(|p| p.starts_with("samesite="));
        // wolfgate:ignore AUTH-002
        let samesite_none = attrs.iter().any(|p| p.replace(' ', "") == "samesite=none");

        let mut issues = Vec::new();
        if !has_httponly {
            issues.push("HttpOnly");
        }
        if is_https && !has_secure {
            issues.push("Secure");
        }
        if !has_samesite {
            issues.push("SameSite");
        } else if samesite_none && !has_secure {
            issues.push("SameSite=None without Secure"); // wolfgate:ignore AUTH-002
        }

        if !issues.is_empty() {
            let masked = redact_set_cookie(raw_cookie);
            findings.push(make_finding(
                "AUTH-002",
                "auth",
                Severity::High,
                "Insecure Set-Cookie attributes on live response",
                &format!(
                    "Response cookie has unsafe or missing attribute(s): {}.",
                    issues.join(", ")
                ),
                "Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on session cookies.",
                &masked,
                safe_url,
            ));
        }
    }
}

fn redact_set_cookie(raw_cookie: &str) -> String {
    let mut parts = raw_cookie.split(';');
    let first = parts.next().unwrap_or("").trim();
    let masked_first = match first.split_once('=') {
        Some((name, _)) => format!("{}=****", name.trim()),
        None => "****".to_string(),
    };
    let rest: Vec<&str> = parts.map(str::trim).filter(|p| !p.is_empty()).collect();
    if rest.is_empty() {
        masked_first
    } else {
        format!("{masked_first}; {}", rest.join("; "))
    }
}

fn has_header(response: &ProbeResponse, name: &str) -> bool {
    response.headers.iter().any(|(k, _)| k == name)
}

fn header_values<'a>(
    response: &'a ProbeResponse,
    name: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    response
        .headers
        .iter()
        .filter(move |(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn is_local_probe_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    id: &str,
    category: &str,
    severity: Severity,
    title: &str,
    description: &str,
    remediation: &str,
    evidence: &str,
    safe_url: &str,
) -> Finding {
    Finding {
        id: id.to_string(),
        fingerprint: compute_fingerprint(id, safe_url, evidence),
        category: category.to_string(),
        severity,
        title: title.to_string(),
        description: description.to_string(),
        remediation: remediation.to_string(),
        evidence: evidence.to_string(),
        location: Location {
            file: safe_url.to_string(),
            line: None,
            column: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_effective_url_across_http_https_redirects() {
        let upgrade_raw = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://staging.acme.io/app\r\n\r\n\
                           HTTP/2 401\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        let upgraded =
            parse_http_headers("http://staging.acme.io", upgrade_raw).expect("parse upgrade"); // wolfgate:ignore API-001
        assert_eq!(upgraded.effective_url, "https://staging.acme.io/app");
        assert_eq!(upgraded.status_code, 401);
        assert!(analyze_response(&upgraded, true).is_empty());

        // wolfgate:ignore API-001
        let downgrade_raw = "HTTP/1.1 302 Found\r\nLocation: http://staging.acme.io/login\r\n\r\n\
                             HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        let downgraded =
            parse_http_headers("https://staging.acme.io", downgrade_raw).expect("parse downgrade");
        // wolfgate:ignore API-001
        assert_eq!(downgraded.effective_url, "http://staging.acme.io/login");
        let findings = analyze_response(&downgraded, false);
        assert!(findings.iter().any(|f| f.id == "API-001"));
    }

    #[test]
    fn flags_headers_cors_cookies_and_auth_gate_while_redacting_cookie_value() {
        let raw = "HTTP/1.1 200 OK\r\n\
                   Access-Control-Allow-Origin: https://untrusted.example\r\n\
                   Access-Control-Allow-Credentials: true\r\n\
                   Set-Cookie: sid=SuperSecretSessionToken999; Path=/\r\n\r\n";
        let resp =
            parse_http_headers("https://staging.acme.io/api/admin", raw).expect("parse headers");
        let findings = analyze_response(&resp, true);

        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"API-002"));
        assert!(ids.contains(&"AUTH-002"));
        assert!(ids.contains(&"AUTH-004"));
        for f in &findings {
            assert!(!f.evidence.contains("SuperSecretSessionToken999"));
        }
        assert!(findings
            .iter()
            .any(|f| f.id == "AUTH-002" && f.evidence.contains("sid=****")));
    }

    #[test]
    fn reports_samesite_none_without_secure_accurately() {
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Strict-Transport-Security: max-age=31536000\r\n",
            "Content-Security-Policy: default-src 'self'\r\n",
            "X-Content-Type-Options: nosniff\r\n",
            // wolfgate:ignore AUTH-002
            "Set-Cookie: sid=SecretToken123; HttpOnly; SameSite=None\r\n\r\n"
        );
        let resp = parse_http_headers("https://staging.acme.io/api", raw).expect("parse headers");
        let findings = analyze_response(&resp, false);
        let cookie = findings
            .iter()
            .find(|f| f.id == "AUTH-002")
            .expect("cookie finding");
        // wolfgate:ignore AUTH-002
        assert!(cookie.description.contains("SameSite=None without Secure"));
        assert!(!cookie.description.contains("SameSite."));
        assert!(!cookie.evidence.contains("SecretToken123"));
    }

    #[test]
    fn validates_probe_url_schemes() {
        assert!(validate_probe_url("https://staging.acme.io").is_ok());
        assert!(validate_probe_url("http://localhost:3000").is_ok());
        assert!(validate_probe_url("file:///etc/passwd").is_err());
    }
}
