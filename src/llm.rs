//! Optional offline local-LLM summary generator for Ollama and llama.cpp servers.
//!
//! Strictly enforces loopback-only endpoints (`localhost`, `127.0.0.1`, `[::1]`) with zero API keys.
//! Sends finding metadata and scanner-redacted evidence (never full source files).

use crate::model::Finding;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Default local Ollama base URL.
pub const DEFAULT_LLM_URL: &str = "http://127.0.0.1:11434";

/// Default local model name passed to Ollama or llama.cpp.
pub const DEFAULT_LLM_MODEL: &str = "llama3.2";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FINDINGS_IN_PROMPT: usize = 50;
const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalEndpoint {
    host: String,
    port: u16,
    path: String,
    is_openai_compat: bool,
}

fn parse_local_endpoint(raw_url: &str) -> Result<LocalEndpoint, String> {
    let trimmed = raw_url.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(
            "local LLM URL must use http:// on loopback (localhost, 127.0.0.1, or [::1])"
                .to_string(),
        );
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("local LLM URL must not contain query strings or fragments".to_string());
    }
    if rest.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("local LLM URL must not contain whitespace or control characters".to_string());
    }

    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    if authority.contains('@') {
        return Err("local LLM URL must not contain credentials".to_string());
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_bracket.split_once(']') else {
            return Err("invalid IPv6 loopback URL".to_string());
        };
        if ipv6 != "::1" {
            return Err(format!("refusing non-loopback LLM host `{ipv6}`"));
        }
        let port = if remainder.is_empty() {
            11434
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port `{port_str}` in LLM URL"))?
        } else {
            return Err("invalid authority in LLM URL".to_string());
        };
        ("::1".to_string(), port)
    } else {
        let (host_str, port) = match authority.split_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port `{p}` in LLM URL"))?,
            ),
            None => (authority, 11434),
        };
        let lower = host_str.to_ascii_lowercase();
        if lower != "localhost" && lower != "127.0.0.1" {
            return Err(format!(
                "refusing non-loopback LLM host `{host_str}` (only localhost, 127.0.0.1, and [::1] are allowed)"
            ));
        }
        (lower, port)
    };

    let clean_path = path_part.trim_end_matches('/');
    let (path, is_openai_compat) = if clean_path.ends_with("/v1/chat/completions") {
        (clean_path.to_string(), true)
    } else if clean_path.ends_with("/v1") {
        (format!("{clean_path}/chat/completions"), true)
    } else if clean_path.ends_with("/api/generate") {
        (clean_path.to_string(), false)
    } else if clean_path.is_empty() {
        ("/api/generate".to_string(), false)
    } else {
        (format!("{clean_path}/api/generate"), false)
    };

    Ok(LocalEndpoint {
        host,
        port,
        path,
        is_openai_compat,
    })
}

/// Builds a concise prompt containing only redacted finding metadata.
pub fn build_summary_prompt(target: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return format!(
            "Summarize this WolfGate security scan in 2 sentences: target `{target}` had 0 findings."
        );
    }

    let mut prompt = format!(
        "You are a defensive security assistant. Summarize these redacted WolfGate findings for `{target}` in concise bullet points ordered by risk, and list the top 3 concrete fixes. Do not invent findings.\n\nFindings ({} total):\n",
        findings.len()
    );
    for finding in findings.iter().take(MAX_FINDINGS_IN_PROMPT) {
        let loc = match finding.location.line {
            Some(line) => format!("{}:{}", finding.location.file, line),
            None => finding.location.file.clone(),
        };
        prompt.push_str(&format!(
            "- [{}] {} {} ({}) — {}\n",
            finding.severity.as_str().to_ascii_uppercase(),
            finding.id,
            finding.title,
            loc,
            finding.evidence
        ));
    }
    if findings.len() > MAX_FINDINGS_IN_PROMPT {
        prompt.push_str(&format!(
            "- ... and {} additional finding(s) omitted\n",
            findings.len() - MAX_FINDINGS_IN_PROMPT
        ));
    }
    prompt
}

/// Sends redacted findings to a loopback-only Ollama or llama.cpp HTTP server and returns the summary.
pub fn summarize_findings(
    base_url: &str,
    model: &str,
    target: &str,
    findings: &[Finding],
) -> Result<String, String> {
    let endpoint = parse_local_endpoint(base_url)?;
    let prompt = build_summary_prompt(target, findings);

    let body = if endpoint.is_openai_compat {
        json!({
            "model": model,
            "stream": false,
            "messages": [
                { "role": "user", "content": prompt }
            ]
        })
    } else {
        json!({
            "model": model,
            "prompt": prompt,
            "stream": false
        })
    };
    let payload = serde_json::to_vec(&body)
        .map_err(|err| format!("failed to serialize LLM request: {err}"))?;

    let host_header = if endpoint.host == "::1" {
        format!("[::1]:{}", endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let addr = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|err| format!("failed to resolve local LLM host: {err}"))?
        .find(|addr| addr.ip().is_loopback())
        .ok_or_else(|| {
            "refusing to connect: resolved local LLM host is not loopback".to_string()
        })?;

    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|err| format!("failed to connect to local LLM at {base_url}: {err}"))?;
    if let Err(err) = stream.set_read_timeout(Some(READ_TIMEOUT)) {
        eprintln!("wolfgate warning: failed to set local LLM read timeout: {err}");
    }
    if let Err(err) = stream.set_write_timeout(Some(CONNECT_TIMEOUT)) {
        eprintln!("wolfgate warning: failed to set local LLM write timeout: {err}");
    }

    let mut raw_request = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        payload.len()
    )
    .into_bytes();
    raw_request.extend_from_slice(&payload);
    stream
        .write_all(&raw_request)
        .map_err(|err| format!("failed to send request to local LLM: {err}"))?;

    let mut response_buf = Vec::new();
    stream
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut response_buf)
        .map_err(|err| format!("failed to read response from local LLM: {err}"))?;

    let response_text = String::from_utf8_lossy(&response_buf);
    let Some((headers, resp_body)) = response_text.split_once("\r\n\r\n") else {
        return Err("malformed HTTP response from local LLM".to_string());
    };
    let status_line = headers.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("local LLM returned HTTP {status_code}"));
    }

    let is_chunked = headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded_body = if is_chunked {
        decode_chunked_body(resp_body)?
    } else {
        resp_body.to_string()
    };

    let parsed: Value = serde_json::from_str(decoded_body.trim())
        .map_err(|err| format!("invalid JSON from local LLM: {err}"))?;
    let summary = if endpoint.is_openai_compat {
        parsed
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
    } else {
        parsed.get("response").and_then(Value::as_str)
    };

    summary
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| "local LLM returned an empty summary".to_string())
}

fn decode_chunked_body(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut pos = 0;
    let mut out = Vec::new();

    while pos < bytes.len() {
        let Some(rel_end) = bytes[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked HTTP response from local LLM".to_string());
        };
        let size_line = std::str::from_utf8(&bytes[pos..pos + rel_end])
            .map_err(|_| "invalid chunk size encoding from local LLM".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunk size `{hex_size}` from local LLM"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > bytes.len() {
            return Err("truncated chunked HTTP response from local LLM".to_string());
        }
        out.extend_from_slice(&bytes[pos..pos + chunk_len]);
        pos += chunk_len;
        if bytes[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }

    String::from_utf8(out).map_err(|_| "invalid UTF-8 in chunked local LLM response".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Location, Severity};
    use std::net::TcpListener;
    use std::thread;

    fn sample_finding() -> Finding {
        Finding {
            id: "SEC-001".to_string(),
            fingerprint: compute_fingerprint("SEC-001", "app.rs", "AKIA****XY"),
            category: "secret".to_string(),
            severity: Severity::Critical,
            title: "Known API key prefix".to_string(),
            description: "Exposed key.".to_string(),
            remediation: "Rotate key.".to_string(),
            evidence: "AKIA****XY".to_string(),
            location: Location {
                file: "app.rs".to_string(),
                line: Some(12),
                column: None,
            },
        }
    }

    fn spawn_mock_server(response_json: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        let port = listener.local_addr().expect("mock addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_json}",
                    response_json.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn rejects_non_loopback_and_credentialed_urls() {
        let http = "http";
        let https = "https";
        assert!(parse_local_endpoint(&format!("{https}://api.openai.com")).is_err());
        assert!(parse_local_endpoint(&format!("{http}://example.com:11434")).is_err());
        assert!(parse_local_endpoint(&format!("{http}://user:pass@127.0.0.1:11434")).is_err());
        assert!(parse_local_endpoint(&format!("{http}://127.0.0.1:11434?key=abc")).is_err());
        assert!(
            parse_local_endpoint(&format!("{http}://127.0.0.1:11434/api\r\nX-Test: 1")).is_err()
        );
        assert!(parse_local_endpoint(&format!("{http}://127.0.0.1:11434/has space")).is_err());

        let ollama = parse_local_endpoint(&format!("{http}://127.0.0.1:11434")).expect("ollama");
        assert_eq!(ollama.path, "/api/generate");
        assert!(!ollama.is_openai_compat);

        let llamacpp =
            parse_local_endpoint(&format!("{http}://localhost:8080/v1")).expect("llamacpp");
        assert_eq!(llamacpp.path, "/v1/chat/completions");
        assert!(llamacpp.is_openai_compat);
    }

    #[test]
    fn summarizes_via_mock_ollama_and_llamacpp() {
        let findings = vec![sample_finding()];

        let ollama_url = spawn_mock_server(r#"{"response":"Rotate the exposed AWS key first."}"#);
        let ollama_summary =
            summarize_findings(&ollama_url, "llama3.2", ".", &findings).expect("ollama summary");
        assert_eq!(ollama_summary, "Rotate the exposed AWS key first.");

        let llama_base = spawn_mock_server(
            r#"{"choices":[{"message":{"content":"1. Rotate the masked key in app.rs:12."}}]}"#,
        );
        let llama_summary =
            summarize_findings(&format!("{llama_base}/v1"), "local-model", ".", &findings)
                .expect("llamacpp summary");
        assert_eq!(llama_summary, "1. Rotate the masked key in app.rs:12.");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind chunked mock");
        let port = listener.local_addr().expect("chunked addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let part1 = r#"{"response":"Chunked "#;
                let part2 = r#"summary."}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\n\r\n",
                    part1.len(),
                    part2.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        let chunked_summary = summarize_findings(
            &format!("http://127.0.0.1:{port}"),
            "llama3.2",
            ".",
            &findings,
        )
        .expect("chunked summary");
        assert_eq!(chunked_summary, "Chunked summary.");
    }
}
