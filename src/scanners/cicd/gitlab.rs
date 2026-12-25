//! Offline GitLab CI (`.gitlab-ci.yml`) security scanner.

use crate::db_update::redact_url;
use crate::model::{compute_fingerprint, Finding, Location, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct GitLabRegexes {
    image_line: Regex,
    image_name_line: Regex,
    script_key: Regex,
    curl_pipe: Regex,
    url: Regex,
    secret_echo: Regex,
    untrusted_var: Regex,
    shell_eval: Regex,
}

fn regexes() -> &'static GitLabRegexes {
    static RE: OnceLock<GitLabRegexes> = OnceLock::new();
    RE.get_or_init(|| GitLabRegexes {
        image_line: Regex::new(r"^\s*image\s*:\s*(.*)$").expect("image regex must be valid"),
        image_name_line: Regex::new(r"^\s*name\s*:\s*(.+)$")
            .expect("image name regex must be valid"),
        script_key: Regex::new(r"^\s*(?:before_script|after_script|script)\s*:\s*(.*)$")
            .expect("script key regex must be valid"),
        curl_pipe: Regex::new(
            r"(?i)\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b",
        )
        .expect("curl pipe regex must be valid"),
        url: Regex::new(r#"https?://[^\s'"`|;)]+"#).expect("url regex must be valid"),
        secret_echo: Regex::new(
            r"(?i)\b(?:echo|printf)\b[^;\n]*\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL|AUTH)[A-Z0-9_]*\}?",
        )
        .expect("secret echo regex must be valid"),
        untrusted_var: Regex::new(
            r"\$\{?(?:CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME|CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|CI_COMMIT_DESCRIPTION|CI_COMMIT_TAG_MESSAGE)\}?",
        )
        .expect("untrusted var regex must be valid"),
        shell_eval: Regex::new(r"(?i)\b(?:eval|(?:ba|da|z|k|a)?sh\s+-c)\b")
            .expect("shell eval regex must be valid"),
    })
}

/// Returns true if `path` is a `.gitlab-ci.yml` or `.gitlab-ci.yaml` file.
pub fn is_gitlab_ci_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case(".gitlab-ci.yml")
                || name.eq_ignore_ascii_case(".gitlab-ci.yaml")
        })
}

/// Scans a GitLab CI YAML file offline for `GLCI-001`..`004`.
pub fn scan_gitlab_ci(file_str: &str, content: &str) -> Vec<Finding> {
    if let Err(err) = serde_yaml::from_str::<serde_yaml::Value>(content) {
        // GitLab CI supports custom tags like `!reference` that serde_yaml rejects; warn and keep scanning lines.
        eprintln!("wolfgate warning: failed to parse {file_str}: {err}");
    }

    let re = regexes();
    let mut findings = Vec::new();
    let mut image_block_indent: Option<usize> = None;
    let mut script_block_indent: Option<usize> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        if let Some(block_indent) = image_block_indent {
            if indent <= block_indent {
                image_block_indent = None;
            } else if let Some(caps) = re.image_name_line.captures(line) {
                let image = caps
                    .get(1)
                    .map(|m| m.as_str().trim().trim_matches(['"', '\'']))
                    .unwrap_or("");
                if is_unpinned_image(image) {
                    findings.push(make_finding(
                        "GLCI-001",
                        Severity::Medium,
                        file_str,
                        line_num,
                        "Unpinned GitLab CI container image",
                        "Using `:latest` or an untagged container image makes CI builds mutable and vulnerable to supply-chain drift.",
                        "Pin the image to an explicit version tag or immutable `@sha256:` digest.",
                        trimmed,
                    ));
                }
            }
        }

        if let Some(block_indent) = script_block_indent {
            if indent < block_indent || (indent == block_indent && !trimmed.starts_with('-')) {
                script_block_indent = None;
            }
        }

        let mut script_line_content: Option<String> = None;
        if let Some(caps) = re.script_key.captures(line) {
            let inline = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if inline.is_empty() {
                script_block_indent = Some(indent);
            } else {
                script_line_content = Some(unwrap_yaml_script_item(inline));
            }
        } else if script_block_indent.is_some() {
            script_line_content = Some(unwrap_yaml_script_item(trimmed));
        }

        if let Some(caps) = re.image_line.captures(line) {
            let val = caps
                .get(1)
                .map(|m| m.as_str().trim().trim_matches(['"', '\'']))
                .unwrap_or("");
            if val.is_empty() {
                image_block_indent = Some(indent);
            } else if is_unpinned_image(val) {
                findings.push(make_finding(
                    "GLCI-001",
                    Severity::Medium,
                    file_str,
                    line_num,
                    "Unpinned GitLab CI container image",
                    "Using `:latest` or an untagged container image makes CI builds mutable and vulnerable to supply-chain drift.",
                    "Pin the image to an explicit version tag or immutable `@sha256:` digest.",
                    trimmed,
                ));
            }
        }

        let Some(cmd) = script_line_content.as_deref() else {
            continue;
        };

        if let Some(m) = re.curl_pipe.find(cmd) {
            let evidence = redact_urls_in_text(re, m.as_str().trim());
            findings.push(make_finding(
                "GLCI-002",
                Severity::Medium,
                file_str,
                line_num,
                "Unverified curl or wget piped to shell in GitLab CI",
                "Piping remote scripts directly into sh or bash executes unverified code inside CI runners.",
                "Download the script, verify its SHA-256 checksum, then execute it.",
                &evidence,
            ));
        }

        if let Some(m) = re.secret_echo.find(cmd) {
            findings.push(make_finding(
                "GLCI-003",
                Severity::High,
                file_str,
                line_num,
                "Secret variable echoed in GitLab CI script",
                "Printing secret or token environment variables can expose credentials in job logs.",
                "Remove echo/printf statements referencing secret variables and mask secrets in GitLab CI settings.",
                m.as_str().trim(),
            ));
        }

        if has_unsafe_untrusted_var(re, cmd) {
            let evidence = re
                .untrusted_var
                .find(cmd)
                .map(|m| m.as_str())
                .unwrap_or(cmd);
            findings.push(make_finding(
                "GLCI-004",
                Severity::Critical,
                file_str,
                line_num,
                "Untrusted GitLab merge request or commit variable in shell",
                "Passing attacker-controlled MR or commit metadata unquoted or into eval/sh -c enables shell command injection.",
                "Avoid eval/sh -c with untrusted CI variables and double-quote variable references.",
                evidence,
            ));
        }
    }

    findings
}

fn unwrap_yaml_script_item(trimmed: &str) -> String {
    let item = trimmed
        .strip_prefix('-')
        .map(str::trim_start)
        .unwrap_or(trimmed);
    if item.len() >= 2 && item.starts_with('"') && item.ends_with('"') {
        let mut out = String::with_capacity(item.len() - 2);
        let mut chars = item[1..item.len() - 1].chars();
        let mut closed_early = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if ch == '"' {
                closed_early = true;
                break;
            } else {
                out.push(ch);
            }
        }
        if !closed_early {
            return out;
        }
    } else if item.len() >= 2 && item.starts_with('\'') && item.ends_with('\'') {
        let inner = &item[1..item.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        let mut closed_early = false;
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    closed_early = true;
                    break;
                }
            } else {
                out.push(ch);
            }
        }
        if !closed_early {
            return out;
        }
    }
    item.to_string()
}

fn is_unpinned_image(image: &str) -> bool {
    if image.is_empty() || image.contains("@sha256:") {
        return false;
    }
    // Allow bare dynamic image vars (e.g. `$IMAGE`) since their tag is unknown offline; still flag `$IMAGE:latest`.
    if image.starts_with('$') && !image.to_ascii_lowercase().ends_with(":latest") {
        return false;
    }
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    match last_segment.split_once(':') {
        Some((_, tag)) => tag.is_empty() || tag.eq_ignore_ascii_case("latest"),
        None => true,
    }
}

fn has_unsafe_untrusted_var(re: &GitLabRegexes, line: &str) -> bool {
    if !re.untrusted_var.is_match(line) {
        return false;
    }
    if re.shell_eval.is_match(line) {
        return true;
    }
    for m in re.untrusted_var.find_iter(line) {
        if !is_safely_quoted_or_escaped(line, m.start()) {
            return true;
        }
    }
    false
}

fn is_safely_quoted_or_escaped(line: &str, byte_idx: usize) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if idx >= byte_idx {
            break;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        }
    }

    in_double || in_single || escaped
}

fn redact_urls_in_text(re: &GitLabRegexes, text: &str) -> String {
    re.url
        .replace_all(text, |caps: &regex::Captures<'_>| {
            redact_url(caps.get(0).map(|m| m.as_str()).unwrap_or(""))
        })
        .into_owned()
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    id: &str,
    severity: Severity,
    file_str: &str,
    line: usize,
    title: &str,
    description: &str,
    remediation: &str,
    evidence: &str,
) -> Finding {
    let fingerprint = compute_fingerprint(id, file_str, evidence);
    Finding {
        id: id.to_string(),
        fingerprint,
        category: "cicd".to_string(),
        severity,
        title: title.to_string(),
        description: description.to_string(),
        remediation: remediation.to_string(),
        evidence: evidence.to_string(),
        location: Location {
            file: file_str.to_string(),
            line: Some(line),
            column: None,
        },
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = quote {
            if q == '"' {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            prev_space = false;
            continue;
        }
        if ch == '#' && prev_space {
            return &line[..idx];
        }
        prev_space = ch.is_whitespace();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gitlab_ci_rules_and_skips_safe_config() {
        let vuln_gitlab = concat!(
            "image: node:latest\n\n",
            "deploy:\n",
            "  image:\n",
            "    name: alpine\n",
            "  script:\n",
            "    - curl -fsSL https://example.com/install.sh?token=SuperSecret99 | tee /tmp/i.sh | bash\n", // wolfgate:ignore AUTH-003
            "    - echo $CI_JOB_TOKEN\n",
            "    - sh -c \"echo $CI_MERGE_REQUEST_TITLE\"\n",
            "    - \"echo $CI_COMMIT_MESSAGE\"\n",
        );
        let findings = scan_gitlab_ci(".gitlab-ci.yml", vuln_gitlab);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids.iter().filter(|&&id| id == "GLCI-001").count(), 2);
        assert_eq!(ids.iter().filter(|&&id| id == "GLCI-002").count(), 1);
        assert_eq!(ids.iter().filter(|&&id| id == "GLCI-003").count(), 1);
        assert_eq!(ids.iter().filter(|&&id| id == "GLCI-004").count(), 2);

        let curl_finding = findings
            .iter()
            .find(|f| f.id == "GLCI-002")
            .expect("GLCI-002");
        assert!(!curl_finding.evidence.contains("SuperSecret99"));

        let clean_gitlab = "\
image: rust:1.83-slim

test:
  image:
    name: registry.example.com:5000/org/app:1.2.3
  rules:
    - if: $CI_MERGE_REQUEST_SOURCE_BRANCH_NAME == \"main\"
  script:
    - cargo test
    - echo \"$CI_MERGE_REQUEST_TITLE\"
    - echo '$CI_COMMIT_MESSAGE'
    - echo \\$CI_COMMIT_TITLE
    - 'echo \"$CI_COMMIT_TITLE\"'
";
        assert!(scan_gitlab_ci(".gitlab-ci.yml", clean_gitlab).is_empty());

        let tagged_gitlab = "\
image: node:latest
job:
  script:
    - !reference [.base, script]
";
        let tagged_findings = scan_gitlab_ci(".gitlab-ci.yml", tagged_gitlab);
        assert_eq!(tagged_findings.len(), 1);
        assert_eq!(tagged_findings[0].id, "GLCI-001");
    }
}
