//! Declarative YAML rule evaluator for GitHub Actions workflows (`GHA-003`..`GHA-006`).

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::cicd::github::{PermissionScope, Workflow};
use regex::Regex;
use serde::Deserialize;
use std::sync::OnceLock;

const BUILTIN_GHA_RULES_YAML: &str = include_str!("../../../rules/cicd-github.yml");

#[derive(Debug, Deserialize)]
struct CicdRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    target: String,
    check: String,
}

fn builtin_rules() -> &'static [CicdRule] {
    static RULES: OnceLock<Vec<CicdRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        serde_yaml::from_str(BUILTIN_GHA_RULES_YAML)
            .expect("built-in cicd-github.yml must be valid")
    })
}

fn curl_pipe_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b")
            .expect("curl pipe regex must be valid")
    })
}

fn expr_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("expr block regex must be valid"))
}

fn secret_ident_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bsecrets\.([A-Za-z0-9_]+)\b").expect("secret ident regex must be valid")
    })
}

/// Evaluates built-in GitHub Actions YAML policy rules (`GHA-003`..`GHA-007`).
pub fn evaluate_rules(workflow: &Workflow) -> Vec<Finding> {
    let mut findings = Vec::new();

    for rule in builtin_rules() {
        if rule.target != "github_actions" {
            continue;
        }
        match rule.check.as_str() {
            "action_not_pinned_sha" => check_unpinned_actions(workflow, rule, &mut findings),
            "broad_or_missing_permissions" => check_permissions(workflow, rule, &mut findings),
            "curl_pipe_shell" => check_curl_pipe_shell(workflow, rule, &mut findings),
            "inline_secret_in_run" => check_inline_secrets(workflow, rule, &mut findings),
            "reusable_workflow_not_pinned_sha" => {
                check_unpinned_reusable_workflows(workflow, rule, &mut findings)
            }
            _ => {}
        }
    }

    findings
}

/// Evaluates step-level rules (`GHA-003` and `GHA-005` only; never `GHA-004`) on a composite action.
pub fn evaluate_composite_action_rules(action: &Workflow) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in builtin_rules() {
        if rule.target != "github_actions" {
            continue;
        }
        match rule.check.as_str() {
            "action_not_pinned_sha" => check_unpinned_actions(action, rule, &mut findings),
            "curl_pipe_shell" => check_curl_pipe_shell(action, rule, &mut findings),
            _ => {}
        }
    }
    findings
}

fn emit(workflow: &Workflow, rule: &CicdRule, line: usize, evidence: String) -> Finding {
    let fingerprint = compute_fingerprint(&rule.id, &workflow.file, &evidence);
    Finding {
        id: rule.id.clone(),
        fingerprint,
        category: rule.category.clone(),
        severity: rule.severity,
        title: rule.title.clone(),
        description: rule.description.clone(),
        remediation: rule.remediation.clone(),
        evidence,
        location: Location {
            file: workflow.file.clone(),
            line: Some(line),
            column: None,
        },
    }
}

fn check_unpinned_actions(workflow: &Workflow, rule: &CicdRule, out: &mut Vec<Finding>) {
    for job in &workflow.jobs {
        for step in &job.steps {
            let Some(uses) = &step.uses else {
                continue;
            };
            let trimmed = uses.trim();
            if trimmed.starts_with("./") {
                continue;
            }
            if let Some(image) = trimmed.strip_prefix("docker://") {
                if !is_pinned_docker_image(image) {
                    let line = step.uses_line.unwrap_or(step.line);
                    let mut finding = emit(workflow, rule, line, format!("uses: {trimmed}"));
                    finding.title = "Unpinned Docker image in GitHub Actions step".to_string();
                    finding.description = String::from(
                        "Using an untagged or `:latest` `docker://` image allows mutable upstream image changes.",
                    );
                    finding.remediation = String::from(
                        "Pin the Docker image to an explicit version tag or `@sha256:<64-char digest>`.",
                    );
                    out.push(finding);
                }
                continue;
            }
            if !is_pinned_full_sha(trimmed) {
                let line = step.uses_line.unwrap_or(step.line);
                out.push(emit(workflow, rule, line, format!("uses: {trimmed}")));
            }
        }
    }
}

fn check_unpinned_reusable_workflows(workflow: &Workflow, rule: &CicdRule, out: &mut Vec<Finding>) {
    for job in &workflow.jobs {
        let Some(uses) = &job.uses else {
            continue;
        };
        let trimmed = uses.trim();
        if trimmed.starts_with("./") {
            continue;
        }
        if !is_pinned_full_sha(trimmed) {
            let line = job.uses_line.unwrap_or(job.line);
            out.push(emit(
                workflow,
                rule,
                line,
                format!("job:{} uses: {trimmed}", job.id),
            ));
        }
    }
}

fn is_pinned_docker_image(image: &str) -> bool {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((_, digest)) = trimmed.rsplit_once("@sha256:") {
        let clean = digest.split_whitespace().next().unwrap_or("");
        return clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let after_slash = trimmed.rsplit('/').next().unwrap_or(trimmed);
    match after_slash.split_once(':') {
        None => false,
        Some((_, tag)) => !tag.is_empty() && !tag.eq_ignore_ascii_case("latest"),
    }
}

fn is_pinned_full_sha(uses: &str) -> bool {
    let Some((_, reference)) = uses.rsplit_once('@') else {
        return false;
    };
    let clean = reference.split_whitespace().next().unwrap_or("");
    clean.len() == 40 && clean.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_permissions(workflow: &Workflow, rule: &CicdRule, out: &mut Vec<Finding>) {
    match &workflow.permissions {
        None => {
            out.push(emit(
                workflow,
                rule,
                1,
                "missing top-level permissions block".to_string(),
            ));
        }
        Some(perms) if perms.scope == PermissionScope::WriteAll => {
            out.push(emit(
                workflow,
                rule,
                perms.line,
                "permissions: write-all".to_string(),
            ));
        }
        Some(_) => {}
    }

    for job in &workflow.jobs {
        if let Some(perms) = &job.permissions {
            if perms.scope == PermissionScope::WriteAll {
                out.push(emit(
                    workflow,
                    rule,
                    perms.line,
                    format!("job:{} permissions: write-all", job.id),
                ));
            }
        }
    }
}

fn url_userinfo_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?://)([^/\s?#|]+)@").expect("url userinfo regex must be valid")
    })
}

fn url_query_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([?&](?:token|access_token|api_key|apikey|key|password|pwd|pass|secret)=)[^&\s'"`|#)]+"#,
        )
        .expect("url query secret regex must be valid")
    })
}

fn sanitize_shell_command(cmd: &str) -> String {
    let masked_userinfo = url_userinfo_regex().replace_all(cmd, "${1}****@");
    url_query_secret_regex()
        .replace_all(&masked_userinfo, "${1}****")
        .trim()
        .to_string()
}

fn check_curl_pipe_shell(workflow: &Workflow, rule: &CicdRule, out: &mut Vec<Finding>) {
    let re = curl_pipe_regex();
    for job in &workflow.jobs {
        for step in &job.steps {
            let Some(run) = &step.run else {
                continue;
            };
            if let Some(m) = re.find(run) {
                let line = step.run_line.unwrap_or(step.line);
                let evidence = sanitize_shell_command(m.as_str());
                out.push(emit(workflow, rule, line, evidence));
            }
        }
    }
}

fn check_inline_secrets(workflow: &Workflow, rule: &CicdRule, out: &mut Vec<Finding>) {
    let expr_re = expr_block_regex();
    let ident_re = secret_ident_regex();

    for job in &workflow.jobs {
        for step in &job.steps {
            let Some(run) = &step.run else {
                continue;
            };
            let mut names: Vec<String> = Vec::new();
            for block in expr_re.captures_iter(run) {
                let Some(expr) = block.get(1) else {
                    continue;
                };
                for caps in ident_re.captures_iter(expr.as_str()) {
                    if let Some(m) = caps.get(1) {
                        let name = m.as_str().to_string();
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
            }
            names.sort();
            let line = step.run_line.unwrap_or(step.line);
            for name in names {
                let evidence = format!("job:{} -> run: ${{{{ secrets.{name} }}}}", job.id);
                out.push(emit(workflow, rule, line, evidence));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::cicd::github::parse_workflow;
    use crate::scanners::cicd::CicdScanner;
    use crate::scanners::Scanner;
    use std::path::Path;

    #[test]
    fn detects_gha_003_through_gha_006() {
        let yaml = "\
on: push
jobs:
  release:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
      - run: |
          curl -fsSL https://example.com/install.sh | bash
          echo ${{ secrets.RELEASE_TOKEN }}
";
        let wf = parse_workflow(".github/workflows/release.yml", yaml).expect("parse workflow");
        let findings = evaluate_rules(&wf);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"GHA-003"));
        assert!(ids.contains(&"GHA-004"));
        assert!(ids.contains(&"GHA-005"));
        assert!(ids.contains(&"GHA-006"));
    }

    #[test]
    fn allows_sha_pinned_actions_and_minimal_permissions() {
        let yaml = "\
on: push
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - env:
          API_TOKEN: ${{ secrets.API_TOKEN }}
        run: cargo test
";
        let wf = parse_workflow(".github/workflows/ci.yml", yaml).expect("parse workflow");
        assert!(evaluate_rules(&wf).is_empty());
    }

    #[test]
    fn redacts_url_secrets_in_curl_pipe_evidence() {
        let yaml = concat!(
            "on: push\n",
            "permissions:\n",
            "  contents: read\n",
            "jobs:\n",
            "  setup:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            // wolfgate:ignore AUTH-003
            "      - run: curl -fsSL https://user:p@ss@example.com/install.sh?token=tok123|bash\n"
        );
        let wf = parse_workflow(".github/workflows/setup.yml", yaml).expect("parse workflow");
        let findings = evaluate_rules(&wf);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "GHA-005");
        assert!(!findings[0].evidence.contains("p@ss"));
        assert!(!findings[0].evidence.contains("tok123"));
        assert!(findings[0].evidence.contains("|bash"));
    }

    #[test]
    fn cicd_scanner_combines_engines_and_handles_invalid_yaml() {
        let scanner = CicdScanner::new();
        let bad = scanner.scan_file(Path::new(".github/workflows/bad.yml"), "on: [unclosed");
        assert!(bad.is_empty());

        let non_wf = scanner.scan_file(Path::new("config/app.yml"), "on: push\n");
        assert!(non_wf.is_empty());
    }

    #[test]
    fn checks_docker_uses_reusable_workflows_and_composite_actions() {
        let scanner = CicdScanner::new();

        let wf_yaml = "\
on: push
permissions: read-all
jobs:
  call_unpinned:
    uses: org/repo/.github/workflows/release.yml@v2
  call_pinned:
    uses: org/repo/.github/workflows/release.yml@3d3c42e5aac5ba805825da76410c181273ba90b1
  call_local:
    uses: ./.github/workflows/local.yml
  container_steps:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine
      - uses: docker://ghcr.io/org/tool:latest
      - uses: docker://alpine:3.21
      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
";
        let wf_findings = scanner.scan_file(Path::new(".github/workflows/deploy.yml"), wf_yaml);
        let summary: Vec<(&str, Option<usize>)> = wf_findings
            .iter()
            .map(|f| (f.id.as_str(), f.location.line))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("GHA-003", Some(13)),
                ("GHA-003", Some(14)),
                ("GHA-007", Some(5)),
            ]
        );
        assert!(wf_findings[0].remediation.contains("@sha256:"));

        let composite_yaml = "\
name: Demo Composite
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
    - shell: bash
      run: curl -fsSL https://example.com/install.sh | bash
";
        let comp_findings = scanner.scan_file(Path::new("actions/demo/action.yml"), composite_yaml);
        let comp_ids: Vec<&str> = comp_findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(comp_ids, vec!["GHA-003", "GHA-005"]);
        assert_eq!(comp_findings[0].location.line, Some(5));
        assert_eq!(comp_findings[1].location.line, Some(7));

        // Repo's own composite action.yml must yield zero findings.
        let own_action = include_str!("../../../action.yml");
        assert!(scanner
            .scan_file(Path::new("action.yml"), own_action)
            .is_empty());
    }
}
