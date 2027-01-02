//! Untrusted context to shell sink taint tracer (`GHA-002`).

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::cicd::github::Workflow;
use regex::Regex;
use std::sync::OnceLock;

/// Attacker-controlled GitHub Actions context paths that must never be
/// interpolated directly into `run:` shell scripts.
const UNTRUSTED_CONTEXTS: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.commits",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.head_ref",
];

fn expr_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("expr block regex must be valid"))
}

/// Traces untrusted GitHub Actions context expressions flowing into `run:` and
/// `actions/github-script@*` `with.script` sinks.
pub fn analyze_taint(workflow: &Workflow) -> Vec<Finding> {
    let re = expr_block_regex();
    let mut findings = Vec::new();

    for job in &workflow.jobs {
        for step in &job.steps {
            if let Some(run_script) = &step.run {
                let run_line = step.run_line.unwrap_or(step.line);
                scan_sink_for_taint(
                    workflow,
                    &job.id,
                    "run",
                    run_script,
                    run_line,
                    re,
                    &mut findings,
                );
            }

            let is_github_script = step.uses.as_deref().is_some_and(|u| {
                u.trim()
                    .to_ascii_lowercase()
                    .starts_with("actions/github-script@")
            });
            if is_github_script {
                if let Some(script) = step.with.get("script") {
                    let script_line = step.script_line.unwrap_or(step.line);
                    scan_sink_for_taint(
                        workflow,
                        &job.id,
                        "script",
                        script,
                        script_line,
                        re,
                        &mut findings,
                    );
                }
            }
        }
    }

    findings
}

fn scan_sink_for_taint(
    workflow: &Workflow,
    job_id: &str,
    sink_label: &str,
    sink_text: &str,
    line: usize,
    re: &Regex,
    findings: &mut Vec<Finding>,
) {
    let mut matched_sources: Vec<&'static str> = Vec::new();

    for caps in re.captures_iter(sink_text) {
        let Some(expr) = caps.get(1) else {
            continue;
        };
        let lower = expr.as_str().to_ascii_lowercase();
        for &source in UNTRUSTED_CONTEXTS {
            if contains_context_path(&lower, source) && !matched_sources.contains(&source) {
                matched_sources.push(source);
            }
        }
    }

    matched_sources.sort_unstable();
    for source in matched_sources {
        let evidence = format!("job:{job_id} -> {sink_label}: ${{{{ {source} }}}}");
        let fingerprint = compute_fingerprint("GHA-002", &workflow.file, &evidence);
        let (title, description, remediation) = if sink_label == "script" {
            (
                "Untrusted context interpolated in github-script block",
                format!(
                    "Attacker-controlled `{source}` is expanded directly inside `actions/github-script` `with.script`, enabling JavaScript injection.",
                ),
                "Pass the value through step `env:` and read it from `process.env.VAR` inside `with.script`.",
            )
        } else {
            (
                "Untrusted context interpolated in shell run block",
                format!(
                    "Attacker-controlled `{source}` is expanded directly inside `run:`, enabling shell injection.",
                ),
                "Pass the value through step `env:` and reference it double-quoted as `\"$VAR\"`.",
            )
        };

        findings.push(Finding {
            id: "GHA-002".to_string(),
            fingerprint,
            category: "cicd".to_string(),
            severity: Severity::Critical,
            title: title.to_string(),
            description,
            remediation: remediation.to_string(),
            evidence,
            location: Location {
                file: workflow.file.clone(),
                line: Some(line),
                column: None,
            },
        });
    }
}

fn contains_context_path(expr_lower: &str, context: &str) -> bool {
    for (idx, _) in expr_lower.match_indices(context) {
        let before_ok = idx == 0
            || !expr_lower[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        let after_idx = idx + context.len();
        let after_ok = after_idx == expr_lower.len()
            || !expr_lower[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::cicd::github::parse_workflow;

    #[test]
    fn detects_direct_untrusted_context_in_run_block() {
        let yaml = "\
on: issues
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo \"${{ github.event.issue.title }}\"
          echo ${{ github.head_ref }}
";
        let wf = parse_workflow(".github/workflows/triage.yml", yaml).expect("parse workflow");
        let findings = analyze_taint(&wf);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.id == "GHA-002"));
        assert!(findings.iter().all(|f| f.severity == Severity::Critical));
        assert_eq!(findings[0].location.line, Some(6));
    }

    #[test]
    fn detects_untrusted_context_inside_compound_expression() {
        let yaml = "\
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo ${{ format('PR: {0}', github.event.pull_request.body) }}
";
        let wf = parse_workflow(".github/workflows/pr.yml", yaml).expect("parse workflow");
        let findings = analyze_taint(&wf);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "GHA-002");
        assert!(findings[0]
            .evidence
            .contains("github.event.pull_request.body"));
    }

    #[test]
    fn allows_safe_env_var_indirection() {
        let yaml = "\
on: issues
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: echo \"$ISSUE_TITLE\"
";
        let wf = parse_workflow(".github/workflows/safe.yml", yaml).expect("parse workflow");
        assert!(analyze_taint(&wf).is_empty());
    }

    #[test]
    fn detects_github_script_taint_and_workflow_run_contexts_while_allowing_env() {
        let yaml = "\
on: workflow_run
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
        with:
          script: |
            const b = '${{ github.event.workflow_run.head_branch }}';
            const m = '${{ github.event.workflow_run.head_commit.message }}';
      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
        env:
          HEAD_BRANCH: ${{ github.event.workflow_run.head_branch }}
        with:
          script: |
            console.log(process.env.HEAD_BRANCH);
";
        let wf = parse_workflow(".github/workflows/script.yml", yaml).expect("parse workflow");
        let findings = analyze_taint(&wf);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.id == "GHA-002"));
        assert!(findings.iter().all(|f| f.location.line == Some(8)));
        assert!(findings.iter().all(|f| f.evidence.contains("script: ${{")));
    }
}
