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
    "github.head_ref",
];

fn expr_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("expr block regex must be valid"))
}

/// Traces untrusted GitHub Actions context expressions flowing into `run:` sinks.
pub fn analyze_taint(workflow: &Workflow) -> Vec<Finding> {
    let re = expr_block_regex();
    let mut findings = Vec::new();

    for job in &workflow.jobs {
        for step in &job.steps {
            let Some(run_script) = &step.run else {
                continue;
            };
            let run_line = step.run_line.unwrap_or(step.line);
            let mut matched_sources: Vec<&'static str> = Vec::new();

            for caps in re.captures_iter(run_script) {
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
                let evidence = format!("job:{} -> run: ${{{{ {source} }}}}", job.id);
                let fingerprint = compute_fingerprint("GHA-002", &workflow.file, &evidence);

                findings.push(Finding {
                    id: "GHA-002".to_string(),
                    fingerprint,
                    category: "cicd".to_string(),
                    severity: Severity::Critical,
                    title: "Untrusted context interpolated in shell run block".to_string(),
                    description: format!(
                        "Attacker-controlled `{source}` is expanded directly inside `run:`, enabling shell injection.",
                    ),
                    remediation: String::from(
                        "Pass the value through step `env:` and reference it double-quoted as `\"$VAR\"`.",
                    ),
                    evidence,
                    location: Location {
                        file: workflow.file.clone(),
                        line: Some(run_line),
                        column: None,
                    },
                });
            }
        }
    }

    findings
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
}
