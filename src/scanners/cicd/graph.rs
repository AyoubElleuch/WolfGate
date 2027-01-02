//! Directed attack-path graph analyzer for CI/CD workflows.

use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::cicd::github::{Job, PermissionScope, Permissions, Step, Workflow};
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Nodes in a GitHub Actions workflow security graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowNode {
    Trigger {
        event: String,
        line: usize,
    },
    Job {
        id: String,
        line: usize,
    },
    Step {
        index: usize,
        line: usize,
    },
    Action {
        uses: String,
        untrusted_checkout: bool,
        untrusted_workflow_run_checkout: bool,
        line: usize,
    },
    SecretRef {
        name: String,
        line: usize,
    },
    Permission {
        writable: bool,
        label: String,
        line: usize,
    },
}

/// Directed relationships connecting workflow graph nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowEdge {
    Triggers,
    HasPermission,
    ContainsStep,
    UsesAction,
    AccessesSecret,
}

/// Directed attack-path graph built from a parsed GitHub Actions workflow.
pub struct WorkflowGraph {
    pub graph: DiGraph<WorkflowNode, WorkflowEdge>,
    pub trigger_nodes: Vec<NodeIndex>,
}

impl WorkflowGraph {
    /// Builds a directed security graph from `workflow`.
    pub fn from_workflow(workflow: &Workflow) -> Self {
        let mut graph = DiGraph::new();
        let mut trigger_nodes = Vec::new();

        for trigger in &workflow.triggers {
            let idx = graph.add_node(WorkflowNode::Trigger {
                event: trigger.event.clone(),
                line: trigger.line,
            });
            trigger_nodes.push(idx);
        }

        for job in &workflow.jobs {
            let job_idx = graph.add_node(WorkflowNode::Job {
                id: job.id.clone(),
                line: job.line,
            });
            for &trig_idx in &trigger_nodes {
                graph.add_edge(trig_idx, job_idx, WorkflowEdge::Triggers);
            }

            let effective_perms = job.permissions.as_ref().or(workflow.permissions.as_ref());
            let (writable, perm_label, perm_line) = summarize_permissions(effective_perms, job);
            let perm_idx = graph.add_node(WorkflowNode::Permission {
                writable,
                label: perm_label,
                line: perm_line,
            });
            graph.add_edge(job_idx, perm_idx, WorkflowEdge::HasPermission);

            for secret_name in extract_env_secret_refs(&workflow.env, &job.env) {
                let secret_idx = graph.add_node(WorkflowNode::SecretRef {
                    name: secret_name,
                    line: job.line,
                });
                graph.add_edge(job_idx, secret_idx, WorkflowEdge::AccessesSecret);
            }

            for (step_i, step) in job.steps.iter().enumerate() {
                let step_idx = graph.add_node(WorkflowNode::Step {
                    index: step_i,
                    line: step.line,
                });
                graph.add_edge(job_idx, step_idx, WorkflowEdge::ContainsStep);

                if let Some(uses) = &step.uses {
                    let action_idx = graph.add_node(WorkflowNode::Action {
                        uses: uses.clone(),
                        untrusted_checkout: is_untrusted_pr_checkout(step, uses),
                        untrusted_workflow_run_checkout: is_untrusted_workflow_run_checkout(
                            step, uses,
                        ),
                        line: step.uses_line.unwrap_or(step.line),
                    });
                    graph.add_edge(step_idx, action_idx, WorkflowEdge::UsesAction);
                }

                if let Some(run) = &step.run {
                    if is_untrusted_workflow_run_git_checkout(run) {
                        let action_idx = graph.add_node(WorkflowNode::Action {
                            uses: "git checkout (workflow_run head)".to_string(),
                            untrusted_checkout: false,
                            untrusted_workflow_run_checkout: true,
                            line: step.run_line.unwrap_or(step.line),
                        });
                        graph.add_edge(step_idx, action_idx, WorkflowEdge::UsesAction);
                    }
                }

                for secret_name in extract_secret_refs(step) {
                    let secret_idx = graph.add_node(WorkflowNode::SecretRef {
                        name: secret_name,
                        line: step.run_line.unwrap_or(step.line),
                    });
                    graph.add_edge(step_idx, secret_idx, WorkflowEdge::AccessesSecret);
                }
            }
        }

        Self {
            graph,
            trigger_nodes,
        }
    }
}

/// Analyzes `workflow` for dangerous multi-hop attack paths (`GHA-001` and `GHA-008`).
pub fn analyze_attack_paths(workflow: &Workflow) -> Vec<Finding> {
    let wf_graph = WorkflowGraph::from_workflow(workflow);
    let mut findings = Vec::new();

    for &trig_idx in &wf_graph.trigger_nodes {
        let WorkflowNode::Trigger { event, .. } = &wf_graph.graph[trig_idx] else {
            continue;
        };
        let is_pr_target = event.eq_ignore_ascii_case("pull_request_target");
        let is_workflow_run = event.eq_ignore_ascii_case("workflow_run");
        if !is_pr_target && !is_workflow_run {
            continue;
        }

        for edge in wf_graph.graph.edges(trig_idx) {
            if *edge.weight() != WorkflowEdge::Triggers {
                continue;
            }
            let job_idx = edge.target();
            let WorkflowNode::Job { id: job_id, .. } = &wf_graph.graph[job_idx] else {
                continue;
            };

            let mut untrusted_checkout: Option<(String, usize)> = None;
            let mut writable_perm: Option<String> = None;
            let mut secret_names: Vec<String> = Vec::new();

            for job_edge in wf_graph.graph.edges(job_idx) {
                match job_edge.weight() {
                    WorkflowEdge::HasPermission => {
                        if let WorkflowNode::Permission {
                            writable: true,
                            label,
                            ..
                        } = &wf_graph.graph[job_edge.target()]
                        {
                            writable_perm = Some(label.clone());
                        }
                    }
                    WorkflowEdge::AccessesSecret => {
                        if let WorkflowNode::SecretRef { name, .. } =
                            &wf_graph.graph[job_edge.target()]
                        {
                            if !secret_names.contains(name) {
                                secret_names.push(name.clone());
                            }
                        }
                    }
                    WorkflowEdge::ContainsStep => {
                        let step_idx = job_edge.target();
                        for step_edge in wf_graph.graph.edges(step_idx) {
                            match &wf_graph.graph[step_edge.target()] {
                                WorkflowNode::Action {
                                    uses,
                                    untrusted_checkout: pr_untrusted,
                                    untrusted_workflow_run_checkout: wf_run_untrusted,
                                    line,
                                } if (is_pr_target && *pr_untrusted)
                                    || (is_workflow_run && *wf_run_untrusted) =>
                                {
                                    untrusted_checkout = Some((uses.clone(), *line));
                                }
                                WorkflowNode::SecretRef { name, .. }
                                    if !secret_names.contains(name) =>
                                {
                                    secret_names.push(name.clone());
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some((checkout_action, checkout_line)) = untrusted_checkout {
                let has_risk_sink = writable_perm.is_some() || !secret_names.is_empty();
                if !has_risk_sink {
                    continue;
                }

                let mut risk_parts = Vec::new();
                if let Some(perm) = writable_perm {
                    risk_parts.push(perm);
                }
                if !secret_names.is_empty() {
                    secret_names.sort();
                    risk_parts.push(format!("secrets({})", secret_names.join(", ")));
                }

                let (rule_id, trigger_label, title, description, remediation) = if is_pr_target {
                    (
                        "GHA-001",
                        "pull_request_target",
                        "Dangerous pull_request_target attack path",
                        "Workflow triggers on `pull_request_target`, checks out untrusted PR head code, and exposes write permissions or secrets.",
                        "Use `pull_request` instead, or never checkout PR head code with write permissions or secrets.",
                    )
                } else {
                    (
                        "GHA-008",
                        "workflow_run",
                        "Dangerous workflow_run attack path",
                        "Workflow triggers on `workflow_run`, checks out untrusted triggering workflow head code, and exposes write permissions or secrets.",
                        "Do not checkout `github.event.workflow_run.head_sha`/`head_branch` in a privileged `workflow_run` job, or restrict permissions to read-only without secrets.",
                    )
                };

                let evidence = format!(
                    "{trigger_label} -> job:{job_id} -> {checkout_action} + {}",
                    risk_parts.join(" + ")
                );
                let fingerprint = compute_fingerprint(rule_id, &workflow.file, &evidence);

                findings.push(Finding {
                    id: rule_id.to_string(),
                    fingerprint,
                    category: "cicd".to_string(),
                    severity: Severity::Critical,
                    title: title.to_string(),
                    description: description.to_string(),
                    remediation: remediation.to_string(),
                    evidence,
                    location: Location {
                        file: workflow.file.clone(),
                        line: Some(checkout_line),
                        column: None,
                    },
                });
            }
        }
    }

    findings
}

fn summarize_permissions(perms: Option<&Permissions>, job: &Job) -> (bool, String, usize) {
    let Some(p) = perms else {
        return (true, "default-permissions".to_string(), job.line);
    };

    match &p.scope {
        PermissionScope::ReadAll => (false, "read-all".to_string(), p.line),
        PermissionScope::WriteAll => (true, "write-all".to_string(), p.line),
        PermissionScope::Scoped(map) => {
            let write_scopes: Vec<String> = map
                .iter()
                .filter(|(_, level)| level.eq_ignore_ascii_case("write"))
                .map(|(scope, _)| format!("{scope}:write"))
                .collect();
            if write_scopes.is_empty() {
                (false, "read-only".to_string(), p.line)
            } else {
                (true, write_scopes.join(","), p.line)
            }
        }
    }
}

fn is_untrusted_pr_checkout(step: &Step, uses: &str) -> bool {
    let lower_uses = uses.to_ascii_lowercase();
    if !lower_uses.starts_with("actions/checkout@") {
        return false;
    }
    let Some(ref_val) = step.with.get("ref") else {
        return false;
    };
    let lower_ref = ref_val.to_ascii_lowercase();
    lower_ref.contains("github.event.pull_request.head")
        || lower_ref.contains("github.head_ref")
        || lower_ref.contains("refs/pull/")
}

fn is_untrusted_workflow_run_checkout(step: &Step, uses: &str) -> bool {
    let lower_uses = uses.to_ascii_lowercase();
    if !lower_uses.starts_with("actions/checkout@") {
        return false;
    }
    let Some(ref_val) = step.with.get("ref") else {
        return false;
    };
    let lower_ref = ref_val.to_ascii_lowercase();
    lower_ref.contains("github.event.workflow_run.head_sha")
        || lower_ref.contains("github.event.workflow_run.head_branch")
}

fn is_untrusted_workflow_run_git_checkout(run: &str) -> bool {
    static GIT_CHECKOUT_RE: OnceLock<Regex> = OnceLock::new();
    let re = GIT_CHECKOUT_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bgit\s+checkout\b[^\n]*\$\{\{[^}]*\bgithub\.event\.workflow_run\.head_(?:sha|branch)\b",
        )
        .expect("workflow_run git checkout regex valid")
    });
    re.is_match(run)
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

fn collect_secrets_from_text(text: &str, out: &mut Vec<String>) {
    let expr_re = expr_block_regex();
    let ident_re = secret_ident_regex();
    for block in expr_re.captures_iter(text) {
        let Some(expr) = block.get(1) else {
            continue;
        };
        for caps in ident_re.captures_iter(expr.as_str()) {
            if let Some(m) = caps.get(1) {
                let name = m.as_str().to_string();
                if !name.eq_ignore_ascii_case("GITHUB_TOKEN") && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
    }
}

fn extract_env_secret_refs(
    wf_env: &BTreeMap<String, String>,
    job_env: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut names = Vec::new();
    for val in wf_env.values().chain(job_env.values()) {
        collect_secrets_from_text(val, &mut names);
    }
    names
}

fn extract_secret_refs(step: &Step) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(run) = &step.run {
        collect_secrets_from_text(run, &mut names);
    }
    for val in step.env.values().chain(step.with.values()) {
        collect_secrets_from_text(val, &mut names);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::cicd::github::parse_workflow;

    #[test]
    fn detects_pull_request_target_untrusted_checkout_with_write_perms() {
        let yaml = "\
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
";
        let wf = parse_workflow(".github/workflows/pr.yml", yaml).expect("parse workflow");
        let findings = analyze_attack_paths(&wf);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "GHA-001");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].location.line, Some(9));
    }

    #[test]
    fn detects_pull_request_target_untrusted_checkout_with_secret_ref() {
        let yaml = "\
on: pull_request_target
permissions: read-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
      - run: ./deploy.sh
        env:
          API_KEY: ${{ secrets.DEPLOY_KEY }}
";
        let wf = parse_workflow(".github/workflows/deploy.yml", yaml).expect("parse workflow");
        let findings = analyze_attack_paths(&wf);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "GHA-001");
        assert!(findings[0].evidence.contains("DEPLOY_KEY"));
    }

    #[test]
    fn ignores_safe_pull_request_and_base_checkout() {
        let safe_pr = "\
on: pull_request
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
";
        let wf = parse_workflow(".github/workflows/ci.yml", safe_pr).expect("parse workflow");
        assert!(analyze_attack_paths(&wf).is_empty());

        let base_checkout = "\
on: pull_request_target
permissions: {}
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo safe base checkout
";
        let wf_base =
            parse_workflow(".github/workflows/label.yml", base_checkout).expect("parse workflow");
        assert!(analyze_attack_paths(&wf_base).is_empty());
    }

    #[test]
    fn detects_gha_008_workflow_run_attack_paths_and_ignores_safe_base_checkout() {
        let action_checkout = "\
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: write
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - run: npm test
";
        let wf1 = parse_workflow(".github/workflows/post.yml", action_checkout).expect("parse");
        let f1 = analyze_attack_paths(&wf1);
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].id, "GHA-008");
        assert_eq!(f1[0].severity, Severity::Critical);
        assert_eq!(f1[0].location.line, Some(11));

        let git_checkout = "\
on: workflow_run
permissions: read-all
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: git checkout ${{ github.event.workflow_run.head_branch }}
        env:
          TOKEN: ${{ secrets.PUBLISH_TOKEN }}
";
        let wf2 = parse_workflow(".github/workflows/pub.yml", git_checkout).expect("parse");
        let f2 = analyze_attack_paths(&wf2);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].id, "GHA-008");
        assert!(f2[0].evidence.contains("PUBLISH_TOKEN"));

        let safe_wf_run = "\
on: workflow_run
permissions: read-all
jobs:
  summary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo safe
";
        let wf3 = parse_workflow(".github/workflows/safe.yml", safe_wf_run).expect("parse");
        assert!(analyze_attack_paths(&wf3).is_empty());
    }
}
