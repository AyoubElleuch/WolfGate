//! GitHub Actions workflow parser with line number tracking.

use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

/// Parsed GitHub Actions workflow document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workflow {
    pub file: String,
    pub name: Option<String>,
    pub triggers: Vec<WorkflowTrigger>,
    pub permissions: Option<Permissions>,
    pub env: BTreeMap<String, String>,
    pub jobs: Vec<Job>,
}

/// Trigger event declared under `on:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowTrigger {
    pub event: String,
    pub line: usize,
}

/// Permissions block declared at workflow or job scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permissions {
    pub scope: PermissionScope,
    pub line: usize,
}

/// Permission granularity for a workflow or job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionScope {
    ReadAll,
    WriteAll,
    Scoped(BTreeMap<String, String>),
}

/// Single job inside `jobs:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub line: usize,
    pub runs_on: Option<String>,
    pub uses: Option<String>,
    pub uses_line: Option<usize>,
    pub permissions: Option<Permissions>,
    pub env: BTreeMap<String, String>,
    pub steps: Vec<Step>,
}

/// Single step inside a job's `steps:` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub name: Option<String>,
    pub id: Option<String>,
    pub line: usize,
    pub uses: Option<String>,
    pub uses_line: Option<usize>,
    pub run: Option<String>,
    pub run_line: Option<usize>,
    pub script_line: Option<usize>,
    pub with: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
}

/// Parses a GitHub Actions YAML workflow and attaches 1-based line numbers.
pub fn parse_workflow(file: &str, content: &str) -> Result<Workflow, String> {
    let doc: Value = serde_yaml::from_str(content)
        .map_err(|err| format!("failed to parse workflow {file}: {err}"))?;
    let root = doc
        .as_mapping()
        .ok_or_else(|| format!("workflow {file} root is not a YAML mapping"))?;

    let lines: Vec<&str> = content.lines().collect();
    let name = get_str(root, "name");
    let triggers = parse_triggers(root, &lines);
    let permissions = parse_permissions(root, &lines, 0);
    let env = parse_string_map(root, "env");
    let jobs = parse_jobs(root, &lines);

    Ok(Workflow {
        file: file.replace('\\', "/"),
        name,
        triggers,
        permissions,
        env,
        jobs,
    })
}

/// Parses a composite GitHub Action (`action.yml`/`action.yaml` with `runs.using: composite`)
/// into a single-job [`Workflow`] with step line numbers.
///
/// Returns `Ok(None)` when the file is not a composite action (for example, a Node or Docker action).
pub fn parse_composite_action(file: &str, content: &str) -> Result<Option<Workflow>, String> {
    let doc: Value = serde_yaml::from_str(content)
        .map_err(|err| format!("failed to parse action {file}: {err}"))?;
    let Some(root) = doc.as_mapping() else {
        return Ok(None);
    };
    let Some(Value::Mapping(runs_map)) = find_key(root, "runs") else {
        return Ok(None);
    };
    let is_composite =
        get_str(runs_map, "using").is_some_and(|u| u.trim().eq_ignore_ascii_case("composite"));
    if !is_composite {
        return Ok(None);
    }

    let lines: Vec<&str> = content.lines().collect();
    let runs_line = find_key_line(&lines, "runs", 0).unwrap_or(1);
    let (steps, _) = parse_steps(runs_map, &lines, runs_line.saturating_sub(1));

    Ok(Some(Workflow {
        file: file.replace('\\', "/"),
        name: get_str(root, "name"),
        triggers: Vec::new(),
        permissions: None,
        env: BTreeMap::new(),
        jobs: vec![Job {
            id: "composite".to_string(),
            line: runs_line,
            runs_on: None,
            uses: None,
            uses_line: None,
            permissions: None,
            env: BTreeMap::new(),
            steps,
        }],
    }))
}

fn find_key<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_string())).or_else(|| {
        if key == "on" {
            map.get(Value::Bool(true))
        } else {
            None
        }
    })
}

fn get_str(map: &Mapping, key: &str) -> Option<String> {
    find_key(map, key).and_then(value_to_string)
}

fn value_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_string_map(map: &Mapping, key: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(Value::Mapping(inner)) = find_key(map, key) else {
        return out;
    };
    for (k, v) in inner {
        if let (Some(ks), Some(vs)) = (value_to_string(k), value_to_string(v)) {
            out.insert(ks, vs);
        }
    }
    out
}

fn parse_triggers(root: &Mapping, lines: &[&str]) -> Vec<WorkflowTrigger> {
    let Some(on_val) = find_key(root, "on") else {
        return Vec::new();
    };
    let on_line = find_key_line(lines, "on", 0).unwrap_or(1);

    match on_val {
        Value::String(ev) => vec![WorkflowTrigger {
            event: ev.clone(),
            line: on_line,
        }],
        Value::Sequence(seq) => seq
            .iter()
            .filter_map(value_to_string)
            .map(|event| {
                let line =
                    find_token_line(lines, &event, on_line.saturating_sub(1)).unwrap_or(on_line);
                WorkflowTrigger { event, line }
            })
            .collect(),
        Value::Mapping(map) => map
            .keys()
            .filter_map(value_to_string)
            .map(|event| {
                let line =
                    find_key_line(lines, &event, on_line.saturating_sub(1)).unwrap_or(on_line);
                WorkflowTrigger { event, line }
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_permissions(map: &Mapping, lines: &[&str], search_from: usize) -> Option<Permissions> {
    let val = find_key(map, "permissions")?;
    let line = find_key_line(lines, "permissions", search_from).unwrap_or(search_from + 1);

    let scope = match val {
        Value::Null => PermissionScope::Scoped(BTreeMap::new()),
        Value::String(s) if s.eq_ignore_ascii_case("read-all") => PermissionScope::ReadAll,
        Value::String(s) if s.eq_ignore_ascii_case("write-all") => PermissionScope::WriteAll,
        Value::Mapping(inner) => {
            let mut scoped = BTreeMap::new();
            for (k, v) in inner {
                if let (Some(ks), Some(vs)) = (value_to_string(k), value_to_string(v)) {
                    scoped.insert(ks, vs);
                }
            }
            PermissionScope::Scoped(scoped)
        }
        _ => return None,
    };

    Some(Permissions { scope, line })
}

fn parse_jobs(root: &Mapping, lines: &[&str]) -> Vec<Job> {
    let Some(Value::Mapping(jobs_map)) = find_key(root, "jobs") else {
        return Vec::new();
    };
    let jobs_start = find_key_line(lines, "jobs", 0)
        .unwrap_or(1)
        .saturating_sub(1);

    let mut jobs = Vec::new();
    let mut cursor = jobs_start;

    for (job_key, job_val) in jobs_map {
        let Some(job_id) = value_to_string(job_key) else {
            continue;
        };
        let Some(job_map) = job_val.as_mapping() else {
            continue;
        };

        let job_line = find_key_line(lines, &job_id, cursor).unwrap_or(cursor + 1);
        cursor = job_line;

        let runs_on = get_str(job_map, "runs-on");
        let uses = get_str(job_map, "uses");
        let uses_line = uses
            .as_ref()
            .and_then(|_| find_key_line(lines, "uses", job_line.saturating_sub(1)));
        let permissions = parse_permissions(job_map, lines, job_line.saturating_sub(1));
        let env = parse_string_map(job_map, "env");
        let (steps, next_cursor) = parse_steps(job_map, lines, job_line.saturating_sub(1));
        cursor = cursor.max(uses_line.unwrap_or(job_line)).max(next_cursor);

        jobs.push(Job {
            id: job_id,
            line: job_line,
            runs_on,
            uses,
            uses_line,
            permissions,
            env,
            steps,
        });
    }

    jobs
}

fn parse_steps(job_map: &Mapping, lines: &[&str], job_start: usize) -> (Vec<Step>, usize) {
    let Some(Value::Sequence(step_seq)) = find_key(job_map, "steps") else {
        return (Vec::new(), job_start);
    };

    let mut cursor = find_key_line(lines, "steps", job_start).unwrap_or(job_start + 1);
    let step_indent = find_first_list_indent(lines, cursor);
    let mut steps = Vec::new();

    for item in step_seq {
        let Some(step_map) = item.as_mapping() else {
            continue;
        };

        let step_line = find_list_item_line(lines, cursor, step_indent).unwrap_or(cursor + 1);
        let name = get_str(step_map, "name");
        let id = get_str(step_map, "id");
        let uses = get_str(step_map, "uses");
        let uses_line = uses
            .as_ref()
            .and_then(|_| find_key_line(lines, "uses", step_line.saturating_sub(1)));
        let run = get_str(step_map, "run");
        let run_line = run
            .as_ref()
            .and_then(|_| find_key_line(lines, "run", step_line.saturating_sub(1)));
        let with = parse_string_map(step_map, "with");
        let script_line = with
            .contains_key("script")
            .then(|| find_key_line(lines, "script", step_line.saturating_sub(1)))
            .flatten();
        let env = parse_string_map(step_map, "env");

        cursor = step_line
            .max(uses_line.unwrap_or(step_line))
            .max(run_line.unwrap_or(step_line))
            .max(script_line.unwrap_or(step_line));

        steps.push(Step {
            name,
            id,
            line: step_line,
            uses,
            uses_line,
            run,
            run_line,
            script_line,
            with,
            env,
        });
    }

    (steps, cursor)
}

fn find_key_line(lines: &[&str], key: &str, start_idx: usize) -> Option<usize> {
    let prefix = format!("{key}:");
    let list_prefix = format!("- {key}:");
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with(&prefix) || trimmed.starts_with(&list_prefix) {
            return Some(idx + 1);
        }
    }
    None
}

fn find_token_line(lines: &[&str], token: &str, start_idx: usize) -> Option<usize> {
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let trimmed = raw.trim_start();
        if !trimmed.starts_with('#') && trimmed.contains(token) {
            return Some(idx + 1);
        }
    }
    None
}

fn line_indent(raw: &str) -> usize {
    raw.len() - raw.trim_start_matches(' ').len()
}

fn find_first_list_indent(lines: &[&str], start_idx: usize) -> Option<usize> {
    for raw in lines.iter().skip(start_idx) {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("- ") || trimmed == "-" {
            return Some(line_indent(raw));
        }
    }
    None
}

fn find_list_item_line(
    lines: &[&str],
    start_idx: usize,
    expected_indent: Option<usize>,
) -> Option<usize> {
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let trimmed = raw.trim_start();
        if !(trimmed.starts_with("- ") || trimmed == "-") {
            continue;
        }
        if let Some(indent) = expected_indent {
            if line_indent(raw) != indent {
                continue;
            }
        }
        return Some(idx + 1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workflow_triggers_permissions_jobs_steps_and_lines() {
        let yaml = "\
name: CI
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - name: Checkout PR
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Run script
        run: echo hello
";
        let wf = parse_workflow(".github/workflows/ci.yml", yaml).expect("parse workflow");
        assert_eq!(wf.name.as_deref(), Some("CI"));
        assert_eq!(wf.triggers.len(), 1);
        assert_eq!(wf.triggers[0].event, "pull_request_target");
        assert_eq!(wf.triggers[0].line, 3);
        assert_eq!(wf.permissions.as_ref().map(|p| p.line), Some(5));
        assert_eq!(wf.jobs.len(), 1);

        let job = &wf.jobs[0];
        assert_eq!(job.id, "build");
        assert_eq!(job.line, 8);
        assert_eq!(job.steps.len(), 2);
        assert_eq!(job.steps[0].uses.as_deref(), Some("actions/checkout@v4"));
        assert_eq!(job.steps[0].uses_line, Some(14));
        assert_eq!(job.steps[1].run.as_deref(), Some("echo hello"));
        assert_eq!(job.steps[1].run_line, Some(18));
    }

    #[test]
    fn parses_sequence_triggers_and_write_all_permissions() {
        let yaml = "\
on: [push, pull_request]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
";
        let wf = parse_workflow(".github/workflows/test.yml", yaml).expect("parse workflow");
        assert_eq!(wf.triggers.len(), 2);
        assert_eq!(
            wf.permissions.as_ref().map(|p| &p.scope),
            Some(&PermissionScope::WriteAll)
        );
        assert_eq!(wf.jobs[0].steps[0].run_line, Some(7));

        let bare_perms = "on: push\npermissions:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n";
        let wf_bare = parse_workflow(".github/workflows/bare.yml", bare_perms).expect("parse bare");
        assert_eq!(
            wf_bare.permissions.as_ref().map(|p| &p.scope),
            Some(&PermissionScope::Scoped(BTreeMap::new()))
        );
    }

    #[test]
    fn returns_error_on_invalid_yaml() {
        let err = parse_workflow(".github/workflows/bad.yml", "on: [unclosed")
            .expect_err("invalid yaml must fail");
        assert!(err.contains("bad.yml"));
    }
}
