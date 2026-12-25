//! CI/CD workflow discovery and offline security analysis.

pub mod github;
pub mod gitlab;
pub mod graph;
pub mod rules;
pub mod taint;

use crate::model::Finding;
use crate::scanners::Scanner;
use std::path::Path;

/// Scans GitHub Actions workflows and GitLab CI configs using offline security rules.
#[derive(Debug, Default)]
pub struct CicdScanner;

impl CicdScanner {
    /// Creates a new CI/CD scanner for GitHub Actions and GitLab CI.
    pub fn new() -> Self {
        Self
    }
}

impl Scanner for CicdScanner {
    fn name(&self) -> &'static str {
        "cicd"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        if gitlab::is_gitlab_ci_file(path) {
            let file_str = path.to_string_lossy().replace('\\', "/");
            return gitlab::scan_gitlab_ci(&file_str, content);
        }
        if !is_github_workflow(path) {
            return Vec::new();
        }
        let file_str = path.to_string_lossy().replace('\\', "/");
        let workflow = match github::parse_workflow(&file_str, content) {
            Ok(wf) => wf,
            Err(err) => {
                eprintln!("wolfgate warning: {err}");
                return Vec::new();
            }
        };

        let mut findings = graph::analyze_attack_paths(&workflow);
        findings.extend(taint::analyze_taint(&workflow));
        findings.extend(rules::evaluate_rules(&workflow));
        findings
    }
}

/// Returns true if `path` is a GitHub Actions workflow file under `.github/workflows/`.
pub fn is_github_workflow(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let in_workflows =
        normalized.starts_with(".github/workflows/") || normalized.contains("/.github/workflows/");
    if !in_workflows {
        return false;
    }

    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}
