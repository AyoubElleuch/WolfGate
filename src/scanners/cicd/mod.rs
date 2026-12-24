//! CI/CD workflow discovery and offline security analysis.

pub mod github;
pub mod graph;
pub mod rules;
pub mod taint;

use std::path::Path;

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
