//! Scanner trait and parallel scan orchestration.

pub mod api;
pub mod cicd;
pub mod db;
pub mod deps;
pub mod docker;
pub mod secrets;

use crate::config::matches_any_glob;
use crate::model::Finding;
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum file size scanned as text (2 MiB) to avoid reading large blobs.
const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Common interface implemented by file-based static scanners.
pub trait Scanner: Send + Sync {
    /// Short human-readable scanner name.
    fn name(&self) -> &'static str;

    /// Scans a single UTF-8 file and returns any detected findings.
    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding>;
}

/// Collects regular files under `root`, respecting `.gitignore` and skipping `.git`.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    collect_files_with_excludes(root, &[])
}

/// Collects regular files under `root`, filtering out paths matching `excludes`.
pub fn collect_files_with_excludes(root: &Path, excludes: &[String]) -> Vec<PathBuf> {
    if root.is_file() {
        let within_limit = fs::metadata(root)
            .map(|meta| meta.len() <= MAX_SCAN_FILE_BYTES)
            .unwrap_or(false);
        return if within_limit {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        };
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();

    for result in walker {
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
        }
        let path = entry.into_path();
        if !excludes.is_empty() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            if matches_any_glob(&rel, excludes) {
                continue;
            }
        }
        files.push(path);
    }

    files.sort();
    files
}

/// Runs all provided scanners in parallel across collected files under `root`.
pub fn run_scanners(root: &Path, scanners: &[Box<dyn Scanner>]) -> Vec<Finding> {
    run_scanners_with_excludes(root, scanners, &[])
}

/// Runs all provided scanners in parallel across files under `root`, skipping `excludes`.
pub fn run_scanners_with_excludes(
    root: &Path,
    scanners: &[Box<dyn Scanner>],
    excludes: &[String],
) -> Vec<Finding> {
    let files = collect_files_with_excludes(root, excludes);
    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|path| {
            let Ok(bytes) = fs::read(path) else {
                return Vec::new();
            };
            if bytes.contains(&0) {
                return Vec::new();
            }
            let Ok(content) = String::from_utf8(bytes) else {
                return Vec::new();
            };

            let display_path = path
                .strip_prefix(root)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(path);
            let mut file_findings = Vec::new();
            for scanner in scanners {
                file_findings.extend(scanner.scan_file(display_path, &content));
            }
            file_findings
        })
        .collect();

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.id.cmp(&b.id))
    });
    findings
}
