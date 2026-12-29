//! Offline dependency vulnerability checker against a local OSV cache.

use crate::db_update::{ecosystem_cache_file, is_known_ecosystem_file};
use crate::model::{compute_fingerprint, Finding, Location, Severity};
use crate::scanners::Scanner;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Subset of an OSV vulnerability advisory record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvAdvisory {
    pub id: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub database_specific: Option<OsvDatabaseSpecific>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvDatabaseSpecific {
    #[serde(default)]
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvAffected {
    pub package: OsvPackage,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvPackage {
    pub ecosystem: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type", default)]
    pub range_type: Option<String>,
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

impl OsvRange {
    fn is_git(&self) -> bool {
        self.range_type
            .as_deref()
            .is_some_and(|range_type| range_type.eq_ignore_ascii_case("GIT"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvEvent {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Dependency {
    ecosystem: &'static str,
    name: String,
    version: String,
    line: Option<usize>,
}

#[derive(Debug, Default)]
struct LazyOsvCache {
    by_ecosystem: HashMap<String, Vec<OsvAdvisory>>,
    custom_loaded: bool,
    custom_advisories: Vec<OsvAdvisory>,
}

/// Dependency advisory coverage state for a detected lockfile ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcosystemCoverage {
    /// Non-empty valid ecosystem cache file is loaded.
    Covered,
    /// Covered only by a custom or static advisory entry for this ecosystem.
    CustomOnly,
    /// Neither an ecosystem cache file nor a custom advisory covers this ecosystem.
    Gap,
}

/// Thread-safe record of dependency ecosystem coverage observed during a scan.
#[derive(Debug, Default)]
pub struct DependencyCoverage {
    states: Mutex<BTreeMap<String, EcosystemCoverage>>,
}

impl DependencyCoverage {
    fn record(&self, ecosystem: &str, state: EcosystemCoverage) {
        // Coverage is deterministic per ecosystem for a fixed cache dir and static list,
        // so keeping the first recorded state is order-independent across threads.
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(ecosystem.to_string())
            .or_insert(state);
    }

    /// Returns ecosystem names with a coverage gap, sorted alphabetically.
    pub fn gaps(&self) -> Vec<String> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, state)| **state == EcosystemCoverage::Gap)
            .map(|(eco, _)| eco.clone())
            .collect()
    }
}

/// Scans dependency lockfiles offline against a loaded or lazily-loaded OSV advisory cache.
#[derive(Debug, Default)]
pub struct DepScanner {
    static_advisories: Vec<OsvAdvisory>,
    cache_dir: Option<PathBuf>,
    lazy: Mutex<LazyOsvCache>,
    coverage: Arc<DependencyCoverage>,
}

impl DepScanner {
    /// Creates a dependency scanner from an in-memory list of OSV advisories.
    pub fn new(advisories: Vec<OsvAdvisory>) -> Self {
        Self {
            static_advisories: advisories,
            cache_dir: None,
            lazy: Mutex::new(LazyOsvCache::default()),
            coverage: Arc::new(DependencyCoverage::default()),
        }
    }

    /// Creates a dependency scanner that lazily loads OSV JSON files from `cache_dir`
    /// only for ecosystems detected in scanned lockfiles.
    pub fn from_cache_dir(cache_dir: &Path) -> Self {
        let dir = cache_dir.is_dir().then(|| cache_dir.to_path_buf());
        Self {
            static_advisories: Vec::new(),
            cache_dir: dir,
            lazy: Mutex::new(LazyOsvCache::default()),
            coverage: Arc::new(DependencyCoverage::default()),
        }
    }

    /// Shares an external coverage handle so callers can inspect gaps after parallel scans.
    pub fn with_coverage_handle(mut self, coverage: Arc<DependencyCoverage>) -> Self {
        self.coverage = coverage;
        self
    }

    /// Evaluates advisory coverage for `ecosystem` against this scanner's cache and static list.
    pub fn ecosystem_coverage(&self, ecosystem: &str) -> EcosystemCoverage {
        self.load_ecosystem(ecosystem, false).0
    }

    fn advisories_for_ecosystem(&self, ecosystem: &str) -> Vec<OsvAdvisory> {
        self.load_ecosystem(ecosystem, true).1
    }

    fn load_ecosystem(
        &self,
        ecosystem: &str,
        collect: bool,
    ) -> (EcosystemCoverage, Vec<OsvAdvisory>) {
        let mut combined = if collect {
            self.static_advisories.clone()
        } else {
            Vec::new()
        };
        let mut ecosystem_cached = false;
        let mut custom_covers = has_ecosystem_advisory(&self.static_advisories, ecosystem);

        if let Some(cache_dir) = self.cache_dir.as_deref() {
            let mut cache = self.lazy.lock().unwrap_or_else(|e| e.into_inner());
            let eco_key = ecosystem.to_ascii_lowercase();
            ensure_cache_loaded(&mut cache, cache_dir, ecosystem, &eco_key);
            if let Some(eco_advs) = cache.by_ecosystem.get(&eco_key) {
                ecosystem_cached = !eco_advs.is_empty();
                if collect {
                    combined.extend(eco_advs.iter().cloned());
                }
            }
            if !custom_covers {
                custom_covers = has_ecosystem_advisory(&cache.custom_advisories, ecosystem);
            }
            if collect {
                combined.extend(cache.custom_advisories.iter().cloned());
            }
        }

        let state = if ecosystem_cached {
            EcosystemCoverage::Covered
        } else if custom_covers {
            EcosystemCoverage::CustomOnly
        } else {
            EcosystemCoverage::Gap
        };
        self.coverage.record(ecosystem, state);
        (state, combined)
    }

    fn match_dependency(
        advisories: &[OsvAdvisory],
        file_str: &str,
        dep: &Dependency,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        for adv in advisories {
            for affected in &adv.affected {
                if !affected
                    .package
                    .ecosystem
                    .eq_ignore_ascii_case(dep.ecosystem)
                {
                    continue;
                }
                if !affected.package.name.eq_ignore_ascii_case(&dep.name) {
                    continue;
                }

                if let Some(fixed_ver) = matching_fixed_version(affected, &dep.version) {
                    let evidence = format!("{}:{}@{}", dep.ecosystem, dep.name, dep.version);
                    let fingerprint = compute_fingerprint(&adv.id, file_str, &evidence);
                    let summary = adv
                        .summary
                        .clone()
                        .unwrap_or_else(|| format!("Vulnerable dependency {}", dep.name));
                    let remediation = match fixed_ver {
                        Some(ver) => format!("Upgrade `{}` to version `{ver}` or newer.", dep.name),
                        None => format!(
                            "Check advisory `{}` and upgrade or replace `{}`.",
                            adv.id, dep.name
                        ),
                    };

                    findings.push(Finding {
                        id: adv.id.clone(),
                        fingerprint,
                        category: "deps".to_string(),
                        severity: parse_osv_severity(adv),
                        title: format!("{} ({} {})", adv.id, dep.name, dep.version),
                        description: summary,
                        remediation,
                        evidence,
                        location: Location {
                            file: file_str.to_string(),
                            line: dep.line,
                            column: None,
                        },
                    });
                    break;
                }
            }
        }

        findings
    }
}

impl Scanner for DepScanner {
    fn name(&self) -> &'static str {
        "deps"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };

        let (ecosystem, deps) = match file_name {
            "Cargo.lock" => ("crates.io", parse_toml_package_lock(content, "crates.io")),
            "poetry.lock" | "uv.lock" => ("PyPI", parse_toml_package_lock(content, "PyPI")),
            "package-lock.json" => ("npm", parse_package_lock(path, content)),
            "requirements.txt" => ("PyPI", parse_requirements_txt(content)),
            "go.sum" => ("Go", parse_go_sum(content)),
            "pnpm-lock.yaml" => ("npm", parse_pnpm_lock(path, content)),
            "yarn.lock" => ("npm", parse_yarn_lock(content)),
            "Gemfile.lock" => ("RubyGems", parse_gemfile_lock(content)),
            "composer.lock" => ("Packagist", parse_composer_lock(path, content)),
            "gradle.lockfile" => ("Maven", parse_gradle_lockfile(content)),
            "packages.lock.json" => ("NuGet", parse_nuget_packages_lock(path, content)),
            _ => return Vec::new(),
        };

        let advisories = self.advisories_for_ecosystem(ecosystem);
        if deps.is_empty() || advisories.is_empty() {
            return Vec::new();
        }

        let file_str = path.to_string_lossy().replace('\\', "/");
        let mut findings = Vec::new();
        for dep in &deps {
            findings.extend(Self::match_dependency(&advisories, &file_str, dep));
        }
        findings
    }
}

/// Returns the OSV ecosystem name when `path` is a supported dependency lockfile.
pub fn lockfile_ecosystem(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_str()?;
    match file_name {
        "Cargo.lock" => Some("crates.io"),
        "poetry.lock" | "uv.lock" | "requirements.txt" => Some("PyPI"),
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" => Some("npm"),
        "go.sum" => Some("Go"),
        "Gemfile.lock" => Some("RubyGems"),
        "composer.lock" => Some("Packagist"),
        "gradle.lockfile" => Some("Maven"),
        "packages.lock.json" => Some("NuGet"),
        _ => None,
    }
}

fn has_ecosystem_advisory(advisories: &[OsvAdvisory], ecosystem: &str) -> bool {
    advisories.iter().any(|adv| {
        adv.affected
            .iter()
            .any(|a| a.package.ecosystem.eq_ignore_ascii_case(ecosystem))
    })
}

fn ensure_cache_loaded(cache: &mut LazyOsvCache, cache_dir: &Path, ecosystem: &str, eco_key: &str) {
    if !cache.by_ecosystem.contains_key(eco_key) {
        let mut loaded = Vec::new();
        if let Some(file_name) = ecosystem_cache_file(ecosystem) {
            let path = cache_dir.join(file_name);
            if path.is_file() {
                load_osv_json_file(&path, &mut loaded);
            }
        }
        cache.by_ecosystem.insert(eco_key.to_string(), loaded);
    }

    if !cache.custom_loaded {
        cache.custom_loaded = true;
        if let Ok(entries) = fs::read_dir(cache_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let is_json = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                if !is_json {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.eq_ignore_ascii_case("meta.json") || is_known_ecosystem_file(name) {
                    continue;
                }
                load_osv_json_file(&path, &mut cache.custom_advisories);
            }
        }
    }
}

fn load_osv_json_file(path: &Path, out: &mut Vec<OsvAdvisory>) {
    let Ok(raw) = fs::read_to_string(path) else {
        eprintln!("wolfgate warning: failed to read {}", path.display());
        return;
    };
    if let Ok(list) = serde_json::from_str::<Vec<OsvAdvisory>>(&raw) {
        out.extend(list);
    } else if let Ok(single) = serde_json::from_str::<OsvAdvisory>(&raw) {
        out.push(single);
    } else {
        eprintln!(
            "wolfgate warning: invalid OSV JSON skipped: {}",
            path.display()
        );
    }
}

fn parse_toml_package_lock(content: &str, ecosystem: &'static str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    let mut seen = HashSet::new();
    let mut in_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;
    let mut cur_line: Option<usize> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let (Some(name), Some(version)) = (cur_name.take(), cur_version.take()) {
                if seen.insert((name.clone(), version.clone())) {
                    deps.push(Dependency {
                        ecosystem,
                        name,
                        version,
                        line: cur_line.take(),
                    });
                }
            }
            in_package = true;
            cur_line = Some(line_num);
        } else if line.starts_with('[') && line.ends_with(']') {
            in_package = false;
        } else if in_package {
            if let Some(val) = line.strip_prefix("name = ") {
                cur_name = Some(val.trim().trim_matches(['"', '\'']).to_string());
            } else if let Some(val) = line.strip_prefix("version = ") {
                cur_version = Some(val.trim().trim_matches(['"', '\'']).to_string());
            }
        }
    }

    if let (Some(name), Some(version)) = (cur_name, cur_version) {
        if seen.insert((name.clone(), version.clone())) {
            deps.push(Dependency {
                ecosystem,
                name,
                version,
                line: cur_line,
            });
        }
    }

    deps
}

fn parse_package_lock(path: &Path, content: &str) -> Vec<Dependency> {
    let parsed: Value = match serde_json::from_str(content) {
        Ok(val) => val,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse {}: {err}",
                path.display()
            );
            return Vec::new();
        }
    };

    let mut seen = HashSet::new();
    let mut deps = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(Value::as_object) {
        for (pkg_path, info) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            let Some(version) = info.get("version").and_then(Value::as_str) else {
                continue;
            };
            let name = pkg_path.rsplit("node_modules/").next().unwrap_or(pkg_path);
            if !name.is_empty() && seen.insert((name.to_string(), version.to_string())) {
                deps.push(Dependency {
                    ecosystem: "npm",
                    name: name.to_string(),
                    version: version.to_string(),
                    line: None,
                });
            }
        }
    } else if let Some(dependencies) = parsed.get("dependencies").and_then(Value::as_object) {
        for (name, info) in dependencies {
            if let Some(version) = info.get("version").and_then(Value::as_str) {
                if seen.insert((name.clone(), version.to_string())) {
                    deps.push(Dependency {
                        ecosystem: "npm",
                        name: name.clone(),
                        version: version.to_string(),
                        line: None,
                    });
                }
            }
        }
    }

    deps
}

fn parse_requirements_txt(content: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let spec = line.split(';').next().unwrap_or("").trim();
        let Some((raw_name, raw_ver)) = spec.split_once("==") else {
            continue;
        };
        let name = raw_name.split('[').next().unwrap_or(raw_name).trim();
        let version = raw_ver.split_whitespace().next().unwrap_or("").trim();
        if !name.is_empty() && !version.is_empty() {
            deps.push(Dependency {
                ecosystem: "PyPI",
                name: name.to_string(),
                version: version.to_string(),
                line: Some(line_num),
            });
        }
    }

    deps
}

fn parse_go_sum(content: &str) -> Vec<Dependency> {
    let mut seen = HashSet::new();
    let mut deps = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(raw_version) = parts.next() else {
            continue;
        };
        if raw_version.ends_with("/go.mod") {
            continue;
        }
        if seen.insert((name.to_string(), raw_version.to_string())) {
            deps.push(Dependency {
                ecosystem: "Go",
                name: name.to_string(),
                version: raw_version.to_string(),
                line: Some(idx + 1),
            });
        }
    }

    deps
}

fn parse_pnpm_lock(path: &Path, content: &str) -> Vec<Dependency> {
    let parsed: serde_yaml::Value = match serde_yaml::from_str(content) {
        Ok(value) => value,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse {}: {err}",
                path.display()
            );
            return Vec::new();
        }
    };
    let Some(packages) = parsed
        .get("packages")
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    for (key, _) in packages {
        let Some(key) = key.as_str() else {
            continue;
        };
        let Some((name, version)) = parse_pnpm_package_key(key) else {
            continue;
        };
        if seen.insert((name.clone(), version.clone())) {
            deps.push(Dependency {
                ecosystem: "npm",
                name,
                version,
                line: None,
            });
        }
    }

    deps
}

fn parse_pnpm_package_key(key: &str) -> Option<(String, String)> {
    let cleaned = key.trim().trim_matches(['\'', '"']);
    let cleaned = cleaned.strip_prefix('/').unwrap_or(cleaned);
    let base = cleaned.split('(').next().unwrap_or(cleaned);

    let mut parsed = None;
    if let Some((name, version)) = base.rsplit_once('@') {
        let valid_name = if let Some(rest) = name.strip_prefix('@') {
            rest.matches('/').count() == 1 && !rest.contains('@')
        } else {
            !name.is_empty() && !name.contains('/') && !name.contains('@')
        };
        if valid_name {
            parsed = Some((name.to_string(), version.to_string()));
        }
    }
    if parsed.is_none() {
        let (name, version) = base.rsplit_once('/')?;
        if name.is_empty() || version.is_empty() {
            return None;
        }
        parsed = Some((name.to_string(), version.to_string()));
    }

    let (name, version) = parsed?;
    let version = version.split('_').next().unwrap_or(&version);
    if name.is_empty() || version.is_empty() {
        None
    } else {
        Some((name, version.to_string()))
    }
}

fn parse_yarn_lock(content: &str) -> Vec<Dependency> {
    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    let mut pending_names: Vec<(String, usize)> = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if raw_line.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(char::is_whitespace) && raw_line.trim_end().ends_with(':') {
            pending_names.clear();
            let header = raw_line.trim().trim_end_matches(':').trim();
            for selector in header.split(',') {
                let selector = selector.trim().trim_matches(['\'', '"']);
                if let Some((name, _range)) = selector.rsplit_once('@') {
                    if !name.is_empty() {
                        pending_names.push((name.to_string(), line_num));
                    }
                }
            }
            continue;
        }
        if pending_names.is_empty() {
            continue;
        }
        let trimmed = raw_line.trim();
        let Some(rest) = trimmed.strip_prefix("version") else {
            continue;
        };
        if !(rest.starts_with(':') || rest.starts_with(char::is_whitespace)) {
            continue;
        }
        let version = rest
            .trim_start()
            .trim_start_matches(':')
            .trim()
            .trim_matches(['\'', '"'])
            .split_whitespace()
            .next()
            .unwrap_or("");
        if version.is_empty() {
            continue;
        }
        for (name, line) in pending_names.drain(..) {
            if seen.insert((name.clone(), version.to_string())) {
                deps.push(Dependency {
                    ecosystem: "npm",
                    name,
                    version: version.to_string(),
                    line: Some(line),
                });
            }
        }
    }

    deps
}

fn parse_gemfile_lock(content: &str) -> Vec<Dependency> {
    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    let mut in_specs = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if indent == 0 {
            in_specs = false;
            continue;
        }
        if indent == 2 && trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        if !in_specs {
            continue;
        }
        if indent < 4 {
            in_specs = false;
            continue;
        }
        if indent != 4 {
            continue;
        }
        let Some((name, rest)) = trimmed.split_once(" (") else {
            continue;
        };
        let Some(raw_ver) = rest.strip_suffix(')') else {
            continue;
        };
        let version = raw_ver.split('-').next().unwrap_or(raw_ver).trim();
        if !name.is_empty()
            && !version.is_empty()
            && seen.insert((name.to_string(), version.to_string()))
        {
            deps.push(Dependency {
                ecosystem: "RubyGems",
                name: name.to_string(),
                version: version.to_string(),
                line: Some(idx + 1),
            });
        }
    }

    deps
}

fn parse_composer_lock(path: &Path, content: &str) -> Vec<Dependency> {
    let parsed: Value = match serde_json::from_str(content) {
        Ok(val) => val,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse {}: {err}",
                path.display()
            );
            return Vec::new();
        }
    };

    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    for section in ["packages", "packages-dev"] {
        let Some(list) = parsed.get(section).and_then(Value::as_array) else {
            continue;
        };
        for pkg in list {
            let Some(name) = pkg.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(version) = pkg.get("version").and_then(Value::as_str) else {
                continue;
            };
            if !name.is_empty()
                && !version.is_empty()
                && seen.insert((name.to_string(), version.to_string()))
            {
                deps.push(Dependency {
                    ecosystem: "Packagist",
                    name: name.to_string(),
                    version: version.to_string(),
                    line: None,
                });
            }
        }
    }

    deps
}

fn parse_gradle_lockfile(content: &str) -> Vec<Dependency> {
    let mut seen = HashSet::new();
    let mut deps = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("empty=") {
            continue;
        }
        let coord = line.split('=').next().unwrap_or("").trim();
        let mut parts = coord.split(':');
        let (Some(group), Some(artifact), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if group.is_empty() || artifact.is_empty() || version.is_empty() {
            continue;
        }
        let name = format!("{group}:{artifact}");
        if seen.insert((name.clone(), version.to_string())) {
            deps.push(Dependency {
                ecosystem: "Maven",
                name,
                version: version.to_string(),
                line: Some(idx + 1),
            });
        }
    }

    deps
}

fn parse_nuget_packages_lock(path: &Path, content: &str) -> Vec<Dependency> {
    let parsed: Value = match serde_json::from_str(content) {
        Ok(val) => val,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse {}: {err}",
                path.display()
            );
            return Vec::new();
        }
    };

    let Some(frameworks) = parsed.get("dependencies").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    for pkgs in frameworks.values() {
        let Some(pkg_map) = pkgs.as_object() else {
            continue;
        };
        for (name, info) in pkg_map {
            let Some(version) = info.get("resolved").and_then(Value::as_str) else {
                continue;
            };
            if !name.is_empty()
                && !version.is_empty()
                && seen.insert((name.clone(), version.to_string()))
            {
                deps.push(Dependency {
                    ecosystem: "NuGet",
                    name: name.clone(),
                    version: version.to_string(),
                    line: None,
                });
            }
        }
    }

    deps
}

/// Returns `Some(optional_fixed_version)` if `version` is affected, or `None` if unaffected.
fn matching_fixed_version(affected: &OsvAffected, version: &str) -> Option<Option<String>> {
    if affected
        .versions
        .iter()
        .any(|v| strip_leading_v(v) == strip_leading_v(version))
    {
        let fixed = first_fixed_version(affected);
        return Some(fixed);
    }

    for range in &affected.ranges {
        if range.is_git() {
            continue;
        }
        let mut introduced: Option<&str> = None;
        for event in &range.events {
            if let Some(intro) = event.introduced.as_deref() {
                introduced = Some(intro);
            }
            if let Some(fixed) = event.fixed.as_deref() {
                if let Some(intro) = introduced {
                    if is_in_range(version, intro, Some(fixed)) {
                        return Some(Some(fixed.to_string()));
                    }
                    introduced = None;
                }
            }
        }
        if let Some(intro) = introduced {
            if is_in_range(version, intro, None) {
                return Some(None);
            }
        }
    }

    None
}

fn first_fixed_version(affected: &OsvAffected) -> Option<String> {
    affected
        .ranges
        .iter()
        .filter(|r| !r.is_git())
        .flat_map(|r| r.events.iter())
        .find_map(|e| e.fixed.clone())
}

fn is_in_range(version: &str, introduced: &str, fixed: Option<&str>) -> bool {
    let ge_intro = introduced == "0" || compare_versions(version, introduced).is_ge();
    let lt_fixed = match fixed {
        Some(f) => compare_versions(version, f).is_lt(),
        None => true,
    };
    ge_intro && lt_fixed
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let a_parts = parse_version_nums(a);
    let b_parts = parse_version_nums(b);
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        let av = *a_parts.get(i).unwrap_or(&0);
        let bv = *b_parts.get(i).unwrap_or(&0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }

    let a_pre = strip_leading_v(a).split_once('-').map(|(_, pre)| pre);
    let b_pre = strip_leading_v(b).split_once('-').map(|(_, pre)| pre);
    match (a_pre, b_pre) {
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(ap), Some(bp)) => ap.cmp(bp),
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn parse_version_nums(v: &str) -> Vec<u64> {
    let normalized = strip_leading_v(v);
    let core = normalized.split(['-', '+']).next().unwrap_or(normalized);
    core.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn strip_leading_v(version: &str) -> &str {
    version
        .strip_prefix('v')
        .or_else(|| version.strip_prefix('V'))
        .unwrap_or(version)
}

fn parse_osv_severity(adv: &OsvAdvisory) -> Severity {
    let label = adv
        .database_specific
        .as_ref()
        .and_then(|d| d.severity.as_deref())
        .unwrap_or("high")
        .to_ascii_lowercase();

    match label.as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "moderate" | "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::High,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_advisory(id: &str, ecosystem: &str, name: &str, fixed: &str) -> OsvAdvisory {
        OsvAdvisory {
            id: id.to_string(),
            summary: Some(format!("Security issue in {name}")),
            database_specific: Some(OsvDatabaseSpecific {
                severity: Some("CRITICAL".to_string()),
            }),
            affected: vec![OsvAffected {
                package: OsvPackage {
                    ecosystem: ecosystem.to_string(),
                    name: name.to_string(),
                },
                versions: Vec::new(),
                ranges: vec![OsvRange {
                    range_type: Some("ECOSYSTEM".to_string()),
                    events: vec![
                        OsvEvent {
                            introduced: Some("0".to_string()),
                            fixed: None,
                        },
                        OsvEvent {
                            introduced: None,
                            fixed: Some(fixed.to_string()),
                        },
                    ],
                }],
            }],
        }
    }

    #[test]
    fn matches_cargo_lock_against_osv_range_and_fixed_version() {
        let scanner = DepScanner::new(vec![sample_advisory(
            "RUSTSEC-2024-0001",
            "crates.io",
            "demo-crate",
            "1.2.0",
        )]);
        let lock = "\
[[package]]
name = \"demo-crate\"
version = \"1.1.9\"

[[package]]
name = \"safe-crate\"
version = \"2.0.0\"
";
        let findings = scanner.scan_file(Path::new("Cargo.lock"), lock);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "RUSTSEC-2024-0001");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].remediation.contains("1.2.0"));

        let patched = "[[package]]\nname = \"demo-crate\"\nversion = \"1.2.0\"\n";
        assert!(scanner
            .scan_file(Path::new("Cargo.lock"), patched)
            .is_empty());
    }

    #[test]
    fn matches_package_lock_and_requirements_txt() {
        let scanner = DepScanner::new(vec![
            sample_advisory("GHSA-npm-1", "npm", "lodash", "4.17.21"),
            sample_advisory("GHSA-py-1", "PyPI", "urllib3", "2.0.7"),
        ]);

        let pkg_lock =
            r#"{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.19"}}}"#;
        let npm_findings = scanner.scan_file(Path::new("package-lock.json"), pkg_lock);
        assert_eq!(npm_findings.len(), 1);
        assert_eq!(npm_findings[0].id, "GHSA-npm-1");

        let reqs = "# prod deps\nurllib3[socks]==2.0.6\nrequests==2.32.0\n";
        let py_findings = scanner.scan_file(Path::new("requirements.txt"), reqs);
        assert_eq!(py_findings.len(), 1);
        assert_eq!(py_findings[0].id, "GHSA-py-1");
    }

    #[test]
    fn matches_go_pnpm_and_yarn_lockfiles() {
        let scanner = DepScanner::new(vec![
            sample_advisory("GO-2024-1", "Go", "github.com/gin-gonic/gin", "1.9.1"),
            sample_advisory("GHSA-pnpm-1", "npm", "lodash", "4.17.21"),
            sample_advisory("GHSA-pnpm-2", "npm", "@scope/pkg", "1.0.1"),
            sample_advisory("GHSA-yarn-1", "npm", "minimist", "1.2.6"),
        ]);

        let go_sum = "\
github.com/gin-gonic/gin v1.9.0 h1:abc
github.com/gin-gonic/gin v1.9.0/go.mod h1:def
github.com/safe/pkg v1.0.0 h1:xyz
";
        let go_findings = scanner.scan_file(Path::new("go.sum"), go_sum);
        assert_eq!(go_findings.len(), 1);
        assert_eq!(go_findings[0].id, "GO-2024-1");
        assert_eq!(go_findings[0].location.line, Some(1));
        assert!(go_findings[0].remediation.contains("1.9.1"));
        assert!(compare_versions("v1.2.3", "1.2.3").is_eq());
        assert!(compare_versions("v1.9.0", "v1.9.1").is_lt());

        let pnpm_lock = "\
lockfileVersion: '9.0'
packages:
  lodash@4.17.19:
    resolution: {integrity: sha512-test}
  '@scope/pkg@1.0.0(react@18.2.0)':
    resolution: {integrity: sha512-scope}
  safe-pkg@2.0.0:
    resolution: {integrity: sha512-safe}
";
        let pnpm_findings = scanner.scan_file(Path::new("pnpm-lock.yaml"), pnpm_lock);
        let mut pnpm_ids: Vec<&str> = pnpm_findings.iter().map(|f| f.id.as_str()).collect();
        pnpm_ids.sort();
        assert_eq!(pnpm_ids, vec!["GHSA-pnpm-1", "GHSA-pnpm-2"]);

        let yarn_lock = "\
minimist@^1.2.0, minimist@^1.2.1:
  version \"1.2.5\"
  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz\"

\"@scope/pkg@npm:^1.0.0\":
  version: 1.0.0
";
        let yarn_findings = scanner.scan_file(Path::new("yarn.lock"), yarn_lock);
        let mut yarn_ids: Vec<&str> = yarn_findings.iter().map(|f| f.id.as_str()).collect();
        yarn_ids.sort();
        assert_eq!(yarn_ids, vec!["GHSA-pnpm-2", "GHSA-yarn-1"]);
    }

    #[test]
    fn matches_poetry_uv_gemfile_and_composer_lockfiles() {
        let scanner = DepScanner::new(vec![
            sample_advisory("GHSA-py-1", "PyPI", "urllib3", "2.0.7"),
            sample_advisory("GHSA-rb-1", "RubyGems", "nokogiri", "1.16.3"),
            sample_advisory(
                "GHSA-php-1",
                "Packagist",
                "symfony/http-foundation",
                "6.4.4",
            ),
        ]);

        let poetry_lock = "\
[[package]]
name = \"urllib3\"
version = \"2.0.6\"

[package.dependencies]
name = \"ignored-subtable\"
version = \"0.0.1\"

[[package]]
name = \"requests\"
version = \"2.32.0\"
";
        let poetry_findings = scanner.scan_file(Path::new("poetry.lock"), poetry_lock);
        assert_eq!(poetry_findings.len(), 1);
        assert_eq!(poetry_findings[0].id, "GHSA-py-1");
        assert_eq!(poetry_findings[0].location.line, Some(1));

        let uv_lock = "\
version = 1

[[package]]
name = \"urllib3\"
version = \"2.0.6\"
";
        let uv_findings = scanner.scan_file(Path::new("uv.lock"), uv_lock);
        assert_eq!(uv_findings.len(), 1);
        assert_eq!(uv_findings[0].id, "GHSA-py-1");

        let gemfile_lock = "\
GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.2-x86_64-linux)
      racc (~> 1.4)
    rack (3.0.9)

DEPENDENCIES
  nokogiri (~> 1.16)
";
        let gem_findings = scanner.scan_file(Path::new("Gemfile.lock"), gemfile_lock);
        assert_eq!(gem_findings.len(), 1);
        assert_eq!(gem_findings[0].id, "GHSA-rb-1");
        assert_eq!(gem_findings[0].location.line, Some(4));

        let composer_lock = r#"{
            "packages": [
                {"name": "symfony/http-foundation", "version": "v6.4.3"}
            ],
            "packages-dev": [
                {"name": "phpunit/phpunit", "version": "10.5.0"}
            ]
        }"#;
        let composer_findings = scanner.scan_file(Path::new("composer.lock"), composer_lock);
        assert_eq!(composer_findings.len(), 1);
        assert_eq!(composer_findings[0].id, "GHSA-php-1");

        assert!(scanner
            .scan_file(Path::new("composer.lock"), "{invalid json")
            .is_empty());
    }

    #[test]
    fn matches_gradle_and_nuget_lockfiles_and_lazy_loads_ecosystems() {
        let scanner = DepScanner::new(vec![
            sample_advisory(
                "GHSA-mvn-1",
                "Maven",
                "com.fasterxml.jackson.core:jackson-databind",
                "2.14.2",
            ),
            sample_advisory("GHSA-nuget-1", "NuGet", "Newtonsoft.Json", "13.0.2"),
        ]);

        let gradle_lock = "\
# Gradle lockfile
com.fasterxml.jackson.core:jackson-databind:2.14.0=compileClasspath,runtimeClasspath
org.slf4j:slf4j-api:2.0.7=compileClasspath
empty=
";
        let mvn_findings = scanner.scan_file(Path::new("gradle.lockfile"), gradle_lock);
        assert_eq!(mvn_findings.len(), 1);
        assert_eq!(mvn_findings[0].id, "GHSA-mvn-1");
        assert_eq!(mvn_findings[0].location.line, Some(2));

        let nuget_lock = r#"{
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.1" },
                    "Serilog": { "type": "Direct", "resolved": "3.1.1" }
                }
            }
        }"#;
        let nuget_findings = scanner.scan_file(Path::new("packages.lock.json"), nuget_lock);
        assert_eq!(nuget_findings.len(), 1);
        assert_eq!(nuget_findings[0].id, "GHSA-nuget-1");

        let tmp = std::env::temp_dir().join("wolfgate_test_lazy_osv");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create temp dir");
        fs::write(
            tmp.join("maven.json"),
            r#"[{"id":"GHSA-lazy-mvn","affected":[{"package":{"ecosystem":"Maven","name":"org.demo:lib"},"versions":["1.0.0"]}]}]"#,
        )
        .expect("write maven cache");
        fs::write(tmp.join("npm.json"), "{invalid json").expect("write broken npm cache");

        let lazy_scanner = DepScanner::from_cache_dir(&tmp);
        let lazy_findings =
            lazy_scanner.scan_file(Path::new("gradle.lockfile"), "org.demo:lib:1.0.0=compile\n");
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(lazy_findings.len(), 1);
        assert_eq!(lazy_findings[0].id, "GHSA-lazy-mvn");
    }

    #[test]
    fn records_coverage_for_missing_empty_valid_and_custom_only_caches() {
        let tmp = std::env::temp_dir().join(format!(
            "wolfgate_cov_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        let missing = tmp.join("missing");
        let cargo_lock = "[[package]]\nname = \"demo-crate\"\nversion = \"1.1.9\"\n";

        let missing_scanner = DepScanner::from_cache_dir(&missing);
        assert!(missing_scanner
            .scan_file(Path::new("Cargo.lock"), cargo_lock)
            .is_empty());
        assert_eq!(
            missing_scanner.coverage.gaps(),
            vec!["crates.io".to_string()]
        );

        fs::create_dir_all(&tmp).expect("create cache dir");
        fs::write(tmp.join("crates-io.json"), "[]").expect("write empty cache");
        let empty_scanner = DepScanner::from_cache_dir(&tmp);
        empty_scanner.scan_file(Path::new("Cargo.lock"), cargo_lock);
        assert_eq!(empty_scanner.coverage.gaps(), vec!["crates.io".to_string()]);

        fs::write(
            tmp.join("crates-io.json"),
            serde_json::to_string(&[sample_advisory(
                "RUSTSEC-2024-0001",
                "crates.io",
                "demo-crate",
                "1.2.0",
            )])
            .expect("serialize advisory"),
        )
        .expect("write valid cache");
        let valid_scanner = DepScanner::from_cache_dir(&tmp);
        assert_eq!(
            valid_scanner
                .scan_file(Path::new("Cargo.lock"), cargo_lock)
                .len(),
            1
        );
        assert!(valid_scanner.coverage.gaps().is_empty());

        let custom_dir = tmp.join("custom");
        fs::create_dir_all(&custom_dir).expect("create custom dir");
        fs::write(
            custom_dir.join("feed.json"),
            serde_json::to_string(&[sample_advisory("CUSTOM-1", "PyPI", "urllib3", "2.0.7")])
                .expect("serialize custom advisory"),
        )
        .expect("write custom feed");
        let custom_scanner = DepScanner::from_cache_dir(&custom_dir);
        custom_scanner.scan_file(Path::new("requirements.txt"), "urllib3==2.0.6\n");
        custom_scanner.scan_file(Path::new("Cargo.lock"), cargo_lock);
        assert_eq!(
            custom_scanner.coverage.gaps(),
            vec!["crates.io".to_string()]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn skips_osv_git_ranges() {
        let git_only: OsvAdvisory = serde_json::from_str(
            r#"{
                "id": "GHSA-git-open",
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "demo-crate" },
                    "ranges": [{ "type": "GIT", "events": [{ "introduced": "0" }] }]
                }]
            }"#,
        )
        .expect("valid git-only advisory");
        let scanner = DepScanner::new(vec![git_only]);
        let lock = "[[package]]\nname = \"demo-crate\"\nversion = \"1.1.9\"\n";
        assert!(scanner.scan_file(Path::new("Cargo.lock"), lock).is_empty());

        let mixed: OsvAdvisory = serde_json::from_str(
            r#"{
                "id": "GHSA-mixed-1",
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "demo-crate" },
                    "ranges": [
                        { "type": "GIT", "events": [{ "introduced": "0" }, { "fixed": "deadbeefcafe" }] },
                        { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.2.0" }] }
                    ]
                }]
            }"#,
        )
        .expect("valid mixed advisory");
        let scanner = DepScanner::new(vec![mixed]);
        let findings = scanner.scan_file(Path::new("Cargo.lock"), lock);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].remediation.contains("1.2.0"));
    }

    #[test]
    fn loads_osv_cache_dir_and_skips_corrupt_json() {
        let tmp = std::env::temp_dir().join("wolfgate_test_osv_cache");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create temp dir");

        let valid = r#"{
            "id": "GHSA-test-1",
            "summary": "Test",
            "affected": [
                {
                    "package": { "ecosystem": "PyPI", "name": "flask" },
                    "versions": ["2.0.0"]
                }
            ]
        }"#;
        fs::write(tmp.join("valid.json"), valid).expect("write valid json");
        fs::write(tmp.join("broken.json"), "{not valid json").expect("write broken json");

        let scanner = DepScanner::from_cache_dir(&tmp);
        let findings = scanner.scan_file(Path::new("requirements.txt"), "flask==2.0.0\n");
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "GHSA-test-1");
    }
}
