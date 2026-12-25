//! Quantitative benchmark runner and scorecard for WolfGate.
//!
//! Run: `cargo run --example benchmark -- <expectations.yml> [--markdown out.md] [--json out.json] [--list-untriaged]`

use clap::Parser;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;
use wolfgate::config::Config;
use wolfgate::db_update;
use wolfgate::model::{Finding, ScanReport};
use wolfgate::scanners::{
    api::ApiScanner, cicd::CicdScanner, code::CodeScanner, custom::CustomRuleScanner,
    db::DbScanner, deps::DepScanner, docker::DockerScanner, filter_findings, iac::IacScanner,
    manifest::ManifestScanner, run_scanners_with_excludes, secrets::SecretScanner, Scanner,
};

#[derive(Debug, Parser)]
#[command(name = "wolfgate-benchmark")]
struct Args {
    /// Path to the benchmark expectations YAML file.
    expectations: PathBuf,
    /// Optional path to write the aggregate Markdown scorecard.
    #[arg(long)]
    markdown: Option<PathBuf>,
    /// Optional path to write the aggregate JSON scorecard.
    #[arg(long)]
    json: Option<PathBuf>,
    /// Print untriaged (rule_id, file) pairs without raw evidence or code.
    #[arg(long)]
    list_untriaged: bool,
    /// Extra glob patterns to exclude from all scanned repos (repeatable).
    #[arg(long)]
    exclude: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkSuite {
    suite: String,
    #[serde(default)]
    expected_bands: ExpectedBands,
    repos: Vec<RepoSpec>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedBands {
    precision: Option<[f64; 2]>,
    recall: Option<[f64; 2]>,
    f1: Option<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoSpec {
    name: String,
    path: PathBuf,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    excludes: Vec<String>,
    #[serde(default)]
    expected_bands: ExpectedBands,
    #[serde(default)]
    expected_tps: Vec<FindingKeySpec>,
    #[serde(default)]
    known_fps: Vec<FindingKeySpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingKeySpec {
    rule_id: String,
    file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct FindingKey {
    rule_id: String,
    file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum Grade {
    Better,
    #[serde(rename = "As Expected")]
    AsExpected,
    Worse,
    #[serde(rename = "N/A")]
    NotApplicable,
}

impl Grade {
    fn as_str(self) -> &'static str {
        match self {
            Self::Better => "Better",
            Self::AsExpected => "As Expected",
            Self::Worse => "Worse",
            Self::NotApplicable => "N/A",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct MetricScores {
    tp: usize,
    fp: usize,
    #[serde(rename = "fn")]
    fn_count: usize,
    untriaged: usize,
    precision: Option<f64>,
    recall: Option<f64>,
    f1: Option<f64>,
    fdr: Option<f64>,
    precision_grade: Grade,
    recall_grade: Grade,
    f1_grade: Grade,
    overall_grade: Grade,
}

#[derive(Debug, Serialize)]
struct RepoResult {
    name: String,
    commit: Option<String>,
    duration_ms: u128,
    findings_count: usize,
    unique_findings: usize,
    secret_leaks: usize,
    scores: MetricScores,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    untriaged_keys: Vec<FindingKey>,
}

#[derive(Debug, Serialize)]
struct SuiteScorecard {
    suite: String,
    tool_version: String,
    total_duration_ms: u128,
    total_findings_count: usize,
    total_unique_findings: usize,
    total_secret_leaks: usize,
    aggregate: MetricScores,
    repos: Vec<RepoResult>,
}

fn normalize_file_path(path: &str) -> String {
    let mut s = path.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./").or_else(|| s.strip_prefix('/')) {
        s = rest.to_string();
    }
    s
}

fn make_key(rule_id: &str, file: &str) -> FindingKey {
    FindingKey {
        rule_id: rule_id.trim().to_ascii_uppercase(),
        file: normalize_file_path(file),
    }
}

fn validate_bands(scope: &str, bands: &ExpectedBands) -> Result<(), String> {
    for (name, band) in [
        ("precision", bands.precision),
        ("recall", bands.recall),
        ("f1", bands.f1),
    ] {
        if let Some([min, max]) = band {
            if !min.is_finite() || !max.is_finite() || min < 0.0 || max > 1.0 || min > max {
                return Err(format!(
                    "invalid {scope}.{name} band [{min}, {max}]: expected 0.0 <= min <= max <= 1.0"
                ));
            }
        }
    }
    Ok(())
}

fn grade_metric(value: Option<f64>, band: Option<[f64; 2]>) -> Grade {
    match (value, band) {
        (Some(v), Some([_, max])) if v > max => Grade::Better,
        (Some(v), Some([min, _])) if v < min => Grade::Worse,
        (Some(_), Some(_)) => Grade::AsExpected,
        _ => Grade::NotApplicable,
    }
}

fn compute_scores(
    tp: usize,
    fp: usize,
    fn_count: usize,
    untriaged: usize,
    bands: &ExpectedBands,
) -> MetricScores {
    let precision = (tp + fp > 0).then(|| tp as f64 / (tp + fp) as f64);
    let recall = (tp + fn_count > 0).then(|| tp as f64 / (tp + fn_count) as f64);
    let f1 = match (precision, recall) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        (Some(_), Some(_)) => Some(0.0),
        _ => None,
    };
    let fdr = (tp + fp > 0).then(|| fp as f64 / (tp + fp) as f64);

    let precision_grade = grade_metric(precision, bands.precision);
    let recall_grade = grade_metric(recall, bands.recall);
    let f1_grade = grade_metric(f1, bands.f1);
    let grades = [precision_grade, recall_grade, f1_grade];
    let overall_grade = if grades.contains(&Grade::Worse) {
        Grade::Worse
    } else if grades.contains(&Grade::Better) {
        Grade::Better
    } else if grades.contains(&Grade::AsExpected) {
        Grade::AsExpected
    } else {
        Grade::NotApplicable
    };

    MetricScores {
        tp,
        fp,
        fn_count,
        untriaged,
        precision,
        recall,
        f1,
        fdr,
        precision_grade,
        recall_grade,
        f1_grade,
        overall_grade,
    }
}

fn build_scanners(cache_dir: &Path, rules_dir: Option<&Path>) -> Vec<Box<dyn Scanner>> {
    let mut scanners: Vec<Box<dyn Scanner>> = vec![
        Box::new(SecretScanner::new()),
        Box::new(DockerScanner::new()),
        Box::new(IacScanner::new()),
        Box::new(ApiScanner::new()),
        Box::new(DbScanner::new()),
        Box::new(CodeScanner::new()),
        Box::new(CicdScanner::new()),
        Box::new(ManifestScanner::new()),
        Box::new(DepScanner::from_cache_dir(cache_dir)),
    ];
    if let Some(dir) = rules_dir {
        let custom = CustomRuleScanner::from_dir(dir);
        if custom.has_rules() {
            scanners.push(Box::new(custom));
        }
    }
    scanners
}

fn count_secret_leaks(
    secret_scanner: &SecretScanner,
    target: &str,
    findings: &[Finding],
) -> Result<usize, String> {
    let report = ScanReport::new(target.to_string(), findings.to_vec());
    let json = serde_json::to_string(&report)
        .map_err(|err| format!("failed to serialize findings for leak check: {err}"))?;
    Ok(secret_scanner
        .scan_file(Path::new("benchmark-report.json"), &json)
        .len())
}

fn verify_repo_commit(repo_name: &str, path: &Path, expected: &str) -> Result<(), String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|err| format!("failed to run git rev-parse HEAD for `{repo_name}`: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git rev-parse HEAD failed for `{repo_name}` ({}): {}",
            path.display(),
            stderr.trim()
        ));
    }
    let actual = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        return Err(format!(
            "repo `{repo_name}` commit mismatch: expected {}, found {}",
            expected.trim(),
            actual
        ));
    }
    Ok(())
}

fn evaluate_repo(
    spec: &RepoSpec,
    extra_excludes: &[String],
    secret_scanner: &SecretScanner,
) -> Result<(RepoResult, BTreeMap<FindingKey, usize>), String> {
    validate_bands(&spec.name, &spec.expected_bands)?;
    if !spec.path.exists() {
        return Err(format!(
            "repo `{}` path does not exist: {}",
            spec.name,
            spec.path.display()
        ));
    }
    if let Some(expected_commit) = spec.commit.as_deref() {
        verify_repo_commit(&spec.name, &spec.path, expected_commit)?;
    }

    let expected_tps: BTreeSet<FindingKey> = spec
        .expected_tps
        .iter()
        .map(|k| make_key(&k.rule_id, &k.file))
        .collect();
    let known_fps: BTreeSet<FindingKey> = spec
        .known_fps
        .iter()
        .map(|k| make_key(&k.rule_id, &k.file))
        .collect();
    if let Some(conflict) = expected_tps.intersection(&known_fps).next() {
        return Err(format!(
            "repo `{}` lists ({}, {}) in both expected_tps and known_fps",
            spec.name, conflict.rule_id, conflict.file
        ));
    }

    let config = Config::load(&spec.path);
    let cache_dir = config
        .osv_cache_dir
        .clone()
        .unwrap_or_else(db_update::default_cache_dir);
    let mut excludes = config.exclude.clone();
    excludes.extend(spec.excludes.iter().cloned());
    excludes.extend(extra_excludes.iter().cloned());
    let scanners = build_scanners(&cache_dir, config.rules_dir.as_deref());

    let start = Instant::now();
    let raw = run_scanners_with_excludes(&spec.path, &scanners, &excludes);
    let findings = filter_findings(raw, &config.ignore_rules, &[]);
    let duration_ms = start.elapsed().as_millis();

    let secret_leaks = count_secret_leaks(secret_scanner, &spec.name, &findings)?;
    let mut detected_counts: BTreeMap<FindingKey, usize> = BTreeMap::new();
    for finding in &findings {
        *detected_counts
            .entry(make_key(&finding.id, &finding.location.file))
            .or_insert(0) += 1;
    }

    let detected_keys: BTreeSet<FindingKey> = detected_counts.keys().cloned().collect();
    let tp = expected_tps.intersection(&detected_keys).count();
    let fn_count = expected_tps.difference(&detected_keys).count();
    let fp = known_fps.intersection(&detected_keys).count();
    let untriaged_keys: Vec<FindingKey> = detected_keys
        .iter()
        .filter(|k| !expected_tps.contains(*k) && !known_fps.contains(*k))
        .cloned()
        .collect();

    let scores = compute_scores(tp, fp, fn_count, untriaged_keys.len(), &spec.expected_bands);
    let result = RepoResult {
        name: spec.name.clone(),
        commit: spec.commit.clone(),
        duration_ms,
        findings_count: findings.len(),
        unique_findings: detected_keys.len(),
        secret_leaks,
        scores,
        untriaged_keys,
    };
    Ok((result, detected_counts))
}

fn fmt_pct(val: Option<f64>) -> String {
    val.map_or_else(|| "N/A".to_string(), |v| format!("{:.1}%", v * 100.0))
}

fn render_markdown(card: &SuiteScorecard) -> String {
    let mut out = format!(
        "# WolfGate Benchmark Scorecard: {}\n\n- Tool version: `{}`\n- Total scan duration: `{} ms`\n- Secret-leak check: `{}` ({} leak(s))\n- Aggregate grade: **{}**\n\n\
        | Repo | TP | FP | FN | Untriaged | Precision | Recall | F1 | FDR | Time (ms) | Leaks | Grade |\n\
        | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |\n",
        card.suite,
        card.tool_version,
        card.total_duration_ms,
        if card.total_secret_leaks == 0 { "PASS" } else { "FAIL" },
        card.total_secret_leaks,
        card.aggregate.overall_grade.as_str()
    );
    for r in &card.repos {
        let s = &r.scores;
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name.replace('|', "\\|"),
            s.tp,
            s.fp,
            s.fn_count,
            s.untriaged,
            fmt_pct(s.precision),
            fmt_pct(s.recall),
            fmt_pct(s.f1),
            fmt_pct(s.fdr),
            r.duration_ms,
            r.secret_leaks,
            s.overall_grade.as_str()
        );
    }
    let a = &card.aggregate;
    let _ = writeln!(
        out,
        "| **Total** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** |",
        a.tp, a.fp, a.fn_count, a.untriaged,
        fmt_pct(a.precision), fmt_pct(a.recall), fmt_pct(a.f1), fmt_pct(a.fdr),
        card.total_duration_ms, card.total_secret_leaks, a.overall_grade.as_str()
    );
    if a.untriaged > 0 {
        out.push_str("\n_Note: Untriaged findings are excluded from Precision, Recall, and F1._\n");
    }
    out
}

fn run(args: Args) -> Result<u8, String> {
    let raw_yaml = fs::read_to_string(&args.expectations)
        .map_err(|err| format!("failed to read {}: {err}", args.expectations.display()))?;
    let suite: BenchmarkSuite = serde_yaml::from_str(&raw_yaml)
        .map_err(|err| format!("failed to parse {}: {err}", args.expectations.display()))?;
    if suite.repos.is_empty() {
        return Err("expectations file must declare at least one repo".to_string());
    }
    validate_bands("suite", &suite.expected_bands)?;

    let secret_scanner = SecretScanner::new();
    let mut results = Vec::with_capacity(suite.repos.len());
    let mut untriaged_by_repo = Vec::new();
    for repo in &suite.repos {
        let (res, counts) = evaluate_repo(repo, &args.exclude, &secret_scanner)?;
        if args.list_untriaged && !res.untriaged_keys.is_empty() {
            untriaged_by_repo.push((res.name.clone(), res.untriaged_keys.clone(), counts));
        }
        results.push(res);
    }

    let (tp, fp, fn_count, untriaged) = results.iter().fold((0, 0, 0, 0), |(tp, fp, fnc, u), r| {
        (
            tp + r.scores.tp,
            fp + r.scores.fp,
            fnc + r.scores.fn_count,
            u + r.scores.untriaged,
        )
    });
    let card = SuiteScorecard {
        suite: suite.suite,
        tool_version: wolfgate::version().to_string(),
        total_duration_ms: results.iter().map(|r| r.duration_ms).sum(),
        total_findings_count: results.iter().map(|r| r.findings_count).sum(),
        total_unique_findings: results.iter().map(|r| r.unique_findings).sum(),
        total_secret_leaks: results.iter().map(|r| r.secret_leaks).sum(),
        aggregate: compute_scores(tp, fp, fn_count, untriaged, &suite.expected_bands),
        repos: results,
    };

    let markdown = render_markdown(&card);
    print!("{markdown}");

    if args.list_untriaged && !untriaged_by_repo.is_empty() {
        println!("\nUntriaged (rule_id, file) pairs:");
        for (repo_name, keys, counts) in untriaged_by_repo {
            println!("  [{repo_name}]");
            for key in keys {
                let n = counts.get(&key).copied().unwrap_or(1);
                println!("    - {}: {} ({n} hit(s))", key.rule_id, key.file);
            }
        }
    }

    if let Some(path) = &args.markdown {
        fs::write(path, &markdown)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }
    if let Some(path) = &args.json {
        let json = serde_json::to_string_pretty(&card)
            .map_err(|err| format!("failed to serialize JSON scorecard: {err}"))?;
        fs::write(path, json)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }

    Ok(if card.total_secret_leaks > 0 { 1 } else { 0 })
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("benchmark error: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_and_computes_metrics_and_grades() {
        assert_eq!(normalize_file_path(r".\src\app.rs"), "src/app.rs");
        assert_eq!(normalize_file_path("/routes/login.ts"), "routes/login.ts");

        let bands = ExpectedBands {
            precision: Some([0.70, 0.85]),
            recall: Some([0.70, 0.85]),
            f1: Some([0.70, 0.85]),
        };
        let s = compute_scores(8, 2, 2, 1, &bands);
        assert_eq!(s.precision, Some(0.8));
        assert_eq!(s.recall, Some(0.8));
        assert_eq!(s.fdr, Some(0.2));
        assert_eq!(s.overall_grade, Grade::AsExpected);
        assert_eq!(
            compute_scores(9, 1, 1, 0, &bands).overall_grade,
            Grade::Better
        );
        assert_eq!(
            compute_scores(5, 5, 1, 0, &bands).overall_grade,
            Grade::Worse
        );

        let zero_tp = compute_scores(
            0,
            2,
            3,
            0,
            &ExpectedBands {
                f1: Some([0.50, 0.80]),
                ..Default::default()
            },
        );
        assert_eq!(zero_tp.f1, Some(0.0));
        assert_eq!(zero_tp.overall_grade, Grade::Worse);
    }

    #[test]
    fn rejects_invalid_bands() {
        assert!(validate_bands(
            "s",
            &ExpectedBands {
                precision: Some([0.9, 0.5]),
                ..Default::default()
            }
        )
        .is_err());
        assert!(validate_bands(
            "s",
            &ExpectedBands {
                recall: Some([-0.1, 0.5]),
                ..Default::default()
            }
        )
        .is_err());
        assert!(validate_bands(
            "s",
            &ExpectedBands {
                f1: Some([0.5, 1.2]),
                ..Default::default()
            }
        )
        .is_err());
    }
}
