use std::path::Path;
use std::process::Command;
use wolfgate::model::ScanReport;

fn run_wolfgate_json(target: &Path) -> (i32, String, ScanReport) {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let target = target.to_str().expect("utf-8 path");
    let output = Command::new(bin)
        .args(["scan", target, "--format", "json"])
        .output()
        .expect("run wolfgate binary");

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8 stdout");
    let report: ScanReport = serde_json::from_str(&stdout).expect("valid json report");
    (code, stdout, report)
}

#[test]
fn scans_vuln_secrets_and_redacts_output() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_secrets");
    let (code, stdout, report) = run_wolfgate_json(&fixture);

    assert_eq!(code, 1);
    assert!(report.findings.iter().any(|f| f.id == "SEC-002"));
    assert!(!stdout.contains("v99xK2mP7vQ4nR8wL3zB6cF1jH"));
}

#[test]
fn scans_vuln_dockerfile_fixture() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_dockerfile");
    let (code, _stdout, report) = run_wolfgate_json(&fixture);

    let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(code, 1);
    assert!(ids.contains(&"DOC-001"));
    assert!(ids.contains(&"DOC-002"));
    assert!(ids.contains(&"DOC-004"));
}

#[test]
fn scans_vuln_api_db_fixture_and_masks_db_password() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_api_db");
    let (code, stdout, report) = run_wolfgate_json(&fixture);

    let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(code, 1);
    assert!(ids.contains(&"API-001"));
    assert!(ids.contains(&"API-002"));
    assert!(ids.contains(&"AUTH-002"));
    assert!(ids.contains(&"AUTH-004"));
    assert!(ids.contains(&"DB-001"));
    assert!(ids.contains(&"DB-003"));
    assert!(ids.contains(&"DB-004"));
    assert!(ids.contains(&"DB-005"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "DB-003" && f.title.contains("Row-Level Security")));
    assert!(!stdout.contains("FakeFixturePass99"));
}

#[test]
fn scans_clean_repo_with_zero_findings() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/clean_repo");
    let (code, _stdout, report) = run_wolfgate_json(&fixture);

    assert_eq!(code, 0);
    assert!(report.findings.is_empty());
}

#[test]
fn baseline_save_and_diff_reports_only_new_findings() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let api_db = root.join("tests/fixtures/vuln_api_db");
    let docker = root.join("tests/fixtures/vuln_dockerfile");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let baseline_file = std::env::temp_dir().join(format!("wolfgate_it_baseline_{nanos}.json"));

    let save_out = Command::new(bin)
        .args([
            "baseline",
            "save",
            api_db.to_str().expect("utf-8 path"),
            "--output",
            baseline_file.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("run baseline save");
    assert_eq!(save_out.status.code(), Some(0));

    let same_scan = Command::new(bin)
        .args([
            "scan",
            api_db.to_str().expect("utf-8 path"),
            "--baseline",
            baseline_file.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run baselined scan");
    assert_eq!(same_scan.status.code(), Some(0));
    let same_report: ScanReport =
        serde_json::from_slice(&same_scan.stdout).expect("valid json report");
    assert!(same_report.findings.is_empty());

    let new_scan = Command::new(bin)
        .args([
            "scan",
            docker.to_str().expect("utf-8 path"),
            "--baseline",
            baseline_file.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run baselined scan on new findings");
    assert_eq!(new_scan.status.code(), Some(1));
    let new_report: ScanReport =
        serde_json::from_slice(&new_scan.stdout).expect("valid json report");
    assert!(new_report.findings.iter().any(|f| f.id == "DOC-001"));

    let _ = std::fs::remove_file(&baseline_file);
}

#[test]
fn exports_valid_sarif_2_1_0_with_redacted_evidence() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_api_db");
    let output = Command::new(bin)
        .args([
            "scan",
            fixture.to_str().expect("utf-8 path"),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run wolfgate sarif");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8 sarif");
    assert!(!stdout.contains("FakeFixturePass99"));

    let sarif: serde_json::Value = serde_json::from_str(&stdout).expect("valid sarif json");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array")
        .is_empty());
    assert!(!sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .is_empty());
}

#[test]
fn scans_vuln_github_actions_fixture_and_ci_subcommand() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let vuln_gha = root.join("tests/fixtures/vuln_github_actions");
    let clean_repo = root.join("tests/fixtures/clean_repo");

    let (code, _stdout, report) = run_wolfgate_json(&vuln_gha);
    let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(code, 1);
    for expected in [
        "GHA-001", "GHA-002", "GHA-003", "GHA-004", "GHA-005", "GHA-006",
    ] {
        assert!(
            ids.contains(&expected),
            "expected {expected} in findings, got {ids:?}"
        );
    }

    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let vuln_ci = Command::new(bin)
        .args(["ci", vuln_gha.to_str().expect("utf-8 path")])
        .output()
        .expect("run wolfgate ci on vuln_github_actions");
    assert_eq!(vuln_ci.status.code(), Some(1));

    let clean_ci = Command::new(bin)
        .args(["ci", clean_repo.to_str().expect("utf-8 path")])
        .output()
        .expect("run wolfgate ci on clean_repo");
    assert_eq!(clean_ci.status.code(), Some(0));
}
