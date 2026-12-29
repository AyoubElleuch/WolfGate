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

    let excluded_baseline =
        std::env::temp_dir().join(format!("wolfgate_it_baseline_excluded_{nanos}.json"));
    let excluded_out = Command::new(bin)
        .args([
            "baseline",
            "save",
            docker.to_str().expect("utf-8 path"),
            "--output",
            excluded_baseline.to_str().expect("utf-8 path"),
            "--exclude",
            "Dockerfile",
        ])
        .output()
        .expect("run baseline save with exclude");
    assert_eq!(excluded_out.status.code(), Some(0));
    let excluded_stdout = String::from_utf8(excluded_out.stdout).expect("valid utf-8 stdout");
    assert!(excluded_stdout.contains("0 unique finding(s)"));

    let _ = std::fs::remove_file(&excluded_baseline);
    let _ = std::fs::remove_file(&baseline_file);
}

#[test]
fn ci_output_flags_and_baseline_fail_fast() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let vuln_gha = root.join("tests/fixtures/vuln_github_actions");
    let vuln_secrets = root.join("tests/fixtures/vuln_secrets");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let report_file = std::env::temp_dir().join(format!("wolfgate_it_ci_report_{nanos}.json"));
    let baseline_file = std::env::temp_dir().join(format!("wolfgate_it_ci_base_{nanos}.json"));

    let ci_json = Command::new(bin)
        .args([
            "ci",
            vuln_gha.to_str().expect("utf-8 path"),
            "--format",
            "json",
            "--fail-on",
            "critical",
            "--output",
            report_file.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("run ci json");
    assert_eq!(ci_json.status.code(), Some(1));
    let report: ScanReport =
        serde_json::from_str(&std::fs::read_to_string(&report_file).expect("read ci report file"))
            .expect("valid ci json report");
    assert!(report.findings.iter().any(|f| f.id == "GHA-001"));

    let save_out = Command::new(bin)
        .args([
            "baseline",
            "save",
            vuln_gha.to_str().expect("utf-8 path"),
            "--output",
            baseline_file.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("run ci baseline save");
    assert_eq!(save_out.status.code(), Some(0));

    let ci_baselined = Command::new(bin)
        .args([
            "ci",
            vuln_gha.to_str().expect("utf-8 path"),
            "--baseline",
            baseline_file.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run baselined ci");
    assert_eq!(ci_baselined.status.code(), Some(0));
    let report: ScanReport =
        serde_json::from_slice(&ci_baselined.stdout).expect("valid baselined ci report");
    assert!(report.findings.is_empty());

    let missing_baseline =
        std::env::temp_dir().join(format!("wolfgate_it_missing_base_{nanos}.json"));
    let failed_scan = Command::new(bin)
        .args([
            "scan",
            vuln_secrets.to_str().expect("utf-8 path"),
            "--baseline",
            missing_baseline.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run scan with missing baseline");
    assert_eq!(failed_scan.status.code(), Some(2));
    assert!(failed_scan.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed_scan.stderr).contains("failed to read baseline"));

    let _ = std::fs::remove_file(&report_file);
    let _ = std::fs::remove_file(&baseline_file);
}

#[test]
fn scan_rule_filters_and_config_ignore_rules() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let api_db = root.join("tests/fixtures/vuln_api_db");
    let filtered = Command::new(bin)
        .args([
            "scan",
            api_db.to_str().expect("utf-8 path"),
            "--format",
            "json",
            "--category",
            "db",
            "--skip-rule",
            "DB-001",
        ])
        .output()
        .expect("run filtered scan");
    assert_eq!(filtered.status.code(), Some(1));
    let report: ScanReport =
        serde_json::from_slice(&filtered.stdout).expect("valid filtered scan report");
    assert!(!report.findings.is_empty());
    assert!(report.findings.iter().all(|f| f.category == "db"));
    assert!(report.findings.iter().all(|f| f.id != "DB-001"));
    assert!(report.findings.iter().any(|f| f.id == "DB-003"));

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wolfgate_it_ignore_rules_{nanos}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(dir.join(".wolfgate.toml"), "ignore_rules = [\"SEC-002\"]\n")
        .expect("write config");
    std::fs::write(
        dir.join("app.conf"),
        "api_token = \"v99xK2mP7vQ4nR8wL3zB6cF1jH\"\n",
    )
    .expect("write secret fixture");
    let ignored = Command::new(bin)
        .args([
            "scan",
            dir.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run scan with ignore_rules");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ignored.status.code(), Some(0));
    let report: ScanReport =
        serde_json::from_slice(&ignored.stdout).expect("valid ignore_rules report");
    assert!(report.findings.is_empty());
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
fn renders_github_annotations_and_markdown_summary() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_api_db");

    let github = Command::new(bin)
        .args([
            "scan",
            fixture.to_str().expect("utf-8 path"),
            "--format",
            "github",
        ])
        .output()
        .expect("run wolfgate github format");
    assert_eq!(github.status.code(), Some(1));
    let github_out = String::from_utf8(github.stdout).expect("valid utf-8 github output");
    assert!(github_out
        .lines()
        .any(|line| line.starts_with("::error file=")));
    assert!(github_out
        .lines()
        .any(|line| line.starts_with("::warning file=")));
    assert!(!github_out.contains("FakeFixturePass99"));

    let markdown = Command::new(bin)
        .args([
            "scan",
            fixture.to_str().expect("utf-8 path"),
            "--format",
            "markdown",
        ])
        .output()
        .expect("run wolfgate markdown format");
    assert_eq!(markdown.status.code(), Some(1));
    let markdown_out = String::from_utf8(markdown.stdout).expect("valid utf-8 markdown output");
    assert!(markdown_out.contains("## WolfGate Scan Summary"));
    assert!(markdown_out.contains("| Severity | Rule | Location | Title | Evidence |"));
    assert!(markdown_out.contains("API-001"));
    assert!(!markdown_out.contains("FakeFixturePass99"));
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

#[test]
fn scan_require_db_reports_gaps_and_exits_two() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("wolfgate_require_db_{nanos}"));
    let project = base.join("project");
    let cache = base.join("cache");
    std::fs::create_dir_all(project.join("sub")).expect("create subdir");
    std::fs::create_dir_all(&cache).expect("create cache dir");
    let cache_str = cache.to_string_lossy().replace('\\', "/");
    std::fs::write(
        project.join(".wolfgate.toml"),
        format!("osv_cache_dir = \"{cache_str}\"\n"),
    )
    .expect("write config");

    let pkg_lock =
        r#"{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.19"}}}"#;
    std::fs::write(project.join("sub").join("package-lock.json"), pkg_lock)
        .expect("write subdir lockfile");

    let run_scan = |extra: &[&str]| {
        Command::new(bin)
            .arg("scan")
            .arg(&project)
            .args(["--format", "json"])
            .args(extra)
            .output()
            .expect("run wolfgate scan")
    };

    // Missing ecosystem cache: warns on stderr, exits 0 without --require-db and 2 with it.
    let warn_only = run_scan(&[]);
    assert_eq!(warn_only.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&warn_only.stderr);
    assert!(stderr.contains("npm"), "expected npm gap warning: {stderr}");

    let required = run_scan(&["--require-db"]);
    assert_eq!(required.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&required.stderr).contains("npm"));

    // Valid npm cache covers the ecosystem and clears the gap.
    std::fs::write(
        cache.join("npm.json"),
        r#"[{"id":"GHSA-test","affected":[{"package":{"ecosystem":"npm","name":"other"},"versions":["1.0.0"]}]}]"#,
    )
    .expect("write npm cache");
    let covered = run_scan(&["--require-db"]);
    assert_eq!(covered.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&covered.stderr).contains("no OSV advisory coverage"));

    // Custom-only advisory coverage is also not a gap.
    std::fs::remove_file(cache.join("npm.json")).expect("remove npm cache");
    std::fs::write(
        cache.join("custom-feed.json"),
        r#"[{"id":"CUSTOM-1","affected":[{"package":{"ecosystem":"npm","name":"other"},"versions":["1.0.0"]}]}]"#,
    )
    .expect("write custom feed");
    let custom_only = run_scan(&["--require-db"]);
    assert_eq!(custom_only.status.code(), Some(0));

    // Remove custom coverage and check --staged, --diff, and ci behavior.
    std::fs::remove_file(cache.join("custom-feed.json")).expect("remove custom feed");
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "WolfGate Test"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);

    std::fs::write(project.join("requirements.txt"), "urllib3==2.0.6\n").expect("write reqs");
    run_git(&["add", "requirements.txt"]);
    let staged = run_scan(&["--staged", "--require-db"]);
    assert_eq!(staged.status.code(), Some(2));
    let staged_stderr = String::from_utf8_lossy(&staged.stderr);
    assert!(
        staged_stderr.contains("PyPI"),
        "expected PyPI gap: {staged_stderr}"
    );

    // Unstaged lockfile is ignored by --diff HEAD~0 (no committed diff yet -> staged via new commit).
    run_git(&["commit", "-m", "add reqs"]);
    let diff_clean = run_scan(&["--diff", "HEAD", "--require-db"]);
    assert_eq!(diff_clean.status.code(), Some(0));
    std::fs::write(project.join("requirements.txt"), "urllib3==2.0.5\n").expect("modify reqs");
    run_git(&["add", "requirements.txt"]);
    run_git(&["commit", "-m", "bump reqs"]);
    let diff_gap = run_scan(&["--diff", "HEAD~1", "--require-db"]);
    assert_eq!(diff_gap.status.code(), Some(2));

    // ci runs no dependency scanner and stays exit 0.
    let ci_out = Command::new(bin)
        .arg("ci")
        .arg(&project)
        .output()
        .expect("run wolfgate ci");
    assert_eq!(ci_out.status.code(), Some(0));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn git_diff_and_staged_scan_modes() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("wolfgate_git_scan_{nanos}"));
    let non_git = base.join("outside");
    let repo = base.join("repo");
    std::fs::create_dir_all(&non_git).expect("create non-git dir");
    std::fs::create_dir_all(&repo).expect("create git repo dir");

    let outside_out = Command::new(bin)
        .args(["scan", non_git.to_str().expect("utf-8 path"), "--staged"])
        .output()
        .expect("run wolfgate --staged outside git");
    assert_eq!(outside_out.status.code(), Some(2));

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "WolfGate Test"]);

    std::fs::write(
        repo.join("clean.ts"),
        "export const api = \"https://api.example.com\";\n",
    )
    .expect("write clean file");
    run_git(&["add", "clean.ts"]);
    run_git(&["commit", "-m", "init"]);

    let bad_ref = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--diff=-bad-flag",
        ])
        .output()
        .expect("run wolfgate with leading-dash ref");
    assert_eq!(bad_ref.status.code(), Some(2));

    std::fs::create_dir_all(repo.join("sub")).expect("create nested dir");
    std::fs::write(
        repo.join("sub").join("staged.ts"),
        "const url = \"http://api.production.acme.io/v1\";\n", // wolfgate:ignore API-001
    )
    .expect("write staged file");
    std::fs::write(
        repo.join("unstaged.ts"),
        "const url = \"http://api.other.acme.io/v1\";\n", // wolfgate:ignore API-001
    )
    .expect("write unstaged file");
    run_git(&["add", "sub/staged.ts"]);

    let staged_out = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged");
    assert_eq!(staged_out.status.code(), Some(1));
    let staged_report: ScanReport =
        serde_json::from_slice(&staged_out.stdout).expect("valid staged json");
    assert_eq!(staged_report.findings.len(), 1);
    assert_eq!(staged_report.findings[0].location.file, "sub/staged.ts");

    let diff_out = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--diff",
            "HEAD",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --diff HEAD");
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_report: ScanReport =
        serde_json::from_slice(&diff_out.stdout).expect("valid diff json");
    assert_eq!(diff_report.findings.len(), 1);
    assert_eq!(diff_report.findings[0].location.file, "sub/staged.ts");

    // Subdirectory target: only scans staged files under `sub/` with `sub/`-relative path.
    let subdir_out = Command::new(bin)
        .args([
            "scan",
            repo.join("sub").to_str().expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged on subdir");
    assert_eq!(subdir_out.status.code(), Some(1));
    let subdir_report: ScanReport =
        serde_json::from_slice(&subdir_out.stdout).expect("valid subdir staged json");
    assert_eq!(subdir_report.findings.len(), 1);
    assert_eq!(subdir_report.findings[0].location.file, "staged.ts");

    // Single-file target: scans only that staged file.
    let file_target_out = Command::new(bin)
        .args([
            "scan",
            repo.join("sub")
                .join("staged.ts")
                .to_str()
                .expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged on single file");
    assert_eq!(file_target_out.status.code(), Some(1));
    let file_target_report: ScanReport =
        serde_json::from_slice(&file_target_out.stdout).expect("valid single-file staged json");
    assert_eq!(file_target_report.findings.len(), 1);

    // Staged-vuln / worktree-clean must still be flagged by `--staged`.
    std::fs::write(
        repo.join("sub").join("staged.ts"),
        "export const safe = \"https://api.production.acme.io/v1\";\n",
    )
    .expect("clean worktree copy of staged.ts");
    let staged_vuln_wt_clean = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged after cleaning worktree");
    assert_eq!(staged_vuln_wt_clean.status.code(), Some(1));
    let wt_clean_report: ScanReport =
        serde_json::from_slice(&staged_vuln_wt_clean.stdout).expect("valid json");
    assert_eq!(wt_clean_report.findings.len(), 1);
    assert_eq!(wt_clean_report.findings[0].location.file, "sub/staged.ts");

    // Reverse: staged-clean / worktree-vuln must be clean under `--staged`,
    // while `--diff HEAD` keeps worktree semantics and flags it.
    run_git(&["add", "sub/staged.ts"]);
    std::fs::write(
        repo.join("sub").join("staged.ts"),
        "const url = \"http://api.production.acme.io/v1\";\n", // wolfgate:ignore API-001
    )
    .expect("re-introduce vuln in worktree only");
    let staged_clean_wt_vuln = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged on clean index with vuln worktree");
    assert_eq!(staged_clean_wt_vuln.status.code(), Some(0));
    let diff_wt_vuln = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--diff",
            "HEAD",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --diff HEAD on vuln worktree");
    assert_eq!(diff_wt_vuln.status.code(), Some(1));

    // Binary and oversized (>2 MiB) staged blobs are skipped cleanly without errors.
    std::fs::write(
        repo.join("binary.dat"),
        b"http://api.production.acme.io/v1\x00binary", // wolfgate:ignore API-001
    )
    .expect("write binary blob");
    let mut oversized = String::from("const url = \"http://api.production.acme.io/v1\";\n"); // wolfgate:ignore API-001
    oversized.push_str(&"a".repeat(2 * 1024 * 1024 + 64));
    std::fs::write(repo.join("huge.ts"), oversized).expect("write oversized file");
    run_git(&["add", "binary.dat", "huge.ts"]);
    let bin_and_huge = Command::new(bin)
        .args([
            "scan",
            repo.to_str().expect("utf-8 path"),
            "--staged",
            "--format",
            "json",
        ])
        .output()
        .expect("run wolfgate --staged on binary and oversized blobs");
    assert_eq!(bin_and_huge.status.code(), Some(0));
    let bin_and_huge_report: ScanReport =
        serde_json::from_slice(&bin_and_huge.stdout).expect("valid json");
    assert!(bin_and_huge_report.findings.is_empty());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn calibration_regression_fixtures() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("wolfgate_calibration_{nanos}"));
    std::fs::create_dir_all(root.join("i18n")).expect("create i18n dir");
    std::fs::create_dir_all(root.join("app/api/items")).expect("create api dir");

    // Clean cases that should produce zero findings after calibration:
    std::fs::write(
        root.join("i18n/en.json"),
        "{\"docs\": \"http://docs.acme.invalid/guide\"}\n", // wolfgate:ignore API-001
    )
    .expect("write i18n");
    std::fs::write(
        root.join("app/api/items/route.ts"),
        concat!(
            "export async function POST(req: Request) {\n",
            "  const auth = await verifyApiAuth(req, 'items:write');\n",
            "  if (auth.error) return auth.error;\n",
            "  return Response.json({ ok: true });\n",
            "}\n",
        ),
    )
    .expect("write guarded route");
    std::fs::write(
        root.join("helper.ts"),
        concat!(
            "import { execFileSync } from 'node:child_process';\n",
            "const out = execFileSync('git', ['status']);\n",
            "const parsed = yaml.load(rawText);\n",
            "const nodes = await page.$$eval('a', (els) => els.length);\n",
            "const resetPasswordStep = 'CONFIRM_RESET_PASSWORD_WITH_CODE';\n",
        ),
    )
    .expect("write clean helper");

    // Vulnerable cases that must be caught (multi-line subprocess + f-string SQL with inner quotes):
    std::fs::write(
        root.join("vuln.py"),
        concat!(
            "import subprocess\n",
            "def run(cmd):\n",
            "    return subprocess.Popen(\n",
            "        cmd,\n",
            "        shell=True,\n",
            "    )\n",
            "def login(user):\n",
            "    q = f\"SELECT * FROM users WHERE name='{user}'\"\n",
            "    return q\n",
        ),
    )
    .expect("write vuln.py");

    let (code, _, report) = run_wolfgate_json(&root);
    assert_eq!(code, 1);
    let ids: Vec<(&str, &str)> = report
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f.location.file.as_str()))
        .collect();

    assert!(
        ids.contains(&("CODE-001", "vuln.py")),
        "expected CODE-001: {ids:?}"
    );
    assert!(
        ids.contains(&("DB-004", "vuln.py")),
        "expected DB-004: {ids:?}"
    );
    assert_eq!(
        ids.len(),
        2,
        "expected zero FPs on clean files, got {ids:?}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn history_subcommand_exit_codes_and_redaction() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("wolfgate_history_cli_{nanos}"));
    let non_git = base.join("outside");
    let repo = base.join("repo");
    std::fs::create_dir_all(&non_git).expect("create non-git dir");
    std::fs::create_dir_all(&repo).expect("create repo dir");

    let outside = Command::new(bin)
        .args(["history", non_git.to_str().expect("utf-8 path")])
        .output()
        .expect("run wolfgate history outside git");
    assert_eq!(outside.status.code(), Some(2));

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success());
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "WolfGate Test"]);

    std::fs::write(repo.join("app.txt"), "hello = true\n").expect("write clean file");
    run_git(&["add", "app.txt"]);
    run_git(&["commit", "-m", "clean init"]);

    let clean = Command::new(bin)
        .args([
            "history",
            repo.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run clean history");
    assert_eq!(clean.status.code(), Some(0));

    let raw_secret = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    std::fs::write(repo.join("app.txt"), format!("key = \"{raw_secret}\"\n")).expect("write key");
    run_git(&["add", "app.txt"]);
    run_git(&["commit", "-m", "add key"]);
    std::fs::write(repo.join("app.txt"), "key = \"\"\n").expect("remove key");
    run_git(&["add", "app.txt"]);
    run_git(&["commit", "-m", "remove key"]);

    let found = Command::new(bin)
        .args([
            "history",
            repo.to_str().expect("utf-8 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("run history with secret");
    assert_eq!(found.status.code(), Some(1));
    let stdout = String::from_utf8(found.stdout).expect("utf-8 json");
    let stderr = String::from_utf8(found.stderr).expect("utf-8 stderr");
    assert!(!stdout.contains(&raw_secret));
    assert!(!stderr.contains(&raw_secret));
    let report: ScanReport = serde_json::from_str(&stdout).expect("valid history json");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "SEC-001");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn doctor_subcommand_reports_readiness_and_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_wolfgate");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("wolfgate_doctor_cli_{nanos}"));
    let cache = base.join("osv-cache");
    std::fs::create_dir_all(&cache).expect("create temp dirs");

    let missing_out = Command::new(bin)
        .args(["doctor", base.join("nope").to_str().expect("utf-8 path")])
        .output()
        .expect("run doctor on missing path");
    assert_eq!(missing_out.status.code(), Some(2));

    std::fs::write(base.join(".wolfgate.toml"), "exclude = [broken").expect("write broken toml");
    let broken_cfg = Command::new(bin)
        .args(["doctor", base.to_str().expect("utf-8 path")])
        .env("WOLFGATE_CACHE_DIR", &cache)
        .output()
        .expect("run doctor with broken config");
    assert_eq!(broken_cfg.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&broken_cfg.stdout).contains("parse error"));

    std::fs::write(
        base.join(".wolfgate.toml"),
        "osv_cache_dir = \"osv-cache\"\n",
    )
    .expect("write valid config");
    std::fs::write(
        base.join("Cargo.lock"),
        "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("write lockfile");
    let uncovered = Command::new(bin)
        .args(["doctor", base.to_str().expect("utf-8 path")])
        .output()
        .expect("run doctor with uncovered lockfile");
    assert_eq!(uncovered.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&uncovered.stdout).contains("crates.io: gap"));

    std::fs::write(
        cache.join("crates-io.json"),
        r#"[{"id":"RUSTSEC-2026-0001","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"versions":["0.1.0"]}]}]"#,
    )
    .expect("write crates cache");
    let ready = Command::new(bin)
        .args(["doctor", base.to_str().expect("utf-8 path")])
        .output()
        .expect("run doctor when ready");
    let ready_stdout = String::from_utf8_lossy(&ready.stdout);
    assert_eq!(
        ready.status.code(),
        Some(0),
        "doctor output:\n{ready_stdout}"
    );
    assert!(ready_stdout.contains("Status: READY"));

    let _ = std::fs::remove_dir_all(&base);
}
