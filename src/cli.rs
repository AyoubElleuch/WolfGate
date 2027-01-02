//! Command-line interface definitions and exit code handling.

use crate::baseline::Baseline;
use crate::config::{starter_config, Config, CONFIG_FILE_NAME};
use crate::db_update;
use crate::doctor;
use crate::history::{self, HistoryOptions, DEFAULT_HISTORY_DEPTH};
use crate::llm;
use crate::model::{ScanReport, Severity};
use crate::output;
use crate::probe;
use crate::scanners::api::ApiScanner;
use crate::scanners::cicd::CicdScanner;
use crate::scanners::code::CodeScanner;
use crate::scanners::custom::CustomRuleScanner;
use crate::scanners::db::DbScanner;
use crate::scanners::deps::{DepScanner, DependencyCoverage};
use crate::scanners::docker::DockerScanner;
use crate::scanners::iac::IacScanner;
use crate::scanners::manifest::ManifestScanner;
use crate::scanners::project::ProjectContext;
use crate::scanners::secrets::SecretScanner;
use crate::scanners::{
    collect_git_diff_files, collect_git_staged_blobs, filter_findings, run_scanners_on_files,
    run_scanners_on_memory_files, run_scanners_with_excludes, InMemoryFile, Scanner,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Exit code when no findings meet or exceed `--fail-on`.
pub const EXIT_CLEAN: u8 = 0;

/// Exit code when at least one finding meets or exceeds `--fail-on`.
pub const EXIT_FINDINGS: u8 = 1;

/// Exit code for runtime, config, or invalid CLI argument errors.
pub const EXIT_ERROR: u8 = 2;

const BUILTIN_RULES_SUMMARY: &[(&str, &str, &str)] = &[
    ("GHA-001", "critical", "pull_request_target attack path"),
    (
        "GHA-002",
        "critical",
        "Untrusted context in shell run block",
    ),
    ("GHA-003", "high", "Unpinned GitHub Action"),
    ("GHA-004", "high", "Missing or write-all workflow perms"),
    ("GHA-005", "medium", "Unverified curl/wget piped to shell"),
    ("GHA-006", "high", "Secret interpolated inline in run:"),
    (
        "GHA-007",
        "high",
        "Unpinned reusable GitHub Actions workflow",
    ),
    ("GHA-008", "critical", "workflow_run attack path"),
    ("GLCI-001", "medium", "Unpinned GitLab CI container image"),
    (
        "GLCI-002",
        "medium",
        "Unverified curl/wget piped to shell in GitLab CI",
    ),
    ("GLCI-003", "high", "Secret variable echoed in GitLab CI"),
    (
        "GLCI-004",
        "critical",
        "Untrusted GitLab MR/commit variable in shell",
    ),
    ("SEC-001", "critical", "Known API key/token prefix"),
    (
        "SEC-002",
        "high",
        "High-entropy secret assignment (quoted or config/Dockerfile unquoted)",
    ),
    ("SEC-003", "high", "Committed private key header"),
    ("DOC-001", "high", "Dockerfile runs container as root"),
    ("DOC-002", "medium", "Unpinned Dockerfile base image"),
    ("DOC-003", "high", "Committed .env file with values"),
    ("DOC-004", "medium", "Dockerfile ADD fetches remote URL"),
    (
        "DOC-005",
        "medium",
        "Dockerfile RUN pipes remote script to shell",
    ),
    (
        "DOC-006",
        "high",
        "Dockerfile COPY . exposes .env or .git in build context",
    ),
    ("API-001", "high", "Insecure HTTP or disabled TLS check"),
    ("API-002", "medium", "Permissive wildcard CORS"),
    ("API-003", "medium", "Disabled rate limit or timeout"),
    (
        "AUTH-001",
        "critical",
        "Weak JWT config or hardcoded secret",
    ),
    ("AUTH-002", "high", "Insecure session cookie flags"),
    ("AUTH-003", "high", "Auth token passed in URL query"),
    ("AUTH-004", "high", "API route missing authentication guard"),
    ("DB-001", "high", "Database URI missing TLS/SSL"),
    ("DB-002", "critical", "Exposed DB port or default creds"),
    (
        "DB-003",
        "high",
        "Broad DB grant, missing/disabled RLS, or admin role",
    ),
    (
        "DB-004",
        "critical",
        "String-built or interpolated SQL query",
    ),
    ("DB-005", "medium", "Disabled DB timeout or pool cap"),
    (
        "CODE-001",
        "critical",
        "Command injection sink (input-flow triaged)",
    ),
    (
        "CODE-002",
        "high",
        "Unsafe eval or deserialization (input-flow triaged)",
    ),
    (
        "CODE-003",
        "medium",
        "Unescaped HTML/XSS sink (input-flow triaged)",
    ),
    ("CODE-004", "medium", "Broken or deprecated cipher"),
    (
        "CODE-005",
        "high",
        "Server-side request forgery (SSRF) sink (tainted input)",
    ),
    ("CODE-006", "high", "Path traversal sink (tainted input)"),
    ("CODE-007", "medium", "Open redirect sink (tainted input)"),
    ("IAC-001", "high", "Risky Docker Compose runtime setting"),
    (
        "IAC-002",
        "high",
        "Risky Kubernetes runtime or wildcard RBAC",
    ),
    (
        "IAC-003",
        "high",
        "Public S3 ACL or unencrypted Terraform storage",
    ),
    (
        "IAC-004",
        "high",
        "Open 0.0.0.0/0 Terraform ingress on sensitive port",
    ),
    (
        "IAC-005",
        "high",
        "Risky Docker Compose capabilities, security_opt, or host namespace",
    ),
    (
        "IAC-006",
        "high",
        "Risky Kubernetes privilege escalation, capabilities, or hostIPC",
    ),
    (
        "PKG-001",
        "critical",
        "Install script pipes to shell or uses HTTP tarball",
    ),
    (
        "PKG-002",
        "high",
        "Pip extra-index-url or plaintext HTTP index URL",
    ),
];

/// WolfGate offline-first security scanner CLI.
#[derive(Debug, Parser)]
#[command(name = "wolfgate", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a repository or directory for security issues.
    Scan(ScanArgs),
    /// Run CI/CD workflow analysis against a repository.
    Ci(CiArgs),
    /// Manage the local vulnerability advisory database.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Manage scan baselines for diffing newly introduced findings.
    Baseline {
        #[command(subcommand)]
        command: BaselineCommand,
    },
    /// Initialize a starter `.wolfgate.toml` configuration file.
    Init,
    /// Inspect built-in and custom detection rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Run an optional read-only live URL security probe against an authorized target.
    Probe(ProbeArgs),
    /// Scan Git commit history offline for leaked secrets.
    History(HistoryArgs),
    /// Check offline environment, config, OSV cache, lockfile coverage, and tool readiness.
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Directory or file path to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output format for the scan report.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Minimum severity that causes a non-zero exit code (1).
    #[arg(long, value_enum, default_value_t = FailOnSeverity::High)]
    pub fail_on: FailOnSeverity,

    /// Baseline JSON file used to filter previously known findings.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Glob patterns to exclude from scanning (repeatable).
    #[arg(long)]
    pub exclude: Vec<String>,

    /// Rule IDs to skip in scan results (repeatable).
    #[arg(long)]
    pub skip_rule: Vec<String>,

    /// Restrict results to these categories (repeatable).
    #[arg(long)]
    pub category: Vec<String>,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Refresh the local OSV advisory cache before scanning.
    #[arg(long)]
    pub update_db: bool,

    /// Scan only files changed relative to a Git ref (e.g. `origin/main` or `HEAD~1`).
    #[arg(long, value_name = "REF", conflicts_with = "staged")]
    pub diff: Option<String>,

    /// Scan only files currently staged in the Git index.
    #[arg(long, conflicts_with = "diff")]
    pub staged: bool,

    /// Directory containing external YAML rules (`.yml`/`.yaml`) or WASM plugins.
    #[arg(long)]
    pub rules_dir: Option<PathBuf>,

    /// Summarize redacted findings using a loopback-only local LLM (Ollama or llama.cpp).
    #[arg(long)]
    pub llm_summary: bool,

    /// Loopback URL for the local LLM server (default: Ollama on 127.0.0.1:11434).
    #[arg(long, default_value = llm::DEFAULT_LLM_URL)]
    pub llm_url: String,

    /// Local LLM model name to request for `--llm-summary`.
    #[arg(long, default_value = llm::DEFAULT_LLM_MODEL)]
    pub llm_model: String,

    /// Exit with code 2 when any detected dependency ecosystem lacks advisory coverage.
    #[arg(long)]
    pub require_db: bool,
}

#[derive(Debug, Args)]
pub struct CiArgs {
    /// Repository path containing `.github/workflows`.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output format for the scan report.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Minimum severity that causes a non-zero exit code (1).
    #[arg(long, value_enum, default_value_t = FailOnSeverity::High)]
    pub fail_on: FailOnSeverity,

    /// Baseline JSON file used to filter previously known findings.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Repository or subdirectory path to inspect.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output format for the history scan report.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Minimum severity that causes a non-zero exit code (1).
    #[arg(long, value_enum, default_value_t = FailOnSeverity::High)]
    pub fail_on: FailOnSeverity,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Maximum number of commits to inspect (default: 200).
    #[arg(long, default_value_t = DEFAULT_HISTORY_DEPTH)]
    pub depth: usize,

    /// Scan all Git refs instead of only the current branch.
    #[arg(long)]
    pub all: bool,

    /// Directory containing external YAML rules (`.yml`/`.yaml`).
    #[arg(long)]
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Directory or file path to inspect.
    #[arg(default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct ProbeArgs {
    /// Target HTTP(S) URL to probe (read-only).
    pub url: String,

    /// Confirm you own or have written authorization to probe this target.
    #[arg(long)]
    pub authorized: bool,

    /// Expect HTTP 401/403 when requesting this URL without credentials.
    #[arg(long)]
    pub expect_auth: bool,

    /// Output format for the probe report.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Minimum severity that causes a non-zero exit code (1).
    #[arg(long, value_enum, default_value_t = FailOnSeverity::High)]
    pub fail_on: FailOnSeverity,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Download and verify local OSV and optional community advisories.
    Update {
        /// Optional custom advisory feed URL.
        #[arg(long)]
        feed: Option<String>,

        /// Restrict update to specific OSV ecosystems (repeatable, e.g. `--ecosystem npm`).
        #[arg(long)]
        ecosystem: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Save current findings to a baseline file.
    Save {
        /// Directory or file path to scan.
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Destination path for the baseline JSON file.
        #[arg(long, default_value = ".wolfgate-baseline.json")]
        output: PathBuf,

        /// Glob patterns to exclude from scanning (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// List available detection rules.
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
    Github,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOnSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<FailOnSeverity> for Severity {
    fn from(value: FailOnSeverity) -> Self {
        match value {
            FailOnSeverity::Low => Self::Low,
            FailOnSeverity::Medium => Self::Medium,
            FailOnSeverity::High => Self::High,
            FailOnSeverity::Critical => Self::Critical,
        }
    }
}

/// Computes the CLI exit code (`0` or `1`) for a completed scan report.
pub fn exit_code_for_report(report: &ScanReport, fail_on: Severity) -> u8 {
    if report.has_findings_at_or_above(fail_on) {
        EXIT_FINDINGS
    } else {
        EXIT_CLEAN
    }
}

fn ensure_path_exists(path: &Path) -> bool {
    if path.exists() {
        return true;
    }
    eprintln!("wolfgate error: path does not exist: {}", path.display());
    false
}

fn resolve_osv_cache_dir(config: &Config) -> PathBuf {
    config
        .osv_cache_dir
        .clone()
        .unwrap_or_else(db_update::default_cache_dir)
}

fn load_baseline(path: Option<&Path>) -> Result<Option<Baseline>, String> {
    path.map(Baseline::load).transpose()
}

fn emit_report(
    report: &ScanReport,
    format: OutputFormat,
    output_path: Option<&Path>,
    fail_on: Severity,
) -> u8 {
    let use_color = output_path.is_none() && output::terminal::stdout_supports_color();
    let rendered = match output::render_report(report, format, use_color) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    };

    if let Some(path) = output_path {
        if let Err(err) = fs::write(path, rendered) {
            eprintln!("wolfgate error: failed to write {}: {err}", path.display());
            return EXIT_ERROR;
        }
    } else {
        print!("{rendered}");
    }

    exit_code_for_report(report, fail_on)
}

fn build_scanners(
    cache_dir: &Path,
    rules_dir: Option<&Path>,
    coverage: Arc<DependencyCoverage>,
    project: Option<Arc<ProjectContext>>,
) -> Vec<Box<dyn Scanner>> {
    let mut scanners: Vec<Box<dyn Scanner>> = vec![
        Box::new(SecretScanner::new()),
        Box::new(DockerScanner::new().with_project_context(project.clone())),
        Box::new(IacScanner::new()),
        Box::new(ApiScanner::new().with_project_context(project)),
        Box::new(DbScanner::new()),
        Box::new(CodeScanner::new()),
        Box::new(CicdScanner::new()),
        Box::new(ManifestScanner::new()),
        Box::new(DepScanner::from_cache_dir(cache_dir).with_coverage_handle(coverage)),
    ];
    if let Some(dir) = rules_dir {
        let custom = CustomRuleScanner::from_dir(dir);
        if custom.has_rules() {
            scanners.push(Box::new(custom));
        }
    }
    scanners
}

/// Dispatches a parsed CLI command and returns the process exit code (`0`, `1`, or `2`).
pub fn run(cli: Cli) -> u8 {
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Ci(args) => run_ci(args),
        Command::Db {
            command: DbCommand::Update { feed, ecosystem },
        } => run_db_update(feed.as_deref(), &ecosystem),
        Command::Baseline {
            command:
                BaselineCommand::Save {
                    path,
                    output,
                    exclude,
                },
        } => run_baseline_save(&path, &output, &exclude),
        Command::Init => run_init(Path::new(".")),
        Command::Rules {
            command: RulesCommand::List,
        } => {
            for (id, sev, title) in BUILTIN_RULES_SUMMARY {
                println!("{id:<10} {sev:<10} {title}");
            }
            EXIT_CLEAN
        }
        Command::Probe(args) => run_probe(args),
        Command::History(args) => run_history(args),
        Command::Doctor(args) => run_doctor(args),
    }
}

fn run_scan(args: ScanArgs) -> u8 {
    if !ensure_path_exists(&args.path) {
        return EXIT_ERROR;
    }

    let config = Config::load(&args.path);
    let baseline = match load_baseline(args.baseline.as_deref()) {
        Ok(baseline) => baseline,
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    };
    let cache_dir = resolve_osv_cache_dir(&config);
    if args.update_db {
        if let Err(err) = db_update::update_cache(&cache_dir, None, &[]) {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    } else {
        db_update::warn_if_stale(&cache_dir);
    }

    let mut excludes = config.exclude.clone();
    excludes.extend(args.exclude);

    enum ScanInput {
        Full,
        DiffFiles(Vec<PathBuf>),
        StagedBlobs(Vec<InMemoryFile>),
    }

    let scan_input = if args.staged {
        match collect_git_staged_blobs(&args.path, &excludes) {
            Ok(blobs) => ScanInput::StagedBlobs(blobs),
            Err(err) => {
                eprintln!("wolfgate error: {err}");
                return EXIT_ERROR;
            }
        }
    } else if let Some(diff_ref) = args.diff.as_deref() {
        match collect_git_diff_files(&args.path, diff_ref, &excludes) {
            Ok(files) => ScanInput::DiffFiles(files),
            Err(err) => {
                eprintln!("wolfgate error: {err}");
                return EXIT_ERROR;
            }
        }
    } else {
        ScanInput::Full
    };

    let rules_dir = args.rules_dir.as_deref().or(config.rules_dir.as_deref());
    if let Some(dir) = rules_dir {
        if !dir.is_dir() {
            eprintln!(
                "wolfgate error: rules directory does not exist or is not a directory: {}",
                dir.display()
            );
            return EXIT_ERROR;
        }
    }
    let project = match &scan_input {
        ScanInput::StagedBlobs(_) => ProjectContext::for_git_index(&args.path).map(Arc::new),
        ScanInput::Full | ScanInput::DiffFiles(_) => {
            ProjectContext::for_working_tree(&args.path).map(Arc::new)
        }
    };
    let coverage = Arc::new(DependencyCoverage::default());
    let scanners = build_scanners(&cache_dir, rules_dir, coverage.clone(), project);
    let mut findings = match scan_input {
        ScanInput::Full => run_scanners_with_excludes(&args.path, &scanners, &excludes),
        ScanInput::DiffFiles(files) => run_scanners_on_files(&args.path, &files, &scanners),
        ScanInput::StagedBlobs(blobs) => run_scanners_on_memory_files(&blobs, &scanners),
    };
    let gaps = coverage.gaps();
    for eco in &gaps {
        eprintln!(
            "wolfgate warning: no OSV advisory coverage for ecosystem `{eco}`; run `wolfgate db update --ecosystem {eco}`"
        );
    }
    let mut ignore_rules = config.ignore_rules;
    ignore_rules.extend(args.skip_rule);
    findings = filter_findings(findings, &ignore_rules, &args.category);
    if let Some(baseline) = baseline {
        findings = baseline.filter_new(findings);
    }
    let report = ScanReport::new(args.path.display().to_string(), findings);

    let exit_code = emit_report(
        &report,
        args.format,
        args.output.as_deref(),
        args.fail_on.into(),
    );

    if exit_code == EXIT_ERROR || (args.require_db && !gaps.is_empty()) {
        return EXIT_ERROR;
    }

    if args.llm_summary {
        match llm::summarize_findings(
            &args.llm_url,
            &args.llm_model,
            &report.target,
            &report.findings,
        ) {
            Ok(summary) => eprintln!("\nLocal LLM Summary ({}):\n{summary}", args.llm_model),
            Err(err) => eprintln!("wolfgate warning: {err}"),
        }
    }

    exit_code
}

fn run_history(args: HistoryArgs) -> u8 {
    if !ensure_path_exists(&args.path) {
        return EXIT_ERROR;
    }

    let config = Config::load(&args.path);
    let rules_dir = args.rules_dir.as_deref().or(config.rules_dir.as_deref());
    if let Some(dir) = rules_dir {
        if !dir.is_dir() {
            eprintln!(
                "wolfgate error: rules directory does not exist or is not a directory: {}",
                dir.display()
            );
            return EXIT_ERROR;
        }
    }

    let options = HistoryOptions {
        depth: args.depth,
        all_refs: args.all,
        rules_dir: rules_dir.map(Path::to_path_buf),
    };
    let findings = match history::scan_history(&args.path, &options) {
        Ok(findings) => filter_findings(findings, &config.ignore_rules, &[]),
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    };
    let report = ScanReport::new(args.path.display().to_string(), findings);

    emit_report(
        &report,
        args.format,
        args.output.as_deref(),
        args.fail_on.into(),
    )
}

fn run_ci(args: CiArgs) -> u8 {
    if !ensure_path_exists(&args.path) {
        return EXIT_ERROR;
    }

    let config = Config::load(&args.path);
    let baseline = match load_baseline(args.baseline.as_deref()) {
        Ok(baseline) => baseline,
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    };
    let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(CicdScanner::new())];
    let mut findings = run_scanners_with_excludes(&args.path, &scanners, &config.exclude);
    findings = filter_findings(findings, &config.ignore_rules, &[]);
    if let Some(baseline) = baseline {
        findings = baseline.filter_new(findings);
    }
    let report = ScanReport::new(args.path.display().to_string(), findings);

    emit_report(
        &report,
        args.format,
        args.output.as_deref(),
        args.fail_on.into(),
    )
}

fn run_db_update(feed: Option<&str>, ecosystems: &[String]) -> u8 {
    let config = Config::load(Path::new("."));
    let cache_dir = resolve_osv_cache_dir(&config);
    match db_update::update_cache(&cache_dir, feed, ecosystems) {
        Ok(meta) => {
            println!(
                "Updated OSV advisory cache in {} ({} advisories from {} source(s))",
                cache_dir.display(),
                meta.advisory_count,
                meta.sources.len()
            );
            EXIT_CLEAN
        }
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            EXIT_ERROR
        }
    }
}

fn run_baseline_save(path: &Path, output: &Path, exclude: &[String]) -> u8 {
    if !ensure_path_exists(path) {
        return EXIT_ERROR;
    }

    let config = Config::load(path);
    let cache_dir = resolve_osv_cache_dir(&config);
    let mut excludes = config.exclude.clone();
    excludes.extend_from_slice(exclude);
    let project = ProjectContext::for_working_tree(path).map(Arc::new);
    let scanners = build_scanners(
        &cache_dir,
        config.rules_dir.as_deref(),
        Arc::new(DependencyCoverage::default()),
        project,
    );
    let findings = run_scanners_with_excludes(path, &scanners, &excludes);
    let findings = filter_findings(findings, &config.ignore_rules, &[]);
    let baseline = Baseline::from_findings(&findings);

    if let Err(err) = baseline.save(output) {
        eprintln!("wolfgate error: {err}");
        return EXIT_ERROR;
    }

    println!(
        "Saved baseline with {} unique finding(s) to {}",
        baseline.fingerprints.len(),
        output.display()
    );
    EXIT_CLEAN
}

fn run_probe(args: ProbeArgs) -> u8 {
    if !args.authorized {
        eprintln!(
            "wolfgate error: live URL probing requires --authorized to confirm you own or have permission to test the target."
        );
        return EXIT_ERROR;
    }

    let findings = match probe::probe_url(&args.url, args.expect_auth) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("wolfgate error: {err}");
            return EXIT_ERROR;
        }
    };

    let safe_target = db_update::redact_url(&args.url);
    let report = ScanReport::new(safe_target, findings);
    emit_report(
        &report,
        args.format,
        args.output.as_deref(),
        args.fail_on.into(),
    )
}

fn run_doctor(args: DoctorArgs) -> u8 {
    if !ensure_path_exists(&args.path) {
        return EXIT_ERROR;
    }
    let report = doctor::run_doctor(&args.path);
    print!("{}", report.render());
    if report.is_healthy() {
        EXIT_CLEAN
    } else {
        EXIT_FINDINGS
    }
}

fn run_init(dir: &Path) -> u8 {
    let dest = dir.join(CONFIG_FILE_NAME);
    if dest.exists() {
        eprintln!("wolfgate error: {} already exists", dest.display());
        return EXIT_ERROR;
    }
    if let Err(err) = fs::write(&dest, starter_config()) {
        eprintln!("wolfgate error: failed to write {}: {err}", dest.display());
        return EXIT_ERROR;
    }
    println!("Created {}", dest.display());
    EXIT_CLEAN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Finding, Location};

    #[test]
    fn parses_scan_defaults_and_flags() {
        let default_cli = Cli::try_parse_from(["wolfgate", "scan"]).expect("parse default scan");
        match default_cli.command {
            Command::Scan(args) => {
                assert_eq!(args.path, PathBuf::from("."));
                assert_eq!(args.format, OutputFormat::Terminal);
                assert_eq!(args.fail_on, FailOnSeverity::High);
                assert!(!args.update_db);
            }
            _ => panic!("expected scan command"),
        }

        let custom_cli = Cli::try_parse_from([
            "wolfgate",
            "scan",
            "repo",
            "--format",
            "sarif",
            "--fail-on",
            "critical",
            "--exclude",
            "target/**",
            "--exclude",
            "*.lock",
            "--skip-rule",
            "SEC-001",
            "--skip-rule",
            "DB-003",
            "--category",
            "secret",
            "--category",
            "db",
            "--update-db",
        ])
        .expect("parse custom scan");
        match custom_cli.command {
            Command::Scan(args) => {
                assert_eq!(args.path, PathBuf::from("repo"));
                assert_eq!(args.format, OutputFormat::Sarif);
                assert_eq!(args.fail_on, FailOnSeverity::Critical);
                assert_eq!(args.exclude, vec!["target/**", "*.lock"]);
                assert_eq!(args.skip_rule, vec!["SEC-001", "DB-003"]);
                assert_eq!(args.category, vec!["secret", "db"]);
                assert!(args.update_db);
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn parses_ci_and_baseline_flags() {
        let ci_cli = Cli::try_parse_from([
            "wolfgate",
            "ci",
            "repo",
            "--format",
            "json",
            "--fail-on",
            "critical",
            "--baseline",
            "base.json",
            "--output",
            "out.json",
        ])
        .expect("parse ci flags");
        match ci_cli.command {
            Command::Ci(args) => {
                assert_eq!(args.path, PathBuf::from("repo"));
                assert_eq!(args.format, OutputFormat::Json);
                assert_eq!(args.fail_on, FailOnSeverity::Critical);
                assert_eq!(args.baseline, Some(PathBuf::from("base.json")));
                assert_eq!(args.output, Some(PathBuf::from("out.json")));
            }
            _ => panic!("expected ci command"),
        }

        let baseline_cli = Cli::try_parse_from([
            "wolfgate",
            "baseline",
            "save",
            "repo",
            "--output",
            "base.json",
            "--exclude",
            "target/**",
            "--exclude",
            "*.lock",
        ])
        .expect("parse baseline save flags");
        match baseline_cli.command {
            Command::Baseline {
                command:
                    BaselineCommand::Save {
                        path,
                        output,
                        exclude,
                    },
            } => {
                assert_eq!(path, PathBuf::from("repo"));
                assert_eq!(output, PathBuf::from("base.json"));
                assert_eq!(exclude, vec!["target/**", "*.lock"]);
            }
            _ => panic!("expected baseline save command"),
        }
    }

    #[test]
    fn parses_all_subcommands() {
        assert!(Cli::try_parse_from(["wolfgate", "ci", "."]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "scan", ".", "--format", "github"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "scan", ".", "--diff", "origin/main"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "scan", ".", "--staged"]).is_ok());
        assert!(
            Cli::try_parse_from(["wolfgate", "scan", ".", "--diff", "HEAD", "--staged"]).is_err()
        );
        assert!(Cli::try_parse_from(["wolfgate", "ci", ".", "--format", "markdown"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "db", "update"]).is_ok());
        assert!(Cli::try_parse_from([
            "wolfgate",
            "db",
            "update",
            "--ecosystem",
            "Maven",
            "--ecosystem",
            "NuGet"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "baseline", "save", "."]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "init"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "doctor"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "doctor", "repo"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "rules", "list"]).is_ok());
        assert!(Cli::try_parse_from([
            "wolfgate",
            "probe",
            "https://staging.acme.io",
            "--authorized",
            "--expect-auth"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "unknown"]).is_err());
    }

    #[test]
    fn exit_code_contract_matches_threshold() {
        let finding = Finding {
            id: "DOC-001".to_string(),
            fingerprint: compute_fingerprint("DOC-001", "Dockerfile", "USER root"),
            category: "docker".to_string(),
            severity: Severity::High,
            title: "Container runs as root".to_string(),
            description: "No non-root USER instruction found.".to_string(),
            remediation: "Add a non-root USER before CMD.".to_string(),
            evidence: "USER root".to_string(),
            location: Location {
                file: "Dockerfile".to_string(),
                line: Some(4),
                column: None,
            },
        };
        let report = ScanReport::new(".", vec![finding]);

        let high_code = exit_code_for_report(&report, Severity::High);
        let critical_code = exit_code_for_report(&report, Severity::Critical);
        assert_eq!(high_code, EXIT_FINDINGS);
        assert_eq!(critical_code, EXIT_CLEAN);

        let missing_path = std::env::temp_dir().join("__wolfgate_missing_path__");
        let missing = Cli::try_parse_from([
            "wolfgate",
            "scan",
            missing_path.to_str().expect("utf-8 temp path"),
        ])
        .expect("parse missing path");
        assert_eq!(run(missing), EXIT_ERROR);

        let unauthorized_probe =
            Cli::try_parse_from(["wolfgate", "probe", "https://staging.acme.io"])
                .expect("parse unauthorized probe");
        assert_eq!(run(unauthorized_probe), EXIT_ERROR);
    }
}
