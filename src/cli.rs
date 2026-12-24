//! Command-line interface definitions and exit code handling.

use clap::{Args, Parser, Subcommand, ValueEnum};
use crate::model::{ScanReport, Severity};
use std::path::{Path, PathBuf};

/// Exit code when no findings meet or exceed `--fail-on`.
pub const EXIT_CLEAN: u8 = 0;

/// Exit code when at least one finding meets or exceeds `--fail-on`.
pub const EXIT_FINDINGS: u8 = 1;

/// Exit code for runtime, config, or invalid CLI argument errors.
pub const EXIT_ERROR: u8 = 2;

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

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Refresh the local OSV advisory cache before scanning.
    #[arg(long)]
    pub update_db: bool,
}

#[derive(Debug, Args)]
pub struct CiArgs {
    /// Repository path containing `.github/workflows`.
    #[arg(default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Download and verify local OSV and optional community advisories.
    Update {
        /// Optional custom advisory feed URL.
        #[arg(long)]
        feed: Option<String>,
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

/// Dispatches a parsed CLI command and returns the process exit code (`0`, `1`, or `2`).
pub fn run(cli: Cli) -> u8 {
    match cli.command {
        Command::Scan(args) => {
            if !ensure_path_exists(&args.path) {
                return EXIT_ERROR;
            }
            let report = ScanReport::new(args.path.display().to_string(), Vec::new());
            exit_code_for_report(&report, args.fail_on.into())
        }
        Command::Ci(args) => {
            if !ensure_path_exists(&args.path) {
                return EXIT_ERROR;
            }
            let report = ScanReport::new(args.path.display().to_string(), Vec::new());
            exit_code_for_report(&report, Severity::High)
        }
        Command::Db {
            command: DbCommand::Update { .. },
        } => EXIT_CLEAN,
        Command::Baseline {
            command: BaselineCommand::Save { path, .. },
        } => {
            if !ensure_path_exists(&path) {
                return EXIT_ERROR;
            }
            EXIT_CLEAN
        }
        Command::Init => EXIT_CLEAN,
        Command::Rules {
            command: RulesCommand::List,
        } => EXIT_CLEAN,
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{compute_fingerprint, Finding, Location};
    use super::*;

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
            "--update-db",
        ])
        .expect("parse custom scan");
        match custom_cli.command {
            Command::Scan(args) => {
                assert_eq!(args.path, PathBuf::from("repo"));
                assert_eq!(args.format, OutputFormat::Sarif);
                assert_eq!(args.fail_on, FailOnSeverity::Critical);
                assert_eq!(args.exclude, vec!["target/**", "*.lock"]);
                assert!(args.update_db);
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn parses_all_subcommands() {
        assert!(Cli::try_parse_from(["wolfgate", "ci", "."]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "db", "update"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "baseline", "save", "."]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "init"]).is_ok());
        assert!(Cli::try_parse_from(["wolfgate", "rules", "list"]).is_ok());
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

        let missing = Cli::try_parse_from(["wolfgate", "scan", "__definitely_missing_path__"])
            .expect("parse missing path");
        assert_eq!(run(missing), EXIT_ERROR);
    }
}
