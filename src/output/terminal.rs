//! Terminal report formatter with TTY-aware color output and WolfGate logo banner.

use crate::model::{Finding, ScanReport, Severity};
use owo_colors::OwoColorize;
use std::fmt::Write as _;
use std::io::IsTerminal;

/// Terminal logo banner rendered from `wolfgate-logo.svg`.
pub const WOLFGATE_BANNER: &str = "\
           ▄
          ███▄         ▄▄
         ██ ▀██▄     ▄███
        ██    ████████▀██
       ▄██ ██▄██████████▄
     ▄████▄█████▀▀ ▀▀▀████
    ██████████▀  ▀▄▄▄▄ ▀██
  ▄██████▀▀        ▀▀▀▀  ▀██▄
   ▄█████▀                  ▀▀█▄▄
  ▄█████▀ ▄▄▄                ███▀
  █████████▀   ▄▄█████▄▄▄▄  ▄▄█
 ████████▀  ▄██████████▀▀▀▀▀▀
 ▀ ██████  ████▀ ▄▄ ▀███
   ██████  ███    ▀██ ██▄
   ██████  ███     ██ ████▄
   ██████  ███     ██ ██████▄
   ██████  ███     ██ ████████
   ▀▀▀▀▀▀  ▀▀▀     ▀▀ ▀▀▀▀▀▀▀▀▀";

/// Returns true when stdout is an interactive TTY and `NO_COLOR` is not set.
pub fn stdout_supports_color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// Formats a scan report for terminal output, hiding color and banner when `use_color` is false.
pub fn format_report(report: &ScanReport, use_color: bool) -> String {
    let mut out = String::new();

    if use_color {
        let _ = writeln!(out, "{}", WOLFGATE_BANNER.cyan());
        let _ = writeln!(
            out,
            "   {}   v{}\n",
            "W O L F G A T E".bold(),
            report.version
        );
    } else {
        let (ver, target) = (&report.version, &report.target);
        let _ = writeln!(out, "wolfgate v{ver} — target: {target}");
    }

    if report.findings.is_empty() {
        if use_color {
            let _ = writeln!(out, "{}", "No security findings detected.".green().bold());
        } else {
            let _ = writeln!(out, "No security findings detected.");
        }
        return out;
    }

    for finding in &report.findings {
        write_finding(&mut out, finding, use_color);
    }

    let s = &report.summary;
    let summary_line = format!(
        "Summary: {} total (critical: {}, high: {}, medium: {}, low: {}, info: {})",
        s.total(),
        s.critical,
        s.high,
        s.medium,
        s.low,
        s.info
    );
    if use_color {
        let _ = writeln!(out, "{}", summary_line.bold());
    } else {
        let _ = writeln!(out, "{summary_line}");
    }

    out
}

fn write_finding(out: &mut String, finding: &Finding, use_color: bool) {
    let badge = format_severity(finding.severity, use_color);
    let loc = match (finding.location.line, finding.location.column) {
        (Some(line), Some(col)) => format!("{}:{line}:{col}", finding.location.file),
        (Some(line), None) => format!("{}:{line}", finding.location.file),
        (None, _) => finding.location.file.clone(),
    };

    if use_color {
        let _ = writeln!(
            out,
            "{badge} {} {}",
            finding.id.bold(),
            finding.title.bold()
        );
        let _ = writeln!(out, "  {} {}", "Why:".dimmed(), finding.description);
        let _ = writeln!(out, "  {} {loc}", "Location:".dimmed());
        let _ = writeln!(out, "  {} {}", "Evidence:".dimmed(), finding.evidence);
        let _ = writeln!(out, "  {} {}\n", "Fix:".dimmed(), finding.remediation);
    } else {
        let _ = writeln!(out, "{badge} {} {}", finding.id, finding.title);
        let _ = writeln!(out, "  Why: {}", finding.description);
        let _ = writeln!(out, "  Location: {loc}");
        let _ = writeln!(out, "  Evidence: {}", finding.evidence);
        let _ = writeln!(out, "  Fix: {}\n", finding.remediation);
    }
}

fn format_severity(severity: Severity, use_color: bool) -> String {
    let label = format!("[{}]", severity.as_str().to_ascii_uppercase());
    if !use_color {
        return label;
    }
    match severity {
        Severity::Critical => format!("{}", label.bright_red().bold()),
        Severity::High => format!("{}", label.red().bold()),
        Severity::Medium => format!("{}", label.yellow().bold()),
        Severity::Low => format!("{}", label.bright_green()),
        Severity::Info => format!("{}", label.dimmed()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Location};

    fn sample_report() -> ScanReport {
        ScanReport::new(
            ".",
            vec![Finding {
                id: "SEC-001".to_string(),
                fingerprint: compute_fingerprint("SEC-001", "src/app.rs", "AKIA****LE"),
                category: "secret".to_string(),
                severity: Severity::Critical,
                title: "Hardcoded AWS Access Key ID".to_string(),
                description: "Detected AWS key prefix.".to_string(),
                remediation: "Rotate the key immediately.".to_string(),
                evidence: "AKIA****LE".to_string(),
                location: Location {
                    file: "src/app.rs".to_string(),
                    line: Some(12),
                    column: Some(5),
                },
            }],
        )
    }

    #[test]
    fn plain_output_omits_ansi_and_shows_finding() {
        let rendered = format_report(&sample_report(), false);
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("[CRITICAL] SEC-001 Hardcoded AWS Access Key ID"));
        assert!(rendered.contains("Why: Detected AWS key prefix."));
        assert!(rendered.contains("src/app.rs:12:5"));
        assert!(rendered.contains("Summary: 1 total"));
    }

    #[test]
    fn color_output_includes_wolfgate_banner_and_ansi() {
        let rendered = format_report(&sample_report(), true);
        assert!(rendered.contains('\x1b'));
        assert!(rendered.contains("W O L F G A T E"));
        assert!(rendered.contains("███▄"));
    }
}
