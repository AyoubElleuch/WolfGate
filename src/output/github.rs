//! GitHub Actions workflow command formatter for inline annotations.

use crate::model::{ScanReport, Severity};
use std::fmt::Write as _;

/// Formats a scan report as escaped GitHub Actions workflow commands.
pub fn format_report(report: &ScanReport) -> String {
    let mut out = String::new();
    for finding in &report.findings {
        let level = command_level(finding.severity);
        let mut properties = vec![format!(
            "file={}",
            escape_property(&normalize_path(&finding.location.file))
        )];

        if let Some(line) = finding.location.line {
            properties.push(format!("line={}", line.max(1)));
            if let Some(column) = finding.location.column {
                properties.push(format!("col={}", column.max(1)));
            }
        }

        let title = format!(
            "{} [{}] {}",
            finding.id,
            finding.severity.as_str(),
            finding.title
        );
        properties.push(format!("title={}", escape_property(&title)));

        let message = format!(
            "{} Evidence: {}. Fix: {}",
            finding.description, finding.evidence, finding.remediation
        );
        let _ = writeln!(
            out,
            "::{level} {}::{}",
            properties.join(","),
            escape_data(&message)
        );
    }
    out
}

fn command_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "notice",
    }
}

fn normalize_path(path: &str) -> String {
    let slashes = path.replace('\\', "/");
    slashes.strip_prefix("./").unwrap_or(&slashes).to_string()
}

fn escape_data(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_property(value: &str) -> String {
    escape_data(value).replace(':', "%3A").replace(',', "%2C")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Finding, Location};

    #[test]
    fn formats_escaped_annotations_for_error_warning_and_notice() {
        let mut findings = Vec::new();
        for (id, severity, file, line, column, title, evidence) in [
            (
                "SEC-001",
                Severity::Critical,
                ".\\src\\app.rs",
                Some(12),
                Some(5),
                "Key: leaked, now\nnext",
                "AKIA****LE 100%\nline2",
            ),
            (
                "DOC-002",
                Severity::Medium,
                "Dockerfile",
                Some(1),
                None,
                "Unpinned base image",
                "FROM alpine:latest",
            ),
            (
                "SEC-002",
                Severity::Low,
                "config/app.conf",
                None,
                None,
                "Low confidence match",
                "token=****",
            ),
        ] {
            findings.push(Finding {
                id: id.to_string(),
                fingerprint: compute_fingerprint(id, file, evidence),
                category: "test".to_string(),
                severity,
                title: title.to_string(),
                description: "Description here.".to_string(),
                remediation: "Fix it.".to_string(),
                evidence: evidence.to_string(),
                location: Location {
                    file: file.to_string(),
                    line,
                    column,
                },
            });
        }

        let rendered = format_report(&ScanReport::new(".", findings));
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3);

        assert!(lines[0].starts_with("::error file=src/app.rs,line=12,col=5,title="));
        assert!(lines[0].contains("title=SEC-001 [critical] Key%3A leaked%2C now%0Anext::"));
        assert!(lines[0].contains("AKIA****LE 100%25%0Aline2"));
        assert!(lines[1].starts_with("::warning file=Dockerfile,line=1,title="));
        assert!(lines[1].contains("::Description here. Evidence: FROM alpine:latest. Fix: Fix it."));
        assert!(lines[2].starts_with("::notice file=config/app.conf,title="));
        assert!(!lines[2].contains("line="));

        assert_eq!(format_report(&ScanReport::new(".", Vec::new())), "");
    }
}
