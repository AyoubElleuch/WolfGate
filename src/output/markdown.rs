//! Markdown summary formatter for pull requests and step summaries.

use crate::model::{Finding, ScanReport, Severity};
use std::fmt::Write as _;

/// Formats a scan report as a Markdown summary with a findings table.
pub fn format_report(report: &ScanReport) -> String {
    let mut out = String::new();
    let summary = &report.summary;
    let _ = writeln!(out, "## WolfGate Scan Summary\n");
    let _ = writeln!(out, "**Target:** {}\n", escape_cell(&report.target));
    let _ = writeln!(
        out,
        "**Findings:** {} (critical: {}, high: {}, medium: {}, low: {}, info: {})\n",
        summary.total(),
        summary.critical,
        summary.high,
        summary.medium,
        summary.low,
        summary.info
    );

    if report.findings.is_empty() {
        let _ = writeln!(out, "No security findings detected.");
        return out;
    }

    let _ = writeln!(out, "| Severity | Rule | Location | Title | Evidence |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            severity_label(finding.severity),
            escape_cell(&finding.id),
            escape_cell(&format_location(finding)),
            escape_cell(&finding.title),
            escape_cell(&finding.evidence)
        );
    }
    out
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn format_location(finding: &Finding) -> String {
    let file = finding.location.file.replace('\\', "/");
    let file = file.strip_prefix("./").unwrap_or(&file);
    match (finding.location.line, finding.location.column) {
        (Some(line), Some(column)) => format!("{file}:{line}:{column}"),
        (Some(line), None) => format!("{file}:{line}"),
        (None, _) => file.to_string(),
    }
}

fn escape_cell(value: &str) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .replace('\\', "\\\\")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;")
        .replace('`', "\\`")
        .replace('*', "\\*")
        .replace('_', "\\_")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('@', "&#64;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Location};

    #[test]
    fn formats_markdown_summary_table_and_escapes_cells() {
        let finding = Finding {
            id: "API-001".to_string(),
            fingerprint: compute_fingerprint("API-001", "src/client.ts", "https://a.test"),
            category: "api".to_string(),
            severity: Severity::High,
            title: "Plain HTTP: endpoint | check".to_string(),
            description: "Description.".to_string(),
            remediation: "Use HTTPS.".to_string(),
            evidence: "<script>x</script>\n| piped |".to_string(),
            location: Location {
                file: ".\\src\\client.ts".to_string(),
                line: Some(7),
                column: Some(3),
            },
        };
        let report = ScanReport::new(".", vec![finding]);
        let rendered = format_report(&report);

        assert!(rendered.contains("## WolfGate Scan Summary"));
        assert!(rendered.contains("**Findings:** 1 (critical: 0, high: 1,"));
        assert!(rendered.contains("| Severity | Rule | Location | Title | Evidence |"));
        assert!(rendered.contains(
            "| High | API-001 | src/client.ts:7:3 | Plain HTTP: endpoint &#124; check | &lt;script&gt;x&lt;/script&gt; &#124; piped &#124; |"
        ));
        assert!(!rendered.contains("<script>"));
        assert_eq!(
            escape_cell("`code` *x* [a](b) @team"),
            "\\`code\\` \\*x\\* \\[a\\](b) &#64;team"
        );
        assert_eq!(escape_cell("a_b\\c"), "a\\_b\\\\c");

        let empty = format_report(&ScanReport::new(".", Vec::new()));
        assert!(empty.contains("No security findings detected."));
        assert!(!empty.contains("| Severity |"));
    }
}
