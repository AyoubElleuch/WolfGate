//! JSON report formatter.

use crate::model::ScanReport;

/// Formats a scan report as pretty-printed JSON.
pub fn format_report(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_pretty_json() {
        let report = ScanReport::new(".", Vec::new());
        let rendered = format_report(&report).expect("serialize report");
        let parsed: ScanReport = serde_json::from_str(&rendered).expect("parse report");
        assert_eq!(parsed, report);
        assert!(rendered.contains('\n'));
    }
}
