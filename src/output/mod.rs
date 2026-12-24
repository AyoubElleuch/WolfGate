//! Report formatters for terminal, JSON, and SARIF output.

pub mod json;
pub mod sarif;
pub mod terminal;

use crate::cli::OutputFormat;
use crate::model::ScanReport;

/// Renders a scan report in the requested output format.
pub fn render_report(
    report: &ScanReport,
    format: OutputFormat,
    use_color: bool,
) -> Result<String, String> {
    match format {
        OutputFormat::Terminal => Ok(terminal::format_report(report, use_color)),
        OutputFormat::Json => {
            json::format_report(report).map_err(|err| format!("failed to format JSON: {err}"))
        }
        OutputFormat::Sarif => {
            sarif::format_report(report).map_err(|err| format!("failed to format SARIF: {err}"))
        }
    }
}
