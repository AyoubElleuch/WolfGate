//! Report formatters for terminal, JSON, SARIF, GitHub annotations, and Markdown output.

pub mod github;
pub mod json;
pub mod markdown;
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
        OutputFormat::Github => Ok(github::format_report(report)),
        OutputFormat::Markdown => Ok(markdown::format_report(report)),
    }
}
