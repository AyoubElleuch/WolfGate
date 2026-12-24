//! Core finding, severity, location, and report data models.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};

/// Severity level for a security finding, ordered from lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the lowercase string label for this severity.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source location where a finding was detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

/// Unified security finding emitted by every scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub fingerprint: String,
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub remediation: String,
    pub evidence: String,
    pub location: Location,
}

/// Counts of findings grouped by severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub info: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
}

impl SeverityCounts {
    /// Returns the total number of findings across all severities.
    pub fn total(&self) -> usize {
        self.info + self.low + self.medium + self.high + self.critical
    }
}

/// Full scan report serialized to terminal, JSON, or SARIF outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub summary: SeverityCounts,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    /// Builds a scan report from a target path and list of findings.
    pub fn new(target: impl Into<String>, findings: Vec<Finding>) -> Self {
        let mut summary = SeverityCounts::default();
        for finding in &findings {
            match finding.severity {
                Severity::Info => summary.info += 1,
                Severity::Low => summary.low += 1,
                Severity::Medium => summary.medium += 1,
                Severity::High => summary.high += 1,
                Severity::Critical => summary.critical += 1,
            }
        }

        Self {
            tool: "wolfgate".to_string(),
            version: crate::version().to_string(),
            target: target.into(),
            summary,
            findings,
        }
    }

    /// Returns true if any finding meets or exceeds `threshold`.
    pub fn has_findings_at_or_above(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}

/// Computes a deterministic SHA-256 hex fingerprint for baseline diffing.
///
/// The snippet is whitespace-normalized so minor indentation changes do not
/// churn baseline fingerprints.
pub fn compute_fingerprint(id: &str, file: &str, snippet: &str) -> String {
    let normalized_file = file.replace('\\', "/");
    let normalized_snippet: String = snippet.split_whitespace().collect::<Vec<_>>().join(" ");

    let mut hasher = Sha256::new();
    hasher.update(id.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_file.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_snippet.as_bytes());

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Masks a secret value so raw credentials are never printed or serialized.
///
/// Values of 12 or more characters keep the first 4 and last 2 characters
/// (e.g. `AKIA****XY`). Shorter values are replaced completely with `****`.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < 12 {
        return "****".to_string();
    }

    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{prefix}****{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secret_masks_long_and_short_values() {
        assert_eq!(redact_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA****LE"); // wolfgate:ignore SEC-001
        assert_eq!(redact_secret("short"), "****");
        assert_eq!(redact_secret("hunter2"), "****");
        assert_eq!(redact_secret("12345678901"), "****");
        assert_eq!(redact_secret("123456789012"), "1234****12");
        assert_eq!(redact_secret("αβγδεζηθικλμ"), "αβγδ****λμ");
    }

    #[test]
    fn fingerprint_is_deterministic_and_normalizes_whitespace() {
        let a = compute_fingerprint("SEC-001", "src\\app.rs", "let  key =  \"val\";");
        let b = compute_fingerprint("SEC-001", "src/app.rs", "let key = \"val\";");
        let c = compute_fingerprint("SEC-002", "src/app.rs", "let key = \"val\";");

        assert_eq!(a.len(), 64);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn severity_ordering_and_threshold_check() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);

        let finding = Finding {
            id: "SEC-001".to_string(),
            fingerprint: compute_fingerprint("SEC-001", "app.env", "AWS_KEY=AKIA****XY"),
            category: "secret".to_string(),
            severity: Severity::High,
            title: "Hardcoded AWS key".to_string(),
            description: "Detected known AWS key prefix.".to_string(),
            remediation: "Rotate key and load from environment.".to_string(),
            evidence: redact_secret("AKIAIOSFODNN7EXAMPLE"), // wolfgate:ignore SEC-001
            location: Location {
                file: "app.env".to_string(),
                line: Some(3),
                column: Some(9),
            },
        };

        let report = ScanReport::new(".", vec![finding]);
        assert_eq!(report.summary.high, 1);
        assert_eq!(report.summary.total(), 1);
        assert!(report.has_findings_at_or_above(Severity::High));
        assert!(!report.has_findings_at_or_above(Severity::Critical));
    }

    #[test]
    fn scan_report_serializes_to_valid_json() {
        let report = ScanReport::new(
            ".",
            vec![Finding {
                id: "DOC-001".to_string(),
                fingerprint: compute_fingerprint("DOC-001", "Dockerfile", "FROM alpine:latest"),
                category: "docker".to_string(),
                severity: Severity::Medium,
                title: "Unpinned base image".to_string(),
                description: "Base image uses :latest tag.".to_string(),
                remediation: "Pin an explicit version or digest.".to_string(),
                evidence: "FROM alpine:latest".to_string(),
                location: Location {
                    file: "Dockerfile".to_string(),
                    line: Some(1),
                    column: None,
                },
            }],
        );

        let json = serde_json::to_string(&report).expect("report should serialize");
        let parsed: ScanReport = serde_json::from_str(&json).expect("report should deserialize");
        assert_eq!(parsed, report);
        assert!(json.contains("\"severity\":\"medium\""));
    }
}
