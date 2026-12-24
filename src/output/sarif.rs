//! SARIF 2.1.0 report formatter for GitHub Security integration.

use crate::model::{Finding, ScanReport, Severity};
use serde::Serialize;
use std::collections::BTreeMap;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_INFO_URI: &str = "https://github.com/AyoubElleuch/WolfGate";

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'a str,
    information_uri: &'static str,
    rules: Vec<SarifRule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule<'a> {
    id: &'a str,
    short_description: SarifText<'a>,
    full_description: SarifText<'a>,
    help: SarifText<'a>,
    default_configuration: SarifRuleConfig,
    properties: SarifRuleProperties<'a>,
}

#[derive(Serialize)]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifRuleProperties<'a> {
    tags: [&'a str; 2],
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
}

#[derive(Serialize)]
struct SarifText<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct SarifOwnedText {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifOwnedText,
    locations: Vec<SarifLocation>,
    partial_fingerprints: SarifFingerprints<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_column: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifFingerprints<'a> {
    primary_location_line_hash: &'a str,
}

/// Formats a scan report as pretty-printed SARIF 2.1.0 JSON.
pub fn format_report(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut rule_map: BTreeMap<&str, &Finding> = BTreeMap::new();
    for finding in &report.findings {
        rule_map.entry(finding.id.as_str()).or_insert(finding);
    }

    let rules = rule_map
        .into_values()
        .map(|f| SarifRule {
            id: f.id.as_str(),
            short_description: SarifText {
                text: f.title.as_str(),
            },
            full_description: SarifText {
                text: f.description.as_str(),
            },
            help: SarifText {
                text: f.remediation.as_str(),
            },
            default_configuration: SarifRuleConfig {
                level: sarif_level(f.severity),
            },
            properties: SarifRuleProperties {
                tags: ["security", f.category.as_str()],
                security_severity: security_severity_score(f.severity),
            },
        })
        .collect();

    let results = report
        .findings
        .iter()
        .map(|f| {
            let region = f.location.line.map(|line| SarifRegion {
                start_line: line.max(1),
                start_column: f.location.column.map(|col| col.max(1)),
            });
            SarifResult {
                rule_id: f.id.as_str(),
                level: sarif_level(f.severity),
                message: SarifOwnedText {
                    text: format!("{}: {} (Evidence: {})", f.title, f.description, f.evidence),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: normalize_uri(&f.location.file),
                        },
                        region,
                    },
                }],
                partial_fingerprints: SarifFingerprints {
                    primary_location_line_hash: f.fingerprint.as_str(),
                },
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "WolfGate",
                    version: report.version.as_str(),
                    information_uri: TOOL_INFO_URI,
                    rules,
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log)
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn security_severity_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

fn normalize_uri(path: &str) -> String {
    let slashes = path.replace('\\', "/");
    slashes.strip_prefix("./").unwrap_or(&slashes).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Location};
    use serde_json::Value;

    #[test]
    fn formats_valid_sarif_2_1_0_with_rules_locations_and_fingerprints() {
        let f1 = Finding {
            id: "SEC-001".to_string(),
            fingerprint: compute_fingerprint("SEC-001", "src/app.ts", "AKIA****LE"),
            category: "secret".to_string(),
            severity: Severity::Critical,
            title: "Hardcoded AWS key".to_string(),
            description: "Detected known AWS key prefix.".to_string(),
            remediation: "Rotate key and load from env.".to_string(),
            evidence: "AKIA****LE".to_string(),
            location: Location {
                file: ".\\src\\app.ts".to_string(),
                line: Some(12),
                column: Some(5),
            },
        };
        let f2 = Finding {
            id: "SEC-001".to_string(),
            fingerprint: compute_fingerprint("SEC-001", "src/other.ts", "AKIA****XY"),
            category: "secret".to_string(),
            severity: Severity::Critical,
            title: "Hardcoded AWS key".to_string(),
            description: "Detected known AWS key prefix.".to_string(),
            remediation: "Rotate key and load from env.".to_string(),
            evidence: "AKIA****XY".to_string(),
            location: Location {
                file: "src/other.ts".to_string(),
                line: None,
                column: None,
            },
        };

        let report = ScanReport::new(".", vec![f1, f2]);
        let rendered = format_report(&report).expect("serialize sarif");
        let json: Value = serde_json::from_str(&rendered).expect("valid json");

        assert_eq!(json["version"], "2.1.0");
        assert_eq!(json["$schema"], SARIF_SCHEMA);
        assert_eq!(json["runs"][0]["tool"]["driver"]["name"], "WolfGate");
        assert_eq!(
            json["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .expect("rules array")
                .len(),
            1
        );
        assert_eq!(
            json["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.0"
        );

        let results = json["runs"][0]["results"]
            .as_array()
            .expect("results array");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "SEC-001");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/app.ts"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startColumn"],
            5
        );
        assert!(results[0]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .is_some_and(|fp| fp.len() == 64));
        assert!(results[1]["locations"][0]["physicalLocation"]
            .get("region")
            .is_none());
    }

    #[test]
    fn formats_empty_report_as_valid_sarif() {
        let report = ScanReport::new(".", Vec::new());
        let rendered = format_report(&report).expect("serialize empty sarif");
        let json: Value = serde_json::from_str(&rendered).expect("valid json");

        assert_eq!(json["version"], "2.1.0");
        assert_eq!(
            json["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .expect("rules array")
                .len(),
            0
        );
        assert_eq!(
            json["runs"][0]["results"]
                .as_array()
                .expect("results array")
                .len(),
            0
        );
    }
}
