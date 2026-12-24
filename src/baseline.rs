//! Baseline persistence and fingerprint diffing.

use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;

/// Current schema version for `.wolfgate-baseline.json` files.
pub const BASELINE_VERSION: u32 = 1;

/// Saved set of known finding fingerprints used to suppress existing issues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub tool: String,
    pub fingerprints: Vec<String>,
}

impl Baseline {
    /// Builds a sorted, deduplicated baseline from a slice of findings.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let unique: BTreeSet<String> = findings.iter().map(|f| f.fingerprint.clone()).collect();
        Self {
            version: BASELINE_VERSION,
            tool: "wolfgate".to_string(),
            fingerprints: unique.into_iter().collect(),
        }
    }

    /// Writes this baseline as pretty-printed JSON to `path`.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|err| format!("failed to serialize baseline: {err}"))?;
        json.push('\n');
        fs::write(path, json)
            .map_err(|err| format!("failed to write baseline {}: {err}", path.display()))
    }

    /// Loads a baseline JSON file from `path`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|err| format!("failed to read baseline {}: {err}", path.display()))?;
        let baseline: Self = serde_json::from_str(&content)
            .map_err(|err| format!("invalid baseline JSON in {}: {err}", path.display()))?;
        if baseline.version != BASELINE_VERSION {
            return Err(format!(
                "unsupported baseline version {} in {} (expected {})",
                baseline.version,
                path.display(),
                BASELINE_VERSION
            ));
        }
        Ok(baseline)
    }

    /// Returns only findings whose fingerprints are not present in this baseline.
    pub fn filter_new(&self, findings: Vec<Finding>) -> Vec<Finding> {
        let known: HashSet<&str> = self.fingerprints.iter().map(String::as_str).collect();
        findings
            .into_iter()
            .filter(|f| !known.contains(f.fingerprint.as_str()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{compute_fingerprint, Location, Severity};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_finding(id: &str, file: &str, snippet: &str) -> Finding {
        Finding {
            id: id.to_string(),
            fingerprint: compute_fingerprint(id, file, snippet),
            category: "api".to_string(),
            severity: Severity::High,
            title: "Test finding".to_string(),
            description: "Test description".to_string(),
            remediation: "Test remediation".to_string(),
            evidence: snippet.to_string(),
            location: Location {
                file: file.to_string(),
                line: Some(1),
                column: None,
            },
        }
    }

    fn temp_baseline_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("wolfgate_{name}_{nanos}.json"))
    }

    #[test]
    fn save_load_and_filter_keeps_only_new_fingerprints() {
        let f1 = make_finding("API-001", "src/a.ts", "http://a.acme.io"); // wolfgate:ignore API-001
        let f2 = make_finding("API-002", "src/b.ts", "origin: \"*\"");
        // wolfgate:ignore DB-001
        let f3 = make_finding("DB-001", "src/c.ts", "postgres://u:****@db.acme.io/app");

        let baseline = Baseline::from_findings(&[f2.clone(), f1.clone(), f1.clone()]);
        assert_eq!(baseline.fingerprints.len(), 2);
        assert!(baseline.fingerprints[0] < baseline.fingerprints[1]);

        let path = temp_baseline_path("baseline_roundtrip");
        baseline.save(&path).expect("save baseline");
        let loaded = Baseline::load(&path).expect("load baseline");
        let _ = fs::remove_file(&path);
        assert_eq!(loaded, baseline);

        let remaining = loaded.filter_new(vec![f1, f2, f3.clone()]);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].fingerprint, f3.fingerprint);
    }

    #[test]
    fn load_rejects_corrupt_json_and_unknown_version() {
        let bad_json = temp_baseline_path("baseline_corrupt");
        fs::write(&bad_json, "{not valid json").expect("write corrupt json");
        assert!(Baseline::load(&bad_json).is_err());
        let _ = fs::remove_file(&bad_json);

        let bad_ver = temp_baseline_path("baseline_bad_ver");
        fs::write(
            &bad_ver,
            r#"{"version": 99, "tool": "wolfgate", "fingerprints": []}"#,
        )
        .expect("write unsupported version");
        assert!(Baseline::load(&bad_ver).is_err());
        let _ = fs::remove_file(&bad_ver);
    }
}
