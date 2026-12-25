//! Custom external YAML rule loader and WASM plugin manifest validator.

use crate::config::matches_any_glob;
use crate::model::{compute_fingerprint, redact_secret, Finding, Location, Severity};
use crate::scanners::Scanner;
use regex::Regex;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

const WASM_MAGIC: &[u8; 8] = b"\0asm\x01\0\0\0";

#[derive(Debug, Deserialize)]
struct RawCustomRule {
    id: String,
    #[serde(default = "default_category")]
    category: String,
    severity: Severity,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    remediation: String,
    pattern: String,
    #[serde(default)]
    file_globs: Vec<String>,
    #[serde(default)]
    redact: bool,
}

fn default_category() -> String {
    "custom".to_string()
}

struct CompiledCustomRule {
    id: String,
    category: String,
    severity: Severity,
    title: String,
    description: String,
    remediation: String,
    regex: Regex,
    file_globs: Vec<String>,
    redact: bool,
}

/// Scans files against user-supplied YAML regex rules loaded from disk.
pub struct CustomRuleScanner {
    rules: Vec<CompiledCustomRule>,
}

impl CustomRuleScanner {
    /// Loads all `*.yml` / `*.yaml` rule files from `dir`.
    ///
    /// Invalid YAML files or invalid regex patterns emit a warning to stderr and are skipped.
    /// Any `.wasm` file is validated for the WASM binary header; sandboxed execution is not
    /// enabled in the default build without a WASM runtime feature.
    pub fn from_dir(dir: &Path) -> Self {
        let mut rules = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else {
            eprintln!(
                "wolfgate warning: cannot read custom rules dir {}",
                dir.display()
            );
            return Self { rules };
        };

        let mut paths: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect();
        paths.sort();

        for path in paths {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            match ext.as_str() {
                "yml" | "yaml" => load_yaml_rules(&path, &mut rules),
                "wasm" => inspect_wasm_plugin(&path),
                _ => {}
            }
        }

        Self { rules }
    }

    /// Returns true if at least one custom YAML rule was loaded.
    pub fn has_rules(&self) -> bool {
        !self.rules.is_empty()
    }

    /// Scans `content` while forcing `redact_secret` once on every matched value,
    /// regardless of each rule's `redact` flag.
    pub fn scan_file_redacted(&self, path: &Path, content: &str) -> Vec<Finding> {
        self.scan_file_inner(path, content, true)
    }

    fn scan_file_inner(&self, path: &Path, content: &str, force_redact: bool) -> Vec<Finding> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let file_str = path.to_string_lossy().replace('\\', "/");
        let mut findings = Vec::new();

        for rule in &self.rules {
            if !rule.file_globs.is_empty() && !matches_any_glob(&file_str, &rule.file_globs) {
                continue;
            }
            for (idx, line) in content.lines().enumerate() {
                if let Some(m) = rule.regex.find(line) {
                    let raw_match = m.as_str().trim();
                    let evidence = if force_redact || rule.redact {
                        redact_secret(raw_match)
                    } else {
                        raw_match.to_string()
                    };
                    findings.push(Finding {
                        id: rule.id.clone(),
                        fingerprint: compute_fingerprint(&rule.id, &file_str, &evidence),
                        category: rule.category.clone(),
                        severity: rule.severity,
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        remediation: rule.remediation.clone(),
                        evidence,
                        location: Location {
                            file: file_str.clone(),
                            line: Some(idx + 1),
                            column: Some(line[..m.start()].chars().count() + 1),
                        },
                    });
                }
            }
        }

        findings
    }
}

fn load_yaml_rules(path: &Path, out: &mut Vec<CompiledCustomRule>) {
    let raw = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("wolfgate warning: failed to read {}: {err}", path.display());
            return;
        }
    };

    let value: serde_yaml::Value = match serde_yaml::from_str(&raw) {
        Ok(val) => val,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse custom rules in {}: {err}",
                path.display()
            );
            return;
        }
    };

    let parsed: Result<Vec<RawCustomRule>, serde_yaml::Error> = if value.is_sequence() {
        serde_yaml::from_value(value)
    } else {
        serde_yaml::from_value::<RawCustomRule>(value).map(|single| vec![single])
    };
    let parsed = match parsed {
        Ok(list) => list,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to parse custom rules in {}: {err}",
                path.display()
            );
            return;
        }
    };

    for rule in parsed {
        if rule.id.trim().is_empty() || rule.pattern.is_empty() {
            eprintln!(
                "wolfgate warning: skipping custom rule in {} with empty id or pattern",
                path.display()
            );
            continue;
        }
        let regex = match Regex::new(&rule.pattern) {
            Ok(re) => re,
            Err(err) => {
                eprintln!(
                    "wolfgate warning: invalid regex for rule {} in {}: {err}",
                    rule.id,
                    path.display()
                );
                continue;
            }
        };
        let redact = rule.redact || rule.category.eq_ignore_ascii_case("secret");
        out.push(CompiledCustomRule {
            id: rule.id,
            category: rule.category,
            severity: rule.severity,
            title: rule.title,
            description: rule.description,
            remediation: rule.remediation,
            regex,
            file_globs: rule.file_globs,
            redact,
        });
    }
}

fn inspect_wasm_plugin(path: &Path) {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "wolfgate warning: failed to read WASM plugin {}: {err}",
                path.display()
            );
            return;
        }
    };
    let mut header = [0u8; 8];
    if file.read_exact(&mut header).is_err() || &header != WASM_MAGIC {
        eprintln!(
            "wolfgate warning: {} is not a valid WASM v1 binary (skipping)",
            path.display()
        );
        return;
    }
    eprintln!(
        "wolfgate warning: WASM plugin {} header-checked, but sandboxed WASM execution is not enabled in this build",
        path.display()
    );
}

impl Scanner for CustomRuleScanner {
    fn name(&self) -> &'static str {
        "custom"
    }

    fn scan_file(&self, path: &Path, content: &str) -> Vec<Finding> {
        self.scan_file_inner(path, content, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_rules_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wolfgate_custom_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp rules dir");
        dir
    }

    #[test]
    fn loads_yaml_rules_applies_globs_and_redacts_secrets() {
        let dir = temp_rules_dir("yaml");
        let yaml = r#"
- id: CUST-001
  category: secret
  severity: critical
  title: Internal token detected
  description: Found internal service token.
  remediation: Move token to env.
  pattern: "ITOK_[A-Z0-9]{12}"
  file_globs:
    - "src/**"
- id: CUST-002
  category: custom
  severity: medium
  title: Disallowed TODO marker
  pattern: "SECURITY_HACK"
"#;
        fs::write(dir.join("team.yml"), yaml).expect("write team rules");
        fs::write(dir.join("broken.yml"), "id: [unclosed").expect("write broken yaml");
        fs::write(
            dir.join("bad_regex.yml"),
            "id: BAD-1\nseverity: low\ntitle: bad\npattern: \"(unclosed\"",
        )
        .expect("write bad regex");
        fs::write(dir.join("plugin.wasm"), WASM_MAGIC).expect("write wasm header");

        let scanner = CustomRuleScanner::from_dir(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert!(scanner.has_rules());
        let token = format!("{}_{}", "ITOK", "ABCD1234EFGH");
        let src_findings = scanner.scan_file(
            Path::new("src/app.rs"),
            &format!("let t = \"{token}\";\n// SECURITY_HACK\n"),
        );
        assert_eq!(src_findings.len(), 2);
        assert_eq!(src_findings[0].id, "CUST-001");
        assert!(!src_findings[0].evidence.contains(&token));
        assert!(src_findings[0].evidence.contains("****"));
        assert_eq!(src_findings[1].id, "CUST-002");

        let docs_findings = scanner.scan_file(Path::new("docs/notes.md"), &token);
        assert!(docs_findings.is_empty());
    }
}
