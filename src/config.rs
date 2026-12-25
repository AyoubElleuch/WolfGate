//! Configuration loader for `.wolfgate.toml` and ignore patterns.

use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Default configuration file name at a repository root.
pub const CONFIG_FILE_NAME: &str = ".wolfgate.toml";

/// Project-level WolfGate configuration loaded from `.wolfgate.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub ignore_rules: Vec<String>,
    #[serde(default)]
    pub osv_cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub rules_dir: Option<PathBuf>,
}

impl Config {
    /// Loads `.wolfgate.toml` from `root` (or its parent directory if `root` is a file).
    ///
    /// Returns default settings when no config file exists. Emits a warning to stderr
    /// and falls back to defaults if the file cannot be read or parsed.
    pub fn load(root: &Path) -> Self {
        let base = if root.is_file() {
            root.parent().unwrap_or(Path::new("."))
        } else {
            root
        };
        let path = base.join(CONFIG_FILE_NAME);
        if !path.is_file() {
            return Self::default();
        }

        let raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                eprintln!("wolfgate warning: failed to read {}: {err}", path.display());
                return Self::default();
            }
        };

        match toml::from_str::<Self>(&raw) {
            Ok(mut cfg) => {
                if let Some(dir) = cfg.osv_cache_dir.as_mut() {
                    if dir.is_relative() {
                        *dir = base.join(&*dir);
                    }
                }
                if let Some(dir) = cfg.rules_dir.as_mut() {
                    if dir.is_relative() {
                        *dir = base.join(&*dir);
                    }
                }
                cfg
            }
            Err(err) => {
                eprintln!(
                    "wolfgate warning: failed to parse {}: {err}",
                    path.display()
                );
                Self::default()
            }
        }
    }
}

/// Returns a starter `.wolfgate.toml` template written by `wolfgate init`.
pub fn starter_config() -> &'static str {
    "# WolfGate project configuration\n\
     # Glob patterns excluded from scanning:\n\
     exclude = [\n\
       \"target/**\",\n\
       \"node_modules/**\",\n\
       \"tests/fixtures/**\",\n\
     ]\n\
     \n\
     # Optional rule IDs to skip in scan results:\n\
     # ignore_rules = [\"SEC-001\"]\n\
     \n\
     # Optional local directory containing OSV JSON advisories:\n\
     # osv_cache_dir = \".wolfgate-osv\"\n"
}

/// Returns true if normalized `path` matches any glob pattern in `globs`.
pub fn matches_any_glob(path: &str, globs: &[String]) -> bool {
    let normalized = path.replace('\\', "/");
    globs.iter().any(|pattern| glob_match(pattern, &normalized))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.replace('\\', "/").chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(pattern: &[char], text: &[char]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }

    if pattern.len() >= 2 && pattern[0] == '*' && pattern[1] == '*' {
        let mut next = 2;
        if next < pattern.len() && pattern[next] == '/' {
            next += 1;
        }
        if glob_match_slice(&pattern[next..], text) {
            return true;
        }
        if !text.is_empty() {
            return glob_match_slice(pattern, &text[1..]);
        }
        return false;
    }

    match pattern[0] {
        '*' => {
            if glob_match_slice(&pattern[1..], text) {
                return true;
            }
            if !text.is_empty() && text[0] != '/' {
                return glob_match_slice(pattern, &text[1..]);
            }
            false
        }
        '?' => !text.is_empty() && text[0] != '/' && glob_match_slice(&pattern[1..], &text[1..]),
        ch => !text.is_empty() && text[0] == ch && glob_match_slice(&pattern[1..], &text[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matcher_handles_single_and_double_wildcards() {
        let globs = vec![
            "target/**".to_string(),
            "*.lock".to_string(),
            "tests/fixtures/**".to_string(),
        ];

        assert!(matches_any_glob("target/debug/wolfgate", &globs));
        assert!(matches_any_glob("Cargo.lock", &globs));
        assert!(matches_any_glob("tests/fixtures/vuln/Dockerfile", &globs));
        assert!(!matches_any_glob("src/main.rs", &globs));
    }

    #[test]
    fn loads_valid_config_and_warns_on_invalid_toml() {
        let tmp = std::env::temp_dir().join("wolfgate_test_config");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create temp dir");

        fs::write(tmp.join(CONFIG_FILE_NAME), starter_config()).expect("write starter config");
        let cfg = Config::load(&tmp);
        assert!(cfg.exclude.contains(&"target/**".to_string()));

        fs::write(
            tmp.join(CONFIG_FILE_NAME),
            "ignore_rules = [\"SEC-001\", \"DB-003\"]\n",
        )
        .expect("write ignore rules");
        let filtered = Config::load(&tmp);
        assert_eq!(filtered.ignore_rules, vec!["SEC-001", "DB-003"]);

        fs::write(tmp.join(CONFIG_FILE_NAME), "exclude = [invalid").expect("write broken toml");
        let fallback = Config::load(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        assert!(fallback.exclude.is_empty());
    }
}
