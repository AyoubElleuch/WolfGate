pub mod baseline;
pub mod cli;
pub mod config;
pub mod db_update;
pub mod doctor;
pub mod history;
pub mod llm;
pub mod model;
pub mod output;
pub mod probe;
pub mod scanners;

/// Returns the WolfGate package version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!crate::version().is_empty());
    }
}
