use clap::Parser;
use std::process::ExitCode;
use wolfgate::cli::{self, Cli};

fn main() -> ExitCode {
    match Cli::try_parse() {
        Ok(parsed) => ExitCode::from(cli::run(parsed)),
        Err(err) => {
            let _ = err.print();
            if err.use_stderr() {
                ExitCode::from(cli::EXIT_ERROR)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}
