//! `localshield` — local, reversible PII & secret firewall proxy for coding agents.

use std::process::ExitCode;

fn main() -> ExitCode {
    localshield_cli::run(std::env::args_os())
}
