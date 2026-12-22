//! `localshield` — local, reversible PII & secret firewall proxy for coding agents.
//!
//! **Status:** scaffold from P0.2. Subcommands are implemented in work packages
//! P1.5 (`start`, `scan`, `audit`, `doctor`) and P2.1 (`mcp-wrap`), see `HANDOFF.md`.
//! Until then every subcommand exits with a non-zero status and never starts a
//! listener or forwards any traffic.

use std::process::ExitCode;

// Keeps the workspace link to `localshield-core` checked while commands are scaffolded.
use localshield_core as _;

const PLANNED_COMMANDS: [(&str, &str); 5] = [
    ("start", "Start the loopback proxy (127.0.0.1) [P1.5]"),
    ("scan", "Dry-run audit of files or repositories [P1.5]"),
    (
        "audit",
        "Show, verify and export audit receipts [P1.5/P2.4]",
    ),
    ("doctor", "Check client environment configuration [P1.5]"),
    ("mcp-wrap", "Wrap a stdio MCP server [P2.1]"),
];

fn help() -> String {
    let mut out = format!(
        "localshield {}\nLocal, reversible PII & secret firewall proxy for coding agents.\n\n\
         USAGE:\n    localshield <COMMAND>\n\nCOMMANDS (not yet implemented):\n",
        env!("CARGO_PKG_VERSION")
    );
    for (name, about) in PLANNED_COMMANDS {
        out.push_str(&format!("    {name:<10} {about}\n"));
    }
    out.push_str(
        "\nOPTIONS:\n    -h, --help       Print help\n    -V, --version    Print version\n",
    );
    out
}

fn main() -> ExitCode {
    let first = std::env::args().nth(1);
    match first.as_deref() {
        None | Some("-h" | "--help" | "help") => {
            print!("{}", help());
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("localshield {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(cmd) if PLANNED_COMMANDS.iter().any(|(name, _)| *name == cmd) => {
            eprintln!("localshield: `{cmd}` is not implemented yet (see HANDOFF.md §9)");
            ExitCode::from(2)
        }
        Some(_) => {
            eprintln!("localshield: unknown command (try `localshield --help`)");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_lists_all_planned_commands() {
        let h = help();
        for (name, _) in PLANNED_COMMANDS {
            assert!(h.contains(name));
        }
        assert!(h.contains("127.0.0.1"));
        assert!(!h.contains("0.0.0.0"));
    }
}
