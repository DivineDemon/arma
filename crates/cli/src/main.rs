//! Command-line entry point, output formatting, and local service client.

use std::{env, path::Path, process::ExitCode};

use arma_store::{backup_state, dry_run_migrations, restore_state, verify_backup};

const USAGE: &str = "Usage:
  harness backup <state-dir> <backup-dir>
  harness verify <backup-dir>
  harness restore <backup-dir> <new-state-dir>
  harness migrate --dry-run <state-dir>";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => {
            println!("harness {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command] if command == "--help" || command == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [command, source, destination] if command == "backup" => {
            backup_state(Path::new(source), Path::new(destination))
                .map(|()| "Backup created".into())
        }
        [command, source] if command == "verify" => {
            verify_backup(Path::new(source)).map(|()| "Backup verified".into())
        }
        [command, source, destination] if command == "restore" => {
            restore_state(Path::new(source), Path::new(destination))
                .map(|()| "Backup restored".into())
        }
        [command, flag, source] if command == "migrate" && flag == "--dry-run" => {
            dry_run_migrations(Path::new(source))
                .map(|(from, to)| format!("Migration dry run passed (schema {from} to {to})"))
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            let mut cause = std::error::Error::source(&error);
            while let Some(error) = cause {
                eprintln!("  {error}");
                cause = error.source();
            }
            ExitCode::FAILURE
        }
    }
}
