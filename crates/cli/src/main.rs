//! Command-line entry point, output formatting, and local service client.

use std::{env, path::Path, process::ExitCode};

use arma_store::{backup_state, dry_run_migrations, restore_state, verify_backup};

mod audit;
mod catalog;
mod context;
mod project_export;
mod route;
mod team;

fn usage() -> String {
    format!(
        "\
Usage:
  arma backup <state-dir> <backup-dir>
  arma verify <backup-dir>
  arma restore <backup-dir> <new-state-dir>
  arma migrate --dry-run <state-dir>
  arma context inspect <report.json>
  {audit}
  {project}
  {route}
  {team}
  {line}",
        project = project_export::USAGE,
        audit = audit::USAGE,
        route = route::USAGE,
        team = team::USAGE,
        line = catalog::USAGE_LINE
    )
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args
        .first()
        .is_some_and(|command| command == arma_runtime::sandbox::INTERNAL_LINUX_HELPER_ARG)
    {
        return arma_runtime::sandbox::run_linux_helper();
    }
    if args.first().is_some_and(|command| command == "catalog") {
        return catalog::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "context") {
        return context::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "audit") {
        return audit::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "project") {
        return project_export::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "route") {
        return route::run(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "team") {
        return team::run(&args[1..]);
    }
    let usage = usage();
    let result = match args.as_slice() {
        [] => {
            println!("arma {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command] if command == "--help" || command == "-h" => {
            println!("{usage}");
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
            eprintln!("{usage}");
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
