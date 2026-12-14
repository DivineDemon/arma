//! Offline router dry-run CLI.
//!
//! Reads a scenario JSON (task profile, budget, accounts, candidate pool and
//! optional quota/pool variants) and prints why a model/effort was selected.
//! No live dispatch or network.

use std::{error::Error, ffi::OsString, fmt, fs, io, path::PathBuf, process::ExitCode};

use arma_intelligence::{
    RouteSimError, parse_route_sim_scenario, render_route_sim_human, render_route_sim_json,
    simulate_route,
};

pub const USAGE: &str = "  arma route dry-run [--json] <scenario.json>";

const HELP: &str = "\
Usage:
  arma route dry-run [--json] <scenario.json>

Simulate route selection offline from a scenario file. The file includes a task
profile, budget/quality floor, account availability, a candidate model pool, and
optional variants that change quota or the pool. Output explains the selected
model and effort for the base case and each variant. Pass --json for the full
report. The scenario file is never modified.
";

pub fn run(args: &[OsString]) -> ExitCode {
    match execute(args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            let mut cause = error.source();
            while let Some(inner) = cause {
                eprintln!("  {inner}");
                cause = inner.source();
            }
            ExitCode::from(error.code())
        }
    }
}

fn execute(args: &[OsString]) -> Result<String, CliError> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        return Ok(HELP.to_owned());
    }
    let flags = parse_args(args)?;
    let path = flags.scenario.expect("parse_args requires a scenario path");
    let text = fs::read_to_string(&path).map_err(|source| CliError::Read {
        path: path.clone(),
        source,
    })?;
    let scenario = parse_route_sim_scenario(&text).map_err(CliError::Sim)?;
    let report = simulate_route(&scenario).map_err(CliError::Sim)?;
    if flags.json {
        render_route_sim_json(&report).map_err(CliError::Sim)
    } else {
        Ok(render_route_sim_human(&report))
    }
}

struct Flags {
    json: bool,
    scenario: Option<PathBuf>,
}

fn parse_args(args: &[OsString]) -> Result<Flags, CliError> {
    let mut flags = Flags {
        json: false,
        scenario: None,
    };
    let mut index = 0;
    let mut saw_dry_run = false;
    while index < args.len() {
        let arg = &args[index];
        if !saw_dry_run {
            if arg == "dry-run" {
                saw_dry_run = true;
                index += 1;
                continue;
            }
            return Err(CliError::Usage(
                "route expects subcommand dry-run".to_owned(),
            ));
        }
        if arg == "--json" {
            if flags.json {
                return Err(CliError::Usage(
                    "route dry-run --json was given twice".to_owned(),
                ));
            }
            flags.json = true;
            index += 1;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Err(CliError::ShowHelp);
        }
        let text = arg
            .to_str()
            .ok_or_else(|| CliError::Usage("route dry-run arguments must be UTF-8".to_owned()))?;
        if text.starts_with('-') {
            return Err(CliError::Usage(format!(
                "unknown route dry-run argument {text}"
            )));
        }
        if flags.scenario.is_some() {
            return Err(CliError::Usage(
                "route dry-run expects one scenario path".to_owned(),
            ));
        }
        flags.scenario = Some(PathBuf::from(arg));
        index += 1;
    }
    if !saw_dry_run {
        return Err(CliError::Usage(
            "route expects subcommand dry-run".to_owned(),
        ));
    }
    if flags.scenario.is_none() {
        return Err(CliError::Usage(
            "route dry-run expects a scenario path".to_owned(),
        ));
    }
    Ok(flags)
}

#[derive(Debug)]
enum CliError {
    Usage(String),
    ShowHelp,
    Read { path: PathBuf, source: io::Error },
    Sim(RouteSimError),
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::ShowHelp => 2,
            Self::Sim(RouteSimError::UnsupportedSchema { .. })
            | Self::Sim(RouteSimError::EmptyId)
            | Self::Sim(RouteSimError::EmptyPool)
            | Self::Sim(RouteSimError::BadAccount { .. })
            | Self::Sim(RouteSimError::DuplicateCandidate { .. })
            | Self::Sim(RouteSimError::UnknownCandidate { .. })
            | Self::Sim(RouteSimError::Codec)
            | Self::Sim(RouteSimError::Features(_)) => 2,
            Self::Read { .. } | Self::Sim(_) => 1,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(formatter, "{message}\n{HELP}"),
            Self::ShowHelp => write!(formatter, "{HELP}"),
            Self::Read { path, .. } => write!(
                formatter,
                "route scenario {} could not be read",
                path.display()
            ),
            Self::Sim(error) => write!(formatter, "route dry-run: {error}"),
        }
    }
}

impl Error for CliError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Sim(error) => Some(error),
            Self::Usage(_) | Self::ShowHelp => None,
        }
    }
}
