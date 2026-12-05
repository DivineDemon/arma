//! Read-only catalog export for the developer CLI.
//!
//! The command reads one snapshot file and writes a view to stdout. It does
//! not modify that file, open a network connection, or send inference.

use std::{
    error::Error,
    ffi::{OsStr, OsString},
    fmt, fs, io,
    path::PathBuf,
    process::ExitCode,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_intelligence::{
    AvailabilityFilter, CatalogExportError, CatalogExportFilter, CatalogExportRequest,
    default_catalog_stale_after_ms, export_catalog_snapshot, parse_catalog_snapshot,
};

pub(crate) const USAGE_LINE: &str = "\
arma catalog [--json] [--provider <id>] [--account <uuid>] [--model <id>] \
[--availability listed|unavailable|unknown] [--now <unix-ms>] [--stale-after <ms>] <snapshot>";

const HELP: &str = "\
Usage:
  arma catalog [--json] [--provider <id>] [--account <uuid>] [--model <id>] [--availability listed|unavailable|unknown] [--now <unix-ms>] [--stale-after <ms>] <snapshot>

Export one catalog snapshot as text, or as JSON with --json. Each price is an exact pico-USD amount with its unit. An unknown price is not shown as zero. A missing or future observation time stays unknown, and a stale observation stays stale. Reasoning names are the model's own. Filters do not change the snapshot file.
";

pub(crate) fn run(args: &[OsString]) -> ExitCode {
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
    let path = flags.snapshot.expect("parse_args requires a snapshot path");
    let text = fs::read_to_string(&path).map_err(|source| CliError::Read {
        path: path.clone(),
        source,
    })?;
    let snapshot = parse_catalog_snapshot(&text).map_err(CliError::Export)?;
    let request = CatalogExportRequest {
        now_unix_ms: flags.now.map_or_else(system_now_ms, Ok)?,
        stale_after_ms: flags
            .stale_after
            .unwrap_or_else(default_catalog_stale_after_ms),
        filter: CatalogExportFilter {
            provider_id: flags.provider,
            account_id: flags.account,
            model_id: flags.model,
            availability: flags.availability,
        },
    };
    let export = export_catalog_snapshot(&snapshot, &request).map_err(CliError::Export)?;
    let rendered = if flags.json {
        export.to_json()
    } else {
        export.to_human()
    };
    Ok(rendered)
}

struct Flags {
    json: bool,
    provider: Option<String>,
    account: Option<String>,
    model: Option<String>,
    availability: Option<AvailabilityFilter>,
    now: Option<i64>,
    stale_after: Option<u64>,
    snapshot: Option<PathBuf>,
}

fn parse_args(args: &[OsString]) -> Result<Flags, CliError> {
    let mut flags = Flags {
        json: false,
        provider: None,
        account: None,
        model: None,
        availability: None,
        now: None,
        stale_after: None,
        snapshot: None,
    };
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--json" {
            reject_duplicate(flags.json, "--json")?;
            flags.json = true;
            index += 1;
            continue;
        }
        if let Some(name) = value_flag(arg) {
            let Some(raw) = args.get(index + 1) else {
                return Err(CliError::Usage(format!("catalog {name} needs a value")));
            };
            if value_flag(raw).is_some() || raw == "--json" || raw == "--help" || raw == "-h" {
                return Err(CliError::Usage(format!("catalog {name} needs a value")));
            }
            let text = arg_text(raw)?;
            match name {
                "--provider" => {
                    set_once(&mut flags.provider, text.to_owned(), "--provider")?;
                }
                "--account" => {
                    set_once(&mut flags.account, text.to_owned(), "--account")?;
                }
                "--model" => {
                    set_once(&mut flags.model, text.to_owned(), "--model")?;
                }
                "--availability" => {
                    let availability = AvailabilityFilter::from_str(text)
                        .map_err(|error| CliError::Usage(error.to_string()))?;
                    set_once(&mut flags.availability, availability, "--availability")?;
                }
                "--now" => {
                    let now = text.parse::<i64>().map_err(|_| {
                        CliError::Usage(
                            "catalog --now must be a Unix millisecond timestamp".to_owned(),
                        )
                    })?;
                    set_once(&mut flags.now, now, "--now")?;
                }
                "--stale-after" => {
                    let window = text.parse::<u64>().map_err(|_| {
                        CliError::Usage(
                            "catalog --stale-after must be a positive number of milliseconds"
                                .to_owned(),
                        )
                    })?;
                    set_once(&mut flags.stale_after, window, "--stale-after")?;
                }
                _ => return Err(CliError::Usage(format!("unknown catalog flag {name}"))),
            }
            index += 2;
            continue;
        }
        if arg_text(arg).is_ok_and(|text| text.starts_with('-')) {
            return Err(CliError::Usage(format!(
                "unknown catalog argument {}",
                arg.to_string_lossy()
            )));
        }
        if flags.snapshot.is_some() {
            return Err(CliError::Usage(
                "catalog expects one snapshot path".to_owned(),
            ));
        }
        flags.snapshot = Some(PathBuf::from(arg));
        index += 1;
    }
    if flags.snapshot.is_none() {
        return Err(CliError::Usage(
            "catalog expects a snapshot path".to_owned(),
        ));
    }
    Ok(flags)
}

fn value_flag(arg: &OsStr) -> Option<&'static str> {
    let text = arg.to_str()?;
    Some(match text {
        "--provider" => "--provider",
        "--account" => "--account",
        "--model" => "--model",
        "--availability" => "--availability",
        "--now" => "--now",
        "--stale-after" => "--stale-after",
        _ => return None,
    })
}

fn reject_duplicate(already: bool, flag: &str) -> Result<(), CliError> {
    if already {
        return Err(CliError::Usage(format!("catalog {flag} was given twice")));
    }
    Ok(())
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Usage(format!("catalog {flag} was given twice")));
    }
    *slot = Some(value);
    Ok(())
}

fn arg_text(value: &OsStr) -> Result<&str, CliError> {
    value
        .to_str()
        .ok_or_else(|| CliError::Usage("catalog arguments must be UTF-8".to_owned()))
}

fn system_now_ms() -> Result<i64, CliError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CliError::Clock)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| CliError::Clock)
}

#[derive(Debug)]
enum CliError {
    Usage(String),
    Read { path: PathBuf, source: io::Error },
    Export(CatalogExportError),
    Clock,
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Export(
                CatalogExportError::StaleWindow
                | CatalogExportError::EmptyFilter { .. }
                | CatalogExportError::Account
                | CatalogExportError::Availability,
            ) => 2,
            Self::Read { .. } | Self::Export(_) | Self::Clock => 1,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(formatter, "{message}\n{HELP}"),
            Self::Read { path, .. } => write!(
                formatter,
                "catalog snapshot {} could not be read",
                path.display()
            ),
            Self::Export(error) => write!(formatter, "{error}"),
            Self::Clock => write!(
                formatter,
                "catalog export needs a UTC timestamp; pass --now with Unix milliseconds"
            ),
        }
    }
}

impl Error for CliError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Export(error) => error.source(),
            Self::Usage(_) | Self::Clock => None,
        }
    }
}
