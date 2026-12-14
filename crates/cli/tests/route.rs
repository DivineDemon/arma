//! P13.13: CLI dry-run for offline router scenarios.

use std::{fs, path::PathBuf, process::Command};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/route_sim/scenario.json")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_arma"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn help_lists_route_dry_run() {
    let top = run(&["--help"]);
    assert!(top.status.success());
    assert!(stdout(&top).contains("arma route dry-run"));

    let help = run(&["route", "--help"]);
    assert!(help.status.success(), "{}", stderr(&help));
    let text = stdout(&help);
    assert!(text.contains("dry-run"));
    assert!(text.contains("scenario"));
}

#[test]
fn dry_run_shows_selection_and_quota_pool_changes() {
    let path = fixture();
    let before = fs::read(&path).unwrap();
    let human = run(&["route", "dry-run", path.to_str().unwrap()]);
    assert!(human.status.success(), "{}", stderr(&human));
    let text = stdout(&human);
    assert!(text.contains("Route dry-run: offline-route-sim"));
    assert!(text.contains("selected: free-capable"));
    assert!(text.contains("logical_effort: low"));
    assert!(text.contains("quota-tight"));
    assert!(text.contains("selection_changed=true"));
    assert!(text.contains("free-unavailable") || text.contains("paid-stronger"));
    assert_eq!(fs::read(&path).unwrap(), before);

    let json = run(&["route", "dry-run", "--json", path.to_str().unwrap()]);
    assert!(json.status.success(), "{}", stderr(&json));
    let body = stdout(&json);
    assert!(body.contains("\"scenario_id\": \"offline-route-sim\""));
    assert!(body.contains("\"candidate_id\": \"free-capable\"") || body.contains("free-capable"));
    assert!(body.contains("quota-tight"));
    assert!(body.contains("selection_changed"));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn dry_run_rejects_bad_usage() {
    for args in [
        vec!["route"],
        vec!["route", "dry-run"],
        vec!["route", "dry-run", "--json"],
        vec!["route", "wet-run", fixture().to_str().unwrap()],
    ] {
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}\n{}",
            stderr(&output)
        );
    }

    let missing = run(&["route", "dry-run", "/missing/route-scenario.json"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("could not be read"));
}
