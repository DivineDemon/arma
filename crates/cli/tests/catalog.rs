use std::{fs, path::PathBuf, process::Command};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/catalog-export")
        .join(name)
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
fn help_lists_the_catalog_command() {
    let top = run(&["--help"]);
    assert!(top.status.success());
    assert!(stdout(&top).contains("arma catalog"));
    assert!(stdout(&top).contains("--availability"));
    let catalog = run(&["catalog", "--help"]);
    assert!(catalog.status.success());
    let text = stdout(&catalog);
    assert!(text.contains("pico-USD"));
    assert!(text.contains("unknown price is not shown as zero"));
    assert!(text.contains("model's own"));
    assert!(stderr(&catalog).is_empty());
}

#[test]
fn catalog_export_matches_the_snapshot_fixture() {
    let snapshot = fixture("snapshot.json");
    let before = fs::read(&snapshot).unwrap();
    let human = run(&[
        "catalog",
        "--now",
        "1000000",
        "--stale-after",
        "300000",
        snapshot.to_str().unwrap(),
    ]);
    assert!(human.status.success(), "{}", stderr(&human));
    assert_eq!(
        stdout(&human),
        fs::read_to_string(fixture("human.txt")).unwrap()
    );
    let json = run(&[
        "catalog",
        snapshot.to_str().unwrap(),
        "--json",
        "--stale-after",
        "300000",
        "--now",
        "1000000",
    ]);
    assert!(json.status.success(), "{}", stderr(&json));
    assert_eq!(
        stdout(&json),
        fs::read_to_string(fixture("export.json")).unwrap()
    );
    assert_eq!(fs::read(&snapshot).unwrap(), before);
}

#[test]
fn catalog_filter_does_not_change_the_snapshot_file() {
    let snapshot = fixture("snapshot.json");
    let before = fs::read(&snapshot).unwrap();
    let output = run(&[
        "catalog",
        "--provider",
        "openrouter",
        "--account",
        "00000000-0000-4000-8000-0000000000a1",
        "--model",
        "other-route",
        "--availability",
        "unavailable",
        "--now",
        "1000000",
        "--json",
        snapshot.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("\"model_id\": \"other-route\""));
    assert!(!text.contains("zero-native"));
    assert!(text.contains("\"provider_id\": \"openrouter\""));
    assert!(text.contains("\"pico_usd\": 0"));
    assert!(text.contains("\"status\": \"zero\""));
    assert_eq!(fs::read(&snapshot).unwrap(), before);

    let unknown = run(&[
        "catalog",
        "--availability",
        "unknown",
        "--now",
        "1000000",
        snapshot.to_str().unwrap(),
    ]);
    assert!(unknown.status.success(), "{}", stderr(&unknown));
    let text = stdout(&unknown);
    assert!(text.contains("model unknown-price"));
    assert!(text.contains("input_token: unknown"));
    assert!(!text.contains("pico_usd"));
    assert!(!text.contains("zero-native"));
    assert!(!text.contains("stale-route"));
    assert_eq!(fs::read(&snapshot).unwrap(), before);
}

#[test]
fn catalog_rejects_bad_arguments_and_a_repeated_price() {
    let snapshot = fixture("snapshot.json");
    for args in [
        vec!["catalog"],
        vec!["catalog", "--availability", "listed"],
        vec![
            "catalog",
            "--availability",
            "sometimes",
            snapshot.to_str().unwrap(),
        ],
        vec!["catalog", "--now", "later", snapshot.to_str().unwrap()],
        vec!["catalog", snapshot.to_str().unwrap(), "extra"],
        vec!["catalog", "--stale-after", "0", snapshot.to_str().unwrap()],
        vec![
            "catalog",
            "--account",
            "not-a-uuid",
            snapshot.to_str().unwrap(),
        ],
        vec!["catalog", "--provider", "", snapshot.to_str().unwrap()],
    ] {
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}\n{}",
            stderr(&output)
        );
        assert!(stderr(&output).contains("catalog"));
    }

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("snapshot.json");
    fs::write(
        &path,
        r#"{
          "account_id": "00000000-0000-4000-8000-0000000000a1",
          "provider_id": "openrouter",
          "models": [{
            "route": {
              "provider_id": "openrouter",
              "account_id": "00000000-0000-4000-8000-0000000000a1",
              "model_id": "repeated"
            },
            "prices": [
              {"unit": "input_token", "pico_usd": 0},
              {"unit": "input_token", "pico_usd": 5}
            ]
          }]
        }"#,
    )
    .unwrap();
    let before = fs::read(&path).unwrap();
    let output = run(&["catalog", "--now", "1000000", path.to_str().unwrap()]);
    let error_text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{error_text}");
    assert_eq!(
        error_text.matches("repeats the input_token price").count(),
        1
    );
    assert!(stdout(&output).is_empty());
    assert_eq!(fs::read(&path).unwrap(), before);

    let missing = run(&[
        "catalog",
        "--now",
        "1000000",
        "/missing/catalog-snapshot.json",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("could not be read"));
}
