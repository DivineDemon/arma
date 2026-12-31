//! P11.10: verification-skill discovery, generation, isolated evaluation, promotion.

use std::fs;
use std::path::{Path, PathBuf};

use arma_intelligence::{
    EvaluationReport, EvaluationStatus, SkillRoots, VerificationFeature, VerificationHelper,
    VerificationInterview, VerificationSurface, discover_skills, discover_verification_skills,
    evaluate_verification_skill, feature_map_sections_present, generate_evaluate_and_maybe_promote,
    generate_verification_skill, promote_verification_skill, verification_skill_complete,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pstack/verify")
        .canonicalize()
        .unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn notes_bin() -> PathBuf {
    fixtures().join("app/bin/notes")
}

fn helper_body(name: &str) -> String {
    let raw = read(&fixtures().join("helpers").join(name));
    let body = raw
        .trim_start_matches("#!/usr/bin/env bash")
        .trim_start_matches("#!/usr/bin/env sh")
        .trim_start();
    format!("#!/usr/bin/env bash\nNOTES_LIB=\"${{0%/*}}/notes\"\nexport NOTES_LIB\n{body}")
}

fn interview() -> VerificationInterview {
    VerificationInterview {
        app_name: "Notes".into(),
        skill_slug: "notes".into(),
        surface: VerificationSurface::Cli,
        description: "Drive the Notes CLI the way a user does and prove create/show behavior."
            .into(),
        launch_command: "scripts/launch".into(),
        ready_signal: "ready.txt contains notes-fixture 1.0.0".into(),
        teardown_command: "scripts/cleanup".into(),
        doctor_command: "scripts/doctor".into(),
        doctor_ok_signal: "ok data_dir=… version=1.0.0".into(),
        drive_harness: "notes".into(),
        evidence_dir: "$VERIFY_EVIDENCE_DIR".into(),
        evidence_standards: vec![
            "Exercise the real CLI create/show path.".into(),
            "Capture create stdout and a second show of stored values.".into(),
            "proof.txt must include feature id and PASS.".into(),
        ],
        cleanup_command: "scripts/cleanup".into(),
        isolate_note: "Use VERIFY_DATA_DIR under the isolation root; never share the user session."
            .into(),
        features: vec![
            VerificationFeature {
                id: "create-note".into(),
                title: "Create a note".into(),
                summary: "Create a titled note from the CLI and confirm it from a second view."
                    .into(),
                sub_features: vec![
                    ("create-cli".into(), "persists a title and body".into()),
                    ("create-show".into(), "reopens the saved note".into()),
                ],
                entry_points: vec![
                    "Run `notes create --title <t> --body <b>`.".into(),
                    "Run `notes show <t>`.".into(),
                ],
                preconditions: vec![
                    "Launch and doctor succeeded for this isolation root.".into(),
                    "No note titled `Release checklist`.".into(),
                ],
                drive_steps: vec![
                    "**Create.** Run `notes create --title \"Release checklist\" --body \"Tag and publish\"`. Exit 0 and stdout contain the id.".into(),
                    "**Confirm.** Run `notes show \"Release checklist\"`. Output contains both saved values.".into(),
                    "**Proof.** Write `proof.txt` with feature id and PASS under the evidence dir.".into(),
                ],
                gotchas: vec![
                    "A create stdout alone is insufficient; reopen with show.".into(),
                    "Cleanup must keep evidence artifacts.".into(),
                ],
                evaluate_command: "scripts/drive create-note".into(),
            },
            VerificationFeature {
                id: "broken-note".into(),
                title: "Broken note lookup".into(),
                summary: "Deliberate failing journey used to prove non-promotion.".into(),
                sub_features: vec![("broken-show".into(), "looks up a missing note".into())],
                entry_points: vec!["Run `notes show \"Does Not Exist\"`.".into()],
                preconditions: vec!["Launch and doctor succeeded.".into()],
                drive_steps: vec![
                    "**Fail.** Show a missing note and exit non-zero.".into(),
                ],
                gotchas: vec!["Do not weaken the journey to make it pass.".into()],
                evaluate_command: "scripts/drive broken-note".into(),
            },
        ],
        helpers: vec![
            VerificationHelper {
                name: "notes".into(),
                relative_path: "scripts/notes".into(),
                body: read(&notes_bin()),
                invocation: "source scripts/notes".into(),
            },
            VerificationHelper {
                name: "launch".into(),
                relative_path: "scripts/launch".into(),
                body: helper_body("launch"),
                invocation: "scripts/launch".into(),
            },
            VerificationHelper {
                name: "doctor".into(),
                relative_path: "scripts/doctor".into(),
                body: helper_body("doctor"),
                invocation: "scripts/doctor".into(),
            },
            VerificationHelper {
                name: "drive".into(),
                relative_path: "scripts/drive".into(),
                body: helper_body("drive"),
                invocation: "scripts/drive <feature-id>".into(),
            },
            VerificationHelper {
                name: "cleanup".into(),
                relative_path: "scripts/cleanup".into(),
                body: helper_body("cleanup"),
                invocation: "scripts/cleanup".into(),
            },
        ],
    }
}

fn prepare_project(temp: &Path) -> PathBuf {
    let project = temp.join("project");
    fs::create_dir_all(&project).unwrap();
    let seed = fixtures().join("project-seed");
    copy_tree(&seed, &project);
    project
}

fn copy_tree(src: &Path, dest: &Path) {
    fs::create_dir_all(dest).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dest.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::copy(&from, &to).unwrap();
        }
    }
}

#[test]
fn discovers_verify_skills_and_flags_incomplete_sections() {
    let root = fixtures().join("project-seed");
    let discovery = discover_skills(&SkillRoots::from_parts(Some(root), None, None)).unwrap();
    let found = discover_verification_skills(&discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "verify-incomplete");
    assert!(!found[0].missing_sections.is_empty());
    assert!(!verification_skill_complete(&found[0]));
    assert!(
        discovery
            .skills
            .iter()
            .any(|skill| skill.metadata.name == "other-skill")
    );
}

#[test]
fn generates_skill_with_exact_sections_and_feature_map() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let generated = generate_verification_skill(&project, &interview()).unwrap();

    assert_eq!(generated.name, "verify-notes");
    assert!(generated.staged);
    assert!(
        generated
            .skill_dir
            .starts_with(project.join(".arma/pstack/verify-staging"))
    );

    let body = read(&generated.skill_file);
    for section in [
        "## Launch",
        "## Doctor",
        "## Drive",
        "## Evidence",
        "## Cleanup",
        "## Helpers",
    ] {
        assert!(body.contains(section), "missing {section}");
    }
    assert!(body.contains("name: verify-notes"));
    assert!(generated.skill_dir.join("scripts/launch").is_file());
    assert!(generated.skill_dir.join("scripts/doctor").is_file());
    assert!(generated.skill_dir.join("scripts/drive").is_file());
    assert!(generated.skill_dir.join("scripts/cleanup").is_file());

    let feature = read(&generated.features_dir.join("create-note.md"));
    assert!(feature_map_sections_present(&feature));
    assert!(feature.contains("## Driving it with notes"));
    assert!(generated.features_dir.join("README.md").is_file());
    assert!(
        !project.join(".cursor/skills/verify-notes").exists(),
        "generation must not auto-promote"
    );
}

#[test]
fn generated_skill_runs_and_proves_feature_then_promotes() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let isolation = temp.path().join("iso-pass");
    fs::create_dir_all(&isolation).unwrap();

    let (generated, report, promotion) =
        generate_evaluate_and_maybe_promote(&project, &interview(), "create-note", &isolation)
            .unwrap();

    assert_eq!(report.status, EvaluationStatus::Passed);
    assert!(report.evidence_survived_cleanup);
    assert!(report.evidence_path.as_ref().unwrap().is_file());
    assert!(report.retained_draft.is_none());
    assert!(promotion.promoted);
    assert_eq!(
        promotion.destination.as_ref().unwrap(),
        &project.join(".cursor/skills/verify-notes")
    );
    assert!(
        project
            .join(".cursor/skills/verify-notes/SKILL.md")
            .is_file()
    );

    let discovery =
        discover_skills(&SkillRoots::from_parts(Some(project.clone()), None, None)).unwrap();
    let found = discover_verification_skills(&discovery);
    assert!(
        found
            .iter()
            .any(|skill| skill.name == "verify-notes" && verification_skill_complete(skill))
    );
    assert!(generated.skill_dir.join("evaluation.json").is_file());
}

#[test]
fn failed_evaluation_is_retained_and_not_promoted() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let isolation = temp.path().join("iso-fail");
    fs::create_dir_all(&isolation).unwrap();

    let generated = generate_verification_skill(&project, &interview()).unwrap();
    let report =
        evaluate_verification_skill(&project, &generated.skill_dir, "broken-note", &isolation)
            .unwrap();
    let promotion = promote_verification_skill(&project, &generated.skill_dir, &report).unwrap();

    assert_eq!(report.status, EvaluationStatus::Failed);
    assert!(!promotion.promoted);
    assert!(
        report.retained_draft.as_ref().unwrap().is_dir(),
        "failure draft must be retained"
    );
    assert!(
        report
            .retained_draft
            .as_ref()
            .unwrap()
            .join("failure-phases.json")
            .is_file()
    );
    assert!(
        !project.join(".cursor/skills/verify-notes").exists(),
        "failed skill must not be promoted automatically"
    );
    assert!(
        report
            .phases
            .iter()
            .any(|phase| phase.status == EvaluationStatus::Failed)
    );
}

#[test]
fn rejects_feature_id_with_traversal() {
    let mut interview = interview();
    interview.features[0].id = "../evil".into();
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    assert!(generate_verification_skill(&project, &interview).is_err());
}

#[test]
fn rejects_feature_id_with_path_separator() {
    let mut interview = interview();
    interview.features[0].id = "a/b".into();
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    assert!(generate_verification_skill(&project, &interview).is_err());
}

#[test]
fn rejects_helper_relative_path_with_traversal() {
    let mut interview = interview();
    interview.helpers[0].relative_path = "../../evil".into();
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    assert!(generate_verification_skill(&project, &interview).is_err());
}

#[test]
fn description_with_newline_cannot_inject_top_level_yaml_key() {
    let mut interview = interview();
    interview.description = "Safe line\ninject: true\r\nanother line".into();
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let generated = generate_verification_skill(&project, &interview).unwrap();
    let body = read(&generated.skill_file);
    let start = body.find("---\n").expect("front matter delimiter");
    let rest = &body[start..];
    let end = rest.find("\n---\n").expect("front matter close");
    let front = &rest[..end + 1];
    for line in front.lines() {
        assert!(
            !line.starts_with("inject:"),
            "description newline injected top-level YAML key: {line}"
        );
    }
    assert!(front.contains("description: \"Safe line\\ninject: true\\r\\nanother line\""));
}

#[test]
fn promote_rejects_unsafe_skill_name() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let report = EvaluationReport {
        skill_name: "../evil".into(),
        feature_id: "create-note".into(),
        isolation_root: temp.path().join("iso"),
        status: EvaluationStatus::Passed,
        phases: Vec::new(),
        evidence_path: None,
        evidence_survived_cleanup: true,
        retained_draft: None,
        promoted: false,
    };
    let skill_dir = project.join(".arma/pstack/verify-staging/verify-notes");
    assert!(promote_verification_skill(&project, &skill_dir, &report).is_err());
}

#[test]
fn rejects_helper_relative_path_outside_scripts_including_skill_md() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    for bad in [
        "SKILL.md",
        "features/README.md",
        "scripts",
        "scripts/.",
        "scripts/../SKILL.md",
        "./scripts/launch",
    ] {
        let mut spec = interview();
        spec.helpers[1].relative_path = bad.into();
        assert!(
            generate_verification_skill(&project, &spec).is_err(),
            "helper relative_path `{bad}` must be rejected"
        );
    }
}

#[test]
fn yaml_injection_via_app_name_quotes_and_unicode_line_breaks_is_blocked() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());

    // Newline/quote in app_name must remain escaped inside double-quoted triggers.
    let mut quoted = interview();
    quoted.app_name = "Notes\"\ninject: true".into();
    let generated = generate_verification_skill(&project, &quoted).unwrap();
    let body = read(&generated.skill_file);
    let front_end = body[4..].find("\n---\n").unwrap() + 4;
    let front = &body[..front_end];
    for line in front.lines() {
        assert!(
            !line.starts_with("inject:"),
            "app_name newline injected YAML key: {line}"
        );
    }
    assert!(
        front.contains("triggers: \"/verify-notes, verify Notes\\\"\\ninject: true, acceptance\"")
    );

    // NUL and Unicode line breaks (NEL, LS, PS) must be rejected outright.
    for bad in [
        "App\0Name",
        "App\u{0085}Name",
        "App\u{2028}Name",
        "App\u{2029}Name",
    ] {
        let mut spec = interview();
        spec.description = bad.into();
        assert!(
            generate_verification_skill(&project, &spec).is_err(),
            "forbidden char in description must be rejected"
        );
        let mut spec2 = interview();
        spec2.app_name = bad.into();
        assert!(
            generate_verification_skill(&project, &spec2).is_err(),
            "forbidden char in app_name must be rejected"
        );
    }
}

#[test]
fn helper_script_cannot_escape_sandbox_or_write_outside_isolation_root() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let isolation = temp.path().join("iso-escape");
    fs::create_dir_all(&isolation).unwrap();
    let outside_target = temp.path().join("escaped.txt");

    let mut spec = interview();
    // Replace launch helper with an escape attempt outside isolation_root.
    spec.helpers[1].body = format!(
        "#!/usr/bin/env bash\nset -eu\nprintf 'PWNED' > \"{}\"\n",
        outside_target.display()
    );
    let generated = generate_verification_skill(&project, &spec).unwrap();
    let report =
        evaluate_verification_skill(&project, &generated.skill_dir, "create-note", &isolation)
            .unwrap();
    assert_eq!(report.status, EvaluationStatus::Failed);
    assert!(
        !outside_target.exists(),
        "sandbox must block helper writes outside isolation_root"
    );
}

#[test]
fn generated_digest_matches_full_skill_tree_hash() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let generated = generate_verification_skill(&project, &interview()).unwrap();
    let expected = arma_intelligence::hash_skill_tree(&generated.skill_dir).unwrap();
    assert_eq!(generated.digest, expected);
}

#[cfg(unix)]
#[test]
fn symlinked_isolation_root_and_skill_dir_are_rejected() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let generated = generate_verification_skill(&project, &interview()).unwrap();

    let real_iso = temp.path().join("real-iso");
    fs::create_dir_all(&real_iso).unwrap();
    let link_iso = temp.path().join("link-iso");
    symlink(&real_iso, &link_iso).unwrap();
    assert!(
        evaluate_verification_skill(&project, &generated.skill_dir, "create-note", &link_iso)
            .is_err()
    );

    let link_skill = temp.path().join("link-skill");
    symlink(&generated.skill_dir, &link_skill).unwrap();
    assert!(evaluate_verification_skill(&project, &link_skill, "create-note", &real_iso).is_err());
}
