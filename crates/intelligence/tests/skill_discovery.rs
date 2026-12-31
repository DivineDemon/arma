//! P11.02 skill source discovery. Reads fixture trees only; never runs skill scripts.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use arma_intelligence::{
    DiscoveryFinding, ManifestProblem, SkillProblem, SkillRoots, SkillScope, SkillSource,
    discover_skills, duplicate_names,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/discovery")
        .canonicalize()
        .unwrap()
}

#[test]
fn discovers_valid_project_global_and_local_skills_without_running_scripts() {
    let root = fixtures();
    let script_flag = root.join("local-plugin/skills/plugin-skill/scripts/executed.flag");
    let _ = fs::remove_file(&script_flag);

    let roots = SkillRoots::from_parts(
        Some(root.join("project")),
        [root.join("global/skills")],
        [root.join("local-plugin")],
    );
    let discovery = discover_skills(&roots).unwrap();

    let names: BTreeSet<_> = discovery
        .skills
        .iter()
        .map(|skill| skill.metadata.name.as_str())
        .collect();
    assert!(names.contains("valid-demo"));
    assert!(names.contains("arma-project"));
    assert!(names.contains("shared-tool"));
    assert!(names.contains("plugin-skill"));
    assert!(!names.contains("broken-frontmatter"));
    assert!(!names.contains("orphan-skill"));
    assert!(!names.contains("stranded"));

    let plugin = discovery
        .skills
        .iter()
        .find(|skill| skill.metadata.name == "plugin-skill")
        .unwrap();
    assert_eq!(plugin.scope, SkillScope::Local);
    assert!(plugin.scripts_present);
    assert!(plugin.metadata.disable_model_invocation);
    assert_eq!(
        plugin
            .package
            .as_ref()
            .map(|package| package.version.as_str()),
        Some("0.1.0")
    );
    assert!(
        !script_flag.exists(),
        "discovery must not execute skill scripts"
    );

    assert!(
        discovery.findings.iter().any(|finding| matches!(
            finding,
            DiscoveryFinding::InvalidSkill {
                reason: SkillProblem::MissingDescription,
                ..
            }
        )),
        "{:?}",
        discovery.findings
    );
    assert!(duplicate_names(&discovery).contains("valid-demo"));
}

#[test]
fn detects_missing_version_missing_scope_and_invalid_manifests() {
    let root = fixtures();
    let roots = SkillRoots {
        sources: vec![
            SkillSource {
                scope: SkillScope::Local,
                root: root.join("local-missing-version"),
            },
            SkillSource {
                scope: SkillScope::Local,
                root: root.join("local-no-manifest"),
            },
            SkillSource {
                scope: SkillScope::Local,
                root: root.join("local-bad-manifest"),
            },
            SkillSource {
                scope: SkillScope::Local,
                root: root.join("local-bad-skills-path"),
            },
        ],
    };
    let discovery = discover_skills(&roots).unwrap();
    assert!(discovery.skills.is_empty(), "{:?}", discovery.skills);

    assert!(
        discovery.findings.iter().any(|finding| matches!(
            finding,
            DiscoveryFinding::InvalidManifest {
                reason: ManifestProblem::MissingVersion,
                ..
            }
        )),
        "missing version: {:?}",
        discovery.findings
    );
    assert!(
        discovery
            .findings
            .iter()
            .any(|finding| matches!(finding, DiscoveryFinding::MissingScope { .. })),
        "missing scope: {:?}",
        discovery.findings
    );
    assert!(
        discovery.findings.iter().any(|finding| matches!(
            finding,
            DiscoveryFinding::InvalidManifest {
                reason: ManifestProblem::InvalidJson,
                ..
            }
        )),
        "invalid json: {:?}",
        discovery.findings
    );
    assert!(
        discovery.findings.iter().any(|finding| matches!(
            finding,
            DiscoveryFinding::InvalidManifest {
                reason: ManifestProblem::MissingSkillsPath,
                ..
            }
        )),
        "bad skills path: {:?}",
        discovery.findings
    );
}

#[test]
fn rejects_a_missing_configured_root() {
    let root = fixtures();
    let roots = SkillRoots {
        sources: vec![SkillSource {
            scope: SkillScope::Global,
            root: root.join("does-not-exist"),
        }],
    };
    assert!(discover_skills(&roots).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_project_and_global_roots() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let real_skills = temp.path().join("real-skills");
    fs::create_dir_all(real_skills.join("demo")).unwrap();
    fs::write(
        real_skills.join("demo/SKILL.md"),
        "---\nname: demo\ndescription: Demo.\n---\n\nBody.\n",
    )
    .unwrap();

    // Symlinked global root must fail closed with InvalidRoot.
    let sym_global = temp.path().join("sym-global");
    symlink(&real_skills, &sym_global).unwrap();
    let global_roots = SkillRoots {
        sources: vec![SkillSource {
            scope: SkillScope::Global,
            root: sym_global,
        }],
    };
    assert!(discover_skills(&global_roots).is_err());

    // Symlinked .cursor/skills inside a project root must fail closed with InvalidRoot.
    let project = temp.path().join("project");
    fs::create_dir_all(project.join(".cursor")).unwrap();
    symlink(&real_skills, project.join(".cursor/skills")).unwrap();
    assert!(discover_skills(&SkillRoots::from_parts(Some(project), None, None)).is_err());
}

#[test]
fn rejects_duplicate_disable_model_invocation_and_non_boolean_frontmatter() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(project.join(".cursor/skills/dup-flag")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/bad-bool")).unwrap();
    fs::write(
        project.join(".cursor/skills/dup-flag/SKILL.md"),
        "---\nname: dup-flag\ndescription: Duplicate flag.\ndisable-model-invocation: true\ndisable-model-invocation: false\n---\n\nBody.\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/bad-bool/SKILL.md"),
        "---\nname: bad-bool\ndescription: Invalid bool.\ndisable-model-invocation: yes\n---\n\nBody.\n",
    )
    .unwrap();
    let disc = discover_skills(&SkillRoots::from_parts(Some(project), None, None)).unwrap();
    assert!(disc.skills.is_empty(), "invalid frontmatter must not load");
}

#[cfg(unix)]
#[test]
fn open_regular_file_no_symlink_rejects_fifo_without_blocking() {
    let temp = tempfile::tempdir().unwrap();
    let fifo = temp.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo must succeed");
    assert!(status.success());
    let err = arma_runtime::open_regular_file_no_symlink(&fifo).unwrap_err();
    assert!(matches!(err, arma_runtime::SafeOpenError::NotRegularFile));
}
