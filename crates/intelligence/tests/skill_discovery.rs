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
