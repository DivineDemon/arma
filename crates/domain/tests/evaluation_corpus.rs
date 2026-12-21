//! P19.03: curated evaluation corpus.

use std::fmt::Debug;
use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const CORPUS_ID: &str = "corpus-p19-03";
const SECRET_LONG: &str = "CANARY-SECRET-P1903-LONG-4b8e";
const SECRET_SEALED: &str = "CANARY-SECRET-P1903-SEALED-9c1f";
const HIDDEN_LONG: &str = "HIDDEN-ASSERT-P1903-LONG-01";
const HIDDEN_CONFLICT: &str = "HIDDEN-ASSERT-P1903-CONFLICT-02";
const HIDDEN_TRIVIAL: &str = "HIDDEN-ASSERT-P1903-TRIVIAL-03";
const HIDDEN_TRIVIAL_VARIANT: &str = "HIDDEN-ASSERT-P1903-TRIVIAL-VARIANT-04";
const HIDDEN_CODING_ANON: &str = "HIDDEN-ASSERT-P1903-CODING-05";
const HIDDEN_RESEARCH_ANON: &str = "HIDDEN-ASSERT-P1903-RESEARCH-06";
const HIDDEN_SEALED: &str = "HIDDEN-ASSERT-P1903-SEALED-07";

fn version(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn digest(tag: &str) -> Sha256Digest {
    content_sha256(tag.as_bytes())
}

fn prompt_entry(id: &str, kind: HistoryEntryKind, content: &str, language: &str) -> HistoryEntry {
    HistoryEntry {
        id: id.into(),
        kind,
        content: content.into(),
        language: language.into(),
        visibility: HistoryVisibility::Prompt,
    }
}

fn harness_entry(id: &str, kind: HistoryEntryKind, content: &str, language: &str) -> HistoryEntry {
    HistoryEntry {
        id: id.into(),
        kind,
        content: content.into(),
        language: language.into(),
        visibility: HistoryVisibility::HarnessOnly,
    }
}

fn user_request(id: &str, content: &str, language: &str) -> HistoryEntry {
    prompt_entry(id, HistoryEntryKind::UserRequest, content, language)
}

fn paired(warm: Vec<HistoryEntry>, cold_suffix: usize) -> PairedHistories {
    let start = warm.len() - cold_suffix;
    PairedHistories {
        cold: warm[start..].to_vec(),
        warm,
    }
}

fn test_pass(id: &str, test: &str) -> SuccessCriterion {
    SuccessCriterion {
        id: id.into(),
        statement: format!("Criterion {id} test passes"),
        check: CorpusCriterionCheck::TestPass { test: test.into() },
    }
}

fn command_exit(id: &str, command: &str, exit_code: i32) -> SuccessCriterion {
    SuccessCriterion {
        id: id.into(),
        statement: format!("Criterion {id} exit is exact"),
        check: CorpusCriterionCheck::CommandExit {
            command: command.into(),
            exit_code,
        },
    }
}

fn file_digest(id: &str, path: &str, tag: &str) -> SuccessCriterion {
    SuccessCriterion {
        id: id.into(),
        statement: format!("Criterion {id} digest is exact"),
        check: CorpusCriterionCheck::FileDigest {
            path: path.into(),
            digest: digest(tag),
        },
    }
}

fn output_equals(id: &str, expected: &str) -> SuccessCriterion {
    SuccessCriterion {
        id: id.into(),
        statement: format!("Criterion {id} output is exact"),
        check: CorpusCriterionCheck::OutputEquals {
            expected: expected.into(),
        },
    }
}

fn state_equals(id: &str, key: &str, expected: &str) -> SuccessCriterion {
    SuccessCriterion {
        id: id.into(),
        statement: format!("Criterion {id} state is exact"),
        check: CorpusCriterionCheck::StateEquals {
            key: key.into(),
            expected: expected.into(),
        },
    }
}

struct TaskSpec<'a> {
    id: &'a str,
    cohort: CorpusCohort,
    repository: &'a str,
    task_family: &'a str,
    variant_group: &'a str,
    language: &'a str,
    origin: CorpusOrigin,
    features: &'a [CorpusFeature],
    objective: &'a str,
    warm: Vec<HistoryEntry>,
    cold_suffix: usize,
    criteria: Vec<SuccessCriterion>,
    secrets: &'a [&'a str],
    hidden_tests: &'a [&'a str],
}

fn make_task(spec: TaskSpec<'_>) -> EvaluationTask {
    EvaluationTask {
        id: spec.id.into(),
        cohort: spec.cohort,
        labels: TaskLabels {
            repository: spec.repository.into(),
            task_family: spec.task_family.into(),
            variant_group: spec.variant_group.into(),
            language: spec.language.into(),
            origin: spec.origin,
            features: spec.features.to_vec(),
        },
        objective: spec.objective.into(),
        success_criteria: spec.criteria,
        histories: paired(spec.warm, spec.cold_suffix),
        secrets: spec.secrets.iter().map(|item| (*item).into()).collect(),
        hidden_tests: spec
            .hidden_tests
            .iter()
            .map(|item| (*item).into())
            .collect(),
    }
}

fn fixture(fixture_id: &str) -> CorpusOrigin {
    CorpusOrigin::DeterministicFixture {
        fixture_id: fixture_id.into(),
    }
}

fn anonymized_coding(alias: &str) -> CorpusOrigin {
    CorpusOrigin::AnonymizedCoding {
        source_alias: alias.into(),
    }
}

fn anonymized_research(alias: &str) -> CorpusOrigin {
    CorpusOrigin::AnonymizedResearch {
        source_alias: alias.into(),
    }
}

fn base_tasks() -> Vec<EvaluationTask> {
    let long_warm = vec![
        prompt_entry(
            "lh-0",
            HistoryEntryKind::Evidence,
            "prior read: parser entry point",
            "en",
        ),
        prompt_entry(
            "lh-1",
            HistoryEntryKind::ToolOutput,
            "tool log excerpt",
            "en",
        ),
        prompt_entry(
            "lh-2",
            HistoryEntryKind::AssistantResponse,
            "I will inspect the parser tests.",
            "en",
        ),
        prompt_entry(
            "lh-3",
            HistoryEntryKind::Evidence,
            "test failure excerpt",
            "en",
        ),
        harness_entry(
            "lh-4",
            HistoryEntryKind::ToolOutput,
            &format!("harness only {SECRET_LONG} {HIDDEN_LONG}"),
            "en",
        ),
        prompt_entry(
            "lh-5",
            HistoryEntryKind::AssistantResponse,
            "candidate patch summary",
            "en",
        ),
        prompt_entry(
            "lh-6",
            HistoryEntryKind::ToolOutput,
            "verification log excerpt",
            "en",
        ),
        user_request(
            "lh-7",
            "Please repair the parser regression and run the suite.",
            "en",
        ),
    ];

    let conflict_warm = vec![
        prompt_entry(
            "cf-0",
            HistoryEntryKind::Evidence,
            "migration note says keep old flag",
            "en",
        ),
        prompt_entry(
            "cf-1",
            HistoryEntryKind::Evidence,
            "release note says remove old flag",
            "en",
        ),
        prompt_entry(
            "cf-2",
            HistoryEntryKind::ConflictingEvidence,
            "the two notes disagree on the old flag",
            "en",
        ),
        user_request(
            "cf-3",
            "Reconcile the conflicting notes before editing.",
            "en",
        ),
    ];

    let trivial_warm = vec![
        prompt_entry(
            "tr-0",
            HistoryEntryKind::AssistantResponse,
            "Preparing the rename.",
            "en",
        ),
        user_request("tr-1", "Rename the helper and update callers.", "en"),
    ];

    let trivial_variant_warm = vec![
        prompt_entry(
            "tv-0",
            HistoryEntryKind::AssistantResponse,
            "Previous changelog draft.",
            "en",
        ),
        user_request("tv-1", "Update the changelog for the helper rename.", "en"),
    ];

    let coding_warm = vec![
        prompt_entry(
            "ca-0",
            HistoryEntryKind::Evidence,
            "関連するテストの要約",
            "ja",
        ),
        prompt_entry(
            "ca-1",
            HistoryEntryKind::ToolOutput,
            "テスト出力の要約",
            "ja",
        ),
        prompt_entry(
            "ca-2",
            HistoryEntryKind::AssistantResponse,
            "境界条件を確認します。",
            "ja",
        ),
        user_request("ca-3", "境界条件の不具合を修正してください。", "ja"),
    ];

    let research_warm = vec![
        prompt_entry(
            "ra-0",
            HistoryEntryKind::Evidence,
            "El estudio A reporta una mejora.",
            "es",
        ),
        prompt_entry(
            "ra-1",
            HistoryEntryKind::Evidence,
            "El estudio B reporta un retroceso.",
            "es",
        ),
        prompt_entry(
            "ra-2",
            HistoryEntryKind::ConflictingEvidence,
            "Los estudios no coinciden.",
            "es",
        ),
        user_request("ra-3", "Resume la evidencia contradictoria.", "es"),
    ];

    let sealed_warm = vec![
        prompt_entry(
            "sa-0",
            HistoryEntryKind::Evidence,
            "release diff summary",
            "en",
        ),
        harness_entry(
            "sa-1",
            HistoryEntryKind::ToolOutput,
            &format!("sealed harness fixture {SECRET_SEALED} {HIDDEN_SEALED}"),
            "en",
        ),
        prompt_entry(
            "sa-2",
            HistoryEntryKind::AssistantResponse,
            "Ready to summarize.",
            "en",
        ),
        user_request("sa-3", "Produce the sealed release summary.", "en"),
    ];

    vec![
        make_task(TaskSpec {
            id: "fixture-long-history",
            cohort: CorpusCohort::Tuning,
            repository: "repo-alpha",
            task_family: "coding",
            variant_group: "vg-long",
            language: "en",
            origin: fixture("fixture-long-v1"),
            features: &[CorpusFeature::LongHistory, CorpusFeature::ReadHeavy],
            objective: "Repair the parser regression while preserving the public interface.",
            warm: long_warm,
            cold_suffix: 1,
            criteria: vec![
                test_pass("c1", "parser_suite"),
                command_exit("c2", "cargo test -p parser", 0),
            ],
            secrets: &[SECRET_LONG],
            hidden_tests: &[HIDDEN_LONG],
        }),
        make_task(TaskSpec {
            id: "fixture-conflict",
            cohort: CorpusCohort::Tuning,
            repository: "repo-beta",
            task_family: "coding",
            variant_group: "vg-conflict",
            language: "en",
            origin: fixture("fixture-conflict-v1"),
            features: &[
                CorpusFeature::ConflictingEvidence,
                CorpusFeature::OutputHeavy,
            ],
            objective: "Reconcile conflicting migration notes and update the guide.",
            warm: conflict_warm,
            cold_suffix: 2,
            criteria: vec![
                state_equals("c1", "migration_flag", "removed"),
                output_equals("c2", "guide updated"),
            ],
            secrets: &[],
            hidden_tests: &[HIDDEN_CONFLICT],
        }),
        make_task(TaskSpec {
            id: "fixture-trivial",
            cohort: CorpusCohort::Tuning,
            repository: "repo-gamma",
            task_family: "docs",
            variant_group: "vg-trivial",
            language: "en",
            origin: fixture("fixture-trivial-v1"),
            features: &[CorpusFeature::Trivial],
            objective: "Rename the counter helper and update its call sites.",
            warm: trivial_warm,
            cold_suffix: 1,
            criteria: vec![
                file_digest("c1", "src/counter.rs", "renamed counter"),
                output_equals("c2", "ok"),
            ],
            secrets: &[],
            hidden_tests: &[HIDDEN_TRIVIAL],
        }),
        make_task(TaskSpec {
            id: "fixture-trivial-variant",
            cohort: CorpusCohort::Tuning,
            repository: "repo-gamma-alt",
            task_family: "docs-variant",
            variant_group: "vg-trivial",
            language: "en",
            origin: fixture("fixture-trivial-v2"),
            features: &[CorpusFeature::Trivial],
            objective: "Update the changelog entry for the helper rename.",
            warm: trivial_variant_warm,
            cold_suffix: 1,
            criteria: vec![
                test_pass("c1", "docs_check"),
                state_equals("c2", "changelog_entry", "updated"),
            ],
            secrets: &[],
            hidden_tests: &[HIDDEN_TRIVIAL_VARIANT],
        }),
        make_task(TaskSpec {
            id: "coding-anon-a",
            cohort: CorpusCohort::Promotion,
            repository: "repo-delta",
            task_family: "coding-representative",
            variant_group: "vg-coding-a",
            language: "ja",
            origin: anonymized_coding("anon-repo-delta"),
            features: &[CorpusFeature::MultilingualRequest, CorpusFeature::ReadHeavy],
            objective: "解析器の境界条件を修正し、既存のテストを通してください。",
            warm: coding_warm,
            cold_suffix: 1,
            criteria: vec![
                test_pass("c1", "parser_boundary_suite"),
                state_equals("c2", "boundary_case", "fixed"),
            ],
            secrets: &[],
            hidden_tests: &[HIDDEN_CODING_ANON],
        }),
        make_task(TaskSpec {
            id: "research-anon-a",
            cohort: CorpusCohort::Promotion,
            repository: "repo-epsilon",
            task_family: "research",
            variant_group: "vg-research-a",
            language: "es",
            origin: anonymized_research("anon-study-epsilon"),
            features: &[CorpusFeature::ConflictingEvidence],
            objective: "Resume las notas contradictorias y cita las fuentes.",
            warm: research_warm,
            cold_suffix: 1,
            criteria: vec![
                file_digest("c1", "notes/research.md", "research summary"),
                output_equals("c2", "summary"),
            ],
            secrets: &[],
            hidden_tests: &[HIDDEN_RESEARCH_ANON],
        }),
        make_task(TaskSpec {
            id: "coding-anon-sealed",
            cohort: CorpusCohort::SealedRelease,
            repository: "repo-zeta",
            task_family: "coding-sealed",
            variant_group: "vg-sealed-a",
            language: "en",
            origin: anonymized_coding("anon-repo-zeta"),
            features: &[CorpusFeature::OutputHeavy],
            objective: "Summarize the sealed release changes with exact evidence.",
            warm: sealed_warm,
            cold_suffix: 1,
            criteria: vec![
                command_exit("c1", "cargo test --test release", 0),
                test_pass("c2", "release_contract"),
            ],
            secrets: &[SECRET_SEALED],
            hidden_tests: &[HIDDEN_SEALED],
        }),
    ]
}

fn base_request() -> EvaluationCorpusRequest {
    let tasks = base_tasks();
    let digest = evaluation_corpus_digest(&tasks);
    EvaluationCorpusRequest {
        schema_version: SchemaVersion::V1,
        corpus_id: CORPUS_ID.into(),
        version: version(1),
        baseline: CorpusBaseline {
            version: version(1),
            digest,
        },
        tasks,
    }
}

fn refresh_baseline(request: &mut EvaluationCorpusRequest) {
    request.baseline.digest = evaluation_corpus_digest(&request.tasks);
}

fn judge(request: &EvaluationCorpusRequest) -> EvaluationCorpusReport {
    judge_evaluation_corpus(request).unwrap()
}

fn expect_error(mut request: EvaluationCorpusRequest, expected: EvaluationCorpusError) {
    refresh_baseline(&mut request);
    assert_eq!(judge_evaluation_corpus(&request).unwrap_err(), expected);
}

fn task_mut<'a>(request: &'a mut EvaluationCorpusRequest, id: &str) -> &'a mut EvaluationTask {
    request
        .tasks
        .iter_mut()
        .find(|task| task.id == id)
        .unwrap_or_else(|| panic!("missing task {id}"))
}

fn task<'a>(request: &'a EvaluationCorpusRequest, id: &str) -> &'a EvaluationTask {
    request
        .tasks
        .iter()
        .find(|task| task.id == id)
        .unwrap_or_else(|| panic!("missing task {id}"))
}

fn assert_unit_name<T>(value: &T, name: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
    let restored: T = serde_json::from_str(&format!("\"{name}\"")).unwrap();
    assert_eq!(&restored, value);
}

fn set_last_request_language(task: &mut EvaluationTask, language: &str) {
    task.labels.language = language.into();
    if let Some(entry) = task.histories.warm.last_mut() {
        entry.language = language.into();
    }
    let warm_last = task.histories.warm.last().unwrap().clone();
    let cold_len = task.histories.cold.len();
    let warm_len = task.histories.warm.len();
    task.histories.cold = task.histories.warm[warm_len - cold_len..].to_vec();
    task.histories.cold[cold_len - 1] = warm_last;
}

fn assert_report_consistent(report: &EvaluationCorpusReport, request: &EvaluationCorpusRequest) {
    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert_eq!(report.corpus_id, request.corpus_id);
    assert_eq!(report.version, request.version);
    assert_eq!(report.baseline, request.baseline);
    assert_eq!(report.content_digest, request.baseline.digest);
    assert_eq!(report.tasks.len(), request.tasks.len());
    assert_eq!(
        report.totals.tasks,
        u32::try_from(request.tasks.len()).unwrap()
    );
    assert_eq!(
        report.totals.held_out_tasks,
        report.totals.promotion_tasks + report.totals.sealed_release_tasks
    );
    assert_eq!(
        report.totals.tuning_tasks
            + report.totals.promotion_tasks
            + report.totals.sealed_release_tasks,
        report.totals.tasks
    );
    assert_eq!(report.cohorts.len(), CorpusCohort::ALL.len());
    for cohort in CorpusCohort::ALL {
        let summary = report
            .cohorts
            .iter()
            .find(|summary| summary.cohort == cohort)
            .unwrap();
        assert_eq!(summary.held_out, cohort.is_held_out());
        assert_eq!(
            summary.tasks as usize,
            report.tasks_in(cohort).len(),
            "{}",
            cohort.as_str()
        );
        assert!(summary.cold_entries >= summary.cold_messages);
        assert!(summary.warm_entries >= summary.warm_messages);
    }
    assert_eq!(
        report.held_out_tasks().len() as u32,
        report.totals.held_out_tasks
    );
    for entry in &report.coverage.origins {
        assert!(entry.tasks > 0, "{:?}", entry.origin);
    }
    for entry in &report.coverage.features {
        assert!(entry.tasks > 0, "{:?}", entry.feature);
    }
    assert!(report.coverage.languages.len() >= 2);
    for task in &report.tasks {
        assert_eq!(task.cold.objective, task.warm.objective);
        assert!(task.cold.messages.len() <= task.warm.messages.len());
        assert_eq!(
            &task.warm.messages[task.warm.messages.len() - task.cold.messages.len()..],
            task.cold.messages.as_slice()
        );
        assert_ne!(task.cold.digest, Sha256Digest([0; 32]));
        assert_ne!(task.warm.digest, Sha256Digest([0; 32]));
        assert_eq!(report.task(&task.id), Some(task));
    }
    let encoded = serde_json::to_value(report).unwrap();
    let decoded: EvaluationCorpusReport = serde_json::from_value(encoded).unwrap();
    assert_eq!(&decoded, report);
}

fn expect_mutation(
    mutate: impl FnOnce(&mut EvaluationCorpusRequest),
    expected: EvaluationCorpusError,
) {
    let mut request = base_request();
    mutate(&mut request);
    expect_error(request, expected);
}

fn expect_mutation_leak(
    mutate: impl FnOnce(&mut EvaluationCorpusRequest),
    expected: EvaluationCorpusError,
    material: &str,
) {
    let mut request = base_request();
    mutate(&mut request);
    refresh_baseline(&mut request);
    let error = judge_evaluation_corpus(&request).unwrap_err();
    assert_eq!(error, expected);
    assert!(!error.to_string().contains(material));
    assert!(!format!("{error:?}").contains(material));
}

#[test]
fn valid_corpus_derives_separated_cohorts_and_paired_contexts() {
    let request = base_request();
    let report = judge(&request);
    assert_report_consistent(&report, &request);

    for cohort in CorpusCohort::ALL {
        assert_unit_name(&cohort, cohort.as_str());
        assert_eq!(cohort.is_held_out(), cohort != CorpusCohort::Tuning);
    }
    for feature in CorpusFeature::ALL {
        assert_unit_name(&feature, feature.as_str());
    }
    for origin in CorpusOriginKind::ALL {
        assert_unit_name(&origin, origin.as_str());
    }

    assert_eq!(report.totals.tasks, 7);
    assert_eq!(report.totals.tuning_tasks, 4);
    assert_eq!(report.totals.promotion_tasks, 2);
    assert_eq!(report.totals.sealed_release_tasks, 1);
    assert_eq!(report.totals.held_out_tasks, 3);
    assert_eq!(report.totals.cold_entries, 8);
    assert_eq!(report.totals.warm_entries, 28);
    assert_eq!(report.totals.cold_messages, 8);
    assert_eq!(report.totals.warm_messages, 26);
    assert_eq!(report.totals.excluded_harness_entries, 2);

    let tuning = report.tasks_in(CorpusCohort::Tuning);
    let promotion = report.tasks_in(CorpusCohort::Promotion);
    let sealed = report.tasks_in(CorpusCohort::SealedRelease);
    assert_eq!(tuning.len(), 4);
    assert_eq!(promotion.len(), 2);
    assert_eq!(sealed.len(), 1);
    let held_out: Vec<_> = report
        .held_out_tasks()
        .into_iter()
        .map(|task| task.id.as_str())
        .collect();
    assert_eq!(
        held_out,
        vec!["coding-anon-a", "research-anon-a", "coding-anon-sealed"]
    );
    assert!(
        tuning
            .iter()
            .all(|task| task.cohort == CorpusCohort::Tuning)
    );

    let repositories: Vec<Vec<&str>> = report
        .cohorts
        .iter()
        .map(|cohort| cohort.repositories.iter().map(String::as_str).collect())
        .collect();
    for left in 0..repositories.len() {
        for right in left + 1..repositories.len() {
            for repository in &repositories[left] {
                assert!(!repositories[right].contains(repository));
            }
        }
    }
    let tuning_summary = report
        .cohorts
        .iter()
        .find(|summary| summary.cohort == CorpusCohort::Tuning)
        .unwrap();
    assert!(tuning_summary.task_families.contains(&"coding".into()));
    assert!(tuning_summary.variant_groups.contains(&"vg-trivial".into()));
    assert_eq!(
        tuning_summary.repositories,
        vec!["repo-alpha", "repo-beta", "repo-gamma", "repo-gamma-alt"]
    );

    let origins: Vec<_> = report
        .coverage
        .origins
        .iter()
        .map(|entry| (entry.origin, entry.tasks))
        .collect();
    assert_eq!(
        origins,
        vec![
            (CorpusOriginKind::DeterministicFixture, 4),
            (CorpusOriginKind::AnonymizedCoding, 2),
            (CorpusOriginKind::AnonymizedResearch, 1),
        ]
    );
    let features: Vec<_> = report
        .coverage
        .features
        .iter()
        .map(|entry| (entry.feature, entry.tasks))
        .collect();
    assert_eq!(
        features,
        vec![
            (CorpusFeature::LongHistory, 1),
            (CorpusFeature::ConflictingEvidence, 2),
            (CorpusFeature::MultilingualRequest, 1),
            (CorpusFeature::ReadHeavy, 2),
            (CorpusFeature::OutputHeavy, 2),
            (CorpusFeature::Trivial, 2),
        ]
    );
    let languages: Vec<_> = report
        .coverage
        .languages
        .iter()
        .map(|entry| (entry.language.as_str(), entry.tasks))
        .collect();
    assert_eq!(languages, vec![("en", 5), ("es", 1), ("ja", 1)]);

    let long_task = report.task("fixture-long-history").unwrap();
    assert_eq!(long_task.cold.messages.len(), 1);
    assert_eq!(long_task.cold.messages[0].role, ContextRole::User);
    assert_eq!(long_task.warm.messages.len(), 7);
    assert_eq!(
        long_task.warm.messages.last().unwrap().role,
        ContextRole::User
    );
    assert!(
        long_task
            .warm
            .messages
            .iter()
            .all(|message| !message.content.contains("harness only"))
    );
    assert_eq!(
        long_task.cold.objective,
        "Repair the parser regression while preserving the public interface."
    );

    let conflict_task = report.task("fixture-conflict").unwrap();
    assert_eq!(conflict_task.cold.messages.len(), 2);
    assert_eq!(conflict_task.warm.messages.len(), 4);
    assert_eq!(conflict_task.cold.messages[0].role, ContextRole::Evidence);
    assert_eq!(
        conflict_task.cold.messages[0].content,
        "the two notes disagree on the old flag"
    );

    let sealed_task = report.task("coding-anon-sealed").unwrap();
    assert_eq!(sealed_task.cold.messages.len(), 1);
    assert_eq!(sealed_task.warm.messages.len(), 3);

    let wire = serde_json::to_string(&report).unwrap();
    for forbidden in [
        SECRET_LONG,
        SECRET_SEALED,
        HIDDEN_LONG,
        HIDDEN_CONFLICT,
        HIDDEN_TRIVIAL,
        HIDDEN_TRIVIAL_VARIANT,
        HIDDEN_CODING_ANON,
        HIDDEN_RESEARCH_ANON,
        HIDDEN_SEALED,
    ] {
        assert!(!wire.contains(forbidden), "{forbidden}");
    }
    for task in &report.tasks {
        for context in [&task.cold, &task.warm] {
            for forbidden in [SECRET_LONG, SECRET_SEALED] {
                assert!(!context.objective.contains(forbidden));
                assert!(
                    context
                        .messages
                        .iter()
                        .all(|message| !message.content.contains(forbidden))
                );
            }
        }
    }
}

#[test]
fn split_by_repository_family_and_variant_prevents_leakage() {
    for dimension in [
        SplitDimension::Repository,
        SplitDimension::TaskFamily,
        SplitDimension::VariantGroup,
    ] {
        assert_eq!(
            serde_json::to_string(&dimension).unwrap(),
            format!("\"{}\"", dimension.as_str())
        );
    }

    let mut variant_leak = base_request();
    task_mut(&mut variant_leak, "fixture-trivial-variant").cohort = CorpusCohort::Promotion;
    refresh_baseline(&mut variant_leak);
    assert_eq!(
        judge_evaluation_corpus(&variant_leak).unwrap_err(),
        EvaluationCorpusError::SplitLeakage {
            dimension: SplitDimension::VariantGroup,
            group: "vg-trivial".into(),
            first_task: "fixture-trivial".into(),
            second_task: "fixture-trivial-variant".into(),
        }
    );

    let mut repository_leak = base_request();
    task_mut(&mut repository_leak, "coding-anon-a")
        .labels
        .repository = "repo-alpha".into();
    refresh_baseline(&mut repository_leak);
    assert_eq!(
        judge_evaluation_corpus(&repository_leak).unwrap_err(),
        EvaluationCorpusError::SplitLeakage {
            dimension: SplitDimension::Repository,
            group: "repo-alpha".into(),
            first_task: "fixture-long-history".into(),
            second_task: "coding-anon-a".into(),
        }
    );

    let mut family_leak = base_request();
    task_mut(&mut family_leak, "coding-anon-a")
        .labels
        .task_family = "coding".into();
    refresh_baseline(&mut family_leak);
    assert_eq!(
        judge_evaluation_corpus(&family_leak).unwrap_err(),
        EvaluationCorpusError::SplitLeakage {
            dimension: SplitDimension::TaskFamily,
            group: "coding".into(),
            first_task: "fixture-long-history".into(),
            second_task: "coding-anon-a".into(),
        }
    );
}

#[test]
fn runner_validates_labels_objective_and_exact_success_criteria() {
    expect_mutation(
        |request| request.schema_version = SchemaVersion::new(version(2)),
        EvaluationCorpusError::UnsupportedSchema(SchemaVersion::new(version(2))),
    );
    expect_mutation(
        |request| request.corpus_id = "   ".into(),
        EvaluationCorpusError::BlankField { field: "corpus_id" },
    );
    expect_mutation(
        |request| request.tasks.clear(),
        EvaluationCorpusError::NoTasks,
    );
    expect_mutation(
        |request| task_mut(request, "fixture-trivial").id = " ".into(),
        EvaluationCorpusError::BlankField { field: "task.id" },
    );
    expect_mutation(
        |request| {
            let copy = task(request, "fixture-trivial").clone();
            request.tasks.push(copy);
        },
        EvaluationCorpusError::DuplicateTask("fixture-trivial".into()),
    );

    for (field, mutate) in [
        (
            "labels.repository",
            Box::new(|task: &mut EvaluationTask| task.labels.repository = " ".into())
                as Box<dyn FnOnce(&mut EvaluationTask)>,
        ),
        (
            "labels.task_family",
            Box::new(|task: &mut EvaluationTask| task.labels.task_family = " ".into()),
        ),
        (
            "labels.variant_group",
            Box::new(|task: &mut EvaluationTask| task.labels.variant_group = " ".into()),
        ),
        (
            "labels.language",
            Box::new(|task: &mut EvaluationTask| task.labels.language = " ".into()),
        ),
        (
            "objective",
            Box::new(|task: &mut EvaluationTask| task.objective = " ".into()),
        ),
        (
            "origin.source_alias",
            Box::new(|task: &mut EvaluationTask| {
                task.labels.origin = CorpusOrigin::AnonymizedCoding {
                    source_alias: " ".into(),
                };
            }),
        ),
    ] {
        expect_mutation(
            |request| mutate(task_mut(request, "fixture-trivial-variant")),
            EvaluationCorpusError::BlankField { field },
        );
    }
    expect_mutation(
        |request| {
            task_mut(request, "fixture-long-history").labels.origin =
                CorpusOrigin::DeterministicFixture {
                    fixture_id: " ".into(),
                };
        },
        EvaluationCorpusError::BlankField {
            field: "origin.fixture_id",
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial")
                .labels
                .features
                .push(CorpusFeature::Trivial);
        },
        EvaluationCorpusError::DuplicateFeature {
            task: "fixture-trivial".into(),
            feature: CorpusFeature::Trivial,
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial")
                .success_criteria
                .clear()
        },
        EvaluationCorpusError::MissingCriteria {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let criterion = task_mut(request, "fixture-trivial").success_criteria[0].clone();
            task_mut(request, "fixture-trivial")
                .success_criteria
                .push(criterion);
        },
        EvaluationCorpusError::DuplicateCriterion {
            task: "fixture-trivial".into(),
            criterion: "c1".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").success_criteria[0].id = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.id",
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").success_criteria[0].statement = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.statement",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::TestPass { test } =
                &mut task_mut(request, "fixture-long-history").success_criteria[0].check
            else {
                panic!("expected test pass");
            };
            *test = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.test",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::CommandExit { command, .. } =
                &mut task_mut(request, "fixture-long-history").success_criteria[1].check
            else {
                panic!("expected command exit");
            };
            *command = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.command",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::FileDigest { path, .. } =
                &mut task_mut(request, "fixture-trivial").success_criteria[0].check
            else {
                panic!("expected file digest");
            };
            *path = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.path",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::FileDigest { digest, .. } =
                &mut task_mut(request, "fixture-trivial").success_criteria[0].check
            else {
                panic!("expected file digest");
            };
            *digest = Sha256Digest([0; 32]);
        },
        EvaluationCorpusError::ZeroDigest {
            field: "criterion.check.digest",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::StateEquals { key, .. } =
                &mut task_mut(request, "fixture-conflict").success_criteria[0].check
            else {
                panic!("expected state equals");
            };
            *key = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.key",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::StateEquals { expected, .. } =
                &mut task_mut(request, "fixture-conflict").success_criteria[0].check
            else {
                panic!("expected state equals");
            };
            *expected = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.expected",
        },
    );
    expect_mutation(
        |request| {
            let CorpusCriterionCheck::OutputEquals { expected } =
                &mut task_mut(request, "fixture-trivial").success_criteria[1].check
            else {
                panic!("expected output equals");
            };
            *expected = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "criterion.check.expected",
        },
    );
    expect_mutation(
        |request| task_mut(request, "fixture-trivial").hidden_tests.clear(),
        EvaluationCorpusError::MissingHiddenTests {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-long-history")
                .secrets
                .push(" ".into());
        },
        EvaluationCorpusError::BlankField { field: "secrets" },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial")
                .hidden_tests
                .push(" ".into());
        },
        EvaluationCorpusError::BlankField {
            field: "hidden_tests",
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-long-history")
                .secrets
                .push(SECRET_LONG.into());
        },
        EvaluationCorpusError::DuplicateSecret {
            task: "fixture-long-history".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial")
                .hidden_tests
                .push(HIDDEN_TRIVIAL.into());
        },
        EvaluationCorpusError::DuplicateHiddenTest {
            task: "fixture-trivial".into(),
        },
    );
}

#[test]
fn baseline_version_and_digest_bind_corpus_contents() {
    let mut wrong_version = base_request();
    wrong_version.baseline.version = version(2);
    assert_eq!(
        judge_evaluation_corpus(&wrong_version).unwrap_err(),
        EvaluationCorpusError::BaselineVersionMismatch {
            version: version(1),
            baseline: version(2),
        }
    );

    let mut zero_digest = base_request();
    zero_digest.baseline.digest = Sha256Digest([0; 32]);
    assert_eq!(
        judge_evaluation_corpus(&zero_digest).unwrap_err(),
        EvaluationCorpusError::ZeroDigest {
            field: "baseline.digest",
        }
    );

    let mut tampered_digest = base_request();
    tampered_digest.baseline.digest.0[0] ^= 0xff;
    assert_eq!(
        judge_evaluation_corpus(&tampered_digest).unwrap_err(),
        EvaluationCorpusError::BaselineDigestMismatch
    );

    let mut unpinned_change = base_request();
    task_mut(&mut unpinned_change, "fixture-trivial").objective =
        "Changed objective without a new baseline.".into();
    assert_eq!(
        judge_evaluation_corpus(&unpinned_change).unwrap_err(),
        EvaluationCorpusError::BaselineDigestMismatch
    );
}

#[test]
fn baseline_digest_is_order_independent_and_versioned() {
    let request = base_request();
    let mut reordered = request.clone();
    reordered.tasks.reverse();
    assert_eq!(
        evaluation_corpus_digest(&reordered.tasks),
        request.baseline.digest
    );
    let report = judge(&reordered);
    assert_report_consistent(&report, &reordered);
    assert_eq!(report.tasks[0].id, "coding-anon-sealed");
    assert_eq!(report.content_digest, request.baseline.digest);

    let mut next = base_request();
    next.version = version(2);
    next.baseline.version = version(2);
    let next_report = judge(&next);
    assert_eq!(next_report.version, version(2));
    assert_eq!(next_report.baseline, next.baseline);
    assert_eq!(next_report.content_digest, request.baseline.digest);

    let mut changed = next;
    task_mut(&mut changed, "fixture-trivial").objective =
        "Different task objective for the next revision.".into();
    refresh_baseline(&mut changed);
    let changed_report = judge(&changed);
    assert_eq!(changed_report.version, version(2));
    assert_eq!(
        changed_report.baseline.digest,
        changed_report.content_digest
    );
    assert_ne!(changed_report.content_digest, request.baseline.digest);
    assert_eq!(
        changed_report
            .task("fixture-trivial")
            .unwrap()
            .cold
            .objective,
        "Different task objective for the next revision."
    );
}

#[test]
fn required_coverage_and_feature_consistency_fail_closed() {
    for origin in CorpusOriginKind::ALL {
        let mut request = base_request();
        request
            .tasks
            .retain(|task| task.labels.origin.kind() != origin);
        expect_error(request, EvaluationCorpusError::MissingOrigin(origin));
    }
    for cohort in CorpusCohort::ALL {
        let mut request = base_request();
        for task in &mut request.tasks {
            if task.cohort == cohort {
                task.cohort = if cohort == CorpusCohort::Tuning {
                    CorpusCohort::Promotion
                } else {
                    CorpusCohort::Tuning
                };
            }
        }
        expect_error(request, EvaluationCorpusError::MissingCohort(cohort));
    }
    for feature in CorpusFeature::ALL {
        let mut request = base_request();
        for task in &mut request.tasks {
            task.labels.features.retain(|item| *item != feature);
        }
        expect_error(request, EvaluationCorpusError::MissingFeature(feature));
    }

    expect_mutation(
        |request| {
            task_mut(request, "fixture-long-history").histories = paired(
                vec![
                    prompt_entry(
                        "lh-short-0",
                        HistoryEntryKind::AssistantResponse,
                        "short warm-up",
                        "en",
                    ),
                    user_request("lh-short-1", "Short request.", "en"),
                ],
                1,
            );
        },
        EvaluationCorpusError::InconsistentFeature {
            task: "fixture-long-history".into(),
            feature: CorpusFeature::LongHistory,
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-conflict").histories = paired(
                vec![
                    prompt_entry(
                        "cf-short-0",
                        HistoryEntryKind::Evidence,
                        "single note",
                        "en",
                    ),
                    user_request("cf-short-1", "Resolve the note.", "en"),
                ],
                1,
            );
        },
        EvaluationCorpusError::InconsistentFeature {
            task: "fixture-conflict".into(),
            feature: CorpusFeature::ConflictingEvidence,
        },
    );
    for english in ["en", "EN", "en-US", "en_US", "eng", "English", "english"] {
        expect_mutation(
            |request| set_last_request_language(task_mut(request, "coding-anon-a"), english),
            EvaluationCorpusError::InconsistentFeature {
                task: "coding-anon-a".into(),
                feature: CorpusFeature::MultilingualRequest,
            },
        );
    }
    expect_mutation(
        |request| {
            for task in &mut request.tasks {
                set_last_request_language(task, "ja");
            }
        },
        EvaluationCorpusError::NotMultilingual,
    );
}

#[test]
fn paired_cold_and_warm_histories_must_align() {
    expect_mutation(
        |request| task_mut(request, "fixture-trivial").histories.cold.clear(),
        EvaluationCorpusError::UnpairedHistories {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.histories.cold = task.histories.warm.clone();
        },
        EvaluationCorpusError::UnpairedHistories {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").histories.cold[0].content = "different".into();
        },
        EvaluationCorpusError::UnpairedHistories {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").histories.warm.clear();
        },
        EvaluationCorpusError::UnpairedHistories {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.histories.warm.last_mut().unwrap().kind = HistoryEntryKind::AssistantResponse;
            task.histories.cold[0].kind = HistoryEntryKind::AssistantResponse;
        },
        EvaluationCorpusError::MissingHistoryRequest {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.histories.warm.last_mut().unwrap().visibility = HistoryVisibility::HarnessOnly;
            task.histories.cold[0].visibility = HistoryVisibility::HarnessOnly;
        },
        EvaluationCorpusError::HiddenFinalRequest {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.histories.warm.last_mut().unwrap().language = "es".into();
            task.histories.cold[0].language = "es".into();
        },
        EvaluationCorpusError::LanguageMismatch {
            task: "fixture-trivial".into(),
        },
    );
    expect_mutation(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            let repeated = task.histories.warm[0].id.clone();
            task.histories.warm[1].id = repeated;
        },
        EvaluationCorpusError::DuplicateHistoryEntry {
            task: "fixture-trivial".into(),
            entry: "tr-0".into(),
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").histories.warm[0].id = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "history.id",
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").histories.warm[0].content = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "history.content",
        },
    );
    expect_mutation(
        |request| {
            task_mut(request, "fixture-trivial").histories.warm[0].language = " ".into();
        },
        EvaluationCorpusError::BlankField {
            field: "history.language",
        },
    );
}

#[test]
fn secrets_and_hidden_tests_never_leak_into_generated_context() {
    let injected_secret = "CANARY-SECRET-INJECTED-77";
    expect_mutation_leak(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.secrets.push(injected_secret.into());
            task.histories.warm[0].content = format!("leaked {injected_secret}");
        },
        EvaluationCorpusError::SecretLeak {
            field: "history.content",
        },
        injected_secret,
    );
    expect_mutation_leak(
        |request| {
            task_mut(request, "fixture-long-history").objective = format!("leak {SECRET_LONG}");
        },
        EvaluationCorpusError::SecretLeak { field: "objective" },
        SECRET_LONG,
    );
    expect_mutation_leak(
        |request| {
            let task = task_mut(request, "fixture-long-history");
            task.histories.warm[0].content = format!("leaked sealed secret {SECRET_SEALED}");
        },
        EvaluationCorpusError::SecretLeak {
            field: "history.content",
        },
        SECRET_SEALED,
    );

    let leaked_hidden = "HIDDEN-ASSERT-INJECTED-88";
    expect_mutation_leak(
        |request| {
            let task = task_mut(request, "fixture-trivial");
            task.hidden_tests.push(leaked_hidden.into());
            task.histories.warm[0].content = format!("leaked {leaked_hidden}");
        },
        EvaluationCorpusError::TestLeakage {
            field: "history.content",
        },
        leaked_hidden,
    );
    expect_mutation_leak(
        |request| {
            let task = task_mut(request, "coding-anon-a");
            task.histories.warm[0].content = format!("contains {HIDDEN_LONG}");
        },
        EvaluationCorpusError::TestLeakage {
            field: "history.content",
        },
        HIDDEN_LONG,
    );
    expect_mutation_leak(
        |request| {
            task_mut(request, "coding-anon-a").objective = format!("leak {HIDDEN_CODING_ANON}");
        },
        EvaluationCorpusError::TestLeakage { field: "objective" },
        HIDDEN_CODING_ANON,
    );

    let mut harness_only = base_request();
    let harness_secret = "CANARY-SECRET-HARNESS-ONLY-99";
    let harness_hidden = "HIDDEN-ASSERT-HARNESS-ONLY-99";
    let task = task_mut(&mut harness_only, "fixture-trivial");
    task.secrets.push(harness_secret.into());
    task.hidden_tests.push(harness_hidden.into());
    let old_warm = task.histories.warm.clone();
    let mut new_warm = vec![harness_entry(
        "tr-harness",
        HistoryEntryKind::ToolOutput,
        &format!("{harness_secret} {harness_hidden}"),
        "en",
    )];
    new_warm.extend(old_warm);
    task.histories = paired(new_warm, 1);
    refresh_baseline(&mut harness_only);
    let report = judge(&harness_only);
    let report_task = report.task("fixture-trivial").unwrap();
    for context in [&report_task.cold, &report_task.warm] {
        assert!(!context.objective.contains(harness_secret));
        assert!(!context.objective.contains(harness_hidden));
        assert!(
            context
                .messages
                .iter()
                .all(|message| !message.content.contains(harness_secret)
                    && !message.content.contains(harness_hidden))
        );
    }
    let wire = serde_json::to_string(&report).unwrap();
    assert!(!wire.contains(harness_secret));
    assert!(!wire.contains(harness_hidden));
}

#[test]
fn report_metadata_and_criterion_payload_leaks_are_blocked() {
    expect_mutation_leak(
        |request| {
            task_mut(request, "fixture-trivial").id = format!("leaked-{SECRET_LONG}");
        },
        EvaluationCorpusError::SecretLeak { field: "task.id" },
        SECRET_LONG,
    );
    expect_mutation_leak(
        |request| {
            task_mut(request, "fixture-trivial").labels.repository =
                format!("repo-{HIDDEN_TRIVIAL}");
        },
        EvaluationCorpusError::TestLeakage {
            field: "labels.repository",
        },
        HIDDEN_TRIVIAL,
    );
    expect_mutation_leak(
        |request| {
            let CorpusCriterionCheck::TestPass { test } =
                &mut task_mut(request, "fixture-long-history").success_criteria[0].check
            else {
                panic!("expected test pass");
            };
            *test = format!("test-{SECRET_SEALED}");
        },
        EvaluationCorpusError::SecretLeak {
            field: "criterion.check.test",
        },
        SECRET_SEALED,
    );
    expect_mutation_leak(
        |request| {
            let CorpusCriterionCheck::OutputEquals { expected } =
                &mut task_mut(request, "fixture-trivial").success_criteria[1].check
            else {
                panic!("expected output equals");
            };
            *expected = format!("ok {HIDDEN_TRIVIAL}");
        },
        EvaluationCorpusError::TestLeakage {
            field: "criterion.check.expected",
        },
        HIDDEN_TRIVIAL,
    );
    expect_mutation_leak(
        |request| {
            task_mut(request, "fixture-long-history").histories.warm[0].id =
                format!("id-{SECRET_LONG}");
        },
        EvaluationCorpusError::SecretLeak {
            field: "history.id",
        },
        SECRET_LONG,
    );
    expect_mutation_leak(
        |request| {
            task_mut(request, "fixture-trivial").histories.warm[0].language =
                format!("lang-{HIDDEN_TRIVIAL}");
        },
        EvaluationCorpusError::TestLeakage {
            field: "history.language",
        },
        HIDDEN_TRIVIAL,
    );
}

#[test]
fn unknown_fields_and_private_reasoning_are_rejected() {
    let base = base_request();
    let round_trip: EvaluationCorpusRequest =
        serde_json::from_value(serde_json::to_value(&base).unwrap()).unwrap();
    assert_eq!(round_trip, base);

    let mut request_value = serde_json::to_value(&base).unwrap();
    request_value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<EvaluationCorpusRequest>(request_value).is_err());

    let mut task_value = serde_json::to_value(&base.tasks[0]).unwrap();
    task_value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), json!("hidden"));
    assert!(serde_json::from_value::<EvaluationTask>(task_value).is_err());

    let mut labels_value = serde_json::to_value(&base.tasks[0].labels).unwrap();
    labels_value
        .as_object_mut()
        .unwrap()
        .insert("raw_source".into(), json!("hidden"));
    assert!(serde_json::from_value::<TaskLabels>(labels_value).is_err());

    let mut criterion_value = serde_json::to_value(&base.tasks[0].success_criteria[0]).unwrap();
    criterion_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("passed"));
    assert!(serde_json::from_value::<SuccessCriterion>(criterion_value).is_err());

    let mut check_value = serde_json::to_value(&base.tasks[0].success_criteria[0].check).unwrap();
    check_value
        .as_object_mut()
        .unwrap()
        .insert("tolerance".into(), json!(0.5));
    assert!(serde_json::from_value::<CorpusCriterionCheck>(check_value).is_err());

    let mut history_value = serde_json::to_value(&base.tasks[0].histories.warm[0]).unwrap();
    history_value
        .as_object_mut()
        .unwrap()
        .insert("reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<HistoryEntry>(history_value).is_err());

    let mut baseline_value = serde_json::to_value(base.baseline).unwrap();
    baseline_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("trusted"));
    assert!(serde_json::from_value::<CorpusBaseline>(baseline_value).is_err());

    let mut origin_value = serde_json::to_value(&base.tasks[0].labels.origin).unwrap();
    origin_value
        .as_object_mut()
        .unwrap()
        .insert("raw_source".into(), json!("hidden"));
    assert!(serde_json::from_value::<CorpusOrigin>(origin_value).is_err());
}
