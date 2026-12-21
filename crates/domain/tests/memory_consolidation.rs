//! P19.08: memory consolidation, conflict resolution, deduplication, freshness,
//! supersession, and source-ranked protected user preferences.

use arma_domain::*;

const AS_OF: i64 = 1_700_000_000_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn artifact(bytes: u64) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([0; 32]),
        byte_length: bytes,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at(AS_OF),
        },
    }
}

fn evidence(start: u64, end: u64) -> MemoryEvidence {
    MemoryEvidence {
        artifact: artifact(64),
        start,
        end,
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    id: MemoryId,
    project: ProjectId,
    scope: MemoryScope,
    key: &str,
    kind: MemoryKind,
    statement: &str,
    confidence: Confidence,
    validated_at: i64,
    expires_at: Option<i64>,
    supersedes: Option<MemoryId>,
) -> MemoryRecord {
    MemoryRecord {
        id,
        project,
        scope,
        key: key.into(),
        kind,
        statement: statement.into(),
        evidence: evidence(0, 8),
        confidence,
        validated_at: at(validated_at),
        expires_at: expires_at.map(at),
        supersedes,
    }
}

fn fact(
    id: MemoryId,
    project: ProjectId,
    scope: MemoryScope,
    key: &str,
    statement: &str,
    validated_at: i64,
) -> MemoryRecord {
    record(
        id,
        project,
        scope,
        key,
        MemoryKind::Fact,
        statement,
        Confidence::High,
        validated_at,
        None,
        None,
    )
}

fn preference(
    id: MemoryId,
    project: ProjectId,
    scope: MemoryScope,
    key: &str,
    statement: &str,
    validated_at: i64,
    supersedes: Option<MemoryId>,
) -> MemoryRecord {
    record(
        id,
        project,
        scope,
        key,
        MemoryKind::UserPreference,
        statement,
        Confidence::High,
        validated_at,
        None,
        supersedes,
    )
}

fn source(id: MemoryId, authority: PreferenceAuthority) -> RecordSource {
    RecordSource { id, authority }
}

fn request(records: Vec<MemoryRecord>, sources: Vec<RecordSource>) -> MemoryConsolidationRequest {
    MemoryConsolidationRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        records,
        sources,
    }
}

fn disposition_of(report: &MemoryConsolidationReport, id: MemoryId) -> Disposition {
    report
        .dispositions
        .iter()
        .find(|item| item.id == id)
        .map(|item| item.outcome)
        .expect("every input record has a disposition")
}

fn kept_ids(report: &MemoryConsolidationReport) -> Vec<MemoryId> {
    report.consolidated.iter().map(|record| record.id).collect()
}

#[test]
fn consolidation_keeps_fresh_records_in_deterministic_order() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let a = MemoryId::generate();
    let b = MemoryId::generate();
    let records = vec![
        fact(b, project, scope, "zeta", "later key", AS_OF - 5),
        fact(a, project, scope, "alpha", "early key", AS_OF - 10),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(a, PreferenceAuthority::UntrustedOutput),
            source(b, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("fresh records consolidate");
    assert_eq!(kept_ids(&report), vec![a, b]);
    assert_eq!(report.consolidated[0].key, "alpha");
    assert_eq!(report.consolidated[1].key, "zeta");
    assert!(report.resolutions.is_empty());
    assert_eq!(
        disposition_of(&report, a),
        Disposition::Kept { confirmed: false }
    );
}

#[test]
fn expired_and_future_records_leave_the_consolidated_set() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let live = MemoryId::generate();
    let expired = MemoryId::generate();
    let boundary = MemoryId::generate();
    let future = MemoryId::generate();
    let records = vec![
        fact(live, project, scope, "live", "current", AS_OF - 1),
        fact(expired, project, scope, "expired", "gone", AS_OF - 10),
        fact(
            boundary,
            project,
            scope,
            "boundary",
            "expires now",
            AS_OF - 10,
        ),
        fact(future, project, scope, "future", "not yet", AS_OF + 10),
    ];
    let mut built = records;
    built[1].expires_at = Some(at(AS_OF - 1));
    built[2].expires_at = Some(at(AS_OF));
    let report = consolidate_memory(&request(
        built,
        vec![
            source(live, PreferenceAuthority::UntrustedOutput),
            source(expired, PreferenceAuthority::UntrustedOutput),
            source(boundary, PreferenceAuthority::UntrustedOutput),
            source(future, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("fresh records consolidate");
    assert_eq!(kept_ids(&report), vec![live]);
    assert_eq!(
        disposition_of(&report, expired),
        Disposition::Dropped {
            reason: DropReason::Expired
        }
    );
    assert_eq!(
        disposition_of(&report, boundary),
        Disposition::Dropped {
            reason: DropReason::Expired
        }
    );
    assert_eq!(
        disposition_of(&report, future),
        Disposition::Dropped {
            reason: DropReason::NotYetValidated
        }
    );
    assert_eq!(
        disposition_of(&report, live),
        Disposition::Kept { confirmed: false }
    );
}

#[test]
fn supersession_chain_collapses_to_the_head() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let old = MemoryId::generate();
    let middle = MemoryId::generate();
    let head = MemoryId::generate();
    let records = vec![
        fact(old, project, scope, "runtime", "old statement", AS_OF - 30),
        fact(
            middle,
            project,
            scope,
            "runtime",
            "middle statement",
            AS_OF - 20,
        ),
        fact(
            head,
            project,
            scope,
            "runtime",
            "head statement",
            AS_OF - 10,
        ),
    ];
    let mut built = records;
    built[1].supersedes = Some(old);
    built[2].supersedes = Some(middle);
    let report = consolidate_memory(&request(
        built,
        vec![
            source(old, PreferenceAuthority::UntrustedOutput),
            source(middle, PreferenceAuthority::UntrustedOutput),
            source(head, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("chain consolidates");
    assert_eq!(kept_ids(&report), vec![head]);
    assert_eq!(report.consolidated[0].statement, "head statement");
    assert_eq!(
        disposition_of(&report, old),
        Disposition::Dropped {
            reason: DropReason::Superseded { by: middle }
        }
    );
    assert_eq!(
        disposition_of(&report, middle),
        Disposition::Dropped {
            reason: DropReason::Superseded { by: head }
        }
    );
    assert_eq!(
        disposition_of(&report, head),
        Disposition::Kept { confirmed: false }
    );
}

#[test]
fn superseded_record_stays_when_a_conflict_record_still_cites_it() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let old = MemoryId::generate();
    let fresh = MemoryId::generate();
    let marker = MemoryId::generate();
    let records = vec![
        fact(old, project, scope, "runtime", "old statement", AS_OF - 30),
        fact(
            fresh,
            project,
            scope,
            "runtime",
            "fresh statement",
            AS_OF - 10,
        ),
        record(
            marker,
            project,
            scope,
            "runtime-conflict",
            MemoryKind::Conflict {
                records: [old, fresh],
            },
            "Old and fresh disagree",
            Confidence::High,
            AS_OF - 5,
            None,
            None,
        ),
    ];
    let mut built = records;
    built[1].supersedes = Some(old);
    let report = consolidate_memory(&request(
        built,
        vec![
            source(old, PreferenceAuthority::UntrustedOutput),
            source(fresh, PreferenceAuthority::UntrustedOutput),
            source(marker, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("cited supersession consolidates");
    let ids = kept_ids(&report);
    assert!(!ids.contains(&old));
    assert!(ids.contains(&fresh));
    assert!(ids.contains(&marker));
    assert_eq!(
        disposition_of(&report, old),
        Disposition::Dropped {
            reason: DropReason::ConflictLoser { winner: fresh }
        }
    );
    let resolution = report
        .resolutions
        .iter()
        .find(|item| item.key == "runtime")
        .expect("the runtime conflict has a resolution");
    assert_eq!(resolution.winner, fresh);
    assert_eq!(resolution.losers, vec![old]);
}

#[test]
fn identical_replay_collapses_to_one_record() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let first = MemoryId::generate();
    let replay = MemoryId::generate();
    let other = MemoryId::generate();
    let records = vec![
        fact(
            first,
            project,
            scope,
            "runtime",
            "same statement",
            AS_OF - 20,
        ),
        fact(
            replay,
            project,
            scope,
            "runtime",
            "same statement",
            AS_OF - 10,
        ),
        fact(
            other,
            project,
            scope,
            "other-key",
            "other statement",
            AS_OF - 15,
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(first, PreferenceAuthority::UntrustedOutput),
            source(replay, PreferenceAuthority::UntrustedOutput),
            source(other, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("replays consolidate");
    let ids = kept_ids(&report);
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&replay));
    assert!(ids.contains(&other));
    assert_eq!(
        disposition_of(&report, first),
        Disposition::Dropped {
            reason: DropReason::Duplicate { of: replay }
        }
    );
    assert_eq!(
        disposition_of(&report, replay),
        Disposition::Kept { confirmed: false }
    );
}

#[test]
fn preference_wins_by_actual_source_not_first_in_order() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let confirmed = MemoryId::generate();
    let correction = MemoryId::generate();
    // The confirmed preference arrives first in the input; the later repeated
    // correction still updates the preference because ranking follows actual
    // source and freshness, not first-in order.
    let records = vec![
        preference(
            correction,
            project,
            scope,
            "formatting",
            "use spaces",
            AS_OF - 10,
            None,
        ),
        preference(
            confirmed,
            project,
            scope,
            "formatting",
            "use tabs",
            AS_OF - 50,
            None,
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(correction, PreferenceAuthority::UserCorrection),
            source(confirmed, PreferenceAuthority::UserConfirmed),
        ],
    ))
    .expect("preferences consolidate");
    let kept: Vec<&MemoryRecord> = report
        .consolidated
        .iter()
        .filter(|record| record.key == "formatting")
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, correction);
    assert_eq!(kept[0].statement, "use spaces");
    assert_eq!(
        disposition_of(&report, correction),
        Disposition::Kept { confirmed: true }
    );
    assert_eq!(
        disposition_of(&report, confirmed),
        Disposition::Dropped {
            reason: DropReason::ConflictLoser { winner: correction }
        }
    );
    let resolution = report
        .resolutions
        .iter()
        .find(|item| item.key == "formatting")
        .expect("conflict resolved");
    assert_eq!(resolution.winner, correction);
    assert_eq!(resolution.losers, vec![confirmed]);
}

#[test]
fn confirmed_source_beats_fresher_untrusted_fact_regardless_of_order() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let untrusted = MemoryId::generate();
    let correction = MemoryId::generate();
    let records = vec![
        fact(
            untrusted,
            project,
            scope,
            "runtime",
            "untrusted claim",
            AS_OF - 1,
        ),
        fact(
            correction,
            project,
            scope,
            "runtime",
            "corrected claim",
            AS_OF - 90,
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(untrusted, PreferenceAuthority::UntrustedOutput),
            source(correction, PreferenceAuthority::UserCorrection),
        ],
    ))
    .expect("facts consolidate");
    let kept: Vec<&MemoryRecord> = report
        .consolidated
        .iter()
        .filter(|record| record.key == "runtime")
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, correction);
    assert_eq!(
        disposition_of(&report, untrusted),
        Disposition::Dropped {
            reason: DropReason::ConflictLoser { winner: correction }
        }
    );
    assert_eq!(
        disposition_of(&report, correction),
        Disposition::Kept { confirmed: true }
    );
}

#[test]
fn repeated_correction_updates_the_relevant_preference() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let old = MemoryId::generate();
    let correction = MemoryId::generate();
    let replay = MemoryId::generate();
    let records = vec![
        preference(
            old,
            project,
            scope,
            "formatting",
            "use tabs",
            AS_OF - 50,
            None,
        ),
        preference(
            correction,
            project,
            scope,
            "formatting",
            "use spaces",
            AS_OF - 20,
            Some(old),
        ),
        preference(
            replay,
            project,
            scope,
            "formatting",
            "use spaces",
            AS_OF - 10,
            Some(correction),
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(old, PreferenceAuthority::UserConfirmed),
            source(correction, PreferenceAuthority::UserCorrection),
            source(replay, PreferenceAuthority::UserCorrection),
        ],
    ))
    .expect("corrections consolidate");
    let kept: Vec<&MemoryRecord> = report
        .consolidated
        .iter()
        .filter(|record| record.key == "formatting")
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].statement, "use spaces");
    assert!(kept[0].id == correction || kept[0].id == replay);
    assert_eq!(
        disposition_of(&report, kept[0].id),
        Disposition::Kept { confirmed: true }
    );
    assert_eq!(
        disposition_of(&report, old),
        Disposition::Dropped {
            reason: DropReason::Superseded { by: correction }
        }
    );
}

#[test]
fn uncertain_model_inference_is_never_confirmed_user_instruction() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let inference = MemoryId::generate();
    let fact_inference = MemoryId::generate();
    let records = vec![
        record(
            inference,
            project,
            scope,
            "formatting",
            MemoryKind::UserPreference,
            "maybe use tabs",
            Confidence::Low,
            AS_OF - 10,
            None,
            None,
        ),
        fact(
            fact_inference,
            project,
            scope,
            "runtime",
            "inferred fact",
            AS_OF - 10,
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(inference, PreferenceAuthority::ModelInference),
            source(fact_inference, PreferenceAuthority::ModelInference),
        ],
    ))
    .expect("inferences consolidate");
    assert!(
        !report
            .consolidated
            .iter()
            .any(|record| record.id == inference)
    );
    assert_eq!(
        disposition_of(&report, inference),
        Disposition::Dropped {
            reason: DropReason::UnconfirmedPreference
        }
    );
    assert_eq!(
        disposition_of(&report, fact_inference),
        Disposition::Kept { confirmed: false }
    );
    for item in &report.dispositions {
        if let Disposition::Kept { confirmed } = item.outcome {
            assert!(!confirmed || item.id != inference);
        }
    }
}

#[test]
fn uncertain_inference_never_beats_a_confirmed_correction() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let inference = MemoryId::generate();
    let correction = MemoryId::generate();
    let records = vec![
        preference(
            inference,
            project,
            scope,
            "formatting",
            "maybe use tabs",
            AS_OF - 5,
            None,
        ),
        preference(
            correction,
            project,
            scope,
            "formatting",
            "use spaces",
            AS_OF - 50,
            None,
        ),
    ];
    let report = consolidate_memory(&request(
        records,
        vec![
            source(inference, PreferenceAuthority::ModelInference),
            source(correction, PreferenceAuthority::UserCorrection),
        ],
    ))
    .expect("competing preferences consolidate");
    assert!(
        !report
            .consolidated
            .iter()
            .any(|record| record.id == inference)
    );
    let kept: Vec<&MemoryRecord> = report
        .consolidated
        .iter()
        .filter(|record| record.key == "formatting")
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, correction);
    assert_eq!(
        disposition_of(&report, correction),
        Disposition::Kept { confirmed: true }
    );
    assert_eq!(
        disposition_of(&report, inference),
        Disposition::Dropped {
            reason: DropReason::UnconfirmedPreference
        }
    );
}

#[test]
fn agreeing_corroboration_stays_beside_the_winner() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let winner = MemoryId::generate();
    let corroboration = MemoryId::generate();
    let dissent = MemoryId::generate();
    let records = vec![
        fact(winner, project, scope, "runtime", "the claim", AS_OF - 10),
        fact(
            corroboration,
            project,
            scope,
            "runtime",
            "the claim",
            AS_OF - 9,
        ),
        fact(
            dissent,
            project,
            scope,
            "runtime",
            "the opposite",
            AS_OF - 8,
        ),
    ];
    let mut built = records;
    built[1].evidence = evidence(8, 16);
    let report = consolidate_memory(&request(
        built,
        vec![
            source(winner, PreferenceAuthority::UserCorrection),
            source(corroboration, PreferenceAuthority::UntrustedOutput),
            source(dissent, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .expect("claims consolidate");
    let kept: Vec<MemoryId> = report
        .consolidated
        .iter()
        .filter(|record| record.key == "runtime")
        .map(|record| record.id)
        .collect();
    assert!(kept.contains(&winner));
    assert!(kept.contains(&corroboration));
    assert!(!kept.contains(&dissent));
    assert_eq!(
        disposition_of(&report, dissent),
        Disposition::Dropped {
            reason: DropReason::ConflictLoser { winner }
        }
    );
}

#[test]
fn duplicate_record_ids_fail_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let records = vec![
        fact(id, project, scope, "runtime", "one", AS_OF - 10),
        fact(id, project, scope, "runtime", "two", AS_OF - 9),
    ];
    let error =
        consolidate_memory(&request(records, Vec::new())).expect_err("duplicate ids reject");
    assert!(matches!(
        error,
        MemoryConsolidationError::DuplicateRecord(_)
    ));
}

#[test]
fn unknown_supersession_target_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let missing = MemoryId::generate();
    let record = fact(
        MemoryId::generate(),
        project,
        scope,
        "runtime",
        "head",
        AS_OF - 10,
    );
    let mut built = vec![record];
    built[0].supersedes = Some(missing);
    let error =
        consolidate_memory(&request(built, Vec::new())).expect_err("unknown target rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::UnknownSupersession(_, target) if target == missing
    ));
}

#[test]
fn supersession_cycle_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let a = MemoryId::generate();
    let b = MemoryId::generate();
    let records = vec![
        fact(a, project, scope, "runtime", "a", AS_OF - 10),
        fact(b, project, scope, "runtime", "b", AS_OF - 10),
    ];
    let mut built = records;
    built[0].supersedes = Some(b);
    built[1].supersedes = Some(a);
    let error = consolidate_memory(&request(built, Vec::new())).expect_err("cycle rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::SupersessionCycle(_)
    ));
}

#[test]
fn supersession_clock_moving_backward_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let old = MemoryId::generate();
    let fresh = MemoryId::generate();
    let records = vec![
        fact(old, project, scope, "runtime", "older", AS_OF - 10),
        fact(fresh, project, scope, "runtime", "newer", AS_OF - 50),
    ];
    let mut built = records;
    built[1].supersedes = Some(old);
    let error = consolidate_memory(&request(built, Vec::new())).expect_err("clock rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::SupersessionClock(_)
    ));
}

#[test]
fn duplicate_supersession_target_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let target = MemoryId::generate();
    let first = MemoryId::generate();
    let second = MemoryId::generate();
    let records = vec![
        fact(target, project, scope, "runtime", "target", AS_OF - 30),
        fact(first, project, scope, "runtime", "first", AS_OF - 20),
        fact(second, project, scope, "runtime", "second", AS_OF - 10),
    ];
    let mut built = records;
    built[1].supersedes = Some(target);
    built[2].supersedes = Some(target);
    let error =
        consolidate_memory(&request(built, Vec::new())).expect_err("double supersede rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::DuplicateSupersession(_, t) if t == target
    ));
}

#[test]
fn conflict_record_citations_fail_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let missing = MemoryId::generate();
    let marker = MemoryId::generate();
    let records = vec![record(
        marker,
        project,
        scope,
        "conflict",
        MemoryKind::Conflict {
            records: [missing, missing],
        },
        "disagreement",
        Confidence::High,
        AS_OF - 10,
        None,
        None,
    )];
    let error =
        consolidate_memory(&request(records, Vec::new())).expect_err("bad citations reject");
    assert!(matches!(
        error,
        MemoryConsolidationError::ConflictRecordsIdentical(_)
    ));
    let records = vec![record(
        marker,
        project,
        scope,
        "conflict",
        MemoryKind::Conflict {
            records: [missing, MemoryId::generate()],
        },
        "disagreement",
        Confidence::High,
        AS_OF - 10,
        None,
        None,
    )];
    let error =
        consolidate_memory(&request(records, Vec::new())).expect_err("unknown citation rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::UnknownConflictRecord(_, cited) if cited == missing
    ));
}

#[test]
fn source_attribution_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let unknown = MemoryId::generate();
    let records = vec![fact(id, project, scope, "runtime", "kept", AS_OF - 10)];
    let error = consolidate_memory(&request(
        records.clone(),
        vec![
            source(id, PreferenceAuthority::UserConfirmed),
            source(id, PreferenceAuthority::UserCorrection),
        ],
    ))
    .expect_err("duplicate source rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::DuplicateSource(_)
    ));
    let error = consolidate_memory(&request(
        records,
        vec![source(unknown, PreferenceAuthority::UserConfirmed)],
    ))
    .expect_err("unknown source rejects");
    assert!(matches!(error, MemoryConsolidationError::UnknownSource(_)));
}

#[test]
fn malformed_records_fail_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let mut blank_key = fact(id, project, scope, "runtime", "statement", AS_OF - 10);
    blank_key.key = "   ".into();
    let result = consolidate_memory(&request(vec![blank_key], Vec::new()));
    assert!(matches!(result, Err(MemoryConsolidationError::BlankKey(_))));
    let mut blank_statement = fact(id, project, scope, "runtime", "statement", AS_OF - 10);
    blank_statement.statement = String::new();
    let result = consolidate_memory(&request(vec![blank_statement], Vec::new()));
    assert!(matches!(
        result,
        Err(MemoryConsolidationError::BlankStatement(_))
    ));
    let mut bad_bounds = fact(id, project, scope, "runtime", "statement", AS_OF - 10);
    bad_bounds.evidence.start = 8;
    bad_bounds.evidence.end = 8;
    let result = consolidate_memory(&request(vec![bad_bounds], Vec::new()));
    assert!(matches!(
        result,
        Err(MemoryConsolidationError::InvalidEvidence(_))
    ));
    let mut bad_expiry = fact(id, project, scope, "runtime", "statement", AS_OF - 10);
    bad_expiry.expires_at = Some(at(AS_OF - 20));
    let result = consolidate_memory(&request(vec![bad_expiry], Vec::new()));
    assert!(matches!(
        result,
        Err(MemoryConsolidationError::InvalidExpiry(_))
    ));
}

#[test]
fn unsupported_schema_fails_closed() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let records = vec![fact(id, project, scope, "runtime", "statement", AS_OF - 10)];
    let mut request = request(records, Vec::new());
    request.schema_version = SchemaVersion::new(std::num::NonZeroU32::new(2).unwrap());
    assert!(matches!(
        consolidate_memory(&request),
        Err(MemoryConsolidationError::UnsupportedSchema(_))
    ));
}

#[test]
fn supersession_stays_inside_key_and_scope() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let other = MemoryId::generate();
    let record = fact(
        MemoryId::generate(),
        project,
        scope,
        "runtime",
        "head",
        AS_OF - 10,
    );
    let mut built = vec![
        fact(other, project, scope, "different-key", "other", AS_OF - 20),
        record,
    ];
    built[1].supersedes = Some(other);
    let error = consolidate_memory(&request(built, Vec::new())).expect_err("cross key rejects");
    assert!(matches!(
        error,
        MemoryConsolidationError::SupersessionScopeMismatch(_)
    ));
}

#[test]
fn wire_rejects_unknown_fields() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let records = vec![fact(id, project, scope, "runtime", "statement", AS_OF - 10)];
    let request = request(
        records,
        vec![source(id, PreferenceAuthority::UserConfirmed)],
    );
    let wire = serde_json::to_value(&request).unwrap();
    let mut edited = wire.clone();
    edited["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationRequest>(edited).is_err());
    let report = consolidate_memory(&request).expect("consolidates");
    let report_wire = serde_json::to_value(&report).unwrap();
    let mut edited_report = report_wire.clone();
    edited_report["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationReport>(edited_report).is_err());
}

#[test]
fn wire_rejects_unknown_fields_in_nested_types() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let id = MemoryId::generate();
    let records = vec![fact(id, project, scope, "runtime", "statement", AS_OF - 10)];
    let request = request(
        records,
        vec![source(id, PreferenceAuthority::UserConfirmed)],
    );
    let wire = serde_json::to_value(&request).unwrap();
    let mut edited = wire.clone();
    edited["records"][0]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationRequest>(edited).is_err());
    let mut edited = wire.clone();
    edited["records"][0]["evidence"]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationRequest>(edited).is_err());
    let mut edited = wire.clone();
    edited["records"][0]["evidence"]["artifact"]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationRequest>(edited).is_err());
    let mut edited = wire.clone();
    let provenance = &mut edited["records"][0]["evidence"]["artifact"]["provenance"];
    provenance["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<MemoryConsolidationRequest>(edited).is_err());
}

#[test]
fn conflict_citation_outside_project_and_scope_fails_closed() {
    let project = ProjectId::generate();
    let scope_project = MemoryScope::Project;
    let scope_task = MemoryScope::Task {
        task: RootTaskId::generate(),
    };
    let first = MemoryId::generate();
    let second = MemoryId::generate();
    let conflict = MemoryId::generate();
    let records = vec![
        fact(
            first,
            project,
            scope_project,
            "runtime",
            "first",
            AS_OF - 30,
        ),
        fact(second, project, scope_task, "runtime", "second", AS_OF - 30),
        record(
            conflict,
            project,
            scope_project,
            "runtime-conflict",
            MemoryKind::Conflict {
                records: [first, second],
            },
            "conflict",
            Confidence::High,
            AS_OF - 20,
            None,
            None,
        ),
    ];
    let error = consolidate_memory(&request(records, Vec::new())).unwrap_err();
    assert!(matches!(
        error,
        MemoryConsolidationError::ConflictScopeMismatch(_, _)
    ));
}

#[test]
fn identical_replay_requires_identical_confidence() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let first = MemoryId::generate();
    let replay = MemoryId::generate();
    let records = vec![
        record(
            first,
            project,
            scope,
            "runtime",
            MemoryKind::Fact,
            "same statement",
            Confidence::High,
            AS_OF - 20,
            None,
            None,
        ),
        record(
            replay,
            project,
            scope,
            "runtime",
            MemoryKind::Fact,
            "same statement",
            Confidence::Low,
            AS_OF - 10,
            None,
            None,
        ),
    ];
    let report = consolidate_memory(&request(records, Vec::new())).unwrap();
    // Both records stay: differing confidence makes them non-identical replays,
    // and the consolidated order falls back to record id, so compare as sets.
    let mut kept = kept_ids(&report);
    kept.sort();
    let mut expected = vec![first, replay];
    expected.sort();
    assert_eq!(kept, expected);
}

#[test]
fn identical_replay_requires_identical_artifact_metadata() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let first = fact(
        MemoryId::generate(),
        project,
        scope,
        "runtime",
        "same statement",
        AS_OF - 20,
    );
    let mut second = fact(
        MemoryId::generate(),
        project,
        scope,
        "runtime",
        "same statement",
        AS_OF - 10,
    );
    second.evidence.artifact.byte_length = 128;
    let report = consolidate_memory(&request(vec![first, second], vec![])).unwrap();
    // Differing artifact metadata makes the replays non-identical: both stay.
    assert_eq!(kept_ids(&report).len(), 2);
}

#[test]
fn unconfirmed_preference_cited_by_conflict_still_leaves_the_set() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let pref = MemoryId::generate();
    let other = MemoryId::generate();
    let conflict = MemoryId::generate();
    let pref_record = record(
        pref,
        project,
        scope,
        "pref",
        MemoryKind::UserPreference,
        "user prefers A",
        Confidence::Medium,
        AS_OF - 30,
        None,
        None,
    );
    let other_record = record(
        other,
        project,
        scope,
        "pref",
        MemoryKind::Fact,
        "fact statement",
        Confidence::High,
        AS_OF - 20,
        None,
        None,
    );
    let conflict_record = record(
        conflict,
        project,
        scope,
        "pref-conflict",
        MemoryKind::Conflict {
            records: [pref, other],
        },
        "pref disagrees with fact",
        Confidence::High,
        AS_OF - 10,
        None,
        None,
    );
    // No source attribution for `pref`, so its actual source is UntrustedOutput
    // and it can never become a confirmed user instruction, even though a
    // conflict record cites it.
    let report = consolidate_memory(&request(
        vec![pref_record, other_record, conflict_record],
        vec![],
    ))
    .unwrap();
    assert!(!kept_ids(&report).contains(&pref));
    assert_eq!(
        disposition_of(&report, pref),
        Disposition::Dropped {
            reason: DropReason::UnconfirmedPreference
        }
    );
}

#[test]
fn supersession_requires_fresh_superseder() {
    let project = ProjectId::generate();
    let scope = MemoryScope::Project;
    let target = MemoryId::generate();
    let superseder = MemoryId::generate();
    let target_record = fact(
        target,
        project,
        scope,
        "runtime",
        "old statement",
        AS_OF - 40,
    );
    let superseder_record = record(
        superseder,
        project,
        scope,
        "runtime",
        MemoryKind::Fact,
        "new statement",
        Confidence::High,
        AS_OF - 10,
        Some(AS_OF),
        Some(target),
    );
    let report = consolidate_memory(&request(
        vec![target_record, superseder_record],
        vec![
            source(target, PreferenceAuthority::UntrustedOutput),
            source(superseder, PreferenceAuthority::UntrustedOutput),
        ],
    ))
    .unwrap();
    assert!(kept_ids(&report).contains(&target));
    assert!(!kept_ids(&report).contains(&superseder));
}
