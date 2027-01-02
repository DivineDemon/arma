use std::num::NonZeroU32;

use arma_domain::*;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn artifact(byte: u8, observed_at: UtcTimestamp) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([byte; 32]),
        byte_length: 16,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at,
        },
    }
}

fn sample() -> DecisionIntake {
    let adopt = AlternativeId::generate();
    let defer = AlternativeId::generate();
    let risk = EvaluationCriterionId::generate();
    let cost = EvaluationCriterionId::generate();
    let primary = DecisionEvidenceId::generate();
    let commit = DecisionEvidenceId::generate();
    let excerpt = DecisionEvidenceId::generate();
    let digest = DecisionEvidenceId::generate();
    let benchmark = DecisionEvidenceId::generate();
    let observed = UtcTimestamp::from_unix_millis(1_700_000_000_000);
    let notes = artifact(9, observed);
    let bench = artifact(10, observed);
    DecisionIntake {
        schema_version: SchemaVersion::V1,
        request: DecisionRequest {
            id: DecisionId::generate(),
            root_task_id: RootTaskId::generate(),
            node_id: Some(StrategyNodeId::generate()),
            question: "Which storage engine should the notes service use?".into(),
            scope: DecisionScope {
                included: vec!["Choose the notes storage engine".into()],
                excluded: vec!["Choose the API framework".into()],
            },
            stakes: vec![Stake {
                id: StakeId::generate(),
                kind: StakeKind::Architecture,
                reversibility: StakeReversibility::CostlyToReverse,
                summary: "A storage change rewrites persisted notes.".into(),
            }],
            alternatives: vec![
                Alternative {
                    id: adopt,
                    name: "sqlite".into(),
                    summary: "Store notes in a local SQLite file.".into(),
                },
                Alternative {
                    id: defer,
                    name: "json-files".into(),
                    summary: "Keep one JSON file per note.".into(),
                },
            ],
            criteria: vec![
                EvaluationCriterion {
                    id: risk,
                    dimension: CriterionDimension::Risk,
                    name: "durability".into(),
                    statement: "A crash must not lose a committed note.".into(),
                },
                EvaluationCriterion {
                    id: cost,
                    dimension: CriterionDimension::Cost,
                    name: "operational-cost".into(),
                    statement: "The engine must run without a separate server.".into(),
                },
            ],
            admissible_evidence: [
                AdmissibleEvidenceClass::PrimarySource,
                AdmissibleEvidenceClass::CommitOrVersion,
                AdmissibleEvidenceClass::QuotedExcerpt,
                AdmissibleEvidenceClass::ArtifactDigest,
                AdmissibleEvidenceClass::Benchmark,
            ]
            .into(),
        },
        rationale: "SQLite matches the durability criterion and the local benchmark.".into(),
        recommendation: Some(adopt),
        evidence: vec![
            DecisionEvidence {
                id: primary,
                source: EvidenceKind::PrimarySource {
                    locator: "https://sqlite.org/atomiccommit.html".into(),
                    observed_at: observed,
                },
                claim: "SQLite documents atomic commits.".into(),
            },
            DecisionEvidence {
                id: commit,
                source: EvidenceKind::CommitOrVersion {
                    revision: "sqlite-3.46.0".into(),
                },
                claim: "The citation is pinned to SQLite 3.46.0.".into(),
            },
            DecisionEvidence {
                id: excerpt,
                source: EvidenceKind::QuotedExcerpt {
                    locator: "docs/storage.md".into(),
                    start: 0,
                    end: 12,
                    quote: "use sqlite".into(),
                },
                claim: "The notes spec names SQLite.".into(),
            },
            DecisionEvidence {
                id: digest,
                source: EvidenceKind::ArtifactDigest { artifact: notes },
                claim: "The crash fixture retained the committed note.".into(),
            },
            DecisionEvidence {
                id: benchmark,
                source: EvidenceKind::Benchmark {
                    name: "notes-write".into(),
                    artifact: Some(bench),
                },
                claim: "Local writes stayed within the latency budget.".into(),
            },
        ],
        dissent: vec![Dissent {
            id: DissentId::generate(),
            author: AgentId::generate(),
            statement: "JSON files avoid a native dependency on this platform.".into(),
            alternative_id: Some(defer),
            criterion_id: Some(risk),
            evidence_ids: vec![digest],
        }],
        conflicts: vec![ConflictOfInterest {
            id: ConflictOfInterestId::generate(),
            member: AgentId::generate(),
            role: Role::Researcher,
            interest: "Maintains a SQLite binding used by the sqlite option.".into(),
            alternative_id: Some(adopt),
        }],
        uncertainty: vec![Uncertainty {
            id: UncertaintyId::generate(),
            unknown: "Production write volume is not measured.".into(),
            confidence: Confidence::Low,
            bound: "No production trace is in the evidence set.".into(),
        }],
        materiality: Materiality {
            reopen_when: vec!["A supported platform cannot link SQLite.".into()],
            material_criteria: [risk].into(),
            min_cited_evidence: 1,
        },
        falsifiers: vec![
            Falsifier {
                id: FalsifierId::generate(),
                observation: "A committed note is missing after a crash.".into(),
                target: FalsifierTarget::Conclusion {},
            },
            Falsifier {
                id: FalsifierId::generate(),
                observation: "The notes service no longer owns storage.".into(),
                target: FalsifierTarget::Scope {
                    assumption: "Choose the notes storage engine".into(),
                },
            },
            Falsifier {
                id: FalsifierId::generate(),
                observation: "JSON files survive a crash with the same durability.".into(),
                target: FalsifierTarget::Alternative { id: defer },
            },
        ],
        supersedes: Some(DecisionId::generate()),
    }
}

fn assert_no_private_keys(value: &serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_private_keys(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                assert!(!PRIVATE_KEYS.contains(&key.as_str()), "{key}");
                assert_no_private_keys(child);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn reject_extra(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut edited = wire.clone();
    edit(&mut edited);
    assert!(serde_json::from_value::<DecisionIntake>(edited).is_err());
}

#[test]
fn scoped_record_round_trips_and_keeps_disagreeing_dissent() {
    let record = sample();
    let encoded = serde_json::to_vec(&record).unwrap();
    let decoded: DecisionIntake = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, record);
    let wire = serde_json::to_value(&decoded).unwrap();
    assert_eq!(wire["schema_version"], 1);
    assert_no_private_keys(&wire);
    let classes: Vec<_> = wire["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["source"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        classes,
        [
            "primary_source",
            "commit_or_version",
            "quoted_excerpt",
            "artifact_digest",
            "benchmark",
        ]
    );
    let targets: Vec<_> = wire["falsifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["target"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(targets, ["conclusion", "scope", "alternative"]);
    for (kind, name) in [
        (StakeKind::Security, "security"),
        (StakeKind::Spend, "spend"),
        (StakeKind::Architecture, "architecture"),
        (StakeKind::Correctness, "correctness"),
        (StakeKind::Operability, "operability"),
    ] {
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String(name.into())
        );
    }
    for (kind, name) in [
        (StakeReversibility::Reversible, "reversible"),
        (StakeReversibility::CostlyToReverse, "costly_to_reverse"),
        (StakeReversibility::Irreversible, "irreversible"),
    ] {
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String(name.into())
        );
    }
    for (dimension, name) in [
        (CriterionDimension::Requirements, "requirements"),
        (CriterionDimension::Benchmarks, "benchmarks"),
        (CriterionDimension::Risk, "risk"),
        (CriterionDimension::Cost, "cost"),
        (CriterionDimension::Complexity, "complexity"),
        (CriterionDimension::Reproducibility, "reproducibility"),
        (CriterionDimension::Security, "security"),
    ] {
        assert_eq!(
            serde_json::to_value(dimension).unwrap(),
            serde_json::Value::String(name.into())
        );
    }

    let validated = decoded.validate().unwrap();
    assert_eq!(validated.root_task_id(), record.request.root_task_id);
    assert_eq!(validated.node_id(), record.request.node_id);
    assert_eq!(validated.question(), record.request.question);
    assert_eq!(
        validated.scope().included,
        ["Choose the notes storage engine".to_owned()]
    );
    assert_eq!(
        validated.scope().excluded,
        ["Choose the API framework".to_owned()]
    );
    assert!(validated.falsifiers().iter().any(|item| matches!(
        item.target,
        FalsifierTarget::Conclusion {} | FalsifierTarget::Scope { .. }
    )));
    let recommendation = validated.recommendation().unwrap();
    let objection = validated
        .dissent()
        .iter()
        .find(|item| validated.is_material_objection(item))
        .unwrap();
    assert_ne!(objection.alternative_id, Some(recommendation));
    assert_eq!(objection.evidence_ids.len(), 1);
    assert_eq!(validated.uncertainty()[0].confidence, Confidence::Low);

    let mut unbound = decoded.clone();
    unbound.request.node_id = None;
    assert_eq!(unbound.validate().unwrap().node_id(), None);
    let mut abstain = decoded;
    abstain.recommendation = None;
    assert_eq!(abstain.validate().unwrap().recommendation(), None);
}

#[test]
fn rejects_missing_scope_and_falsifiers() {
    let mut record = sample();
    record.request.scope.included.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::EmptyScopeInclusion
    );
    let mut record = sample();
    record.request.scope.excluded.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::EmptyScopeExclusion
    );
    let mut record = sample();
    record.request.scope.included[0] = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankScopeStatement
    );
    let mut record = sample();
    let statement = record.request.scope.included[0].clone();
    record.request.scope.excluded.push(statement.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateScopeStatement(statement)
    );

    let mut missing_scope = serde_json::to_value(sample()).unwrap();
    missing_scope["request"]
        .as_object_mut()
        .unwrap()
        .remove("scope");
    assert!(serde_json::from_value::<DecisionIntake>(missing_scope).is_err());

    let mut record = sample();
    record.falsifiers.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::MissingFalsifier
    );
    let mut missing_falsifiers = serde_json::to_value(sample()).unwrap();
    missing_falsifiers
        .as_object_mut()
        .unwrap()
        .remove("falsifiers");
    assert!(serde_json::from_value::<DecisionIntake>(missing_falsifiers).is_err());

    let mut record = sample();
    record
        .falsifiers
        .retain(|item| matches!(item.target, FalsifierTarget::Alternative { .. }));
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DecisionNotFalsifiable
    );
    let mut record = sample();
    let scope = record
        .falsifiers
        .iter_mut()
        .find(|item| matches!(item.target, FalsifierTarget::Scope { .. }))
        .unwrap();
    let id = scope.id;
    scope.observation = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankFalsifier(id)
    );
    let mut record = sample();
    let scope = record
        .falsifiers
        .iter_mut()
        .find(|item| matches!(item.target, FalsifierTarget::Scope { .. }))
        .unwrap();
    scope.target = FalsifierTarget::Scope {
        assumption: "not in scope".into(),
    };
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnknownScopeAssumption("not in scope".into())
    );
}

#[test]
fn rejects_private_reasoning_fields() {
    let wire = serde_json::to_value(sample()).unwrap();
    for key in PRIVATE_KEYS {
        reject_extra(&wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
    }
    reject_extra(&wire, |value| {
        value["request"]["private_reasoning"] = serde_json::json!("hidden");
    });
    reject_extra(&wire, |value| {
        value["request"]["scope"]["transcript"] = serde_json::json!("hidden");
    });
    reject_extra(&wire, |value| {
        value["request"]["criteria"][0]["score"] = serde_json::json!(1);
    });
    reject_extra(&wire, |value| {
        value["falsifiers"][0]["target"]["thoughts"] = serde_json::json!("hidden");
    });
    reject_extra(&wire, |value| {
        value["evidence"][0]["source"]["chain_of_thought"] = serde_json::json!("hidden");
    });
    reject_extra(&wire, |value| {
        value["uncertainty"][0]["reasoning_transcript"] = serde_json::json!("hidden");
    });
    assert!(serde_json::from_str::<StakeKind>("\"vibes\"").is_err());
    assert!(serde_json::from_str::<CriterionDimension>("\"taste\"").is_err());
    assert!(serde_json::from_str::<AdmissibleEvidenceClass>("\"rumor\"").is_err());
    assert!(serde_json::from_str::<StakeReversibility>("\"maybe\"").is_err());
}

#[test]
fn rejects_duplicate_and_unlinked_references() {
    let mut record = sample();
    let duplicate = record.request.alternatives[0].clone();
    record.request.alternatives.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateAlternative(duplicate.id)
    );
    let mut record = sample();
    let mut extra = record.request.alternatives[0].clone();
    extra.id = AlternativeId::generate();
    let name = extra.name.clone();
    record.request.alternatives.push(extra);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateAlternativeName(name)
    );
    let mut record = sample();
    let duplicate = record.request.criteria[0].clone();
    record.request.criteria.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateCriterion(duplicate.id)
    );
    let mut record = sample();
    let mut extra = record.request.criteria[0].clone();
    extra.id = EvaluationCriterionId::generate();
    let name = extra.name.clone();
    record.request.criteria.push(extra);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateCriterionName(name)
    );
    let mut record = sample();
    let duplicate = record.evidence[0].clone();
    record.evidence.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateEvidence(duplicate.id)
    );
    let mut record = sample();
    let duplicate = record.dissent[0].clone();
    record.dissent.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateDissent(duplicate.id)
    );
    let mut record = sample();
    let evidence = record.dissent[0].evidence_ids[0];
    let dissent = record.dissent[0].id;
    record.dissent[0].evidence_ids.push(evidence);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateDissentEvidence { dissent, evidence }
    );
    let mut record = sample();
    let missing = DecisionEvidenceId::generate();
    record.dissent[0].evidence_ids = vec![missing];
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnknownEvidence(missing)
    );
    let mut record = sample();
    let dissent = record.dissent[0].id;
    record.dissent[0].alternative_id = None;
    record.dissent[0].criterion_id = None;
    record.dissent[0].evidence_ids.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnscopedDissent(dissent)
    );
    let mut record = sample();
    let duplicate = record.conflicts[0].clone();
    record.conflicts.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateConflict(duplicate.id)
    );
    let mut record = sample();
    let mut extra = record.conflicts[0].clone();
    extra.id = ConflictOfInterestId::generate();
    let member = extra.member;
    let alternative = extra.alternative_id;
    record.conflicts.push(extra);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::RepeatedConflict {
            member,
            alternative
        }
    );
    let mut record = sample();
    let missing = AlternativeId::generate();
    record.conflicts[0].alternative_id = Some(missing);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnknownAlternative(missing)
    );
    let mut record = sample();
    let duplicate = record.falsifiers[0].clone();
    record.falsifiers.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateFalsifier(duplicate.id)
    );
    let mut record = sample();
    let duplicate = record.request.stakes[0].clone();
    record.request.stakes.push(duplicate.clone());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::DuplicateStake(duplicate.id)
    );
}

#[test]
fn material_objection_cites_evidence_and_ignores_confidence() {
    let mut record = sample();
    let cost = record
        .request
        .criteria
        .iter()
        .find(|item| item.dimension == CriterionDimension::Cost)
        .unwrap()
        .id;
    record.dissent[0].criterion_id = Some(cost);
    record.dissent[0].evidence_ids.clear();
    record.uncertainty[0].confidence = Confidence::High;
    let validated = record.validate().unwrap();
    assert!(!validated.is_material_objection(&record.dissent[0]));

    let mut record = sample();
    record.uncertainty[0].confidence = Confidence::High;
    record.materiality.min_cited_evidence = 1;
    record.dissent[0].evidence_ids.clear();
    let dissent = record.dissent[0].id;
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::MaterialObjectionFloor {
            dissent,
            cited: 0,
            required: 1,
        }
    );
    record.materiality.min_cited_evidence = 0;
    let validated = record.validate().unwrap();
    assert!(validated.is_material_objection(&record.dissent[0]));
    assert_ne!(record.dissent[0].alternative_id, validated.recommendation());
    assert_eq!(validated.uncertainty()[0].confidence, Confidence::High);

    let mut quiet = sample();
    quiet.dissent.clear();
    quiet.conflicts.clear();
    let validated = quiet.validate().unwrap();
    assert!(validated.dissent().is_empty());
    assert!(validated.intake().conflicts.is_empty());

    let mut record = sample();
    record.materiality.reopen_when.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::EmptyReopenConditions
    );
    let mut record = sample();
    record.materiality.reopen_when[0] = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankReopenCondition
    );
    let mut record = sample();
    let id = EvaluationCriterionId::generate();
    record.materiality.material_criteria.insert(id);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnknownMaterialCriterion(id)
    );
}

#[test]
fn evidence_vocabulary_and_record_identity() {
    let mut record = sample();
    let benchmark = record
        .evidence
        .iter()
        .find(|item| item.source.class() == AdmissibleEvidenceClass::Benchmark)
        .unwrap()
        .id;
    record
        .request
        .admissible_evidence
        .remove(&AdmissibleEvidenceClass::Benchmark);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::InadmissibleEvidence {
            id: benchmark,
            class: AdmissibleEvidenceClass::Benchmark,
        }
    );
    let mut record = sample();
    record.request.admissible_evidence.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::NoAdmissibleEvidence
    );
    let mut record = sample();
    let excerpt = record
        .evidence
        .iter_mut()
        .find(|item| item.source.class() == AdmissibleEvidenceClass::QuotedExcerpt)
        .unwrap();
    let id = excerpt.id;
    excerpt.source = EvidenceKind::QuotedExcerpt {
        locator: "docs/storage.md".into(),
        start: 4,
        end: 1,
        quote: "use sqlite".into(),
    };
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::InvalidExcerpt { id }
    );
    let mut record = sample();
    record.evidence[0].claim = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankEvidence(record.evidence[0].id)
    );

    let mut record = sample();
    record.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnsupportedSchema(record.schema_version)
    );
    let mut record = sample();
    record.supersedes = Some(record.request.id);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::SupersedesSelf(record.request.id)
    );
    let mut record = sample();
    let missing = AlternativeId::generate();
    record.recommendation = Some(missing);
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::UnknownRecommendation(missing)
    );
    let mut record = sample();
    record.request.alternatives.pop();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::TooFewAlternatives
    );
    let mut record = sample();
    record.request.stakes.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::MissingStakes
    );
    let mut record = sample();
    record.request.criteria.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::MissingCriteria
    );
    let mut record = sample();
    record.uncertainty.clear();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::MissingUncertainty
    );
    let mut missing_uncertainty = serde_json::to_value(sample()).unwrap();
    missing_uncertainty
        .as_object_mut()
        .unwrap()
        .remove("uncertainty");
    assert!(serde_json::from_value::<DecisionIntake>(missing_uncertainty).is_err());
    let mut record = sample();
    record.request.question = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankQuestion
    );
    let mut record = sample();
    record.rationale = " ".into();
    assert_eq!(
        record.validate().unwrap_err(),
        DecisionIntakeError::BlankRationale
    );
}
