use arma_domain::ProjectId;
use arma_store::{
    RetrievalAuthority, RetrievalMetadata, RetrievalQuery, SearchDocument, SearchKind, SearchScope,
    StateDirs, StoreError,
};

const NOW: i64 = 10_000_000;

#[test]
fn offline_gold_retrieval_fits_budget_and_keeps_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let scope = SearchScope::Project(project);
    let mut store = dirs.open_project(project).unwrap();
    let corpus = [
        (
            "snapshot",
            SearchKind::Decision,
            "Keep the last verified snapshot.",
        ),
        (
            "restore",
            SearchKind::Task,
            "Restore only after checksum validation.",
        ),
        (
            "checksum",
            SearchKind::Evidence,
            "Checksum mismatch at byte 35.",
        ),
        (
            "index",
            SearchKind::RepositorySymbol,
            "Rebuild the index on rename.",
        ),
        (
            "noise",
            SearchKind::Transcript,
            "checksum checksum checksum checksum checksum checksum",
        ),
        ("unrelated", SearchKind::Evidence, "Rotation schedule."),
        (
            "mirror",
            SearchKind::Evidence,
            "Checksum mismatch at byte 35.",
        ),
    ];
    let docs = corpus.map(|(source, kind, text)| SearchDocument {
        kind,
        source,
        revision: Some("rev-7"),
        text,
    });
    let metadata = [
        RetrievalMetadata {
            task_tags: &["restore"],
            evidence_links: &["proof-35"],
            authority: RetrievalAuthority::Primary,
            updated_at_unix_seconds: Some(NOW),
            ..Default::default()
        },
        RetrievalMetadata {
            task_tags: &["restore"],
            dependencies: &["checksum-validation"],
            ..Default::default()
        },
        RetrievalMetadata {
            evidence_links: &["proof-35"],
            authority: RetrievalAuthority::Reviewed,
            ..Default::default()
        },
        RetrievalMetadata {
            task_tags: &["index"],
            ..Default::default()
        },
        RetrievalMetadata::default(),
        RetrievalMetadata {
            authority: RetrievalAuthority::Primary,
            updated_at_unix_seconds: Some(NOW),
            ..Default::default()
        },
        RetrievalMetadata::default(),
    ];
    store
        .replace_retrieval_collection(scope, "project", 1, &docs, &metadata)
        .unwrap();
    // The same source can be granted by two collections.
    store
        .replace_search_collection(scope, "mirror", 1, &docs[2..3])
        .unwrap();

    for (target, target_scope, collection, source) in [
        (&mut store, scope, "private", "private-checksum"),
        (
            &mut dirs.open_user().unwrap(),
            SearchScope::Global,
            "project",
            "global-checksum",
        ),
    ] {
        target
            .replace_retrieval_collection(
                target_scope,
                collection,
                1,
                &[SearchDocument {
                    kind: SearchKind::Evidence,
                    source,
                    revision: None,
                    text: "Private checksum details.",
                }],
                &metadata[..1],
            )
            .unwrap();
    }
    let foreign = ProjectId::generate();
    dirs.open_project(foreign)
        .unwrap()
        .replace_retrieval_collection(
            SearchScope::Project(foreign),
            "project",
            1,
            &[SearchDocument {
                kind: SearchKind::Evidence,
                source: "foreign-checksum",
                revision: None,
                text: "Foreign checksum details.",
            }],
            &metadata[..1],
        )
        .unwrap();

    let restore = RetrievalQuery {
        text: Some("checksum validation"),
        task_tags: &["restore"],
        dependencies: &["checksum-validation"],
        evidence_links: &["proof-35"],
        now_unix_seconds: NOW,
        limit: 3,
        snippet_byte_budget: 105,
    };
    let index = RetrievalQuery {
        text: None,
        task_tags: &["index"],
        dependencies: &[],
        evidence_links: &[],
        ..restore
    };
    for (query, expected) in [
        (restore, &["snapshot", "restore", "checksum"][..]),
        (index, &["index"][..]),
    ] {
        let hits = store
            .retrieve_context(scope, &["project", "mirror"], &query)
            .unwrap();
        let actual: Vec<_> = hits.iter().map(|hit| hit.hit.source.as_str()).collect();
        let relevant = actual
            .iter()
            .filter(|source| expected.contains(source))
            .count();
        assert_eq!(relevant, actual.len(), "precision");
        assert_eq!(relevant, expected.len(), "recall");
        assert_eq!(actual, expected, "rank and fit");
        assert!(
            hits.iter().map(|hit| hit.hit.snippet.len()).sum::<usize>()
                <= query.snippet_byte_budget
        );
        for hit in hits {
            let document = docs
                .iter()
                .find(|doc| doc.source == hit.hit.source)
                .unwrap();
            assert!(document.text.contains(&hit.hit.snippet));
            assert_eq!(hit.hit.revision.as_deref(), document.revision);
        }
    }
    assert!(matches!(
        store.retrieve_context(SearchScope::Project(foreign), &["project"], &restore),
        Err(StoreError::InvalidSearchDocument)
    ));
    assert!(
        store
            .retrieve_context(scope, &[], &restore)
            .unwrap()
            .is_empty()
    );

    let wide = RetrievalQuery {
        limit: 10,
        snippet_byte_budget: 1024,
        ..restore
    };
    let hits = store
        .retrieve_context(scope, &["project", "mirror"], &wide)
        .unwrap();
    let names: Vec<_> = hits.iter().map(|hit| hit.hit.source.as_str()).collect();
    assert_eq!(names, ["snapshot", "restore", "checksum", "noise"]);

    // A replacement through the lexical publisher clears the old metadata.
    store
        .replace_search_collection(scope, "project", 2, &docs)
        .unwrap();
    assert!(
        store
            .retrieve_context(scope, &["project"], &index)
            .unwrap()
            .is_empty()
    );
    store.delete_search_collection(scope, "project", 3).unwrap();
    drop(store);
    assert!(
        dirs.open_project(project)
            .unwrap()
            .retrieve_context(scope, &["project"], &restore)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn diversity_breaks_near_ties_and_budget_counts_utf8_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let scope = SearchScope::Global;
    let corpus = [
        ("current", SearchKind::Decision, "sync café current"),
        ("older", SearchKind::Decision, "sync café older"),
        ("proof", SearchKind::Evidence, "sync café proof"),
        ("unaudited", SearchKind::Evidence, "sync café unreviewed"),
    ];
    let docs = corpus.map(|(source, kind, text)| SearchDocument {
        kind,
        source,
        revision: None,
        text,
    });
    let primary = RetrievalMetadata {
        authority: RetrievalAuthority::Primary,
        ..Default::default()
    };
    let reviewed = RetrievalMetadata {
        authority: RetrievalAuthority::Reviewed,
        ..Default::default()
    };
    store
        .replace_retrieval_collection(
            scope,
            "shared",
            1,
            &docs,
            &[
                RetrievalMetadata {
                    updated_at_unix_seconds: Some(NOW),
                    ..primary
                },
                primary,
                reviewed,
                RetrievalMetadata::default(),
            ],
        )
        .unwrap();
    let query = RetrievalQuery {
        text: Some("sync"),
        task_tags: &[],
        dependencies: &[],
        evidence_links: &[],
        now_unix_seconds: NOW,
        limit: 4,
        snippet_byte_budget: 128,
    };
    let hits = store.retrieve_context(scope, &["shared"], &query).unwrap();
    let names: Vec<_> = hits.iter().map(|hit| hit.hit.source.as_str()).collect();
    assert_eq!(names, ["current", "proof", "older", "unaudited"]);
    assert!(hits[0].relevance > hits[2].relevance);
    assert!(hits[2].relevance > hits[1].relevance);
    assert!(hits[1].relevance > hits[3].relevance);

    let tight = RetrievalQuery {
        snippet_byte_budget: docs[1].text.chars().count(),
        ..query
    };
    assert!(
        store
            .retrieve_context(scope, &["shared"], &tight)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn upgrade_preserves_lexical_retrieval_from_existing_documents() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let scope = SearchScope::Global;
    store
        .replace_search_collection(
            scope,
            "legacy",
            1,
            &[SearchDocument {
                kind: SearchKind::Decision,
                source: "decision-1",
                revision: None,
                text: "Archived decision.",
            }],
        )
        .unwrap();
    store
        .connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE acceptance_invalidations; DROP TABLE acceptance_revisions;
             DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata;
             DELETE FROM schema_migrations WHERE version >= 22;
             PRAGMA user_version = 21;",
        )
        .unwrap();
    drop(store);

    let store = dirs.open_user().unwrap();
    let query = RetrievalQuery {
        text: Some("archived"),
        task_tags: &[],
        dependencies: &[],
        evidence_links: &[],
        now_unix_seconds: NOW,
        limit: 1,
        snippet_byte_budget: 100,
    };
    let hits = store.retrieve_context(scope, &["legacy"], &query).unwrap();
    let lexical = store.search(scope, &["legacy"], "archived", 1).unwrap();
    assert_eq!(hits[0].hit, lexical[0]);
}
