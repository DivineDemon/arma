use std::cell::RefCell;

use arma_domain::ProjectId;
use arma_store::{
    DistributionalEmbedder, LocalEmbedder, RetrievalHit, RetrievalQuery, SearchDocument,
    SearchKind, SearchScope, StateDirs, Store, StoreError,
};

fn query(text: &str) -> RetrievalQuery<'_> {
    RetrievalQuery {
        text: Some(text),
        task_tags: &[],
        dependencies: &[],
        evidence_links: &[],
        now_unix_seconds: 100,
        limit: 3,
        snippet_byte_budget: 384,
    }
}

fn document<'a>(source: &'a str, text: &'a str) -> SearchDocument<'a> {
    SearchDocument {
        kind: SearchKind::Evidence,
        source,
        revision: Some("rev-1"),
        text,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    returned: usize,
    relevant: usize,
    reciprocal_rank_sixths: usize,
    unanswered_false_positives: usize,
}

impl Counts {
    fn record(&mut self, hits: &[RetrievalHit], expected: &[&str]) {
        self.returned += hits.len();
        let ranks: Vec<_> = hits
            .iter()
            .enumerate()
            .filter(|(_, result)| expected.contains(&result.hit.source.as_str()))
            .map(|(index, _)| index + 1)
            .collect();
        self.relevant += ranks.len();
        self.reciprocal_rank_sixths += ranks.first().map_or(0, |rank| 6 / rank);
        self.unanswered_false_positives += usize::from(expected.is_empty() && !hits.is_empty());
    }
}

#[test]
fn compares_local_hybrid_and_lexical_on_held_out_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let scope = SearchScope::Global;
    let corpus = [
        ("restore", "Restore service from the latest backup."),
        (
            "backup",
            "Schedule automated backup for the state database.",
        ),
        ("timeout", "Abort a worker after the deadline expires."),
        (
            "rename",
            "Rebuild symbol anchors when a tracked file moves.",
        ),
        (
            "auth",
            "Rotate an expired credential in the provider settings.",
        ),
        (
            "concurrency",
            "A lease prevents simultaneous workers from writing state.",
        ),
        (
            "rollback",
            "Roll back the deployment after a failed release.",
        ),
        (
            "integrity",
            "Verify the checksum of every artifact before extraction.",
        ),
        ("telemetry", "Record request latency and failure counts."),
        ("quota", "Reserve quota before submitting a model request."),
        (
            "encrypt",
            "Encrypt backup at rest using the repository key.",
        ),
        (
            "deletion",
            "Purge deleted collections from the project index.",
        ),
        (
            "identifier",
            "Use ARMA_MIGRATION_LOCK for the migration guard.",
        ),
        ("unicode", "The parser preserves Café in serialized output."),
        (
            "clock",
            "The deadline is also recorded in the queue diagnostics.",
        ),
    ];
    let documents = corpus.map(|(source, text)| document(source, text));
    store
        .replace_search_collection(scope, "manual", 1, &documents)
        .unwrap();
    let training: Vec<_> = include_str!("fixtures/semantic-training.txt")
        .lines()
        .collect();
    let embedder = DistributionalEmbedder::train(&training).unwrap();

    let gold: &[(&str, &[&str])] = &[
        ("recover snapshot", &["restore"]),
        ("terminate timeout", &["timeout"]),
        ("rename symbol", &["rename"]),
        ("revoke secret", &["auth"]),
        ("parallel lock", &["concurrency"]),
        ("revert deployment", &["rollback"]),
        ("validate digest", &["integrity"]),
        ("measure latency", &["telemetry"]),
        ("model allowance", &["quota"]),
        ("purge collections", &["deletion"]),
        ("ARMA_MIGRATION_LOCK", &["identifier"]),
        ("Café parser", &["unicode"]),
        ("automated backup", &["backup", "restore", "encrypt"]),
        ("job duration dashboard", &[]),
        ("postgres vacuum", &[]),
    ];
    let mut lexical_counts = Counts::default();
    let mut hybrid_counts = Counts::default();
    for &(text, expected) in gold {
        let query = query(text);
        let lexical = store.retrieve_context(scope, &["manual"], &query).unwrap();
        let hybrid = store
            .retrieve_context_with_semantics(scope, &["manual"], &query, &embedder)
            .unwrap();
        lexical_counts.record(&lexical, expected);
        hybrid_counts.record(&hybrid, expected);
        let sources = |hits: Vec<RetrievalHit>| -> Vec<String> {
            hits.into_iter().map(|result| result.hit.source).collect()
        };
        println!("{text:?}: {:?} / {:?}", sources(lexical), sources(hybrid));
    }
    let relevant_total: usize = gold.iter().map(|(_, expected)| expected.len()).sum();
    println!(
        "gold: {} queries, {relevant_total} relevant sources",
        gold.len()
    );
    println!("lexical: {lexical_counts:?}\nhybrid:  {hybrid_counts:?}");
    assert_eq!(
        lexical_counts,
        Counts {
            returned: 11,
            relevant: 10,
            reciprocal_rank_sixths: 48,
            unanswered_false_positives: 0,
        }
    );
    assert_eq!(
        hybrid_counts,
        Counts {
            returned: 23,
            relevant: 15,
            reciprocal_rank_sixths: 75,
            unanswered_false_positives: 1,
        }
    );
}

#[derive(Default)]
struct RecordingEmbedder(RefCell<Vec<String>>);

impl LocalEmbedder for RecordingEmbedder {
    fn embed(&self, text: &str) -> Option<Vec<f32>> {
        self.0.borrow_mut().push(text.to_owned());
        Some(vec![1.0, 0.0])
    }
}

#[test]
fn only_current_granted_excerpts_reach_the_embedder() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let scope = SearchScope::Project(project);
    let mut store = dirs.open_project(project).unwrap();
    let foreign = ProjectId::generate();
    dirs.open_project(foreign)
        .unwrap()
        .replace_search_collection(
            SearchScope::Project(foreign),
            "shared",
            1,
            &[document("foreign", "Foreign project content")],
        )
        .unwrap();
    store
        .replace_search_collection(scope, "shared", 1, &[document("source", "Old content")])
        .unwrap();
    store
        .replace_search_collection(scope, "shared", 2, &[document("source", "Café evidence")])
        .unwrap();
    store
        .replace_search_collection(
            scope,
            "private",
            1,
            &[document("private", "Private content")],
        )
        .unwrap();
    let embedder = RecordingEmbedder::default();
    let query = query("different words");
    let hits = store
        .retrieve_context_with_semantics(scope, &["shared"], &query, &embedder)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].hit.source, "source");
    assert_eq!(hits[0].hit.collection, "shared");
    assert_eq!(hits[0].hit.revision.as_deref(), Some("rev-1"));
    assert_eq!(hits[0].hit.snippet, "Café evidence");
    assert_eq!(hits[0].hit.score, 0);
    assert_eq!(*embedder.0.borrow(), ["different words", "Café evidence"]);

    let tight = RetrievalQuery {
        snippet_byte_budget: 13,
        ..query
    };
    assert!(
        store
            .retrieve_context_with_semantics(scope, &["shared"], &tight, &embedder)
            .unwrap()
            .is_empty()
    );

    embedder.0.borrow_mut().clear();
    assert!(matches!(
        store.retrieve_context_with_semantics(
            SearchScope::Project(foreign),
            &["shared"],
            &query,
            &embedder
        ),
        Err(StoreError::InvalidSearchDocument)
    ));
    assert!(
        store
            .retrieve_context_with_semantics(scope, &[], &query, &embedder)
            .unwrap()
            .is_empty()
    );
    assert!(embedder.0.borrow().is_empty());
    store.delete_search_collection(scope, "shared", 3).unwrap();
    assert!(
        store
            .retrieve_context_with_semantics(scope, &["shared"], &query, &embedder)
            .unwrap()
            .is_empty()
    );
    assert_eq!(*embedder.0.borrow(), ["different words"]);
}

#[test]
fn invalid_embedding_fails_and_unknown_words_use_lexical() {
    struct InvalidEmbedder;
    impl LocalEmbedder for InvalidEmbedder {
        fn embed(&self, text: &str) -> Option<Vec<f32>> {
            Some(if text == "FOO_BAR" {
                vec![1.0, 1.0]
            } else {
                vec![1.0, f32::NAN]
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let scope = SearchScope::Global;
    store
        .replace_search_collection(scope, "source", 1, &[document("id", "Set FOO_BAR here.")])
        .unwrap();

    let query = query("FOO_BAR");
    assert!(matches!(
        store.retrieve_context_with_semantics(scope, &["source"], &query, &InvalidEmbedder),
        Err(StoreError::InvalidSemanticEmbedding)
    ));
    let embedder = DistributionalEmbedder::train(&["Verify integrity before extraction."]).unwrap();
    assert_eq!(
        store
            .retrieve_context_with_semantics(scope, &["source"], &query, &embedder)
            .unwrap(),
        store.retrieve_context(scope, &["source"], &query).unwrap()
    );
}

#[test]
fn hybrid_uses_one_snapshot_during_collection_replacement() {
    struct ReplacingEmbedder(RefCell<Store>);
    impl LocalEmbedder for ReplacingEmbedder {
        fn embed(&self, text: &str) -> Option<Vec<f32>> {
            if text == "Original source text." {
                self.0
                    .borrow_mut()
                    .replace_search_collection(
                        SearchScope::Global,
                        "source",
                        2,
                        &[document("replacement", "New source text.")],
                    )
                    .unwrap();
            }
            Some(vec![1.0])
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let scope = SearchScope::Global;
    let mut store = dirs.open_user().unwrap();
    store
        .replace_search_collection(
            scope,
            "source",
            1,
            &[document("original", "Original source text.")],
        )
        .unwrap();
    let embedder = ReplacingEmbedder(RefCell::new(dirs.open_user().unwrap()));
    let query = query("unmatched");
    let in_flight = store
        .retrieve_context_with_semantics(scope, &["source"], &query, &embedder)
        .unwrap();
    assert_eq!(in_flight[0].hit.source, "original");
    assert_eq!(in_flight[0].hit.snippet, "Original source text.");

    let after = store
        .retrieve_context_with_semantics(scope, &["source"], &query, &embedder)
        .unwrap();
    assert_eq!(after[0].hit.source, "replacement");
    assert_eq!(after[0].hit.snippet, "New source text.");
}

#[test]
fn oversized_index_fails_without_returning_a_partial_ranking() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let scope = SearchScope::Global;
    let mut store = dirs.open_user().unwrap();
    let sources: Vec<_> = (0..4097).map(|index| format!("source-{index}")).collect();
    let docs: Vec<_> = sources
        .iter()
        .map(|source| document(source, "Indexed excerpt."))
        .collect();
    store
        .replace_search_collection(scope, "source", 1, &docs)
        .unwrap();
    let query = query("indexed");

    assert!(matches!(
        store.retrieve_context_with_semantics(
            scope,
            &["source"],
            &query,
            &RecordingEmbedder::default()
        ),
        Err(StoreError::SemanticIndexTooLarge)
    ));
    assert_eq!(
        store
            .retrieve_context(scope, &["source"], &query)
            .unwrap()
            .len(),
        1
    );
}
