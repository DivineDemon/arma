use arma_domain::ProjectId;
use arma_store::{SearchDocument, SearchKind, SearchScope, StateDirs, StoreError};

#[test]
fn ranked_exact_snippets_respect_scope_grants_and_withdrawals() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let scope = SearchScope::Project(project);
    let mut store = dirs.open_project(project).unwrap();
    let mut global = dirs.open_user().unwrap();
    let symbol = SearchDocument {
        kind: SearchKind::RepositorySymbol,
        source: "src/lib.rs@4..9",
        revision: Some("rev-01"),
        text: "fn index() { index(); }",
    };
    let transcript = SearchDocument {
        kind: SearchKind::Transcript,
        source: "entry-1",
        revision: None,
        text: "Review the index.",
    };
    store
        .replace_search_collection(scope, "task", 1, &[transcript, symbol])
        .unwrap();
    for (collection, kind) in [
        ("private", SearchKind::Evidence),
        ("decision", SearchKind::Decision),
        ("public", SearchKind::Task),
    ] {
        store
            .replace_search_collection(
                scope,
                collection,
                1,
                &[SearchDocument {
                    kind,
                    source: collection,
                    revision: None,
                    text: "index index index index",
                }],
            )
            .unwrap();
    }
    global
        .replace_search_collection(
            SearchScope::Global,
            "task",
            1,
            &[SearchDocument {
                kind: SearchKind::Evidence,
                source: "global-only",
                revision: None,
                text: "index index index",
            }],
        )
        .unwrap();

    let hits = store.search(scope, &["task"], "INDEX", 10).unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].score, 2);
    assert_eq!(hits[0].snippet, "fn index() { index(); }");
    assert_eq!(hits[0].source, "src/lib.rs@4..9");
    assert_eq!(hits[0].revision.as_deref(), Some("rev-01"));
    assert_eq!(hits[0].collection, "task");
    assert_eq!(hits[1].snippet, "Review the index.");
    assert!(store.search(scope, &[], "index", 10).unwrap().is_empty());
    assert!(
        store
            .search(scope, &["task"], "index OR nope*", 10)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        global.search(scope, &["task"], "index", 10),
        Err(StoreError::InvalidSearchDocument)
    ));
    assert_eq!(
        global
            .search(SearchScope::Global, &["task"], "index", 10)
            .unwrap()[0]
            .source,
        "global-only"
    );
    let foreign = ProjectId::generate();
    assert!(
        dirs.open_project(foreign)
            .unwrap()
            .search(SearchScope::Project(foreign), &["task"], "index", 10)
            .unwrap()
            .is_empty()
    );

    store.delete_search_collection(scope, "task", 2).unwrap();
    store.delete_search_collection(scope, "task", 2).unwrap();
    assert!(matches!(
        store.replace_search_collection(scope, "task", 1, &[]),
        Err(StoreError::SearchVersionConflict)
    ));
    drop(store);
    let reopened = dirs.open_project(project).unwrap();
    assert!(
        reopened
            .search(scope, &["task"], "index", 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        reopened.search(scope, &["decision"], "index", 10).unwrap()[0].kind,
        "decision"
    );
}
