//! P11.12: tool discovery/selection from builtin + MCP with audit and fallback.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use arma_domain::Sha256Digest;
use arma_intelligence::{
    ToolCatalog, ToolCatalogEntry, ToolCostTier, ToolPermissionClass, ToolSelectionAction,
    ToolSelectionRequest, ToolSourceKind, discover_builtin_tools, discover_mcp_tools, select_tools,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tools/select")
        .canonicalize()
        .unwrap()
}

fn load_mcp() -> ToolCatalog {
    let raw = std::fs::read_to_string(fixtures().join("mcp-catalog.json")).unwrap();
    let entries: Vec<ToolCatalogEntry> = serde_json::from_str(&raw).unwrap();
    discover_mcp_tools("docs-mcp", entries)
}

fn combined_catalog() -> ToolCatalog {
    let mut catalog = discover_builtin_tools(Sha256Digest([0x11; 32]));
    catalog.merge(load_mcp());
    catalog
}

#[test]
fn discovers_builtin_and_filters_unapproved_mcp() {
    let builtin = discover_builtin_tools(Sha256Digest([0x11; 32]));
    assert_eq!(builtin.entries.len(), 3);
    assert!(builtin.entries.iter().all(|entry| {
        entry.source_kind == ToolSourceKind::Builtin && entry.approved && entry.available
    }));

    let mcp = load_mcp();
    assert!(
        mcp.entries
            .iter()
            .all(|entry| entry.approved && entry.source == "docs-mcp")
    );
    assert!(
        !mcp.entries.iter().any(|entry| entry.name == "shadow_exec"),
        "unapproved MCP tool must not enter the catalog"
    );
    assert!(mcp.get("docs-mcp/fetch_doc").is_some());
    assert!(mcp.get("docs-mcp/remote_search").is_some());
}

#[test]
fn admits_only_necessary_approved_schemas() {
    let catalog = combined_catalog();
    let selection = select_tools(
        &catalog,
        &ToolSelectionRequest {
            task: "inspect a file then search for callers".into(),
            required_capabilities: ["fs.read".into(), "fs.search".into()].into(),
            optional_capabilities: ["docs.fetch".into()].into(),
            granted_permissions: [ToolPermissionClass::Read].into(),
            max_cost: ToolCostTier::Low,
            max_schemas: 4,
        },
    )
    .unwrap();

    assert!(selection.complete);
    assert!(!selection.blocked);
    let names: BTreeSet<_> = selection
        .admitted
        .iter()
        .map(|tool| tool.tool_id.as_str())
        .collect();
    assert_eq!(
        names,
        ["builtin/read", "builtin/search"].into_iter().collect()
    );
    assert!(
        !names.contains("docs-mcp/fetch_doc"),
        "docs.fetch needs network permission and must stay out"
    );
    assert!(
        !names.contains("docs-mcp/search_docs"),
        "high-cost docs search exceeds max_cost"
    );
    assert!(
        !names.contains("docs-mcp/shadow_exec"),
        "unapproved schema must never enter context"
    );
    assert!(
        selection
            .evidence
            .steps
            .iter()
            .any(|step| step.action == ToolSelectionAction::Selected)
    );
}

#[test]
fn unavailable_tool_uses_fallback() {
    let catalog = combined_catalog();
    let selection = select_tools(
        &catalog,
        &ToolSelectionRequest {
            task: "search the tree".into(),
            required_capabilities: ["fs.search".into()].into(),
            optional_capabilities: BTreeSet::new(),
            granted_permissions: [ToolPermissionClass::Read, ToolPermissionClass::Network].into(),
            max_cost: ToolCostTier::Medium,
            max_schemas: 2,
        },
    )
    .unwrap();

    // Prefer available builtin/search over unavailable remote_search, or fall back.
    assert!(selection.complete);
    assert_eq!(selection.admitted.len(), 1);
    assert_eq!(selection.admitted[0].tool_id, "builtin/search");
    assert!(selection.evidence.steps.iter().any(|step| {
        step.tool_id == "builtin/search"
            && matches!(
                step.action,
                ToolSelectionAction::Selected | ToolSelectionAction::Fallback
            )
    }));
}

#[test]
fn unavailable_without_fallback_blocks_and_admits_nothing() {
    let catalog = combined_catalog();
    let selection = select_tools(
        &catalog,
        &ToolSelectionRequest {
            task: "publish a release note".into(),
            required_capabilities: ["notes.publish".into()].into(),
            optional_capabilities: BTreeSet::new(),
            granted_permissions: [ToolPermissionClass::Publish].into(),
            max_cost: ToolCostTier::High,
            max_schemas: 2,
        },
    )
    .unwrap();

    assert!(!selection.complete);
    assert!(selection.blocked);
    assert!(selection.admitted.is_empty());
    assert!(
        selection
            .evidence
            .uncovered_required
            .contains("notes.publish")
    );
    assert!(
        selection
            .evidence
            .unavailable_without_fallback
            .iter()
            .any(|id| id == "docs-mcp/publish_note")
    );
    assert!(
        selection
            .evidence
            .steps
            .iter()
            .any(|step| step.action == ToolSelectionAction::Blocked)
    );
}

#[test]
fn selection_is_auditable_for_cost_and_permission_skips() {
    let catalog = combined_catalog();
    let selection = select_tools(
        &catalog,
        &ToolSelectionRequest {
            task: "optional docs search under a tight budget".into(),
            required_capabilities: ["fs.read".into()].into(),
            optional_capabilities: ["docs.search".into()].into(),
            granted_permissions: [ToolPermissionClass::Read, ToolPermissionClass::Network].into(),
            max_cost: ToolCostTier::Low,
            max_schemas: 3,
        },
    )
    .unwrap();

    assert!(selection.complete);
    assert_eq!(selection.admitted.len(), 1);
    assert_eq!(selection.admitted[0].name, "read");
    assert!(
        selection.evidence.steps.iter().any(|step| {
            step.tool_id.contains("docs.search") || step.detail.contains("docs.search")
        }),
        "audit trail must record why optional expensive tool was skipped"
    );
}

fn test_mcp_entry(
    name: &str,
    capabilities: &[&str],
    permissions: &[ToolPermissionClass],
    cost: ToolCostTier,
    available: bool,
    fallback: Option<&str>,
) -> ToolCatalogEntry {
    let mut entry = ToolCatalogEntry {
        source: "test-mcp".into(),
        source_kind: ToolSourceKind::Mcp,
        name: name.into(),
        description: format!("test MCP tool {name}"),
        capabilities: capabilities.iter().map(|cap| (*cap).to_owned()).collect(),
        permissions: permissions.iter().copied().collect(),
        cost,
        digest: Sha256Digest([0; 32]),
        approved: true,
        available,
        fallback: fallback.map(str::to_owned),
        input_schema: serde_json::json!({"type": "object", "properties": {}}),
    };
    entry.digest = entry.descriptor_digest();
    entry
}

#[test]
fn unavailable_permission_or_cost_violating_tool_cannot_trigger_fallback() {
    for primary in [
        test_mcp_entry(
            "over_permission",
            &["notes.publish"],
            &[ToolPermissionClass::Execute],
            ToolCostTier::Low,
            false,
            Some("builtin/search"),
        ),
        test_mcp_entry(
            "over_cost",
            &["notes.publish"],
            &[ToolPermissionClass::Read],
            ToolCostTier::High,
            false,
            Some("builtin/search"),
        ),
    ] {
        let name = primary.name.clone();
        let mut catalog = discover_builtin_tools(Sha256Digest([0x11; 32]));
        catalog.merge(discover_mcp_tools("test-mcp", [primary]));
        let selection = select_tools(
            &catalog,
            &ToolSelectionRequest {
                task: "publish a note".into(),
                required_capabilities: ["notes.publish".into()].into(),
                optional_capabilities: BTreeSet::new(),
                granted_permissions: [ToolPermissionClass::Read].into(),
                max_cost: ToolCostTier::Low,
                max_schemas: 2,
            },
        )
        .unwrap();

        assert!(!selection.complete, "{name} must not cover its capability");
        assert!(selection.blocked);
        assert!(
            selection.admitted.is_empty(),
            "{name} must not trigger a fallback admission: {:?}",
            selection.admitted
        );
        assert!(
            !selection
                .evidence
                .steps
                .iter()
                .any(|step| step.action == ToolSelectionAction::Fallback),
            "{name} must not record a fallback step"
        );
    }
}

#[test]
fn fallback_must_cover_the_requested_capability() {
    // Primary is otherwise admissible but unavailable; its fallback exists and
    // is admissible, but does not provide the requested capability.
    let primary = test_mcp_entry(
        "remote_publish",
        &["notes.publish"],
        &[ToolPermissionClass::Read],
        ToolCostTier::Low,
        false,
        Some("builtin/search"),
    );
    let mut catalog = discover_builtin_tools(Sha256Digest([0x11; 32]));
    catalog.merge(discover_mcp_tools("test-mcp", [primary]));
    let selection = select_tools(
        &catalog,
        &ToolSelectionRequest {
            task: "publish a note".into(),
            required_capabilities: ["notes.publish".into()].into(),
            optional_capabilities: BTreeSet::new(),
            granted_permissions: [ToolPermissionClass::Read].into(),
            max_cost: ToolCostTier::Low,
            max_schemas: 2,
        },
    )
    .unwrap();

    assert!(!selection.complete);
    assert!(selection.blocked);
    assert!(selection.admitted.is_empty());
    assert!(
        selection
            .evidence
            .unavailable_without_fallback
            .iter()
            .any(|id| id == "test-mcp/remote_publish")
    );
    assert!(
        !selection
            .evidence
            .steps
            .iter()
            .any(|step| step.action == ToolSelectionAction::Fallback)
    );
}

#[test]
fn tampered_mcp_schema_digest_is_dropped_and_rejected() {
    let entries: Vec<ToolCatalogEntry> = {
        let raw = std::fs::read_to_string(fixtures().join("mcp-catalog.json")).unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    let original = entries
        .iter()
        .find(|entry| entry.name == "fetch_doc")
        .unwrap()
        .clone();
    assert_eq!(original.digest, original.descriptor_digest());

    let mut tampered_schema = original.clone();
    tampered_schema.input_schema["properties"]["unexpected"] =
        serde_json::json!({"type": "string"});
    assert_ne!(tampered_schema.digest, tampered_schema.descriptor_digest());
    assert!(
        discover_mcp_tools("docs-mcp", [tampered_schema.clone()])
            .entries
            .is_empty(),
        "discovery must drop an MCP descriptor whose schema no longer matches its digest"
    );

    // Even if a mismatched row is injected directly into a catalog, selection
    // must refuse to admit it or cover its capability with it.
    let injected = ToolCatalog::from_entries([tampered_schema]);
    let selection = select_tools(
        &injected,
        &ToolSelectionRequest {
            task: "fetch a doc".into(),
            required_capabilities: ["docs.fetch".into()].into(),
            optional_capabilities: BTreeSet::new(),
            granted_permissions: [ToolPermissionClass::Network].into(),
            max_cost: ToolCostTier::Medium,
            max_schemas: 2,
        },
    )
    .unwrap();
    assert!(!selection.complete);
    assert!(selection.blocked);
    assert!(selection.admitted.is_empty());

    let mut tampered_digest = original.clone();
    tampered_digest.digest = Sha256Digest([0xff; 32]);
    assert!(
        discover_mcp_tools("docs-mcp", [tampered_digest.clone()])
            .entries
            .is_empty()
    );
    let selection = select_tools(
        &ToolCatalog::from_entries([tampered_digest]),
        &ToolSelectionRequest {
            task: "fetch a doc".into(),
            required_capabilities: ["docs.fetch".into()].into(),
            optional_capabilities: BTreeSet::new(),
            granted_permissions: [ToolPermissionClass::Network].into(),
            max_cost: ToolCostTier::Medium,
            max_schemas: 2,
        },
    )
    .unwrap();
    assert!(!selection.complete);
    assert!(selection.blocked);
    assert!(selection.admitted.is_empty());
}
