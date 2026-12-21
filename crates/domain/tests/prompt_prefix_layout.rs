//! Integration tests for the deterministic prompt prefix layout module
//! (P19.15).

use std::num::NonZeroU32;

use arma_domain::SchemaVersion;
use arma_domain::prompt_prefix_layout::*;

fn policy(version: u64) -> PromptPolicy {
    PromptPolicy {
        version,
        scope: "project".to_string(),
    }
}

fn instruction(
    id: &str,
    text: &str,
    precedence: Option<InstructionPrecedence>,
    priority: u32,
) -> StaticInstruction {
    StaticInstruction {
        id: id.to_string(),
        precedence,
        priority,
        scope: "project".to_string(),
        policy_version: 1,
        text: text.to_string(),
        eligible: true,
    }
}

fn tool(id: &str, schema_text: &str, order: u32, priority: u32) -> ToolDefinition {
    ToolDefinition {
        id: id.to_string(),
        schema_version: SchemaVersion::V1,
        schema_text: schema_text.to_string(),
        order,
        priority,
        scope: "project".to_string(),
        policy_version: 1,
        eligible: true,
    }
}

fn tail(id: &str, text: &str) -> VariableTail {
    VariableTail {
        id: id.to_string(),
        text: text.to_string(),
    }
}

fn provider(kind: CacheSupportKind) -> ProviderCacheProfile {
    ProviderCacheProfile {
        support_kind: kind,
        route: "route-a".to_string(),
        provider: "provider-a".to_string(),
        expiry_sequence: u64::MAX,
    }
}

fn request(
    instructions: Vec<StaticInstruction>,
    tools: Vec<ToolDefinition>,
    tails: Vec<VariableTail>,
) -> PromptPrefixLayoutRequest {
    PromptPrefixLayoutRequest {
        schema_version: SchemaVersion::V1,
        sequence: 100,
        policy: policy(1),
        instructions,
        tools,
        tails,
        provider: provider(CacheSupportKind::Automatic),
        admission_budget: None,
    }
}

fn base_request() -> PromptPrefixLayoutRequest {
    request(
        vec![instruction(
            "i1",
            "instruction one",
            Some(InstructionPrecedence::System),
            0,
        )],
        vec![tool("t1", "schema one", 1, 0)],
        vec![tail("tail1", "tail content")],
    )
}

fn comparison_request(
    current: &PromptPrefixLayoutRequest,
    previous: &PromptPrefixLayout,
    provider_switch: Option<ProviderSwitch>,
    admission_budget: Option<u64>,
) -> PromptPrefixLayoutComparisonRequest {
    PromptPrefixLayoutComparisonRequest {
        schema_version: SchemaVersion::V1,
        sequence: current.sequence,
        policy: current.policy.clone(),
        instructions: current.instructions.clone(),
        tools: current.tools.clone(),
        tails: current.tails.clone(),
        provider: current.provider.clone(),
        previous: previous.clone(),
        provider_switch,
        admission_budget,
    }
}

fn static_prefix_length(layout: &PromptPrefixLayout) -> u64 {
    layout
        .components
        .iter()
        .filter(|component| component.kind != ComponentKind::VariableTail)
        .map(|component| component.offset + component.byte_length)
        .max()
        .unwrap_or(0)
}

fn ids(layout: &PromptPrefixLayout) -> Vec<String> {
    layout
        .components
        .iter()
        .map(|component| component.id.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Ordering and golden bytes
// ---------------------------------------------------------------------------

#[test]
fn golden_bytes_are_stable_under_input_reorder() {
    let first = request(
        vec![
            instruction("b", "text b", Some(InstructionPrecedence::User), 0),
            instruction("a", "text a", Some(InstructionPrecedence::User), 0),
        ],
        vec![],
        vec![],
    );
    let second = request(
        vec![
            instruction("a", "text a", Some(InstructionPrecedence::User), 0),
            instruction("b", "text b", Some(InstructionPrecedence::User), 0),
        ],
        vec![],
        vec![],
    );
    let bytes_first = render_prompt_bytes(&first).expect("render first");
    let bytes_second = render_prompt_bytes(&second).expect("render second");
    assert_eq!(bytes_first, bytes_second);
    assert_eq!(
        ids(&build_prompt_prefix_layout(&first).expect("layout")),
        vec!["a", "b"]
    );
}

#[test]
fn instruction_precedence_is_never_reordered() {
    let request = request(
        vec![
            instruction("z", "text z", Some(InstructionPrecedence::User), 9),
            instruction("m", "text m", Some(InstructionPrecedence::System), 0),
            instruction("a", "text a", Some(InstructionPrecedence::Developer), 0),
        ],
        vec![],
        vec![],
    );
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    assert_eq!(ids(&layout), vec!["a", "m", "z"]);
}

#[test]
fn tools_are_ordered_by_order_priority_then_id() {
    let request = request(
        vec![],
        vec![
            tool("t1", "schema t1", 3, 0),
            tool("t2", "schema t2", 1, 9),
            tool("t3", "schema t3", 1, 1),
            tool("t4", "schema t4", 2, 0),
        ],
        vec![],
    );
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    assert_eq!(ids(&layout), vec!["t3", "t2", "t4", "t1"]);
}

#[test]
fn variable_tails_append_after_static_boundary() {
    let request = base_request();
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    let boundary = static_prefix_length(&layout);
    assert_eq!(layout.boundary_offset, boundary);
    let tail = layout
        .components
        .iter()
        .find(|component| component.kind == ComponentKind::VariableTail)
        .expect("tail component");
    assert!(tail.offset >= boundary);
    assert_eq!(tail.offset, boundary);
    assert_eq!(layout.total_bytes, tail.offset + tail.byte_length);
    let bytes = render_prompt_bytes(&request).expect("render");
    assert!(String::from_utf8_lossy(&bytes).contains("# tail tail1"));
}

#[test]
fn ineligible_instructions_and_tools_are_excluded() {
    let request = request(
        vec![
            instruction("i1", "text i1", Some(InstructionPrecedence::System), 0),
            StaticInstruction {
                id: "noise".to_string(),
                precedence: Some(InstructionPrecedence::User),
                priority: 0,
                scope: "project".to_string(),
                policy_version: 1,
                text: "noise text".to_string(),
                eligible: false,
            },
        ],
        vec![
            tool("t1", "schema t1", 1, 0),
            ToolDefinition {
                id: "noise-tool".to_string(),
                schema_version: SchemaVersion::V1,
                schema_text: "noise schema".to_string(),
                order: 1,
                priority: 0,
                scope: "project".to_string(),
                policy_version: 1,
                eligible: false,
            },
        ],
        vec![],
    );
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    assert_eq!(ids(&layout), vec!["i1", "t1"]);
}

#[test]
fn unrelated_eligible_changes_keep_static_prefix_stable() {
    let base = base_request();
    let base_layout = build_prompt_prefix_layout(&base).expect("base layout");
    let mut changed = base.clone();
    changed.instructions.push(StaticInstruction {
        id: "noise".to_string(),
        precedence: Some(InstructionPrecedence::User),
        priority: 0,
        scope: "project".to_string(),
        policy_version: 1,
        text: "noise text".to_string(),
        eligible: false,
    });
    changed.instructions[0].priority = 5;
    let changed_layout = build_prompt_prefix_layout(&changed).expect("changed layout");
    assert_eq!(
        base_layout.static_prefix_digest,
        changed_layout.static_prefix_digest
    );
    assert_eq!(base_layout.boundary_offset, changed_layout.boundary_offset);
}

#[test]
fn no_padding_or_threshold_adjustment() {
    let mut tight = base_request();
    tight.admission_budget = Some(1);
    assert!(build_prompt_prefix_layout(&tight).is_err());
    let total = render_prompt_bytes(&base_request()).expect("bytes").len() as u64;
    let mut same = base_request();
    same.admission_budget = Some(total);
    let bytes_a = render_prompt_bytes(&base_request()).expect("bytes a");
    let bytes_b = render_prompt_bytes(&same).expect("bytes b");
    assert_eq!(bytes_a, bytes_b);
}

// ---------------------------------------------------------------------------
// Reuse invalidation and change detection
// ---------------------------------------------------------------------------

#[test]
fn policy_version_change_invalidates_reuse() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.policy.version = 2;
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(
        comparison.miss_reason,
        Some(CacheMissReason::ScopeOrPolicyChanged)
    );
    assert_eq!(comparison.first_changed, Some(ChangeKind::Policy));
}

#[test]
fn scope_change_invalidates_reuse() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.policy.scope = "team".to_string();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(
        comparison.miss_reason,
        Some(CacheMissReason::ScopeOrPolicyChanged)
    );
    assert_eq!(comparison.first_changed, Some(ChangeKind::Scope));
}

#[test]
fn tool_schema_change_invalidates_reuse() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.tools[0].schema_text = "schema one v2".to_string();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::ToolChanged));
    assert_eq!(comparison.first_changed, Some(ChangeKind::Schema));
}

#[test]
fn tool_order_change_invalidates_reuse() {
    let base = request(
        vec![],
        vec![tool("t1", "schema t1", 1, 0), tool("t2", "schema t2", 2, 0)],
        vec![],
    );
    let previous = build_prompt_prefix_layout(&base).expect("previous");
    let mut current_request = base.clone();
    current_request.tools[0].order = 2;
    current_request.tools[1].order = 1;
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::ToolChanged));
    assert_eq!(comparison.first_changed, Some(ChangeKind::ToolOrder));
}

#[test]
fn instruction_text_change_is_detected_as_timestamp() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.instructions[0].text = "instruction one changed".to_string();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::PrefixChanged));
    assert_eq!(comparison.first_changed, Some(ChangeKind::Timestamp));
}

#[test]
fn tail_change_is_detected() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.tails[0].text = "tail content changed".to_string();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::TailChanged));
    assert_eq!(comparison.first_changed, Some(ChangeKind::Tail));
}

#[test]
fn first_changed_component_is_identified_for_multiple_changes() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.instructions[0].text = "instruction one changed".to_string();
    current_request.tools[0].order = 9;
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert_eq!(comparison.first_changed, Some(ChangeKind::Timestamp));
}

#[test]
fn identical_layout_is_a_hit() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let current_request = base_request();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, None);
    assert_eq!(comparison.first_changed, None);
    assert_eq!(
        comparison.current.static_prefix_digest,
        previous.static_prefix_digest
    );
}

#[test]
fn expiry_invalidates_reuse() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.provider.expiry_sequence = 5;
    current_request.sequence = 10;
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::Expired));
}

#[test]
fn provider_switch_invalidates_reuse() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let mut current_request = base_request();
    current_request.provider.provider = "provider-b".to_string();
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&current_request, &previous, None, None))
            .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(
        comparison.miss_reason,
        Some(CacheMissReason::ProviderSwitched)
    );
}

#[test]
fn unavailable_and_opaque_providers_never_claim_a_hit() {
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    for kind in [CacheSupportKind::Unavailable, CacheSupportKind::Opaque] {
        let mut current_request = base_request();
        current_request.provider.support_kind = kind;
        let comparison = compare_prompt_prefix_layouts(&comparison_request(
            &current_request,
            &previous,
            None,
            None,
        ))
        .expect("comparison");
        assert!(!comparison.reuse_eligible);
        let expected = match kind {
            CacheSupportKind::Unavailable => CacheMissReason::Unavailable,
            CacheSupportKind::Opaque => CacheMissReason::Opaque,
            _ => unreachable!(),
        };
        assert_eq!(comparison.miss_reason, Some(expected));
    }
}

#[test]
fn admission_is_evaluated_on_full_bytes() {
    let mut request = base_request();
    let total = render_prompt_bytes(&request).expect("bytes").len() as u64;
    request.admission_budget = Some(total - 1);
    assert!(build_prompt_prefix_layout(&request).is_err());
    let previous = build_prompt_prefix_layout(&base_request()).expect("previous");
    let current_request = base_request();
    let comparison = compare_prompt_prefix_layouts(&comparison_request(
        &current_request,
        &previous,
        None,
        Some(total - 1),
    ))
    .expect("comparison");
    assert!(!comparison.reuse_eligible);
    assert_eq!(comparison.miss_reason, Some(CacheMissReason::Admission));
}

#[test]
fn static_prefix_bytes_exclude_variable_tails() {
    let request = base_request();
    let static_bytes = render_static_prefix_bytes(&request).expect("static bytes");
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    assert_eq!(static_bytes.len() as u64, layout.boundary_offset);
    assert!(layout.boundary_offset <= layout.total_bytes);
    let full = render_prompt_bytes(&request).expect("full bytes");
    assert!(full.starts_with(&static_bytes));
    assert!(full.len() > static_bytes.len());
    assert!(!String::from_utf8_lossy(&static_bytes).contains("tail content"));
}

// ---------------------------------------------------------------------------
// Fail-closed validation
// ---------------------------------------------------------------------------

#[test]
fn duplicate_blank_and_malformed_inputs_fail_closed() {
    let base = base_request();
    let mut duplicate = base.clone();
    duplicate.tools.push(tool("i1", "schema dup", 9, 0));
    assert!(build_prompt_prefix_layout(&duplicate).is_err());

    let mut blank_id = base.clone();
    blank_id.instructions[0].id = " ".to_string();
    assert!(build_prompt_prefix_layout(&blank_id).is_err());

    let mut blank_text = base.clone();
    blank_text.instructions[0].text = " ".to_string();
    assert!(build_prompt_prefix_layout(&blank_text).is_err());

    let mut missing_precedence = base.clone();
    missing_precedence.instructions[0].precedence = None;
    assert!(build_prompt_prefix_layout(&missing_precedence).is_err());

    let mut bad_schema = base.clone();
    bad_schema.tools[0].schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(build_prompt_prefix_layout(&bad_schema).is_err());

    let mut bad_request_schema = base.clone();
    bad_request_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(build_prompt_prefix_layout(&bad_request_schema).is_err());

    let mut duplicate_tail = base.clone();
    duplicate_tail.tails.push(tail("i1", "tail dup"));
    assert!(build_prompt_prefix_layout(&duplicate_tail).is_err());
}

#[test]
fn unknown_support_kind_fails_closed() {
    let json = serde_json::to_string(&provider(CacheSupportKind::Automatic)).expect("json");
    let mut value: serde_json::Value = serde_json::from_str(&json).expect("value");
    let object = value.as_object_mut().expect("object");
    object.insert("support_kind".to_string(), serde_json::json!("mystery"));
    assert!(serde_json::from_value::<ProviderCacheProfile>(value).is_err());
}

#[test]
fn serde_rejects_unknown_fields_on_request() {
    let base = base_request();
    let json = serde_json::to_string(&base).expect("json");
    let mut value: serde_json::Value = serde_json::from_str(&json).expect("value");
    value["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<PromptPrefixLayoutRequest>(value).is_err());
}

// ---------------------------------------------------------------------------
// Privacy-safe fingerprints
// ---------------------------------------------------------------------------

#[test]
fn serialized_reports_contain_no_raw_prompt_text() {
    let request = base_request();
    let layout = build_prompt_prefix_layout(&request).expect("layout");
    let json = serde_json::to_string(&layout).expect("json");
    for text in ["instruction one", "schema one", "tail content"] {
        assert!(!json.contains(text), "raw prompt text leaked: {text}");
    }
    let comparison =
        compare_prompt_prefix_layouts(&comparison_request(&request, &layout, None, None))
            .expect("comparison");
    let comparison_json = serde_json::to_string(&comparison).expect("comparison json");
    for text in ["instruction one", "schema one", "tail content"] {
        assert!(
            !comparison_json.contains(text),
            "raw prompt text leaked: {text}"
        );
    }
}

#[test]
fn deterministic_output_is_stable() {
    let first = base_request();
    let second = base_request();
    let first_layout = build_prompt_prefix_layout(&first).expect("first");
    let second_layout = build_prompt_prefix_layout(&second).expect("second");
    assert_eq!(first_layout, second_layout);
    assert_eq!(
        render_prompt_bytes(&first).expect("bytes"),
        render_prompt_bytes(&second).expect("bytes")
    );
}
