use std::num::NonZeroU64;

use arma_domain::{
    EvidenceSource, Provenance, ToolCallId, ToolOutputArchive, ToolOutputCap, ToolOutputError,
    UtcTimestamp, digest_payload,
};

fn provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "fixture tool output".into(),
        observed_at: UtcTimestamp::from_unix_millis(1),
    }
}

fn cap(bytes: u64) -> ToolOutputCap {
    ToolOutputCap {
        max_prompt_bytes: NonZeroU64::new(bytes).unwrap(),
    }
}

#[test]
fn large_logs_stay_outside_active_prompt_and_remain_byte_retrievable() {
    let mut archive = ToolOutputArchive::new();
    let tool = ToolCallId::generate();
    let full = format!("{}\n", "line\n".repeat(8_000));
    assert!(full.len() > 16_384);

    let archived = archive
        .archive(
            tool,
            full.as_bytes(),
            "text/plain",
            provenance(),
            ToolOutputCap::default_prompt(),
        )
        .unwrap();

    assert!(archived.prompt_excerpt.truncated_for_prompt);
    assert_eq!(archived.prompt_bytes.len(), 16_384);
    assert!(archived.prompt_bytes.len() < full.len());
    assert_eq!(archived.full.byte_length, full.len() as u64);
    assert_eq!(archived.full.digest, digest_payload(full.as_bytes()));
    assert_eq!(
        archive.retrieve(archived.full.digest).unwrap(),
        full.as_bytes()
    );
    assert_eq!(
        archive.retrieve_for_tool_call(tool).unwrap(),
        full.as_bytes()
    );
    assert_eq!(
        archive.retrieve_excerpt(&archived.prompt_excerpt).unwrap(),
        archived.prompt_bytes
    );
}

#[test]
fn deduplicates_identical_outputs_by_hash() {
    let mut archive = ToolOutputArchive::new();
    let first = ToolCallId::generate();
    let second = ToolCallId::generate();
    let body = b"identical tool log";

    let a = archive
        .archive(first, body, "text/plain", provenance(), cap(64))
        .unwrap();
    let b = archive
        .archive(second, body, "text/plain", provenance(), cap(64))
        .unwrap();

    assert!(!a.deduplicated);
    assert!(b.deduplicated);
    assert_eq!(a.full.digest, b.full.digest);
    assert_eq!(archive.len(), 1);
    assert_eq!(archive.retrieve_for_tool_call(first).unwrap(), body);
    assert_eq!(archive.retrieve_for_tool_call(second).unwrap(), body);
}

#[test]
fn never_truncates_requested_critical_fragment_silently() {
    let mut archive = ToolOutputArchive::new();
    let tool = ToolCallId::generate();
    let body = b"CRITICAL_START exact fragment CRITICAL_END trailing noise that is long";
    let archived = archive
        .archive(tool, body, "text/plain", provenance(), cap(8))
        .unwrap();

    // Prompt view is capped, but the critical range is still fully archived.
    assert!(archived.prompt_excerpt.truncated_for_prompt);
    assert_eq!(archived.prompt_bytes, b"CRITICAL");

    let start = 0u64;
    let end = b"CRITICAL_START exact fragment CRITICAL_END".len() as u64;
    let critical = archive
        .retrieve_critical_fragment(
            archived.full.digest,
            start,
            end,
            NonZeroU64::new(64).unwrap(),
        )
        .unwrap();
    assert_eq!(critical, &body[start as usize..end as usize]);
    assert_eq!(critical, b"CRITICAL_START exact fragment CRITICAL_END");

    // Asking for more than the retrieval cap fails closed — no silent shorten.
    assert_eq!(
        archive.retrieve_critical_fragment(
            archived.full.digest,
            0,
            body.len() as u64,
            NonZeroU64::new(8).unwrap(),
        ),
        Err(ToolOutputError::CriticalFragmentExceedsCap {
            requested: body.len() as u64,
            cap: 8,
        })
    );

    // Tampered excerpt refs are rejected rather than returning wrong bytes.
    let mut bad = archived.prompt_excerpt.clone();
    bad.end = 4;
    assert_eq!(
        archive.retrieve_excerpt(&bad),
        Err(ToolOutputError::ExcerptDigestMismatch)
    );
}

#[test]
fn small_outputs_are_not_marked_truncated() {
    let mut archive = ToolOutputArchive::new();
    let tool = ToolCallId::generate();
    let body = b"short";
    let archived = archive
        .archive(tool, body, "text/plain", provenance(), cap(32))
        .unwrap();
    assert!(!archived.prompt_excerpt.truncated_for_prompt);
    assert_eq!(archived.prompt_bytes, body);
    assert_eq!(archived.prompt_excerpt.start, 0);
    assert_eq!(archived.prompt_excerpt.end, 5);
}

#[test]
fn conflicting_retry_and_forged_excerpt_cannot_replace_archived_evidence() {
    let mut archive = ToolOutputArchive::new();
    let id = ToolCallId::generate();
    let saved = archive
        .archive(id, b"original", "text/plain", provenance(), cap(3))
        .unwrap();
    assert_eq!(
        archive.archive(id, b"changed", "text/plain", provenance(), cap(3)),
        Err(ToolOutputError::ToolCallMismatch(id))
    );
    assert_eq!(archive.retrieve_for_tool_call(id).unwrap(), b"original");
    let mut excerpt = saved.prompt_excerpt;
    excerpt.truncated_for_prompt = false;
    assert_eq!(
        archive.retrieve_excerpt(&excerpt),
        Err(ToolOutputError::InvalidExcerptRange)
    );
}
