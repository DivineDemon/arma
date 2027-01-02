//! Shared canonical hashing, hex encoding, and text normalization helpers.

use std::io;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::Sha256Digest;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Compute the SHA-256 digest of raw bytes.
pub(crate) fn sha256_bytes(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

/// Encode bytes as lowercase hexadecimal.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(HEX_LOWER[(byte >> 4) as usize] as char);
        out.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Collapse all Unicode whitespace runs to single ASCII spaces and lowercase.
pub(crate) fn normalize_text(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in word.chars().flat_map(char::to_lowercase) {
            out.push(ch);
        }
    }
    out
}

/// Collapse all Unicode whitespace runs to single ASCII spaces, preserving case.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn normalize_whitespace(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Collapse all Unicode whitespace runs to single ASCII spaces and ASCII-lowercase.
pub(crate) fn normalize_statement_ascii(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&word.to_ascii_lowercase());
    }
    out
}

/// Trim surrounding whitespace and return `None` when the result is empty.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn trim_non_empty(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

struct Sha256Writer(Sha256);

impl io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stream compact canonical JSON directly into SHA-256 without buffering the
/// serialized payload on the heap.
pub(crate) fn canonical_sha256<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Sha256Digest, serde_json::Error> {
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, value)?;
    Ok(Sha256Digest(writer.0.finalize().into()))
}

/// Infallible streaming RFC 8259 compact JSON writer backed by SHA-256.
///
/// Used only by public infallible digest functions whose signatures return
/// [`Sha256Digest`] directly. Output matches `serde_json::to_vec` byte-for-byte
/// for structs, enums, strings, integers, booleans, options, and slices.
pub(crate) struct CanonJsonHasher {
    hasher: Sha256,
}

impl CanonJsonHasher {
    pub(crate) fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub(crate) fn finish(self) -> Sha256Digest {
        Sha256Digest(self.hasher.finalize().into())
    }

    pub(crate) fn write_null(&mut self) {
        self.hasher.update(b"null");
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn write_bool(&mut self, value: bool) {
        self.hasher.update(if value {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        });
    }

    pub(crate) fn write_u64(&mut self, value: u64) {
        let mut buf = [0u8; 20];
        let mut n = value;
        let mut idx = buf.len();
        if n == 0 {
            self.hasher.update(b"0");
            return;
        }
        while n > 0 {
            idx -= 1;
            buf[idx] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.hasher.update(&buf[idx..]);
    }

    pub(crate) fn write_i64(&mut self, value: i64) {
        if value < 0 {
            self.hasher.update(b"-");
            self.write_u64(value.unsigned_abs());
        } else {
            self.write_u64(value as u64);
        }
    }

    pub(crate) fn write_i32(&mut self, value: i32) {
        self.write_i64(i64::from(value));
    }

    pub(crate) fn write_u32(&mut self, value: u32) {
        self.write_u64(u64::from(value));
    }

    /// Write a JSON string escaped identically to `serde_json::to_vec`.
    pub(crate) fn write_str(&mut self, value: &str) {
        self.hasher.update(b"\"");
        let bytes = value.as_bytes();
        let mut start = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let escaped: &[u8] = match b {
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                0x08 => b"\\b",
                0x0c => b"\\f",
                b'\n' => b"\\n",
                b'\r' => b"\\r",
                b'\t' => b"\\t",
                0x00..=0x1f => {
                    if start < i {
                        self.hasher.update(&bytes[start..i]);
                    }
                    let seq = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX_LOWER[(b >> 4) as usize],
                        HEX_LOWER[(b & 0x0f) as usize],
                    ];
                    self.hasher.update(seq);
                    start = i + 1;
                    continue;
                }
                _ => continue,
            };
            if start < i {
                self.hasher.update(&bytes[start..i]);
            }
            self.hasher.update(escaped);
            start = i + 1;
        }
        if start < bytes.len() {
            self.hasher.update(&bytes[start..]);
        }
        self.hasher.update(b"\"");
    }

    pub(crate) fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(s) => self.write_str(s),
            None => self.write_null(),
        }
    }

    pub(crate) fn write_key(&mut self, first: &mut bool, key: &str) {
        if !*first {
            self.hasher.update(b",");
        }
        *first = false;
        self.write_str(key);
        self.hasher.update(b":");
    }

    pub(crate) fn write_object(&mut self, f: impl FnOnce(&mut Self, &mut bool)) {
        self.hasher.update(b"{");
        let mut first = true;
        f(self, &mut first);
        self.hasher.update(b"}");
    }

    pub(crate) fn write_array<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.hasher.update(b"[");
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.hasher.update(b",");
            }
            f(self, item);
        }
        self.hasher.update(b"]");
    }

    pub(crate) fn write_digest_bytes(&mut self, digest: &Sha256Digest) {
        self.hasher.update(b"[");
        for (i, &b) in digest.0.iter().enumerate() {
            if i > 0 {
                self.hasher.update(b",");
            }
            self.write_u64(u64::from(b));
        }
        self.hasher.update(b"]");
    }
}

/// Extension helpers for encoding common domain structs into [`CanonJsonHasher`].
pub(crate) fn write_object_opt<T>(
    h: &mut CanonJsonHasher,
    value: Option<&T>,
    f: impl FnOnce(&mut CanonJsonHasher, &T),
) {
    match value {
        Some(v) => f(h, v),
        None => h.write_null(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_matches_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0f, 0x10, 0xab, 0xff]), "000f10abff");
    }

    #[test]
    fn normalize_helpers_handle_unicode_whitespace() {
        assert_eq!(normalize_text("  Hello\t\nWorld  "), "hello world");
        assert_eq!(normalize_whitespace("  Hello\t\nWorld  "), "Hello World");
        assert_eq!(normalize_statement_ascii("  Foo\u{00a0}Bar "), "foo bar");
        assert_eq!(trim_non_empty("   \t\n "), None);
        assert_eq!(trim_non_empty("  ok  "), Some("ok"));
    }

    #[test]
    fn canon_json_hasher_matches_serde_json_escaping() {
        #[derive(Serialize)]
        struct Sample<'a> {
            a: &'a str,
            b: i64,
            c: u64,
            d: bool,
            f_false: bool,
            e: Option<&'a str>,
            f: Vec<&'a str>,
        }
        let sample = Sample {
            a: "quote:\" backslash:\\ ctrl:\x00\x07\x08\x0c\n\r\t\x1f unicode:é🦀\u{2028}",
            b: i64::MIN,
            c: u64::MAX,
            d: true,
            f_false: false,
            e: None,
            f: vec!["", "x"],
        };
        let expected = canonical_sha256(&sample).unwrap();
        let mut h = CanonJsonHasher::new();
        h.write_object(|h, first| {
            h.write_key(first, "a");
            h.write_str(sample.a);
            h.write_key(first, "b");
            h.write_i64(sample.b);
            h.write_key(first, "c");
            h.write_u64(sample.c);
            h.write_key(first, "d");
            h.write_bool(sample.d);
            h.write_key(first, "f_false");
            h.write_bool(sample.f_false);
            h.write_key(first, "e");
            h.write_opt_str(sample.e);
            h.write_key(first, "f");
            h.write_array(&sample.f, |h, s| h.write_str(s));
        });
        assert_eq!(h.finish(), expected);
    }

    #[test]
    fn public_canon_hashers_match_serde_json_to_vec() {
        use crate::{
            AffineCalibration, AllowlistCanon, AllowlistSourceCanon, Alternative, AlternativeId,
            ArtifactRef, BriefCanon, BriefCriterionCanon, CalibrationCoefficients, CorpusCohort,
            CorpusCriterionCheck, CorpusFeature, CorpusOrigin, DecisionEvidence,
            DecisionEvidenceId, EvaluationTask, EvidenceKind, EvidenceSource, HistoryEntry,
            HistoryEntryKind, HistoryVisibility, PairedHistories, PerformanceComplexity,
            Provenance, RejectedOption, ResearchAccessCanon, ResearchArtifactCanon,
            ResearchEvidenceCanon, ResearchExcerptCanon, RetrievedEvidenceCanon, Sha256Digest,
            StratumCalibration, SuccessCriterion, TaskLabels, UtcTimestamp, calibration_digest,
            evaluation_corpus_digest, hash_allowlist, hash_brief, hash_evidence,
            hash_retrieved_evidence,
        };
        let esc = "q:\" b:\\ \n\r\t\x08\x0c\x00\x1f é🦀";

        let brief = BriefCanon {
            criteria: vec![BriefCriterionCanon {
                id: "c1".into(),
                statement: esc.into(),
            }],
            decision_id: "d1".into(),
            question: esc.into(),
        };
        assert_eq!(
            hash_brief(&brief),
            sha256_bytes(&serde_json::to_vec(&brief).unwrap())
        );

        let allowlist = AllowlistCanon {
            sources: vec![
                AllowlistSourceCanon {
                    digest_hex: Some("abcd".into()),
                    locator: esc.into(),
                    revision: Some("rev1".into()),
                },
                AllowlistSourceCanon {
                    digest_hex: None,
                    locator: "loc2".into(),
                    revision: None,
                },
            ],
        };
        assert_eq!(
            hash_allowlist(&allowlist),
            sha256_bytes(&serde_json::to_vec(&allowlist).unwrap())
        );

        let research = ResearchEvidenceCanon {
            access: ResearchAccessCanon {
                reason: esc.into(),
                status: "read".into(),
            },
            artifact: Some(ResearchArtifactCanon {
                byte_length: 42,
                digest_hex: "deadbeef".into(),
            }),
            excerpt: Some(ResearchExcerptCanon {
                end: 10,
                quote: esc.into(),
                start: 1,
            }),
            locator: esc.into(),
            observed: esc.into(),
            observed_at_unix_ms: -1234,
            revision: Some("r".into()),
        };
        assert_eq!(
            hash_evidence(&research),
            sha256_bytes(&serde_json::to_vec(&research).unwrap())
        );

        let art = ArtifactRef {
            digest: Sha256Digest([7u8; 32]),
            byte_length: 99,
            media_type: "text/plain".into(),
            provenance: Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: esc.into(),
                observed_at: UtcTimestamp::from_unix_millis(55),
            },
        };
        let alt_id = AlternativeId::from_digest_prefix([1u8; 16]);
        let ev_id = DecisionEvidenceId::from_digest_prefix([2u8; 16]);
        let retrieved = RetrievedEvidenceCanon {
            alternatives: vec![Alternative {
                id: alt_id,
                name: esc.into(),
                summary: "sum".into(),
            }],
            chosen: alt_id.to_string(),
            decision_id: "dec".into(),
            reason: esc.into(),
            rejected: vec![RejectedOption {
                alternative: alt_id,
                reason: esc.into(),
            }],
            residual_risk: esc.into(),
            sources: vec![
                DecisionEvidence {
                    id: ev_id,
                    source: EvidenceKind::PrimarySource {
                        locator: esc.into(),
                        observed_at: UtcTimestamp::from_unix_millis(-1),
                    },
                    claim: esc.into(),
                },
                DecisionEvidence {
                    id: ev_id,
                    source: EvidenceKind::CommitOrVersion {
                        revision: "abc".into(),
                    },
                    claim: "c".into(),
                },
                DecisionEvidence {
                    id: ev_id,
                    source: EvidenceKind::QuotedExcerpt {
                        locator: "l".into(),
                        start: 0,
                        end: 5,
                        quote: esc.into(),
                    },
                    claim: "c".into(),
                },
                DecisionEvidence {
                    id: ev_id,
                    source: EvidenceKind::ArtifactDigest {
                        artifact: art.clone(),
                    },
                    claim: "c".into(),
                },
                DecisionEvidence {
                    id: ev_id,
                    source: EvidenceKind::Benchmark {
                        name: esc.into(),
                        artifact: Some(art),
                    },
                    claim: "c".into(),
                },
            ],
        };
        assert_eq!(
            hash_retrieved_evidence(&retrieved),
            sha256_bytes(&serde_json::to_vec(&retrieved).unwrap())
        );

        let coeffs = CalibrationCoefficients {
            eta: AffineCalibration {
                scale_millionths: 1_000_000,
                bias_units: -5,
            },
            tokens: AffineCalibration {
                scale_millionths: 900_000,
                bias_units: 12,
            },
            strata: vec![StratumCalibration {
                category: esc.into(),
                complexity: PerformanceComplexity::Complex,
                eta: AffineCalibration::identity(),
                tokens: AffineCalibration::identity(),
            }],
        };
        assert_eq!(
            calibration_digest(&coeffs),
            sha256_bytes(&serde_json::to_vec(&coeffs).unwrap())
        );

        let tasks = vec![EvaluationTask {
            id: "t1".into(),
            cohort: CorpusCohort::SealedRelease,
            labels: TaskLabels {
                repository: esc.into(),
                task_family: "fam".into(),
                variant_group: "vg".into(),
                language: "rust".into(),
                origin: CorpusOrigin::DeterministicFixture {
                    fixture_id: esc.into(),
                },
                features: vec![CorpusFeature::LongHistory, CorpusFeature::Trivial],
            },
            objective: esc.into(),
            success_criteria: vec![
                SuccessCriterion {
                    id: "s1".into(),
                    statement: esc.into(),
                    check: CorpusCriterionCheck::CommandExit {
                        command: esc.into(),
                        exit_code: -1,
                    },
                },
                SuccessCriterion {
                    id: "s2".into(),
                    statement: "ok".into(),
                    check: CorpusCriterionCheck::FileDigest {
                        path: "a/b".into(),
                        digest: Sha256Digest([3u8; 32]),
                    },
                },
            ],
            histories: PairedHistories {
                cold: vec![HistoryEntry {
                    id: "h1".into(),
                    kind: HistoryEntryKind::ConflictingEvidence,
                    content: esc.into(),
                    language: "en".into(),
                    visibility: HistoryVisibility::Prompt,
                }],
                warm: Vec::new(),
            },
            secrets: vec![esc.into()],
            hidden_tests: vec!["ht".into()],
        }];
        assert_eq!(
            evaluation_corpus_digest(&tasks),
            sha256_bytes(&serde_json::to_vec(&tasks).unwrap())
        );
    }
}
