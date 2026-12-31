use arma_domain::Secret;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};

use zeroize::{Zeroize, Zeroizing};

use super::MAX_SECRET_BYTES;

const DEFAULT_MARKER: &[u8] = b"[redacted]";
const CANDIDATE_MARKERS: &[&[u8]] = &[
    b"[redacted]",
    b"[REDACTED]",
    b"<scrubbed>",
    b"[********]",
    b"{########}",
];
const MAX_REDACTION_PASSES: usize = 8;
const MIN_B64_TOKEN_BYTES: usize = 10;
const MAX_B64_TOKEN_BYTES: usize = (MAX_SECRET_BYTES * 4) / 3 + 256;

struct PreparedSecret<'a> {
    raw: &'a str,
    raw_bytes: &'a [u8],
    b64_variants: Vec<Zeroizing<Vec<u8>>>,
    exact_patterns: Vec<Zeroizing<Vec<u8>>>,
}

impl<'a> PreparedSecret<'a> {
    fn new(secret: &'a Secret) -> Self {
        let raw = secret.expose();
        let raw_bytes = raw.as_bytes();

        let mut b64_variants = Vec::with_capacity(4);
        for encoded in [
            STANDARD.encode(raw_bytes),
            STANDARD_NO_PAD.encode(raw_bytes),
            URL_SAFE.encode(raw_bytes),
            URL_SAFE_NO_PAD.encode(raw_bytes),
        ] {
            push_unique(&mut b64_variants, Zeroizing::new(encoded.into_bytes()));
        }

        let mut exact_patterns = Vec::with_capacity(8);
        push_unique(&mut exact_patterns, Zeroizing::new(raw_bytes.to_vec()));
        for b64 in &b64_variants {
            push_unique(&mut exact_patterns, b64.clone());
        }
        if let Ok(json_quoted) = serde_json::to_string(raw)
            && json_quoted.len() >= 2
        {
            let json_quoted = Zeroizing::new(json_quoted);
            let single = &json_quoted[1..json_quoted.len() - 1];
            push_unique(
                &mut exact_patterns,
                Zeroizing::new(single.as_bytes().to_vec()),
            );
            if single.contains('/') {
                push_unique(
                    &mut exact_patterns,
                    Zeroizing::new(single.replace('/', "\\/").into_bytes()),
                );
            }
            if let Ok(double_quoted) = serde_json::to_string(single)
                && double_quoted.len() >= 2
            {
                let double_quoted = Zeroizing::new(double_quoted);
                let double = &double_quoted[1..double_quoted.len() - 1];
                push_unique(
                    &mut exact_patterns,
                    Zeroizing::new(double.as_bytes().to_vec()),
                );
            }
        }

        Self {
            raw,
            raw_bytes,
            b64_variants,
            exact_patterns,
        }
    }
}

/// Multi-representation redaction for trusted diagnostics and prompt assembly.
///
/// Scrubs literal secret bytes as well as URL percent-encoded (including
/// form-encoded `+`, mixed-case hex, partial component encoding, over-encoded
/// ASCII, and URL-encoded Base64), standard and URL-safe Base64 (padded,
/// unpadded, and enclosing Base64 tokens such as HTTP `Basic user:secret`),
/// and JSON-escaped (`\"`, `\\`, `\/`, `\n`, `\uXXXX`, and double-escaped)
/// forms. Selects a collision-free replacement marker and iterates bounded
/// coalesced passes so overlapping matches collapse cleanly and marker
/// collisions or splice boundaries never wipe unrelated diagnostic context.
pub fn redact(input: &[u8], secrets: &[&Secret]) -> Vec<u8> {
    let prepared: Vec<PreparedSecret<'_>> = secrets
        .iter()
        .filter(|s| !s.expose().is_empty())
        .map(|s| PreparedSecret::new(s))
        .collect();
    if prepared.is_empty() || input.is_empty() {
        return input.to_vec();
    }

    let marker = select_marker(&prepared);
    let mut current = Zeroizing::new(input.to_vec());

    for _ in 0..MAX_REDACTION_PASSES {
        let ranges = find_all_matches(&current, &prepared);
        if ranges.is_empty() {
            return std::mem::take(&mut *current);
        }
        current = Zeroizing::new(replace_coalesced(&current, &ranges, &marker));
    }

    // Defensive termination guarantee: if adversarial multi-secret splice rules
    // still match after MAX_REDACTION_PASSES with a non-empty marker, excise
    // matched spans directly (empty replacement) until fixed-point so benign
    // surrounding context is still preserved and zero secret bytes remain.
    for _ in 0..MAX_REDACTION_PASSES {
        let ranges = find_all_matches(&current, &prepared);
        if ranges.is_empty() {
            return std::mem::take(&mut *current);
        }
        current = Zeroizing::new(replace_coalesced(&current, &ranges, b""));
    }
    std::mem::take(&mut *current)
}

fn select_marker(prepared: &[PreparedSecret<'_>]) -> Vec<u8> {
    for &candidate in CANDIDATE_MARKERS {
        if find_all_matches(candidate, prepared).is_empty() {
            return candidate.to_vec();
        }
    }
    for byte in b"*#~^!|@" {
        let candidate = [*byte; 8];
        if find_all_matches(&candidate, prepared).is_empty() {
            return candidate.to_vec();
        }
    }
    DEFAULT_MARKER.to_vec()
}

fn find_all_matches(input: &[u8], prepared: &[PreparedSecret<'_>]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();

    for item in prepared {
        // 1. Exact literal, Base64/Base64URL, and canonical JSON-escaped patterns.
        for pat in &item.exact_patterns {
            if pat.is_empty() || pat.len() > input.len() {
                continue;
            }
            for (start, window) in input.windows(pat.len()).enumerate() {
                if window == pat.as_slice() {
                    ranges.push((start, start + pat.len()));
                }
            }
        }

        // 2. Streaming URL percent-encoding / form-encoding (`+` and `%XX`) matcher
        //    over both the raw secret bytes AND its Base64 forms (catches URL-encoded Base64!).
        collect_url_encoded_matches(input, item.raw_bytes, &mut ranges);
        for b64 in &item.b64_variants {
            collect_url_encoded_matches(input, b64, &mut ranges);
        }

        // 3. Streaming JSON-escape (`\"`, `\/`, `\n`, `\uXXXX`, and double-escaped `\\uXXXX`) matcher.
        collect_json_escaped_matches(input, item.raw, &mut ranges);
    }

    // 4. Enclosing Base64/Base64URL token decoding (e.g., HTTP Basic `base64("user:secret")`).
    collect_decoded_base64_token_matches(input, prepared, &mut ranges);

    coalesce_ranges(ranges)
}

fn collect_url_encoded_matches(input: &[u8], target: &[u8], ranges: &mut Vec<(usize, usize)>) {
    if target.is_empty() || input.len() < target.len() {
        return;
    }
    let first = target[0];
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        let could_start = b == first || b == b'%' || (first == b' ' && b == b'+');
        if could_start && let Some(end) = match_url_encoded_at(input, i, target) {
            ranges.push((i, end));
        }
        i += 1;
    }
}

fn match_url_encoded_at(input: &[u8], start: usize, target: &[u8]) -> Option<usize> {
    let mut pos = start;
    for &expected in target {
        if pos >= input.len() {
            return None;
        }
        let cur = input[pos];
        if cur == b'%'
            && pos + 2 < input.len()
            && let Some(decoded) = decode_hex_pair(input[pos + 1], input[pos + 2])
            && decoded == expected
        {
            pos += 3;
        } else if cur == expected || (expected == b' ' && cur == b'+') {
            pos += 1;
        } else {
            return None;
        }
    }
    Some(pos)
}

fn collect_json_escaped_matches(input: &[u8], target: &str, ranges: &mut Vec<(usize, usize)>) {
    if target.is_empty() || input.is_empty() {
        return;
    }
    let first_char = target.chars().next().unwrap();
    let mut first_utf8 = [0u8; 4];
    let first_byte = first_char.encode_utf8(&mut first_utf8).as_bytes()[0];

    for start in 0..input.len() {
        let cur = input[start];
        if (cur == first_byte || cur == b'\\')
            && let Some(end) = match_json_escaped_at(input, start, target)
        {
            ranges.push((start, end));
        }
    }
}

fn match_json_escaped_at(input: &[u8], start: usize, target: &str) -> Option<usize> {
    let chars: Vec<char> = target.chars().collect();
    // Memoize failed `(pos, remaining_len)` states so adversarial runs of
    // backslashes cannot trigger exponential `O(3^N)` backtracking.
    let mut failed = std::collections::HashSet::new();
    match_json_chars(input, start, &chars, &mut failed)
}

fn match_json_chars(
    input: &[u8],
    pos: usize,
    remaining: &[char],
    failed: &mut std::collections::HashSet<(usize, usize)>,
) -> Option<usize> {
    let Some((&expected, rest)) = remaining.split_first() else {
        return Some(pos);
    };
    if pos >= input.len() || failed.contains(&(pos, remaining.len())) {
        return None;
    }

    let mut advances = [0usize; 4];
    let count = candidate_json_char_advances(input, pos, expected, &mut advances);
    for &next_pos in &advances[..count] {
        if let Some(end) = match_json_chars(input, next_pos, rest, failed) {
            return Some(end);
        }
    }
    failed.insert((pos, remaining.len()));
    None
}

fn candidate_json_char_advances(
    input: &[u8],
    pos: usize,
    expected: char,
    out: &mut [usize; 4],
) -> usize {
    let mut len = 0usize;
    let mut push = |next_pos: usize| {
        if len < out.len() && !out[..len].contains(&next_pos) {
            out[len] = next_pos;
            len += 1;
        }
    };

    // Double-escaped backslash `\\\\` (4 bytes representing one `\` in double-encoded JSON).
    if expected == '\\' && input[pos..].starts_with(b"\\\\\\\\") {
        push(pos + 4);
    }

    // 2-level (`\\...`) and 1-level (`\...`) JSON escape sequences, longest first.
    for slash_len in [2usize, 1usize] {
        if pos + slash_len >= input.len()
            || !input[pos..pos + slash_len].iter().all(|&b| b == b'\\')
        {
            continue;
        }
        let code = input[pos + slash_len];
        let short_match = match code {
            b'"' => Some('"'),
            b'\\' if slash_len == 1 => Some('\\'),
            b'/' => Some('/'),
            b'b' => Some('\u{0008}'),
            b'f' => Some('\u{000c}'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            _ => None,
        };
        if short_match == Some(expected) {
            push(pos + slash_len + 1);
        }
        // Double-escaped quote `\\\"` (3 bytes: `\\` + `\"`) in nested JSON strings.
        if slash_len == 2
            && code == b'\\'
            && pos + 3 < input.len()
            && input[pos + 3] == b'"'
            && expected == '"'
        {
            push(pos + 4);
        }
        if code == b'u' && pos + slash_len + 5 <= input.len() {
            let hex = &input[pos + slash_len + 1..pos + slash_len + 5];
            if let Some(unit) = decode_hex_u16(hex) {
                if let Some(ch) = char::from_u32(u32::from(unit))
                    && ch == expected
                {
                    push(pos + slash_len + 5);
                }
                // UTF-16 surrogate pair (`\uD8xx\uDCxx` or `\\uD8xx\\uDCxx`) for non-BMP chars.
                if (0xD800..=0xDBFF).contains(&unit) {
                    let next = pos + slash_len + 5;
                    if next + slash_len + 5 <= input.len()
                        && input[next..next + slash_len].iter().all(|&b| b == b'\\')
                        && input[next + slash_len] == b'u'
                        && let Some(low) =
                            decode_hex_u16(&input[next + slash_len + 1..next + slash_len + 5])
                        && (0xDC00..=0xDFFF).contains(&low)
                    {
                        let cp =
                            0x10000 + ((u32::from(unit - 0xD800)) << 10) + u32::from(low - 0xDC00);
                        if char::from_u32(cp) == Some(expected) {
                            push(next + slash_len + 5);
                        }
                    }
                }
            }
        }
    }

    let mut utf8_buf = [0u8; 4];
    let encoded = expected.encode_utf8(&mut utf8_buf).as_bytes();
    if input[pos..].starts_with(encoded) {
        push(pos + encoded.len());
    }

    len
}

fn collect_decoded_base64_token_matches(
    input: &[u8],
    prepared: &[PreparedSecret<'_>],
    ranges: &mut Vec<(usize, usize)>,
) {
    let mut idx = 0;
    while idx < input.len() {
        if !is_b64_candidate_start(input, idx) {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < input.len() {
            if is_b64_body_byte(input[idx]) {
                idx += 1;
            } else if input[idx] == b'\\' && idx + 1 < input.len() && input[idx + 1] == b'/' {
                // Handle JSON-escaped `\/` inside Base64 tokens.
                idx += 2;
            } else if input[idx] == b'%'
                && idx + 2 < input.len()
                && let Some(decoded) = decode_hex_pair(input[idx + 1], input[idx + 2])
                && (is_b64_body_byte(decoded) || decoded == b'=')
            {
                // Handle URL-encoded `%2B`, `%2F`, `%3D` inside Base64 tokens.
                idx += 3;
            } else {
                break;
            }
        }
        let mut pad = 0usize;
        while pad < 2 && idx < input.len() && input[idx] == b'=' {
            idx += 1;
            pad += 1;
        }
        let end = idx;
        let span = &input[start..end];
        if span.len() >= MIN_B64_TOKEN_BYTES && span.len() <= MAX_B64_TOKEN_BYTES * 3 {
            let normalized = normalize_b64_candidate(span);
            if b64_token_contains_secret(&normalized, prepared) {
                ranges.push((start, end));
                continue;
            }
            // Adjacent prefix/suffix text (e.g., `Basic<b64>` or `tok<b64>`):
            // check each 4-byte alignment offset on the normalized token.
            if normalized.len() >= MIN_B64_TOKEN_BYTES + 4 {
                for offset in 1..4usize {
                    if offset < normalized.len()
                        && normalized.len() - offset >= MIN_B64_TOKEN_BYTES
                        && b64_token_contains_secret(&normalized[offset..], prepared)
                    {
                        ranges.push((start, end));
                        break;
                    }
                }
            }
        }
    }
}

fn is_b64_candidate_start(input: &[u8], idx: usize) -> bool {
    let b = input[idx];
    if is_b64_body_byte(b) {
        return true;
    }
    if b == b'\\' && idx + 1 < input.len() && input[idx + 1] == b'/' {
        return true;
    }
    if b == b'%'
        && idx + 2 < input.len()
        && let Some(decoded) = decode_hex_pair(input[idx + 1], input[idx + 2])
    {
        return is_b64_body_byte(decoded);
    }
    false
}

fn normalize_b64_candidate(span: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(span.len()));
    let mut i = 0;
    while i < span.len() {
        if span[i] == b'\\' && i + 1 < span.len() && span[i + 1] == b'/' {
            out.push(b'/');
            i += 2;
        } else if span[i] == b'%'
            && i + 2 < span.len()
            && let Some(decoded) = decode_hex_pair(span[i + 1], span[i + 2])
            && (is_b64_body_byte(decoded) || decoded == b'=')
        {
            out.push(decoded);
            i += 3;
        } else {
            out.push(span[i]);
            i += 1;
        }
    }
    out
}

fn b64_token_contains_secret(token: &[u8], prepared: &[PreparedSecret<'_>]) -> bool {
    let trimmed = token
        .strip_suffix(b"==")
        .or_else(|| token.strip_suffix(b"="))
        .unwrap_or(token);
    if trimmed.len() < MIN_B64_TOKEN_BYTES {
        return false;
    }
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(mut decoded) = engine.decode(trimmed) {
            let matched = prepared.iter().any(|item| {
                decoded.len() >= item.raw_bytes.len()
                    && decoded
                        .windows(item.raw_bytes.len())
                        .any(|w| w == item.raw_bytes)
            });
            decoded.zeroize();
            if matched {
                return true;
            }
        }
    }
    false
}

const fn is_b64_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn coalesce_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn replace_coalesced(input: &[u8], ranges: &[(usize, usize)], marker: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0;
    for &(start, end) in ranges {
        if start >= cursor {
            out.extend_from_slice(&input[cursor..start]);
            out.extend_from_slice(marker);
            cursor = end;
        }
    }
    out.extend_from_slice(&input[cursor..]);
    out
}

fn push_unique(list: &mut Vec<Zeroizing<Vec<u8>>>, candidate: Zeroizing<Vec<u8>>) {
    if !candidate.is_empty() && !list.contains(&candidate) {
        list.push(candidate);
    }
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn decode_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let Some(h) = decode_hex_nibble(hi) else {
        return None;
    };
    let Some(l) = decode_hex_nibble(lo) else {
        return None;
    };
    Some((h << 4) | l)
}

fn decode_hex_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    let hi = decode_hex_pair(bytes[0], bytes[1])?;
    let lo = decode_hex_pair(bytes[2], bytes[3])?;
    Some(u16::from_be_bytes([hi, lo]))
}
