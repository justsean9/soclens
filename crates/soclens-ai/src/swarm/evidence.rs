use super::dag::READ_SWARM_ARTIFACT_TOOL;
use super::seeder::sanitize_seed_text;
use crate::prompt_safety::wrap_untrusted_data;
use chrono::Utc;
use regex::Regex;
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{SwarmArtifactRecord, SwarmEvidenceItem, SwarmEvidenceVerdict};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use uuid::Uuid;

/// Maximum inline evidence payload size before compaction into an Evidence Ledger reference (12 KiB).
pub const EVIDENCE_COMPACTION_THRESHOLD_BYTES: usize = 12 * 1024;
/// Maximum allowed length for a `swarm_artifacts` identifier (`art_...`).
pub const SWARM_ARTIFACT_ID_MAX_LEN: usize = 128;
const COMPACT_PREVIEW_CHARS: usize = 2048;
const TRUNC_MARK: &str = "\n...[truncated]";

static UNCLOSED_CP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)</\s*compacted_turn_checkpoint").unwrap());

/// Optional Swarm v2 metadata attached to a [`SwarmEvidenceItem`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwarmEvidenceMetadata {
    pub verdict: Option<SwarmEvidenceVerdict>,
    pub bisection_window: Option<String>,
    pub artifact_id: Option<String>,
}

/// In-memory Evidence Ledger storing full redacted tool outputs that exceed 12 KiB.
#[derive(Debug, Default, Clone)]
pub struct EvidenceLedger {
    blobs: HashMap<String, String>,
}

impl EvidenceLedger {
    pub fn get(&self, evidence_id: &str) -> Option<&str> {
        self.blobs.get(evidence_id).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Compact `raw_output` into a `SwarmEvidenceItem`, storing full redacted payloads > 12 KiB
    /// in the ledger and returning a bounded summary with an `[evidence_ref: ...]` pointer.
    pub fn record_tool_output(
        &mut self,
        source: &str,
        raw_output: &str,
        confidence: f64,
    ) -> SwarmEvidenceItem {
        self.record_tool_output_with_metadata(
            source,
            raw_output,
            confidence,
            SwarmEvidenceMetadata::default(),
        )
    }

    /// Compact `raw_output` into a `SwarmEvidenceItem` and attach optional redacted
    /// `verdict`, `bisection_window`, and validated `artifact_id` metadata.
    pub fn record_tool_output_with_metadata(
        &mut self,
        source: &str,
        raw_output: &str,
        confidence: f64,
        metadata: SwarmEvidenceMetadata,
    ) -> SwarmEvidenceItem {
        let clean_source = redact_secrets(source);
        let clean_output = redact_secrets(raw_output);
        let entities = extract_evidence_entities(&clean_output);
        let id = format!("ev_{}", Uuid::new_v4().simple());

        let summary = if clean_output.len() > EVIDENCE_COMPACTION_THRESHOLD_BYTES {
            let total_bytes = clean_output.len();
            self.blobs.insert(id.clone(), clean_output.clone());
            let preview: String = clean_output.chars().take(COMPACT_PREVIEW_CHARS).collect();
            format!("{preview}\n...[evidence_ref: {id}] (compacted from {total_bytes} bytes)")
        } else {
            clean_output
        };

        let mut item = SwarmEvidenceItem {
            id,
            source: clean_source,
            summary,
            entities,
            confidence: confidence.clamp(0.0, 1.0),
            observed_at: Utc::now(),
            ..Default::default()
        };
        apply_evidence_metadata(&mut item, metadata);
        item
    }
}

/// Apply any `Some(...)` fields from `metadata` onto `item` without clearing existing values.
pub fn apply_evidence_metadata(item: &mut SwarmEvidenceItem, metadata: SwarmEvidenceMetadata) {
    if let Some(verdict) = metadata.verdict {
        item.verdict = Some(verdict);
    }
    if let Some(window) = metadata.bisection_window {
        let clean = redact_secrets(window.trim());
        if !clean.is_empty() {
            item.bisection_window = Some(clean);
        }
    }
    if let Some(artifact_id) = metadata.artifact_id {
        let trimmed = artifact_id.trim();
        if is_valid_swarm_artifact_id(trimmed) {
            item.artifact_id = Some(trimmed.to_string());
        }
    }
}

/// Extract redacted IOC strings from an evidence payload.
pub fn extract_evidence_entities(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for ioc in extract_iocs(text) {
        let clean = redact_secrets(&ioc.value);
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
            if out.len() >= 25 {
                break;
            }
        }
    }
    out
}

/// Validate that `id` is a bounded `art_[A-Za-z0-9_-]+` identifier without whitespace or controls.
pub fn is_valid_swarm_artifact_id(id: &str) -> bool {
    id.len() <= SWARM_ARTIFACT_ID_MAX_LEN
        && id.strip_prefix("art_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

pub(super) fn trunc_utf8(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn sanitize_artifact_text(raw: &str) -> String {
    let base = sanitize_seed_text(raw);
    UNCLOSED_CP_RE
        .replace_all(&base, "&lt;/compacted_turn_checkpoint")
        .into_owned()
}

pub(super) fn push_unique_bounded(
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    val: &str,
    cap: usize,
) {
    if out.len() < cap && !val.is_empty() && seen.insert(val.to_ascii_lowercase()) {
        out.push(val.to_string());
    }
}

pub(super) fn build_artifact_envelope(
    stored: &SwarmArtifactRecord,
    tool: &str,
    original_bytes: usize,
    truncated_at_cap: bool,
    window: Option<&str>,
    entities: &[String],
    max_envelope_bytes: usize,
) -> String {
    let cap_s = if truncated_at_cap {
        " | truncated_at_storage_cap: true"
    } else {
        ""
    };
    let (id, bl) = (&stored.id, stored.byte_len);
    let mut hdr = vec![
        format!("[artifact_id: {id}]"),
        format!("tool: {tool} | byte_len: {bl} | original_bytes: {original_bytes}{cap_s}"),
    ];
    hdr.extend(window.map(|w| format!("bisection_window: {w}")));
    let mut iocs = String::new();
    for ent in entities {
        let sep = if iocs.is_empty() { "" } else { ", " };
        if iocs.len() + sep.len() + ent.len() > 512 {
            break;
        }
        iocs.push_str(sep);
        iocs.push_str(ent);
    }
    if !iocs.is_empty() {
        hdr.push(format!("extracted_iocs: {iocs}"));
    }
    hdr.push(format!(
        "hint: Use {READ_SWARM_ARTIFACT_TOOL}(artifact_id=\"{id}\", offset_chars, max_chars, contains_filter) to inspect more."
    ));
    let head = hdr.join("\n");
    let mut prev = trunc_utf8(&stored.redacted_payload, 3_072).to_string();
    loop {
        let body = if prev.is_empty() {
            head.clone()
        } else {
            format!("{head}\npreview:\n{prev}")
        };
        let wrapped = wrap_untrusted_data("swarm_tool_output", &body);
        if wrapped.len() < max_envelope_bytes {
            return wrapped;
        }
        if prev.is_empty() {
            break;
        }
        let over = wrapped
            .len()
            .saturating_sub(max_envelope_bytes.saturating_sub(1));
        let extra = usize::from(!prev.ends_with(TRUNC_MARK)) * TRUNC_MARK.len();
        let base = prev.strip_suffix(TRUNC_MARK).unwrap_or(&prev);
        let next = trunc_utf8(
            base,
            base.len()
                .saturating_sub(over.saturating_add(extra).max(16)),
        );
        prev = if next.is_empty() {
            String::new()
        } else {
            format!("{next}{TRUNC_MARK}")
        };
    }
    let minimal = format!("[artifact_id: {id}]\nbyte_len: {bl} | original_bytes: {original_bytes}");
    wrap_untrusted_data("swarm_tool_output", &minimal)
}
