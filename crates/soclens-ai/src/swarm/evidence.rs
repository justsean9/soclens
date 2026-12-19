use chrono::Utc;
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::SwarmEvidenceItem;
use std::collections::HashMap;
use uuid::Uuid;

/// Maximum inline evidence payload size before compaction into an Evidence Ledger reference (12 KiB).
pub const EVIDENCE_COMPACTION_THRESHOLD_BYTES: usize = 12 * 1024;
const COMPACT_PREVIEW_CHARS: usize = 2048;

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

        SwarmEvidenceItem {
            id,
            source: clean_source,
            summary,
            entities,
            confidence: confidence.clamp(0.0, 1.0),
            observed_at: Utc::now(),
            ..Default::default()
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
