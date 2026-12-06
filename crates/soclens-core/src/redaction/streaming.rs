use super::{is_credential_lead_token, redact_secrets};

const MIN_TAIL_BYTES: usize = 512;
const MAX_TOKEN_HOLD_BYTES: usize = 8 * 1024;
const MAX_PEM_HOLD_BYTES: usize = 32 * 1024;

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Find a safe UTF-8 emission boundary `<= max_split` that ends on whitespace and
/// does not split inside a credential header, scheme prefix, JSON/env secret key-value pair,
/// or private-key PEM header.
fn find_token_safe_split(text: &str, max_split: usize) -> usize {
    let mut split = floor_char_boundary(text, max_split);
    while split > 0 {
        let prefix = &text[..split];
        let Some(ws_pos) = prefix.rfind(|c: char| c.is_whitespace()) else {
            return 0;
        };
        let ws_end = ws_pos + prefix[ws_pos..].chars().next().map_or(1, char::len_utf8);
        let before_ws = &text[..ws_pos];
        let prev_word = before_ws
            .rsplit(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        let next_word = text[ws_end..].split_whitespace().next().unwrap_or("");
        let next_starts_delimiter = next_word.starts_with(':') || next_word.starts_with('=');
        if is_credential_lead_token(prev_word)
            || next_starts_delimiter
            || prev_word.contains("-----BEGIN")
        {
            split = ws_pos;
            continue;
        }
        return ws_end;
    }
    0
}

/// Locate completed and unclosed **private key** PEM blocks.
/// Non-private-key PEM blocks (such as certificates or public keys) are ignored so large
/// certificates stream through cleanly without stalling.
fn find_private_key_pem_blocks(text: &str) -> (Vec<(usize, usize)>, Option<usize>) {
    let mut completed = Vec::new();
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        let rest = &text[start..];
        let after_begin = &rest[11..];

        let header_close = after_begin.find("-----");
        let newline_pos = after_begin.find('\n');
        match (header_close, newline_pos) {
            (Some(close_rel), _) if newline_pos.is_none_or(|nl| close_rel < nl) => {
                let header_label = &after_begin[..close_rel];
                let header_end = start + 11 + close_rel + 5;
                if !header_label.contains("PRIVATE KEY") {
                    search_from = header_end;
                    continue;
                }
                if let Some(end_rel) = rest[11 + close_rel + 5..].find("-----END ") {
                    let end_marker_start = start + 11 + close_rel + 5 + end_rel;
                    if let Some(end_close_rel) = text[end_marker_start + 9..].find("-----") {
                        let end = end_marker_start + 9 + end_close_rel + 5;
                        completed.push((start, end));
                        search_from = end;
                        continue;
                    }
                }
                return (completed, Some(start));
            }
            (_, Some(nl)) => {
                // Malformed line with newline before closing dashes: not a valid PEM header.
                search_from = start + 11 + nl + 1;
                continue;
            }
            _ => {
                // Header line still streaming: hold until we know whether it is a PRIVATE KEY.
                return (completed, Some(start));
            }
        }
    }
    (completed, None)
}

fn find_unclosed_private_key_pem_start(text: &str) -> Option<usize> {
    find_private_key_pem_blocks(text).1
}

/// Stateful streaming redactor that holds raw unemitted tail bytes in a token-aware
/// window (>= 512 bytes) and tracks private-key PEM block state so long JWTs, Entra tokens,
/// JSON/env secrets, and multi-line private keys cannot leak across arbitrary chunk boundaries.
pub struct StreamingSecretRedactor {
    raw_buffer: String,
    tail_bytes: usize,
    discarded_pem: bool,
    discarding_oversized_token: bool,
}

impl Default for StreamingSecretRedactor {
    fn default() -> Self {
        Self::new(MIN_TAIL_BYTES)
    }
}

impl StreamingSecretRedactor {
    pub fn new(tail_bytes: usize) -> Self {
        Self {
            raw_buffer: String::new(),
            tail_bytes: tail_bytes.max(MIN_TAIL_BYTES),
            discarded_pem: false,
            discarding_oversized_token: false,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.raw_buffer.push_str(chunk);

        if self.discarded_pem {
            if let Some(end_start) = self.raw_buffer.find("-----END ") {
                if let Some(rel_end) = self.raw_buffer[end_start + 9..].find("-----") {
                    let after = end_start + 9 + rel_end + 5;
                    self.raw_buffer = self.raw_buffer[after..].to_string();
                    self.discarded_pem = false;
                }
            }
            if self.discarded_pem {
                if self.raw_buffer.len() > 64 {
                    let keep = floor_char_boundary(&self.raw_buffer, self.raw_buffer.len() - 64);
                    self.raw_buffer = self.raw_buffer[keep..].to_string();
                }
                return String::new();
            }
        }

        if self.discarding_oversized_token {
            if let Some(ws_pos) = self.raw_buffer.find(|c: char| c.is_whitespace()) {
                self.raw_buffer = self.raw_buffer[ws_pos..].to_string();
                self.discarding_oversized_token = false;
            } else {
                self.raw_buffer.clear();
                return String::new();
            }
        }

        // Never emit across an unclosed private-key PEM block or split a completed private-key PEM block.
        let (completed_pems, unclosed_pem) = find_private_key_pem_blocks(&self.raw_buffer);
        if let Some(begin_pos) = unclosed_pem {
            let emit_prefix = if begin_pos > 0 {
                let mut safe_idx = find_token_safe_split(&self.raw_buffer, begin_pos);
                for &(pem_start, pem_end) in &completed_pems {
                    if pem_start < safe_idx && safe_idx < pem_end {
                        safe_idx = pem_end.min(begin_pos);
                        break;
                    }
                }
                if safe_idx > 0 {
                    let raw_out = self.raw_buffer[..safe_idx].to_string();
                    self.raw_buffer = self.raw_buffer[safe_idx..].to_string();
                    redact_secrets(&raw_out)
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            if self.raw_buffer.len() > MAX_PEM_HOLD_BYTES {
                let keep =
                    floor_char_boundary(&self.raw_buffer, self.raw_buffer.len().saturating_sub(64));
                self.raw_buffer = self.raw_buffer[keep..].to_string();
                self.discarded_pem = true;
                let mut combined = emit_prefix;
                combined.push_str("[REDACTED_PRIVATE_KEY]");
                return combined;
            }
            return emit_prefix;
        }

        if self.raw_buffer.len() <= self.tail_bytes {
            return String::new();
        }

        let target_split =
            floor_char_boundary(&self.raw_buffer, self.raw_buffer.len() - self.tail_bytes);
        let mut safe_split = find_token_safe_split(&self.raw_buffer, target_split);
        for &(pem_start, pem_end) in &completed_pems {
            if pem_start < safe_split && safe_split < pem_end {
                safe_split = pem_end;
                break;
            }
        }

        if safe_split > 0 && self.raw_buffer.len() - safe_split <= MAX_TOKEN_HOLD_BYTES {
            let raw_prefix = self.raw_buffer[..safe_split].to_string();
            self.raw_buffer = self.raw_buffer[safe_split..].to_string();
            return redact_secrets(&raw_prefix);
        }

        if self.raw_buffer.len() <= MAX_TOKEN_HOLD_BYTES {
            return String::new();
        }

        // Token exceeded MAX_TOKEN_HOLD_BYTES without whitespace: bound memory fail-closed.
        let redacted_all = redact_secrets(&self.raw_buffer);
        let lower = self.raw_buffer.to_ascii_lowercase();
        if redacted_all != self.raw_buffer
            || lower.contains("eyj")
            || lower.contains("bearer ")
            || lower.contains("basic ")
            || lower.contains("ssws ")
            || lower.contains("apikey ")
            || lower.contains("accesskey=")
            || lower.contains("password")
            || lower.contains("secret")
            || lower.contains("token")
            || self.raw_buffer.contains("://")
        {
            self.raw_buffer.clear();
            self.discarding_oversized_token = true;
            return "[REDACTED]".to_string();
        }

        let raw_prefix = self.raw_buffer[..target_split].to_string();
        self.raw_buffer = self.raw_buffer[target_split..].to_string();
        redact_secrets(&raw_prefix)
    }

    pub fn finish(&mut self) -> String {
        if self.discarded_pem || self.discarding_oversized_token {
            self.raw_buffer.clear();
            self.discarded_pem = false;
            self.discarding_oversized_token = false;
            return String::new();
        }
        let mut out = redact_secrets(&self.raw_buffer);
        if let Some(begin_pos) = find_unclosed_private_key_pem_start(&out) {
            out.truncate(begin_pos);
            out.push_str("[REDACTED_PRIVATE_KEY]");
        }
        self.raw_buffer.clear();
        out
    }
}
