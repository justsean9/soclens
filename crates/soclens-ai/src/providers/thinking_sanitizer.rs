/// Provider-agnostic streaming and post-turn splitter for inline model reasoning tags
/// when an upstream model is served without a server-side reasoning parser.
///
/// Supports:
/// - `<think>...</think>` (DeepSeek-R1, Qwen3, QwQ)
/// - `<|channel>thought\n...<channel|>` (Gemma 4)
/// - `to=self<|message|>...<|eom|>to=user<|message|>` (Muse / Glimmer)
///
/// Also strips stray control sentinels (`<|eot|>`, `<|eom|>`, `<turn|>`, `to=user<|message|>`)
/// from user-visible content.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ParserState {
    #[default]
    Normal,
    InThinkTag,
    InGemmaChannel,
    InMuseSelf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizedSegment {
    Thinking(String),
    Content(String),
}

#[derive(Debug, Default, Clone)]
pub struct ThinkingSanitizer {
    state: ParserState,
    buf: String,
    strip_leading_newline: bool,
}

const THINK_OPEN: &str = "<think>";
const THINK_CLOSE: &str = "</think>";
const GEMMA_OPEN: &str = "<|channel>thought";
const GEMMA_CLOSE: &str = "<channel|>";
const MUSE_SELF_OPEN: &str = "to=self<|message|>";
const MUSE_USER_SWITCH: &str = "to=user<|message|>";
const SENTINEL_EOM: &str = "<|eom|>";
const SENTINEL_EOT: &str = "<|eot|>";
const SENTINEL_TURN: &str = "<turn|>";

impl ThinkingSanitizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a streamed text chunk and return ordered `Thinking` / `Content` segments.
    pub fn push_chunk(&mut self, chunk: &str) -> Vec<SanitizedSegment> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.buf.push_str(chunk);
        self.drain_available(false)
    }

    /// Flush any remaining buffered text at end-of-stream.
    pub fn finish(&mut self) -> Vec<SanitizedSegment> {
        self.drain_available(true)
    }

    fn drain_available(&mut self, eof: bool) -> Vec<SanitizedSegment> {
        let mut out = Vec::new();

        loop {
            if self.strip_leading_newline && !self.buf.is_empty() {
                if self.buf.starts_with("\r\n") {
                    self.buf.drain(..2);
                } else if self.buf.starts_with('\n') {
                    self.buf.drain(..1);
                }
                self.strip_leading_newline = false;
            }

            if self.buf.is_empty() {
                break;
            }

            match self.state {
                ParserState::Normal => {
                    let patterns: &[(&str, bool)] = &[
                        (THINK_OPEN, true),
                        (GEMMA_OPEN, false),
                        (MUSE_SELF_OPEN, false),
                        (MUSE_USER_SWITCH, false),
                        (SENTINEL_EOM, false),
                        (SENTINEL_EOT, false),
                        (SENTINEL_TURN, false),
                    ];
                    if let Some((idx, pat, _)) = find_earliest_pattern(&self.buf, patterns) {
                        if idx > 0 {
                            let text = self.buf[..idx].to_string();
                            push_segment(&mut out, SanitizedSegment::Content(text));
                        }
                        self.buf.drain(..idx + pat.len());
                        if pat.eq_ignore_ascii_case(THINK_OPEN) {
                            self.state = ParserState::InThinkTag;
                        } else if pat == GEMMA_OPEN {
                            self.state = ParserState::InGemmaChannel;
                            self.strip_leading_newline = true;
                        } else if pat == MUSE_SELF_OPEN {
                            self.state = ParserState::InMuseSelf;
                        }
                        continue;
                    }

                    let keep = if eof {
                        0
                    } else {
                        longest_partial_suffix(&self.buf, patterns)
                    };
                    let emit_len = self.buf.len().saturating_sub(keep);
                    if emit_len > 0 {
                        let text = self.buf[..emit_len].to_string();
                        self.buf.drain(..emit_len);
                        push_segment(&mut out, SanitizedSegment::Content(text));
                    }
                    break;
                }
                ParserState::InThinkTag => {
                    let patterns: &[(&str, bool)] = &[(THINK_CLOSE, true)];
                    if let Some((idx, pat, _)) = find_earliest_pattern(&self.buf, patterns) {
                        if idx > 0 {
                            let text = self.buf[..idx].to_string();
                            push_segment(&mut out, SanitizedSegment::Thinking(text));
                        }
                        self.buf.drain(..idx + pat.len());
                        self.state = ParserState::Normal;
                        continue;
                    }
                    let keep = if eof {
                        0
                    } else {
                        longest_partial_suffix(&self.buf, patterns)
                    };
                    let emit_len = self.buf.len().saturating_sub(keep);
                    if emit_len > 0 {
                        let text = self.buf[..emit_len].to_string();
                        self.buf.drain(..emit_len);
                        push_segment(&mut out, SanitizedSegment::Thinking(text));
                    }
                    break;
                }
                ParserState::InGemmaChannel => {
                    let patterns: &[(&str, bool)] = &[(GEMMA_CLOSE, false)];
                    if let Some((idx, pat, _)) = find_earliest_pattern(&self.buf, patterns) {
                        if idx > 0 {
                            let text = self.buf[..idx].to_string();
                            push_segment(&mut out, SanitizedSegment::Thinking(text));
                        }
                        self.buf.drain(..idx + pat.len());
                        self.state = ParserState::Normal;
                        self.strip_leading_newline = true;
                        continue;
                    }
                    let keep = if eof {
                        0
                    } else {
                        longest_partial_suffix(&self.buf, patterns)
                    };
                    let emit_len = self.buf.len().saturating_sub(keep);
                    if emit_len > 0 {
                        let text = self.buf[..emit_len].to_string();
                        self.buf.drain(..emit_len);
                        push_segment(&mut out, SanitizedSegment::Thinking(text));
                    }
                    break;
                }
                ParserState::InMuseSelf => {
                    let patterns: &[(&str, bool)] =
                        &[(SENTINEL_EOM, false), (MUSE_USER_SWITCH, false)];
                    if let Some((idx, pat, _)) = find_earliest_pattern(&self.buf, patterns) {
                        if idx > 0 {
                            let text = self.buf[..idx].to_string();
                            push_segment(&mut out, SanitizedSegment::Thinking(text));
                        }
                        self.buf.drain(..idx + pat.len());
                        self.state = ParserState::Normal;
                        continue;
                    }
                    let keep = if eof {
                        0
                    } else {
                        longest_partial_suffix(&self.buf, patterns)
                    };
                    let emit_len = self.buf.len().saturating_sub(keep);
                    if emit_len > 0 {
                        let text = self.buf[..emit_len].to_string();
                        self.buf.drain(..emit_len);
                        push_segment(&mut out, SanitizedSegment::Thinking(text));
                    }
                    break;
                }
            }
        }

        out
    }
}

fn push_segment(out: &mut Vec<SanitizedSegment>, seg: SanitizedSegment) {
    match (out.last_mut(), seg) {
        (Some(SanitizedSegment::Thinking(prev)), SanitizedSegment::Thinking(next)) => {
            prev.push_str(&next);
        }
        (Some(SanitizedSegment::Content(prev)), SanitizedSegment::Content(next)) => {
            prev.push_str(&next);
        }
        (_, seg) => out.push(seg),
    }
}

fn find_earliest_pattern<'a>(
    haystack: &str,
    patterns: &[(&'a str, bool)],
) -> Option<(usize, &'a str, usize)> {
    let mut best: Option<(usize, &'a str, usize)> = None;
    let mut lower_cache: Option<String> = None;

    for (pat_idx, &(pat, case_insensitive)) in patterns.iter().enumerate() {
        let found = if case_insensitive {
            let lower = lower_cache.get_or_insert_with(|| haystack.to_ascii_lowercase());
            lower.find(pat)
        } else {
            haystack.find(pat)
        };
        if let Some(pos) = found {
            if best.is_none_or(|(best_pos, _, _)| pos < best_pos) {
                best = Some((pos, pat, pat_idx));
            }
        }
    }
    best
}

fn longest_partial_suffix(buf: &str, patterns: &[(&str, bool)]) -> usize {
    let mut max_keep = 0usize;
    let buf_bytes = buf.as_bytes();
    for &(pat, case_insensitive) in patterns {
        let pat_bytes = pat.as_bytes();
        let limit = buf_bytes.len().min(pat_bytes.len().saturating_sub(1));
        for len in (1..=limit).rev() {
            if len <= max_keep {
                break;
            }
            let suffix = &buf_bytes[buf_bytes.len() - len..];
            let prefix = &pat_bytes[..len];
            let matches = if case_insensitive {
                suffix.eq_ignore_ascii_case(prefix)
            } else {
                suffix == prefix
            };
            if matches {
                max_keep = len;
                break;
            }
        }
    }
    max_keep
}

/// One-shot helper splitting a complete model response into `(thinking, clean_content)`.
pub fn split_thinking_tags(input: &str) -> (String, String) {
    let mut sanitizer = ThinkingSanitizer::new();
    let mut segments = sanitizer.push_chunk(input);
    segments.extend(sanitizer.finish());
    let mut thinking = String::new();
    let mut content = String::new();
    for seg in segments {
        match seg {
            SanitizedSegment::Thinking(t) => thinking.push_str(&t),
            SanitizedSegment::Content(c) => content.push_str(&c),
        }
    }
    (thinking.trim().to_string(), content.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_think_tags_across_arbitrary_chunk_boundaries() {
        let full = "<think>step 1\nstep 2</think>\nFinal answer<|eot|>";
        let mut sanitizer = ThinkingSanitizer::new();
        let mut thinking = String::new();
        let mut content = String::new();
        for byte_chunk in full.as_bytes().chunks(3) {
            let s = std::str::from_utf8(byte_chunk).unwrap();
            for seg in sanitizer.push_chunk(s) {
                match seg {
                    SanitizedSegment::Thinking(t) => thinking.push_str(&t),
                    SanitizedSegment::Content(c) => content.push_str(&c),
                }
            }
        }
        for seg in sanitizer.finish() {
            match seg {
                SanitizedSegment::Thinking(t) => thinking.push_str(&t),
                SanitizedSegment::Content(c) => content.push_str(&c),
            }
        }
        assert_eq!(thinking, "step 1\nstep 2");
        assert_eq!(content, "\nFinal answer");
    }

    #[test]
    fn splits_gemma4_channel_thought_tags() {
        let full = "<|channel>thought\nchecking iocs<channel|>\nResult: clean<turn|>";
        let (thinking, content) = split_thinking_tags(full);
        assert_eq!(thinking, "checking iocs");
        assert_eq!(content, "Result: clean");
    }

    #[test]
    fn splits_muse_channel_protocol_tags() {
        let full = "to=self<|message|>reasoning about lateral movement<|eom|>to=user<|message|>Confirmed host compromise.<|eot|>";
        let (thinking, content) = split_thinking_tags(full);
        assert_eq!(thinking, "reasoning about lateral movement");
        assert_eq!(content, "Confirmed host compromise.");
    }
}
