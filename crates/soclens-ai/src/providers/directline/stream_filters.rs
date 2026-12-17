const MAX_PARTIAL_TAG_HOLD_BYTES: usize = 256;

/// Split `<think>...</think>` (including nested `<think>` and trailing unclosed `<think>...`)
/// blocks out of `text` into `(visible_markdown, thinking_text)`.
pub fn split_think_tags(text: &str) -> (String, String) {
    if text.is_empty() || !text.to_ascii_lowercase().contains("<think") {
        return (text.to_string(), String::new());
    }
    let mut visible = String::with_capacity(text.len());
    let mut thoughts: Vec<String> = Vec::new();
    let mut cur_thought = String::new();
    let mut depth: usize = 0;
    let mut i = 0;
    let n = text.len();

    while i < n {
        let Some(rel_lt) = text[i..].find('<') else {
            let seg = &text[i..];
            if depth > 0 {
                cur_thought.push_str(seg);
            } else {
                visible.push_str(seg);
            }
            break;
        };
        let lt_idx = i + rel_lt;
        if lt_idx > i {
            let seg = &text[i..lt_idx];
            if depth > 0 {
                cur_thought.push_str(seg);
            } else {
                visible.push_str(seg);
            }
        }
        let rem = &text[lt_idx..];
        if depth > 0 {
            if let TagMatch::Matched(consumed) = match_close_tag(rem, "</think") {
                depth -= 1;
                if depth == 0 {
                    let t = cur_thought.trim();
                    if !t.is_empty() {
                        thoughts.push(t.to_string());
                    }
                    cur_thought.clear();
                }
                i = lt_idx + consumed;
                continue;
            }
            if let TagMatch::Matched(consumed) = match_open_tag(rem, "<think") {
                depth = depth.saturating_add(1);
                i = lt_idx + consumed;
                continue;
            }
            cur_thought.push('<');
            i = lt_idx + 1;
        } else if let TagMatch::Matched(consumed) = match_open_tag(rem, "<think") {
            depth = 1;
            i = lt_idx + consumed;
        } else {
            visible.push('<');
            i = lt_idx + 1;
        }
    }
    if depth > 0 {
        let t = cur_thought.trim();
        if !t.is_empty() {
            thoughts.push(t.to_string());
        }
    }
    (visible.trim().to_string(), thoughts.join("\n"))
}

enum TagMatch {
    Matched(usize),
    NeedMore,
    NotATag,
}

/// Zero-allocation O(1) fixed-prefix matcher for `<think>` / `<tool_call>` (with optional attributes).
fn match_open_tag(rem: &str, prefix_lower: &str) -> TagMatch {
    let rem_bytes = rem.as_bytes();
    let pref_bytes = prefix_lower.as_bytes();
    if rem_bytes.len() < pref_bytes.len() {
        return if pref_bytes[..rem_bytes.len()].eq_ignore_ascii_case(rem_bytes) {
            TagMatch::NeedMore
        } else {
            TagMatch::NotATag
        };
    }
    if !rem_bytes[..pref_bytes.len()].eq_ignore_ascii_case(pref_bytes) {
        return TagMatch::NotATag;
    }
    let after = &rem[pref_bytes.len()..];
    let Some(first_ch) = after.chars().next() else {
        return TagMatch::NeedMore;
    };
    if first_ch == '>' {
        return TagMatch::Matched(pref_bytes.len() + 1);
    }
    if !first_ch.is_ascii_whitespace() {
        return TagMatch::NotATag;
    }
    if let Some(gt_rel) = after.find('>') {
        TagMatch::Matched(pref_bytes.len() + gt_rel + 1)
    } else if rem.len() <= MAX_PARTIAL_TAG_HOLD_BYTES {
        TagMatch::NeedMore
    } else {
        TagMatch::NotATag
    }
}

/// Zero-allocation O(1) fixed-prefix matcher for `</think>` / `</tool_call>`.
fn match_close_tag(rem: &str, prefix_lower: &str) -> TagMatch {
    let rem_bytes = rem.as_bytes();
    let pref_bytes = prefix_lower.as_bytes();
    if rem_bytes.len() < pref_bytes.len() {
        return if pref_bytes[..rem_bytes.len()].eq_ignore_ascii_case(rem_bytes) {
            TagMatch::NeedMore
        } else {
            TagMatch::NotATag
        };
    }
    if !rem_bytes[..pref_bytes.len()].eq_ignore_ascii_case(pref_bytes) {
        return TagMatch::NotATag;
    }
    let after = &rem[pref_bytes.len()..];
    for (offset, ch) in after.char_indices() {
        if ch == '>' {
            return TagMatch::Matched(pref_bytes.len() + offset + 1);
        }
        if !ch.is_ascii_whitespace() {
            return TagMatch::NotATag;
        }
    }
    if rem.len() <= MAX_PARTIAL_TAG_HOLD_BYTES {
        TagMatch::NeedMore
    } else {
        TagMatch::NotATag
    }
}

/// Incremental streaming filter separating `<think>...</think>` blocks from visible output.
#[derive(Debug, Default, Clone)]
pub struct StreamThinkSplitter {
    think_depth: usize,
    buf: String,
}

impl StreamThinkSplitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &str) -> (String, String) {
        if chunk.is_empty() {
            return (String::new(), String::new());
        }
        if self.think_depth == 0 && self.buf.is_empty() && !chunk.contains('<') {
            return (chunk.to_string(), String::new());
        }
        let mut vis_parts = String::new();
        let mut think_parts = String::new();
        let data = if self.buf.is_empty() {
            chunk.to_string()
        } else {
            let mut combined = std::mem::take(&mut self.buf);
            combined.push_str(chunk);
            combined
        };

        let mut i = 0;
        let n = data.len();
        while i < n {
            let Some(rel_lt) = data[i..].find('<') else {
                let seg = &data[i..];
                if self.think_depth > 0 {
                    think_parts.push_str(seg);
                } else {
                    vis_parts.push_str(seg);
                }
                break;
            };
            let lt_idx = i + rel_lt;
            if lt_idx > i {
                let seg = &data[i..lt_idx];
                if self.think_depth > 0 {
                    think_parts.push_str(seg);
                } else {
                    vis_parts.push_str(seg);
                }
            }
            let rem = &data[lt_idx..];
            if self.think_depth > 0 {
                match match_close_tag(rem, "</think") {
                    TagMatch::Matched(consumed) => {
                        self.think_depth -= 1;
                        i = lt_idx + consumed;
                        continue;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {}
                }
                match match_open_tag(rem, "<think") {
                    TagMatch::Matched(consumed) => {
                        self.think_depth = self.think_depth.saturating_add(1);
                        i = lt_idx + consumed;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {
                        think_parts.push('<');
                        i = lt_idx + 1;
                    }
                }
            } else {
                match match_open_tag(rem, "<think") {
                    TagMatch::Matched(consumed) => {
                        self.think_depth = 1;
                        i = lt_idx + consumed;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {
                        vis_parts.push('<');
                        i = lt_idx + 1;
                    }
                }
            }
        }
        (vis_parts, think_parts)
    }

    pub fn flush(&mut self) -> (String, String) {
        let rem = std::mem::take(&mut self.buf);
        let was_in_think = self.think_depth > 0;
        self.think_depth = 0;
        if rem.is_empty() {
            (String::new(), String::new())
        } else if was_in_think {
            (String::new(), rem)
        } else {
            (rem, String::new())
        }
    }
}

/// Incremental JSON-string-aware streaming filter stripping `<tool_call>...</tool_call>` blocks.
#[derive(Debug, Default, Clone)]
pub struct TagStripStreamFilter {
    tool_depth: usize,
    in_json_string: bool,
    json_escape: bool,
    buf: String,
}

impl TagStripStreamFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        if self.tool_depth == 0 && self.buf.is_empty() && !chunk.contains('<') {
            return chunk.to_string();
        }
        let data = if self.buf.is_empty() {
            chunk.to_string()
        } else {
            let mut combined = std::mem::take(&mut self.buf);
            combined.push_str(chunk);
            combined
        };

        let mut vis_parts = String::new();
        let mut i = 0;
        let n = data.len();
        while i < n {
            if self.tool_depth == 0 {
                let Some(rel_lt) = data[i..].find('<') else {
                    vis_parts.push_str(&data[i..]);
                    break;
                };
                let lt_idx = i + rel_lt;
                if lt_idx > i {
                    vis_parts.push_str(&data[i..lt_idx]);
                }
                let rem = &data[lt_idx..];
                match match_open_tag(rem, "<tool_call") {
                    TagMatch::Matched(consumed) => {
                        self.tool_depth = 1;
                        self.in_json_string = false;
                        self.json_escape = false;
                        i = lt_idx + consumed;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {
                        vis_parts.push('<');
                        i = lt_idx + 1;
                    }
                }
                continue;
            }

            // Inside `<tool_call>...</tool_call>`: track JSON string quotes so a literal
            // `"</tool_call>"` inside JSON arguments does not close the block early, and
            // track nested `<tool_call>` tags outside JSON strings.
            let rem = &data[i..];
            let Some(ch) = rem.chars().next() else {
                break;
            };
            if self.in_json_string {
                if self.json_escape {
                    self.json_escape = false;
                } else if ch == '\\' {
                    self.json_escape = true;
                } else if ch == '"' || ch == '\n' {
                    self.in_json_string = false;
                }
                i += ch.len_utf8();
                continue;
            }
            if ch == '"' {
                self.in_json_string = true;
                self.json_escape = false;
                i += 1;
                continue;
            }
            if ch == '<' {
                match match_close_tag(rem, "</tool_call") {
                    TagMatch::Matched(consumed) => {
                        self.tool_depth -= 1;
                        self.in_json_string = false;
                        self.json_escape = false;
                        i += consumed;
                        continue;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {}
                }
                match match_open_tag(rem, "<tool_call") {
                    TagMatch::Matched(consumed) => {
                        self.tool_depth = self.tool_depth.saturating_add(1);
                        i += consumed;
                    }
                    TagMatch::NeedMore => {
                        self.buf.push_str(rem);
                        break;
                    }
                    TagMatch::NotATag => {
                        i += 1;
                    }
                }
                continue;
            }
            // Fast-forward to next `"` or `<` while outside JSON strings inside `<tool_call>`.
            if let Some(next_special) = rem.find(['"', '<']) {
                i += next_special.max(1);
            } else {
                break;
            }
        }
        vis_parts
    }

    pub fn flush(&mut self) -> String {
        let rem = std::mem::take(&mut self.buf);
        let was_in_tool = self.tool_depth > 0;
        self.tool_depth = 0;
        self.in_json_string = false;
        self.json_escape = false;
        if was_in_tool {
            String::new()
        } else {
            rem
        }
    }
}

/// Combined pipeline: splits `<think>...</think>` into thinking deltas while stripping
/// `<tool_call>...</tool_call>` blocks from visible markdown deltas.
#[derive(Debug, Default, Clone)]
pub struct StreamingFilterPipeline {
    think: StreamThinkSplitter,
    tool_strip: TagStripStreamFilter,
}

impl StreamingFilterPipeline {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &str) -> (String, String) {
        let (vis, think) = self.think.feed(chunk);
        let clean_vis = self.tool_strip.feed(&vis);
        (clean_vis, think)
    }

    pub fn flush(&mut self) -> (String, String) {
        let (vis, think) = self.think.flush();
        let mut clean_vis = self.tool_strip.feed(&vis);
        clean_vis.push_str(&self.tool_strip.flush());
        (clean_vis, think)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_think_tags_separates_closed_and_unclosed_blocks() {
        let (vis, think) = split_think_tags(
            "<think>Checking Splunk indexes first.</think>\n\n**Verdict**: Benign.<THINK attr=\"1\">Trailing thought",
        );
        assert_eq!(vis, "**Verdict**: Benign.");
        assert_eq!(think, "Checking Splunk indexes first.\nTrailing thought");
    }

    #[test]
    fn stream_think_splitter_handles_character_by_character_and_comparison_operators() {
        let input = "Count < 5 before <think>analyzing 198.51.100.42</think>Final verdict: clean.";
        let mut splitter = StreamThinkSplitter::new();
        let mut vis = String::new();
        let mut think = String::new();
        for ch in input.chars() {
            let s = ch.to_string();
            let (v, t) = splitter.feed(&s);
            vis.push_str(&v);
            think.push_str(&t);
        }
        let (fv, ft) = splitter.flush();
        vis.push_str(&fv);
        think.push_str(&ft);
        assert_eq!(vis, "Count < 5 before Final verdict: clean.");
        assert_eq!(think, "analyzing 198.51.100.42");
    }

    #[test]
    fn tag_strip_stream_filter_strips_split_tool_call_tags_without_eating_angle_brackets() {
        let chunks = [
            "Checking latency < 10ms. <tool_",
            "call>{\"name\":\"splunk_search\",",
            "\"arguments\":{\"spl\":\"index=main\"}}</tool",
            "_call>Done.",
        ];
        let mut filter = TagStripStreamFilter::new();
        let mut out = String::new();
        for c in chunks {
            out.push_str(&filter.feed(c));
        }
        out.push_str(&filter.flush());
        assert_eq!(out, "Checking latency < 10ms. Done.");
    }

    #[test]
    fn pipeline_combines_think_extraction_and_tool_call_stripping_across_splits() {
        let chunks = [
            "<thi",
            "nk>Need S1 threats</th",
            "ink>Summary intro\n<tool_ca",
            "ll>{\"name\":\"s1_list_threats\",\"arguments\":{}}</tool_c",
            "all>",
        ];
        let mut pipe = StreamingFilterPipeline::new();
        let mut vis = String::new();
        let mut think = String::new();
        for c in chunks {
            let (v, t) = pipe.feed(c);
            vis.push_str(&v);
            think.push_str(&t);
        }
        let (fv, ft) = pipe.flush();
        vis.push_str(&fv);
        think.push_str(&ft);
        assert_eq!(think, "Need S1 threats");
        assert_eq!(vis.trim(), "Summary intro");
    }

    #[test]
    fn tag_strip_filter_handles_closing_tag_inside_json_string_and_linear_angle_brackets() {
        let chunks = [
            "Intro <tool_call>{\"name\":\"splunk_search\",\"arguments\":{\"spl\":\"index=main \\\"",
            "</tool_call>\\\" status=200\"}}</tool_call>Clean tail",
        ];
        let mut filter = TagStripStreamFilter::new();
        let mut out = String::new();
        for c in chunks {
            out.push_str(&filter.feed(c));
        }
        out.push_str(&filter.flush());
        assert_eq!(out, "Intro Clean tail");

        let heavy = "<a".repeat(200_000);
        let t0 = std::time::Instant::now();
        let mut pipe = StreamingFilterPipeline::new();
        let (v, _) = pipe.feed(&heavy);
        let (fv, _) = pipe.flush();
        assert_eq!(v.len() + fv.len(), heavy.len());
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(1),
            "streaming tag filter took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn nested_think_and_tool_call_tags_do_not_leak_inner_thoughts_or_closing_tags_to_visible_stream(
    ) {
        let full = "<think>outer <think>inner</think> SECRET_THOUGHT</think>Hello <tool_call><tool_call>{\"name\":\"local_lookup_ioc_sightings\",\"arguments\":{}}</tool_call></tool_call>World";
        let (vis_batch, think_batch) = split_think_tags(full);
        assert!(
            !vis_batch.contains("SECRET_THOUGHT") && !vis_batch.contains("</think>"),
            "split_think_tags leaked nested thought: {vis_batch}"
        );
        assert!(think_batch.contains("SECRET_THOUGHT"));

        let mut pipe = StreamingFilterPipeline::new();
        let mut vis_stream = String::new();
        let mut think_stream = String::new();
        for ch in full.chars() {
            let s = ch.to_string();
            let (v, t) = pipe.feed(&s);
            vis_stream.push_str(&v);
            think_stream.push_str(&t);
        }
        let (fv, ft) = pipe.flush();
        vis_stream.push_str(&fv);
        think_stream.push_str(&ft);
        assert_eq!(vis_stream, "Hello World");
        assert!(think_stream.contains("SECRET_THOUGHT"));

        // Depth 12 (> 8) must also stay synchronized without leaking trailing inner blocks
        let deep = format!(
            "{}inner{}DEEP_SECRET_THOUGHT</think></think></think>Clean {} {{\"name\":\"local_lookup_ioc_sightings\",\"arguments\":{{}}}} {}DEEP_RAW_TOOL</tool_call></tool_call></tool_call>End",
            "<think>".repeat(12),
            "</think>".repeat(9),
            "<tool_call>".repeat(12),
            "</tool_call>".repeat(9),
        );
        let (vis_deep_batch, think_deep_batch) = split_think_tags(&deep);
        assert!(
            !vis_deep_batch.contains("DEEP_SECRET_THOUGHT") && !vis_deep_batch.contains("</think>"),
            "depth-12 split_think_tags leaked: {vis_deep_batch}"
        );
        assert!(think_deep_batch.contains("DEEP_SECRET_THOUGHT"));

        let mut deep_pipe = StreamingFilterPipeline::new();
        let mut vis_deep = String::new();
        let mut think_deep = String::new();
        for ch in deep.chars() {
            let s = ch.to_string();
            let (v, t) = deep_pipe.feed(&s);
            vis_deep.push_str(&v);
            think_deep.push_str(&t);
        }
        let (fvd, ftd) = deep_pipe.flush();
        vis_deep.push_str(&fvd);
        think_deep.push_str(&ftd);
        assert_eq!(vis_deep, "Clean End");
        assert!(think_deep.contains("DEEP_SECRET_THOUGHT"));
    }
}
