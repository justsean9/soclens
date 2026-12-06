use crate::ast::SigmaModifier;

pub fn parse_field_and_modifiers(raw_key: &str) -> (Option<String>, Vec<SigmaModifier>) {
    let parts: Vec<&str> = raw_key.split('|').collect();
    let field_raw = parts[0].trim();
    let field = if field_raw.is_empty() {
        None
    } else {
        Some(field_raw.to_string())
    };
    let mut mods = Vec::new();
    for m in parts.iter().skip(1) {
        match m.trim().to_lowercase().as_str() {
            "contains" => mods.push(SigmaModifier::Contains),
            "startswith" => mods.push(SigmaModifier::StartsWith),
            "endswith" => mods.push(SigmaModifier::EndsWith),
            "all" => mods.push(SigmaModifier::All),
            "re" => mods.push(SigmaModifier::Re),
            "i" => mods.push(SigmaModifier::CaseInsensitive),
            "cidr" => mods.push(SigmaModifier::Cidr),
            "base64" => mods.push(SigmaModifier::Base64),
            "base64offset" => mods.push(SigmaModifier::Base64Offset),
            "windash" => mods.push(SigmaModifier::Windash),
            "exists" => mods.push(SigmaModifier::Exists),
            "gt" => mods.push(SigmaModifier::Gt),
            "gte" => mods.push(SigmaModifier::Gte),
            "lt" => mods.push(SigmaModifier::Lt),
            "lte" => mods.push(SigmaModifier::Lte),
            _ => {}
        }
    }
    (field, mods)
}

pub fn expand_windash(input: &str) -> Vec<String> {
    if !input.contains('-') && !input.contains('/') {
        return vec![input.to_string()];
    }
    let mut out = vec![input.to_string()];
    let swapped = if let Some(stripped) = input.strip_prefix('-') {
        format!("/{stripped}")
    } else if let Some(stripped) = input.strip_prefix('/') {
        format!("-{stripped}")
    } else {
        input.replace(" -", " /")
    };
    if swapped != input {
        out.push(swapped);
    }
    out
}

pub fn encode_base64_variants(input: &str, with_offsets: bool) -> Vec<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if !with_offsets {
        return vec![STANDARD.encode(input.as_bytes())];
    }
    let mut variants = Vec::new();
    for offset in 0..3 {
        let mut buf = vec![b' '; offset];
        buf.extend_from_slice(input.as_bytes());
        let encoded = STANDARD.encode(&buf);
        let skip = match offset {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        if encoded.len() > skip {
            let trimmed = encoded[skip..].trim_end_matches('=').to_string();
            if !trimmed.is_empty() {
                variants.push(trimmed);
            }
        }
    }
    variants
}
