pub(crate) fn try_decode_base64_text(input: &str) -> Option<(&'static str, String)> {
    let compact: String = input
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if compact.len() < 8 {
        return None;
    }
    let bytes = decode_b64(&compact)?;
    if bytes.is_empty() {
        return None;
    }
    // Check UTF-16LE (common in PowerShell -EncodedCommand)
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if odd_zeros * 4 >= bytes.len() {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect();
            let text = String::from_utf16_lossy(&units);
            if !text.trim().is_empty() {
                return Some(("Base64 (UTF-16LE)", text));
            }
        }
    }
    let printable = bytes
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 2 >= bytes.len() {
        Some((
            "Base64 Decoded",
            String::from_utf8_lossy(&bytes).to_string(),
        ))
    } else {
        None
    }
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(buf)
}
