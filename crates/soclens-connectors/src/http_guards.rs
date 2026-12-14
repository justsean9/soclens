//! Shared SSRF metadata guards and invisible/BiDi Unicode character checks
//! used across outbound HTTP transports and query validators.

use std::net::{IpAddr, Ipv4Addr};

/// Returns `true` if `ch` is an invisible Unicode format/tag character or BiDi override.
pub fn is_forbidden_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Returns `true` if `input` contains invisible Unicode format/tag characters or BiDi overrides.
pub fn contains_forbidden_invisible_char(input: &str) -> bool {
    input.chars().any(is_forbidden_invisible_char)
}

/// Strip invisible Unicode format/tag characters and BiDi overrides for safe display/audit logging.
pub fn strip_forbidden_invisible_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| !is_forbidden_invisible_char(ch))
        .collect()
}

/// Returns `true` for cloud metadata, link-local, unspecified, broadcast, multicast,
/// and IPv6 transition addresses (IPv4-mapped/compatible, NAT64, SIIT, 6to4, `fd00:ec2::/32`) targeting them.
pub fn is_disallowed_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets() == [100, 100, 100, 200]
                || v4.octets() == [168, 63, 129, 16]
                || v4.octets() == [192, 0, 0, 192]
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_disallowed_metadata_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let is_nat64_wk = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0];
            let is_nat64_loc = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            let is_siit_trans = matches!(seg, [0, 0, 0, 0, 0xffff, 0, _, _]);
            let embedded_v4_blocked = |hi: u16, lo: u16| {
                let v4 = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
                is_disallowed_metadata_ip(IpAddr::V4(v4))
            };
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] == 0xfd00 && seg[1] == 0x0ec2)
                || ((is_nat64_wk || is_nat64_loc || is_siit_trans)
                    && embedded_v4_blocked(seg[6], seg[7]))
                || (seg[0] == 0x2002 && embedded_v4_blocked(seg[1], seg[2]))
        }
    }
}

/// Returns `true` for well-known cloud instance metadata hostnames.
pub fn is_disallowed_metadata_domain(domain: &str) -> bool {
    let bare = domain.trim().to_ascii_lowercase();
    let bare = bare.trim_end_matches('.');
    matches!(
        bare,
        "" | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.com"
            | "metadata.tencentyun.com"
    ) || bare.ends_with(".metadata.google.internal")
}
