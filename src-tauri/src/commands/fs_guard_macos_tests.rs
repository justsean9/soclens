//! Unit and negative security tests for macOS APFS path containment and `Library` denylist.

use super::{is_forbidden_macos_sensitive_library_path, macos_path_starts_with_ci};
use std::path::Path;

fn alice_upper(rest: &str) -> String {
    format!("{}{rest}", concat!("/Users", "/alice"))
}

fn alice_title(rest: &str) -> String {
    format!("{}{rest}", concat!("/Users", "/Alice"))
}

fn alice_lower(rest: &str) -> String {
    format!("{}{rest}", concat!("/users", "/alice"))
}

#[test]
fn macos_containment_allows_apfs_case_variants_exact_slash_and_curdir() {
    let root_lower = alice_lower("/documents/sigma");
    let root_upper = alice_upper("/Documents/rules");
    let root_trailing_slash = alice_upper("/Documents/rules/");
    let root_curdir = alice_upper("/Documents/./sigma");
    let root_unicode = alice_lower("/documents/sigma/\u{00C9}COLE");

    let allowed = [
        (
            alice_title("/Documents/Sigma/Rule.yml"),
            root_lower.as_str(),
        ),
        (alice_title("/Documents/Sigma"), root_lower.as_str()),
        (alice_lower("/documents/sigma"), root_lower.as_str()),
        (
            alice_upper("/DOCUMENTS/SIGMA/sub/rule.yml"),
            root_lower.as_str(),
        ),
        (
            alice_title("/Documents/Rules/a.yml"),
            root_trailing_slash.as_str(),
        ),
        (
            alice_upper("/Documents/./Rules/./a.yml"),
            root_upper.as_str(),
        ),
        (
            alice_title("/Documents/Sigma/Rule.yml"),
            root_curdir.as_str(),
        ),
        (
            alice_title("/Documents/Sigma/\u{00E9}cole/rule.yml"),
            root_unicode.as_str(),
        ),
        (
            alice_title("/Documents/\u{017F}igma/a.yml"),
            root_lower.as_str(),
        ),
    ];

    for (cand, root) in allowed {
        assert!(
            macos_path_starts_with_ci(Path::new(&cand), Path::new(root)),
            "expected {cand:?} to be contained in {root:?}"
        );
    }
}

#[test]
fn macos_containment_rejects_sibling_prefix_traversal_relative_root_and_control_chars() {
    let rules_root = alice_upper("/Documents/rules");
    let rules_with_parent = alice_upper("/Documents/rules/../rules");
    let sigma_root = alice_lower("/documents/sigma");

    let rejected = [
        (
            alice_upper("/Documents/rules-evil/a.yml"),
            rules_root.as_str(),
        ),
        (alice_upper("/Documents/rules2/a.yml"), rules_root.as_str()),
        (
            alice_upper("/Documents/rules/../secrets"),
            rules_root.as_str(),
        ),
        (
            alice_upper("/Documents/rules/a.yml"),
            rules_with_parent.as_str(),
        ),
        ("Documents/rules/a.yml".to_string(), rules_root.as_str()),
        (alice_upper("/Documents/rules/a.yml"), "Documents/rules"),
        (alice_upper("/Documents/rules/a.yml"), "/"),
        ("/".to_string(), "/"),
        ("".to_string(), rules_root.as_str()),
        (alice_upper("/Documents/rules/a.yml"), ""),
        (alice_upper("/Documents/rules/a\0.yml"), rules_root.as_str()),
        (alice_upper("/Documents/rules/a\n.yml"), rules_root.as_str()),
        (
            alice_upper("/Documents/rules/a\u{200B}.yml"),
            rules_root.as_str(),
        ),
        (
            alice_upper("/Documents/rules/a\u{202E}.yml"),
            rules_root.as_str(),
        ),
        (
            alice_upper("/Documents/rules/a\u{E0001}.yml"),
            rules_root.as_str(),
        ),
        (
            alice_upper("/Documents/rules/a\u{FEFF}.yml"),
            rules_root.as_str(),
        ),
        (
            alice_upper("/Documents/rules/a.yml"),
            concat!("/Users", "/alice/Documents\0/rules"),
        ),
        (alice_upper("/Documents/rules/a.yml"), sigma_root.as_str()),
        (
            alice_upper("/Documents/sigma_extra/rule.yml"),
            sigma_root.as_str(),
        ),
    ];

    for (cand, root) in rejected {
        assert!(
            !macos_path_starts_with_ci(Path::new(&cand), Path::new(root)),
            "expected {cand:?} NOT to be contained in {root:?}"
        );
    }
}

#[test]
fn macos_sensitive_library_denylist_blocks_all_six_subpaths_case_insensitively() {
    let blocked = [
        alice_upper("/Library/Keychains"),
        alice_upper("/Library/KEYCHAINS/login.keychain-db"),
        alice_upper("/library/cookies"),
        alice_upper("/Library/Cookies/Cookies.binarycookies"),
        alice_title("/Library/Safari/History.db"),
        alice_upper("/LIBRARY/MAIL"),
        alice_upper("/Library/Mail/V10/MailData"),
        alice_upper("/Library/Messages/chat.db"),
        alice_upper("/Library/Group Containers/foo"),
        alice_lower("/library/group containers/sample_shared/data"),
        "/Library/Keychains".to_string(),
        "/library/KEYCHAINS/System.keychain".to_string(),
        "/Library/Cookies".to_string(),
        "/Library/Safari".to_string(),
        "/Library/Mail".to_string(),
        "/Library/Messages".to_string(),
        "/Library/Group Containers".to_string(),
        alice_upper("/Library/Application Support/soclens/Library/Keychains"),
        alice_upper("/Library/Application Support/../Keychains"),
        alice_upper("/Library/Keychains\0/safe"),
        alice_upper("/Library/Application Support/soclens/\nsettings.json"),
        alice_upper("/Library/Containers/sample_container"),
        alice_upper("/Library/Accounts/Accounts4.sqlite"),
        alice_upper("/Library/HTTPStorages/sample_storage"),
        alice_upper("/Library/Preferences/sample_app.plist"),
        alice_upper("/Library/Calendars/Calendar.sqlitedb"),
        alice_upper("/Library/Contacts/AddressBook-v22.abcddb"),
        alice_upper("/Library/Biome/streams"),
        alice_upper("/Library/IdentityServices/ids.db"),
        alice_upper("/Library/WebKit/WebsiteData"),
        alice_upper("/Library/Application Support/com.apple.TCC"),
        alice_lower("/library/application support/com.apple.tcc/TCC.db"),
        "/Library/Application Support/com.apple.TCC/TCC.db".to_string(),
        alice_upper("/Library/\u{017F}afari"),
        alice_upper("/Library/\u{017F}afari/History.db"),
        alice_upper("/Library/Application Support/soclens/a\u{200B}b.json"),
        alice_upper("/Library/Application Support/soclens/a\u{202E}b.json"),
        alice_upper("/Library/Application Support/soclens/a\u{E0001}b.json"),
        alice_upper("/Library/Application Support/soclens/a\u{2060}b.json"),
        alice_upper("/Library/Application Support/soclens/a\u{FEFF}b.json"),
    ];

    for path in blocked {
        assert!(
            is_forbidden_macos_sensitive_library_path(Path::new(&path)),
            "expected macOS Library denylist to reject {path:?}"
        );
    }
}

#[test]
fn macos_sensitive_library_denylist_allows_soclens_app_support_and_non_library_dirs() {
    let allowed = [
        alice_upper("/Library/Application Support/soclens"),
        alice_upper("/Library/Application Support/soclens/settings.json"),
        alice_upper("/library/application support/soclens/workspace/rules.yml"),
        alice_upper("/Library/Application Support/com.justsean9.soclens"),
        alice_upper("/Library/Application Support/com.justsean9.soclens/settings.json"),
        "/Library/Application Support/soclens".to_string(),
        "/Library/Application Support/soclens/config.json".to_string(),
        alice_upper("/Documents/keychains_notes/rule.yml"),
        alice_upper("/Documents/safari/rule.yml"),
        alice_upper("/Documents/mail/export.json"),
        alice_upper("/Documents/messages/notes.md"),
        alice_upper("/Documents/cookies/policy.yml"),
        alice_upper("/Documents/group containers/info.yml"),
        alice_upper("/Documents/Library/Keychains_notes/rule.yml"),
    ];

    for path in allowed {
        assert!(
            !is_forbidden_macos_sensitive_library_path(Path::new(&path)),
            "expected macOS Library denylist to allow {path:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn macos_guards_fail_closed_on_non_utf8_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let valid_root_str = alice_upper("/Documents/rules");
    let valid_root = Path::new(&valid_root_str);
    let mut raw_cand = valid_root_str.as_bytes().to_vec();
    raw_cand.extend_from_slice(b"/bad\xff.yml");
    let bad_path = Path::new(OsStr::from_bytes(&raw_cand));

    assert!(!macos_path_starts_with_ci(bad_path, valid_root));
    assert!(!macos_path_starts_with_ci(valid_root, bad_path));
    assert!(is_forbidden_macos_sensitive_library_path(bad_path));
}
