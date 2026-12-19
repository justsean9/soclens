use crate::common::{repo_root, strip_production_code};

fn parse_major_version(ver: &str) -> Option<u32> {
    let trimmed = ver.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.split('.').next()?.parse::<u32>().ok()
}

fn is_non_macos_deps_section(section: &str) -> bool {
    let norm: String = section.chars().filter(|c| !c.is_whitespace()).collect();
    norm == "[target.'cfg(not(target_os=\"macos\"))'.dependencies]"
}

fn check_single_instance_cargo_sections(cargo_toml: &str) -> Result<(), String> {
    let mut section = String::new();
    let mut found_valid = false;
    let allowed_subtable =
        "[target.'cfg(not(target_os=\"macos\"))'.dependencies.tauri-plugin-single-instance]";
    let allowed_subtable_quoted =
        "[target.'cfg(not(target_os=\"macos\"))'.dependencies.\"tauri-plugin-single-instance\"]";
    let allowed_subtable_prefix = "[target.'cfg(not(target_os=\"macos\"))'.dependencies.";

    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let norm_hdr: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if norm_hdr.contains("tauri-plugin-single-instance") {
                if norm_hdr == allowed_subtable || norm_hdr == allowed_subtable_quoted {
                    found_valid = true;
                } else {
                    return Err(format!(
                        "tauri-plugin-single-instance declared in forbidden table '{line}'"
                    ));
                }
            }
            section = norm_hdr;
            continue;
        }
        let norm_line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let is_direct = [
            "tauri-plugin-single-instance",
            "\"tauri-plugin-single-instance\"",
            "'tauri-plugin-single-instance'",
        ]
        .iter()
        .any(|k| {
            norm_line == *k
                || norm_line
                    .strip_prefix(k)
                    .is_some_and(|rest| matches!(rest.chars().next(), Some('=' | '.')))
        });
        let is_renamed = norm_line.contains("package=\"tauri-plugin-single-instance\"")
            || norm_line.contains("package='tauri-plugin-single-instance'");
        if is_direct {
            if !is_non_macos_deps_section(&section) {
                return Err(format!(
                    "tauri-plugin-single-instance declared in forbidden section '{section}'"
                ));
            }
            found_valid = true;
        } else if is_renamed {
            let in_allowed_subtable =
                section.starts_with(allowed_subtable_prefix) && section.ends_with(']');
            if !is_non_macos_deps_section(&section) && !in_allowed_subtable {
                return Err(format!(
                    "renamed tauri-plugin-single-instance declared in forbidden section '{section}'"
                ));
            }
            found_valid = true;
        }
    }
    if !found_valid {
        return Err(
            "tauri-plugin-single-instance missing from [target.'cfg(not(target_os = \"macos\"))'.dependencies]"
                .to_string(),
        );
    }
    Ok(())
}

fn all_single_instance_refs_guarded(stripped_lib: &str) -> bool {
    let lines: Vec<&str> = stripped_lib.lines().collect();
    let mut found_any = false;
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains("tauri_plugin_single_instance") {
            continue;
        }
        found_any = true;
        // Walk backwards across the immediately preceding attribute block only
        // (UTF-8-safe line inspection; stop at the first non-attribute code line).
        let mut attr_buf = String::new();
        let mut saw_attr = false;
        let mut j = idx;
        while j > 0 {
            j -= 1;
            let prev = lines[j].trim();
            if prev.is_empty() {
                if saw_attr {
                    break;
                }
                continue;
            }
            if prev.starts_with("#[") || (saw_attr && !prev.ends_with(';') && !prev.ends_with('}'))
            {
                saw_attr = true;
                attr_buf.insert_str(0, prev);
                continue;
            }
            if !saw_attr && (prev.ends_with(')') || prev.ends_with(']') || prev == "(") {
                let mut k = j;
                let mut multi = prev.to_string();
                let mut ok = false;
                while k > 0 {
                    k -= 1;
                    let t = lines[k].trim();
                    if t.is_empty() {
                        break;
                    }
                    multi.insert_str(0, t);
                    if t.starts_with("#[") {
                        ok = true;
                        break;
                    }
                    if t.ends_with(';') || t.ends_with('{') || t.ends_with('}') {
                        break;
                    }
                }
                if ok {
                    attr_buf.insert_str(0, &multi);
                }
            }
            break;
        }
        let norm: String = attr_buf.chars().filter(|c| !c.is_whitespace()).collect();
        if !norm.contains("#[cfg(not(target_os=\"macos\"))]") {
            return false;
        }
    }
    found_any
}

#[test]
fn macos_bundle_metadata_declared() {
    let root = repo_root();
    let raw = std::fs::read_to_string(root.join("src-tauri/tauri.conf.json"))
        .expect("read src-tauri/tauri.conf.json");
    let conf: serde_json::Value = serde_json::from_str(&raw).expect("parse tauri.conf.json");

    let category = conf
        .pointer("/bundle/category")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .expect("bundle.category must be a non-empty string");
    assert!(!category.is_empty());

    let min_ver = conf
        .pointer("/bundle/macOS/minimumSystemVersion")
        .and_then(|v| v.as_str())
        .expect("bundle.macOS.minimumSystemVersion must be declared");
    let major = parse_major_version(min_ver)
        .expect("bundle.macOS.minimumSystemVersion must start with a numeric major version");
    assert!(
        major >= 14,
        "bundle.macOS.minimumSystemVersion must be >= 14.0, got {min_ver}"
    );

    if let Some(macos_obj) = conf.pointer("/bundle/macOS").and_then(|v| v.as_object()) {
        for forbidden in ["signingIdentity", "entitlements", "providerShortName"] {
            assert!(
                !macos_obj.contains_key(forbidden),
                "bundle.macOS must not declare signing field '{forbidden}'"
            );
        }
    }
}

#[test]
fn single_instance_disabled_on_macos() {
    // Prove rejection on synthetic unguarded and mis-scoped fixtures (including UTF-8 prefixes).
    assert!(check_single_instance_cargo_sections(
        "[dependencies]\ntauri-plugin-single-instance = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[target.'cfg(unix)'.dependencies]\ntauri-plugin-single-instance = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[target.'cfg(all())'.dependencies]\ntauri-plugin-single-instance = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[dependencies.tauri-plugin-single-instance]\nversion = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[target.'cfg(unix)'.dependencies.tauri-plugin-single-instance]\nversion = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[dependencies]\nsi = { package = \"tauri-plugin-single-instance\", version = \"2\" }\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[dependencies.si]\npackage = \"tauri-plugin-single-instance\"\nversion = \"2\"\n"
    )
    .is_err());
    assert!(check_single_instance_cargo_sections(
        "[target.'cfg(not(target_os = \"macos\"))'.dependencies.tauri-plugin-single-instance]\nversion = \"2\"\n"
    )
    .is_ok());
    assert!(check_single_instance_cargo_sections(
        "[target.'cfg(not(target_os = \"macos\"))'.dependencies]\ntauri-plugin-single-instance = \"2\"\n"
    )
    .is_ok());

    assert!(!all_single_instance_refs_guarded(
        "let app = tauri::Builder::default().plugin(tauri_plugin_single_instance::init(|_,_,_| {}));"
    ));
    assert!(!all_single_instance_refs_guarded(
        "#[cfg(not(target_os = \"macos\"))]\nlet x = \"é—✓\";\nlet y = 1;\nlet app = b.plugin(tauri_plugin_single_instance::init(|_,_,_| {}));"
    ));
    assert!(all_single_instance_refs_guarded(
        "#[cfg(not(target_os = \"macos\"))]\nlet b = b.plugin(tauri_plugin_single_instance::init(|_,_,_| {}));"
    ));

    let root = repo_root();
    let cargo_toml = std::fs::read_to_string(root.join("src-tauri/Cargo.toml"))
        .expect("read src-tauri/Cargo.toml");
    check_single_instance_cargo_sections(&cargo_toml)
        .expect("invalid tauri-plugin-single-instance gating in src-tauri/Cargo.toml");

    let lib_src = std::fs::read_to_string(root.join("src-tauri/src/lib.rs"))
        .expect("read src-tauri/src/lib.rs");
    let stripped = strip_production_code(&lib_src);
    assert!(
        all_single_instance_refs_guarded(&stripped),
        "tauri_plugin_single_instance must be guarded by #[cfg(not(target_os = \"macos\"))] in src-tauri/src/lib.rs"
    );
}
