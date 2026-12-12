use crate::common::{
    extract_brace_block, extract_functions, production_rs_files, rel_unix, repo_root,
    strip_production_code,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use walkdir::WalkDir;

#[test]
fn tauri_capabilities_least_privilege_and_csp_hardened() {
    let root = repo_root();
    let cap_dir = root.join("src-tauri/capabilities");
    let allowed: HashSet<&str> = [
        "core:default",
        "notification:default",
        "dialog:allow-open",
        "dialog:allow-save",
    ]
    .into_iter()
    .collect();

    let mut cap_count = 0usize;
    for entry in WalkDir::new(&cap_dir).into_iter().filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        cap_count += 1;
        let val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let perms = val
            .get("permissions")
            .and_then(|v| v.as_array())
            .expect("permissions array");
        for perm in perms {
            let ident = perm
                .as_str()
                .or_else(|| perm.get("identifier").and_then(|v| v.as_str()))
                .expect("permission identifier");
            let low = ident.to_ascii_lowercase();
            for banned in [
                "shell", "fs:", "opener", "http:", "process:", "cli:", "execute",
            ] {
                assert!(
                    !low.contains(banned),
                    "Forbidden Tauri capability '{ident}' in {}",
                    p.display()
                );
            }
            assert!(
                allowed.contains(ident),
                "Non-allowlisted Tauri capability '{ident}' in {}",
                p.display()
            );
        }
    }
    assert!(
        cap_count >= 1,
        "Expected at least one Tauri capability JSON"
    );

    let tauri_cargo = std::fs::read_to_string(root.join("src-tauri/Cargo.toml")).unwrap();
    for banned in [
        "tauri-plugin-opener",
        "tauri-plugin-shell",
        "tauri-plugin-fs",
    ] {
        assert!(
            !tauri_cargo.contains(banned),
            "Forbidden Tauri plugin '{banned}' in src-tauri/Cargo.toml"
        );
    }
    let tauri_lib =
        strip_production_code(&std::fs::read_to_string(root.join("src-tauri/src/lib.rs")).unwrap());
    assert!(
        !tauri_lib.contains("tauri_plugin_opener") && !tauri_lib.contains("tauri_plugin_shell")
    );

    let conf: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("src-tauri/tauri.conf.json")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        conf.pointer("/app/withGlobalTauri")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let csp = conf
        .pointer("/app/security/csp")
        .and_then(|v| v.as_str())
        .expect("CSP missing at /app/security/csp");
    assert!(
        !csp.contains("'unsafe-eval'"),
        "CSP must not allow unsafe-eval"
    );

    let mut directives: HashMap<&str, Vec<&str>> = HashMap::new();
    for part in csp.split(';') {
        let mut tokens = part.split_whitespace();
        if let Some(name) = tokens.next() {
            directives.insert(name, tokens.collect());
        }
    }
    for (dir_name, expected) in [
        ("default-src", "'self'"),
        ("object-src", "'none'"),
        ("base-uri", "'none'"),
        ("form-action", "'none'"),
        ("frame-ancestors", "'none'"),
        ("frame-src", "'none'"),
    ] {
        let actual = directives
            .get(dir_name)
            .unwrap_or_else(|| panic!("CSP missing '{dir_name}'"));
        assert_eq!(
            actual.as_slice(),
            &[expected],
            "CSP '{dir_name}' must be '{expected}'"
        );
    }
}

#[test]
fn zero_plaintext_dsn_persistence() {
    let root = repo_root();
    let struct_re = Regex::new(r"\bstruct\s+DbBackend[A-Za-z0-9_]*\s*\{").unwrap();
    let json_dsn_key_re = Regex::new(r#"(?:"postgres_url"|"db_dsn")\s*:"#).unwrap();

    for path in production_rs_files(&root) {
        let rel = rel_unix(&root, &path);
        if !rel.starts_with("src-tauri/src/") {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        for m in struct_re.find_iter(&prod) {
            let block = extract_brace_block(&prod, m.end() - 1).expect("DbBackend struct");
            assert!(
                !block.contains("postgres_url") && !block.contains("db_dsn"),
                "DbBackend struct in {rel} must not contain postgres_url/db_dsn"
            );
        }
        for (fn_name, body) in extract_functions(&prod) {
            let writes_db_file = body.contains("db_backend.json")
                && (body.contains("fs::write") || body.contains("write_private_atomic"));
            if writes_db_file {
                assert!(
                    !body.contains("postgres_url:") && !json_dsn_key_re.is_match(&body),
                    "Function '{fn_name}' in {rel} must not serialize postgres_url/db_dsn to db_backend.json"
                );
            }
        }
    }
}

#[test]
fn privileged_ipc_commands_require_rbac_and_audit() {
    let root = repo_root();
    let mut fn_map: HashMap<String, String> = HashMap::new();
    for path in production_rs_files(&root) {
        if !rel_unix(&root, &path).starts_with("src-tauri/src/") {
            continue;
        }
        let prod = strip_production_code(&std::fs::read_to_string(&path).unwrap());
        for (name, body) in extract_functions(&prod) {
            fn_map
                .entry(name)
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&body);
                })
                .or_insert(body);
        }
    }

    let call_re = Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap();
    let skip: HashSet<&str> = [
        "get_bootstrap_state",
        "get_bootstrap_state_inner",
        "rehydrate_state_from_storage",
        "persist_runtime_settings_kv",
    ]
    .into_iter()
    .collect();

    let resolve_tree = |entry: &str| -> String {
        let mut combined = String::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack = vec![(entry.to_string(), 0usize)];
        while let Some((name, depth)) = stack.pop() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if let Some(body) = fn_map.get(&name) {
                combined.push_str(body);
                combined.push('\n');
                if depth < 2 {
                    for cap in call_re.captures_iter(body) {
                        let callee = &cap[1];
                        if !skip.contains(callee) && fn_map.contains_key(callee) {
                            stack.push((callee.to_string(), depth + 1));
                        }
                    }
                }
            }
        }
        combined
    };

    let rbac_markers = [
        "require_admin",
        "enforce_admin",
        "verify_admin",
        "authorize_admin",
        "ensure_admin",
        "check_admin",
        "assert_admin",
        "require_rbac",
        "authorize_privileged",
        "require_privileged",
        "enforce_rbac",
        "require_role",
        "check_rbac",
        "authorize_",
        "is_admin",
        "is_caller_admin",
        "_rbac",
    ];
    for cmd in [
        "upsert_admin_controlled_setting",
        "delete_admin_controlled_setting",
        "rehydrate_settings",
        "set_kill_switch",
        "save_settings",
        "save_structured_settings",
        "switch_or_create_profile",
        "save_grafana_instances",
        "save_salesforce_instances",
        "save_webhook_targets",
        "save_notification_rules",
        "import_settings_from_path",
        "configure_database_backend",
        "test_database_connection",
        "save_custom_provider",
        "delete_custom_provider",
        "clear_channel_messages",
        "delete_alert_thread",
        "upsert_persona",
        "review_knowledge_item",
        "delete_knowledge_entry",
        "consolidate_knowledge_base",
        "rebuild_knowledge_entity_map",
        "upsert_static_context",
        "delete_static_context",
        "import_static_context_bulk",
        "resolve_entity_suggestion",
        "sigma_transpile",
        "sigma_validate_live",
        "sigma_validation_targets",
        "save_org_custom_theme",
        "delete_org_custom_theme",
    ] {
        assert!(
            fn_map.contains_key(cmd),
            "Privileged IPC command '{cmd}' missing in src-tauri/src"
        );
        let code = resolve_tree(cmd);
        assert!(
            rbac_markers.iter().any(|m| code.contains(m)),
            "'{cmd}' must enforce RBAC or owner/admin authorization"
        );
        assert!(
            code.contains("append_audit_log"),
            "'{cmd}' must append forensic audit log"
        );
        if matches!(
            cmd,
            "save_settings"
                | "save_structured_settings"
                | "switch_or_create_profile"
                | "save_grafana_instances"
                | "save_salesforce_instances"
                | "save_webhook_targets"
                | "import_settings_from_path"
                | "rehydrate_settings"
        ) {
            assert!(
                code.contains("locked_for_analysts") || code.contains("locked_keys"),
                "{cmd} must enforce locked org-policy setting protection"
            );
            assert!(
                code.contains("is_privileged_setting_key")
                    || code.contains("map_privileged_differs"),
                "{cmd} must enforce privileged-setting RBAC protection"
            );
        }
    }
    assert!(fn_map.contains_key("dry_run_splunk_query"));
    assert!(
        resolve_tree("dry_run_splunk_query").contains("append_audit_log"),
        "dry_run_splunk_query must append forensic audit log"
    );
}

#[test]
fn tauri_release_embeds_frontend_custom_protocol_by_default() {
    let root = repo_root();
    let cargo_toml =
        std::fs::read_to_string(root.join("src-tauri/Cargo.toml")).expect("src-tauri/Cargo.toml");
    assert!(
        cargo_toml.contains("default = [\"custom-protocol\"]"),
        "src-tauri/Cargo.toml must enable custom-protocol by default so cargo build embeds ui/dist instead of devUrl localhost:1420"
    );
    assert!(
        cargo_toml.contains("custom-protocol = [\"tauri/custom-protocol\"]"),
        "src-tauri/Cargo.toml must forward custom-protocol to tauri/custom-protocol"
    );

    let lib_rs =
        std::fs::read_to_string(root.join("src-tauri/src/lib.rs")).expect("src-tauri/src/lib.rs");
    assert!(
        lib_rs.contains("#[cfg(all(not(debug_assertions), dev))]")
            && lib_rs.contains("compile_error!"),
        "src-tauri/src/lib.rs must fail compilation if a release binary is built in Tauri dev mode"
    );

    let build_rs =
        std::fs::read_to_string(root.join("src-tauri/build.rs")).expect("src-tauri/build.rs");
    assert!(
        build_rs.contains("cargo:rerun-if-changed=../ui/dist"),
        "src-tauri/build.rs must watch ../ui/dist for frontend rebuilds"
    );
}
