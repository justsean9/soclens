use crate::common::repo_root;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use yaml_rust2::{Yaml, YamlLoader};

fn validate_dependabot_yaml(yaml_src: &str) -> Result<(), String> {
    let docs = YamlLoader::load_from_str(yaml_src).map_err(|e| format!("invalid YAML: {e}"))?;
    let doc = docs
        .first()
        .ok_or_else(|| "empty dependabot.yml".to_string())?;

    if doc["version"].as_i64() != Some(2) {
        return Err("dependabot.yml must declare version: 2".to_string());
    }

    let multi_groups = doc["multi-ecosystem-groups"]
        .as_hash()
        .ok_or_else(|| "dependabot.yml must define multi-ecosystem-groups".to_string())?;
    if multi_groups.is_empty() {
        return Err("multi-ecosystem-groups cannot be empty".to_string());
    }

    let updates = doc["updates"]
        .as_vec()
        .ok_or_else(|| "dependabot.yml must define updates list".to_string())?;
    if updates.is_empty() {
        return Err("updates list cannot be empty".to_string());
    }

    let mut seen_ecosystems = HashSet::new();
    for entry in updates {
        let eco = entry["package-ecosystem"]
            .as_str()
            .ok_or_else(|| "updates entry missing package-ecosystem".to_string())?;
        seen_ecosystems.insert(eco.to_string());

        let group_name = entry["multi-ecosystem-group"]
            .as_str()
            .ok_or_else(|| format!("{eco} missing multi-ecosystem-group"))?;
        if !multi_groups.contains_key(&Yaml::String(group_name.to_string())) {
            return Err(format!(
                "{eco} references undefined multi-ecosystem-group '{group_name}'"
            ));
        }
        let patterns = entry["patterns"]
            .as_vec()
            .ok_or_else(|| format!("{eco} missing patterns for multi-ecosystem-group"))?;
        if !patterns.iter().any(|p| p.as_str() == Some("*")) {
            return Err(format!("{eco} patterns must include '*'"));
        }

        let cooldown = &entry["cooldown"];
        if cooldown.is_badvalue() {
            return Err(format!("{eco} missing cooldown block"));
        }
        let default_days = cooldown["default-days"]
            .as_i64()
            .ok_or_else(|| format!("{eco} missing cooldown.default-days"))?;
        if default_days < 7 {
            return Err(format!(
                "{eco} cooldown.default-days ({default_days}) must be >= 7"
            ));
        }

        if matches!(eco, "cargo" | "npm") {
            let major_days = cooldown["semver-major-days"]
                .as_i64()
                .ok_or_else(|| format!("{eco} missing cooldown.semver-major-days"))?;
            if major_days < 14 {
                return Err(format!(
                    "{eco} cooldown.semver-major-days ({major_days}) must be >= 14"
                ));
            }
            for key in ["semver-minor-days", "semver-patch-days"] {
                let days = cooldown[key]
                    .as_i64()
                    .ok_or_else(|| format!("{eco} missing cooldown.{key}"))?;
                if days < 7 {
                    return Err(format!("{eco} cooldown.{key} ({days}) must be >= 7"));
                }
            }
        }
    }

    for required in ["cargo", "npm", "github-actions"] {
        if !seen_ecosystems.contains(required) {
            return Err(format!(
                "dependabot.yml missing required ecosystem '{required}'"
            ));
        }
    }

    Ok(())
}

fn validate_npm_lockfile(lock_src: &str) -> Result<(), String> {
    let parsed: Value =
        serde_json::from_str(lock_src).map_err(|e| format!("invalid package-lock.json: {e}"))?;
    let packages = parsed
        .get("packages")
        .and_then(Value::as_object)
        .ok_or_else(|| "package-lock.json missing packages map".to_string())?;

    for (key, meta) in packages {
        if key.is_empty() {
            continue;
        }
        if meta.get("link").and_then(Value::as_bool) == Some(true) {
            return Err(format!("{key} must not use local link: true dependency"));
        }

        let is_dev = meta.get("dev").and_then(Value::as_bool).unwrap_or(false)
            || meta
                .get("devOptional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if !is_dev && meta.get("hasInstallScript").and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "production runtime package {key} must not declare install lifecycle scripts"
            ));
        }

        if meta.get("inBundle").and_then(Value::as_bool) == Some(true) {
            let Some((parent_prefix, _child)) = key.rsplit_once("/node_modules/") else {
                return Err(format!(
                    "top-level package {key} cannot declare inBundle: true"
                ));
            };
            if !packages.contains_key(parent_prefix) {
                return Err(format!(
                    "bundled package {key} missing verified parent '{parent_prefix}'"
                ));
            }
            continue;
        }

        let pkg_name = meta
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| key.rsplit("node_modules/").next().unwrap_or(key));
        let expected_prefix = format!("https://registry.npmjs.org/{pkg_name}/-/");
        let resolved = meta
            .get("resolved")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{key} missing resolved URL"))?;
        if !resolved.starts_with(&expected_prefix) {
            return Err(format!(
                "{key} ({pkg_name}) resolves from non-canonical registry URL '{resolved}' (expected prefix '{expected_prefix}')"
            ));
        }
        let integrity = meta
            .get("integrity")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{key} missing integrity digest"))?;
        if !integrity.starts_with("sha512-") {
            return Err(format!("{key} must use sha512- integrity digest"));
        }
    }
    Ok(())
}

#[test]
fn dependabot_and_lockfile_enforce_consolidated_supply_chain_cooldowns() {
    let root = repo_root();
    let dependabot =
        fs::read_to_string(root.join(".github/dependabot.yml")).expect("read dependabot.yml");
    validate_dependabot_yaml(&dependabot).expect("dependabot.yml supply-chain policy");

    let npm_lock =
        fs::read_to_string(root.join("ui/package-lock.json")).expect("read ui/package-lock.json");
    validate_npm_lockfile(&npm_lock).expect("ui/package-lock.json integrity & script policy");
}

#[test]
fn supply_chain_validators_reject_weakened_cooldowns_and_untrusted_lock_entries() {
    let valid_base = r#"
version: 2
multi-ecosystem-groups:
  weekly-dependencies:
    schedule:
      interval: "weekly"
updates:
  - package-ecosystem: "cargo"
    directory: "/"
    patterns: ["*"]
    multi-ecosystem-group: "weekly-dependencies"
    cooldown:
      default-days: 7
      semver-major-days: 14
      semver-minor-days: 7
      semver-patch-days: 7
  - package-ecosystem: "npm"
    directory: "/ui"
    patterns: ["*"]
    multi-ecosystem-group: "weekly-dependencies"
    cooldown:
      default-days: 7
      semver-major-days: 14
      semver-minor-days: 7
      semver-patch-days: 7
  - package-ecosystem: "github-actions"
    directory: "/"
    patterns: ["*"]
    multi-ecosystem-group: "weekly-dependencies"
    cooldown:
      default-days: 7
"#;
    validate_dependabot_yaml(valid_base).expect("baseline dependabot fixture must pass");

    let weak_default = valid_base.replacen("default-days: 7", "default-days: 3", 1);
    assert!(
        validate_dependabot_yaml(&weak_default)
            .unwrap_err()
            .contains("must be >= 7"),
        "must reject < 7-day default cooldown"
    );

    let weak_major = valid_base.replacen("semver-major-days: 14", "semver-major-days: 7", 1);
    assert!(
        validate_dependabot_yaml(&weak_major)
            .unwrap_err()
            .contains("must be >= 14"),
        "must reject < 14-day major cooldown on npm/cargo"
    );

    let ungrouped = valid_base.replacen("multi-ecosystem-group: \"weekly-dependencies\"", "", 1);
    assert!(
        validate_dependabot_yaml(&ungrouped)
            .unwrap_err()
            .contains("missing multi-ecosystem-group"),
        "must reject ungrouped ecosystem entry"
    );

    let missing_eco = valid_base
        .split("  - package-ecosystem: \"github-actions\"")
        .next()
        .unwrap();
    assert!(
        validate_dependabot_yaml(missing_eco)
            .unwrap_err()
            .contains("missing required ecosystem 'github-actions'"),
        "must reject dropped ecosystem"
    );

    let bad_url_lock = r#"{
      "packages": {
        "node_modules/evil": {
          "version": "1.0.0",
          "resolved": "https://attacker.example/evil-1.0.0.tgz",
          "integrity": "sha512-abc=="
        }
      }
    }"#;
    assert!(validate_npm_lockfile(bad_url_lock)
        .unwrap_err()
        .contains("non-canonical registry URL"));

    let prod_script_lock = r#"{
      "packages": {
        "node_modules/runtime-pkg": {
          "version": "1.0.0",
          "resolved": "https://registry.npmjs.org/runtime-pkg/-/runtime-pkg-1.0.0.tgz",
          "integrity": "sha512-abc==",
          "hasInstallScript": true
        }
      }
    }"#;
    assert!(validate_npm_lockfile(prod_script_lock)
        .unwrap_err()
        .contains("must not declare install lifecycle scripts"));

    let top_level_bundle_lock = r#"{
      "packages": {
        "node_modules/evil-bundle": {
          "version": "1.0.0",
          "inBundle": true
        }
      }
    }"#;
    assert!(validate_npm_lockfile(top_level_bundle_lock)
        .unwrap_err()
        .contains("cannot declare inBundle: true"));

    let link_lock = r#"{
      "packages": {
        "node_modules/evil-link": {
          "version": "1.0.0",
          "link": true
        }
      }
    }"#;
    assert!(validate_npm_lockfile(link_lock)
        .unwrap_err()
        .contains("must not use local link: true"));

    let mismatched_tarball_lock = r#"{
      "packages": {
        "node_modules/lodash": {
          "name": "evil-new-pkg",
          "version": "4.17.21",
          "resolved": "https://registry.npmjs.org/other-pkg/-/other-pkg-4.17.21.tgz",
          "integrity": "sha512-abc=="
        }
      }
    }"#;
    assert!(
        validate_npm_lockfile(mismatched_tarball_lock)
            .unwrap_err()
            .contains("expected prefix 'https://registry.npmjs.org/evil-new-pkg/-/'"),
        "must bind resolved tarball URL to canonical package name"
    );

    let mismatched_key_tarball_lock = r#"{
      "packages": {
        "node_modules/lodash": {
          "version": "4.17.21",
          "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-4.17.21.tgz",
          "integrity": "sha512-abc=="
        }
      }
    }"#;
    assert!(
        validate_npm_lockfile(mismatched_key_tarball_lock)
            .unwrap_err()
            .contains("expected prefix 'https://registry.npmjs.org/lodash/-/'"),
        "must reject tarball path belonging to a different package"
    );
}
