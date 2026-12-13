use crate::commands::custom_themes::{
    delete_org_custom_theme_inner, list_custom_themes_inner, save_custom_theme_inner,
    save_org_custom_theme_inner, validate_custom_theme, CustomThemeRecord, CustomThemeStructure,
};
use crate::commands::rbac::CallerRole;
use crate::state::AppState;
use soclens_storage::audit_repo;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_theme_test_{prefix}_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn test_state(role: CallerRole) -> (TempDir, AppState) {
    let dir = TempDir::new("custom_themes");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    state.rbac.lock().unwrap().role_override = Some(role);
    (dir, state)
}

fn valid_theme(id: &str) -> CustomThemeRecord {
    let mut tokens = BTreeMap::new();
    tokens.insert("--bg-canvas".into(), "#0a0e17".into());
    tokens.insert("--bg-surface".into(), "#141b2d".into());
    tokens.insert("--text".into(), "#e6edf7".into());
    tokens.insert("--accent".into(), "#549cff".into());
    CustomThemeRecord {
        version: 1,
        id: id.into(),
        name: "SOC Midnight".into(),
        mode: "dark".into(),
        scope: "personal".into(),
        description: "Test custom theme".into(),
        author: "analyst".into(),
        base_theme_id: Some("default".into()),
        tokens,
        structure: CustomThemeStructure {
            radius_scale: "default".into(),
            elevation: "subtle".into(),
            font_preset: "system".into(),
            high_contrast_borders: false,
            crt_scanlines: false,
        },
        wcag_override: false,
        updated_at: String::new(),
    }
}

#[test]
fn custom_theme_rejects_css_injection_urls_and_unicode() {
    let mut bad_url = valid_theme("evil-url");
    bad_url.tokens.insert(
        "--bg-canvas".into(),
        "url(https://evil.example/a.png)".into(),
    );
    assert!(validate_custom_theme(&bad_url, "personal").is_err());

    let mut bad_semi = valid_theme("evil-semi");
    bad_semi
        .tokens
        .insert("--text".into(), "#ffffff; } body { display: none".into());
    assert!(validate_custom_theme(&bad_semi, "personal").is_err());

    let mut bad_expr = valid_theme("evil-expr");
    bad_expr
        .tokens
        .insert("--accent".into(), "expression(alert(1))".into());
    assert!(validate_custom_theme(&bad_expr, "personal").is_err());

    let mut bad_key = valid_theme("evil-key");
    bad_key
        .tokens
        .insert("--arbitrary-evil-var".into(), "#ffffff".into());
    assert!(validate_custom_theme(&bad_key, "personal").is_err());

    let mut bad_bidi = valid_theme("evil-bidi");
    bad_bidi.name = "Theme\u{202E}Evil".into();
    assert!(validate_custom_theme(&bad_bidi, "personal").is_err());

    let builtin_collide = valid_theme("dracula");
    assert!(validate_custom_theme(&builtin_collide, "personal").is_err());

    for new_builtin in [
        "cyberpunk-2077",
        "catppuccin-frappe",
        "aperture-science",
        "soc-aurora-borealis",
    ] {
        let collide = valid_theme(new_builtin);
        assert!(
            validate_custom_theme(&collide, "personal").is_err(),
            "Expected built-in theme id '{new_builtin}' to be rejected"
        );
    }
}

#[tokio::test]
async fn non_admin_cannot_mutate_org_custom_themes() {
    let (_dir, analyst_state) = test_state(CallerRole::Analyst).await;

    let res = save_org_custom_theme_inner(&analyst_state, valid_theme("corp-soc")).await;
    assert!(res.is_err());

    let del_res = delete_org_custom_theme_inner(&analyst_state, "corp-soc".into()).await;
    assert!(del_res.is_err());

    let logs = audit_repo::list_audit_logs(&analyst_state.storage.pool, 20)
        .await
        .expect("audit logs");
    assert!(logs.iter().any(|l| l.status == "denied"));
}

#[tokio::test]
async fn admin_can_publish_org_theme_and_analyst_can_save_personal_theme() {
    let (_dir, admin_state) = test_state(CallerRole::Admin).await;

    let saved = save_org_custom_theme_inner(&admin_state, valid_theme("corp-soc"))
        .await
        .expect("admin publish org theme");
    assert_eq!(saved.org_themes.len(), 1);
    assert_eq!(saved.org_themes[0].scope, "org");

    let personal = save_custom_theme_inner(&admin_state, valid_theme("my-night"))
        .await
        .expect("personal save");
    assert_eq!(personal.personal.len(), 1);
    assert_eq!(personal.personal[0].scope, "personal");

    let listed = list_custom_themes_inner(&admin_state)
        .await
        .expect("list themes");
    assert_eq!(listed.org_themes.len(), 1);
    assert_eq!(listed.personal.len(), 1);

    let after_del = delete_org_custom_theme_inner(&admin_state, "corp-soc".into())
        .await
        .expect("admin delete org theme");
    assert!(after_del.org_themes.is_empty());
}
