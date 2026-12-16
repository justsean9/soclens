//! Shared test harness for `src-tauri/src/commands/*_tests.rs` and `tauri::test` IPC runtime tests.

use crate::commands::rbac::CallerRole;
use crate::state::AppState;
use serde_json::Value;
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::queue_repo;
use std::path::Path;
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, MockRuntime};
use tauri::webview::InvokeRequest;
use tauri::{App, WebviewWindow, WebviewWindowBuilder};
use tempfile::TempDir;

pub struct TestWorkspace(pub std::path::PathBuf, #[allow(dead_code)] TempDir);

impl TestWorkspace {
    pub fn new(prefix: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("soclens_{prefix}_"))
            .tempdir()
            .expect("create temp workspace");
        let path = dir.path().to_path_buf();
        Self(path, dir)
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.0
    }

    #[allow(dead_code)]
    pub fn path_buf(&self) -> std::path::PathBuf {
        self.0.clone()
    }

    pub async fn state(&self) -> AppState {
        AppState::new_for_test(self.0.clone()).await
    }
}

pub fn set_role(state: &AppState, role: CallerRole) {
    state.rbac.lock().unwrap().role_override = Some(role);
}

#[allow(dead_code)]
pub fn clear_rbac_overrides(state: &AppState) {
    let mut rbac = state.rbac.lock().unwrap();
    rbac.admin_analysts.clear();
    rbac.role_override = None;
}

pub fn set_analyst(state: &AppState, analyst_id: &str) {
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some(analyst_id.to_string());
        })
        .unwrap();
}

pub async fn seed_alert(state: &AppState, id: &str, source: AlertSource, external_id: &str) {
    let item = AlertQueueItem {
        id: id.into(),
        source,
        external_id: external_id.into(),
        title: format!("Alert {external_id}"),
        severity: "high".into(),
        status: "new".into(),
        tenant_id: "default".into(),
        raw_json: serde_json::json!({ "id": external_id }),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&state.pool(), &item)
        .await
        .expect("seed alert item");
}

pub fn build_mock_tauri_app(state: AppState) -> (App<MockRuntime>, WebviewWindow<MockRuntime>) {
    let ctx: tauri::Context<MockRuntime> = tauri::generate_context!();
    let app = mock_builder()
        .manage(state)
        .invoke_handler(crate::soclens_invoke_handler!())
        .build(ctx)
        .expect("build mock tauri app");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("build mock webview window");
    (app, webview)
}

#[cfg(windows)]
const MOCK_IPC_ORIGIN: &str = "http://tauri.localhost";
#[cfg(not(windows))]
const MOCK_IPC_ORIGIN: &str = "tauri://localhost";

pub fn invoke_ipc(
    webview: &WebviewWindow<MockRuntime>,
    cmd: &str,
    payload: Value,
) -> Result<Value, Value> {
    let req = InvokeRequest {
        cmd: cmd.to_string(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: MOCK_IPC_ORIGIN.parse().expect("valid tauri url"),
        body: InvokeBody::Json(payload),
        headers: Default::default(),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
    };
    match get_ipc_response(webview, req) {
        Ok(body) => Ok(body.deserialize::<Value>().unwrap_or(Value::Null)),
        Err(err) => Err(err),
    }
}
