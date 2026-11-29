---
name: mock-secret-managers-api
description: Use this skill when building a local configurable fake secret manager / PAM API server covering HashiCorp Vault, 1Password Connect, Bitwarden Serve, Delinea Secret Server, and Akeyless for offline credential hydration and settings validation tests.
---

# Mock Secret Managers / PAM API Skill (`soclens/secret_stores/`)

Use this skill when creating fake local secret-manager HTTP servers to test SOCLens PAM integration (`secret_provider`, `vault_secret_map`, `user_secret_map`, `soclens secrets ...`, and Web Settings secret hydration) **with exclusively synthetic mock tokens and zero real credentials**.

## Supported Backends & HTTP Contracts

### 1. HashiCorp Vault (`hashicorp_vault.py`, `vault_addr`)
- Auth login: `POST /v1/auth/{auth_mount}/login` (supports AppRole `role_id`+`secret_id` -> `{"auth": {"client_token": "hvs.sim-vault-token", "lease_duration": 3600}}`).
- Token check & health:
  - `GET /v1/auth/token/lookup-self` (header `X-Vault-Token`, optional `X-Vault-Namespace`) -> `{"data": {"id": "sim-tok", "policies": ["default"]}}`
  - `GET /v1/sys/health` -> `200` `{"initialized": true, "sealed": false}`
- KV v2 read / list / subkeys (`vault_kv_mount`):
  - `GET /v1/{kv_mount}/data/{path}` -> `{"data": {"data": {"api_token": "mock-rf-secret-val", ...}, "metadata": {"version": 1}}}`
  - `LIST` / `GET /v1/{kv_mount}/metadata/{path}?list=true` -> `{"data": {"keys": ["mock-rf", "mock-s1"]}}`
  - `GET /v1/{kv_mount}/subkeys/{path}` -> `{"data": {"subkeys": {"api_token": None}}}`

### 2. 1Password Connect (`onepassword_connect.py`, `op_connect_url`, `op_connect_token`)
- Requires `Authorization: Bearer <op_connect_token>` when `require_auth=True`.
- `GET /v1/vaults` -> `[{"id": "simvault111", "name": "SimLab Vault"}]`
- `GET /v1/vaults/{vault_id}` -> Vault metadata object.
- `GET /v1/vaults/{vault_id}/items` -> List item summaries (`[{"id": "simitem1", "title": "Sim RF API", "category": "API_CREDENTIAL", ...}]`).
- `GET /v1/vaults/{vault_id}/items/{item_id}` -> Full item with `fields: [{"id": "f1", "label": "credential", "value": "mock-rf-tok-01"}]`.

### 3. Bitwarden CLI `bw serve` (`bitwarden.py`, `bw_serve_url`)
- `GET /status` -> `{"success": true, "data": {"template": {"status": "unlocked", "userEmail": "analyst@sim-corp.test"}}}`
- `GET /list/object/items` (supports `?search=...&folderid=...&collectionid=...`) -> `{"success": true, "data": {"object": "list", "data": [...]}}`
- `GET /object/item/{item_id}` -> `{"success": true, "data": {"id": item_id, "name": "Sim S1 Credential", "login": {"username": "simuser", "password": "mock-s1-tok-01"}, "fields": [...]}}`

### 4. Delinea / Thycotic Secret Server (`secret_server.py`, `tss_base_url`, `tss_platform_url`)
- Auth endpoints:
  - `POST /oauth2/token` (form-encoded `grant_type=password` or `client_credentials`) -> `{"access_token": "sim-tss-access", "token_type": "bearer", "expires_in": 3600}`
  - Optional Delinea Platform federation: `GET {tss_platform_url}/vaultbroker/api/vaults` and `POST {tss_platform_url}/identity/api/oauth2/token/xpmplatform`
  - Optional expiry probe: `GET /api/v1/oauth-expiration` -> `{"expiresInSeconds": 3600}`
- Secrets CRUD/read:
  - `GET /api/v1/secrets?filter.searchText=...&take=...` -> `{"records": [{"id": 1001, "name": "Sim Secret", "folderId": 1}]}`
  - `GET /api/v1/secrets/{id}` -> `{"id": 1001, "name": "Sim Secret", "items": [{"slug": "api-key", "fieldName": "API Key", "itemValue": "mock-tok-1001"}]}`
  - `GET /api/v1/secrets/{id}/fields/{slug}` -> `"mock-tok-1001"`

### 5. Akeyless (`akeyless.py`, `akeyless_api_url`)
- Auth: `POST /auth` (`{"access-id": "...", "access-key": "..."}`) -> `{"token": "sim-akeyless-tok"}`
- Item listing & secret fetch (`POST` JSON with `"token"` in body):
  - `POST /list-items` (`{"path": "/sim-soclens"}`) -> `{"items": [{"item_name": "/sim-soclens/mock-rf", "item_type": "STATIC_SECRET"}]}`
  - `POST /describe-item` -> Item metadata + fields.
  - `POST /get-secret-value` (`{"names": [...]}`) -> `{"/sim-soclens/mock-rf": "mock-rf-tok-akeyless"}`

## Safety & Secret-Hydration Invariants

1. **Fake Values Only:** Mock stores must ONLY return synthetic placeholder strings (`mock-rf-...`, `mock-s1-...`) wired to loopback mock endpoints — never mimic real key formats (avoid `AIza...`, `sk-proj-...`, `sk-ant-...`, `ghp_...`, `AKIA...`) so `scripts/check_leaks.py` stays clean.
2. **Verify Session-Only Vault Hydration (`test_settings.py` invariants):**
   - Assert hydrated values land in `set_session_overrides(..., vault_hydrated=True)` ONLY and are NEVER written plaintext to `settings.json` on disk (`vault_secret_map` references remain intact while plaintext hydrated secrets stay in memory).
3. **Auth & Failure Path Coverage:** Implement toggleable `401` / `403` / expired-token responses (`require_auth=True`, `ttl_seconds`) to test automatic re-authentication and error redaction (`redact_sensitive_data()`).

## Verification

- Test connection, search/list, field lookup, token expiry refresh, and non-persistence across `tests/test_secret_stores.py` / `tests/test_settings.py` + `uv run python scripts/check_leaks.py`.
