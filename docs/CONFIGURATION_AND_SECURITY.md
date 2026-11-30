# Configuration, Encryption & Security

SOCLens is built for security teams operating in strict corporate, air-gapped, and proxy-inspected environments. Every credential, profile, database connection, and secret manager integration follows a deterministic precedence chain and encrypted-at-rest storage design.

---

## 1. Configuration Precedence & Per-User Profiles

Every analyst can configure credentials and defaults in **User Settings (`Alt+3`)** or via `soclens settings` without touching shell environment variables. Environment variables and CLI flags override saved settings cleanly:

```text
CLI flags > Active Process Session Override > Environment Variables > Per-User Encrypted Profile > Built-in Defaults
```

### Per-User Settings File Locations
Saved atomically with owner-only `0600` permissions on Linux/macOS and encrypted at rest with **AES-256-GCM** (authenticated JSON envelope, schema v2):

- **Windows:** `%APPDATA%\soclens\settings.json` (auto-unlocked via Windows DPAPI by default)
- **macOS:** `~/Library/Application Support/soclens/settings.json` (auto-unlocked via macOS Keychain by default)
- **Linux:** `$XDG_CONFIG_HOME/soclens/settings.json` (default `~/.config/soclens/settings.json`; auto-unlocked via Linux Secret Service / `secret-tool`, falling back to a separate `0600` keyfile at `$XDG_DATA_HOME/soclens/.settings.key` on headless hosts)
- **Overrides:** `SOCLENS_SETTINGS_FILE=/path/to/settings.json` and `SOCLENS_PROFILE=<name>` (e.g., `default`, `prod`, `lab`)

Legacy plaintext `settings.json` files (schema v1) are automatically migrated to encrypted schema v2 on the next save.

---

## 2. AES-256-GCM Encryption Modes (`soclens/settings_crypto.py`)

SOCLens supports two encryption key-management modes:

1. **`os_keystore` (Default — Auto-Unlock):** Wraps the per-file 256-bit DEK using Windows DPAPI, macOS Keychain, or Linux Secret Service (`0600` keyfile fallback on headless Linux).
2. **`passphrase` (Master Passphrase — Zero Key Material on Disk):** Derives the KEK via **Scrypt (RFC 7914)** from an analyst-supplied passphrase; nothing is stored in any OS keystore or keyfile.

```bash
# Switch to Master Passphrase mode
soclens settings encrypt --passphrase
soclens settings unlock
soclens settings lock
soclens settings rekey --new-passphrase

# Switch back to OS keystore auto-unlock or rotate keys
soclens settings encrypt --mode os_keystore
soclens settings rekey --rotate-kek
```

For non-interactive automation in Master Passphrase mode, export `SOCLENS_SETTINGS_PASSPHRASE` or `SOCLENS_SETTINGS_PASSPHRASE_FILE=/path/to/0600-passphrase-file`.

---

## 3. Pluggable Secret Managers / PAM (`soclens/secret_stores/`)

Avoid storing static API keys on disk altogether by connecting SOCLens directly to your PAM or Secret Manager with **zero extra third-party runtime dependencies**:

| Provider Key | Platform | Auth Modes |
|---|---|---|
| `hashicorp_vault` | HashiCorp Vault KV v2 | Token, AppRole |
| `onepassword_connect` | 1Password Connect Server | Connect Bearer Token |
| `bitwarden` | Bitwarden (`bw serve`) | Local `bw serve` REST API |
| `secret_server` | Thycotic / Delinea Secret Server | Password, Delinea Platform Client Credentials, Token (with proactive refresh & 401 retry) |
| `akeyless` | Akeyless Vault (SaaS & Gateway) | Access Key, Token (static/dynamic/rotated secrets) |

Only `vault_secret_map` **references** are persisted in `settings.json`; actual secret values are hydrated strictly in memory via `set_session_overrides(...)` under a `threading.RLock`, never written to disk or shared database tables, and never logged.

```bash
soclens secrets test
soclens secrets list
soclens secrets map rf_api_token "vault://secret/data/soc/rf#api_token"
soclens secrets pull
```

---

## 4. Environment Variables (Optional Overrides / Automation)

### Recorded Future
```bash
export RF_API_TOKEN="your_api_key"          # or RECORDED_FUTURE_API_KEY
export RF_SANDBOX_TOKEN="your_sandbox_key"  # optional; falls back to RF_API_TOKEN
export RF_ASI_API_KEY="your_asi_key"        # optional; Attack Surface Intelligence
export RF_PFI_TOKEN="your_pfi_token"        # optional; Payment Fraud Intel
export RF_RISKRECON_TOKEN="your_rr_token"   # optional; RiskRecon
export SOCLENS_HOME="/path/to/workspace"    # optional workspace root for caches & logs
export SOCLENS_AUTO_APPROVE="true"          # required for live watchlist/brand mutations
```

### Splunk Core & Splunk Enterprise Security
```bash
export SPLUNK_HOST="https://your-splunk-sh:8089"
export SPLUNK_TOKEN="your_bearer_token"     # recommended (or SPLUNK_USERNAME / SPLUNK_PASSWORD)
export SPLUNK_APP="SplunkEnterpriseSecuritySuite"
```

### Free Passive OSINT API Keys (Optional — 13 Feeds Need Zero Keys)
```bash
export SOCLENS_OSINT_ENABLED="true"         # set "false" to disable passive OSINT in air-gapped networks
export VT_API_KEY="your_free_vt_key"        # VirusTotal v3
export ABUSEIPDB_API_KEY="your_free_key"    # AbuseIPDB v2
export ABUSECH_AUTH_KEY="your_free_key"     # Unlocks ThreatFox, URLhaus & MalwareBazaar
export OTX_API_KEY="your_free_otx_key"      # Optional higher AlienVault OTX quota
export URLSCAN_API_KEY="your_free_key"      # Optional higher URLScan.io quota
export GREYNOISE_API_KEY="your_free_key"    # Optional GreyNoise Community key
```

---

## 5. Corporate SSL-Inspecting Proxies & ProxySG Compatibility

When running behind a TLS-inspecting corporate proxy (such as Broadcom/Symantec ProxySG or Edge SWG):

```bash
export HTTPS_PROXY="http://proxy.corp.local:8080"
export HTTP_PROXY="http://proxy.corp.local:8080"
export RF_CA_BUNDLE="/etc/ssl/certs/corp-proxy-ca.pem"   # Recommended
# Or bypass certificate verification temporarily across all connections (RF, Splunk, S1, AI/LLM, OSINT, Secret Stores, Logos):
export RF_VERIFY_SSL="false"                            # or CLI flag: soclens -k web
# Optional per-AI override when not using -k / SOCLENS_INSECURE_SSL:
export RF_LLM_VERIFY_SSL="false"                        # or "true" / CA bundle path
```

SOCLens automatically appends ProxySG-safe trailing slashes on Recorded Future domain/URL lookups (`/v2/domain/{id}/`, etc.) so `.com`/`.exe`/`.sh` suffixes are not misclassified as executable downloads (`HTTP 403`), and distinguishes proxy HTML `403` blocks from upstream API entitlement denials.

---

## 6. Secret Redaction & Anti-Leak Guardrails

- **Runtime Redaction:** `redact_sensitive_data()` scrubs bearer tokens, API keys, passwords, and private keys before writing to `audit_logs`, `logs/soclens_debug.log`, or database tables.
- **Repository Anti-Leak Scanner (`scripts/check_leaks.py`):** Blocks accidental commits of credentials, private keys, internal domains, or org-specific identifiers via `.githooks` and GitHub Actions (`.github/workflows/leak-guard.yml`).

```bash
git config core.hooksPath .githooks
python3 scripts/check_leaks.py --staged
python3 scripts/check_leaks.py
uv run --offline pytest tests/test_leak_guardrails.py
```

See [SECURITY.md](../SECURITY.md) for responsible vulnerability reporting.
