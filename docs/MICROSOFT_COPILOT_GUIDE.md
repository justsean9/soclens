# Microsoft Enterprise Copilot, Copilot Studio & Security Copilot Guide (KB & Install Appendix)

This guide explains how to connect **SOCLens** to **Microsoft Enterprise Copilot Chat**, **Copilot Studio custom agents** (Direct-to-Engine and Direct Line v3), and **Microsoft Security Copilot** using **Microsoft's official MSAL (`msal`) + `PyJWT` Entra ID authentication** (Browser PKCE, Device Code, Client Secret or X.509 PEM Certificate, `pac CLI`, `az CLI`, or Direct Line Entra SSO) so you **do not** need to weaken Copilot Studio agents to `"No authentication"` — and how to run **multiple concurrent agent chat threads** in the SOCLens Web UI, store tokens safely in your PAM/Vault, and deploy offline.

> **Pure Entra ID Authentication (No Windows Hello / WAM Broker):** SOCLens explicitly disables OS token brokers (`allow_broker=False` in MSAL) and never invokes Windows Hello / WAM prompts. Authentication goes directly through Microsoft Entra ID (`login.microsoftonline.com`) and persists MSAL tokens in an encrypted cache alongside your settings (`msal_token_cache.enc`, encrypted via AES-256-GCM using `soclens.core_config.crypto`).

---

## 1. Choosing the Right Provider & Authentication Mode

SOCLens supports four Microsoft Copilot providers alongside Ollama, OpenAI-compatible servers, and Google Gemini:

| Provider (`--provider`) | Microsoft Surface | Copilot Studio Auth Compatibility | Auth Options Supported | Best Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`copilot_studio`** *(Direct-to-Engine / D2E)* | Power Platform Agentic Runtime (`/copilotstudio/.../conversations`) | **Natively supports `"Authenticate with Microsoft"`** | `entra_interactive` (PKCE), `entra_device_code`, `entra_client_credentials` (Secret or X.509 PEM Cert), `pac_cli`, `az_cli`, `token` | **Recommended** for authenticated Copilot Studio custom agents with native SSE streaming & reasoning traces |
| **`copilot_directline`** *(Direct Line v3)* | Bot Framework Direct Line v3 / Token Endpoint | Supports **"Authenticate manually" (Microsoft Entra ID v2 + SSO)** via `OAuthCard` / `signin/tokenExchange` *(not integrated-only M365 channel)* | `ms_copilot_directline_secret` / `ms_copilot_token_endpoint` + Entra ID OAuth SSO (`entra_interactive`, `entra_device_code`, `az_cli`, `pac_cli`) | Direct Line v3 bots & Token Endpoint channels with Microsoft user SSO |
| **`m365_copilot`** | Microsoft 365 Enterprise Copilot Chat (`graph.microsoft.com/beta/copilot/conversations`) | M365 WorkIQ + Graph *(Delegated User Auth Only)* | `entra_interactive`, `entra_device_code`, `az_cli`, `token` *(app-only `entra_client_credentials` is blocked by Graph)* | Lowest-cost direct Enterprise Copilot Chat grounded in M365 work data + web search |
| **`security_copilot`** | Microsoft Security Copilot (`graph.microsoft.com/beta/security/securityCopilot/workspaces`) | Security Copilot SCUs + RBAC | `entra_interactive`, `entra_device_code`, `entra_client_credentials`, `az_cli`, `token` | Defender / Sentinel / Intune SOC investigations |

---

## 2. Microsoft Authentication for Enterprise M365 & Copilot Studio

To keep **Security → Authentication** enabled on your Copilot Studio agent (avoiding `"No authentication"`) and connect Enterprise M365 Copilot Chat cleanly, choose one of the Microsoft authentication paths below.

### Option A: Entra ID App Registration + Browser PKCE / Device Code / Confidential Client (Recommended)

1. In **Microsoft Entra admin center** → **App registrations** → **New registration**:
   - **Redirect URI** (for Interactive Browser PKCE): select **Mobile and desktop applications** (`Public client/native`) and add `http://localhost`.
   - Under **Authentication → Advanced settings**: set **Allow public client flows = Yes** if you plan to use **Device Code** (`entra_device_code`).
   - Under **API permissions → Add a permission**:
     - **For `copilot_studio` / `copilot_directline` (Power Platform API):** choose **APIs my organization uses → Power Platform API** (`https://api.powerplatform.com`) → **Delegated permissions → `CopilotStudio.Copilots.Invoke`**.
     - **For `m365_copilot` (Microsoft Graph Delegated — Required by Microsoft):** choose **Microsoft Graph → Delegated permissions** and add all 8 scopes:
       - `Sites.Read.All`
       - `Mail.Read`
       - `People.Read.All`
       - `OnlineMeetingTranscript.Read.All`
       - `Chat.Read`
       - `ChannelMessage.Read.All`
       - `ExternalItem.Read.All`
       - `User.Read`
     - **For `security_copilot` (Microsoft Graph Delegated):** choose **Microsoft Graph → Delegated permissions → `SecurityCopilotWorkspaces.ReadWrite.All`** and **`User.Read`**.
     - Grant admin consent (or configure enterprise pre-authorization as required by your tenant).
2. In **SOCLens → Settings → AI & LLM → Copilot Studio Direct (D2E + Microsoft Auth)** or **Microsoft 365 Copilot (Graph Chat)**:
   - Set **MS Copilot Auth Mode** to `entra_interactive` (Browser PKCE with automatic silent refresh), `entra_device_code` (headless terminal/bastion), or `entra_client_credentials` (for `copilot_studio` / `security_copilot` daemon flows — *not* supported by M365 Copilot Chat).
   - Fill **MS Entra ID Tenant ID** (`organizations` or `<TENANT_UUID>`) and **MS Entra ID App (Client) ID** (`<CLIENT_UUID>`).
   - Optional confidential credentials: set **MS Entra ID Client Secret** (`ms_copilot_client_secret`) or **MS Entra Client Certificate Path (PEM)** (`ms_copilot_client_cert_path`, combining your X.509 certificate + unencrypted PEM private key).
   - Optional multi-account selection: set **MS Entra Account Hint / UPN** (`ms_copilot_account`) to select a specific cached Entra user without clearing other accounts.
   - Provide **Copilot Studio Direct-to-Engine URL** (`ms_copilot_d2e_url`), **OR** simply set **Power Platform Environment ID** (`ms_copilot_environment_id`) + **Copilot Studio Agent Schema** (`ms_copilot_agent_schema`) so SOCLens constructs the D2E endpoint automatically (`https://<env_prefix>.<env_suffix>.environment.api.powerplatform.com/copilotstudio/dataverse-backed/authenticated/bots/<schema>/conversations?api-version=2022-03-01-preview`).
3. Click **Sign in with Microsoft...** in Settings (or directly inside **AI Threat Hunt** / **Queue Triage Chat** when prompted `[MICROSOFT_AUTH_REQUIRED]`), or run:
   ```bash
   soclens llm auth login --provider m365_copilot --auth-mode entra_interactive
   soclens llm auth status --provider m365_copilot
   soclens llm auth accounts
   ```
   All refresh tokens and cached access tokens persist encrypted across restarts in `msal_token_cache.enc` (`0o600`), and all Microsoft transports automatically retry once with `force_refresh=True` on HTTP 401.

### Option B: Direct Line v3 with Microsoft Auth (`copilot_directline` + `OAuthCard` SSO)

Copilot Studio's **"Authenticate with Microsoft"** integrated option is rejected on generic Direct Line channels (`"Integrated authentication is not supported in channel"`). To use **Microsoft Authentication** over Direct Line (`copilot_directline`):
1. In Copilot Studio → **Settings → Security → Authentication**, select **Authenticate manually** (Service provider: **Microsoft Entra ID v2**).
2. Configure **Token exchange URL (required for SSO)** and copy your **Token Endpoint** or **Direct Line Secret** into SOCLens **Copilot Studio (Direct Line v3 + Microsoft SSO)**.
3. Configure **MS Copilot Auth Mode** + Entra Tenant/Client ID in SOCLens. When the agent responds with a Bot Framework `OAuthCard` (`application/vnd.microsoft.card.oauth`), SOCLens automatically acquires your Microsoft token and completes the `signin/tokenExchange` invoke or `tokenPostResource.sasUrl` handshake without prompting in chat.

### Option C: Zero-App-Registration Local CLI (`pac_cli` / `az_cli`) or Bearer Token

If you cannot register an Entra ID application in your tenant:
- **Power Platform CLI (`pac_cli`) — recommended if `az_cli` hits `AADSTS65002`:**
  1. Install Power Platform CLI and sign in once: `pac auth create --environment <ENV_ID>`
  2. Set **MS Copilot Auth Mode** to `pac_cli` (or run `pac auth token --output json`).
- **Azure CLI (`az_cli`):**
  1. Run `az login`
  2. Verify token access: `az account get-access-token --resource https://api.powerplatform.com --query accessToken -o tsv`
  3. Set **MS Copilot Auth Mode** to `az_cli` (`SOCLENS_MS_COPILOT_AUTH_MODE=az_cli`).
- **Graph Explorer / Azure PowerShell / Manual Bearer Token (`token`):**
  1. Paste the access token into **Settings → MS Copilot / Graph Bearer Token** (`SOCLENS_MS_COPILOT_TOKEN`). Note tokens typically expire in ~60 minutes.

---

## 3. Configuring Multiple Named Agents & Concurrent Chat Windows

### Defining Named Agent Presets

Set **MS Copilot Named Agents (JSON)** in SOCLens Settings (or `SOCLENS_MS_COPILOT_AGENTS`) to a JSON array of agents:

```json
[
  {
    "name": "Enterprise Copilot Chat",
    "provider": "m365_copilot",
    "web_grounding": true
  },
  {
    "name": "Security Copilot (SOC)",
    "provider": "security_copilot",
    "workspace": "default"
  },
  {
    "name": "SOC Triage Agent",
    "provider": "copilot_directline",
    "token_endpoint": "https://example.environment.api.powerplatform.com/powervirtualagents/botsbyschema/cr123_socTriage/directline/token?api-version=2022-03-01-preview"
  },
  {
    "name": "SPL Query Helper",
    "provider": "copilot_directline",
    "token_endpoint": "https://example.environment.api.powerplatform.com/powervirtualagents/botsbyschema/cr123_splHelper/directline/token?api-version=2022-03-01-preview"
  }
]
```

### Using Multiple Concurrent Chat Threads in the Web UI

1. Launch the Web UI (`soclens web`) and open **Free-Form Chat** or bind a **Contextual Queue Triage Chat**.
2. Use the thread list / New Thread button:
   - Click **`+ New Thread`** to open a new independent conversation.
   - Switch between threads (`M365 Copilot`, `Security Copilot`, `SOC Triage Agent`, `Ollama`).
   - Each thread preserves its own **provider, agent/model, server-side `conversation_id`, message history, attached Splunk/S1/RF pivot context, and background streaming state** — so you can run concurrent investigations across providers.

---

## 4. Preparing & Enabling Microsoft Security Copilot

SOCLens includes a ready-to-use `security_copilot` provider targeting Microsoft Graph Beta (`workspaces/{workspaceId}/sessions` → `prompts` → `evaluations`):

1. **Tenant Prerequisites:**
   - Security Copilot provisioned with Security Compute Units (SCUs).
   - Your user account assigned at least the **Security Copilot Contributor** role.
   - Delegated Graph permission `SecurityCopilotWorkspaces.ReadWrite.All` consented on your token (via `az login` or Graph Explorer).
2. **Configuration:**
   - **Security Copilot Workspace ID:** Leave as `default` unless your organization uses a custom workspace ID.
   - **Security Copilot Poll Interval (s):** Default `2.0` seconds.
   - **MS Graph Base URL:** Default `https://graph.microsoft.com/beta` (use `https://graph.microsoft.us/beta` for GCC-High / DoD).
3. **Verify Readiness from CLI:**
   ```bash
   soclens llm status --provider security_copilot
   ```
   If SCUs or RBAC are not yet provisioned, SOCLens reports the exact HTTP 403/404 diagnostic cleanly.
4. **Run a Security Copilot Investigation Turn:**
   ```bash
   soclens llm chat --provider security_copilot --prompt "Summarize KQL hunt steps for EncodedCommand PowerShell execution" --json
   # Continue the same Security Copilot session:
   soclens llm chat --provider security_copilot --conversation-id <session_id> --prompt "Now map those to MITRE ATT&CK"
   ```

---

## 5. CLI Quick Reference

```bash
# Authenticate or inspect Microsoft Entra ID session
soclens llm auth status --provider m365_copilot
soclens llm auth login --provider m365_copilot --auth-mode entra_interactive
soclens llm auth login --provider copilot_studio --auth-mode entra_device_code
soclens llm auth accounts
soclens llm auth logout --account analyst@contoso.com
soclens llm auth logout

# Check connectivity
soclens llm status --provider copilot_studio
soclens llm status --provider copilot_directline
soclens llm status --provider m365_copilot
soclens llm status --provider security_copilot

# List configured named agents
soclens llm agents

# Chat with authenticated Copilot Studio Direct-to-Engine agent
soclens llm chat --provider copilot_studio --env-id <ENV_ID> --schema <AGENT_SCHEMA> --auth-mode entra_interactive --prompt "Triage suspicious PowerShell event"

# Chat with Enterprise Copilot Chat
soclens llm chat --provider m365_copilot --prompt "Summarize indicators of Living-off-the-Land binaries"

# Chat with a named Copilot Studio agent preset
soclens llm chat --agent "SOC Triage Agent" --template triage_alert --file alert.json

# Explain a Sigma rule with Enterprise Copilot
soclens llm explain-sigma --provider m365_copilot --file suspicious_ps.yml
```

---

## 6. Storing Tokens Securely (Encrypted Settings, Encrypted MSAL Cache & PAM / Vault)

All Copilot secret fields (`ms_copilot_client_secret`, `ms_copilot_bearer_token`, `ms_copilot_token_endpoint`, `ms_copilot_directline_secret`) are:
- Encrypted at rest in SOCLens's per-user `settings.json` (never committed to Git and never included in offline deployment bundles).
- Registered as **PAM / Secret Manager managed keys**, so you can map them directly to **Akeyless**, **Bitwarden**, **HashiCorp Vault**, **1Password Connect**, or **Delinea Secret Server** via **Settings → Secret Manager (PAM / Vault)**.
- Interactive and device-code MSAL OAuth tokens/refresh tokens persist across restarts in `msal_token_cache.enc` alongside your settings path (`0o600`), encrypted at rest with `soclens.core_config.crypto` (respecting passphrase lock/unlock state when enabled).

---

## 7. Appendix: Online & Air-Gapped Offline Installation

SOCLens uses **Microsoft's official `msal` library** (`msal>=1.31.0`) together with **`PyJWT`** and the existing `requests` + `ConfiguredSession` stack (respecting corporate SSL inspection bundles and proxy settings, with `allow_broker=False` so Windows Hello/WAM brokers are never invoked). Both packages are declared in `pyproject.toml`, locked in `uv.lock`, and exported in `.github/requirements/ci-dev.txt` and `.github/requirements/packaging.txt`.

### Standard Online Install
```bash
pip install -e .
# Or with dev tools (pytest, ruff, mypy):
pip install -e ".[dev]"
```

### Air-Gapped Offline Install (Windows)
```powershell
Expand-Archive .\soclens-v3.1.0-offline-win_amd64.zip -DestinationPath .\soclens
cd .\soclens
.\install_offline.ps1 -LaunchWeb
```

### Air-Gapped Offline Install (Linux)
```bash
unzip soclens-v3.1.0-offline-linux_x86_64.zip -d soclens
cd soclens
./install_offline.sh --launch-web
```

### Rebuilding the Offline Wheelhouse (After Adding Any Future Dependencies)
Whenever new Python dependencies are added to `pyproject.toml`, rebuild and verify the offline wheelhouse on an internet-connected machine before transferring the bundle:
```bash
python scripts/build_wheelhouse.py
python scripts/build_release_bundles.py
```

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Microsoft Graph Bearer token expired ~Xm ago` or `HTTP 401` | Graph access tokens expire after ~60 minutes | Refresh from Graph Explorer / `Get-AzAccessToken`, or switch **MS Copilot Auth Mode** to `az_cli` for automatic renewal |
| `HTTP 403 Access denied` on `m365_copilot` | Missing M365 Copilot license or unconsented Graph scopes | Verify your user has an M365 Copilot license and consent scopes in Graph Explorer, or use `copilot_directline` (Copilot Studio Token Endpoint) |
| `HTTP 403` / `404` on `security_copilot` | Security Copilot SCUs not provisioned or user lacks `Security Copilot Contributor` role | Verify workspace ID (`default`) and RBAC assignment in the Security Copilot portal |
| SSL / TLS certificate error on corporate network | Corporate SSL inspection proxy | Configure **CA Bundle Path** in **Settings → Network, SSL & Proxy** (automatically inherited by all Copilot transports) |
| Government / Sovereign Cloud tenant | Commercial `graph.microsoft.com` endpoint used on GCC-High/DoD | Set **MS Graph Base URL** to `https://graph.microsoft.us/beta` (or `https://dod-graph.microsoft.us/beta`) |
