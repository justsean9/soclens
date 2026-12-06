#!/usr/bin/env node
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_DIR = path.resolve(__dirname, "..");

function resolveChromeBin() {
  const fromEnv =
    process.env.SOCLENS_CHROME_BIN ||
    process.env.SOCLENS_CHROMIUM_BIN ||
    process.env.CHROME_BIN ||
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (fromEnv) return fromEnv;

  const pwCache = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(pwCache)) {
    const entries = fs.readdirSync(pwCache).filter((d) => d.startsWith("chromium-")).sort().reverse();
    for (const dir of entries) {
      for (const rel of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
        const candidate = path.join(pwCache, dir, rel);
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  for (const bin of ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"]) {
    if (fs.existsSync(bin)) return bin;
  }
  return "";
}

const CHROME_BIN = resolveChromeBin();

const OUT_DIR = path.resolve(
  process.env.SOCLENS_OUTPUT_DIR ||
    process.env.SCREENSHOT_OUT_DIR ||
    path.join(os.tmpdir(), "soclens-screenshots"),
);

const PREVIEW_PORT = Number(process.env.SOCLENS_PREVIEW_PORT || 4173);
const CDP_PORT = Number(process.env.SOCLENS_CDP_PORT || 9222);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let data = "";
        res.on("data", (chunk) => {
          data += chunk;
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(data));
          } catch (err) {
            reject(new Error(`Invalid JSON from ${url}: ${err.message}`));
          }
        });
      })
      .on("error", reject);
  });
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get(url, (res) => {
          res.resume();
          if (res.statusCode && res.statusCode < 500) resolve();
          else reject(new Error(`HTTP ${res.statusCode}`));
        });
        req.on("error", reject);
      });
      return;
    } catch {
      await sleep(200);
    }
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class MinimalWebSocketClient {
  constructor(wsUrl) {
    this.url = new URL(wsUrl);
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.fragmentChunks = [];
    this.fragmentOpcode = 0;
    this.nextId = 1;
    this.pending = new Map();
    this.eventHandlers = [];
  }

  async connect() {
    const port = Number(this.url.port || 80);
    const host = this.url.hostname || "127.0.0.1";
    const key = crypto.randomBytes(16).toString("base64");
    const reqPath = `${this.url.pathname}${this.url.search}`;

    await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host, port }, () => {
        const headers = [
          `GET ${reqPath} HTTP/1.1`,
          `Host: ${host}:${port}`,
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Key: ${key}`,
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n");
        sock.write(headers);
      });

      let upgraded = false;
      let handshakeBuf = Buffer.alloc(0);

      const onData = (chunk) => {
        if (!upgraded) {
          handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
          const idx = handshakeBuf.indexOf("\r\n\r\n");
          if (idx === -1) return;
          const head = handshakeBuf.subarray(0, idx).toString("utf8");
          if (!head.startsWith("HTTP/1.1 101")) {
            reject(new Error(`WebSocket handshake failed: ${head.split("\r\n")[0]}`));
            sock.destroy();
            return;
          }
          upgraded = true;
          this.socket = sock;
          const rest = handshakeBuf.subarray(idx + 4);
          if (rest.length > 0) this._onWsData(rest);
          resolve();
        } else {
          this._onWsData(chunk);
        }
      };

      sock.on("data", onData);
      sock.on("error", (err) => {
        if (!upgraded) reject(err);
      });
    });
  }

  _sendFrame(opcode, payloadBuf) {
    const len = payloadBuf.length;
    const mask = crypto.randomBytes(4);
    let header;
    if (len < 126) {
      header = Buffer.alloc(6);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | len;
      mask.copy(header, 2);
    } else if (len < 65536) {
      header = Buffer.alloc(8);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) {
      masked[i] = payloadBuf[i] ^ mask[i & 3];
    }
    this.socket.write(Buffer.concat([header, masked]));
  }

  _onWsData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const isMasked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.buffer.length < offset + 2) return;
        payloadLen = this.buffer.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLen === 127) {
        if (this.buffer.length < offset + 8) return;
        payloadLen = Number(this.buffer.readBigUInt64BE(offset));
        offset += 8;
      }

      if (isMasked) offset += 4;
      if (this.buffer.length < offset + payloadLen) return;

      let payload = this.buffer.subarray(offset, offset + payloadLen);
      this.buffer = this.buffer.subarray(offset + payloadLen);

      if (opcode === 0x8) {
        this.close();
        return;
      }
      if (opcode === 0x9) {
        this._sendFrame(0xA, payload);
        continue;
      }

      if (opcode === 0x0) {
        this.fragmentChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(this.fragmentChunks);
          this.fragmentChunks = [];
          this._handleMessage(full.toString("utf8"));
        }
      } else if (opcode === 0x1 || opcode === 0x2) {
        if (fin) {
          this._handleMessage(payload.toString("utf8"));
        } else {
          this.fragmentOpcode = opcode;
          this.fragmentChunks = [payload];
        }
      }
    }
  }

  _handleMessage(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
      else resolve(msg.result);
    } else if (msg.method) {
      for (const fn of this.eventHandlers) fn(msg.method, msg.params);
    }
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this._sendFrame(0x1, Buffer.from(JSON.stringify({ id, method, params }), "utf8"));
    });
  }

  onEvent(fn) {
    this.eventHandlers.push(fn);
  }

  close() {
    try {
      this.socket?.end();
      this.socket?.destroy();
    } catch {
      /* ignore */
    }
  }
}

function buildInitMockScript() {
  return `(() => {
    const NOW = new Date().toISOString();
    const TWO_HRS_AGO = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
    const FOUR_HRS_AGO = new Date(Date.now() - 4 * 3600 * 1000).toISOString();

    const state = {
      killSwitch: false,
      themeId: "default",
      navLayout: "horizontal",
      dbBackend: "sqlite",
      dbDsn: "",
      activeProfile: "default",
      profiles: ["default", "prod-team"],
      contractErrors: [],
      settingsDraft: {
        rf_api_token: "********",
        splunk_base_url: "https://splunk.example.com:8089",
        splunk_token: "********",
        s1_base_url: "https://s1.example.com",
        s1_token: "********",
        rf_llm_provider: "openai",
        rf_llm_model: "gpt-4.1",
        rf_llm_reasoning_effort: "medium",
        rf_llm_base_url: "https://openai.example.com/v1",
        rf_llm_api_key: "********",
        rf_llm_verify_ssl: "true",
        db_backend: "sqlite",
        db_dsn: "",
      },
      policy: {
        kill_switch_engaged: false,
        max_tool_steps: 15,
        learning_mode: "manual",
        env_tenant_fields: ["tenant", "customer", "fi"],
        auto_splunk_learning_enabled: true,
        auto_s1_learning_enabled: true,
        auto_rf_learning_enabled: false,
        disabled_tools: [],
        max_identical_tool_calls: 2,
        max_same_tool_failures: 10,
      },
      preferences: {
        minimize_to_tray: true,
        quit_on_close: false,
        desktop_notifications: true,
        timezone: "America/New_York",
        manual_analyst_id: "alice",
        show_thinking: true,
        show_tools: true,
        show_matched_findings: true,
      },
      branding: {
        app_title: "SOCLens",
        subtitle: "Native",
        logo_text: "SL",
        accent_color: "#5865f2",
        banner_text: "",
        banner_tone: "info",
      },
      channels: [
        {
          id: "ch_general_hunt",
          workspace_id: "ws_default",
          slug: "general-hunt",
          name: "general-hunt",
          kind: "hunt_channel",
          is_shared: true,
          owner: "system",
          topic: "7-day IOC & Lateral Movement Sweep",
          unread_count: 0,
        },
        {
          id: "ch_private_alice",
          workspace_id: "ws_default",
          slug: "alice-sandbox",
          name: "alice-sandbox",
          kind: "hunt_channel",
          is_shared: false,
          owner: "alice",
          topic: "Private Sigma Validation",
          unread_count: 0,
        },
      ],
      queueItems: [
        {
          id: "alert_es_4821",
          workspace_id: "ws_default",
          source: "splunk_es",
          external_id: "ES-NOTABLE-4821",
          title: "Encoded PowerShell Staging via WinWord",
          severity: "high",
          status: "new",
          disposition: "undetermined",
          assignee: "",
          tenant_id: "contoso-prod",
          entities: ["win-wks-042.contoso.example", "203.0.113.88", "j.miller"],
          summary: "winword.exe spawned powershell.exe -enc contacting 203.0.113.88",
          raw_json: {
            host: "win-wks-042.contoso.example",
            user: "j.miller",
            dest_ip: "203.0.113.88",
            tenant: "contoso-prod",
            rule_name: "Encoded PowerShell Staging",
          },
          occurred_at: TWO_HRS_AGO,
          updated_at: NOW,
          unread: true,
        },
        {
          id: "alert_s1_9012",
          workspace_id: "ws_default",
          source: "sentinel_one",
          external_id: "S1-THREAT-9012",
          title: "Suspicious LSASS Memory Read Attempt",
          severity: "critical",
          status: "in_progress",
          disposition: "true_positive",
          assignee: "alice",
          tenant_id: "fabrikam-eu",
          entities: ["srv-dc-01.fabrikam.example", "198.51.100.44"],
          summary: "Unsigned binary attempted PROCESS_VM_READ against lsass.exe",
          raw_json: {
            agent: "srv-dc-01.fabrikam.example",
            mitigation: "detect",
            tenant: "fabrikam-eu",
          },
          occurred_at: FOUR_HRS_AGO,
          updated_at: TWO_HRS_AGO,
          unread: false,
        },
        {
          id: "alert_rf_3301",
          workspace_id: "ws_default",
          source: "recorded_future",
          external_id: "RF-ALERT-3301",
          title: "Lookalike Domain Registration: login-contoso.example",
          severity: "medium",
          status: "new",
          disposition: "undetermined",
          assignee: "bob",
          tenant_id: "contoso-prod",
          entities: ["login-contoso.example", "203.0.113.88"],
          summary: "Recorded Future Brand Intelligence detected typosquatting domain",
          raw_json: { domain: "login-contoso.example", risk_score: 78, tenant: "contoso-prod" },
          occurred_at: FOUR_HRS_AGO,
          updated_at: FOUR_HRS_AGO,
          unread: true,
        },
      ],
      personas: [
        {
          id: "persona_hunter",
          name: "Tier-3 Threat Hunter",
          handle: "threat-hunter",
          role_title: "Principal Threat Hunter",
          system_prompt: "Correlate Splunk ES, SentinelOne DV, and Recorded Future risk intelligence across 7d.",
          avatar_badge: "TH",
        },
        {
          id: "persona_ir",
          name: "Incident Commander",
          handle: "ir-lead",
          role_title: "IR Triage Lead",
          system_prompt: "Produce concise 4-line closeout summaries with host, user, IOC, and disposition.",
          avatar_badge: "IR",
        },
      ],
      knowledge: [
        {
          id: "lrn_contoso_1",
          tenant_id: "contoso-prod",
          tenant_field: "tenant",
          tenant_scope: "tenant",
          category: "benign_tool",
          title: "Authorized Qualys Vulnerability Scanner",
          lesson: "Scanner 198.51.100.10 executes authorized port sweeps every Tuesday 02:00Z.",
          status: "approved",
          source: "manual_ui",
          tags: ["scanner", "baseline", "splunk_es"],
          created_at: FOUR_HRS_AGO,
        },
        {
          id: "lrn_fabrikam_2",
          tenant_id: "fabrikam-eu",
          tenant_field: "tenant",
          tenant_scope: "tenant",
          category: "triage_runbook",
          title: "Domain Controller LSASS Escalation Policy",
          lesson: "Any unsigned handle open on lsass.exe on srv-dc-* requires immediate host containment.",
          status: "pending",
          source: "chat_learning",
          tags: ["lsass", "escalation", "sentinel_one"],
          created_at: TWO_HRS_AGO,
        },
        {
          id: "lrn_global_3",
          tenant_id: "global",
          tenant_field: "tenant",
          tenant_scope: "global",
          category: "playbook",
          title: "RFC 2606 / Test-Net IOC Verification",
          lesson: "Check OSINT 16-feed bundle and Splunk CIM Network_Traffic datamodel for outbound beacons.",
          status: "approved",
          source: "manual_ui",
          tags: ["osint", "c2", "global"],
          created_at: FOUR_HRS_AGO,
        },
      ],
      auditLogs: [
        {
          id: "aud_101",
          actor: "alice",
          action: "ai.chat.turn",
          target: "run_hunt_4821",
          status: "ok",
          detail: "Completed 7d IOC sweep for 203.0.113.88 across Splunk ES + S1 + RF",
          created_at: NOW,
        },
        {
          id: "aud_102",
          actor: "system",
          action: "spl.guard.blocked",
          target: "run_hunt_4822",
          status: "blocked",
          detail: "Blocked mutating SPL pipe command: | delete",
          created_at: TWO_HRS_AGO,
        },
        {
          id: "aud_103",
          actor: "alice",
          action: "ui.settings.save",
          target: "profile:default",
          status: "ok",
          detail: "Encrypted settings saved to vault",
          created_at: TWO_HRS_AGO,
        },
        {
          id: "aud_104",
          actor: "soclens_sync",
          action: "http.sync.connectors",
          target: "splunk_es",
          status: "ok",
          detail: "Fetched 14 notables from Splunk ES REST endpoint",
          created_at: FOUR_HRS_AGO,
        },
      ],
    };

    const messagesByKey = {
      "channel:ch_general_hunt:default": [
        {
          id: "msg_user_1",
          scope_type: "channel",
          scope_id: "ch_general_hunt",
          sub_id: "default",
          role: "user",
          author: "alice",
          content: "Sweep IOC 203.0.113.88 across the last 7 days for contoso-prod.",
          thinking_steps: [],
          tool_calls: [],
          matched_findings: [],
          created_at: TWO_HRS_AGO,
        },
        {
          id: "msg_ai_1",
          scope_type: "channel",
          scope_id: "ch_general_hunt",
          sub_id: "default",
          role: "assistant",
          author: "SOCLens AI (openai/gpt-4.1)",
          content:
            "### 7-Day Telemetry Findings for \`203.0.113.88\`\\n- **Splunk ES**: Matched notable \`ES-NOTABLE-4821\` on \`win-wks-042.contoso.example\` (\`j.miller\`).\\n- **Recorded Future**: High risk score (82/100), associated with Cobalt Strike staging infrastructure.",
          thinking_steps: [
            "Checked tenant isolation for contoso-prod",
            "Queried Splunk ES notables and Recorded Future IOC intel",
          ],
          tool_calls: [
            { tool_name: "splunk_es_list_notables", summary: "1 matching notable", status: "ok", duration_ms: 84 },
            { tool_name: "rf_lookup_ioc_or_cve", summary: "Risk Score 82/100", status: "ok", duration_ms: 112 },
          ],
          matched_findings: ["ES-NOTABLE-4821", "RF-ALERT-3301"],
          created_at: NOW,
        },
      ],
      "queue:alert_es_4821:default": [
        {
          id: "qmsg_1",
          scope_type: "queue",
          scope_id: "alert_es_4821",
          sub_id: "default",
          role: "assistant",
          author: "SOCLens AI",
          content: "Encoded PowerShell launched by winword.exe on win-wks-042.contoso.example. Recommend True Positive containment.",
          thinking_steps: ["Correlated process tree winword.exe -> powershell.exe"],
          tool_calls: [{ tool_name: "local_search_soc_knowledge", summary: "1 tenant rule", status: "ok", duration_ms: 19 }],
          matched_findings: ["win-wks-042.contoso.example", "203.0.113.88"],
          created_at: NOW,
        },
      ],
    };

    function assertContract(cond, msg) {
      if (!cond) {
        state.contractErrors.push(msg);
        throw new Error("IPC Contract Violation: " + msg);
      }
    }

    function buildBootstrap() {
      return {
        workspaces: [
          {
            id: "ws_default",
            name: "Default SOC",
            slug: "default",
            backend: state.dbBackend,
            postgres_url: state.dbDsn || null,
            description: "SOCLens v4.0 Native Desktop",
          },
        ],
        active_workspace: {
          id: "ws_default",
          name: "Default SOC",
          slug: "default",
          backend: state.dbBackend,
          postgres_url: state.dbDsn || null,
          description: "SOCLens v4.0 Native Desktop",
        },
        channels: state.channels,
        queue_items: state.queueItems,
        identity: { analyst_id: state.preferences.manual_analyst_id || "alice", display_name: "alice", source: "os_auto" },
        policy: state.policy,
        preferences: state.preferences,
        branding: state.branding,
        settings: {
          splunk_base_url: state.settingsDraft.splunk_base_url,
          splunk_verify_ssl: true,
          splunk_ca_bundle: "",
          s1_base_url: state.settingsDraft.s1_base_url,
          s1_verify_ssl: true,
          rf_base_url: "https://rf.example.com",
          llm_provider: state.settingsDraft.rf_llm_provider || "openai",
          llm_base_url: state.settingsDraft.rf_llm_base_url,
          llm_model: state.settingsDraft.rf_llm_model || "gpt-4.1",
          copilot_transport: "graph",
          copilot_tenant_id: "",
          copilot_client_id: "",
          pam_provider: "none",
          pam_url: "",
          pam_mount: "secret",
          custom_fields: { db_backend: state.dbBackend },
        },
        active_runs: [],
      };
    }

    function buildStructuredSettings() {
      return {
        categories: [
          { id: "recorded_future", label: "Recorded Future" },
          { id: "splunk", label: "Splunk" },
          { id: "sentinelone", label: "SentinelOne" },
          { id: "ai", label: "AI & LLM" },
          { id: "database", label: "Database" },
        ],
        settings: [
          {
            key: "rf_api_token",
            category: "recorded_future",
            label: "Recorded Future API Token",
            secret: true,
            value_type: "string",
            value: state.settingsDraft.rf_api_token,
            configured: true,
            source: "settings.json",
            description: "Recorded Future API key",
            choices: [],
          },
          {
            key: "splunk_base_url",
            category: "splunk",
            label: "Splunk Management URL",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.splunk_base_url,
            configured: true,
            source: "settings.json",
            description: "Splunk REST API endpoint",
            choices: [],
          },
          {
            key: "s1_base_url",
            category: "sentinelone",
            label: "SentinelOne Console URL",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.s1_base_url,
            configured: true,
            source: "settings.json",
            description: "SentinelOne management console URL",
            choices: [],
          },
          {
            key: "rf_llm_provider",
            category: "ai",
            label: "Default AI Provider",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.rf_llm_provider,
            configured: true,
            source: "settings.json",
            description: "Default LLM backend",
            choices: [],
          },
          {
            key: "rf_llm_model",
            category: "ai",
            label: "Default AI Model",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.rf_llm_model,
            configured: true,
            source: "settings.json",
            description: "Default LLM model",
            choices: [],
          },
          {
            key: "rf_llm_reasoning_effort",
            category: "ai",
            label: "AI Reasoning Effort",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.rf_llm_reasoning_effort,
            configured: true,
            source: "settings.json",
            description: "Reasoning effort level",
            choices: ["", "low", "medium", "high"],
          },
          {
            key: "rf_llm_base_url",
            category: "ai",
            label: "LLM Base URL",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.rf_llm_base_url,
            configured: true,
            source: "settings.json",
            description: "Custom OpenAI/Ollama gateway URL",
            choices: [],
          },
          {
            key: "rf_llm_api_key",
            category: "ai",
            label: "OpenAI API Key",
            secret: true,
            value_type: "string",
            value: state.settingsDraft.rf_llm_api_key,
            configured: true,
            source: "settings.json",
            description: "OpenAI-compatible API key",
            choices: [],
          },
          {
            key: "rf_llm_verify_ssl",
            category: "ai",
            label: "Verify LLM TLS Certificates",
            secret: false,
            value_type: "string",
            value: state.settingsDraft.rf_llm_verify_ssl,
            configured: true,
            source: "settings.json",
            description: "Verify TLS certificates for outbound LLM calls",
            choices: ["", "true", "false"],
          },
          {
            key: "db_backend",
            category: "database",
            label: "Database Backend",
            secret: false,
            value_type: "string",
            value: state.dbBackend,
            configured: true,
            source: "settings.json",
            description: "sqlite or postgres",
            choices: ["sqlite", "postgres"],
          },
          {
            key: "db_dsn",
            category: "database",
            label: "PostgreSQL DSN",
            secret: true,
            value_type: "string",
            value: state.dbDsn,
            configured: Boolean(state.dbDsn),
            source: state.dbDsn ? "settings.json" : "default",
            description: "PostgreSQL connection URI",
            choices: [],
          },
        ],
        active_profile: state.activeProfile,
        target_profile: state.activeProfile,
        profiles: state.profiles,
        settings_path: "~/.config/soclens/settings.json",
        encryption_summary: "AES-256-GCM-SIV | local_keyfile",
        migrated_from_legacy: false,
      };
    }

    let nextCallbackId = 1;
    const callbacks = new Map();

    window.__SOCLENS_CONTRACT_ERRORS__ = state.contractErrors;

    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };

    window.__TAURI_INTERNALS__ = {
      transformCallback(cb) {
        const id = nextCallbackId++;
        callbacks.set(id, cb);
        return id;
      },
      unregisterCallback(id) {
        callbacks.delete(id);
      },
      async invoke(cmd, args = {}) {
        if (cmd === "plugin:event|listen") return nextCallbackId++;
        if (cmd === "plugin:event|unlisten") return null;

        switch (cmd) {
          case "get_bootstrap_state":
            return buildBootstrap();
          case "get_ui_prefs":
            return { analyst_theme: state.themeId, nav_layout: state.navLayout };
          case "save_ui_prefs":
            assertContract("themeId" in args && "navLayout" in args, "save_ui_prefs missing themeId/navLayout");
            state.themeId = args.themeId;
            state.navLayout = args.navLayout;
            return null;
          case "get_chat_messages":
            return messagesByKey[args.scopeType + ":" + args.scopeId + ":" + args.subId] || [];
          case "get_live_chat_states":
            return [];
          case "list_active_runs":
            return [];
          case "list_personas":
            return state.personas;
          case "upsert_persona":
            assertContract("persona" in args, "upsert_persona missing persona wrapper");
            return args.persona;
          case "list_ai_models":
            return {
              default_provider: "openai",
              default_model: "gpt-4.1",
              provider_defaults: { openai: "gpt-4.1", anthropic: "claude-sonnet-4-20250514", ollama: "llama3.1:8b" },
              providers: [
                { provider: "openai", ok: true, models: ["gpt-4.1", "gpt-4o", "o3-mini"], base_url: "https://openai.example.com/v1" },
                { provider: "anthropic", ok: true, models: ["claude-sonnet-4-20250514"], base_url: "https://anthropic.example.com" },
                { provider: "ollama", ok: true, models: ["llama3.1:8b", "qwen2.5:14b"], base_url: "http://127.0.0.1:11434" },
                { provider: "gemini", ok: true, models: ["gemini-2.5-pro"], base_url: "" },
              ],
            };
          case "test_connector_health":
            return [
              { id: "recorded_future", label: "Recorded Future", status: "configured", ok: true, detail: "RF token ready" },
              { id: "splunk", label: "Splunk Core", status: "configured", ok: true, detail: "https://splunk.example.com:8089" },
              { id: "splunk_es", label: "Splunk ES", status: "configured", ok: true, detail: "ES notables ready" },
              { id: "sentinelone", label: "SentinelOne", status: "configured", ok: true, detail: "https://s1.example.com" },
              { id: "database", label: "Database", status: "healthy", ok: true, detail: state.dbBackend + " active pool" },
              { id: "ai", label: "LLM Provider", status: "configured", ok: true, detail: "openai/gpt-4.1" },
            ];
          case "get_structured_settings":
            return buildStructuredSettings();
          case "save_structured_settings":
            assertContract(
              typeof args.profile === "string" &&
              typeof args.updates === "object" &&
              Array.isArray(args.clearKeys),
              "save_structured_settings invalid args: " + JSON.stringify(Object.keys(args)),
            );
            Object.assign(state.settingsDraft, args.updates);
            if (args.updates.db_backend) state.dbBackend = args.updates.db_backend;
            if (args.updates.db_dsn !== undefined) state.dbDsn = args.updates.db_dsn;
            return buildBootstrap();
          case "save_settings":
            assertContract(
              "payload" in args && Object.keys(args).length === 1 && args.payload && typeof args.payload === "object",
              "save_settings MUST wrap args under { payload }, got keys: " + JSON.stringify(Object.keys(args)),
            );
            if (args.payload.policy) state.policy = args.payload.policy;
            if (args.payload.preferences) state.preferences = args.payload.preferences;
            if (args.payload.branding) state.branding = args.payload.branding;
            return buildBootstrap();
          case "test_database_connection":
            assertContract("postgresUrl" in args && "dbBackend" in args, "test_database_connection missing keys");
            return {
              ok: true,
              dialect: args.dbBackend || "sqlite",
              detail: args.dbBackend === "postgres"
                ? "PostgreSQL connection verified (migrations & LISTEN/NOTIFY ready)."
                : "Local-first SQLite backend ready.",
            };
          case "configure_database_backend":
            assertContract("postgresUrl" in args, "configure_database_backend missing postgresUrl");
            if (args.postgresUrl) {
              state.dbBackend = "postgres";
              state.dbDsn = args.postgresUrl;
              return "PostgreSQL verified & saved (restart SOCLens to switch active pool).";
            }
            state.dbBackend = "sqlite";
            state.dbDsn = "";
            return "Reverted to local-first SQLite backend.";
          case "get_alert_threads":
            return [
              { id: "default", alert_id: args.alertId, title: "Initial Triage", created_by: "system", created_at: NOW },
            ];
          case "list_knowledge":
            return args.statusFilter
              ? state.knowledge.filter((k) => k.status === args.statusFilter)
              : state.knowledge;
          case "list_audit_logs":
            return state.auditLogs;
          case "list_sigma_library":
            return [];
          case "set_kill_switch":
            state.killSwitch = Boolean(args.engaged);
            state.policy.kill_switch_engaged = state.killSwitch;
            return state.killSwitch;
          default:
            return null;
        }
      },
    };
  })();`;
}

async function run() {
  if (!CHROME_BIN || !fs.existsSync(CHROME_BIN)) {
    throw new Error(
      `Chromium binary not found (${CHROME_BIN || "unset"}). Set SOCLENS_CHROME_BIN to a valid Chromium executable.`,
    );
  }
  const distIndex = path.join(UI_DIR, "dist", "index.html");
  if (!fs.existsSync(distIndex)) {
    throw new Error(`Built UI not found at ${distIndex}. Run 'npm --prefix ui run build' first.`);
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "soclens-cdp-"));

  const viteBin = path.join(UI_DIR, "node_modules", "vite", "bin", "vite.js");
  const previewProc = spawn(
    process.execPath,
    [viteBin, "preview", "--host", "127.0.0.1", "--port", String(PREVIEW_PORT), "--strictPort"],
    { cwd: UI_DIR, stdio: ["ignore", "pipe", "pipe"] },
  );

  let chromeProc = null;
  let ws = null;

  try {
    await waitForHttp(`http://127.0.0.1:${PREVIEW_PORT}/`);

    chromeProc = spawn(
      CHROME_BIN,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        `--remote-debugging-port=${CDP_PORT}`,
        `--user-data-dir=${userDataDir}`,
        "--window-size=1440,900",
        "about:blank",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    await waitForHttp(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const targets = await httpGetJson(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("No CDP page target found");
    }

    ws = new MinimalWebSocketClient(pageTarget.webSocketDebuggerUrl);
    await ws.connect();

    const runtimeErrors = [];
    ws.onEvent((method, params) => {
      if (method === "Runtime.exceptionThrown") {
        const desc =
          params?.exceptionDetails?.exception?.description ||
          params?.exceptionDetails?.text ||
          "Uncaught exception";
        runtimeErrors.push(`pageerror: ${desc}`);
      } else if (method === "Runtime.consoleAPICalled" && params?.type === "error") {
        const txt = (params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
        runtimeErrors.push(`console.error: ${txt}`);
      } else if (method === "Log.entryAdded" && params?.entry?.level === "error") {
        const entryUrl = params.entry.url || "";
        const isFavicon404 =
          entryUrl.endsWith("/favicon.ico") &&
          String(params.entry.text || "").includes("404");
        if (!isFavicon404) {
          runtimeErrors.push(`log.error (${entryUrl}): ${params.entry.text}`);
        }
      }
    });

    await ws.send("Page.enable");
    await ws.send("Runtime.enable");
    await ws.send("Log.enable");
    await ws.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await ws.send("Page.addScriptToEvaluateOnNewDocument", {
      source: buildInitMockScript(),
    });
    await ws.send("Page.navigate", { url: `http://127.0.0.1:${PREVIEW_PORT}/` });

    const evalJs = async (expression) => {
      const res = await ws.send("Runtime.evaluate", {
        expression,
        awaitPromise: true,
        returnByValue: true,
      });
      if (res?.exceptionDetails) {
        throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
      }
      return res?.result?.value;
    };

    const waitForText = async (needle, timeoutMs = 8000) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const ok = await evalJs(
          `document.body && document.body.innerText.includes(${JSON.stringify(needle)})`,
        );
        if (ok) return;
        await sleep(100);
      }
      throw new Error(`Timed out waiting for text: ${needle}`);
    };

    const clickText = async (selector, textMatch) => {
      const box = await evalJs(`(() => {
        const els = Array.from(document.querySelectorAll(${JSON.stringify(selector)}));
        const target = els.find((el) => (el.textContent || "").includes(${JSON.stringify(textMatch)}));
        if (!target) return null;
        target.scrollIntoView({ block: "center", inline: "center" });
        const r = target.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      })()`);
      if (!box) throw new Error(`Could not find ${selector} containing "${textMatch}"`);
      await ws.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y });
      await ws.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 1 });
      await ws.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 1 });
    };

    const pressEscape = async () => {
      await ws.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await ws.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    };

    const capture = async (filename) => {
      await sleep(250);
      const { data } = await ws.send("Page.captureScreenshot", { format: "png" });
      const outPath = path.join(OUT_DIR, filename);
      fs.writeFileSync(outPath, Buffer.from(data, "base64"));
      console.log(`[screenshot] ${outPath}`);
      return outPath;
    };

    await waitForText("AI Threat Hunt");
    await waitForText("ES-NOTABLE-4821");

    const captured = [];
    // 1. AI Threat Hunt
    captured.push(await capture("02_ai_threat_hunt_dark.png"));

    // 2. Queue & Closeout with Inspector open
    await clickText("button", "Queue & Closeout");
    await waitForText("Encoded PowerShell Staging via WinWord");
    await clickText("tr", "Encoded PowerShell Staging via WinWord");
    await waitForText("Alert Details");
    captured.push(await capture("01_queue_closeout_dark.png"));

    // Close drawer via Escape before switching
    await pressEscape();
    await sleep(100);

    // 3. Knowledge Base
    await clickText("button", "Knowledge");
    await waitForText("SOC Institutional Knowledge");
    captured.push(await capture("03_knowledge_base_dark.png"));

    // 4. Admin Workbench (AI Policy & Tools)
    await clickText("button", "Admin");
    await waitForText("SOCLens Admin Workbench");
    await clickText('[role="tab"]', "4. AI Policy & Tools (DB)");
    await waitForText("Allowlisted Read-Only Agent Tools");
    captured.push(await capture("04_admin_workbench_dark.png"));

    // 4b. Admin Settings & DB Sync inside Admin window
    await clickText('[role="tab"]', "5. Admin Settings & DB Sync");
    await waitForText("Admin Settings & DB Sync");
    await waitForText("Default AI Provider");
    captured.push(await capture("04b_admin_settings_menu_dark.png"));

    // 5. User Settings (Health Strip + AI dropdowns)
    await clickText("button", "User Settings");
    await waitForText("Recorded Future API Token");
    await clickText("aside button", "AI & LLM");
    await waitForText("AI Provider, Model & Reasoning Defaults");
    // Exercise AI settings dropdowns + Refresh Models
    await clickText('button[role="combobox"]', "OpenAI / OpenAI-Compatible");
    await sleep(120);
    await waitForText("Anthropic Claude");
    await pressEscape();
    await sleep(100);
    await clickText("button", "Refresh Models");
    await waitForText("Discovered 3 model(s) for openai");
    captured.push(await capture("05_settings_policy_dark.png"));

    // 5b. User Settings Database & DSN (switch to postgres, Test DB Connection, Save & Apply DSN)
    await clickText("aside button", "Database");
    await waitForText("Database Engine & PostgreSQL DSN");
    // Open Radix Select for Database Backend and pick postgres
    await clickText('button[role="combobox"]', "sqlite");
    await sleep(150);
    await clickText('[role="option"]', "postgres");
    await waitForText("Dialect: postgres");
    await evalJs(`(() => {
      const input = document.querySelector('input[placeholder*="postgres://"]');
      if (!input) return;
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
      setter.call(input, "postgres://soclens:demo-pass@db.example.com:5432/soclens");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await clickText("button", "Test DB Connection");
    await waitForText("Connection Verified");
    await clickText("button", "Save & Apply DSN");
    await waitForText("PostgreSQL verified & saved");
    captured.push(await capture("05b_settings_dsn_dark.png"));

    // 6. Expanded Logs
    await clickText("button", "Expanded Logs");
    await waitForText("Log & Audit Event Stream");
    captured.push(await capture("06_forensic_logs_dark.png"));

    // 7. Retro Win98 on Queue & Closeout (with first row focused & Alert Details open)
    await clickText("button", "User Settings");
    await waitForText("Appearance & Theme");
    await clickText("aside button", "Appearance & Theme");
    await waitForText("Windows 98 Classic");
    await clickText("button", "Windows 98 Classic");
    await clickText("button", "Queue & Closeout");
    await waitForText("Unified Security Queue");
    await clickText("tbody tr", "Encoded PowerShell Staging via WinWord");
    await waitForText("Alert Details");
    captured.push(await capture("07_retro_win98.png"));
    await pressEscape();
    await sleep(100);

    // 8. Retro Pip-Boy on Knowledge Base
    await clickText("button", "User Settings");
    await clickText("aside button", "Appearance & Theme");
    await waitForText("Pip-Boy 3000");
    await clickText("button", "Pip-Boy 3000");
    await clickText("button", "Knowledge");
    await waitForText("SOC Institutional Knowledge");
    captured.push(await capture("08_retro_pipboy.png"));

    const contractErrors = await evalJs(`window.__SOCLENS_CONTRACT_ERRORS__ || []`);
    if (contractErrors.length > 0) {
      throw new Error(`IPC Contract errors during flow: ${contractErrors.join("; ")}`);
    }
    if (runtimeErrors.length > 0) {
      throw new Error(`Browser console/page errors during flow: ${runtimeErrors.join("; ")}`);
    }

    console.log(`[ok] Captured ${captured.length} screenshots with 0 console/page/contract errors.`);
  } finally {
    ws?.close();
    if (chromeProc && !chromeProc.killed) chromeProc.kill("SIGKILL");
    if (previewProc && !previewProc.killed) previewProc.kill("SIGKILL");
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
