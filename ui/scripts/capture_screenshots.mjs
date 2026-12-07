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
const DEVICE_SCALE = Number(process.env.SOCLENS_DEVICE_SCALE || 2);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let data = "";
        res.on("data", (chunk) => { data += chunk; });
        res.on("end", () => {
          try { resolve(JSON.parse(data)); }
          catch (err) { reject(new Error(`Invalid JSON from ${url}: ${err.message}`)); }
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
        sock.write(
          [
            `GET ${reqPath} HTTP/1.1`,
            `Host: ${host}:${port}`,
            "Upgrade: websocket",
            "Connection: Upgrade",
            `Sec-WebSocket-Key: ${key}`,
            "Sec-WebSocket-Version: 13",
            "",
            "",
          ].join("\r\n"),
        );
      });

      let upgraded = false;
      let handshakeBuf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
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
      });
      sock.on("error", (err) => { if (!upgraded) reject(err); });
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
    for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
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

      const payload = this.buffer.subarray(offset, offset + payloadLen);
      this.buffer = this.buffer.subarray(offset + payloadLen);

      if (opcode === 0x8) { this.close(); return; }
      if (opcode === 0x9) { this._sendFrame(0xa, payload); continue; }
      if (opcode === 0x0) {
        this.fragmentChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(this.fragmentChunks);
          this.fragmentChunks = [];
          this._handleMessage(full.toString("utf8"));
        }
      } else if (opcode === 0x1 || opcode === 0x2) {
        if (fin) this._handleMessage(payload.toString("utf8"));
        else this.fragmentChunks = [payload];
      }
    }
  }

  _handleMessage(raw) {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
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

  onEvent(fn) { this.eventHandlers.push(fn); }

  close() {
    try { this.socket?.end(); this.socket?.destroy(); } catch { /* ignore */ }
  }
}

function buildInitMockScript() {
  return `(() => {
    const minsAgo = (m) => new Date(Date.now() - m * 60 * 1000).toISOString();
    const mkAlert = (o) => ({ workspace_id: "ws_default", external_id: o.id, notes: [], unread: false, disposition: "undetermined", updated_at: o.occurred_at, ...o });
    const mkSet = (key, category, label, value, source, description, extra = {}) => ({
      key, category, label, secret: Boolean(extra.secret), value_type: "string",
      value, configured: extra.configured ?? Boolean(value), source, description,
      choices: extra.choices || [], db_controlled: extra.db_controlled, locked_for_analysts: extra.locked_for_analysts,
    });
    const mkAct = (id, label, default_status, default_disposition, extra = {}) => ({
      id, label, kind: extra.kind || "closeout", risk_level: extra.risk_level || "safe",
      default_status, default_disposition, requires_note: extra.requires_note ?? true,
      requires_confirmation: extra.requires_confirmation ?? false, confirmation_hint: extra.confirmation_hint || "",
    });

    const state = {
      killSwitch: false,
      themeId: "default",
      navLayout: "horizontal",
      uiZoom: 1,
      textScale: 1,
      queuePrefs: { inspectorWidthPct: 48, density: "comfortable" },
      dbBackend: "sqlite",
      dbDsn: "",
      activeProfile: "default",
      profiles: ["default", "prod-team"],
      contractErrors: [],
      settingsDraft: {
        rf_api_token: "********",
        splunk_base_url: "https://splunk.example.com:8089",
        splunk_token: "********",
        splunk_es_user: "alice",
        s1_base_url: "https://s1.example.com",
        s1_api_token: "********",
        crowdstrike_base_url: "https://falcon.example.com",
        servicenow_base_url: "https://itsm.example.com",
        jira_base_url: "https://jira.example.com",
        checkpoint_email_api_url: "https://harmony.example.com",
        rf_llm_provider: "openai",
        rf_llm_model: "gpt-4.1",
        rf_llm_reasoning_effort: "medium",
        rf_llm_base_url: "https://openai.example.com/v1",
        rf_llm_api_key: "********",
        rf_llm_verify_ssl: "true",
        secret_provider: "hashicorp_vault",
        vault_url: "https://vault.example.com:8200",
        vault_token: "********",
        vault_secret_map: "splunk_token=pam://secret/data/soclens#splunk, s1_token=pam://secret/data/soclens#s1, rf_token=pam://secret/data/soclens#rf",
        onepassword_url: "https://op-connect.example.com",
        akeyless_url: "https://akeyless.example.com",
        db_backend: "sqlite",
        db_dsn: "",
      },
      policy: {
        kill_switch_engaged: false,
        max_tool_steps: 15,
        learning_mode: "manual",
        env_tenant_fields: ["tenant", "customer_code", "fi"],
        auto_splunk_learning_enabled: true,
        auto_s1_learning_enabled: true,
        auto_rf_learning_enabled: true,
        auto_checkpoint_email_learning_enabled: true,
        auto_knowbe4_learning_enabled: false,
        auto_servicenow_learning_enabled: true,
        auto_xmatters_learning_enabled: false,
        auto_slack_learning_enabled: false,
        disabled_tools: ["slack_read_channel_history", "github_list_security_alerts"],
        max_identical_tool_calls: 2,
        max_same_tool_failures: 8,
      },
      preferences: {
        minimize_to_tray: true, quit_on_close: false, desktop_notifications: true,
        timezone: "UTC", manual_analyst_id: "alice",
        show_thinking: true, show_tools: true, show_matched_findings: true,
      },
      branding: {
        app_title: "SOCLens", subtitle: "Native Desktop", logo_text: "SL",
        accent_color: "#5865f2", banner_text: "", banner_tone: "info",
      },
      chatGroups: [
        { id: "grp_active", workspace_id: "ws_default", name: "Active Investigations", color: "#38bdf8", owner: "alice", is_shared: true, sort_order: 1, is_collapsed: false, created_at: minsAgo(240), updated_at: minsAgo(5) },
      ],
      channels: [
        { id: "ch_general_hunt", workspace_id: "ws_default", slug: "general-hunt", name: "C2 PowerShell Sweep", kind: "hunt_channel", is_shared: true, share_scope: "team", shared_with: [], group_id: "grp_active", sort_order: 1, is_pinned: true, owner: "alice", topic: "7-day IOC & lateral movement sweep for 203.0.113.42", unread_count: 0 },
        { id: "ch_lsass_eu", workspace_id: "ws_default", slug: "lsass-containment-eu", name: "LSASS Containment EU", kind: "incident_channel", is_shared: true, share_scope: "users", shared_with: ["alice", "bob"], group_id: "grp_active", sort_order: 2, owner: "alice", topic: "SentinelOne MiniDump triage on northwind-eu", unread_count: 2 },
        { id: "ch_phish_q4", workspace_id: "ws_default", slug: "phish-wire-q4", name: "Wire Transfer Phish Pivot", kind: "hunt_channel", is_shared: false, share_scope: "private", shared_with: [], group_id: "grp_active", sort_order: 3, owner: "alice", topic: "Vendor impersonation & Harmony quarantine audit", unread_count: 0 },
        { id: "ch_dm_hunter", workspace_id: "ws_default", slug: "dm-threat-hunter", name: "@threat-hunter", kind: "persona_dm", is_shared: false, share_scope: "private", shared_with: [], group_id: null, sort_order: 4, owner: "alice", persona_id: "persona_hunter", topic: "Direct hunt session with Tier-3 Threat Hunter", unread_count: 1 },
      ],
      discoveredTenants: [
        { tenant_id: "contoso-prod", tenant_field: "customer_code", source: "splunk_es", last_seen_at: minsAgo(4) },
        { tenant_id: "northwind-eu", tenant_field: "customer_code", source: "sentinel_one", last_seen_at: minsAgo(11) },
        { tenant_id: "fabrikam-fin", tenant_field: "tenant", source: "checkpoint_harmony_email", last_seen_at: minsAgo(23) },
        { tenant_id: "meridian-ops", tenant_field: "tenant", source: "crowdstrike", last_seen_at: minsAgo(40) },
      ],
      queueItems: [
        mkAlert({
          id: "ES-NOTABLE-4821", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
          fingerprint: "splunk_es:contoso-prod:ps-cradle-203", title: "Encoded PowerShell Staging via WinWord",
          severity: "high", status: "in_progress", assignee: "alice", tenant_id: "contoso-prod", unread: true, occurred_at: minsAgo(14),
          entities: ["ws-fin-042.contoso.example", "203.0.113.42", "j.miller@contoso.example"],
          summary: "winword.exe spawned powershell.exe -EncodedCommand contacting C2 staging host 203.0.113.42.",
          raw_json: { rule_name: "Endpoint - Encoded PowerShell Staging", host: "ws-fin-042.contoso.example", user: "j.miller@contoso.example", src_ip: "198.51.100.14", dest_ip: "203.0.113.42", customer_code: "contoso-prod", servicenow_ref: "SIR004108", jira_ref: "SEC-1429" },
          notes: [{ id: "es_note_1", title: "Escalation & Ticket Correlation", text: "Linked ServiceNow SIR004108 and Jira SEC-1429; containment confirmed on ws-fin-042.contoso.example.", author: "alice", created_at: minsAgo(8), source: "splunk_es", kind: "note" }],
          ai_triage: {
            status: "ready", verdict: "true_positive", confidence: 94,
            executive_summary: "Confirmed macro-triggered PowerShell cradle on ws-fin-042.contoso.example (j.miller@contoso.example) reaching malicious C2 203.0.113.42. Linked to ServiceNow SIR004108 and Jira SEC-1429; 0 lateral SMB sessions observed.",
            reasoning_steps: [
              { label: "Process Lineage", outcome: "fail", detail: "winword.exe spawned powershell.exe -nop -w hidden -enc on ws-fin-042.contoso.example" },
              { label: "OSINT & RF Intel", outcome: "fail", detail: "203.0.113.42 scored 88/99 (C2 staging across 4 passive feeds)" },
              { label: "7d Lateral Sweep", outcome: "pass", detail: "0 SMB/WinRM pivots from j.miller@contoso.example; linked to SIR004108" },
            ],
            recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
            draft_closeout_note: "Confirmed true positive encoded PowerShell download cradle on ws-fin-042.contoso.example (j.miller@contoso.example) contacting 203.0.113.42. Host containment tracked under ServiceNow SIR004108 and perimeter block under Jira SEC-1429.",
            matched_memory_ids: ["lrn_contoso_4"], similar_alert_ids: ["CS-FALCON-6208"], triaged_at: minsAgo(6),
          },
          evidence: {
            ui_card_type: "siem_notable",
            endpoint: { hostname: "ws-fin-042.contoso.example", os_name: "Windows 11 Enterprise", username: "j.miller@contoso.example", process_name: "powershell.exe", parent_process: "winword.exe", command_line: "powershell.exe -nop -w hidden -enc SQBFAFgA...", process_tree: ["explorer.exe", "winword.exe", "powershell.exe"] },
            network: { src_ip: "198.51.100.14", src_port: 54112, src_host: "ws-fin-042.contoso.example", dest_ip: "203.0.113.42", dest_port: 443, dest_host: "c2-stage2.example", protocol: "TCP", direction: "outbound", action: "allowed", bytes_out: 18420, event_count: 4, rule_name: "Endpoint - Encoded PowerShell Staging", mitre_techniques: ["T1059.001", "T1071.001"] },
            facts: [{ label: "ServiceNow", value: "SIR004108 (SecOps SIR)", group: "overview" }, { label: "Jira Issue", value: "SEC-1429 (Firewall Block)", group: "overview" }],
            observables: [
              { kind: "host", value: "ws-fin-042.contoso.example", role: "src_host", reputation: "suspicious", detail: "Finance workstation" },
              { kind: "ip", value: "203.0.113.42", role: "dest_ip", reputation: "malicious", detail: "RF Risk 88 · Active C2" },
              { kind: "email", value: "j.miller@contoso.example", role: "actor", reputation: "benign", detail: "Active AD user" },
            ],
          },
        }),
        mkAlert({
          id: "S1-THREAT-9014", source: "sentinel_one", source_label: "SentinelOne", source_category: "edr",
          fingerprint: "sentinel_one:northwind-eu:lsass-minidump", title: "Suspicious LSASS Memory Read via comsvcs.dll MiniDump",
          severity: "critical", status: "in_progress", disposition: "true_positive", assignee: "alice", tenant_id: "northwind-eu", unread: true, occurred_at: minsAgo(28),
          entities: ["srv-dc-01.northwind.example", "198.51.100.44"],
          summary: "rundll32.exe invoked comsvcs.dll MiniDump targeting lsass.exe PID 712 on srv-dc-01.northwind.example.",
          raw_json: { agent: "srv-dc-01.northwind.example", mitigation: "killed", customer_code: "northwind-eu" },
          ai_triage: {
            status: "ready", verdict: "true_positive", confidence: 97,
            executive_summary: "Active credential dumping attempt via comsvcs.dll MiniDump on domain controller srv-dc-01.northwind.example. SentinelOne killed rundll32.exe.",
            reasoning_steps: [{ label: "Command Line", outcome: "fail", detail: "rundll32.exe comsvcs.dll, MiniDump 712 full" }],
            recommended_disposition: "true_positive", recommended_status: "resolved", recommended_action_id: "resolve_tp", recommended_actions: ["resolve_tp"],
            draft_closeout_note: "Confirmed true positive LSASS credential dump on srv-dc-01.northwind.example. ActiveEDR killed rundll32.exe; host isolated.",
            matched_memory_ids: [], similar_alert_ids: [], triaged_at: minsAgo(20),
          },
          evidence: { ui_card_type: "endpoint_process", facts: [{ label: "MITRE", value: "T1003.001", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "CS-FALCON-6208", source: "crowdstrike", source_label: "CrowdStrike Falcon", source_category: "edr",
          fingerprint: "crowdstrike:contoso-prod:wmi-lateral", title: "Remote WMI Process Execution via wmiprvse.exe",
          severity: "high", status: "new", disposition: "true_positive", assignee: "bob", tenant_id: "contoso-prod", unread: true, occurred_at: minsAgo(46),
          entities: ["srv-app-07.contoso.example", "198.51.100.14", "203.0.113.42"],
          summary: "wmiprvse.exe spawned cmd.exe probing administrative shares from 198.51.100.14.",
          raw_json: { device_name: "srv-app-07.contoso.example", tactic: "Lateral Movement", customer_code: "contoso-prod" },
          ai_triage: {
            status: "ready", verdict: "true_positive", confidence: 91,
            executive_summary: "CrowdStrike Falcon flagged remote WMI execution from 198.51.100.14 targeting srv-app-07.contoso.example.",
            reasoning_steps: [{ label: "Source Correlation", outcome: "fail", detail: "Source 198.51.100.14 matches ES-NOTABLE-4821 workstation" }],
            recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
            draft_closeout_note: "Correlated CrowdStrike WMI lateral probe from 198.51.100.14 with ES-NOTABLE-4821; containment initiated.",
            matched_memory_ids: [], similar_alert_ids: ["ES-NOTABLE-4821"], triaged_at: minsAgo(40),
          },
          evidence: { ui_card_type: "endpoint_process", facts: [{ label: "MITRE", value: "T1047", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "RF-ALERT-5510", source: "recorded_future", source_label: "Recorded Future", source_category: "threat_intel",
          fingerprint: "recorded_future:contoso-prod:impersonation-domain", title: "Brand Impersonation Domain: login-contoso.example",
          severity: "high", status: "new", assignee: "", tenant_id: "contoso-prod", unread: true, occurred_at: minsAgo(64),
          entities: ["login-contoso.example", "203.0.113.88"],
          summary: "Recorded Future Brand Intelligence detected typosquatting SSO domain with active TLS certificate and MX record.",
          raw_json: { domain: "login-contoso.example", risk_score: 86, customer_code: "contoso-prod" },
          ai_triage: {
            status: "ready", verdict: "suspicious", confidence: 86,
            executive_summary: "Newly registered typosquat domain login-contoso.example (RF Risk 86/99) resolves to 203.0.113.88. 0 internal DNS hits.",
            reasoning_steps: [{ label: "RF Risk Score", outcome: "fail", detail: "Score 86/99 — Brand Impersonation + TLS Cert" }],
            recommended_disposition: "true_positive", recommended_status: "resolved", recommended_action_id: "resolve_confirmed", recommended_actions: ["resolve_confirmed"],
            draft_closeout_note: "Confirmed typosquat domain login-contoso.example (203.0.113.88). Submitted DNS sinkhole and registrar takedown.",
            matched_memory_ids: [], similar_alert_ids: [], triaged_at: minsAgo(55),
          },
          evidence: { ui_card_type: "threat_intel", facts: [{ label: "RF Risk", value: "86 / 99", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "SIR004108", source: "servicenow", source_label: "ServiceNow", source_category: "itsm",
          fingerprint: "servicenow:contoso-prod:sir-c2-egress", title: "SecOps SIR: C2 Staging Host Containment (ws-fin-042.contoso.example)",
          severity: "high", status: "in_progress", disposition: "true_positive", assignee: "alice", tenant_id: "contoso-prod", occurred_at: minsAgo(78),
          entities: ["ws-fin-042.contoso.example", "203.0.113.42"],
          summary: "ServiceNow SecOps incident linked to ES-NOTABLE-4821 tracking endpoint containment and token revocation.",
          raw_json: { number: "SIR004108", table: "sn_si_incident", priority: "2 - High", linked_notable: "ES-NOTABLE-4821" },
          ai_triage: {
            status: "ready", verdict: "true_positive", confidence: 92,
            executive_summary: "Active ServiceNow SecOps SIR004108 coordinating host isolation on ws-fin-042.contoso.example.",
            reasoning_steps: [{ label: "CMDB Lookup", outcome: "info", detail: "Matched cmdb_ci ws-fin-042.contoso.example" }],
            recommended_disposition: "true_positive", recommended_status: "resolved", recommended_action_id: "resolve_incident", recommended_actions: ["resolve_incident"],
            draft_closeout_note: "Containment and credential rotation confirmed for SIR004108.",
            matched_memory_ids: [], similar_alert_ids: ["ES-NOTABLE-4821"], triaged_at: minsAgo(70),
          },
          evidence: { ui_card_type: "generic_kv", facts: [{ label: "Table", value: "sn_si_incident", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "SEC-1429", source: "jira_cloud", source_label: "Jira Cloud", source_category: "itsm",
          fingerprint: "jira_cloud:fabrikam-fin:egress-block", title: "Perimeter Firewall Block Request for C2 Subnet 203.0.113.42/32",
          severity: "medium", status: "in_progress", disposition: "benign_positive", assignee: "bob", tenant_id: "fabrikam-fin", occurred_at: minsAgo(124),
          entities: ["203.0.113.42", "203.0.113.88"],
          summary: "Jira Cloud NetSec change ticket tracking emergency egress block for confirmed staging indicators.",
          raw_json: { key: "SEC-1429", project: "SEC", status: "In Progress" },
          ai_triage: {
            status: "ready", verdict: "benign_positive", confidence: 89,
            executive_summary: "Tracked NetSec remediation ticket SEC-1429 linked to C2 block list update.",
            reasoning_steps: [{ label: "JQL Scope", outcome: "pass", detail: "Bounded Jira Cloud query verified open NetSec workflow" }],
            recommended_disposition: "benign_positive", recommended_status: "done", recommended_action_id: "transition_done", recommended_actions: ["transition_done"],
            draft_closeout_note: "Perimeter egress block rule deployed and verified; transitioning SEC-1429 to Done.",
            matched_memory_ids: [], similar_alert_ids: [], triaged_at: minsAgo(110),
          },
          evidence: { ui_card_type: "generic_kv", facts: [{ label: "Project", value: "SEC (NetSec)", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "CP-EMAIL-3104", source: "checkpoint_harmony_email", source_label: "Check Point Harmony Email", source_category: "email_security",
          fingerprint: "checkpoint_harmony_email:fabrikam-fin:wire-q4", title: "[Phishing] Urgent Q4 Wire Transfer Instructions Update",
          severity: "high", status: "new", assignee: "", tenant_id: "fabrikam-fin", unread: true, occurred_at: minsAgo(142),
          entities: ["billing@vendor-notice.example", "ap-team@fabrikam.example", "wire-verify.example"],
          summary: "Spoofed vendor billing email failed SPF/DMARC with credential harvesting URL held in Harmony quarantine.",
          raw_json: { eventId: "CP-EMAIL-3104", state: "Quarantined", tenant: "fabrikam-fin" },
          ai_triage: {
            status: "ready", verdict: "true_positive", confidence: 96,
            executive_summary: "High-confidence BEC phish targeting ap-team@fabrikam.example. SPF/DMARC failed and wire-verify.example flagged 14/90.",
            reasoning_steps: [{ label: "SPF/DKIM/DMARC", outcome: "fail", detail: "SPF fail, DKIM none, DMARC fail (p=reject)" }],
            recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_malicious_keep_quarantined", recommended_actions: ["close_malicious_keep_quarantined"],
            draft_closeout_note: "Confirmed true positive BEC phish from billing@vendor-notice.example. Keeping quarantined in Harmony Email.",
            matched_memory_ids: [], similar_alert_ids: [], triaged_at: minsAgo(135),
          },
          evidence: { ui_card_type: "email_security", facts: [{ label: "Quarantine", value: "Held (0 clicks)", group: "overview" }], observables: [] },
        }),
        mkAlert({
          id: "ES-NOTABLE-4859", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
          fingerprint: "splunk_es:contoso-prod:vuln-scanner", title: "Scheduled Vulnerability Scanner Port Sweep (198.51.100.25)",
          severity: "low", status: "new", disposition: "false_positive", assignee: "alice", tenant_id: "contoso-prod", occurred_at: minsAgo(192),
          entities: ["vuln-scan-01.contoso.example", "198.51.100.25", "192.0.2.40"],
          summary: "Authorized internal vulnerability scanner executed scheduled TCP sweep matching approved contoso-prod baseline.",
          raw_json: { src_ip: "198.51.100.25", dest_ip: "192.0.2.40", customer_code: "contoso-prod" },
          ai_triage: {
            status: "ready", verdict: "false_positive", confidence: 98,
            executive_summary: "Matches approved SOC knowledge entry lrn_contoso_1 for authorized Tuesday 02:00Z scanner window.",
            reasoning_steps: [{ label: "Tenant SOC Memory", outcome: "pass", detail: "Matched approved scanner baseline lrn_contoso_1" }],
            recommended_disposition: "false_positive", recommended_status: "closed", recommended_action_id: "close_false_positive", recommended_actions: ["close_false_positive"],
            draft_closeout_note: "Verified authorized scanner 198.51.100.25 matching contoso-prod baseline (lrn_contoso_1); closing false positive.",
            matched_memory_ids: ["lrn_contoso_1"], similar_alert_ids: [], triaged_at: minsAgo(185),
          },
          evidence: { ui_card_type: "siem_notable", facts: [{ label: "Baseline", value: "lrn_contoso_1", group: "overview" }], observables: [] },
        }),
      ],
      personas: [
        { id: "persona_hunter", name: "Tier-3 Threat Hunter", handle: "threat-hunter", role_title: "Principal Threat Hunter", system_prompt: "Correlate Splunk ES, SentinelOne DV, CrowdStrike, and Recorded Future across 7d.", avatar_badge: "TH" },
        { id: "persona_ir", name: "Incident Commander", handle: "ir-lead", role_title: "IR Triage Lead", system_prompt: "Produce concise closeout summaries with host, user, IOC, and disposition.", avatar_badge: "IR" },
        { id: "persona_spl", name: "Detection Engineer", handle: "sigma-eng", role_title: "Sigma & SPL Engineer", system_prompt: "Compile validated read-only SPL, CIM tstats, and SentinelOne S1QL queries.", avatar_badge: "DE" },
      ],
      knowledge: [
        { id: "lrn_contoso_1", tenant_id: "contoso-prod", tenant_field: "customer_code", tenant_scope: "tenant", category: "false_positive", title: "Authorized Vulnerability Scanner Baseline (198.51.100.25)", lesson: "Host vuln-scan-01.contoso.example (198.51.100.25) executes authorized TCP port sweeps Tuesdays 02:00Z across contoso-prod subnets with zero established SMB sessions.", status: "approved", source: "splunk_es", tags: ["scanner", "baseline", "splunk_es"], created_at: minsAgo(260) },
        { id: "lrn_northwind_2", tenant_id: "northwind-eu", tenant_field: "customer_code", tenant_scope: "tenant", category: "triage_runbook", title: "Domain Controller LSASS Containment Policy", lesson: "Any unsigned handle open or comsvcs.dll MiniDump targeting lsass.exe on srv-dc-*.northwind.example requires immediate SentinelOne containment and ServiceNow SecOps SIR escalation.", status: "pending", source: "chat_learning", tags: ["lsass", "escalation", "sentinel_one"], created_at: minsAgo(25) },
        { id: "lrn_fabrikam_3", tenant_id: "fabrikam-fin", tenant_field: "tenant", tenant_scope: "tenant", category: "email_baseline", title: "External CPA Audit Encrypted PDF Allowlist", lesson: "Quarterly encrypted PDF packages from audit-partner@partner.example passing SPF/DKIM/DMARC alignment are expected for controller@fabrikam.example.", status: "pending", source: "checkpoint_harmony_email", tags: ["email", "restore-policy", "dmarc"], created_at: minsAgo(75) },
        { id: "lrn_contoso_4", tenant_id: "contoso-prod", tenant_field: "customer_code", tenant_scope: "tenant", category: "incident_pattern", title: "Macro-Spawned PowerShell C2 Staging Signature", lesson: "winword.exe spawning powershell.exe -EncodedCommand contacting external HTTPS hosts on ws-fin-*.contoso.example is high-confidence true positive; cross-check ServiceNow SIR and Jira NetSec block tickets.", status: "approved", source: "crowdstrike", tags: ["powershell", "macro", "T1059.001"], created_at: minsAgo(190) },
        { id: "lrn_northwind_5", tenant_id: "northwind-eu", tenant_field: "customer_code", tenant_scope: "tenant", category: "benign_tool", title: "Nightly Signed Backup Agent Snapshot Window", lesson: "Signed backup-agent.exe running under svc-backup@northwind.example between 01:00Z and 02:30Z performs expected VSS shadow copies on srv-app-*.northwind.example.", status: "approved", source: "sentinel_one", tags: ["backup", "vss", "baseline"], created_at: minsAgo(290) },
        { id: "lrn_meridian_6", tenant_id: "meridian-ops", tenant_field: "tenant", tenant_scope: "tenant", category: "benign_tool", title: "Signed IT Diagnostics Deployment Utility", lesson: "Signed meridian-netdiag.exe launched by it-ops@meridian.example during approved change windows generates expected local DNS lookups with no persistence.", status: "approved", source: "crowdstrike", tags: ["it-ops", "signed-binary", "baseline"], created_at: minsAgo(310) },
        { id: "lrn_global_7", tenant_id: "global", tenant_field: "tenant", tenant_scope: "global", category: "playbook", title: "16-Feed Passive OSINT & Egress Verification Playbook", lesson: "Correlate external indicators across the 16 passive OSINT feeds and Splunk CIM Network_Traffic datamodel before opening firewall block tasks.", status: "approved", source: "manual_ui", tags: ["osint", "c2", "global"], created_at: minsAgo(420) },
      ],
      sigmaLibrary: [
        { id: "9f3c1e72-4a2b-4d6e-9c12-71a04f290001", title: "Suspicious Encoded PowerShell Execution", level: "high", logsource: "windows/process_creation", mitre_tags: ["attack.execution", "attack.t1059.001"], source_path: "rules/windows/proc_creation_win_powershell_encoded.yml", yaml: "title: Suspicious Encoded PowerShell Execution\\nlevel: high\\n" },
        { id: "b2d44e10-81c9-4c88-a031-19044d2a0002", title: "LSASS Memory Dump via comsvcs.dll MiniDump", level: "critical", logsource: "windows/process_creation", mitre_tags: ["attack.credential_access", "attack.t1003.001"], source_path: "rules/windows/proc_creation_win_lsass_comsvcs.yml", yaml: "title: LSASS Memory Dump via comsvcs.dll MiniDump\\nlevel: critical\\n" },
        { id: "c7f19a84-213b-42de-b802-40129c9b0003", title: "Remote WMI Process Spawn via wmiprvse.exe", level: "high", logsource: "windows/process_creation", mitre_tags: ["attack.execution", "attack.t1047"], source_path: "rules/windows/proc_creation_win_wmi_lateral.yml", yaml: "title: Remote WMI Process Spawn via wmiprvse.exe\\nlevel: high\\n" },
      ],
      auditLogs: [
        { id: "aud_201", actor: "alice", action: "spl.guard.blocked", target: "run_hunt_4821", status: "blocked", detail: "Blocked mutating SPL '| delete' (read-only AST guard)", created_at: minsAgo(2) },
        { id: "aud_202", actor: "alice", action: "ai.tool.splunk_es_list_notables", target: "run_hunt_4821", status: "ok", detail: "Returned 2 Splunk ES notables for IOC 203.0.113.42 in tenant contoso-prod (84ms; StreamingSecretRedactor verified 0 credential leaks).", created_at: minsAgo(3) },
        { id: "aud_203", actor: "alice", action: "ai.tool.s1_dv_query", target: "run_hunt_4821", status: "ok", detail: "Executed read-only SentinelOne S1QL Deep Visibility query on ws-fin-042.contoso.example (118ms; 3 process events).", created_at: minsAgo(4) },
        { id: "aud_204", actor: "alice", action: "ai.chat.turn", target: "run_hunt_4821", status: "ok", detail: "Completed 7d multi-source hunt turn (openai/gpt-4.1, 4 read-only tools, tenant=contoso-prod, outbound redaction active).", created_at: minsAgo(5) },
        { id: "aud_205", actor: "alice", action: "sigma.compile.native", target: "rule_ps_cradle", status: "ok", detail: "Compiled Sigma YAML natively in Rust to Splunk SPL, CIM tstats, ES savedsearches.conf, and SentinelOne S1QL (6ms).", created_at: minsAgo(11) },
        { id: "aud_206", actor: "soclens_pam", action: "pam.hydrate.memory", target: "pam_vault_sync", status: "ok", detail: "Hydrated 6 pam:// secret references into zeroized process memory from https://vault.example.com:8200 (0 disk writes).", created_at: minsAgo(18) },
        { id: "aud_207", actor: "alice", action: "ui.queue.closeout", target: "run_close_4859", status: "ok", detail: "Closed false positive vulnerability scanner alert and synced disposition to Splunk ES.", created_at: minsAgo(34) },
        { id: "aud_208", actor: "soclens_sync", action: "http.sync.connectors", target: "splunk_es", status: "ok", detail: "Synced 8 alerts across Splunk ES, SentinelOne, CrowdStrike, Recorded Future, ServiceNow, and Jira Cloud.", created_at: minsAgo(45) },
        { id: "aud_209", actor: "system", action: "app.vault.unlock", target: "local_vault", status: "ok", detail: "Unlocked Argon2id/HKDF-SHA512/AES-256-GCM-SIV local vault via OS keyring.", created_at: minsAgo(62) },
      ],
    };

    const messagesByKey = {
      "channel:ch_general_hunt:default": [
        {
          id: "msg_user_1", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "user", author: "alice",
          content: "Sweep IOC \`203.0.113.42\` across the last 7 days for \`contoso-prod\`, correlate Splunk ES, SentinelOne, and Recorded Future, and check ServiceNow for linked SecOps tickets.",
          thinking_steps: [], tool_calls: [], matched_findings: [], created_at: minsAgo(7),
        },
        {
          id: "msg_ai_1", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "assistant", author: "Tier-3 Threat Hunter (openai/gpt-4.1)",
          content:
            "### 7-Day Multi-Source Correlation: \`203.0.113.42\` (\`contoso-prod\`)\\n\\nConfirmed macro-triggered PowerShell C2 staging on \`ws-fin-042.contoso.example\` with linked ServiceNow & Jira tracking:\\n\\n| Source | ID | Asset | Signal | Verdict |\\n| --- | --- | --- | --- | --- |\\n| **Splunk ES** | \`ES-4821\` | \`ws-fin-042.contoso.example\` | \`j.miller\` → \`203.0.113.42:443\` | **TP (94%)** |\\n| **CrowdStrike** | \`CS-6208\` | \`srv-app-07.contoso.example\` | \`wmiprvse.exe\` ← \`198.51.100.14\` | **TP (91%)** |\\n| **Recorded Future** | \`RF-5510\` | \`login-contoso.example\` | Risk **88/99** · C2 staging | **Malicious** |\\n| **ServiceNow** | \`SIR004108\` | \`cmdb_ci: ws-fin-042\` | Owner \`alice\` · Priority 2 | **In Progress** |\\n\\n\`\`\`spl\\nindex=edr customer_code=\\"contoso-prod\\" dest_ip=\\"203.0.113.42\\" | stats count by host, user, process_name\\n\`\`\`",
          thinking_steps: [
            "Enforced tenant isolation boundary for contoso-prod (excluded northwind-eu and fabrikam-fin memories)",
            "Correlated Splunk ES notables, SentinelOne Deep Visibility process trees, and Recorded Future IOC risk",
            "Checked ServiceNow SecOps SIR tickets and verified read-only SPL validation prior to query execution",
          ],
          tool_calls: [
            { tool_name: "splunk_es_list_notables", summary: "2 matching notables (contoso-prod)", status: "ok", duration_ms: 84 },
            { tool_name: "s1_dv_query", summary: "winword.exe -> powershell.exe -enc", status: "ok", duration_ms: 118 },
            { tool_name: "rf_lookup_ioc_or_cve", summary: "203.0.113.42 Risk Score 88/99", status: "ok", duration_ms: 96 },
            { tool_name: "snow_search_incidents", summary: "Linked SIR004108 (In Progress)", status: "ok", duration_ms: 67 },
          ],
          matched_findings: ["ES-NOTABLE-4821", "SIR004108", "tenant:contoso-prod -> Macro PowerShell staging baseline matched"],
          created_at: minsAgo(5),
        },
      ],
      "queue:ES-NOTABLE-4821:default": [
        {
          id: "qmsg_1", scope_type: "queue", scope_id: "ES-NOTABLE-4821", sub_id: "default", role: "assistant", author: "SOCLens AI",
          content: "Encoded PowerShell launched by winword.exe on ws-fin-042.contoso.example contacting 203.0.113.42. Recommend True Positive containment under SIR004108.",
          thinking_steps: ["Correlated process tree winword.exe -> powershell.exe"],
          tool_calls: [{ tool_name: "local_search_soc_knowledge", summary: "1 tenant rule matched", status: "ok", duration_ms: 19 }],
          matched_findings: ["ws-fin-042.contoso.example", "203.0.113.42", "SIR004108"],
          created_at: minsAgo(6),
        },
      ],
    };

    function assertContract(cond, msg) {
      if (!cond) { state.contractErrors.push(msg); throw new Error("IPC Contract Violation: " + msg); }
    }

    function buildProviders() {
      const stdSt = [{ value: "new", label: "New", is_closed: false }, { value: "in_progress", label: "In Progress", is_closed: false }, { value: "closed", label: "Closed", is_closed: true }];
      const stdDp = [{ value: "true_positive", label: "True Positive", tone: "danger" }, { value: "benign_positive", label: "Benign Positive", tone: "warn" }, { value: "false_positive", label: "False Positive", tone: "ok" }, { value: "undetermined", label: "Undetermined", tone: "neutral" }];
      const p = (id, display_name, short_badge, category, ui_card_type, accent_color, statuses, actions) => ({
        id, display_name, short_badge, category, ui_card_type, accent_color,
        builtin: true, configured: true, supports_polling: true, supports_writeback: true, statuses, dispositions: stdDp, actions,
      });
      return [
        p("splunk_es", "Splunk ES", "SPLUNK", "siem", "siem_notable", "emerald",
          [{ value: "new", label: "New (1)", is_closed: false }, { value: "in_progress", label: "In Progress (2)", is_closed: false }, { value: "resolved", label: "Resolved (4)", is_closed: true }, { value: "closed", label: "Closed (5)", is_closed: true }],
          [mkAct("close_true_positive", "Close as True Positive", "closed", "true_positive"), mkAct("close_false_positive", "Close as False Positive", "closed", "false_positive"), mkAct("close_benign_positive", "Close as Benign Positive", "closed", "benign_positive"), mkAct("mark_in_progress", "Mark In Progress", "in_progress", "undetermined", { kind: "triage", requires_note: false })]),
        p("sentinel_one", "SentinelOne", "S1", "edr", "endpoint_process", "purple",
          [{ value: "unresolved", label: "Unresolved", is_closed: false }, { value: "in_progress", label: "In Progress", is_closed: false }, { value: "resolved", label: "Resolved", is_closed: true }],
          [mkAct("resolve_tp", "Resolve True Positive", "resolved", "true_positive"), mkAct("resolve_fp", "Resolve False Positive", "resolved", "false_positive")]),
        p("crowdstrike", "CrowdStrike Falcon", "CS", "edr", "endpoint_process", "red", stdSt,
          [mkAct("close_true_positive", "Close as True Positive", "closed", "true_positive"), mkAct("close_false_positive", "Close as False Positive", "closed", "false_positive")]),
        p("recorded_future", "Recorded Future", "RF", "threat_intel", "threat_intel", "cyan",
          [{ value: "new", label: "New", is_closed: false }, { value: "in_progress", label: "Investigating", is_closed: false }, { value: "resolved", label: "Resolved", is_closed: true }],
          [mkAct("resolve_confirmed", "Resolve Confirmed Alert", "resolved", "true_positive"), mkAct("dismiss_no_action", "Dismiss (No Action)", "resolved", "false_positive")]),
        p("servicenow", "ServiceNow", "SNOW", "itsm", "generic_kv", "emerald",
          [{ value: "new", label: "New", is_closed: false }, { value: "in_progress", label: "In Progress", is_closed: false }, { value: "resolved", label: "Resolved", is_closed: true }],
          [mkAct("resolve_incident", "Resolve Incident", "resolved", "true_positive"), mkAct("close_false_positive", "Close as False Positive", "closed", "false_positive")]),
        p("jira_cloud", "Jira Cloud", "JIRA", "itsm", "generic_kv", "blue",
          [{ value: "new", label: "To Do", is_closed: false }, { value: "in_progress", label: "In Progress", is_closed: false }, { value: "done", label: "Done", is_closed: true }],
          [mkAct("transition_done", "Transition Issue to Done", "done", "true_positive"), mkAct("close_false_positive", "Close as False Positive", "done", "false_positive")]),
        p("checkpoint_harmony_email", "Check Point Harmony Email", "CP-EMAIL", "email_security", "email_security", "rose", stdSt,
          [mkAct("close_malicious_keep_quarantined", "Confirm Threat & Keep Quarantined", "closed", "true_positive"), mkAct("restore", "Restore to Mailbox (False Positive)", "closed", "false_positive", { risk_level: "destructive", requires_confirmation: true, confirmation_hint: "Releases quarantined email directly into recipient mailbox." })]),
      ];
    }

    function buildBootstrap() {
      const ws = { id: "ws_default", name: "Default SOC", slug: "default", backend: state.dbBackend, description: "SOCLens v4.0 Native Desktop" };
      return {
        workspaces: [ws], active_workspace: ws, channels: state.channels, chat_groups: state.chatGroups, queue_items: state.queueItems,
        identity: { analyst_id: state.preferences.manual_analyst_id || "alice", display_name: "alice", source: "os_auto" },
        policy: state.policy, preferences: state.preferences, branding: state.branding,
        settings: {
          splunk_base_url: state.settingsDraft.splunk_base_url, splunk_verify_ssl: true, splunk_ca_bundle: "",
          s1_base_url: state.settingsDraft.s1_base_url, s1_verify_ssl: true, rf_base_url: "https://rf.example.com",
          llm_provider: state.settingsDraft.rf_llm_provider || "openai", llm_base_url: state.settingsDraft.rf_llm_base_url, llm_model: state.settingsDraft.rf_llm_model || "gpt-4.1",
          copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "",
          pam_provider: state.settingsDraft.secret_provider || "hashicorp_vault", pam_url: state.settingsDraft.vault_url, pam_mount: "secret",
          custom_fields: { db_backend: state.dbBackend, splunk_es_user: state.settingsDraft.splunk_es_user },
        },
        active_runs: [],
        configured_secrets: ["splunk_token", "s1_api_token", "rf_api_token", "crowdstrike_client_secret", "servicenow_password", "jira_api_token", "checkpoint_email_client_secret", "vault_token", "rf_llm_api_key"],
        secret_sources: { splunk_token: "pam_ref", s1_api_token: "pam_ref", rf_api_token: "pam_ref", crowdstrike_client_secret: "pam_ref", servicenow_password: "pam_ref", jira_api_token: "keyring", checkpoint_email_client_secret: "keyring", vault_token: "keyring", rf_llm_api_key: "keyring" },
        db_controlled_count: 6, discovered_tenants: state.discoveredTenants,
      };
    }

    function buildStructuredSettings() {
      const d = state.settingsDraft;
      return {
        categories: [
          { id: "recorded_future", label: "Recorded Future API" }, { id: "splunk", label: "Splunk & Splunk ES" },
          { id: "sentinelone", label: "SentinelOne EDR" }, { id: "checkpoint_email", label: "Check Point Harmony Email" },
          { id: "knowbe4", label: "KnowBe4 PhishER / KMSAT" }, { id: "servicenow", label: "ServiceNow ITSM / SecOps SIR" },
          { id: "xmatters", label: "Everbridge xMatters" }, { id: "slack", label: "Slack (Outbound Web API)" },
          { id: "wazuh", label: "Wazuh SIEM / XDR" }, { id: "elastic_security", label: "Elastic Security" },
          { id: "jira_cloud", label: "Jira Cloud" }, { id: "crowdstrike", label: "CrowdStrike Falcon" },
          { id: "ms_defender_xdr", label: "Microsoft Defender XDR" }, { id: "ms_sentinel", label: "Microsoft Sentinel" },
          { id: "ai", label: "AI & LLM Settings" }, { id: "secret_manager", label: "Secret Manager (PAM / Vault)" },
          { id: "osint", label: "OSINT Enrichment APIs" }, { id: "database", label: "Database & Storage" },
        ],
        settings: [
          mkSet("rf_api_token", "recorded_future", "Recorded Future API Token", d.rf_api_token, "pam_ref", "Hydrated in memory via pam://secret/data/soclens#rf.", { secret: true }),
          mkSet("splunk_base_url", "splunk", "Splunk Management URL", d.splunk_base_url, "db_admin", "Splunk Core & Enterprise Security REST API endpoint.", { db_controlled: true, locked_for_analysts: true }),
          mkSet("splunk_token", "splunk", "Splunk Bearer Token", d.splunk_token, "pam_ref", "Auto-hydrated via pam://secret/data/soclens#splunk.", { secret: true }),
          mkSet("splunk_es_user", "splunk", "Splunk ES Default Owner", d.splunk_es_user, "local_vault", "Assigned owner when claiming Splunk ES notables."),
          mkSet("s1_base_url", "sentinelone", "SentinelOne Console URL", d.s1_base_url, "db_admin", "SentinelOne management & Deep Visibility console URL.", { db_controlled: true }),
          mkSet("s1_api_token", "sentinelone", "SentinelOne API Token", d.s1_api_token, "pam_ref", "Auto-hydrated via pam://secret/data/soclens#s1.", { secret: true }),
          mkSet("crowdstrike_base_url", "crowdstrike", "CrowdStrike Falcon API URL", d.crowdstrike_base_url, "db_admin", "CrowdStrike Falcon Alerts v2 endpoint.", { db_controlled: true }),
          mkSet("servicenow_base_url", "servicenow", "ServiceNow Instance URL", d.servicenow_base_url, "db_admin", "ServiceNow ITSM, CSM Case, RITM, and SecOps SIR URL.", { db_controlled: true }),
          mkSet("jira_base_url", "jira_cloud", "Jira Cloud Site URL", d.jira_base_url, "local_vault", "Jira Cloud REST API v3 URL for bounded JQL."),
          mkSet("checkpoint_email_api_url", "checkpoint_email", "Harmony Email SmartAPI URL", d.checkpoint_email_api_url, "local_vault", "Check Point Harmony Email API endpoint."),
          mkSet("secret_provider", "secret_manager", "Secret Store Provider", d.secret_provider, "db_admin", "Enterprise PAM / Vault backend (HashiCorp Vault, 1Password Connect, Bitwarden, Delinea, Akeyless).", { db_controlled: true, choices: ["none", "hashicorp_vault", "onepassword_connect", "bitwarden", "secret_server", "akeyless"] }),
          mkSet("vault_url", "secret_manager", "HashiCorp Vault URL", d.vault_url, "db_admin", "Origin-locked HashiCorp Vault / OpenBao HTTPS endpoint (TLS 1.2+ enforced).", { db_controlled: true, locked_for_analysts: true }),
          mkSet("vault_token", "secret_manager", "HashiCorp Vault Token", d.vault_token, "keyring", "Stored in OS Keyring; never serialized to plaintext config files.", { secret: true }),
          mkSet("vault_secret_map", "secret_manager", "PAM Reference Mapping (pam://)", d.vault_secret_map, "db_admin", "Zero-disk pam:// references auto-hydrated into zeroized process memory at startup.", { db_controlled: true }),
          mkSet("onepassword_url", "secret_manager", "1Password Connect URL", d.onepassword_url, "pam", "Optional secondary 1Password Connect server endpoint."),
          mkSet("akeyless_url", "secret_manager", "Akeyless Gateway URL", d.akeyless_url, "local_vault", "Akeyless API or Gateway HTTPS endpoint."),
          mkSet("rf_llm_provider", "ai", "Default AI Provider", d.rf_llm_provider, "local_vault", "Default LLM backend"),
          mkSet("rf_llm_model", "ai", "Default AI Model", d.rf_llm_model, "local_vault", "Default LLM model"),
          mkSet("rf_llm_reasoning_effort", "ai", "AI Reasoning Effort", d.rf_llm_reasoning_effort, "local_vault", "Reasoning effort level", { choices: ["", "low", "medium", "high"] }),
          mkSet("rf_llm_base_url", "ai", "LLM Base URL", d.rf_llm_base_url, "local_vault", "OpenAI-compatible gateway URL"),
          mkSet("rf_llm_api_key", "ai", "OpenAI API Key", d.rf_llm_api_key, "keyring", "OpenAI-compatible API key", { secret: true }),
          mkSet("rf_llm_verify_ssl", "ai", "Verify LLM TLS Certificates", d.rf_llm_verify_ssl, "local_vault", "Verify TLS certificates for outbound LLM calls", { choices: ["", "true", "false"] }),
          mkSet("db_backend", "database", "Database Backend", state.dbBackend, "local_vault", "Local-first sqlite or shared team postgres", { choices: ["sqlite", "postgres"] }),
          mkSet("db_dsn", "database", "PostgreSQL DSN", state.dbDsn, state.dbDsn ? "keyring" : "default", "PostgreSQL TLS connection URI (stored in OS keyring)", { secret: true, configured: Boolean(state.dbDsn) }),
        ],
        active_profile: state.activeProfile, target_profile: state.activeProfile, profiles: state.profiles,
        settings_path: "local-vault://default (0600)",
        encryption_summary: "OS Keyring + Argon2id / HKDF-SHA512 / AES-256-GCM-SIV",
        migrated_from_legacy: false, db_backend: state.dbBackend, db_controlled_count: 6, hydrated_secrets_count: 9,
      };
    }

    let nextCallbackId = 1;
    const callbacks = new Map();
    const eventListeners = new Map();
    window.__SOCLENS_CONTRACT_ERRORS__ = state.contractErrors;
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: (ev, id) => { eventListeners.get(ev)?.delete(id); } };
    window.__TAURI_INTERNALS__ = {
      callbacks,
      metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main", windowLabel: "main" } },
      convertFileSrc: (p) => p,
      transformCallback(cb, once = false) { const id = nextCallbackId++; callbacks.set(id, { cb, once }); return id; },
      unregisterCallback(id) { callbacks.delete(id); },
      runCallback(id, data) { const entry = callbacks.get(id); if (!entry) return; if (entry.once) callbacks.delete(id); entry.cb(data); },
      async invoke(cmd, args = {}) {
        if (cmd === "plugin:event|listen") {
          const ev = String(args.event || ""); const id = Number(args.handler || nextCallbackId++);
          if (!eventListeners.has(ev)) eventListeners.set(ev, new Set());
          eventListeners.get(ev).add(id); return id;
        }
        if (cmd === "plugin:event|unlisten") { eventListeners.get(String(args.event || ""))?.delete(Number(args.eventId || 0)); return null; }
        if (cmd === "plugin:event|emit") return null;

        switch (cmd) {
          case "get_bootstrap_state":
          case "rehydrate_settings":
            return buildBootstrap();
          case "get_ui_prefs":
            return { analyst_theme: state.themeId, nav_layout: state.navLayout, ui_zoom: state.uiZoom, text_scale: state.textScale, queue_prefs: state.queuePrefs };
          case "save_ui_prefs":
            assertContract("themeId" in args && "navLayout" in args, "save_ui_prefs missing themeId/navLayout");
            state.themeId = args.themeId; state.navLayout = args.navLayout;
            if (args.uiZoom !== undefined) state.uiZoom = args.uiZoom;
            if (args.textScale !== undefined) state.textScale = args.textScale;
            return null;
          case "save_queue_ui_prefs":
            state.queuePrefs = { ...state.queuePrefs, ...(args.prefs || {}) }; return state.queuePrefs;
          case "list_alert_providers": return buildProviders();
          case "list_queue_items": return state.queueItems;
          case "fetch_alert_notes": return state.queueItems.find((q) => q.id === args.alertId) || null;
          case "find_similar_alerts": {
            const target = state.queueItems.find((q) => q.id === args.alertId);
            return target ? state.queueItems.filter((q) => q.id === "CS-FALCON-6208" && q.id !== target.id) : [];
          }
          case "get_alert_threads":
            return [{ id: "default", alert_id: args.alertId, title: "Initial Triage", created_by: "alice", created_at: minsAgo(10) }];
          case "get_alert_event_url":
            return "https://splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review";
          case "get_chat_messages":
            return messagesByKey[args.scopeType + ":" + args.scopeId + ":" + args.subId] || [];
          case "get_live_chat_states": return [];
          case "list_active_runs": return [];
          case "list_chat_groups": return state.chatGroups;
          case "list_chat_skills": return [];
          case "list_available_tools": return [];
          case "get_chat_tool_config": return { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] };
          case "mark_channel_read": return state.channels.find((c) => c.id === args.channelId) || null;
          case "list_known_analysts": return ["alice", "bob", "claire"];
          case "list_personas": return state.personas;
          case "upsert_persona":
            assertContract("persona" in args, "upsert_persona missing persona wrapper"); return args.persona;
          case "list_ai_models":
            return {
              default_provider: "openai", default_model: "gpt-4.1",
              provider_defaults: { openai: "gpt-4.1", anthropic: "claude-sonnet-4-20250514", gemini: "gemini-2.5-pro", ollama: "qwen2.5:14b" },
              providers: [
                { provider: "openai", ok: true, models: ["gpt-4.1", "gpt-4o", "o3-mini"], base_url: "https://openai.example.com/v1" },
                { provider: "anthropic", ok: true, models: ["claude-sonnet-4-20250514"], base_url: "https://anthropic.example.com" },
                { provider: "gemini", ok: true, models: ["gemini-2.5-pro"], base_url: "https://gemini.example.com" },
                { provider: "ollama", ok: true, models: ["qwen2.5:14b", "llama3.1:8b"], base_url: "http://127.0.0.1:11434" },
              ],
            };
          case "test_connector_health":
            return [
              { id: "splunk_es", label: "Splunk ES", status: "healthy", ok: true, detail: "splunk.example.com:8089", configured: true, latency_ms: 42 },
              { id: "sentinel_one", label: "SentinelOne", status: "healthy", ok: true, detail: "s1.example.com", configured: true, latency_ms: 58 },
              { id: "crowdstrike", label: "CrowdStrike", status: "healthy", ok: true, detail: "falcon.example.com", configured: true, latency_ms: 51 },
              { id: "recorded_future", label: "Recorded Future", status: "healthy", ok: true, detail: "rf.example.com", configured: true, latency_ms: 74 },
              { id: "servicenow", label: "ServiceNow", status: "healthy", ok: true, detail: "itsm.example.com", configured: true, latency_ms: 49 },
              { id: "jira_cloud", label: "Jira Cloud", status: "healthy", ok: true, detail: "jira.example.com", configured: true, latency_ms: 63 },
              { id: "secret_manager", label: "HashiCorp Vault", status: "healthy", ok: true, detail: "vault.example.com:8200", configured: true, latency_ms: 29 },
              { id: "ai", label: "LLM Provider", status: "healthy", ok: true, detail: "openai/gpt-4.1", configured: true, latency_ms: 86 },
            ];
          case "get_structured_settings": return buildStructuredSettings();
          case "save_structured_settings":
            assertContract(typeof args.profile === "string" && typeof args.updates === "object" && Array.isArray(args.clearKeys), "save_structured_settings invalid args");
            Object.assign(state.settingsDraft, args.updates);
            if (args.updates.db_backend) state.dbBackend = args.updates.db_backend;
            if (args.updates.db_dsn !== undefined) state.dbDsn = args.updates.db_dsn;
            return buildBootstrap();
          case "save_settings":
            assertContract("payload" in args && Object.keys(args).length === 1 && args.payload && typeof args.payload === "object", "save_settings MUST wrap args under { payload }");
            if (args.payload.policy) state.policy = args.payload.policy;
            if (args.payload.preferences) state.preferences = args.payload.preferences;
            if (args.payload.branding) state.branding = args.payload.branding;
            return buildBootstrap();
          case "list_splunk_es_users":
            return [{ username: "alice", realname: "Alice Morgan (Tier-3)", email: "alice@soc.example", roles: ["ess_admin"] }];
          case "list_admin_controlled_settings": return [];
          case "sync_connectors_now": return 0;
          case "sync_connectors_detailed": return { total_synced: 0, tenants_discovered: state.discoveredTenants.length, sources: [] };
          case "test_database_connection": return { ok: true, dialect: args.dbBackend || "sqlite", detail: "Local-first SQLite backend ready." };
          case "configure_database_backend": return "Local-first SQLite backend active.";
          case "list_discovered_tenants": return state.discoveredTenants;
          case "list_knowledge":
            return args.statusFilter ? state.knowledge.filter((k) => k.status === args.statusFilter) : state.knowledge;
          case "list_audit_logs": return state.auditLogs;
          case "list_sigma_library": return state.sigmaLibrary;
          case "convert_sigma":
            return [{
              title: "Suspicious Encoded PowerShell Execution",
              rule_id: "9f3c1e72-4a2b-4d6e-9c12-71a04f290001",
              level: "high",
              status: "test",
              mitre_tags: ["attack.execution", "attack.t1059.001"],
              logsource_summary: "windows / process_creation",
              spl: 'index=main (Image="*\\\\powershell.exe" OR Image="*\\\\pwsh.exe") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *")\\n| table _time, host, user, Image, CommandLine',
              cim_tstats: '| tstats summariesonly=true count from datamodel=Endpoint.Processes where (Processes.process_name="powershell.exe" OR Processes.process_name="pwsh.exe") (Processes.process="* -enc *" OR Processes.process="* -EncodedCommand *") by Processes.dest, Processes.user, Processes.process_name',
              savedsearch_stanza: '[SOCLens - Suspicious Encoded PowerShell Execution]\\nsearch = index=main (Image="*\\\\powershell.exe" OR Image="*\\\\pwsh.exe") CommandLine="* -enc *"\\ncron_schedule = */15 * * * *\\naction.notable = 1\\naction.notable.param.security_domain = endpoint',
              s1ql: 'ObjectType = "Process" AND SrcProcName In Contains AnyCase ("powershell.exe", "pwsh.exe")\\nAND SrcProcCmdLine Contains AnyCase (" -enc ", " -EncodedCommand ")',
              warnings: [],
            }];
          case "dry_run_splunk_query":
            return { ok: true, read_only: true, reason: "SPL passed strict read-only AST guard." };
          case "set_kill_switch":
            state.killSwitch = Boolean(args.engaged); state.policy.kill_switch_engaged = state.killSwitch; return state.killSwitch;
          default:
            state.contractErrors.push("Unhandled IPC command: " + cmd); return null;
        }
      },
    };
  })();`;
}

async function run() {
  if (!CHROME_BIN || !fs.existsSync(CHROME_BIN)) {
    throw new Error(`Chromium binary not found (${CHROME_BIN || "unset"}). Set SOCLENS_CHROME_BIN.`);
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
        "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
        `--remote-debugging-port=${CDP_PORT}`, `--user-data-dir=${userDataDir}`, "--window-size=1440,900", "about:blank",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    await waitForHttp(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const targets = await httpGetJson(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) throw new Error("No CDP page target found");

    ws = new MinimalWebSocketClient(pageTarget.webSocketDebuggerUrl);
    await ws.connect();

    const runtimeErrors = [];
    ws.onEvent((method, params) => {
      if (method === "Runtime.exceptionThrown") {
        runtimeErrors.push(`pageerror: ${params?.exceptionDetails?.exception?.description || params?.exceptionDetails?.text || "Uncaught exception"}`);
      } else if (method === "Runtime.consoleAPICalled" && params?.type === "error") {
        runtimeErrors.push(`console.error: ${(params.args || []).map((a) => a.value ?? a.description ?? "").join(" ")}`);
      } else if (method === "Log.entryAdded" && params?.entry?.level === "error") {
        const entryUrl = params.entry.url || "";
        if (!(entryUrl.endsWith("/favicon.ico") && String(params.entry.text || "").includes("404"))) {
          runtimeErrors.push(`log.error (${entryUrl}): ${params.entry.text}`);
        }
      }
    });

    await ws.send("Page.enable");
    await ws.send("Runtime.enable");
    await ws.send("Log.enable");
    await ws.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: DEVICE_SCALE, mobile: false });
    await ws.send("Page.addScriptToEvaluateOnNewDocument", { source: buildInitMockScript() });
    await ws.send("Page.navigate", { url: `http://127.0.0.1:${PREVIEW_PORT}/` });

    const evalJs = async (expression) => {
      const res = await ws.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (res?.exceptionDetails) throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
      return res?.result?.value;
    };

    const waitForText = async (needle, timeoutMs = 8000) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (await evalJs(`document.body && document.body.innerText.includes(${JSON.stringify(needle)})`)) return;
        await sleep(100);
      }
      throw new Error(`Timed out waiting for text: ${needle}`);
    };

    const clickText = async (selector, textMatch) => {
      const box = await evalJs(`(() => {
        const target = Array.from(document.querySelectorAll(${JSON.stringify(selector)}))
          .find((el) => (el.textContent || "").includes(${JSON.stringify(textMatch)}));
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

    const clickNav = (label) => clickText('header nav[aria-label="Primary Views"] button', label);
    const dismissStatusBanner = async () => {
      await evalJs(`(() => { const b = Array.from(document.querySelectorAll("button")).find((x) => (x.textContent || "").trim() === "Dismiss"); if (b) b.click(); })()`);
      await sleep(80);
    };
    const pressEscape = async () => {
      await ws.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await ws.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    };
    const capture = async (filename) => {
      await evalJs(`if (document.activeElement instanceof HTMLElement) document.activeElement.blur();`);
      await sleep(280);
      const { data } = await ws.send("Page.captureScreenshot", { format: "png" });
      const outPath = path.join(OUT_DIR, filename);
      fs.writeFileSync(outPath, Buffer.from(data, "base64"));
      console.log(`[screenshot] ${outPath} (${(fs.statSync(outPath).size / 1024).toFixed(1)} KB)`);
      return outPath;
    };
    const selectTheme = async (themeLabel) => {
      await clickNav("User Settings");
      await waitForText("Appearance & Theme");
      await clickText("aside button", "Appearance & Theme");
      await waitForText(themeLabel);
      await clickText("main button", themeLabel);
      await sleep(200);
    };

    await waitForText("AI Threat Hunt");
    await waitForText("ES-4821");

    const captured = [];

    // 1. 02_ai_threat_hunt_dark.png — AI Threat Hunt (Alt+1)
    await clickText("details summary", "Reasoning (3)");
    await waitForText("splunk_es_list_notables");
    captured.push(await capture("02_ai_threat_hunt_dark.png"));

    // 2. 01_queue_closeout_dark.png — Unified Security Queue & Closeout (Alt+2) with Inspector open
    await clickNav("Queue & Closeout");
    await waitForText("Encoded PowerShell Staging via WinWord");
    await clickText("tbody tr", "Encoded PowerShell Staging via WinWord");
    await waitForText("Approve & Close in Splunk ES");
    captured.push(await capture("01_queue_closeout_dark.png"));
    await pressEscape();
    await sleep(120);

    // 3. 03_knowledge_base_dark.png — Per-Tenant SOC Institutional Knowledge Base (Alt+6)
    await clickNav("Knowledge");
    await waitForText("SOC Institutional Knowledge");
    await waitForText("Authorized Vulnerability Scanner Baseline");
    captured.push(await capture("03_knowledge_base_dark.png"));

    // 4. 04_sigma_studio_dark.png — Native Rust Sigma Studio (Admin -> 2. Detections & Sigma)
    await clickNav("Admin");
    await waitForText("SOCLens Admin Workbench");
    await clickText("button", "Convert Sigma");
    await waitForText("Splunk ES savedsearches.conf");
    await waitForText("SentinelOne S1QL");
    await dismissStatusBanner();
    captured.push(await capture("04_sigma_studio_dark.png"));

    // 5. 05_admin_workbench_dark.png — Admin Workbench (Admin -> 4. AI Policy & Tools (DB))
    await clickText('[role="tab"]', "4. AI Policy & Tools (DB)");
    await waitForText("Allowlisted Read-Only Agent Tools");
    await waitForText("AI Kill Switch Engaged");
    captured.push(await capture("05_admin_workbench_dark.png"));

    // 6. 06_settings_connectors_pam_dark.png — User Settings (Alt+3) Connector Health Strip + PAM (pam://)
    await clickNav("User Settings");
    await waitForText("STORE ENCRYPTED");
    await clickText("aside button", "Secret Manager (PAM / Vault)");
    await waitForText("PAM Reference Mapping (pam://)");
    await dismissStatusBanner();
    captured.push(await capture("06_settings_connectors_pam_dark.png"));

    // 7. 07_forensic_logs_dark.png — Expanded Forensic Logs (Alt+5) with OCSF v1.3.0 mapping
    await clickNav("Expanded Logs");
    await waitForText("Log & Audit Event Stream");
    await clickText('[role="tab"]', "2. Detail & Payload");
    await waitForText("OCSF v1.3.0 Canonical Mapping");
    captured.push(await capture("07_forensic_logs_dark.png"));

    // 8. 08_theme_light_modern.png — GitHub Light on Unified Queue & Closeout
    await selectTheme("GitHub Light");
    await clickNav("Queue & Closeout");
    await waitForText("Unified Security Queue");
    await dismissStatusBanner();
    captured.push(await capture("08_theme_light_modern.png"));

    // 9. 09_retro_win98.png — Windows 98 Classic on Unified Queue & Closeout with Inspector open
    await selectTheme("Windows 98 Classic");
    await clickNav("Queue & Closeout");
    await waitForText("Unified Security Queue");
    await clickText("tbody tr", "Encoded PowerShell Staging via WinWord");
    await waitForText("Approve & Close in Splunk ES");
    await dismissStatusBanner();
    captured.push(await capture("09_retro_win98.png"));
    await pressEscape();
    await sleep(120);

    // 10. 10_retro_pipboy.png — Pip-Boy 3000 on Knowledge Base
    await selectTheme("Pip-Boy 3000");
    await clickNav("Knowledge");
    await waitForText("SOC Institutional Knowledge");
    await dismissStatusBanner();
    captured.push(await capture("10_retro_pipboy.png"));

    const contractErrors = await evalJs(`window.__SOCLENS_CONTRACT_ERRORS__ || []`);
    if (contractErrors.length > 0) throw new Error(`IPC Contract errors: ${contractErrors.join("; ")}`);
    if (runtimeErrors.length > 0) throw new Error(`Browser console/page errors: ${runtimeErrors.join("; ")}`);

    console.log(`[ok] Captured ${captured.length} screenshots with 0 console/page/contract errors.`);
  } finally {
    ws?.close();
    if (chromeProc && !chromeProc.killed) chromeProc.kill("SIGKILL");
    if (previewProc && !previewProc.killed) previewProc.kill("SIGKILL");
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

run().catch((err) => { console.error(err); process.exit(1); });
