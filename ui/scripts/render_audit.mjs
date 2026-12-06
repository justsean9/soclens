#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import WebSocket from "ws";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_DIR = path.resolve(__dirname, "..");

function resolveChromiumBin() {
  const fromEnv =
    process.env.SOCLENS_CHROMIUM_BIN ||
    process.env.SOCLENS_CHROME_BIN ||
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (fromEnv) return fromEnv;

  const pwCache = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(pwCache)) {
    const entries = fs
      .readdirSync(pwCache)
      .filter((d) => d.startsWith("chromium_headless_shell-") || d.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const dir of entries) {
      for (const rel of [
        "chrome-headless-shell-linux64/chrome-headless-shell",
        "chrome-linux/headless_shell",
        "chrome-linux64/chrome",
        "chrome-linux/chrome",
      ]) {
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

const CHROMIUM_BIN = resolveChromiumBin();

function parseArgs(argv) {
  let outDir =
    process.env.SOCLENS_OUTPUT_DIR ||
    path.join(os.tmpdir(), "soclens_render_audit");
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--out-dir" && argv[i + 1]) {
      outDir = argv[i + 1];
      i += 1;
    } else if (argv[i].startsWith("--out-dir=")) {
      outDir = argv[i].slice("--out-dir=".length);
    }
  }
  return { outDir: path.resolve(outDir) };
}

function isPortAvailable(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.once("listening", () => {
      srv.close(() => resolve(true));
    });
    srv.listen(port, "127.0.0.1");
  });
}

async function pickPort(preferred = 4173) {
  if (await isPortAvailable(preferred)) return preferred;
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 4174;
      srv.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let body = "";
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(body));
          } catch (err) {
            reject(err);
          }
        });
      })
      .on("error", reject);
  });
}

async function waitForHttpReady(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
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
      await sleep(150);
    }
  }
  throw new Error(`Timed out waiting for preview server at ${url}`);
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.once("open", resolve);
      this.ws.once("error", reject);
    });
    this.ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        res.exceptionDetails.exception?.description ||
          res.exceptionDetails.text ||
          "Runtime.evaluate exception",
      );
    }
    return res.result?.value;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

function buildMockTauriScript() {
  return `(() => {
    const NOW = "2026-12-05T14:30:00.000Z";
    const callbacks = new Map();
    const listeners = new Map();
    let cbSeq = 1;

    const groups = [
      {
        id: "grp_ransomware",
        workspace_id: "ws_default",
        name: "Ransomware & Lateral",
        color: "#38bdf8",
        owner: "bob",
        is_shared: true,
        sort_order: 0,
        is_collapsed: false,
        created_at: NOW,
        updated_at: NOW,
      },
      {
        id: "grp_osint",
        workspace_id: "ws_default",
        name: "OSINT & IOC Sweeps",
        color: "#a855f7",
        owner: "bob",
        is_shared: false,
        sort_order: 1,
        is_collapsed: false,
        created_at: NOW,
        updated_at: NOW,
      },
    ];

    const channels = [
      {
        id: "ch_general",
        workspace_id: "ws_default",
        slug: "general-hunt",
        name: "general-hunt",
        kind: "hunt_channel",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        group_id: null,
        sort_order: 0,
        auto_named: false,
        title_locked: true,
        owner: "system",
        topic: "Team-wide threat hunting",
        unread_count: 0,
      },
      {
        id: "ch_ps_staging",
        workspace_id: "ws_default",
        slug: "powershell-staging",
        name: "IOC Sweep: 203.0.113.88",
        kind: "hunt_channel",
        is_shared: false,
        share_scope: "users",
        shared_with: ["alice", "charlie"],
        group_id: "grp_ransomware",
        sort_order: 1,
        auto_named: true,
        title_locked: false,
        owner: "bob",
        topic: "Encoded PowerShell & C2 beacon",
        unread_count: 0,
      },
      {
        id: "ch_lsass",
        workspace_id: "ws_default",
        slug: "lsass-dump-audit",
        name: "LSASS Dump Audit",
        kind: "hunt_channel",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        group_id: "grp_ransomware",
        sort_order: 2,
        auto_named: false,
        title_locked: true,
        owner: "alice",
        topic: "Domain controller credential access",
        unread_count: 0,
      },
      {
        id: "ch_dns_c2",
        workspace_id: "ws_default",
        slug: "dns-tunneling-check",
        name: "DNS Check: brand-check.example",
        kind: "hunt_channel",
        is_shared: false,
        share_scope: "private",
        shared_with: [],
        group_id: "grp_osint",
        sort_order: 3,
        auto_named: true,
        title_locked: false,
        owner: "bob",
        topic: "7-day passive DNS correlation",
        unread_count: 0,
      },
      {
        id: "ch_kerberoast",
        workspace_id: "ws_default",
        slug: "kerberoast-triage",
        name: "Kerberoasting Triage",
        kind: "hunt_channel",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        group_id: "grp_osint",
        sort_order: 4,
        auto_named: false,
        title_locked: true,
        owner: "bob",
        topic: "SPN ticket spikes on contoso.example",
        unread_count: 0,
      },
      {
        id: "ch_persona_dm",
        workspace_id: "ws_default",
        slug: "threat-hunter-dm",
        name: "threat-hunter",
        kind: "persona_dm",
        is_shared: false,
        share_scope: "private",
        shared_with: [],
        group_id: null,
        sort_order: 5,
        auto_named: false,
        title_locked: true,
        owner: "bob",
        topic: "Tier-3 Threat Hunter DM",
        unread_count: 0,
      },
      {
        id: "ch_sigma_lab",
        workspace_id: "ws_default",
        slug: "sigma-conversions",
        name: "Sigma: WMI Lateral Exec",
        kind: "hunt_channel",
        is_shared: false,
        share_scope: "users",
        shared_with: ["dana"],
        group_id: null,
        sort_order: 6,
        auto_named: true,
        title_locked: false,
        owner: "bob",
        topic: "SPL & S1QL rule validation",
        unread_count: 0,
      },
    ];

    const toolConfigs = {
      "channel:ch_ps_staging:default": {
        tools_enabled: true,
        mode: "custom",
        enabled_tools: [
          "local_lookup_ioc_sightings",
          "local_search_soc_knowledge",
          "osint_lookup_ioc",
          "splunk_search",
          "s1_dv_query",
        ],
        disabled_tools: [],
      },
    };

    function makeMsgs(scopeId, summaryTitle, ioc) {
      return [
        {
          id: "m_" + scopeId + "_1",
          scope_type: "channel",
          scope_id: scopeId,
          sub_id: "default",
          role: "user",
          author: "bob",
          content: "Sweep " + ioc + " across Splunk and SentinelOne for the last 7 days.",
          thinking_steps: [],
          tool_calls: [],
          matched_findings: [],
          created_at: NOW,
        },
        {
          id: "m_" + scopeId + "_2",
          scope_type: "channel",
          scope_id: scopeId,
          sub_id: "default",
          role: "assistant",
          author: "SOCLens AI",
          content:
            "### " +
            summaryTitle +
            "\\n- **Primary IOC:** \`" +
            ioc +
            "\` observed across 2 endpoints in \`contoso-prod\`.\\n- Correlated process tree shows \`winword.exe\` -> \`powershell.exe -enc ...\`.\\n\\n\`\`\`spl\\nindex=endpoint dest_ip=\\"" +
            ioc +
            "\\" | stats count by host, user, process_name | sort -count\\n\`\`\`",
          thinking_steps: [
            "Checked tenant-isolated SOC knowledge for " + ioc,
            "Queried Splunk read-only index=endpoint over -7d",
          ],
          tool_calls: [
            { tool_name: "osint_lookup_ioc", summary: "3 feeds flagged", status: "ok", duration_ms: 84 },
            { tool_name: "splunk_search", summary: "14 matching events", status: "ok", duration_ms: 142 },
          ],
          matched_findings: ["ES-NOTABLE-4821", "S1-THREAT-9012"],
          created_at: NOW,
        },
      ];
    }

    const messagesByKey = {
      "channel:ch_general:default": makeMsgs("ch_general", "7d IOC Sweep Summary", "203.0.113.88"),
      "channel:ch_ps_staging:default": makeMsgs("ch_ps_staging", "PowerShell C2 Beacon", "198.51.100.44"),
      "channel:ch_lsass:default": makeMsgs("ch_lsass", "LSASS Handle Audit", "192.0.2.55"),
      "channel:ch_dns_c2:default": makeMsgs("ch_dns_c2", "Passive DNS Correlation", "brand-check.example"),
      "channel:ch_kerberoast:default": makeMsgs("ch_kerberoast", "SPN Ticket Spike", "srv-dc-01.contoso.example"),
      "channel:ch_persona_dm:default": makeMsgs("ch_persona_dm", "Hunter Pivot Brief", "203.0.113.19"),
      "channel:ch_sigma_lab:default": makeMsgs("ch_sigma_lab", "WMI Lateral Detection", "198.51.100.77"),
    };

    const queueItems = [
      {
        id: "alert_demo_1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-4821",
        title: "Encoded PowerShell Staging",
        severity: "high",
        status: "new",
        disposition: "undetermined",
        assignee: "bob",
        tenant_id: "contoso-prod",
        entities: ["win-wks-042.contoso.example", "203.0.113.88"],
        summary: "winword.exe spawned powershell.exe with base64 payload",
        raw_json: { host: "win-wks-042.contoso.example", src_ip: "203.0.113.88" },
        occurred_at: NOW,
        updated_at: NOW,
        unread: true,
      },
      {
        id: "alert_demo_2",
        workspace_id: "ws_default",
        source: "sentinel_one",
        external_id: "S1-THREAT-9012",
        title: "Suspicious LSASS Access",
        severity: "critical",
        status: "in_progress",
        disposition: "true_positive",
        assignee: "alice",
        tenant_id: "fabrikam-eu",
        entities: ["srv-dc-01.fabrikam.example"],
        summary: "Attempted handle open on lsass.exe",
        raw_json: { host: "srv-dc-01.fabrikam.example" },
        occurred_at: NOW,
        updated_at: NOW,
        unread: false,
      },
    ];

    const knowledge = [
      {
        id: "lrn_1",
        tenant_id: "contoso-prod",
        tenant_field: "tenant",
        tenant_scope: "tenant",
        category: "benign_tool",
        title: "Authorized Scanner",
        lesson: "Nightly vulnerability scan from 198.51.100.10 at 02:00Z.",
        status: "approved",
        source: "manual_ui",
        tags: ["scanner"],
        created_at: NOW,
      },
      {
        id: "lrn_2",
        tenant_id: "fabrikam-eu",
        tenant_field: "tenant",
        tenant_scope: "tenant",
        category: "triage_runbook",
        title: "DC LSASS Escalation",
        lesson: "Escalate LSASS access on srv-dc-* immediately.",
        status: "pending",
        source: "chat_learning",
        tags: ["lsass"],
        created_at: NOW,
      },
      {
        id: "lrn_3",
        tenant_id: "global",
        tenant_field: "tenant",
        tenant_scope: "global",
        category: "environment_fact",
        title: "RFC 5737 Test Ranges",
        lesson: "203.0.113.0/24 and 198.51.100.0/24 are documentation ranges.",
        status: "approved",
        source: "manual_ui",
        tags: ["baseline"],
        created_at: NOW,
      },
    ];

    function buildBootstrap() {
      return {
        workspaces: [
          { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" },
        ],
        active_workspace: {
          id: "ws_default",
          name: "Default SOC",
          slug: "default",
          backend: "sqlite",
          description: "",
        },
        channels: channels.map((c) => ({
          ...c,
          tool_config: toolConfigs["channel:" + c.id + ":default"],
        })),
        chat_groups: groups,
        queue_items: queueItems,
        identity: { analyst_id: "bob", display_name: "bob", source: "os_auto" },
        policy: {
          kill_switch_engaged: false,
          max_tool_steps: 10,
          learning_mode: "manual",
          env_tenant_fields: ["tenant"],
          auto_splunk_learning_enabled: false,
          auto_s1_learning_enabled: false,
          auto_rf_learning_enabled: false,
          disabled_tools: [],
        },
        preferences: {
          minimize_to_tray: true,
          quit_on_close: false,
          desktop_notifications: true,
          timezone: "UTC",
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
        settings: {
          splunk_base_url: "https://splunk.example.com:8089",
          splunk_verify_ssl: true,
          splunk_ca_bundle: "",
          s1_base_url: "https://s1.example.com",
          s1_verify_ssl: true,
          rf_base_url: "https://rf.example.com",
          llm_provider: "openai",
          llm_base_url: "https://openai.example.com/v1",
          llm_model: "gpt-4.1",
          copilot_transport: "graph",
          copilot_tenant_id: "",
          copilot_client_id: "",
          pam_provider: "none",
          pam_url: "",
          pam_mount: "secret",
          custom_fields: {},
        },
        active_runs: [],
      };
    }

    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: (evtName, id) => {
        const list = listeners.get(evtName) || [];
        listeners.set(evtName, list.filter((x) => x.id !== id));
      },
    };

    window.__TAURI_INTERNALS__ = {
      transformCallback: (fn) => {
        const id = cbSeq++;
        callbacks.set(id, fn);
        return id;
      },
      unregisterCallback: (id) => {
        callbacks.delete(id);
      },
      invoke: async (cmd, args = {}) => {
        if (cmd === "plugin:event|listen") {
          const id = args.handler || cbSeq++;
          const list = listeners.get(args.event) || [];
          list.push({ id });
          listeners.set(args.event, list);
          return id;
        }
        if (cmd === "get_ui_prefs") return { analyst_theme: "default", nav_layout: "horizontal" };
        if (cmd === "get_bootstrap_state") return buildBootstrap();
        if (cmd === "list_personas") {
          return [
            {
              id: "persona_hunter",
              name: "Threat Hunter",
              handle: "threat-hunter",
              role_title: "Tier-3 Hunter",
              system_prompt: "Pivot across Splunk and SentinelOne.",
              avatar_badge: "TH",
            },
          ];
        }
        if (cmd === "list_active_runs") return [];
        if (cmd === "list_knowledge") return knowledge;
        if (cmd === "list_ai_models") {
          return {
            default_provider: "openai",
            default_model: "gpt-4.1",
            provider_defaults: { openai: "gpt-4.1", anthropic: "claude-sonnet-4-20250514" },
            providers: [
              { provider: "openai", ok: true, models: ["gpt-4.1", "gpt-4o"], base_url: "" },
              { provider: "anthropic", ok: true, models: ["claude-sonnet-4-20250514"], base_url: "" },
            ],
          };
        }
        if (cmd === "get_chat_messages") {
          const k = args.scopeType + ":" + args.scopeId + ":" + args.subId;
          return messagesByKey[k] || [];
        }
        if (cmd === "get_live_chat_states") return [];
        if (cmd === "list_known_analysts") return ["alice", "bob", "charlie", "dana"];
        if (cmd === "list_chat_groups") return groups;
        if (cmd === "list_available_tools") return null;
        if (cmd === "get_chat_tool_config") {
          const k = args.scopeType + ":" + args.scopeId + ":" + args.subId;
          return (
            toolConfigs[k] || {
              tools_enabled: true,
              mode: "all",
              enabled_tools: [],
              disabled_tools: [],
            }
          );
        }
        if (cmd === "set_chat_tool_config") {
          const k = args.scopeType + ":" + args.scopeId + ":" + args.subId;
          toolConfigs[k] = args.config;
          return args.config;
        }
        if (cmd === "update_channel_sharing") {
          const idx = channels.findIndex((c) => c.id === args.channelId);
          if (idx >= 0) {
            channels[idx] = {
              ...channels[idx],
              share_scope: args.shareScope,
              is_shared: args.shareScope === "team",
              shared_with: args.shareScope === "users" ? args.sharedWith : [],
            };
            return channels[idx];
          }
          return null;
        }
        if (cmd === "get_alert_threads") {
          return [
            {
              id: "thr_primary",
              alert_id: args.alertId,
              title: "Initial Triage",
              created_by: "system",
              created_at: NOW,
            },
          ];
        }
        return null;
      },
    };
  })();`;
}

async function auditGeometry(cdp) {
  return cdp.eval(`(() => {
    const innerWidth = window.innerWidth;
    const innerHeight = window.innerHeight;
    const docScrollWidth = document.documentElement.scrollWidth;
    const pageOverflow = docScrollWidth > innerWidth;
    const staticKnowledgeCards = document.querySelectorAll('[data-testid="static-knowledge-card"]').length;

    const panes = Array.from(document.querySelectorAll('[data-testid="chat-tile-pane"]'));
    const paneReports = panes.map((pane, index) => {
      const pRect = pane.getBoundingClientRect();
      const paneOverflow = pane.scrollWidth > pane.clientWidth + 2;
      const header = pane.querySelector('[data-testid="tile-header"]');
      const timeline = pane.querySelector('[data-testid="tile-timeline"]');
      const composer = pane.querySelector('[data-testid="tile-composer"]');
      const textarea = composer ? composer.querySelector("textarea") : null;

      function checkRegion(el, name) {
        if (!el) return { name, present: false, ok: false, reason: "missing" };
        const r = el.getBoundingClientRect();
        const fits =
          r.width >= 120 &&
          r.height >= 24 &&
          r.left >= pRect.left - 2 &&
          r.right <= pRect.right + 2 &&
          r.top >= pRect.top - 2 &&
          r.bottom <= pRect.bottom + 2;
        return {
          name,
          present: true,
          width: Math.round(r.width),
          height: Math.round(r.height),
          ok: fits,
          reason: fits ? "ok" : "size_or_clipped",
        };
      }

      const regions = [
        checkRegion(header, "tile-header"),
        checkRegion(timeline, "tile-timeline"),
        checkRegion(composer, "tile-composer"),
        checkRegion(textarea, "composer-textarea"),
      ];

      function auditBarControls(barEl, barName) {
        if (!barEl) return { barName, controls: [], overlaps: [], clipped: [] };
        const barRect = barEl.getBoundingClientRect();
        const controls = Array.from(barEl.querySelectorAll("button, select, input, textarea"))
          .filter((el) => {
            const st = window.getComputedStyle(el);
            const r = el.getBoundingClientRect();
            return st.display !== "none" && st.visibility !== "hidden" && (r.width > 0 || r.height > 0);
          })
          .map((el) => {
            const r = el.getBoundingClientRect();
            const label =
              el.getAttribute("aria-label") ||
              el.getAttribute("title") ||
              el.textContent?.trim() ||
              el.tagName.toLowerCase();
            return {
              label: label.slice(0, 48),
              left: r.left,
              right: r.right,
              top: r.top,
              bottom: r.bottom,
              width: Math.round(r.width),
              height: Math.round(r.height),
            };
          });

        const clipped = controls.filter(
          (c) =>
            c.width < 20 ||
            c.height < 20 ||
            c.left < barRect.left - 1 ||
            c.right > barRect.right + 1,
        );
        const outOfBounds = controls.filter(
          (c) => c.left < barRect.left - 1 || c.right > barRect.right + 1,
        );
        const undersized = controls.filter((c) => c.width < 20 || c.height < 20);

        const overlaps = [];
        for (let i = 0; i < controls.length; i += 1) {
          for (let j = i + 1; j < controls.length; j += 1) {
            const a = controls[i];
            const b = controls[j];
            const ix = Math.min(a.right, b.right) - Math.max(a.left, b.left);
            const iy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
            if (ix > 1 && iy > 1) {
              overlaps.push({ a: a.label, b: b.label, ix: Math.round(ix), iy: Math.round(iy) });
            }
          }
        }
        return { barName, count: controls.length, clipped, outOfBounds, undersized, overlaps };
      }

      const headerControls = auditBarControls(header, "tile-header");
      const composerControls = auditBarControls(composer, "tile-composer");

      const ok =
        !paneOverflow &&
        regions.every((r) => r.ok) &&
        headerControls.clipped.length === 0 &&
        headerControls.overlaps.length === 0 &&
        composerControls.clipped.length === 0 &&
        composerControls.overlaps.length === 0;

      return {
        index,
        scopeKey: pane.getAttribute("data-scope-key") || "single",
        width: Math.round(pRect.width),
        height: Math.round(pRect.height),
        paneOverflow,
        regions,
        headerControls,
        composerControls,
        ok,
      };
    });

    const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).map((d) => {
      const r = d.getBoundingClientRect();
      return {
        label: d.getAttribute("aria-label") || d.querySelector("h2")?.textContent?.trim() || "dialog",
        width: Math.round(r.width),
        height: Math.round(r.height),
        fitsViewport:
          r.width > 100 &&
          r.height > 100 &&
          r.left >= -1 &&
          r.right <= innerWidth + 1 &&
          r.top >= -1 &&
          r.bottom <= innerHeight + 1,
      };
    });

    const pass =
      !pageOverflow &&
      staticKnowledgeCards === 0 &&
      paneReports.length > 0 &&
      paneReports.every((p) => p.ok) &&
      dialogs.every((d) => d.fitsViewport);

    return {
      innerWidth,
      innerHeight,
      docScrollWidth,
      pageOverflow,
      staticKnowledgeCards,
      paneCount: paneReports.length,
      dialogs,
      paneReports,
      pass,
    };
  })()`);
}

async function setViewport(cdp, width, height) {
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await sleep(200);
}

async function clickSelector(cdp, selector) {
  const clicked = await cdp.eval(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el) return false;
    el.click();
    return true;
  })()`);
  if (!clicked) {
    throw new Error(`Selector not found or not clickable: ${selector}`);
  }
  await sleep(250);
}

async function waitForSelector(cdp, selector, minCount = 1, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const count = await cdp.eval(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
    if (count >= minCount) return count;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${minCount}x "${selector}"`);
}

async function capturePng(cdp, filePath) {
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(filePath, Buffer.from(data, "base64"));
}

async function main() {
  const { outDir } = parseArgs(process.argv.slice(2));
  fs.mkdirSync(outDir, { recursive: true });

  if (!CHROMIUM_BIN || !fs.existsSync(CHROMIUM_BIN)) {
    throw new Error(
      `Headless Chromium binary not found (${CHROMIUM_BIN || "unset"}). Set SOCLENS_CHROMIUM_BIN to a valid Chromium executable.`,
    );
  }

  const distIndex = path.join(UI_DIR, "dist", "index.html");
  if (!fs.existsSync(distIndex)) {
    const buildRes = spawnSync("npm", ["run", "build"], { cwd: UI_DIR, stdio: "inherit" });
    if (buildRes.status !== 0) {
      throw new Error("Failed to build ui/dist before running render_audit");
    }
  }

  const port = await pickPort(4173);
  const previewUrl = `http://127.0.0.1:${port}/`;
  const viteBin = path.join(UI_DIR, "node_modules", "vite", "bin", "vite.js");
  const previewProc = spawn(
    process.execPath,
    [viteBin, "preview", "--host", "127.0.0.1", "--port", String(port), "--strictPort"],
    { cwd: UI_DIR, stdio: ["ignore", "pipe", "pipe"], detached: true },
  );

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "soclens_cdp_"));
  let chromeProc = null;
  let cdp = null;
  let exitCode = 0;

  try {
    await waitForHttpReady(previewUrl);

    chromeProc = spawn(
      CHROMIUM_BIN,
      [
        "--no-sandbox",
        "--headless",
        "--disable-gpu",
        "--remote-debugging-port=0",
        `--user-data-dir=${userDataDir}`,
        "about:blank",
      ],
      { stdio: ["ignore", "pipe", "pipe"], detached: true },
    );

    const cdpPort = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for CDP port")), 15000);
      function onData(chunk) {
        const text = String(chunk);
        const match = text.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
        if (match) {
          clearTimeout(timer);
          resolve(Number(match[1]));
        }
      }
      chromeProc.stderr.on("data", onData);
      chromeProc.stdout.on("data", onData);
      chromeProc.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Chromium exited early with code ${code}`));
      });
    });

    const targets = await httpGetJson(`http://127.0.0.1:${cdpPort}/json/list`);
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("No page WebSocket debugger URL found");
    }

    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: buildMockTauriScript(),
    });

    await setViewport(cdp, 1440, 900);
    await cdp.send("Page.navigate", { url: previewUrl });
    await waitForSelector(cdp, '[data-testid="chat-tile-pane"]', 1, 15000);
    await waitForSelector(cdp, '[data-testid="hunt-sidebar"]', 1, 10000);
    await sleep(300);

    const scenarios = [];

    async function recordScenario(id, screenshotName, expectedPanes) {
      const geometry = await auditGeometry(cdp);
      const outPath = path.join(outDir, screenshotName);
      await capturePng(cdp, outPath);
      const expectedOk = expectedPanes ? geometry.paneCount === expectedPanes : true;
      const pass = geometry.pass && expectedOk;
      scenarios.push({
        id,
        screenshot: screenshotName,
        screenshotPath: outPath,
        expectedPanes: expectedPanes ?? geometry.paneCount,
        pass,
        geometry,
      });
    }

    // 01: Single chat, sidebar open, controls open
    await recordScenario("01_single_1440x900", "01_single_1440x900.png", 1);

    // 02: Expanded / Focus mode (sidebar collapsed + model controls collapsed)
    await clickSelector(cdp, 'button[aria-label="Toggle Chat Sidebar"]');
    await clickSelector(cdp, 'button[aria-label="Toggle Model Controls"]');
    await recordScenario("02_expanded_1440x900", "02_expanded_1440x900.png", 1);

    // Re-open sidebar & model controls for 03_quad_1440x900
    await clickSelector(cdp, 'button[aria-label="Toggle Chat Sidebar"]');
    await clickSelector(cdp, 'button[aria-label="Toggle Model Controls"]');
    await clickSelector(cdp, 'button[aria-label="Tile Layout 4"]');
    await waitForSelector(cdp, '[data-testid="chat-tile-pane"]', 4);
    await sleep(250);
    await recordScenario("03_quad_1440x900", "03_quad_1440x900.png", 4);

    // 04: Quad at 960x768
    await setViewport(cdp, 960, 768);
    await recordScenario("04_quad_960x768", "04_quad_960x768.png", 4);

    // 05: Six tiles at 1600x950 (3x2)
    await setViewport(cdp, 1600, 950);
    await clickSelector(cdp, 'button[aria-label="Tile Layout 6"]');
    await waitForSelector(cdp, '[data-testid="chat-tile-pane"]', 6);
    await sleep(250);
    await recordScenario("05_six_1600x950", "05_six_1600x950.png", 6);

    // 06: Six tiles at 1280x800 (2x3 reflow)
    await setViewport(cdp, 1280, 800);
    await recordScenario("06_six_1280x800", "06_six_1280x800.png", 6);

    // 07: Six tiles at 760x800 (1-col compact reflow; collapse sidebar so drawer does not cover tiles)
    await setViewport(cdp, 760, 800);
    await cdp.eval(`(() => {
      const sb = document.querySelector('[data-testid="hunt-sidebar"]');
      if (sb && sb.getAttribute("aria-hidden") !== "true") {
        document.querySelector('button[aria-label="Toggle Chat Sidebar"]')?.click();
      }
    })()`);
    await sleep(250);
    await recordScenario("07_six_760x800", "07_six_760x800.png", 6);

    // 08: Per-chat Tool Picker + Share modal check at 1280x800
    await setViewport(cdp, 1280, 800);
    await clickSelector(cdp, 'button[aria-label="Toggle Chat Sidebar"]');
    await clickSelector(cdp, 'button[aria-label="Tile Layout 1"]');
    await waitForSelector(cdp, '[data-testid="chat-tile-pane"]', 1);
    await sleep(200);

    // Open & audit Share modal first, then open Tool Picker for screenshot 08
    await clickSelector(cdp, 'button[title="Manage chat sharing"]');
    await waitForSelector(cdp, '[role="dialog"]', 1);
    const shareGeometry = await auditGeometry(cdp);
    await capturePng(cdp, path.join(outDir, "08b_share_modal_1280x800.png"));
    await cdp.eval(`(() => {
      const btns = Array.from(document.querySelectorAll('[role="dialog"] button'));
      const closeBtn = btns.find((b) => b.textContent?.trim() === "Close");
      closeBtn?.click();
    })()`);
    await sleep(200);

    await clickSelector(cdp, 'button[aria-label="Chat Tools"]');
    await waitForSelector(cdp, '[role="dialog"]', 1);
    await sleep(250);
    await recordScenario("08_tools_and_share_modals_1280x800", "08_tools_and_share_modals_1280x800.png", 1);
    scenarios[scenarios.length - 1].shareModalCheck = {
      pass: shareGeometry.pass,
      dialogs: shareGeometry.dialogs,
    };
    scenarios[scenarios.length - 1].pass =
      scenarios[scenarios.length - 1].pass && shareGeometry.pass;

    const allPassed = scenarios.every((s) => s.pass);
    const report = {
      generatedAt: new Date().toISOString(),
      previewUrl,
      allPassed,
      passedCount: scenarios.filter((s) => s.pass).length,
      totalCount: scenarios.length,
      scenarios,
    };

    const reportPath = path.join(outDir, "geometry_report.json");
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
    console.log(
      JSON.stringify(
        {
          reportPath,
          allPassed,
          passedCount: report.passedCount,
          totalCount: report.totalCount,
          summary: scenarios.map((s) => ({
            id: s.id,
            pass: s.pass,
            paneCount: s.geometry.paneCount,
            pageOverflow: s.geometry.pageOverflow,
            staticKnowledgeCards: s.geometry.staticKnowledgeCards,
          })),
        },
        null,
        2,
      ),
    );
    if (!allPassed) {
      exitCode = 1;
    }
  } finally {
    cdp?.close();
    for (const proc of [chromeProc, previewProc]) {
      if (!proc?.pid) continue;
      try {
        process.kill(-proc.pid, "SIGKILL");
      } catch {
        try {
          proc.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
      proc.stdout?.destroy();
      proc.stderr?.destroy();
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
  process.exit(exitCode);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
