(function () {
  "use strict";

  const ES_FALLBACK_STATUSES = [
    { code: "1", label: "New (1)", isCustom: false, contextRule: "Standard Splunk ES initial triage state." },
    { code: "2", label: "In Progress (2)", isCustom: false, contextRule: "Active SOC investigation underway." },
    { code: "3", label: "Pending (3)", isCustom: false, contextRule: "Awaiting external response or change confirmation." },
    { code: "4", label: "Resolved (4)", isCustom: false, contextRule: "Remediated / verified prior to final closure." },
    { code: "5", label: "Closed (5)", isCustom: false, contextRule: "Built-in Splunk ES final Closed state." },
  ];

  const ES_FALLBACK_DISPOSITIONS = [
    { id: "disposition:1", label: "True Positive - Suspicious Activity (disposition:1)" },
    { id: "disposition:2", label: "Benign Positive - Expected Activity (disposition:2)" },
    { id: "disposition:3", label: "False Positive - Incorrect Logic (disposition:3)" },
    { id: "disposition:4", label: "False Positive - Inaccurate Data (disposition:4)" },
    { id: "disposition:6", label: "Undetermined (disposition:6)" },
  ];

  const SOURCE_TO_API = {
    SPLUNK: "splunk_es",
    S1: "sentinelone",
    RF: "recorded_future",
  };

  const API_TO_SOURCE = {
    splunk_es: "SPLUNK",
    sentinelone: "S1",
    recorded_future: "RF",
  };

  const SOURCE_SHORT_LABEL = {
    SPLUNK: "ES",
    S1: "S1",
    RF: "RF",
  };

  const CACHE_KEY_TO_SOURCE = {
    es_notables_24h: "SPLUNK",
    s1_threats_24h: "S1",
    rf_alerts_24h: "RF",
    rf_playbook_24h: "RF",
  };

  const TIMEFRAME_LABELS = {
    last_5m: "Last 5m",
    last_15m: "Last 15m",
    last_1h: "Last 1h",
    last_4h: "Last 4h",
    last_24h: "Last 24h",
    last_48h: "Last 48h",
    last_7d: "Last 7d",
    last_14d: "Last 14d",
    last_30d: "Last 30d",
    last_60d: "Last 60d",
    last_90d: "Last 90d",
    older_7d: "Older than 7d",
    older_14d: "Older than 14d",
    older_30d: "Older than 30d",
    older_60d: "Older than 60d",
    older_90d: "Older than 90d",
    any: "All Time",
    custom: "Custom",
  };

  const TIMEFRAME_SECONDS = {
    last_5m: 300,
    last_15m: 900,
    last_1h: 3600,
    last_4h: 14400,
    last_24h: 86400,
    last_48h: 172800,
    last_7d: 604800,
    last_14d: 1209600,
    last_30d: 2592000,
    last_60d: 5184000,
    last_90d: 7776000,
  };

  const QUEUE_TABLE_PREFS_KEY = "soclens.queue.tablePrefs.v1";

  const QUEUE_COLUMNS = {
    time: { key: "time", label: "Time", width: "132px", defaultVisible: true, sortable: true },
    id: { key: "id", label: "ID", width: "110px", defaultVisible: false, sortable: true },
    source: { key: "source", label: "Source", width: "68px", defaultVisible: true, sortable: true },
    severity: { key: "severity", label: "Sev", width: "74px", defaultVisible: true, sortable: true },
    tenant: { key: "tenant", label: "Tenant / Site", width: "130px", defaultVisible: true, sortable: true },
    rule: { key: "rule", label: "Finding / Rule & Alert Context", width: "", defaultVisible: true, sortable: true },
    notes: { key: "notes", label: "Notes", width: "190px", defaultVisible: true, sortable: true },
    assignee: { key: "assignee", label: "Owner", width: "115px", defaultVisible: false, sortable: true },
    status: { key: "status", label: "Status", width: "98px", defaultVisible: false, sortable: true },
    host: { key: "host", label: "Host", width: "124px", defaultVisible: false, sortable: true },
    user: { key: "user", label: "User", width: "112px", defaultVisible: false, sortable: true },
    ip: { key: "ip", label: "IP", width: "116px", defaultVisible: false, sortable: true },
    entities: { key: "entities", label: "Entities", width: "", defaultVisible: true, sortable: true },
    verdict: { key: "verdict", label: "AI Verdict", width: "112px", defaultVisible: true, sortable: true },
    actions: { key: "actions", label: "Actions", width: "220px", defaultVisible: true, sortable: false },
  };

  const DEFAULT_QUEUE_COLUMN_ORDER = [
    "time", "id", "source", "severity", "tenant", "rule", "notes", "assignee",
    "status", "host", "user", "ip", "entities", "verdict", "actions",
  ];

  function timeframeWindowSeconds(tf) {
    return Number(TIMEFRAME_SECONDS[String(tf || "").toLowerCase()] || 0);
  }

  function defaultQueueTablePrefs() {
    const visible = {};
    for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
      visible[k] = Boolean(QUEUE_COLUMNS[k] && QUEUE_COLUMNS[k].defaultVisible);
    }
    return {
      order: DEFAULT_QUEUE_COLUMN_ORDER.slice(),
      visible: visible,
      sortKey: "time",
      sortDir: "desc",
      density: "comfortable",
      borders: "subtle",
      striped: false,
      wrapText: true,
    };
  }

  function loadQueueTablePrefs() {
    const def = defaultQueueTablePrefs();
    try {
      const raw = window.localStorage ? window.localStorage.getItem(QUEUE_TABLE_PREFS_KEY) : null;
      if (!raw) return def;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return def;

      const order = [];
      const seen = new Set();
      if (Array.isArray(parsed.order)) {
        for (const k of parsed.order) {
          if (QUEUE_COLUMNS[k] && !seen.has(k)) {
            order.push(k);
            seen.add(k);
          }
        }
      }
      for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
        if (!seen.has(k)) order.push(k);
      }

      const visible = Object.assign({}, def.visible);
      if (parsed.visible && typeof parsed.visible === "object") {
        for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
          if (typeof parsed.visible[k] === "boolean") {
            visible[k] = parsed.visible[k];
          }
        }
      }
      if (!Object.values(visible).some(Boolean)) {
        visible.rule = true;
      }

      const sortKey = (parsed.sortKey && QUEUE_COLUMNS[parsed.sortKey] && QUEUE_COLUMNS[parsed.sortKey].sortable)
        ? parsed.sortKey
        : def.sortKey;
      const sortDir = parsed.sortDir === "asc" ? "asc" : "desc";
      const density = ["compact", "comfortable", "spacious"].includes(parsed.density) ? parsed.density : def.density;
      const borders = ["subtle", "grid", "minimal"].includes(parsed.borders) ? parsed.borders : def.borders;
      return {
        order: order,
        visible: visible,
        sortKey: sortKey,
        sortDir: sortDir,
        density: density,
        borders: borders,
        striped: Boolean(parsed.striped),
        wrapText: parsed.wrapText !== false,
      };
    } catch (_err) {
      return def;
    }
  }

  function saveQueueTablePrefsToStorage(prefs) {
    try {
      if (window.localStorage && prefs) {
        window.localStorage.setItem(QUEUE_TABLE_PREFS_KEY, JSON.stringify(prefs));
      }
    } catch (_err) {
      // Ignore storage quota errors
    }
  }

  function parseItemTimestampMs(a) {
    if (!a || !a.time) return 0;
    const ms = Date.parse(a.time);
    return Number.isFinite(ms) ? ms : 0;
  }

  function severitySortRank(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical") return 4;
    if (s === "high") return 3;
    if (s === "medium") return 2;
    if (s === "low") return 1;
    return 0;
  }

  function verdictSortRank(verdict) {
    const v = String(verdict || "").toLowerCase();
    if (v === "malicious") return 4;
    if (v === "suspicious") return 3;
    if (v === "benign") return 2;
    if (v === "untriaged") return 1;
    return 0;
  }

  function sortQueueRowsWithPrefs(rows, prefs) {
    const key = (prefs && prefs.sortKey) || "time";
    const dir = (prefs && prefs.sortDir) === "asc" ? 1 : -1;
    return rows.slice().sort(function (a, b) {
      let cmp = 0;
      if (key === "time") {
        const ta = parseItemTimestampMs(a);
        const tb = parseItemTimestampMs(b);
        if (ta === 0 && tb !== 0) return 1;
        if (tb === 0 && ta !== 0) return -1;
        cmp = ta - tb;
      } else if (key === "severity") {
        cmp = severitySortRank(a.severity) - severitySortRank(b.severity);
      } else if (key === "verdict") {
        cmp = verdictSortRank(a.verdict) - verdictSortRank(b.verdict);
      } else if (key === "notes") {
        cmp = Number(a.notesCount || 0) - Number(b.notesCount || 0);
      } else {
        const valA = key === "id" ? a.native_id
          : key === "status" ? a.platformStatus
          : key === "assignee" ? (a.assignee || "")
          : key === "entities" ? (a.entities || []).join(" ")
          : (a[key] || "");
        const valB = key === "id" ? b.native_id
          : key === "status" ? b.platformStatus
          : key === "assignee" ? (b.assignee || "")
          : key === "entities" ? (b.entities || []).join(" ")
          : (b[key] || "");
        cmp = String(valA).localeCompare(String(valB), undefined, { numeric: true, sensitivity: "base" });
      }
      if (cmp !== 0) return cmp * dir;
      return parseItemTimestampMs(b) - parseItemTimestampMs(a);
    });
  }

  function domSafeId(raw) {
    return String(raw || "row").replace(/[^A-Za-z0-9_-]/g, "_");
  }

  function normalizeSeverity(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (s === "critical" || s === "urgent" || s === "5") return "Critical";
    if (s === "high" || s === "4") return "High";
    if (s === "medium" || s === "moderate" || s === "3") return "Medium";
    return "Low";
  }

  function normalizeVerdict(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (s.includes("malicious") || s === "true_positive") return "Malicious";
    if (s.includes("suspicious")) return "Suspicious";
    if (s.includes("benign") || s === "false_positive") return "Benign";
    return "Untriaged";
  }

  function deriveSourceFromKind(kindOrSrc, nativeId) {
    const s = String(kindOrSrc || "").toLowerCase();
    if (s.includes("splunk") || s === "es") return "SPLUNK";
    if (s.includes("s1") || s.includes("sentinel")) return "S1";
    if (s.includes("rf") || s.includes("recorded") || String(nativeId || "").startsWith("task:")) return "RF";
    return "SPLUNK";
  }

  function extractEntities(raw, meta) {
    const list = [];
    const seen = new Set();
    function addEnt(val) {
      const s = String(val || "").trim();
      if (!s || s === "—" || s === "-" || s === "null" || s === "undefined" || seen.has(s)) return;
      seen.add(s);
      list.push(s);
    }
    const candidates = [
      raw.host, raw.computerName, raw.endpoint_name, raw.dest, raw.src,
      meta.host, meta.computerName, meta.risk_object, meta.dest, meta.src,
      raw.user, meta.user, raw.ip, raw.src_ip, raw.dest_ip, meta.ip,
      meta.primary_entity,
    ];
    for (const c of candidates) addEnt(c);
    if (Array.isArray(raw.entities)) {
      for (const e of raw.entities) {
        if (typeof e === "string") addEnt(e);
        else if (e && typeof e === "object") addEnt(e.name || e.value || e.id);
      }
    }
    if (Array.isArray(meta.targets)) {
      for (const t of meta.targets) addEnt(t);
    }
    return list.slice(0, 6);
  }

  function extractRawInstanceMetadata(raw, meta) {
    const r = (raw && typeof raw === "object") ? raw : {};
    const m = (meta && typeof meta === "object")
      ? meta
      : ((r.metadata && typeof r.metadata === "object") ? r.metadata : {});
    const nestedRaw = (r.raw && typeof r.raw === "object") ? r.raw : {};
    const nestedMeta = (nestedRaw.metadata && typeof nestedRaw.metadata === "object") ? nestedRaw.metadata : {};
    const instanceId = String(
      r.instance_id
      || r._instance_id
      || nestedRaw.instance_id
      || nestedRaw._instance_id
      || m.instance_id
      || m._instance_id
      || nestedMeta._instance_id
      || ""
    ).trim();
    const instanceLabel = String(
      r.instance_label
      || r._instance_label
      || nestedRaw.instance_label
      || nestedRaw._instance_label
      || m.instance_label
      || m._instance_label
      || nestedMeta._instance_label
      || ""
    ).trim();
    return { instanceId: instanceId, instanceLabel: instanceLabel };
  }

  function getItemInstanceId(item) {
    if (!item || typeof item !== "object") return "";
    if (item.instance_id && String(item.instance_id).trim()) return String(item.instance_id).trim();
    return extractRawInstanceMetadata(item.raw, null).instanceId;
  }

  function getItemInstanceLabel(item) {
    if (!item || typeof item !== "object") return "";
    if (item.instance_label && String(item.instance_label).trim()) return String(item.instance_label).trim();
    return extractRawInstanceMetadata(item.raw, null).instanceLabel;
  }

  function groupItemsByInstance(items) {
    const groups = [];
    const byKey = new Map();
    for (const it of (Array.isArray(items) ? items : [])) {
      if (!it) continue;
      const instId = getItemInstanceId(it);
      let grp = byKey.get(instId);
      if (!grp) {
        grp = { instanceId: instId, items: [] };
        byKey.set(instId, grp);
        groups.push(grp);
      }
      grp.items.push(it);
    }
    return groups;
  }

  function normalizeQueueItem(raw, fallbackKind, apiRef) {
    const API = apiRef || window.SOCLensAPI;
    const meta = (raw && typeof raw.metadata === "object" && raw.metadata) ? raw.metadata : {};
    const instMeta = extractRawInstanceMetadata(raw, meta);
    const sourceKind = String(raw.source_kind || meta.source_kind || fallbackKind || "splunk_es");
    const nativeId = String(
      raw.native_id || raw.event_id || raw.finding_id || raw.id || raw.playbook_alert_id || raw.case_id || (API ? API.generateId("item") : "item")
    );
    const source = deriveSourceFromKind(raw.source || sourceKind, nativeId);
    const tenant = String(
      raw.tenant || raw.scope || meta.tenant || meta.tenant_id || meta.siteName || raw.siteName || "default"
    );
    const siteId = String(raw.site_id || raw.siteId || meta.site_id || "").trim();
    const rawSiteName = String(raw.site_name || raw.siteName || meta.site_name || "").trim();
    const siteName = (rawSiteName && (!siteId || rawSiteName.toLowerCase() !== siteId.toLowerCase()))
      ? rawSiteName
      : "";
    const siteMapping = (raw.site_mapping && typeof raw.site_mapping === "object")
      ? raw.site_mapping
      : ((meta.site_mapping && typeof meta.site_mapping === "object") ? meta.site_mapping : null);
    const siteCode = String(
      raw.site_code || raw.siteCode || meta.site_code || meta.siteCode || siteName || siteId || tenant
    );
    const eventKey = String(raw.event_key || (sourceKind + "::" + tenant + "::" + nativeId));
    const platformStatus = String(
      raw.platformStatus || raw.status_label || raw.status || raw.incidentStatus || raw.state || "Open"
    );
    const lifecycle = raw.lifecycle
      ? String(raw.lifecycle).toUpperCase()
      : (/\b(closed|resolved|dismissed)\b/i.test(platformStatus) ? "CLOSED" : "OPEN");

    const host = String(
      raw.host || meta.host || raw.computerName || meta.computerName || raw.dest || meta.risk_object || "—"
    );
    const user = String(raw.user || meta.user || raw.owner || "—");
    const ip = String(raw.ip || raw.src_ip || raw.dest_ip || meta.ip || meta.src || "—");
    const rule = String(
      raw.rule || raw.title || raw.search_name || raw.threatName || raw.alert_title || nativeId
    );
    const summary = String(
      raw.summary || raw.description || meta.summary || rule
    );
    const verdict = normalizeVerdict(raw.ai_verdict || raw.verdict || meta.ai_verdict || "");
    const confidence = String(raw.confidence || meta.confidence || "");
    const imageKeysRaw = raw.image_keys || raw.imageKeys || meta.image_keys || [];
    const imageKeys = Array.isArray(imageKeysRaw) ? imageKeysRaw.map(String).filter(Boolean) : [];
    const category = String(raw.category || meta.category || "");
    const time = String(raw.timestamp || raw.created_at || raw.time || "").trim();

    const rawAssignee = String(
      raw.assignee_display || raw.assignee || raw.owner || raw.assignedTo || (raw.summary_fields && (raw.summary_fields.owner || raw.summary_fields.assignee || raw.summary_fields.assigned_to)) || ""
    ).trim();
    const cleanAssignee = /^(unassigned|-|—|none)$/i.test(rawAssignee) ? "" : rawAssignee;
    const rawNotes = Array.isArray(raw.notes) ? raw.notes : [];
    const notesCount = Number(raw.notes_count != null ? raw.notes_count : rawNotes.length) || rawNotes.length;
    const latestNote = String(
      raw.latest_note
      || (rawNotes.length > 0 ? ((rawNotes[0].author ? (rawNotes[0].author + ": ") : "") + String(rawNotes[0].text || "")) : "")
      || (raw.summary_fields && raw.summary_fields.latest_note)
      || ""
    ).trim();

    return {
      id: eventKey,
      event_key: eventKey,
      native_id: nativeId,
      source: source,
      source_kind: sourceKind,
      instance_id: instMeta.instanceId,
      instance_label: instMeta.instanceLabel,
      category: category,
      severity: normalizeSeverity(raw.severity || raw.urgency || meta.severity),
      lifecycle: lifecycle,
      platformStatus: platformStatus,
      tenant: tenant,
      siteId: siteId,
      siteName: siteName,
      siteCode: siteCode,
      siteMapping: siteMapping,
      rule: rule,
      host: host,
      user: user,
      ip: ip,
      assignee: cleanAssignee,
      notes: rawNotes,
      notesCount: notesCount,
      latestNote: latestNote,
      entities: extractEntities(raw, meta),
      verdict: verdict,
      confidence: confidence,
      shortNote: String(raw.short_note || raw.shortNote || ""),
      panelCount: Number(raw.panel_count || raw.panelCount || 0) || 0,
      summary: summary,
      summaryFields: (raw.summary_fields && typeof raw.summary_fields === "object") ? raw.summary_fields : {},
      detailLoaded: Boolean(raw.detail_loaded),
      imageKeys: imageKeys,
      time: time,
      raw: raw,
    };
  }

  function buildRichOptimisticSections(a, formatTsFn) {
    if (!a || typeof a !== "object") return [];
    const raw = (a.raw && typeof a.raw === "object") ? a.raw : {};
    const rawSub = (raw.raw && typeof raw.raw === "object") ? raw.raw : {};
    const merged = Object.assign({}, rawSub, raw);
    const sf = (a.summaryFields && typeof a.summaryFields === "object") ? a.summaryFields : {};
    const fmtTs = function (v) {
      if (!v) return "";
      return (typeof formatTsFn === "function") ? formatTsFn(v, { includeSeconds: true }) : String(v);
    };
    const kv = function (id, title, pairs) {
      const rows = [];
      for (const pair of pairs) {
        const val = pair[1];
        if (val === undefined || val === null) continue;
        const txt = Array.isArray(val) ? val.filter(Boolean).join(", ") : String(val).trim();
        if (!txt || txt === "-" || txt === "—") continue;
        rows.push({ label: pair[0], value: txt });
      }
      return rows.length > 0 ? { id: id, title: title, kind: "kv", rows: rows } : null;
    };

    const sections = [];
    if (a.source === "SPLUNK") {
      const ov = kv("es_overview", "Splunk ES Finding Overview", [
        ["Tenant", a.tenant || merged.tenant_id || merged.tenant],
        ["Event ID", a.native_id || merged.event_id || merged.id],
        ["Rule Title", merged.rule_title || a.rule],
        ["Urgency", sf.urgency || merged.urgency || a.severity],
        ["Status", a.platformStatus || merged.status_label || merged.status],
        ["Disposition", sf.disposition || merged.disposition],
        ["Owner", a.assignee || sf.owner || merged.owner || "Unassigned"],
        ["Risk Score", sf.risk_score !== undefined ? sf.risk_score : merged.risk_score],
        ["Security Domain", sf.security_domain || merged.security_domain],
        ["Time", fmtTs(a.time || merged._time || merged.timestamp)],
        ["Rule Description", sf.rule_description || merged.rule_description || a.summary],
      ]);
      if (ov) sections.push(ov);
      const sd = kv("es_srcdest", "Source, Destination & Entities", [
        ["src", merged.src], ["src_ip", merged.src_ip], ["src_host", merged.src_host], ["src_user", merged.src_user],
        ["dest", merged.dest], ["dest_ip", merged.dest_ip], ["dest_host", merged.dest_host],
        ["user", merged.user], ["host", merged.host], ["domain", merged.domain], ["dvc", merged.dvc],
        ["risk_object", merged.risk_object], ["risk_object_type", merged.risk_object_type],
      ]);
      if (sd) sections.push(sd);
      return sections;
    }

    if (a.source === "S1") {
      const tinfo = (merged.threatInfo && typeof merged.threatInfo === "object") ? merged.threatInfo : {};
      const rt = (merged.agentRealtimeInfo && typeof merged.agentRealtimeInfo === "object") ? merged.agentRealtimeInfo : {};
      const det = (merged.agentDetectionInfo && typeof merged.agentDetectionInfo === "object") ? merged.agentDetectionInfo : {};
      const ov = kv("s1_overview", "SentinelOne Alert Overview", [
        ["Alert ID", a.native_id],
        ["Threat / Rule", a.rule],
        ["Tenant / Site", a.tenant + (a.siteCode && a.siteCode !== a.tenant ? (" • " + a.siteCode) : "")],
        ["Severity", a.severity],
        ["Analyst Verdict", sf.analyst_verdict || tinfo.analystVerdict],
        ["Incident Status", a.platformStatus || tinfo.incidentStatus],
        ["Mitigation Status", sf.mitigation_status || tinfo.mitigationStatus],
        ["Classification", sf.classification || tinfo.classification],
        ["Owner", a.assignee || sf.assigned_to || "Unassigned"],
        ["Created", fmtTs(a.time || tinfo.createdAt)],
      ]);
      if (ov) sections.push(ov);
      const ep = kv("s1_endpoint_process", "Endpoint, Process & Hash Context", [
        ["Hostname", a.host || rt.agentComputerName || det.agentComputerName],
        ["OS", sf.os_name || rt.agentOsName || det.agentOsName],
        ["IP Address", a.ip || det.agentIpV4 || det.externalIp],
        ["User", a.user || det.agentLastLoggedInUserName],
        ["File Path", sf.file_path || tinfo.filePath],
        ["Command Line", sf.command_line || tinfo.commandLine],
        ["SHA-256", sf.sha256 || tinfo.sha256],
        ["SHA-1", sf.sha1 || tinfo.sha1],
      ]);
      if (ep) sections.push(ep);
      return sections;
    }

    const gen = kv("summary", "Alert Summary (" + a.source + ")", [
      ["Finding ID", a.native_id],
      ["Source", a.source + " (" + a.source_kind + ")"],
      ["Tenant / Site", a.tenant + (a.siteCode && a.siteCode !== a.tenant ? (" • " + a.siteCode) : "")],
      ["Rule / Title", a.rule],
      ["Severity", a.severity],
      ["Platform Status", a.platformStatus],
      ["Timestamp", fmtTs(a.time)],
      ["Category", sf.category || a.category],
      ["Assignee / Owner", a.assignee || sf.assignee || sf.owner || "Unassigned"],
      ["Risk Score", sf.risk_score !== undefined ? sf.risk_score : merged.risk_score],
      ["Matched URL", sf.matched_url],
      ["Rule Description", sf.rule_description || a.summary],
    ]);
    if (gen) sections.push(gen);
    return sections;
  }

  function inferSettingsCatFromErrors(errMap) {
    const keys = Object.keys(errMap || {}).map(function (k) { return k.toLowerCase(); });
    if (keys.some(function (k) { return k.includes("rf") || k.includes("recorded_future"); })) return "recorded_future";
    if (keys.some(function (k) { return k.includes("splunk"); })) return "splunk";
    if (keys.some(function (k) { return k.includes("s1") || k.includes("sentinel"); })) return "sentinelone";
    return "recorded_future";
  }

  window.SOCLensQueueModels = {
    ES_FALLBACK_STATUSES: ES_FALLBACK_STATUSES,
    ES_FALLBACK_DISPOSITIONS: ES_FALLBACK_DISPOSITIONS,
    SOURCE_TO_API: SOURCE_TO_API,
    API_TO_SOURCE: API_TO_SOURCE,
    SOURCE_SHORT_LABEL: SOURCE_SHORT_LABEL,
    CACHE_KEY_TO_SOURCE: CACHE_KEY_TO_SOURCE,
    TIMEFRAME_LABELS: TIMEFRAME_LABELS,
    TIMEFRAME_SECONDS: TIMEFRAME_SECONDS,
    QUEUE_TABLE_PREFS_KEY: QUEUE_TABLE_PREFS_KEY,
    QUEUE_COLUMNS: QUEUE_COLUMNS,
    DEFAULT_QUEUE_COLUMN_ORDER: DEFAULT_QUEUE_COLUMN_ORDER,
    timeframeWindowSeconds: timeframeWindowSeconds,
    defaultQueueTablePrefs: defaultQueueTablePrefs,
    loadQueueTablePrefs: loadQueueTablePrefs,
    saveQueueTablePrefsToStorage: saveQueueTablePrefsToStorage,
    parseItemTimestampMs: parseItemTimestampMs,
    severitySortRank: severitySortRank,
    verdictSortRank: verdictSortRank,
    sortQueueRowsWithPrefs: sortQueueRowsWithPrefs,
    domSafeId: domSafeId,
    normalizeSeverity: normalizeSeverity,
    normalizeVerdict: normalizeVerdict,
    deriveSourceFromKind: deriveSourceFromKind,
    extractEntities: extractEntities,
    extractRawInstanceMetadata: extractRawInstanceMetadata,
    getItemInstanceId: getItemInstanceId,
    getItemInstanceLabel: getItemInstanceLabel,
    groupItemsByInstance: groupItemsByInstance,
    normalizeQueueItem: normalizeQueueItem,
    buildRichOptimisticSections: buildRichOptimisticSections,
    inferSettingsCatFromErrors: inferSettingsCatFromErrors,
  };
})();
