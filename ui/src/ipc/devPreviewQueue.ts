import { DEFAULT_BUILT_IN_PROVIDERS, resolveProviderDescriptor } from "../lib/alertProviders";
import {
  findProviderDispositionOption,
  findProviderStatusOption,
  getDispositionValidationError,
  isStatusClosed,
  isTransitionAllowed,
} from "../lib/esWorkflow/workflow";
import type {
  AlertNote,
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  CloseoutActionResult,
  CustomProviderConfig,
  EmailEvidence,
  ProviderDescriptor,
  SocLearningEntry,
} from "../types";
import { buildSyntheticTriage, parseRawEml } from "./devPreviewSeed";

export interface QueueDevPreviewDeps {
  bootstrap: BootstrapState;
  queueItems: AlertQueueItem[];
  alertThreads: Record<string, AlertTriageThread[]>;
  knowledge: SocLearningEntry[];
  emitSyncEvent: (eventType: string, extra?: Record<string, unknown>) => void;
}

export function buildPreviewProviders(customProviders: readonly ProviderDescriptor[]): ProviderDescriptor[] {
  return [
    ...DEFAULT_BUILT_IN_PROVIDERS.map((p) => {
      if (p.id !== "splunk_es") return { ...p, configured: p.id !== "demo" };
      return {
        ...p,
        configured: true,
        workflow_enforced: true,
        require_disposition_on_close: true,
        default_disposition: "disposition:6",
        statuses: [
          { value: "0", label: "Unassigned", is_closed: false, is_custom: false, rank: 0 },
          { value: "1", label: "New", is_closed: false, is_custom: false, is_default: true, rank: 1 },
          { value: "2", label: "In-progress", is_closed: false, is_custom: false, rank: 2 },
          { value: "5", label: "Closed", is_closed: true, is_custom: false, rank: 5 },
          { value: "6", label: "Closed - Verified Benign", is_closed: true, is_custom: true, rank: 6 },
          { value: "7", label: "Closed - Escalated to Client", is_closed: true, is_custom: true, rank: 7 },
          { value: "11", label: "Closed - Detection Tuning Filed", is_closed: true, is_custom: true, rank: 11 },
        ],
        dispositions: [
          { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
          { value: "disposition:2", label: "Benign Positive - Suspicious But Expected", tone: "warn" },
          { value: "disposition:3", label: "False Positive - Incorrect Analytic Logic", tone: "ok" },
          { value: "disposition:6", label: "Undetermined", tone: "neutral", is_default: true },
          { value: "disposition:7", label: "Confirmed Malicious Activity", tone: "danger" },
          { value: "disposition:10", label: "Known Noise / Tuning Needed", tone: "warn" },
        ],
        allowed_transitions: { "0": ["1", "2"], "1": ["2"], "2": ["5", "6", "7", "11"], "5": ["2"], "6": ["2"], "7": ["2"], "11": ["2"] },
        actions: [
          { id: "mark_in_progress", label: "In-progress", kind: "closeout", risk_level: "safe", default_status: "2", default_disposition: "", requires_note: false, requires_confirmation: false, confirmation_hint: "" },
          { id: "reopen_in_progress", label: "Reopen (In-progress)", kind: "closeout", risk_level: "safe", default_status: "2", default_disposition: "", requires_note: false, requires_confirmation: false, confirmation_hint: "" },
          ...p.actions.filter((a) => a.id !== "mark_in_progress" && a.id !== "reopen_in_progress"),
          { id: "close_es_status_6", label: "Close - Verified Benign", kind: "closeout", risk_level: "safe", default_status: "6", default_disposition: "disposition:2", requires_note: false, requires_confirmation: false, confirmation_hint: "" },
          { id: "close_es_status_7", label: "Close - Escalated to Client", kind: "closeout", risk_level: "safe", default_status: "7", default_disposition: "disposition:1", requires_note: false, requires_confirmation: false, confirmation_hint: "" },
          { id: "close_es_status_11", label: "Close - Detection Tuning Filed", kind: "closeout", risk_level: "safe", default_status: "11", default_disposition: "disposition:10", requires_note: false, requires_confirmation: false, confirmation_hint: "" },
        ],
      };
    }),
    ...customProviders,
  ];
}

export function augmentPreviewQueueItems(items: AlertQueueItem[], now: string): AlertQueueItem[] {
  const hasTokenized = items.some((q) => q.id === "ES-NOTABLE-4902");
  if (hasTokenized) return items;
  return [
    ...items.map((item) => {
      if (item.id === "ES-NOTABLE-4821") {
        return {
          ...item, status: "2", status_label: "In-progress", disposition: "disposition:6", disposition_label: "Undetermined",
          raw_json: { ...item.raw_json, _time: "1765028700", review_time: "1765029000", owner_realname: "Demo Analyst" },
        };
      }
      if (item.id === "ES-NOTABLE-4859") {
        return { ...item, status: "1", status_label: "New", disposition: "disposition:10", disposition_label: "Known Noise / Tuning Needed" };
      }
      return item;
    }),
    {
      id: "ES-NOTABLE-4902", workspace_id: "ws_default", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
      external_id: "7f4c9a1e-1d2b-4c3a-9e5f-1234567890ab@@notable@@time1765029600",
      fingerprint: "splunk_es:acme-corp:tokenized-script",
      title: "[$customer_code$] Suspicious $process$ Executed by $result.user$",
      severity: "high", status: "1", status_label: "New", disposition: "disposition:6", disposition_label: "Undetermined",
      assignee: "daniel.brooks", tenant_id: "acme-corp",
      entities: ["WS-ENG-07.example.com", "198.51.100.77", "k.patel@acme.example"],
      summary: "Process $process$ ran on $dest$ targeting $dest_ip$ under account $result.user$.",
      raw_json: {
        customer_code: "acme-corp", process: "mshta.exe", user: "k.patel", dest: "WS-ENG-07.example.com", dest_ip: "198.51.100.77",
        _time: "1765029600", review_time: "1765029900", owner_realname: "Daniel Brooks",
        _soclens_raw_rule_title: "[$customer_code$] Suspicious $process$ Executed by $result.user$",
      },
      occurred_at: "2026-12-06T14:00:00Z", updated_at: now, unread: true, closeout_note: "",
      notes: [
        { id: "es_note_4902_1", title: "Automated Correlation", text: "Observed mshta.exe spawning from outlook.exe on WS-ENG-07.example.com.", author: "daniel.brooks", created_at: "1765029900", source: "splunk_es", kind: "note" },
      ],
      ai_triage: null,
      evidence: {
        ui_card_type: "siem_notable",
        facts: [{ label: "Tenant", value: "acme-corp", group: "overview" }],
        observables: [
          { kind: "host", value: "WS-ENG-07.example.com", role: "dest", reputation: "suspicious" },
          { kind: "ip", value: "198.51.100.77", role: "dest_ip", reputation: "suspicious" },
        ],
      },
    },
  ];
}

export function buildQueueDevPreviewHandlers(deps: QueueDevPreviewDeps): {
  getAllProviders: () => ProviderDescriptor[];
  applyAlertCloseout: (
    alert: AlertQueueItem,
    status: string,
    disposition: string,
    comment: string,
    actionId?: string,
    teachKnowledge?: boolean,
  ) => CloseoutActionResult;
  handlers: Record<string, (a: Record<string, unknown>) => unknown>;
} {
  const { bootstrap, queueItems, alertThreads, knowledge, emitSyncEvent } = deps;
  const customProviders: ProviderDescriptor[] = [];
  const getAllProviders = (): ProviderDescriptor[] => buildPreviewProviders(customProviders);

  const applyAlertCloseout = (
    alert: AlertQueueItem,
    status: string,
    disposition: string,
    comment: string,
    actionId = "closeout",
    teachKnowledge = false,
  ): CloseoutActionResult => {
    const desc = resolveProviderDescriptor(alert.source, getAllProviders());
    const effStatus = status.trim() || "closed";
    if (desc.workflow_enforced && !isTransitionAllowed(alert.status, effStatus, desc)) {
      throw new Error(`Transition from "${alert.status_label || alert.status}" to "${effStatus}" is blocked by ${desc.display_name} workflow.`);
    }
    const dispErr = getDispositionValidationError(effStatus, disposition, desc);
    if (dispErr) throw new Error(dispErr);

    const ts = new Date().toISOString();
    const closing = isStatusClosed(effStatus, desc);
    const statusOpt = findProviderStatusOption(effStatus, desc);
    const dispTrim = disposition.trim();
    const dispOpt = dispTrim ? findProviderDispositionOption(dispTrim, desc) : undefined;

    alert.status = statusOpt?.value ?? effStatus;
    alert.status_label = statusOpt?.label ?? effStatus;
    if (dispTrim) {
      alert.disposition = dispOpt?.value ?? dispTrim;
      alert.disposition_label = dispOpt?.label ?? dispTrim;
    }
    if (!alert.assignee || actionId === "mark_in_progress") {
      alert.assignee = alert.source === "splunk_es"
        ? (bootstrap.settings.custom_fields?.splunk_es_user?.trim() || bootstrap.identity.analyst_id)
        : bootstrap.identity.analyst_id;
    }
    if (comment.trim()) {
      alert.closeout_note = comment.trim();
      alert.notes = [
        {
          id: `note_close_${Date.now()}`,
          text: comment.trim(),
          author: bootstrap.identity.analyst_id,
          created_at: ts,
          source: alert.source,
          kind: closing ? "closeout" : "note",
        },
        ...(alert.notes ?? []),
      ];
    }
    if (closing) {
      alert.closed_at = ts;
      alert.closed_by = bootstrap.identity.analyst_id;
    } else {
      alert.closed_at = null;
      alert.closed_by = null;
    }
    alert.updated_at = ts;
    alert.unread = false;

    let learning_created = false;
    if (teachKnowledge && comment.trim()) {
      knowledge.unshift({
        id: `kn_close_${Date.now()}`,
        tenant_id: alert.tenant_id || "acme-corp",
        tenant_field: "customer_code",
        tenant_scope: alert.tenant_id || "acme-corp",
        category: alert.disposition === "false_positive" || alert.disposition === "clean" ? "false_positive" : "incident_pattern",
        title: `${alert.external_id}: ${alert.title.slice(0, 64)}`,
        lesson: comment.trim(),
        status: "approved",
        source: alert.source,
        tags: [alert.source, alert.disposition],
        created_at: ts,
      });
      learning_created = true;
      emitSyncEvent("knowledge_updated");
    }
    return {
      alert: structuredClone(alert),
      upstream_synced: desc.supports_writeback,
      upstream_message: desc.supports_writeback
        ? `Synced "${actionId}" to ${desc.display_name} (${alert.status_label || alert.status})`
        : `Updated locally in SOCLens (${alert.status_label || alert.status})`,
      learning_created,
    };
  };

  const getAlertEventUrl = (a: Record<string, unknown>) => {
    const q = queueItems.find((x) => x.id === a.alertId);
    if (!q || q.source === "demo") return null;
    const pfx = ["https", "://"].join("");
    const enc = encodeURIComponent(q.external_id);
    if (q.source === "splunk_es") {
      return `${pfx}splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?search=${encodeURIComponent(`event_id="${q.external_id}"`)}`;
    }
    if (q.source === "sentinel_one") return `${pfx}s1.example.com/incidents/threats/${enc}/overview`;
    if (q.source === "recorded_future") return `${pfx}app.recordedfuture.com/live/sc/notification/?id=${enc}`;
    return `${pfx}portal.example.com/events/${enc}`;
  };

  const handlers: Record<string, (a: Record<string, unknown>) => unknown> = {
    list_alert_providers: () => getAllProviders(),
    refresh_es_workflow_metadata: () => getAllProviders(),
    save_custom_provider: (a) => {
      const cfg = a.config as CustomProviderConfig;
      const base = resolveProviderDescriptor(cfg.id || cfg.display_name);
      const next: ProviderDescriptor = {
        ...base,
        id: cfg.id || base.id,
        display_name: cfg.display_name || base.display_name,
        short_badge: cfg.short_badge || base.short_badge,
        category: cfg.category || base.category,
        ui_card_type: cfg.ui_card_type || base.ui_card_type,
        accent_color: cfg.accent_color || base.accent_color,
        builtin: false,
        configured: true,
        supports_polling: Boolean(cfg.poll_url),
      };
      const idx = customProviders.findIndex((p) => p.id === next.id);
      if (idx >= 0) customProviders[idx] = next;
      else customProviders.push(next);
      emitSyncEvent("providers_updated");
      return next;
    },
    delete_custom_provider: (a) => {
      const idx = customProviders.findIndex((p) => p.id === String(a.providerId ?? ""));
      if (idx >= 0) customProviders.splice(idx, 1);
      emitSyncEvent("providers_updated");
      return null;
    },
    list_queue_items: () => structuredClone(queueItems),
    assign_alert_to_self: (a) => {
      const q = queueItems.find((x) => x.id === a.alertId);
      if (q) {
        q.assignee = q.source === "splunk_es"
          ? (bootstrap.settings.custom_fields?.splunk_es_user?.trim() || "daniel.brooks")
          : bootstrap.identity.analyst_id;
        emitSyncEvent("queue_updated", { scope_id: q.id });
      }
      return q ? structuredClone(q) : undefined;
    },
    list_splunk_es_users: () => [
      { username: "admin", realname: "Administrator", email: "admin@example.com", roles: ["admin"] },
      { username: "daniel.brooks", realname: "Daniel Brooks (Tier 3)", email: "daniel.brooks@example.com", roles: ["ess_admin"] },
      { username: "analyst.demo", realname: "Demo Analyst", email: "analyst.demo@example.com", roles: ["ess_analyst"] },
      { username: "emily.carter", realname: "Emily Carter", email: "emily.carter@example.com", roles: ["ess_analyst"] },
    ],
    closeout_alert: (a) => {
      const q = queueItems.find((x) => x.id === a.alertId);
      if (q) {
        applyAlertCloseout(q, String(a.status ?? "closed"), String(a.disposition ?? "true_positive"), String(a.comment ?? ""));
        emitSyncEvent("queue_updated", { scope_id: q.id });
      }
      return null;
    },
    get_alert_event_url: getAlertEventUrl,
    open_alert_event_url: (a) => {
      const u = getAlertEventUrl(a);
      if (!u) throw new Error("Source URL is not configured for this alert.");
      return u;
    },
    import_alert_payload: (a) => {
      const raw = String(a.payload ?? "").trim();
      const formatHint = String(a.formatHint ?? "auto").toLowerCase();
      const providerId = String(a.providerId ?? "").trim();
      const tenantId = String(a.tenantId ?? "").trim();
      const autoTriage = a.autoTriage !== false;
      const ts = new Date().toISOString();
      const created: AlertQueueItem[] = [];
      const looksEml = formatHint === "eml" || (!raw.startsWith("{") && !raw.startsWith("[") && /^From:/im.test(raw) && /^Subject:/im.test(raw));
      if (looksEml) {
        const parsed = parseRawEml(raw);
        const desc = resolveProviderDescriptor(providerId || "checkpoint_harmony_email", getAllProviders());
        const id = `IMP-EML-${Date.now().toString().slice(-5)}`;
        const item: AlertQueueItem = {
          id, workspace_id: "ws_default", source: desc.id, external_id: id, source_label: desc.display_name, source_category: "email_security",
          title: `[Imported EML] ${parsed.subject}`, severity: parsed.email.auth.spf === "fail" || parsed.email.auth.dmarc === "fail" ? "high" : "medium",
          status: "new", disposition: "undetermined", assignee: "", tenant_id: tenantId || "acme-corp", entities: parsed.entities,
          summary: `Imported email from ${parsed.email.sender_email} to ${parsed.email.recipients.join(", ") || "recipient"}.`,
          raw_json: { format: "eml", subject: parsed.subject, from: parsed.email.sender_email }, occurred_at: ts, updated_at: ts, unread: true, closeout_note: "",
          fingerprint: `${desc.id}:${tenantId || "acme-corp"}:${parsed.email.sender_email}`,
          evidence: { ui_card_type: "email_security", email: parsed.email, facts: [{ label: "Import", value: "RFC-5322 .eml", group: "overview" }], observables: parsed.entities.map((v) => ({ kind: v.includes("@") ? "email" : "domain", value: v, role: "imported", reputation: "suspicious" })) },
        };
        if (autoTriage) item.ai_triage = buildSyntheticTriage(item);
        created.push(item);
      } else {
        let records: Record<string, unknown>[] = [];
        try {
          const parsed = JSON.parse(raw) as unknown;
          records = Array.isArray(parsed) ? (parsed as Record<string, unknown>[]) : [parsed as Record<string, unknown>];
        } catch {
          records = [{ title: raw.slice(0, 96) || "Imported Alert", summary: raw }];
        }
        records.forEach((rec, i) => {
          const ep = (rec.entityPayload as Record<string, unknown> | undefined) ?? rec;
          const src = providerId || (rec.eventId ? "checkpoint_harmony_email" : rec.pabReported ? "knowbe4_phisher" : rec.GUID ? "proofpoint_tap" : "custom_json");
          const desc = resolveProviderDescriptor(src, getAllProviders());
          const extId = String(rec.eventId ?? rec.id ?? rec.GUID ?? `IMP-${Date.now().toString().slice(-5)}-${i + 1}`);
          const sender = String(ep.fromEmail ?? ep.from ?? rec.sender ?? "");
          const subject = String(ep.subject ?? rec.subject ?? rec.title ?? `Imported ${desc.display_name} Finding`);
          const sev = String(rec.severity ?? "medium").toLowerCase();
          const tId = tenantId || String(rec.customerId ?? rec.tenantId ?? rec.cluster ?? "acme-corp");
          const recips = Array.isArray(ep.to) ? ep.to.map(String) : Array.isArray(rec.recipient) ? rec.recipient.map(String) : ep.to ? [String(ep.to)] : [];
          const hasEmail = Boolean(sender || desc.ui_card_type === "email_security");
          const authObj = (ep.auth as { spf?: string; dkim?: string; dmarc?: string } | undefined) ?? { spf: "fail", dkim: "none", dmarc: "fail" };
          const item: AlertQueueItem = {
            id: extId, workspace_id: "ws_default", source: desc.id, external_id: extId, source_label: desc.display_name, source_category: desc.category,
            title: rec.type ? `[${String(rec.type)}] ${subject}` : subject, severity: ["critical", "high", "medium", "low"].includes(sev) ? sev : "medium",
            status: "new", disposition: "undetermined", assignee: "", tenant_id: tId, entities: [sender, ...recips].filter(Boolean),
            summary: String(ep.bodyPreview ?? rec.summary ?? `Imported from ${desc.display_name}`),
            raw_json: rec, occurred_at: String(rec.detectionTime ?? ts), updated_at: ts, unread: true, closeout_note: "",
            fingerprint: `${desc.id}:${tId}:${extId.toLowerCase()}`,
            evidence: hasEmail
              ? {
                  ui_card_type: "email_security",
                  email: {
                    message_id: ep.messageId ? String(ep.messageId) : null, sender_email: sender || "unknown@sender.example",
                    sender_display_name: ep.fromName ? String(ep.fromName) : null, sender_domain: sender.includes("@") ? sender.split("@")[1] : null,
                    return_path: ep.returnPath ? String(ep.returnPath) : null, reply_to: ep.replyTo ? String(ep.replyTo) : null,
                    recipients: recips, cc: [], subject, auth: { spf: authObj.spf ?? "none", dkim: authObj.dkim ?? "none", dmarc: authObj.dmarc ?? "none" },
                    threat_type: rec.type ? String(rec.type) : "Phishing", detecting_engine: ep.detectingEngine ? String(ep.detectingEngine) : desc.display_name,
                    quarantine_status: rec.state ? String(rec.state).toLowerCase() : "imported", pab_reported: Boolean(rec.pabReported), is_simulated_phish: false,
                    attachments: Array.isArray(ep.attachments) ? (ep.attachments as EmailEvidence["attachments"]) : [],
                    links: Array.isArray(ep.links) ? ep.links.map((l) => typeof l === "string" ? { display_url: l, final_domain: l.replace(/^hxxps?:\/\//i, "").split("/")[0], verdict: "malicious", detections: "10/90" } : (l as EmailEvidence["links"][number])) : [],
                    headers: Array.isArray(rec.headers) ? (rec.headers as Array<[string, string]>) : [], body_preview: ep.bodyPreview ? String(ep.bodyPreview) : null,
                  },
                  facts: [{ label: "Provider", value: desc.display_name, group: "overview" }],
                  observables: [sender, ...recips].filter(Boolean).map((v) => ({ kind: "email", value: v, role: v === sender ? "sender" : "recipient", reputation: v === sender ? "malicious" : "benign" })),
                }
              : { ui_card_type: desc.ui_card_type, facts: [{ label: "Provider", value: desc.display_name, group: "overview" }], observables: [] },
          };
          if (autoTriage) item.ai_triage = buildSyntheticTriage(item);
          created.push(item);
        });
      }
      for (const item of [...created].reverse()) {
        queueItems.unshift(item);
        alertThreads[item.id] = [{ id: "default", alert_id: item.id, title: "Initial Triage", created_by: "analyst.demo", created_at: ts }];
      }
      emitSyncEvent("queue_updated");
      return created;
    },
    run_alert_ai_triage: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!alert) return null;
      alert.ai_triage = buildSyntheticTriage(alert);
      alert.updated_at = new Date().toISOString();
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return { ...alert };
    },
    refine_closeout_note: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      const current = String(a.currentNote ?? "").trim();
      const style = String(a.style ?? "shorten").toLowerCase();
      const disp = String(a.disposition ?? "undetermined").replace(/_/g, " ");
      const id = alert?.external_id ?? String(a.alertId ?? "alert");
      const iocs = alert?.entities.slice(0, 4).join(", ") || "none";
      if (style === "shorten") return `${id} (${disp}): Verified alert telemetry (${iocs}). Closing per SOC triage review.`;
      if (style === "executive") return `Executive Summary: Alert ${id} for tenant ${alert?.tenant_id ?? "default"} was reviewed and classified as ${disp}. Controls operated as designed.`;
      if (style === "add_iocs") return `${current || `Reviewed ${id} (${disp}).`}\nIOCs: ${iocs}`;
      if (style === "regenerate" && alert) return buildSyntheticTriage(alert).draft_closeout_note;
      return current || `Reviewed ${id} and closed as ${disp} (entities: ${iocs}).`;
    },
    execute_provider_action: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!alert) throw new Error(`Alert ${String(a.alertId)} not found`);
      const actionId = String(a.actionId ?? "closeout");
      const prov = resolveProviderDescriptor(alert.source, getAllProviders());
      const spec = prov.actions.find((x) => x.id === actionId);
      const isDestructive =
        actionId === "restore" || actionId === "close_threat_phishrip" ||
        spec?.risk_level === "destructive" || Boolean(spec?.requires_confirmation);
      const confirmed = (a.extraParams as Record<string, unknown> | undefined)?.confirm_destructive === true;
      if (isDestructive && !confirmed) throw new Error(`Destructive action '${actionId}' requires explicit confirmation.`);
      const res = applyAlertCloseout(
        alert,
        String(a.status ?? "closed"),
        a.disposition === undefined || a.disposition === null ? "" : String(a.disposition),
        String(a.comment ?? ""),
        actionId,
        Boolean(a.teachKnowledge),
      );
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return res;
    },
    bulk_closeout_alerts: (a) => {
      const ids = (a.alertIds as string[] | undefined) ?? [];
      const useAiDrafts = Boolean(a.useAiDrafts);
      const results: CloseoutActionResult[] = [];
      const destructiveIds = new Set(["restore", "close_threat_phishrip"]);
      for (const id of ids) {
        const alert = queueItems.find((q) => q.id === id);
        if (!alert) continue;
        const st = String(a.status ?? (useAiDrafts ? alert.ai_triage?.recommended_status : undefined) ?? "closed");
        const dp = String(a.disposition ?? (useAiDrafts ? alert.ai_triage?.recommended_disposition : undefined) ?? "false_positive");
        const note = String((useAiDrafts ? alert.ai_triage?.draft_closeout_note : undefined) ?? a.comment ?? "Bulk closed via SOCLens Queue.");
        const rawAct = (useAiDrafts ? alert.ai_triage?.recommended_action_id : undefined) ?? "bulk_closeout";
        const safeAct = destructiveIds.has(rawAct) ? "bulk_closeout" : rawAct;
        results.push(applyAlertCloseout(alert, st, dp, note, safeAct, false));
      }
      emitSyncEvent("queue_updated");
      return results;
    },
    find_similar_alerts: (a) => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!target) return [];
      const targetEntities = new Set(target.entities.map((e) => e.toLowerCase()));
      return queueItems.filter((other) => {
        if (other.id === target.id || other.tenant_id !== target.tenant_id) return false;
        if (target.fingerprint && other.fingerprint === target.fingerprint) return true;
        if (other.entities.some((e) => targetEntities.has(e.toLowerCase()))) return true;
        return other.source === target.source || other.source_category === target.source_category;
      });
    },
    fetch_alert_notes: (a) => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      return target ? structuredClone(target) : null;
    },
    add_alert_note: (a): CloseoutActionResult => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!target) throw new Error(`Alert ${String(a.alertId)} not found`);
      const text = String(a.note ?? "").trim();
      if (!text) throw new Error("Note cannot be empty.");
      const ts = new Date().toISOString();
      const noteEntry: AlertNote = {
        id: `note_${Date.now()}`, text, author: bootstrap.identity.analyst_id,
        created_at: ts, source: target.source, kind: "note",
      };
      target.notes = [noteEntry, ...(target.notes ?? [])];
      target.updated_at = ts;
      const desc = resolveProviderDescriptor(target.source, getAllProviders());
      emitSyncEvent("queue_updated", { scope_id: target.id });
      return {
        alert: structuredClone(target),
        upstream_synced: desc.supports_writeback,
        upstream_message: desc.supports_writeback
          ? `Added note to ${target.external_id} in ${desc.display_name} (status unchanged)`
          : `Added local note to ${target.external_id}`,
        learning_created: false,
      };
    },
  };

  return { getAllProviders, applyAlertCloseout, handlers };
}
