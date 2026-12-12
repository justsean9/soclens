/// <reference types="vite/client" />
import { DEFAULT_BUILT_IN_PROVIDERS, resolveProviderDescriptor } from "../lib/alertProviders";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import { buildSigmaStudioDevPreviewHandlers } from "./devPreviewSigma";
import {
  buildTrioDevPreviewHandlers,
  DEV_PREVIEW_HEALTH_CARDS,
  DEV_PREVIEW_SETTINGS_CATEGORIES,
} from "./devPreviewTrio";
import type {
  ActiveRunInfo, AdminControlledSettingItem, AiModelsCatalog, AiTriageAssessment,
  AlertNote, AlertQueueItem, AlertTriageThread, BootstrapState, Channel, ChatGroup, ChatMessage,
  ChatToolConfig, CloseoutActionResult, CommitLearningProposalsResult, ConnectorHealthCard,
  CustomProviderConfig, DiscoveredTenant, EmailEvidence, ForensicAuditLog, LearningProposalCard,
  NormalizedAlertEvidence, Persona, ProposedLearningItem, ProviderDescriptor, QueueUiPrefs,
  ShareScope, SigmaLibraryEntry, SocLearningEntry, StructuredSettingsPayload, ToolDefinition,
} from "../types";

const shouldActivate =
  import.meta.env.DEV && typeof window !== "undefined" &&
  !("__TAURI_INTERNALS__" in window) && new URLSearchParams(window.location.search).has("preview");

if (shouldActivate) installDevPreviewIpc();

function buildSyntheticTriage(alert: AlertQueueItem): AiTriageAssessment {
  const email = alert.evidence?.email;
  const isEmail = alert.evidence?.ui_card_type === "email_security" || Boolean(email);
  const isSim = Boolean(email?.is_simulated_phish);
  const authFailed = Boolean(email && (email.auth.spf === "fail" || email.auth.dmarc === "fail" || email.auth.spf === "softfail"));
  const sev = alert.severity.toLowerCase();
  const verdict = isSim ? "false_positive" : sev === "critical" || sev === "high" || authFailed ? "true_positive" : sev === "low" ? "false_positive" : "suspicious";
  const confidence = isSim ? 99 : verdict === "true_positive" ? 93 : verdict === "false_positive" ? 91 : 82;
  const isKb4 = alert.source === "knowbe4_phisher";
  const isCp = alert.source === "checkpoint_harmony_email";
  const isS1 = alert.source === "sentinel_one";
  const isRf = alert.source === "recorded_future";
  const recDisp = isKb4 ? (isSim ? "clean" : verdict === "true_positive" ? "threat" : "spam") : verdict === "true_positive" ? "true_positive" : verdict === "false_positive" ? "false_positive" : "benign_positive";
  const recAct = isKb4 ? (isSim ? "close_clean" : verdict === "true_positive" ? "close_threat_phishrip" : "close_spam") : isCp ? (verdict === "true_positive" ? "close_malicious_keep_quarantined" : "restore") : isS1 ? (verdict === "true_positive" ? "resolve_tp" : "resolve_fp") : isRf ? (verdict === "true_positive" ? "resolve_confirmed" : "dismiss_no_action") : verdict === "true_positive" ? "close_true_positive" : "close_false_positive";
  const iocPreview = alert.entities.slice(0, 3).join(", ") || alert.external_id;
  const steps = isEmail
    ? [
        { label: "Email Auth Alignment", outcome: authFailed ? "fail" : "pass", detail: `SPF=${email?.auth.spf ?? "none"}, DKIM=${email?.auth.dkim ?? "none"}, DMARC=${email?.auth.dmarc ?? "none"}` },
        { label: "Link & Attachment Scan", outcome: (email?.links.length ?? 0) > 0 && !isSim ? "fail" : "pass", detail: `${email?.links.length ?? 0} link(s), ${email?.attachments.length ?? 0} attachment(s) inspected` },
        { label: "Tenant SOC Memory", outcome: isSim ? "pass" : "info", detail: `Checked baselines for tenant ${alert.tenant_id || "default"}` },
      ]
    : [
        { label: "Entity Correlation", outcome: verdict === "true_positive" ? "fail" : "pass", detail: `Correlated ${iocPreview} across 7d tenant ${alert.tenant_id || "default"} logs` },
        { label: "Passive OSINT Check", outcome: verdict === "true_positive" ? "fail" : "pass", detail: verdict === "true_positive" ? "Malicious threat sightings found" : "0 malicious OSINT hits" },
      ];
  return {
    status: "ready", verdict, confidence,
    executive_summary: `${alert.title} in tenant ${alert.tenant_id || "default"} assessed as ${verdict.replace(/_/g, " ")} (${confidence}% confidence).`,
    reasoning_steps: steps, recommended_disposition: recDisp, recommended_status: isS1 ? "resolved" : "closed",
    recommended_action_id: recAct, recommended_actions: [recAct],
    draft_closeout_note: `Summary: Reviewed ${alert.external_id} (${alert.title}) for tenant ${alert.tenant_id || "default"}.\nEvidence: ${iocPreview}; ${steps[0].detail}.\nDisposition: Closing as ${recDisp.replace(/_/g, " ")} via ${recAct}.`,
    matched_memory_ids: verdict === "false_positive" && alert.tenant_id === "acme-corp" ? ["kn_1"] : [],
    similar_alert_ids: [], triaged_at: new Date().toISOString(),
  };
}

function parseRawEml(raw: string): { subject: string; email: EmailEvidence; entities: string[] } {
  const splitIdx = raw.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? raw.slice(0, splitIdx) : raw;
  const bodyBlock = splitIdx >= 0 ? raw.slice(splitIdx).trim() : "";
  const headers: Array<[string, string]> = [];
  for (const line of headerBlock.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
    if (m) headers.push([m[1], m[2].trim()]);
  }
  const hdr = (name: string) => headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1] ?? "";
  const fromRaw = hdr("From");
  const fromEmail = fromRaw.match(/<([^>]+)>/)?.[1] ?? fromRaw;
  const fromName = fromRaw.includes("<") ? fromRaw.split("<")[0].replace(/"/g, "").trim() : "";
  const recipients = hdr("To").split(",").map((s) => s.trim()).filter(Boolean);
  const authHdr = hdr("Authentication-Results").toLowerCase();
  const spf = authHdr.match(/spf=([a-z]+)/)?.[1] ?? "none";
  const dkim = authHdr.match(/dkim=([a-z]+)/)?.[1] ?? "none";
  const dmarc = authHdr.match(/dmarc=([a-z]+)/)?.[1] ?? "none";
  const subject = hdr("Subject") || "Imported Email Alert";
  const links = (bodyBlock.match(/hxxps?:\/\/[^\s<>")]+/gi) ?? []).map((u) => ({
    display_url: u, final_domain: u.replace(/^hxxps?:\/\//i, "").split("/")[0] || "unknown.example",
    domain_age_days: 3, verdict: "suspicious", detections: "8/90",
  }));
  const isSimulated = headers.some(([k]) => k.toLowerCase() === "x-phish-test");
  const email: EmailEvidence = {
    message_id: hdr("Message-ID") || null, sender_email: fromEmail || "unknown@sender.example",
    sender_display_name: fromName || null, sender_domain: fromEmail.includes("@") ? fromEmail.split("@")[1] : null,
    return_path: hdr("Return-Path").replace(/[<>]/g, "") || null, reply_to: hdr("Reply-To") || null,
    recipients, cc: [], subject, auth: { spf, dkim, dmarc },
    threat_type: isSimulated ? "Simulated Phish" : spf === "fail" || dmarc === "fail" ? "Phishing" : "User Reported",
    detecting_engine: "SOCLens EML Parser", quarantine_status: "imported",
    pab_reported: false, is_simulated_phish: isSimulated, attachments: [], links, headers,
    body_preview: bodyBlock.slice(0, 360) || null,
  };
  return { subject, email, entities: [email.sender_email, ...recipients, ...links.map((l) => l.final_domain)].filter(Boolean) };
}

function seedQueueAlerts(now: string): AlertQueueItem[] {
  const mk = (
    base: Pick<AlertQueueItem, "id" | "source" | "source_label" | "source_category" | "title" | "severity" | "status" | "assignee" | "tenant_id" | "entities" | "summary" | "occurred_at" | "unread" | "fingerprint" | "raw_json"> & {
      status_label?: string;
      disposition_label?: string;
      notes?: AlertNote[];
      ai_triage: AiTriageAssessment;
      evidence: NormalizedAlertEvidence;
    },
  ): AlertQueueItem => ({
    workspace_id: "ws_default", external_id: base.id, disposition: "undetermined",
    updated_at: now, closeout_note: "", notes: [], ...base,
  });

  return [
    mk({
      id: "ES-NOTABLE-4821", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
      fingerprint: "splunk_es:acme-corp:ps-cradle-203", title: "Encoded PowerShell Cradle Connecting to 203.0.113.42",
      severity: "high", status: "in_progress", assignee: "analyst.demo", tenant_id: "acme-corp", unread: true, occurred_at: "2026-12-06T13:45:00Z",
      entities: ["WS-FIN-042.example.com", "203.0.113.42", "j.doe@acme.com"],
      summary: "powershell.exe spawned by winword.exe with -EncodedCommand downloading stage-2 payload from 203.0.113.42.",
      raw_json: { rule_name: "Endpoint - Encoded PowerShell Download Cradle", src_ip: "198.51.100.10", dest_ip: "203.0.113.42", user: "j.doe", customer_code: "acme-corp" },
      notes: [
        { id: "es_note_1", title: "Initial ES Triage", text: "Confirmed winword.exe parent spawned powershell.exe -enc on WS-FIN-042.example.com.", author: "analyst.demo", created_at: "2026-12-06T13:50:00Z", source: "splunk_es", kind: "note" },
      ],
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 93,
        executive_summary: "winword.exe spawned an encoded PowerShell download cradle on WS-FIN-042.example.com reaching known C2 IP 203.0.113.42. No lateral spread observed.",
        reasoning_steps: [
          { label: "Parent-Child Anomaly", outcome: "fail", detail: "winword.exe -> powershell.exe -enc on WS-FIN-042.example.com" },
          { label: "OSINT 203.0.113.42", outcome: "fail", detail: "Flagged malicious C2 across 3 threat feeds" },
          { label: "7d Lateral Sweep", outcome: "pass", detail: "0 SMB/WinRM sessions from j.doe@acme.com" },
        ],
        recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
        draft_closeout_note: "Confirmed true positive macro-triggered PowerShell cradle on WS-FIN-042.example.com (j.doe@acme.com) contacting C2 203.0.113.42. Isolated to one host; escalated for containment.",
        matched_memory_ids: [], similar_alert_ids: ["ES-NOTABLE-4859"], triaged_at: now,
      },
      evidence: {
        ui_card_type: "siem_notable",
        endpoint: { hostname: "WS-FIN-042.example.com", os_name: "Windows 11 Enterprise", os: "Windows 11 Enterprise", username: "j.doe@acme.com", user: "j.doe@acme.com", process_name: "powershell.exe", parent_process: "winword.exe", command_line: "powershell.exe -nop -w hidden -enc SQBFAFgA...", process_tree: ["explorer.exe", "winword.exe", "powershell.exe"] },
        network: { src_ip: "198.51.100.10", src_port: 54112, src_host: "WS-FIN-042.example.com", dest_ip: "203.0.113.42", dest_port: 443, dest_host: "c2-stage2.example", protocol: "TCP", direction: "outbound", action: "allowed", bytes_out: 18420, event_count: 3, rule_name: "Endpoint - Encoded PowerShell Download Cradle", search_name: "Endpoint - Encoded PowerShell Download Cradle", mitre_techniques: ["T1059.001", "T1071.001"] },
        facts: [{ label: "Tenant", value: "acme-corp", group: "overview" }, { label: "MITRE", value: "T1059.001, T1071.001", group: "overview" }],
        observables: [
          { kind: "host", value: "WS-FIN-042.example.com", role: "src_host", reputation: "suspicious", detail: "Finance workstation" },
          { kind: "ip", value: "203.0.113.42", role: "dest_ip", reputation: "malicious", detail: "C2 beacon (11/94 VT)" },
          { kind: "email", value: "j.doe@acme.com", role: "actor", reputation: "benign", detail: "Active AD user" },
        ],
      },
    }),
    mk({
      id: "ES-NOTABLE-4859", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
      fingerprint: "splunk_es:acme-corp:vuln-scan-10-85", title: "Authorized Vulnerability Scanner Lateral Port Sweep from 10.85.15.88",
      severity: "medium", status: "new", assignee: "", tenant_id: "acme-corp", unread: true, occurred_at: "2026-12-06T13:52:00Z",
      entities: ["10.85.15.88", "10.85.20.108", "marcus.chen@acme.com"],
      summary: "Source 10.85.15.88 triggered 11 denied TCP SYN probes against 10.85.20.108 during scheduled scanner window.",
      raw_json: { rule_name: "Network - Unauthorized Lateral Scan", src_ip: "10.85.15.88", dest_ip: "10.85.20.108", user: "marcus.chen", customer_code: "acme-corp" },
      ai_triage: {
        status: "ready", verdict: "false_positive", confidence: 96,
        executive_summary: "Internal scanner 10.85.15.88 (marcus.chen) ran scheduled port sweep against 10.85.20.108. Matches approved acme-corp scanner baseline (kn_1) with 0 sessions.",
        reasoning_steps: [
          { label: "RFC1918 Asset Check", outcome: "pass", detail: "10.85.15.88 registered internal scanner in acme-corp" },
          { label: "Tenant FP Memory", outcome: "pass", detail: "Matches approved SOC knowledge entry kn_1" },
        ],
        recommended_disposition: "false_positive", recommended_status: "closed", recommended_action_id: "close_false_positive", recommended_actions: ["close_false_positive"],
        draft_closeout_note: "Denied lateral scan from 10.85.15.88 to 10.85.20.108 in acme-corp matches authorized vulnerability scanner window (marcus.chen). 0 established sessions; closing false positive.",
        matched_memory_ids: ["kn_1"], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "siem_notable",
        network: { src_ip: "10.85.15.88", src_host: "vuln-scan-01.acme.com", dest_ip: "10.85.20.108", dest_host: "app-08.acme.com", dest_port: 445, protocol: "TCP", direction: "internal", action: "blocked", event_count: 11, rule_name: "Network - Unauthorized Lateral Scan", search_name: "Network - Unauthorized Lateral Scan", mitre_techniques: ["T1046"] },
        facts: [{ label: "Tenant", value: "acme-corp", group: "overview" }, { label: "Ports", value: "22, 135, 445, 3389 (11 denied)", group: "overview" }],
        observables: [
          { kind: "ip", value: "10.85.15.88", role: "src_ip", reputation: "benign", detail: "Authorized internal scanner" },
          { kind: "ip", value: "10.85.20.108", role: "dest_ip", reputation: "benign", detail: "Internal app server" },
          { kind: "user", value: "marcus.chen@acme.com", role: "actor", reputation: "benign", detail: "SecOps Eng · AD Active" },
        ],
      },
    }),
    mk({
      id: "S1-THREAT-9014", source: "sentinel_one", source_label: "SentinelOne", source_category: "edr",
      fingerprint: "sentinel_one:globex-eu:lsass-minidump", title: "Suspicious LSASS Memory Read via comsvcs.dll MiniDump",
      severity: "critical", status: "new", assignee: "", tenant_id: "globex-eu", unread: true, occurred_at: "2026-12-06T13:55:00Z",
      entities: ["SRV-APP-19.example.com", "198.51.100.10", "svc-deploy@fabrikam.com"],
      summary: "rundll32.exe invoked comsvcs.dll,MiniDump targeting lsass.exe PID 712 on SRV-APP-19.example.com.",
      raw_json: { agent_name: "SRV-APP-19.example.com", process: "rundll32.exe", target: "lsass.exe", site: "globex-eu-prod" },
      notes: [
        { id: "s1_note_1", text: "ActiveEDR terminated rundll32.exe; rotating svc-deploy credentials.", author: "tier2.lead", created_at: "2026-12-06T13:58:00Z", source: "sentinel_one", kind: "note" },
      ],
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 97,
        executive_summary: "Active credential dumping attempt via comsvcs.dll MiniDump targeting lsass.exe on SRV-APP-19.example.com. S1 killed process; credential rotation recommended.",
        reasoning_steps: [
          { label: "Command Line", outcome: "fail", detail: "rundll32.exe comsvcs.dll, MiniDump 712 C:\\Temp\\d.dmp full" },
          { label: "S1 Mitigation", outcome: "warn", detail: "Child killed by ActiveEDR; parent cmd.exe still active" },
        ],
        recommended_disposition: "true_positive", recommended_status: "resolved", recommended_action_id: "resolve_tp", recommended_actions: ["resolve_tp"],
        draft_closeout_note: "Confirmed true positive LSASS credential dumping via comsvcs.dll MiniDump on SRV-APP-19.example.com (svc-deploy@fabrikam.com). Process terminated by S1; escalated for credential rotation.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "SRV-APP-19.example.com", agent_id: "s1-ag-9014", os_name: "Windows Server 2022", os: "Windows Server 2022", username: "svc-deploy@fabrikam.com", user: "svc-deploy@fabrikam.com", process_name: "rundll32.exe", parent_process: "cmd.exe", command_line: "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Temp\\d.dmp full", sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", mitigation_status: "mitigated", classification: "Trojan / Credential Access", site_name: "globex-eu-prod", network_status: "connected", is_isolated: false, process_tree: ["services.exe", "wmiprvse.exe", "cmd.exe", "rundll32.exe"] },
        facts: [{ label: "Site", value: "globex-eu-prod", group: "overview" }, { label: "MITRE", value: "T1003.001", group: "overview" }],
        observables: [
          { kind: "host", value: "SRV-APP-19.example.com", role: "endpoint", reputation: "malicious", detail: "Credential access attempt" },
          { kind: "ip", value: "198.51.100.10", role: "src_ip", reputation: "suspicious", detail: "Remote WMI trigger" },
        ],
      },
    }),
    mk({
      id: "S1-THREAT-9042", source: "sentinel_one", source_label: "SentinelOne", source_category: "edr",
      fingerprint: "sentinel_one:acme-corp:it-diag-tool", title: "Unsigned Internal IT Diagnostic Utility Blocked on Finance Host",
      severity: "low", status: "new", assignee: "", tenant_id: "acme-corp", unread: false, occurred_at: "2026-12-06T13:30:00Z",
      entities: ["WS-FIN-018.example.com", "it-ops@acme.com"],
      summary: "Internal helpdesk utility acme-netdiag.exe triggered heuristic unsigned-binary alert during ticket troubleshooting.",
      raw_json: { agent_name: "WS-FIN-018.example.com", process: "acme-netdiag.exe", user: "it-ops", site: "acme-corp-hq" },
      ai_triage: {
        status: "ready", verdict: "false_positive", confidence: 92,
        executive_summary: "Known internal network diagnostics tool launched by it-ops@acme.com during active IT ticket. Zero external C2 or persistence observed.",
        reasoning_steps: [
          { label: "Path Check", outcome: "warn", detail: "Unsigned binary from \\\\filesrv.acme.com\\it-tools\\" },
          { label: "Behavior Check", outcome: "pass", detail: "Local DNS/ping only; 0 persistence hooks" },
        ],
        recommended_disposition: "false_positive", recommended_status: "resolved", recommended_action_id: "resolve_fp", recommended_actions: ["resolve_fp"],
        draft_closeout_note: "Verified internal IT diagnostics utility (acme-netdiag.exe) launched by it-ops@acme.com on WS-FIN-018.example.com. Benign network checks only; resolving false positive.",
        matched_memory_ids: ["kn_1"], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "WS-FIN-018.example.com", agent_id: "s1-ag-9042", os_name: "Windows 11 Enterprise", os: "Windows 11 Enterprise", username: "it-ops@acme.com", user: "it-ops@acme.com", process_name: "acme-netdiag.exe", parent_process: "explorer.exe", command_line: "acme-netdiag.exe --dns-check", mitigation_status: "not_mitigated", classification: "PUA", site_name: "acme-corp-hq", network_status: "connected", is_isolated: false, process_tree: ["explorer.exe", "acme-netdiag.exe"] },
        facts: [{ label: "Site", value: "acme-corp-hq", group: "overview" }],
        observables: [{ kind: "host", value: "WS-FIN-018.example.com", role: "endpoint", reputation: "benign", detail: "Managed finance laptop" }],
      },
    }),
    mk({
      id: "CP-EMAIL-3104", source: "checkpoint_harmony_email", source_label: "Check Point Harmony Email", source_category: "email_security",
      fingerprint: "checkpoint_harmony_email:acme-corp:wire-q4-spoof", title: "[Phishing] URGENT: Updated Q4 Wire Transfer Instructions",
      severity: "high", status: "new", assignee: "", tenant_id: "acme-corp", unread: true, occurred_at: "2026-12-06T14:04:00Z",
      entities: ["billing@lookalike-acme.example", "ap-team@acme.com", "login-verify.example"],
      summary: "Spoofed executive billing email with failed SPF/DMARC, HTML credential harvester attachment, and 2d-old phishing domain.",
      raw_json: { eventId: "CP-EMAIL-3104", customerId: "acme-corp", type: "Phishing", state: "Quarantined", saas: "office365_emails" },
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 96,
        executive_summary: "High-confidence BEC and credential phish impersonating Acme Billing. SPF/DMARC failed, Reply-To diverts externally, and login-verify.example (2d old) flagged 14/90.",
        reasoning_steps: [
          { label: "SPF/DKIM/DMARC", outcome: "fail", detail: "SPF fail, DKIM none, DMARC fail (p=reject)" },
          { label: "Link Reputation", outcome: "fail", detail: "login-verify.example age 2d; 14/90 phishing detections" },
          { label: "Attachment Scan", outcome: "fail", detail: "Wire_Q4_Details.html obfuscated credential form" },
          { label: "Quarantine State", outcome: "pass", detail: "Held in Harmony quarantine; 0 clicks" },
        ],
        recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_malicious_keep_quarantined", recommended_actions: ["close_malicious_keep_quarantined"],
        draft_closeout_note: "Confirmed true positive BEC/credential phishing from billing@lookalike-acme.example targeting ap-team@acme.com. SPF/DMARC failed and login-verify.example flagged 14/90 malicious. Keeping quarantined in Harmony Email.",
        matched_memory_ids: [], similar_alert_ids: ["PP-TAP-8802"], triaged_at: now,
      },
      evidence: {
        ui_card_type: "email_security",
        email: {
          message_id: "<wire-q4-3104@lookalike-acme.example>", sender_email: "billing@lookalike-acme.example", sender_display_name: "Acme Billing Desk", sender_domain: "lookalike-acme.example",
          return_path: "bounce@bulk-sender.example", reply_to: "paydesk@external-mail.example", recipients: ["ap-team@acme.com", "cfo-assistant@acme.com"], cc: [],
          subject: "URGENT: Updated Q4 Wire Transfer Instructions", auth: { spf: "fail", dkim: "none", dmarc: "fail" },
          threat_type: "Phishing / BEC", detecting_engine: "Harmony Anti-Phishing ML", quarantine_status: "quarantined", pab_reported: false, is_simulated_phish: false,
          attachments: [{ filename: "Wire_Q4_Details.html", content_type: "text/html", size_bytes: 42180, sha256: "a8f3c21980b1d4567e9980a1c2d3e4f50123456789abcdef0123456789ab91d2", verdict: "malicious" }],
          links: [{ display_url: "hxxps://login-verify.example/auth", final_domain: "login-verify.example", domain_age_days: 2, verdict: "malicious", detections: "14/90" }],
          headers: [["Return-Path", "bounce@bulk-sender.example"], ["Reply-To", "paydesk@external-mail.example"], ["Authentication-Results", "spf=fail dkim=none dmarc=fail"]],
          body_preview: "Please review the attached updated Q4 supplier banking details and authenticate at the settlement portal prior to 17:00 UTC.",
        },
        facts: [{ label: "SaaS", value: "Microsoft 365 Mail", group: "overview" }, { label: "Quarantine", value: "Held (0 exposed)", group: "overview" }],
        observables: [
          { kind: "email", value: "billing@lookalike-acme.example", role: "sender", reputation: "malicious", detail: "Lookalike domain (2d old)" },
          { kind: "domain", value: "login-verify.example", role: "link", reputation: "malicious", detail: "14/90 phishing detections" },
          { kind: "email", value: "ap-team@acme.com", role: "recipient", reputation: "benign", detail: "Protected finance alias" },
        ],
      },
    }),
    mk({
      id: "CP-EMAIL-3118", source: "checkpoint_harmony_email", source_label: "Check Point Harmony Email", source_category: "email_security",
      fingerprint: "checkpoint_harmony_email:acme-corp:cpa-audit-pdf", title: "[Restore Request] Quarterly Audit PDF from External CPA Partner",
      severity: "low", status: "new", assignee: "", tenant_id: "acme-corp", unread: false, occurred_at: "2026-12-06T13:18:00Z",
      entities: ["audit-partner@contoso.com", "controller@acme.com"],
      summary: "User requested release of password-protected Q4 audit PDF quarantined by strict archive inspection rule.",
      raw_json: { eventId: "CP-EMAIL-3118", customerId: "acme-corp", type: "Restore Request", state: "Quarantined" },
      ai_triage: {
        status: "ready", verdict: "false_positive", confidence: 91,
        executive_summary: "Legitimate partner email from audit-partner@contoso.com passed SPF, DKIM, and DMARC alignment. Quarantined by encrypted PDF policy; safe to restore.",
        reasoning_steps: [
          { label: "SPF/DKIM/DMARC", outcome: "pass", detail: "SPF pass, DKIM pass, DMARC pass (contoso.com)" },
          { label: "Attachment Scan", outcome: "pass", detail: "Q4_Audit_Summary.pdf clean" },
        ],
        recommended_disposition: "false_positive", recommended_status: "closed", recommended_action_id: "restore", recommended_actions: ["restore"],
        draft_closeout_note: "Verified expected Q4 audit draft from audit-partner@contoso.com to controller@acme.com. SPF/DKIM/DMARC aligned and PDF clean; restoring from quarantine.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "email_security",
        email: {
          message_id: "<audit-q4-3118@contoso.com>", sender_email: "audit-partner@contoso.com", sender_display_name: "Contoso CPA Audit", sender_domain: "contoso.com",
          return_path: "audit-partner@contoso.com", reply_to: null, recipients: ["controller@acme.com"], cc: [],
          subject: "Q4 External Audit Draft — Encrypted PDF", auth: { spf: "pass", dkim: "pass", dmarc: "pass" },
          threat_type: "Policy Quarantine", detecting_engine: "Harmony File Policy", quarantine_status: "quarantined", pab_reported: false, is_simulated_phish: false,
          attachments: [{ filename: "Q4_Audit_Summary.pdf", content_type: "application/pdf", size_bytes: 284900, sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", verdict: "clean" }],
          links: [], headers: [["Authentication-Results", "spf=pass dkim=pass dmarc=pass"]],
          body_preview: "Attached is the Q4 draft audit package as discussed on this morning's call.",
        },
        facts: [{ label: "Restore Reason", value: "Expected partner audit draft", group: "overview" }],
        observables: [{ kind: "email", value: "audit-partner@contoso.com", role: "sender", reputation: "benign", detail: "Verified CPA domain" }],
      },
    }),
    mk({
      id: "KB4-PHISH-7721", source: "knowbe4_phisher", source_label: "KnowBe4 PhishER", source_category: "email_security",
      fingerprint: "knowbe4_phisher:fin-204:m365-pwd-expiry", title: "[PAB Report] Action Required: Microsoft 365 Password Expiry Notice",
      severity: "high", status: "new", assignee: "", tenant_id: "fin-204", unread: true, occurred_at: "2026-12-06T14:01:00Z",
      entities: ["it-notice@m365-alert.example", "r.silva@fabrikam.com", "m365-reset-portal.example"],
      summary: "User reported suspicious M365 password expiry prompt via PAB. PhishML scored 95% THREAT; NOT a KnowBe4 simulation.",
      raw_json: { id: "KB4-PHISH-7721", tenantId: "fin-204", pabReported: true, phishml: { verdict: "THREAT", score: 0.95 } },
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 95,
        executive_summary: "Genuine credential harvesting phish reported via KnowBe4 PAB (no X-PHISH-TEST header). Recommend closing THREAT + PhishRIP purge across fin-204.",
        reasoning_steps: [
          { label: "KMSAT Sim Check", outcome: "fail", detail: "No X-PHISH-TEST header; not a scheduled campaign" },
          { label: "SPF/DKIM/DMARC", outcome: "fail", detail: "SPF softfail, DKIM none, DMARC fail" },
          { label: "PhishML & Link", outcome: "fail", detail: "PhishML 95% THREAT; m365-reset-portal.example 12/90" },
        ],
        recommended_disposition: "threat", recommended_status: "closed", recommended_action_id: "close_threat_phishrip", recommended_actions: ["close_threat_phishrip", "close_threat"],
        draft_closeout_note: "Confirmed true positive M365 credential phish reported via PAB by r.silva@fabrikam.com (not a KMSAT sim). Closing as THREAT and triggering PhishRIP purge on sender+subject.",
        matched_memory_ids: [], similar_alert_ids: ["KB4-PHISH-7745"], triaged_at: now,
      },
      evidence: {
        ui_card_type: "email_security",
        email: {
          message_id: "<m365-exp-7721@m365-alert.example>", sender_email: "it-notice@m365-alert.example", sender_display_name: "M365 Account Security", sender_domain: "m365-alert.example",
          return_path: "bounces@maildrop.example", reply_to: "support@harvest-desk.example", recipients: ["r.silva@fabrikam.com"], cc: [],
          subject: "Action Required: Microsoft 365 Password Expires in 2 Hours", auth: { spf: "softfail", dkim: "none", dmarc: "fail" },
          threat_type: "Credential Phishing", detecting_engine: "KnowBe4 PhishML (95%)", quarantine_status: "delivered", pab_reported: true, is_simulated_phish: false,
          attachments: [], links: [{ display_url: "hxxps://m365-reset-portal.example/login", final_domain: "m365-reset-portal.example", domain_age_days: 1, verdict: "malicious", detections: "12/90" }],
          headers: [["X-PhishER-PAB", "true"], ["Authentication-Results", "spf=softfail dkim=none dmarc=fail"]],
          body_preview: "Your corporate Microsoft 365 password expires today. Confirm login immediately to retain access.",
        },
        facts: [{ label: "PAB Reporter", value: "r.silva@fabrikam.com (0% click rate)", group: "overview" }, { label: "PhishRIP", value: "Sender + Subject ready", group: "overview" }],
        observables: [
          { kind: "domain", value: "m365-reset-portal.example", role: "link", reputation: "malicious", detail: "1d old harvester" },
          { kind: "email", value: "it-notice@m365-alert.example", role: "sender", reputation: "malicious", detail: "Spoofed M365 sender" },
        ],
      },
    }),
    mk({
      id: "KB4-PHISH-7745", source: "knowbe4_phisher", source_label: "KnowBe4 PhishER", source_category: "email_security",
      fingerprint: "knowbe4_phisher:fin-204:kmsat-sim-q4", title: "[PAB Report] Q4 Benefits Open Enrollment Reminder (KnowBe4 Simulation)",
      severity: "low", status: "new", assignee: "", tenant_id: "fin-204", unread: false, occurred_at: "2026-12-06T13:10:00Z",
      entities: ["hr-sim@training.example", "d.kim@fabrikam.com"],
      summary: "User reported authorized KnowBe4 KMSAT simulated phishing test via PAB. X-PHISH-TEST header verified.",
      raw_json: { id: "KB4-PHISH-7745", tenantId: "fin-204", pabReported: true, isSimulated: true },
      ai_triage: {
        status: "ready", verdict: "false_positive", confidence: 99,
        executive_summary: "Verified KnowBe4 KMSAT awareness phishing simulation (X-PHISH-TEST matched campaign #Q4-2026). Instant Clean closeout recommended.",
        reasoning_steps: [{ label: "KMSAT Sim Header", outcome: "pass", detail: "X-PHISH-TEST: kmsat-campaign-2026q4 verified" }],
        recommended_disposition: "clean", recommended_status: "closed", recommended_action_id: "close_clean", recommended_actions: ["close_clean"],
        draft_closeout_note: "Verified authorized KnowBe4 KMSAT phishing simulation (X-PHISH-TEST confirmed). User d.kim@fabrikam.com reported via PAB; closing CLEAN.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "email_security",
        email: {
          message_id: "<sim-q4-7745@training.example>", sender_email: "hr-sim@training.example", sender_display_name: "HR Benefits Portal", sender_domain: "training.example",
          return_path: "sim@training.example", reply_to: null, recipients: ["d.kim@fabrikam.com"], cc: [],
          subject: "Q4 Benefits Open Enrollment — Action Needed", auth: { spf: "pass", dkim: "pass", dmarc: "pass" },
          threat_type: "Simulated Phish", detecting_engine: "KnowBe4 KMSAT", quarantine_status: "delivered", pab_reported: true, is_simulated_phish: true,
          attachments: [], links: [{ display_url: "hxxps://training-landing.example/sim/q4", final_domain: "training-landing.example", domain_age_days: 920, verdict: "benign", detections: "0/90" }],
          headers: [["X-PHISH-TEST", "kmsat-campaign-2026q4"], ["X-PhishER-PAB", "true"]],
          body_preview: "Simulated awareness test: confirm your Q4 benefits selection before Friday.",
        },
        facts: [{ label: "Campaign", value: "KMSAT Q4 Benefits Sim", group: "overview" }],
        observables: [{ kind: "email", value: "hr-sim@training.example", role: "sender", reputation: "benign", detail: "Authorized simulation" }],
      },
    }),
    mk({
      id: "RF-ALERT-5510", source: "recorded_future", source_label: "Recorded Future", source_category: "threat_intel",
      fingerprint: "recorded_future:acme-corp:typosquat-portal", title: "Brand Impersonation Domain login-acme-portal.example Registered with MX",
      severity: "high", status: "new", assignee: "", tenant_id: "acme-corp", unread: true, occurred_at: "2026-12-06T12:40:00Z",
      entities: ["login-acme-portal.example", "203.0.113.88"],
      summary: "Recorded Future Brand Intelligence detected typosquat domain login-acme-portal.example with active TLS cert and MX records.",
      raw_json: { alert_id: "RF-ALERT-5510", risk_score: 86, domain: "login-acme-portal.example", ip: "203.0.113.88" },
      notes: [
        { id: "rf_note_1", text: "Submitted registrar abuse takedown for login-acme-portal.example.", author: "cti.ops", created_at: "2026-12-06T12:55:00Z", source: "recorded_future", kind: "review_note" },
      ],
      ai_triage: {
        status: "ready", verdict: "suspicious", confidence: 84,
        executive_summary: "Newly registered typosquat domain login-acme-portal.example (RF Risk 86/99) hosts cloned SSO template and MX record. 0 internal hits; recommend DNS block.",
        reasoning_steps: [
          { label: "RF Risk Score", outcome: "fail", detail: "Score 86/99 — Brand Impersonation + TLS Cert" },
          { label: "Internal DNS Sweep", outcome: "pass", detail: "0 internal hits in acme-corp over 7d" },
        ],
        recommended_disposition: "true_positive", recommended_status: "resolved", recommended_action_id: "resolve_confirmed", recommended_actions: ["resolve_confirmed"],
        draft_closeout_note: "Confirmed typosquat domain login-acme-portal.example (203.0.113.88, RF risk 86) impersonating acme.com. Zero internal visits; submitted DNS block & takedown.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: now,
      },
      evidence: {
        ui_card_type: "threat_intel",
        network: { dest_ip: "203.0.113.88", dest_host: "login-acme-portal.example", dest_domain: "login-acme-portal.example", rule_name: "RF Brand Intelligence", mitre_techniques: ["T1583.001"] },
        facts: [{ label: "RF Risk", value: "86 / 99", group: "overview" }, { label: "Target Brand", value: "acme.com", group: "overview" }],
        observables: [
          { kind: "domain", value: "login-acme-portal.example", role: "target", reputation: "malicious", detail: "RF Risk 86" },
          { kind: "ip", value: "203.0.113.88", role: "hosting_ip", reputation: "suspicious", detail: "ASN 64512" },
        ],
      },
    }),
    mk({
      id: "PP-TAP-8802", source: "proofpoint_tap", source_label: "Proofpoint TAP", source_category: "email_security",
      fingerprint: "proofpoint_tap:acme-corp:hr-bonus-phish", title: "[Custom Source] Blocked Click to Credential Harvester from HR Impersonator",
      severity: "medium", status: "new", assignee: "", tenant_id: "acme-corp", unread: true, occurred_at: "2026-12-06T12:25:00Z",
      entities: ["hr-benefits@spoofed-hr.example", "k.lee@acme.com", "hr-bonus-portal.example"],
      summary: "Custom declarative provider Proofpoint TAP blocked user click on spoofed HR bonus link.",
      raw_json: { GUID: "PP-TAP-8802", cluster: "acme-corp", sender: "hr-benefits@spoofed-hr.example", recipient: ["k.lee@acme.com"], subject: "Updated 2026 Bonus Schedule" },
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 90,
        executive_summary: "Proofpoint TAP blocked click by k.lee@acme.com to credential harvester hr-bonus-portal.example. Navigation stopped at rewrite proxy; no sign-in anomalies.",
        reasoning_steps: [
          { label: "TAP Click Action", outcome: "pass", detail: "URL Defense blocked navigation prior to credential entry" },
          { label: "Sender Alignment", outcome: "fail", detail: "spoofed-hr.example failed DMARC" },
        ],
        recommended_disposition: "true_positive", recommended_status: "closed", recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
        draft_closeout_note: "Confirmed spoofed HR phishing click by k.lee@acme.com blocked by Proofpoint TAP (hr-bonus-portal.example). No post-click anomalies; closing true positive.",
        matched_memory_ids: [], similar_alert_ids: ["CP-EMAIL-3104"], triaged_at: now,
      },
      evidence: {
        ui_card_type: "email_security",
        email: {
          message_id: "<hr-bonus-8802@spoofed-hr.example>", sender_email: "hr-benefits@spoofed-hr.example", sender_display_name: "HR Compensation", sender_domain: "spoofed-hr.example",
          return_path: "bounce@spoofed-hr.example", reply_to: null, recipients: ["k.lee@acme.com"], cc: [],
          subject: "Updated 2026 Bonus Schedule", auth: { spf: "fail", dkim: "none", dmarc: "fail" },
          threat_type: "Phishing Click (Blocked)", detecting_engine: "Proofpoint TAP (Custom)", quarantine_status: "blocked", pab_reported: false, is_simulated_phish: false,
          attachments: [], links: [{ display_url: "hxxps://hr-bonus-portal.example/sso", final_domain: "hr-bonus-portal.example", domain_age_days: 4, verdict: "malicious", detections: "9/90" }],
          headers: [["Authentication-Results", "spf=fail dkim=none dmarc=fail"]],
          body_preview: "Click below to review your updated 2026 compensation and bonus schedule.",
        },
        facts: [{ label: "Connector", value: "Custom Declarative (PP-TAP)", group: "overview" }],
        observables: [
          { kind: "email", value: "hr-benefits@spoofed-hr.example", role: "sender", reputation: "malicious", detail: "HR lookalike" },
          { kind: "domain", value: "hr-bonus-portal.example", role: "link", reputation: "malicious", detail: "9/90 phishing" },
        ],
      },
    }),
  ];
}

function installDevPreviewIpc(): void {
  const isEmpty = new URLSearchParams(window.location.search).has("empty");
  const now = "2026-12-06T14:10:00Z";

  const personas: Persona[] = [
    { id: "soc-investigator", name: "SOC Investigator", handle: "soc-investigator", role_title: "Lead Incident Investigator", system_prompt: "Investigate alerts methodically with Splunk SPL and S1 telemetry.", avatar_badge: "SI" },
    { id: "tier1-triage", name: "Tier 1 Triage", handle: "tier1-triage", role_title: "Queue Triage Analyst", system_prompt: "Assess alert severity, IOCs, and initial disposition.", avatar_badge: "T1" },
    { id: "threat-hunter", name: "Threat Hunter", handle: "threat-hunter", role_title: "Proactive Threat Hunter", system_prompt: "Hunt lateral movement, living-off-the-land, and persistence.", avatar_badge: "TH" },
    { id: "cti-profiler", name: "CTI Profiler", handle: "cti-profiler", role_title: "Threat Intelligence Analyst", system_prompt: "Correlate IOCs across passive OSINT and threat actor TTPs.", avatar_badge: "CT" },
    { id: "spl-engineer", name: "SPL Engineer", handle: "spl-engineer", role_title: "Detection & SPL Engineer", system_prompt: "Author optimized Splunk SPL, CIM tstats, and Sigma rules.", avatar_badge: "SP" },
    { id: "payload-auditor", name: "Payload Auditor", handle: "payload-auditor", role_title: "Script & Binary Analyst", system_prompt: "Deobfuscate PowerShell, shell scripts, and suspicious payloads.", avatar_badge: "PA" },
  ];

  const customProviders: ProviderDescriptor[] = [];
  const getAllProviders = (): ProviderDescriptor[] => [
    ...DEFAULT_BUILT_IN_PROVIDERS.map((p) => {
      if (p.id === "splunk_es") {
        return {
          ...p, configured: true,
          statuses: [
            ...p.statuses,
            { value: "6", label: "CUSTOM - Escalated to Client (Malicious)", is_closed: false, is_custom: true },
            { value: "7", label: "CUSTOM - Escalated to Client (Suspicious)", is_closed: false, is_custom: true },
            { value: "8", label: "CUSTOM - Awaiting Customer Response", is_closed: false, is_custom: true },
            { value: "9", label: "CUSTOM - Closed (SOC Verified)", is_closed: true, is_custom: true },
          ],
          dispositions: [
            { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
            { value: "disposition:2", label: "Benign Positive - Suspicious But Expected", tone: "warn" },
            { value: "disposition:3", label: "False Positive - Incorrect Analytic Logic", tone: "ok" },
            { value: "disposition:6", label: "Undetermined", tone: "neutral" },
            { value: "disposition:7", label: "CUSTOM - True Positive (Confirmed Malicious)", tone: "danger" },
            { value: "disposition:10", label: "CUSTOM - Known Noise / Tuning Needed", tone: "warn" },
          ],
        };
      }
      return { ...p, configured: p.id !== "demo" };
    }),
    ...customProviders,
  ];

  const chatGroups: ChatGroup[] = isEmpty ? [] : [{
    id: "grp_ir_active", workspace_id: "ws_default", name: "Active Investigations",
    color: "#38bdf8", owner: "analyst.demo", is_shared: true, sort_order: 1,
    is_collapsed: false, created_at: now, updated_at: now,
  }];
  const channels: Channel[] = isEmpty ? [] : [
    { id: "ch_general_hunt", workspace_id: "ws_default", slug: "general-hunt", name: "General Threat Hunt", kind: "hunt_channel", is_shared: true, share_scope: "team", shared_with: [], group_id: "grp_ir_active", sort_order: 1, owner: "analyst.demo", topic: "Correlate suspicious PowerShell & C2 beacons across acme-corp", unread_count: 0 },
    { id: "ch_dm_threat_hunter", workspace_id: "ws_default", slug: "dm-threat-hunter", name: "@threat-hunter", kind: "persona_dm", is_shared: false, share_scope: "private", shared_with: [], group_id: null, sort_order: 2, owner: "analyst.demo", topic: "Direct hunt session with Threat Hunter", persona_id: "threat-hunter", unread_count: 1 },
    { id: "ch_c2_pivot", workspace_id: "ws_default", slug: "c2-beacon-pivot", name: "C2 Beacon Pivot", kind: "incident_channel", is_shared: false, share_scope: "private", shared_with: [], group_id: "grp_ir_active", sort_order: 3, owner: "analyst.demo", topic: "Egress traffic to 203.0.113.42 & 198.51.100.10", unread_count: 0 },
  ];
  const discoveredTenants: DiscoveredTenant[] = [
    { tenant_id: "acme-corp", tenant_field: "customer_code", source: "splunk_es", last_seen_at: now },
    { tenant_id: "globex-eu", tenant_field: "customer_code", source: "sentinel_one", last_seen_at: now },
    { tenant_id: "fin-204", tenant_field: "tenant_id", source: "knowbe4_phisher", last_seen_at: now },
  ];
  const queueItems = seedQueueAlerts(now);
  const alertThreads: Record<string, AlertTriageThread[]> = Object.fromEntries(
    queueItems.map((q) => [q.id, [{ id: "default", alert_id: q.id, title: "Initial Triage", created_by: "analyst.demo", created_at: now }]]),
  );

  const messagesByScope: Record<string, ChatMessage[]> = {
    "channel:ch_general_hunt:default": [
      { id: "msg_1", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "user", author: "analyst.demo", content: "Pivot on encoded PowerShell executions contacting `203.0.113.42` in `acme-corp` over the last 24h and draft a Sigma detection.", thinking_steps: [], tool_calls: [], matched_findings: [], created_at: "2026-12-06T14:01:00Z" },
      {
        id: "msg_2", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "assistant", author: "SOC Investigator",
        content: "Found **3 matching process executions** on `WS-FIN-042.example.com` initiating outbound connections to `203.0.113.42`:\n\n| Host | User | Parent Process | Dest IP | Bytes Out |\n| --- | --- | --- | --- | --- |\n| `WS-FIN-042.example.com` | `j.doe` | `winword.exe` | `203.0.113.42` | `18,420` |\n| `WS-FIN-042.example.com` | `j.doe` | `powershell.exe` | `198.51.100.10` | `4,112` |\n\n```spl\nindex=edr customer_code=\"acme-corp\" process_name=\"powershell.exe\" CommandLine=\"*-enc*\"\n| stats count values(CommandLine) as cmds by host, user, dest_ip\n```",
        thinking_steps: ["Scoped Splunk search to tenant acme-corp", "Correlated process_create with 203.0.113.42", "Compiled Sigma rule"],
        tool_calls: [
          { tool_name: "splunk_search_oneshot", summary: "3 events returned across index=edr (142ms)", status: "ok", duration_ms: 142 },
          { tool_name: "osint_lookup_ioc", summary: "203.0.113.42 flagged malicious (C2 beacon)", status: "ok", duration_ms: 88 },
        ],
        matched_findings: ["tenant:acme-corp -> winword.exe spawning powershell.exe is high-confidence macro execution"],
        sigma_card: {
          title: "Encoded PowerShell Download Cradle", pipeline: "splunk_cim",
          spl: "index=edr Image=\"*\\\\powershell.exe\" CommandLine=\"*-enc*\" dest_ip=\"203.0.113.42\"",
          cim_tstats: "| tstats count from datamodel=Endpoint.Processes where Processes.process_name=powershell.exe by Processes.dest, Processes.user",
          savedsearch: "[SOCLens - Encoded PowerShell Cradle]\nsearch = index=edr process_name=powershell.exe",
          s1ql: "SrcProcName = 'powershell.exe' AND CmdLine ContainsAnyCase '-enc'",
        },
        created_at: "2026-12-06T14:02:00Z",
      },
    ],
    "queue:ES-NOTABLE-4821:default": [
      { id: "qmsg_1", scope_type: "queue", scope_id: "ES-NOTABLE-4821", sub_id: "default", role: "user", author: "analyst.demo", content: "Summarize blast radius for ES-NOTABLE-4821 and check if 203.0.113.42 hit other hosts.", thinking_steps: [], tool_calls: [], matched_findings: [], created_at: "2026-12-06T14:05:00Z" },
      { id: "qmsg_2", scope_type: "queue", scope_id: "ES-NOTABLE-4821", sub_id: "default", role: "assistant", author: "Tier 1 Triage", content: "Blast radius is currently isolated to `WS-FIN-042.example.com` (`j.doe@acme.com`). No lateral SMB/WinRM sessions observed to other `acme-corp` endpoints.", thinking_steps: ["Queried Splunk ES notable context", "Checked lateral movement logs for j.doe"], tool_calls: [{ tool_name: "splunk_search_oneshot", summary: "0 lateral sessions found", status: "ok", duration_ms: 96 }], matched_findings: ["WS-FIN-042.example.com -> isolate host recommended"], created_at: "2026-12-06T14:06:00Z" },
    ],
    "queue:CP-EMAIL-3104:default": [
      { id: "qmsg_cp_1", scope_type: "queue", scope_id: "CP-EMAIL-3104", sub_id: "default", role: "assistant", author: "Tier 1 Triage", content: "Checked SPF/DMARC headers and URL reputation for `CP-EMAIL-3104`: `lookalike-acme.example` failed SPF/DMARC and `login-verify.example` was registered 2 days ago (14/90 phishing). Recommend **Confirm Threat & Keep Quarantined**.", thinking_steps: ["Parsed Harmony Email headers", "Enriched login-verify.example via OSINT"], tool_calls: [{ tool_name: "osint_lookup_ioc", summary: "login-verify.example -> Malicious (14/90)", status: "ok", duration_ms: 74 }], matched_findings: ["Reply-To paydesk@external-mail.example mismatches From domain"], created_at: "2026-12-06T14:07:00Z" },
    ],
  };

  const toolConfigs: Record<string, ChatToolConfig> = {};
  const knowledge: SocLearningEntry[] = [{
    id: "kn_1", tenant_id: "acme-corp", tenant_field: "customer_code", tenant_scope: "acme-corp",
    category: "false_positive", title: "Authorized SCCM & Internal Vulnerability Scanner (10.85.15.88)",
    lesson: "10.85.15.88 runs scheduled vulnerability scans and signed SCCM inventory scripts on acme-corp subnets.",
    status: "approved", source: "splunk_es", tags: ["scanner", "sccm", "acme-corp"], created_at: now,
  }];
  const auditLogs: ForensicAuditLog[] = [{ id: "aud_1", actor: "analyst.demo", action: "splunk_search_oneshot", target: "index=edr", status: "ok", detail: "Read-only SPL guard passed", created_at: now }];
  const sigmaLibrary: SigmaLibraryEntry[] = [{ id: "sig_1", title: "Encoded PowerShell Download Cradle", level: "high", logsource: "windows/process_creation", mitre_tags: ["attack.execution", "attack.t1059.001"], source_path: "rules/ps_cradle.yml", yaml: "title: Encoded PowerShell Download Cradle\nstatus: experimental\nlevel: high" }];
  const tools: ToolDefinition[] = FALLBACK_TOOL_CATALOG;
  const adminSettings: AdminControlledSettingItem[] = [];
  let uiPrefs: { analyst_theme: string; nav_layout: string; ui_zoom: number; text_scale: number; queue_prefs?: Partial<QueueUiPrefs> } = {
    analyst_theme: "default", nav_layout: "horizontal", ui_zoom: 1, text_scale: 1,
  };
  const activeRuns: ActiveRunInfo[] = [];

  const bootstrap: BootstrapState = {
    workspaces: [{ id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "Local-first SOC workspace" }],
    active_workspace: { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "Local-first SOC workspace" },
    channels, chat_groups: chatGroups, queue_items: queueItems,
    identity: { analyst_id: "analyst.demo", display_name: "Demo Analyst", source: "os_env" },
    policy: {
      kill_switch_engaged: false, max_tool_steps: 8, learning_mode: "passive", env_tenant_fields: ["customer_code", "tenant_id"],
      auto_splunk_learning_enabled: true, auto_s1_learning_enabled: true, auto_rf_learning_enabled: false,
      auto_checkpoint_email_learning_enabled: true, auto_knowbe4_learning_enabled: true,
      auto_servicenow_learning_enabled: false, auto_xmatters_learning_enabled: false, auto_slack_learning_enabled: false,
      grafana_enabled: true, auto_grafana_learning_enabled: false, auto_salesforce_learning_enabled: false,
    },
    preferences: { minimize_to_tray: false, quit_on_close: true, desktop_notifications: true, timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true },
    branding: { app_title: "SOCLens", subtitle: "Native Threat Hunt & Triage", logo_text: "SL", accent_color: "#38bdf8", banner_text: "", banner_tone: "info" },
    settings: {
      splunk_base_url: "splunk.example.com:8089", splunk_verify_ssl: true, splunk_ca_bundle: "",
      s1_base_url: "s1.example.com", s1_verify_ssl: true, rf_base_url: "api.recordedfuture.example.com",
      llm_provider: "openai", llm_base_url: "openai.example.com/v1", llm_model: "gpt-4o",
      copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "",
      pam_provider: "none", pam_url: "", pam_mount: "", custom_fields: {},
    },
    active_runs: activeRuns, configured_secrets: [], secret_sources: {}, db_controlled_count: 0, discovered_tenants: discoveredTenants, is_admin: true, caller_role: "admin",
  };

  let nextCbId = 1;
  const callbacks = new Map<number, { fn: (data: unknown) => void; once: boolean }>();
  const eventListeners = new Map<string, Set<number>>();
  const scopeKey = (a: Record<string, unknown>) => `${String(a.scopeType ?? "channel")}:${String(a.scopeId ?? "")}:${String(a.subId ?? "default")}`;
  const emitSyncEvent = (eventType: string, extra: Record<string, unknown> = {}) => {
    const ids = eventListeners.get("workspace:sync_event");
    if (!ids) return;
    const payload = { event_type: eventType, timestamp: new Date().toISOString(), ...extra };
    for (const id of ids) callbacks.get(id)?.fn({ event: "workspace:sync_event", id, payload });
  };
  const findMessageById = (messageId: string): ChatMessage | undefined => {
    for (const list of Object.values(messagesByScope)) {
      const found = list.find((m) => m.id === messageId);
      if (found) return found;
    }
    return undefined;
  };
  const applyAlertCloseout = (
    alert: AlertQueueItem, status: string, disposition: string, comment: string, actionId = "closeout", teachKnowledge = false,
  ): CloseoutActionResult => {
    const ts = new Date().toISOString();
    alert.status = status || "closed";
    alert.disposition = disposition || alert.disposition || "undetermined";
    alert.closeout_note = comment;
    alert.closed_at = ts;
    alert.closed_by = bootstrap.identity.analyst_id;
    alert.updated_at = ts;
    alert.unread = false;
    let learning_created = false;
    if (teachKnowledge && comment.trim()) {
      knowledge.unshift({
        id: `kn_close_${Date.now()}`, tenant_id: alert.tenant_id || "acme-corp", tenant_field: "customer_code",
        tenant_scope: alert.tenant_id || "acme-corp",
        category: disposition === "false_positive" || disposition === "clean" ? "false_positive" : "incident_pattern",
        title: `${alert.external_id}: ${alert.title.slice(0, 64)}`, lesson: comment.trim(),
        status: "approved", source: alert.source, tags: [alert.source, disposition], created_at: ts,
      });
      learning_created = true;
      emitSyncEvent("knowledge_updated");
    }
    const desc = resolveProviderDescriptor(alert.source, getAllProviders());
    return {
      alert: { ...alert },
      upstream_synced: desc.supports_writeback,
      upstream_message: desc.supports_writeback
        ? `Synced "${actionId}" to ${desc.display_name} (${alert.status} / ${alert.disposition})`
        : `Closed locally in SOCLens (${alert.status} / ${alert.disposition})`,
      learning_created,
    };
  };

  const trioHandlers = buildTrioDevPreviewHandlers({
    getAlertSource: (alertId) => queueItems.find((q) => q.id === alertId)?.source,
    closeSourceAlert: ({ alertId, actionId, status, disposition, comment, confirmedSource }) => {
      const alert = queueItems.find((q) => q.id === alertId);
      if (!alert) return { closed: false, synced: false, message: `Alert ${alertId} not found.` };
      const prov = resolveProviderDescriptor(alert.source, getAllProviders());
      const spec = prov.actions.find((x) => x.id === actionId);
      const needsConfirm =
        actionId === "restore" || actionId === "close_threat_phishrip" ||
        (alert.source === "misp" && disposition === "false_positive") ||
        (alert.source === "wiz" && status === "rejected") ||
        (alert.source === "checkpoint_harmony_email" && disposition === "false_positive") ||
        spec?.risk_level === "destructive" || Boolean(spec?.requires_confirmation);
      if (needsConfirm && !confirmedSource) {
        return { closed: false, synced: false, message: `Action '${actionId}' requires explicit confirmation.` };
      }
      const res = applyAlertCloseout(alert, status, disposition, comment, actionId, false);
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return { closed: true, synced: res.upstream_synced, message: res.upstream_message };
    },
  });

  const handlers: Record<string, (a: Record<string, unknown>) => unknown> = {
    "plugin:event|listen": (a) => {
      const ev = String(a.event ?? ""); const id = Number(a.handler ?? 0);
      if (!eventListeners.has(ev)) eventListeners.set(ev, new Set());
      eventListeners.get(ev)!.add(id);
      return id;
    },
    "plugin:event|unlisten": (a) => { eventListeners.get(String(a.event ?? ""))?.delete(Number(a.eventId ?? 0)); return null; },
    "plugin:event|emit": () => null,
    get_bootstrap_state: () => structuredClone(bootstrap),
    rehydrate_settings: () => structuredClone(bootstrap),
    get_ui_prefs: () => uiPrefs,
    save_ui_prefs: (a) => {
      uiPrefs = {
        ...uiPrefs,
        analyst_theme: String(a.themeId ?? uiPrefs.analyst_theme ?? "default"),
        nav_layout: String(a.navLayout ?? uiPrefs.nav_layout ?? "horizontal"),
        ui_zoom: a.uiZoom !== undefined ? Number(a.uiZoom) : uiPrefs.ui_zoom,
        text_scale: a.textScale !== undefined ? Number(a.textScale) : uiPrefs.text_scale,
      };
      return null;
    },
    save_queue_ui_prefs: (a) => {
      const incoming = (a.prefs as Partial<QueueUiPrefs> | undefined) ?? {};
      uiPrefs = { ...uiPrefs, queue_prefs: { ...(uiPrefs.queue_prefs ?? {}), ...incoming } };
      return uiPrefs;
    },
    list_alert_providers: () => getAllProviders(),
    save_custom_provider: (a) => {
      const cfg = a.config as CustomProviderConfig;
      const base = resolveProviderDescriptor(cfg.id || cfg.display_name);
      const next: ProviderDescriptor = {
        ...base, id: cfg.id || base.id, display_name: cfg.display_name || base.display_name,
        short_badge: cfg.short_badge || base.short_badge, category: cfg.category || base.category,
        ui_card_type: cfg.ui_card_type || base.ui_card_type, accent_color: cfg.accent_color || base.accent_color,
        builtin: false, configured: true, supports_polling: Boolean(cfg.poll_url),
      };
      const idx = customProviders.findIndex((p) => p.id === next.id);
      if (idx >= 0) customProviders[idx] = next; else customProviders.push(next);
      emitSyncEvent("providers_updated");
      return next;
    },
    delete_custom_provider: (a) => {
      const idx = customProviders.findIndex((p) => p.id === String(a.providerId ?? ""));
      if (idx >= 0) customProviders.splice(idx, 1);
      emitSyncEvent("providers_updated");
      return null;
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
      if (isDestructive && !confirmed) {
        throw new Error(`Destructive action '${actionId}' requires explicit confirmation.`);
      }
      const res = applyAlertCloseout(alert, String(a.status ?? "closed"), String(a.disposition ?? "undetermined"), String(a.comment ?? ""), actionId, Boolean(a.teachKnowledge));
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
    list_chat_skills: () => DEFAULT_CHAT_SKILLS,
    list_personas: () => personas,
    upsert_persona: (a) => { const p = a.persona as Persona; const idx = personas.findIndex((x) => x.id === p.id); if (idx >= 0) personas[idx] = p; else personas.push(p); return p; },
    list_ai_models: (): AiModelsCatalog => ({
      default_provider: "openai", default_model: "gpt-4o",
      provider_defaults: { openai: "gpt-4o", anthropic: "claude-3-7-sonnet", ollama: "qwen2.5:14b" },
      providers: [
        { provider: "openai", ok: true, models: ["gpt-4o", "o3-mini"], base_url: "openai.example.com/v1" },
        { provider: "anthropic", ok: true, models: ["claude-3-7-sonnet"], base_url: "anthropic.example.com" },
      ],
    }),
    list_knowledge: (a) => knowledge.filter((k) => (!a.tenantId || k.tenant_id === a.tenantId) && (!a.statusFilter || k.status === a.statusFilter)),
    add_knowledge_entry: (a) => {
      const entry: SocLearningEntry = { id: `kn_${Date.now()}`, tenant_id: String(a.tenantId ?? "acme-corp"), tenant_field: String(a.tenantField ?? "customer_code"), tenant_scope: String(a.tenantId ?? "acme-corp"), category: String(a.category ?? "pattern"), title: String(a.title ?? "New Learning"), lesson: String(a.lesson ?? ""), status: String(a.status ?? "pending"), source: "manual", tags: (a.tags as string[]) ?? [], created_at: new Date().toISOString() };
      knowledge.unshift(entry);
      return entry;
    },
    update_knowledge_entry: (a) => {
      const item = knowledge.find((k) => k.id === a.id);
      if (!item) throw new Error(`Not found: knowledge entry ${String(a.id ?? "")} does not exist.`);
      item.category = String(a.category ?? item.category).trim() || item.category;
      item.title = String(a.title ?? item.title).trim();
      item.lesson = String(a.lesson ?? item.lesson).trim();
      item.tags = Array.isArray(a.tags) ? a.tags.map((t) => String(t).trim()).filter(Boolean) : item.tags;
      emitSyncEvent("knowledge_updated");
      return { ...item };
    },
    review_knowledge_item: (a) => { const item = knowledge.find((k) => k.id === a.id); if (item) item.status = String(a.status ?? "approved"); return null; },
    commit_learning_proposals: (a): CommitLearningProposalsResult => {
      const messageId = String(a.messageId ?? "");
      const targetStatus = String(a.targetStatus ?? "approved") === "pending" ? "pending" : "approved";
      const items = ((a.items as ProposedLearningItem[] | undefined) ?? []).filter((i) => i.selected);
      const saved_entries: SocLearningEntry[] = items.map((item, idx) => {
        const entry: SocLearningEntry = { id: `kn_${Date.now()}_${idx}`, tenant_id: item.tenant_scope === "global" ? "global" : item.tenant_id || "acme-corp", tenant_field: item.tenant_field || "customer_code", tenant_scope: item.tenant_scope === "global" ? "global" : item.tenant_id || "acme-corp", category: item.category || "pattern", title: item.title, lesson: item.lesson, status: targetStatus, source: "slash_learn_ai", tags: item.tags ?? [], created_at: new Date().toISOString() };
        knowledge.unshift(entry);
        return entry;
      });
      const msg = findMessageById(messageId);
      const updated_card: LearningProposalCard = { status: targetStatus === "pending" ? "staged" : "approved", source_summary: msg?.learning_proposal?.source_summary ?? "Chat learning", items: (a.items as ProposedLearningItem[] | undefined) ?? msg?.learning_proposal?.items ?? [], committed_ids: saved_entries.map((e) => e.id) };
      if (msg) msg.learning_proposal = updated_card;
      emitSyncEvent("knowledge_updated");
      emitSyncEvent("chat_message_updated", { message_id: messageId });
      return { saved_entries, updated_card };
    },
    dismiss_learning_proposal: (a): LearningProposalCard => {
      const messageId = String(a.messageId ?? "");
      const msg = findMessageById(messageId);
      const updated_card: LearningProposalCard = { status: "dismissed", source_summary: msg?.learning_proposal?.source_summary ?? "Chat learning", items: msg?.learning_proposal?.items ?? [], committed_ids: [] };
      if (msg) msg.learning_proposal = updated_card;
      emitSyncEvent("chat_message_updated", { message_id: messageId });
      return updated_card;
    },
    get_chat_messages: (a) => messagesByScope[scopeKey(a)] ?? [],
    get_live_chat_states: () => [],
    send_chat_message: (a) => {
      const key = scopeKey(a);
      if (!messagesByScope[key]) messagesByScope[key] = [];
      const rawPrompt = String(a.prompt ?? "").trim();
      const tenant = String(a.tenantId ?? "acme-corp");
      const userMsg: ChatMessage = { id: `msg_${Date.now()}_u`, scope_type: String(a.scopeType ?? "channel"), scope_id: String(a.scopeId ?? ""), sub_id: String(a.subId ?? "default"), role: "user", author: bootstrap.identity.analyst_id, content: rawPrompt, thinking_steps: [], tool_calls: [], matched_findings: [], created_at: new Date().toISOString() };
      const personaMatch = rawPrompt.match(/^@([a-z0-9_-]+)\s*(.*)$/is);
      const matchedPersona = personaMatch ? personas.find((p) => p.handle.toLowerCase() === personaMatch[1].toLowerCase()) : undefined;
      const effectivePrompt = matchedPersona ? (personaMatch?.[2] ?? "").trim() : rawPrompt;
      const author = matchedPersona?.name ?? "SOC Investigator";
      const skillMatch = effectivePrompt.match(/^(\/[a-z0-9_-]+)(?:\s+(.*))?$/is);
      const cmd = skillMatch ? skillMatch[1].toLowerCase() : "";
      const arg = skillMatch?.[2]?.trim() ?? "";

      let content = `Preview response for \`${rawPrompt.slice(0, 60)}\` in tenant \`${tenant}\`.`;
      const thinking_steps = matchedPersona ? [`Activated persona @${matchedPersona.handle}`] : ["Analyzed prompt in preview mode"];
      const tool_calls: ChatMessage["tool_calls"] = [];
      const matched_findings: string[] = [];
      let sigma_card: ChatMessage["sigma_card"];
      let learning_proposal: ChatMessage["learning_proposal"];

      if (cmd === "/ioc" || cmd === "/lookup") {
        const indicator = arg || "203.0.113.42";
        thinking_steps.push(`Ran 16-feed passive OSINT enrichment for ${indicator}`);
        tool_calls.push({ tool_name: "osint_lookup_ioc", summary: `16 feeds queried for ${indicator}`, status: "ok", duration_ms: 112 });
        matched_findings.push(`${indicator} -> High-confidence C2 infrastructure`);
        content = `### IOC Enrichment: \`${indicator}\`\n\n| Feed | Verdict | Confidence | Notes |\n| --- | --- | --- | --- |\n| VirusTotal | Malicious | 92/100 | 11/94 engines flagged C2 |\n| AbuseIPDB | Suspicious | 84/100 | ASN 64512 · Beacon activity |`;
      } else if (cmd === "/sigma") {
        thinking_steps.push("Compiled Sigma YAML to Splunk SPL, CIM tstats, ES savedsearch, and S1QL");
        content = `Compiled Sigma rule for \`${tenant}\`:`;
        sigma_card = { title: "Suspicious Encoded PowerShell Execution", pipeline: "splunk_cim", spl: `index=edr customer_code="${tenant}" process_name="powershell.exe" CommandLine="*-enc*"`, cim_tstats: "| tstats count from datamodel=Endpoint.Processes where Processes.process_name=powershell.exe by Processes.dest, Processes.user", savedsearch: "[SOCLens - Encoded PowerShell]\nsearch = index=edr process_name=powershell.exe", s1ql: "SrcProcName = 'powershell.exe' AND CmdLine ContainsAnyCase '-enc'" };
      } else if (cmd === "/spl") {
        const spl = arg || `index=edr customer_code="${tenant}" | stats count by host`;
        thinking_steps.push("Validated read-only SPL syntax");
        tool_calls.push({ tool_name: "splunk_search_oneshot", summary: "Read-only SPL guard passed (3 rows)", status: "ok", duration_ms: 94 });
        content = `**SPL Validated (Read-Only Guard Passed)**\n\n\`\`\`spl\n${spl}\n\`\`\``;
      } else if (cmd === "/learn") {
        const existingMsgs = messagesByScope[key] ?? [];
        const queueAlert = userMsg.scope_type === "queue" ? queueItems.find((q) => q.id === userMsg.scope_id) : undefined;
        const effectiveTenant = queueAlert?.tenant_id || tenant || "acme-corp";
        const items: ProposedLearningItem[] = [{
          proposal_id: `prop_${Date.now()}_1`, tenant_id: effectiveTenant, tenant_field: "customer_code", tenant_scope: "tenant",
          category: queueAlert ? "incident_pattern" : "pattern",
          title: arg ? `SOC Takeaway: ${arg.slice(0, 64)}` : queueAlert ? `${queueAlert.external_id}: Triage Pattern` : "Encoded PowerShell C2 Egress Pattern",
          lesson: arg || (queueAlert ? `Alert ${queueAlert.external_id} on ${queueAlert.entities[0] ?? "asset"} correlates with tenant ${effectiveTenant}.` : "winword.exe spawning powershell.exe -EncodedCommand indicates macro C2."),
          rationale: queueAlert ? `Synthesized from Queue alert ${queueAlert.external_id}.` : `Synthesized from ${existingMsgs.length} message(s).`,
          tags: [queueAlert?.source ?? "powershell", effectiveTenant], selected: true,
        }];
        thinking_steps.push("Synthesized SOC learning proposal for review");
        tool_calls.push({ tool_name: "ai_learn_synthesizer", summary: `Proposed ${items.length} learning item(s)`, status: "ok", duration_ms: 84 });
        content = "### This is what I want to learn\n\nI reviewed the current conversation and prepared the SOC knowledge proposals below.";
        learning_proposal = { status: "proposed", source_summary: queueAlert ? `Queue ${queueAlert.external_id}` : `${existingMsgs.length} msg(s)`, items, committed_ids: [] };
      } else if (cmd === "/triage") {
        content = `**BLUF:** High-confidence activity in \`${tenant}\` (${arg || "active scope"}).\n- **Blast Radius:** Isolated to 1 asset\n- **Next Step:** Apply recommended closeout.`;
      } else if (cmd === "/hunt") {
        content = `### Threat Hunt Plan (${arg || "Lateral Movement"})\n\n\`\`\`spl\nindex=edr customer_code="${tenant}" EventCode=4624 Logon_Type=3 | stats dc(dest) by user\n\`\`\``;
      } else if (cmd === "/report") {
        content = `### Incident Summary Report (${tenant})\n\n- **Scope:** ${arg || "Active investigation"}\n- **Containment:** Recommended.`;
      } else if (cmd === "/mitre") {
        content = `### MITRE ATT&CK Mapping\n\n- **TA0002:** \`T1059.001\` PowerShell\n- **TA0011:** \`T1071.001\` Web Protocols`;
      } else if (cmd === "/decode") {
        content = `### Safe Payload Decode\n\n- **Input:** \`${arg || "aHR0cHM6Ly9leGFtcGxlLmNvbQ=="}\`\n- **Decoded:** \`IEX (New-Object Net.WebClient)...\` (defanged)`;
      } else if (cmd === "/help") {
        content = "### Available `/` Skills & `@` Personas\n\n`/ioc` · `/sigma` · `/spl` · `/triage` · `/hunt` · `/report` · `/mitre` · `/decode` · `/learn`";
      }
      const aiMsg: ChatMessage = { id: `msg_${Date.now()}_a`, scope_type: userMsg.scope_type, scope_id: userMsg.scope_id, sub_id: userMsg.sub_id, role: "assistant", author, content, thinking_steps, tool_calls, matched_findings, sigma_card, learning_proposal, created_at: new Date().toISOString() };
      messagesByScope[key].push(userMsg, aiMsg);
      return aiMsg;
    },
    create_channel: (a) => { const ch: Channel = { id: `ch_${Date.now()}`, workspace_id: "ws_default", slug: String(a.name ?? "new-hunt").toLowerCase().replace(/\s+/g, "-"), name: String(a.name ?? "New Hunt"), kind: (a.kind as Channel["kind"]) ?? "hunt_channel", is_shared: Boolean(a.isShared), share_scope: (a.shareScope as ShareScope) ?? (a.isShared ? "team" : "private"), shared_with: (a.sharedWith as string[]) ?? [], group_id: (a.groupId as string | null) ?? null, owner: bootstrap.identity.analyst_id, topic: String(a.topic ?? ""), unread_count: 0 }; channels.push(ch); return ch; },
    rename_channel: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.name = String(a.name ?? ch.name); return ch; },
    delete_channel: (a) => { const idx = channels.findIndex((c) => c.id === a.channelId); if (idx >= 0) channels.splice(idx, 1); delete messagesByScope[`channel:${String(a.channelId ?? "")}:default`]; return null; },
    clear_channel_messages: (a) => { messagesByScope[`channel:${String(a.channelId ?? "")}:default`] = []; return null; },
    duplicate_channel: (a) => { const src = channels.find((c) => c.id === a.channelId); if (!src) return null; const copyId = `ch_${Date.now()}`; const copy: Channel = { ...src, id: copyId, slug: `${src.slug}-copy`, name: `${src.name} (Copy)`, is_pinned: false, sort_order: channels.length + 1, unread_count: 0 }; channels.push(copy); messagesByScope[`channel:${copyId}:default`] = (messagesByScope[`channel:${src.id}:default`] ?? []).map((m, idx) => ({ ...m, id: `${m.id}_copy_${idx}`, scope_id: copyId })); return copy; },
    set_channel_pinned: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.is_pinned = Boolean(a.pinned); return ch; },
    mark_channel_read: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.unread_count = 0; return ch; },
    update_channel_sharing: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) { ch.share_scope = a.shareScope as ShareScope; ch.is_shared = ch.share_scope !== "private"; ch.shared_with = (a.sharedWith as string[]) ?? []; } return ch; },
    list_known_analysts: () => ["analyst.demo", "tier2.lead", "hunter.ops"],
    list_chat_groups: () => chatGroups,
    create_chat_group: (a) => { const g: ChatGroup = { id: `grp_${Date.now()}`, workspace_id: "ws_default", name: String(a.name ?? "Group"), color: String(a.color ?? "#38bdf8"), owner: bootstrap.identity.analyst_id, is_shared: Boolean(a.isShared), sort_order: chatGroups.length + 1, is_collapsed: false, created_at: now, updated_at: now }; chatGroups.push(g); return g; },
    update_chat_group: (a) => { const g = chatGroups.find((x) => x.id === a.groupId); if (g) Object.assign(g, { ...a, groupId: undefined }); return g; },
    delete_chat_group: (a) => { const idx = chatGroups.findIndex((x) => x.id === a.groupId); if (idx >= 0) chatGroups.splice(idx, 1); channels.forEach((c) => { if (c.group_id === a.groupId) c.group_id = null; }); return null; },
    assign_channel_group: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.group_id = (a.groupId as string | null) ?? null; return ch; },
    list_available_tools: () => tools,
    get_chat_tool_config: (a) => toolConfigs[scopeKey(a)] ?? { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] },
    set_chat_tool_config: (a) => { const cfg = a.config as ChatToolConfig; toolConfigs[scopeKey(a)] = cfg; return cfg; },
    update_typing_presence: () => null,
    auto_name_chat: () => "PowerShell C2 Hunt",
    set_kill_switch: (a) => { bootstrap.policy.kill_switch_engaged = Boolean(a.engaged); return bootstrap.policy.kill_switch_engaged; },
    stop_ai_run: () => true,
    list_active_runs: () => activeRuns,
    list_queue_items: () => structuredClone(queueItems),
    assign_alert_to_self: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (q) { const own = q.source === "splunk_es" ? (bootstrap.settings.custom_fields?.splunk_es_user?.trim() || "daniel.brooks") : bootstrap.identity.analyst_id; q.assignee = own; emitSyncEvent("queue_updated", { scope_id: q.id }); } return q ? structuredClone(q) : undefined; },
    list_splunk_es_users: () => [
      { username: "admin", realname: "Administrator", email: "admin@example.com", roles: ["admin"] },
      { username: "daniel.brooks", realname: "Daniel Brooks (Tier 3)", email: "daniel.brooks@example.com", roles: ["ess_admin"] },
      { username: "emily.carter", realname: "Emily Carter", email: "emily.carter@example.com", roles: ["ess_analyst"] },
    ],
    get_alert_threads: (a) => structuredClone(alertThreads[String(a.alertId ?? "")] ?? []),
    create_alert_thread: (a) => { const aid = String(a.alertId ?? ""); const t: AlertTriageThread = { id: `thr_${Date.now()}`, alert_id: aid, title: String(a.title ?? "Triage"), created_by: bootstrap.identity.analyst_id, created_at: new Date().toISOString() }; if (!alertThreads[aid]) alertThreads[aid] = []; alertThreads[aid].push(t); return t; },
    rename_alert_thread: (a) => ({ id: String(a.threadId), alert_id: "", title: String(a.title), created_by: "analyst.demo", created_at: now }),
    delete_alert_thread: (a) => {
      const tid = String(a.threadId ?? "");
      if (tid === "_primary" || tid === "default") throw new Error("Cannot delete primary triage thread");
      for (const [aid, list] of Object.entries(alertThreads)) {
        const idx = list.findIndex((t) => t.id === tid);
        if (idx >= 0) { list.splice(idx, 1); delete messagesByScope[`queue:${aid}:${tid}`]; break; }
      }
      return null;
    },
    closeout_alert: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (q) { applyAlertCloseout(q, String(a.status ?? "closed"), String(a.disposition ?? "true_positive"), String(a.comment ?? "")); emitSyncEvent("queue_updated", { scope_id: q.id }); } return null; },
    get_alert_event_url: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (!q || q.source === "demo") return null; const pfx = ["https", "://"].join(""); const enc = encodeURIComponent(q.external_id); return q.source === "splunk_es" ? `${pfx}splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?search=${encodeURIComponent(`event_id="${q.external_id}"`)}` : q.source === "sentinel_one" ? `${pfx}s1.example.com/incidents/threats/${enc}/overview` : q.source === "recorded_future" ? `${pfx}app.recordedfuture.com/live/sc/notification/?id=${enc}` : `${pfx}portal.example.com/events/${enc}`; },
    open_alert_event_url: (a) => { const u = handlers.get_alert_event_url(a); if (!u) throw new Error("Source URL is not configured for this alert."); return u; },
    list_audit_logs: () => auditLogs,
    list_sigma_library: () => sigmaLibrary,
    scan_sigma_folder: () => sigmaLibrary,
    convert_sigma: () => [],
    export_sigma_bulk: () => ({ total_rules: 1, exported_rules: 1, generated_files: [] }),
    dry_run_splunk_query: () => ({ ok: true, rows: 3 }),
    ...buildSigmaStudioDevPreviewHandlers(),
    lookup_ioc_intel: (a) => ({ indicator: String(a.indicator ?? ""), kind: "ip", feeds: [] }),
    sync_connectors_now: () => 0,
    sync_connectors_detailed: () => ({ total_synced: 0, tenants_discovered: discoveredTenants.length, sources: [] }),
    run_knowledge_discovery: () => ({ tenants_discovered: discoveredTenants.length, learnings_staged: 0, sources: [] }),
    list_discovered_tenants: () => discoveredTenants,
    test_connector_health: (): ConnectorHealthCard[] => DEV_PREVIEW_HEALTH_CARDS,
    list_admin_controlled_settings: () => adminSettings,
    upsert_admin_controlled_setting: () => adminSettings,
    delete_admin_controlled_setting: () => adminSettings,
    get_structured_settings: (): StructuredSettingsPayload => ({
      categories: DEV_PREVIEW_SETTINGS_CATEGORIES,
      settings: [], active_profile: "default", target_profile: "default", profiles: ["default"],
      settings_path: "local-vault://default", encryption_summary: "Argon2id + AES-256-GCM-SIV (Preview)", migrated_from_legacy: false, db_backend: "sqlite", is_admin: true, caller_role: "admin",
    }),
    ...trioHandlers,
    save_settings: () => bootstrap,
    save_grafana_instances: (a) => {
      trioHandlers.save_grafana_instances?.(a);
      return structuredClone(bootstrap);
    },
    save_structured_settings: () => bootstrap,
    switch_or_create_profile: () => bootstrap,
    import_settings_from_path: () => bootstrap,
    configure_database_backend: () => "sqlite",
    test_database_connection: () => ({ ok: true, dialect: "sqlite", detail: "Preview SQLite in-memory" }),
    hydrate_pam_secrets: () => 0,
    start_copilot_oauth: () => ({ user_code: "DEMO-1234", verification_uri: "login.example.com/device", message: "Preview mode" }),
  };

  const w = window as unknown as Record<string, unknown>;
  w.__SOCLENS_DEV_PREVIEW__ = true;
  w.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: (ev: string, id: number) => eventListeners.get(ev)?.delete(id) };
  w.__TAURI_INTERNALS__ = {
    callbacks,
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main", windowLabel: "main" } },
    convertFileSrc: (p: string) => p,
    transformCallback: (fn: (data: unknown) => void, once = false) => { const id = nextCbId++; callbacks.set(id, { fn, once }); return id; },
    unregisterCallback: (id: number) => callbacks.delete(id),
    runCallback: (id: number, data: unknown) => { const cb = callbacks.get(id); if (!cb) return; if (cb.once) callbacks.delete(id); cb.fn(data); },
    invoke: async (cmd: string, args: Record<string, unknown> = {}) => {
      const handler = handlers[cmd];
      if (!handler) { console.warn(`[devPreview] unhandled IPC command: ${cmd}`, args); return null; }
      return handler(args);
    },
  };
}
