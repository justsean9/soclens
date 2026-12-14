import type {
  AiTriageAssessment,
  AlertNote,
  AlertQueueItem,
  EmailEvidence,
  IntegrationUserOption,
  NormalizedAlertEvidence,
  SanitizedSettingItem,
} from "../types";

export function buildSyntheticTriage(alert: AlertQueueItem): AiTriageAssessment {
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

export function parseRawEml(raw: string): { subject: string; email: EmailEvidence; entities: string[] } {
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

export function seedQueueAlerts(now: string): AlertQueueItem[] {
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

export function ensureSlackPreviewSettings(items: SanitizedSettingItem[]): void {
  const extras: SanitizedSettingItem[] = [
    {
      key: "slack_delivery_mode",
      category: "slack",
      label: "Slack Delivery Mode",
      secret: false,
      value_type: "choice",
      value: "webhook",
      configured: true,
      source: "default",
      description: "Send alerts via Incoming Webhook or Slack Bot API.",
      choices: ["webhook", "bot_api"],
      scope: "admin",
    },
    {
      key: "slack_api_base_url",
      category: "slack",
      label: "Slack API Base URL",
      secret: false,
      value_type: "string",
      value: "slack.example.com/api",
      configured: true,
      source: "default",
      description: "Slack Web API base URL for Bot API mode.",
      choices: [],
      scope: "admin",
    },
    {
      key: "slack_bot_token",
      category: "slack",
      label: "Slack Bot Token",
      secret: true,
      value_type: "secret",
      value: "",
      configured: false,
      source: "unset",
      description: "Bot User OAuth Token (xoxb-...) for Slack Bot API.",
      choices: [],
      scope: "admin",
    },
    {
      key: "slack_alert_channel_id",
      category: "slack",
      label: "Slack Alert Channel ID",
      secret: false,
      value_type: "string",
      value: "",
      configured: false,
      source: "unset",
      description: "Default Slack channel ID for alert notifications.",
      choices: [],
      scope: "admin",
    },
    {
      key: "slack_default_escalation_channel_id",
      category: "slack",
      label: "Slack Default Escalation Channel",
      secret: false,
      value_type: "string",
      value: "",
      configured: false,
      source: "unset",
      description: "Default Slack channel ID for incident escalations.",
      choices: [],
      scope: "admin",
    },
    {
      key: "slack_war_room_prefix",
      category: "slack",
      label: "Slack War Room Prefix",
      secret: false,
      value_type: "string",
      value: "inc-",
      configured: true,
      source: "default",
      description: "Channel name prefix when creating incident war rooms.",
      choices: [],
      scope: "admin",
    },
    {
      key: "slack_verify_ssl",
      category: "slack",
      label: "Slack Verify SSL",
      secret: false,
      value_type: "bool",
      value: "true",
      configured: true,
      source: "default",
      description: "Verify TLS certificates for Slack API requests.",
      choices: ["true", "false"],
      scope: "admin",
    },
  ];
  for (const item of extras) {
    if (!items.some((existing) => existing.key === item.key)) {
      items.push(item);
    }
  }
}

export function previewIntegrationUsersFor(integrationId: string): IntegrationUserOption[] {
  const catalog: Record<string, IntegrationUserOption[]> = {
    splunk: [
      { id: "daniel.brooks", username: "daniel.brooks", display_name: "Daniel Brooks (Tier 3)", email: "daniel.brooks@example.com", source: "splunk" },
      { id: "analyst.demo", username: "analyst.demo", display_name: "Demo Analyst", email: "analyst.demo@example.com", source: "splunk" },
      { id: "admin", username: "admin", display_name: "Administrator", email: "admin@example.com", source: "splunk" },
    ],
    servicenow: [
      { id: "snow_u1", username: "alice.tier2", display_name: "Alice Mercer", email: "alice.tier2@example.com", source: "servicenow" },
      { id: "snow_u2", username: "bob.lead", display_name: "Bob Vance", email: "bob.lead@example.com", source: "servicenow" },
    ],
    dfir_iris: [
      { id: "iris_1", username: "carol.ir", display_name: "Carol Danvers (IR)", email: "carol.ir@example.com", source: "dfir_iris" },
      { id: "iris_2", username: "analyst.demo", display_name: "Demo Analyst", email: "analyst.demo@example.com", source: "dfir_iris" },
    ],
    slack: [
      { id: "U01ABC", username: "alice.tier2", display_name: "Alice Mercer", email: "alice.tier2@example.com", source: "slack" },
      { id: "U02DEF", username: "bob.lead", display_name: "Bob Vance", email: "bob.lead@example.com", source: "slack" },
    ],
    jira_cloud: [
      { id: "5b10ac8d82e05b22cc7d4ef5", username: "alice.tier2", display_name: "Alice Mercer", email: "alice.tier2@example.com", source: "jira_cloud" },
      { id: "5b10a2844c20165700ede21g", username: "carol.ir", display_name: "Carol Danvers", email: "carol.ir@example.com", source: "jira_cloud" },
    ],
    okta: [
      { id: "00u1a2b3c4", username: "analyst.demo@example.com", display_name: "Demo Analyst", email: "analyst.demo@example.com", source: "okta" },
      { id: "00u2d3e4f5", username: "alice.tier2@example.com", display_name: "Alice Mercer", email: "alice.tier2@example.com", source: "okta" },
    ],
    salesforce: [
      { id: "005xx000001Sw9a", username: "soc.caseowner@example.com", display_name: "SOC Case Owner", email: "soc.caseowner@example.com", source: "salesforce" },
    ],
    opencti: [
      { id: "octi_u1", username: "cti.lead@example.com", display_name: "CTI Lead", email: "cti.lead@example.com", source: "opencti" },
    ],
    elastic_security: [
      { id: "elastic_soc", username: "elastic.soc", display_name: "Elastic SOC Analyst", email: "elastic.soc@example.com", source: "elastic_security" },
    ],
    misp: [
      { id: "misp_1", username: "misp.sync@example.com", display_name: "MISP Sync", email: "misp.sync@example.com", source: "misp" },
    ],
    sentinelone: [
      { id: "s1_u1", username: "s1.responder@example.com", display_name: "S1 Responder", email: "s1.responder@example.com", source: "sentinelone" },
    ],
    recorded_future: [
      { id: "rf_u1", username: "rf.intel@example.com", display_name: "RF Threat Intel", email: "rf.intel@example.com", source: "recorded_future" },
    ],
    grafana: [
      { id: "graf_1", username: "graf.obs", display_name: "Grafana Observer", email: "graf.obs@example.com", source: "grafana" },
    ],
  };
  return catalog[integrationId] ?? [];
}
