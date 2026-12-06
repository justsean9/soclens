import type {
  ConnectorHealthCard,
  ServiceNowEscalationResult,
  SettingCategoryInfo,
  SlackChannelInfo,
  SlackChannelListResult,
  SlackEscalateResult,
  XMattersOnCallResult,
  XMattersPageResult,
} from "../types";

export const DEV_PREVIEW_SETTINGS_CATEGORIES: SettingCategoryInfo[] = [
  { id: "recorded_future", label: "Recorded Future API" },
  { id: "splunk", label: "Splunk & Splunk ES" },
  { id: "sentinelone", label: "SentinelOne EDR" },
  { id: "checkpoint_email", label: "Check Point Harmony Email" },
  { id: "knowbe4", label: "KnowBe4 PhishER / KMSAT" },
  { id: "servicenow", label: "ServiceNow ITSM / SecOps SIR" },
  { id: "xmatters", label: "Everbridge xMatters" },
  { id: "slack", label: "Slack (Outbound Web API)" },
  { id: "wazuh", label: "Wazuh SIEM / XDR" },
  { id: "elastic_security", label: "Elastic Security" },
  { id: "opensearch_siem", label: "OpenSearch Security Analytics" },
  { id: "misp", label: "MISP Threat Sharing" },
  { id: "opencti", label: "OpenCTI Threat Intelligence" },
  { id: "dfir_iris", label: "DFIR-IRIS Incident Response" },
  { id: "jira_cloud", label: "Jira Cloud" },
  { id: "okta", label: "Okta Identity" },
  { id: "cloudflare", label: "Cloudflare WAF / Edge" },
  { id: "github_security", label: "GitHub Security (GHAS)" },
  { id: "crowdstrike", label: "CrowdStrike Falcon" },
  { id: "ms_defender_xdr", label: "Microsoft Defender XDR" },
  { id: "ms_sentinel", label: "Microsoft Sentinel" },
  { id: "cortex_xdr", label: "Palo Alto Cortex XDR" },
  { id: "wiz", label: "Wiz CNAPP" },
  { id: "tenable_vm", label: "Tenable Vulnerability Management" },
  { id: "proofpoint_tap", label: "Proofpoint TAP" },
  { id: "ai", label: "AI & LLM Settings" },
  { id: "secret_manager", label: "Secret Manager (PAM / Vault)" },
  { id: "osint", label: "OSINT Enrichment APIs" },
  { id: "database", label: "Database & Storage" },
  { id: "network", label: "Network, SSL & Proxy" },
  { id: "workspace", label: "Workspace & Tool Defaults" },
];

export const DEV_PREVIEW_HEALTH_CARDS: ConnectorHealthCard[] = [
  { id: "splunk_es", label: "Splunk ES", status: "healthy", ok: true, detail: "splunk.example.com:8089", configured: true, latency_ms: 42 },
  { id: "sentinel_one", label: "SentinelOne", status: "healthy", ok: true, detail: "s1.example.com", configured: true, latency_ms: 61 },
  { id: "recorded_future", label: "Recorded Future", status: "healthy", ok: true, detail: "api.recordedfuture.example.com", configured: true, latency_ms: 78 },
  { id: "checkpoint_harmony_email", label: "Check Point Harmony Email", status: "healthy", ok: true, detail: "smart-api.example.com", configured: true, latency_ms: 55 },
  { id: "knowbe4_phisher", label: "KnowBe4 PhishER", status: "healthy", ok: true, detail: "phisher.example.com/graphql", configured: true, latency_ms: 64 },
  { id: "servicenow", label: "ServiceNow", status: "healthy", ok: true, detail: "instance.service-now.example", configured: true, latency_ms: 49 },
  { id: "xmatters", label: "xMatters", status: "healthy", ok: true, detail: "soc-org.xmatters.example", configured: true, latency_ms: 53 },
  { id: "slack", label: "Slack", status: "healthy", ok: true, detail: "slack-api.example", configured: true, latency_ms: 38 },
];

function sanitizeSlackSlug(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return (cleaned || "inc-soc-alert").slice(0, 80);
}

export function buildTrioDevPreviewHandlers(): Record<
  string,
  (args: Record<string, unknown>) => unknown
> {
  let snowCounter = 4100;
  let xmCounter = 810;
  const slackChannels: SlackChannelInfo[] = [
    { id: "C01SOCALERT", name: "soc-alerts", is_private: false },
    { id: "C02IRESC", name: "ir-escalations", is_private: true },
    { id: "C03THREATHUNT", name: "threat-hunting", is_private: false },
  ];

  return {
    escalate_alert_to_servicenow: (a): ServiceNowEscalationResult => {
      const table = String(a.table || "incident");
      if (table === "sn_si_incident" && a.confirmed !== true) {
        return {
          ok: false,
          sys_id: "",
          number: "",
          url: "",
          message: "Explicit confirmation is required before escalating to ServiceNow SecOps SIR (sn_si_incident).",
        };
      }
      snowCounter += 1;
      const prefix = table === "sn_si_incident" ? "SIR" : "INC";
      const number = `${prefix}00${snowCounter}`;
      const sysId = `sys_${table}_${snowCounter}`;
      return {
        ok: true,
        sys_id: sysId,
        number,
        url: `instance.service-now.example/nav_to.do?uri=${table}.do?sys_id=${sysId}`,
        message: `Created ServiceNow ${table} ticket ${number} (urgency=${String(a.urgency || "2")}, impact=${String(a.impact || "2")}).`,
      };
    },
    get_xmatters_on_call: (a): XMattersOnCallResult => {
      const group = String(a.group || "SOC Tier-2 On-Call");
      return {
        ok: true,
        group,
        responders: [
          { name: "Elena Vance", target_name: "evance", shift: "Primary 24x7 Shift", escalation_order: 1 },
          { name: "Marcus Chen", target_name: "mchen", shift: "Secondary Escalation", escalation_order: 2 },
        ],
        message: `Loaded 2 active on-call responder(s) for ${group}.`,
      };
    },
    page_on_call_xmatters: (a): XMattersPageResult => {
      if (a.confirmed !== true) {
        return {
          ok: false,
          id: "",
          status: "DENIED",
          on_call_summary: "",
          message: "Explicit confirmation is required before paging xMatters on-call responders.",
        };
      }
      xmCounter += 1;
      const group = String(a.targetGroup || "SOC Tier-2 On-Call");
      const createInc = Boolean(a.createIncident);
      const id = createInc ? `XM-INC-${xmCounter}` : `XM-EVT-${xmCounter}`;
      return {
        ok: true,
        id,
        status: "ACTIVE",
        on_call_summary: `${group}: Elena Vance (Primary), Marcus Chen (Secondary)`,
        message: `Paged ${group} via xMatters (${id}, priority=${String(a.priority || "high")}).`,
      };
    },
    list_slack_channels: (): SlackChannelListResult => ({
      ok: true,
      channels: slackChannels.map((c) => ({ ...c })),
      message: `Loaded ${slackChannels.length} Slack channel(s).`,
    }),
    slack_escalate_or_war_room: (a): SlackEscalateResult => {
      const mode = String(a.mode || "post_alert");
      const ts = `${Math.floor(Date.now() / 1000)}.001400`;
      if (mode === "create_war_room") {
        if (a.confirmed !== true) {
          return {
            ok: false,
            channel_id: "",
            channel_name: "",
            ts: "",
            message: "Explicit confirmation is required before creating a private Slack war room.",
          };
        }
        const slug = sanitizeSlackSlug(String(a.warRoomSlug || `inc-${String(a.alertId || "alert")}`));
        const channelId = `C99WR${String(Date.now()).slice(-4)}`;
        const created: SlackChannelInfo = { id: channelId, name: slug, is_private: true };
        slackChannels.unshift(created);
        return {
          ok: true,
          channel_id: channelId,
          channel_name: slug,
          ts,
          message: `Created private Slack war room #${slug} (${channelId}) and posted initial incident briefing.`,
        };
      }
      const targetId = String(a.channelId || slackChannels[0]?.id || "C01SOCALERT");
      const target = slackChannels.find((c) => c.id === targetId) ?? slackChannels[0];
      return {
        ok: true,
        channel_id: target.id,
        channel_name: target.name,
        ts,
        message: `Posted Block Kit alert escalation to #${target.name}.`,
      };
    },
  };
}
