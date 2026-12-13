import type {
  NotificationRule,
  NotificationTargetSummary,
  WebhookTargetSummary,
  XMattersRecipientItem,
} from "../types/notifications";

export const DEV_PREVIEW_NOTIFICATION_TARGETS: NotificationTargetSummary[] = [
  {
    id: "primary",
    name: "SOC Alerts (#soc-escalations)",
    platform: "slack",
    delivery_mode: "incoming_webhook",
    configured: true,
    enabled: true,
    has_webhook: true,
    has_bot_token: false,
  },
  {
    id: "primary",
    name: "SOC Microsoft Teams (Workflow)",
    platform: "teams",
    delivery_mode: "workflow_webhook",
    configured: true,
    enabled: true,
  },
];

export const DEV_PREVIEW_WEBHOOK_TARGETS: WebhookTargetSummary[] = [
  {
    id: "soar-relay",
    name: "SOAR Escalation Webhook",
    kind: "generic",
    url: "soar.internal.example/hooks/soclens",
    method: "POST",
    auth_mode: "bearer",
    auth_header_name: "Authorization",
    username: "",
    signature_header: "X-SOCLens-Signature",
    custom_headers: [["X-SOCLens-Env", "prod"]],
    payload_template: null,
    default_recipients: "",
    allow_private_network: false,
    allow_insecure_http: false,
    timeout_secs: 15,
    max_retries: 2,
    enabled: true,
    has_auth_token: true,
    has_password: false,
    has_signing_secret: true,
    has_signed_url: false,
    secret_source: "preview",
  },
];

export const DEV_PREVIEW_NOTIFICATION_RULES: NotificationRule[] = [
  {
    id: "crit-es-escalate",
    name: "Critical True-Positive Escalation",
    enabled: false,
    target_ids: ["soar-relay"],
    sources: ["splunk_es", "sentinelone"],
    tenants: [],
    min_severity: "critical",
    verdicts: ["true_positive"],
    cooldown_secs: 300,
  },
];

export const DEV_PREVIEW_XMATTERS_RECIPIENTS: XMattersRecipientItem[] = [
  {
    id: "soc-tier2-oncall",
    target_name: "SOC Tier 2 On-Call",
    kind: "GROUP",
    detail: "Primary shift: Alice Analyst (08:00-20:00 UTC)",
  },
  {
    id: "ir-lead-oncall",
    target_name: "Incident Response Lead",
    kind: "GROUP",
    detail: "Primary shift: Bob Responder",
  },
];
