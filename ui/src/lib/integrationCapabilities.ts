import type { NotificationPlatformTab } from "../components/dispatch/SendNotificationModal";
import type { ConnectorSettings } from "../types";
import type { NotificationTargetSummary } from "../types/notifications";

export const TICKETING_INTEGRATIONS = ["servicenow", "salesforce"] as const;
export type TicketingIntegrationId = (typeof TICKETING_INTEGRATIONS)[number];

export const NOTIFICATION_INTEGRATIONS = ["slack", "teams", "xmatters", "webhooks"] as const;
export type NotificationIntegrationId = (typeof NOTIFICATION_INTEGRATIONS)[number];

/**
 * Resolve enabled integrations strictly fail-closed when `enabledIntegrations` is provided.
 * Only falls back to `settings.custom_fields` when `enabledIntegrations` is undefined.
 */
export function resolveEnabledIntegrationSet(
  enabledIntegrations?: readonly string[],
  settings?: ConnectorSettings,
): Set<string> {
  if (Array.isArray(enabledIntegrations)) {
    return new Set(enabledIntegrations.map((id) => id.trim().toLowerCase()).filter(Boolean));
  }
  const out = new Set<string>();
  const cf = settings?.custom_fields ?? {};
  const map: Array<[string, string]> = [
    ["servicenow", "servicenow_enabled"],
    ["salesforce", "salesforce_enabled"],
    ["slack", "slack_enabled"],
    ["teams", "teams_enabled"],
    ["xmatters", "xmatters_enabled"],
    ["webhooks", "webhooks_enabled"],
  ];
  for (const [id, key] of map) {
    const raw = (cf[key] || "").trim().toLowerCase();
    if (raw === "true" || raw === "1" || raw === "yes" || raw === "on") {
      out.add(id);
    }
  }
  return out;
}

export function getEnabledTicketingSystems(
  enabledSet: ReadonlySet<string>,
): TicketingIntegrationId[] {
  return TICKETING_INTEGRATIONS.filter((id) => enabledSet.has(id));
}

export function getEnabledNotificationPlatforms(
  enabledSet: ReadonlySet<string>,
): NotificationPlatformTab[] {
  const out: NotificationPlatformTab[] = [];
  if (enabledSet.has("teams")) out.push("teams");
  if (enabledSet.has("slack")) out.push("slack");
  if (enabledSet.has("xmatters")) out.push("xmatters");
  if (enabledSet.has("webhooks")) out.push("webhook");
  return out;
}

export interface SlackRuntimeCapabilities {
  mode: "incoming_webhook" | "bot_api";
  hasWebhook: boolean;
  hasBot: boolean;
}

export function resolveSlackRuntimeCapabilities(
  settings?: ConnectorSettings,
  configuredSecrets?: readonly string[],
  targets?: readonly NotificationTargetSummary[],
): SlackRuntimeCapabilities {
  const slackTargets = (targets ?? []).filter((t) => t.platform === "slack");
  const primary = slackTargets.find((t) => t.id === "default" || t.id === "primary") ?? slackTargets[0];
  const secretSet = new Set((configuredSecrets ?? []).map((k) => k.toLowerCase()));

  const hasWebhook = Boolean(
    primary?.has_webhook ||
      slackTargets.some((t) => t.has_webhook) ||
      secretSet.has("slack_webhook_url"),
  );
  const hasBot = Boolean(
    primary?.has_bot_token ||
      slackTargets.some((t) => t.has_bot_token) ||
      secretSet.has("slack_bot_token"),
  );

  const rawMode = (
    settings?.custom_fields?.slack_delivery_mode ||
    primary?.delivery_mode ||
    ""
  )
    .trim()
    .toLowerCase();

  let mode: "incoming_webhook" | "bot_api" =
    rawMode === "bot_api" || rawMode === "bot" ? "bot_api" : "incoming_webhook";
  if (mode === "bot_api" && !hasBot && hasWebhook) mode = "incoming_webhook";
  else if (mode === "incoming_webhook" && !hasWebhook && hasBot) mode = "bot_api";

  return { mode, hasWebhook, hasBot };
}
