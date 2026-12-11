import type { BootstrapState } from "../types";
import type {
  NotificationContext,
  NotificationDispatchResult,
  NotificationRoutingEvalResult,
  NotificationRule,
  NotificationTargetListResult,
  RoutingAlertContext,
  RuleEvaluationReport,
  SlackNotificationRequest,
  TeamsNotificationRequest,
  WebhookDeliveryResult,
  WebhookTargetInput,
  WebhookTargetSecretInput,
  WebhookTargetSummary,
  XMattersRecipientsResult,
} from "../types/notifications";
import { ipcInvoke } from "./client";
import {
  DEV_PREVIEW_NOTIFICATION_RULES,
  DEV_PREVIEW_NOTIFICATION_TARGETS,
  DEV_PREVIEW_WEBHOOK_TARGETS,
  DEV_PREVIEW_XMATTERS_RECIPIENTS,
} from "./devPreviewNotifications";

function hasTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export const notificationsApi = {
  // ── Slack & Microsoft Teams (5 commands) ──────────────────────────
  listNotificationTargets: async (): Promise<NotificationTargetListResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        targets: DEV_PREVIEW_NOTIFICATION_TARGETS,
        message: "Loaded notification targets (dev preview).",
      };
    }
    return ipcInvoke<NotificationTargetListResult>("list_notification_targets");
  },

  sendSlackNotification: async (
    request: SlackNotificationRequest,
    confirmed: boolean,
  ): Promise<NotificationDispatchResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        platform: "slack",
        target_id: request.target_id || "primary",
        delivery_mode: request.prefer_webhook ? "incoming_webhook" : "chat_post_message",
        message_id: "slack-preview-ts",
        status_code: 200,
        message: "Delivered Slack Block Kit notification (dev preview).",
      };
    }
    return ipcInvoke<NotificationDispatchResult>("send_slack_notification", {
      request,
      confirmed,
    });
  },

  sendTeamsNotification: async (
    request: TeamsNotificationRequest,
    confirmed: boolean,
  ): Promise<NotificationDispatchResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        platform: "teams",
        target_id: request.target_id || "primary",
        delivery_mode: request.delivery_mode_override || "workflow_webhook",
        message_id: "teams-preview-id",
        status_code: 202,
        message: "Delivered Microsoft Teams Adaptive Card (dev preview).",
      };
    }
    return ipcInvoke<NotificationDispatchResult>("send_teams_notification", {
      request,
      confirmed,
    });
  },

  sendTestNotification: async (args: {
    platform: "slack" | "teams" | string;
    targetId?: string;
    channelId?: string;
    confirmed: boolean;
  }): Promise<NotificationDispatchResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        platform: args.platform,
        target_id: args.targetId || "primary",
        delivery_mode: args.platform === "teams" ? "workflow_webhook" : "incoming_webhook",
        message_id: "test-preview-id",
        status_code: 200,
        message: `Test ${args.platform} notification delivered (dev preview).`,
      };
    }
    return ipcInvoke<NotificationDispatchResult>("send_test_notification", {
      platform: args.platform,
      targetId: args.targetId ?? null,
      channelId: args.channelId ?? null,
      confirmed: args.confirmed,
    });
  },

  evaluateNotificationRouting: async (
    context: RoutingAlertContext,
  ): Promise<NotificationRoutingEvalResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        kill_switch_engaged: false,
        matched: [],
        message: "Evaluated Slack/Teams routing rules (dev preview).",
      };
    }
    return ipcInvoke<NotificationRoutingEvalResult>("evaluate_notification_routing", {
      context,
    });
  },

  // ── Webhooks, Routing Rules & xMatters (8 commands) ───────────────
  listWebhookTargets: async (): Promise<WebhookTargetSummary[]> => {
    if (!hasTauri()) return DEV_PREVIEW_WEBHOOK_TARGETS;
    return ipcInvoke<WebhookTargetSummary[]>("list_webhook_targets");
  },

  saveWebhookTargets: async (args: {
    profile: string;
    targets: WebhookTargetInput[];
    targetSecrets?: Record<string, WebhookTargetSecretInput>;
  }): Promise<BootstrapState> => {
    return ipcInvoke<BootstrapState>("save_webhook_targets", {
      profile: args.profile,
      targets: args.targets,
      targetSecrets: args.targetSecrets ?? null,
    });
  },

  listNotificationRules: async (): Promise<NotificationRule[]> => {
    if (!hasTauri()) return DEV_PREVIEW_NOTIFICATION_RULES;
    return ipcInvoke<NotificationRule[]>("list_notification_rules");
  },

  saveNotificationRules: async (
    profile: string,
    rules: NotificationRule[],
  ): Promise<NotificationRule[]> => {
    if (!hasTauri()) return rules;
    return ipcInvoke<NotificationRule[]>("save_notification_rules", { profile, rules });
  },

  testWebhookTarget: async (
    targetId: string,
    confirmed: boolean,
  ): Promise<WebhookDeliveryResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        target_id: targetId,
        target_name: targetId,
        status_code: 200,
        attempts: 1,
        signed: true,
        signature_header: "X-SOCLens-Signature",
        request_id: "wh-test-preview",
        detail: "Test webhook delivered (dev preview).",
        payload_preview: '{"event":"soclens.test"}',
      };
    }
    return ipcInvoke<WebhookDeliveryResult>("test_webhook_target", {
      targetId,
      confirmed,
    });
  },

  sendWebhookNotification: async (args: {
    targetId: string;
    context: NotificationContext;
    confirmed: boolean;
  }): Promise<WebhookDeliveryResult> => {
    if (!hasTauri()) {
      return {
        ok: true,
        target_id: args.targetId,
        target_name: args.targetId,
        status_code: 200,
        attempts: 1,
        signed: true,
        signature_header: "X-SOCLens-Signature",
        request_id: "wh-send-preview",
        detail: "Webhook notification delivered (dev preview).",
        payload_preview: '{"title":"preview"}',
      };
    }
    return ipcInvoke<WebhookDeliveryResult>("send_webhook_notification", {
      targetId: args.targetId,
      context: args.context,
      confirmed: args.confirmed,
    });
  },

  evaluateNotificationRules: async (
    context: NotificationContext,
    confirmed: boolean,
  ): Promise<RuleEvaluationReport> => {
    if (!hasTauri()) {
      return { kill_switch_active: false, decisions: [], deliveries: [] };
    }
    return ipcInvoke<RuleEvaluationReport>("evaluate_notification_rules", {
      context,
      confirmed,
    });
  },

  listXMattersRecipients: async (query?: string): Promise<XMattersRecipientsResult> => {
    if (!hasTauri()) {
      const q = (query || "").trim().toLowerCase();
      return {
        ok: true,
        recipients: DEV_PREVIEW_XMATTERS_RECIPIENTS.filter(
          (r) => !q || r.target_name.toLowerCase().includes(q),
        ),
        message: "Loaded xMatters recipients (dev preview).",
      };
    }
    return ipcInvoke<XMattersRecipientsResult>("list_xmatters_recipients", {
      query: query ?? null,
    });
  },
};
