import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Bot, ChevronDown, ChevronRight, Lock, ShieldCheck, Webhook } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { soclensApi } from "../../ipc/client";
import { describeSettingSource, resolveGlobalAllowInsecureCerts } from "../../lib/settingsUtils";
import { cn } from "../../lib/utils";
import type {
  ConnectorHealthCard,
  SanitizedSettingItem,
  SlackChannelInfo,
  StructuredSettingsPayload,
} from "../../types";

export interface SlackSettingsSectionProps {
  data: StructuredSettingsPayload;
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys: boolean;
  allowLocked: boolean;
  healthCards: ConnectorHealthCard[];
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onNavigateNetworkPki?: () => void;
}

const WEBHOOK_KEYS = new Set(["slack_webhook_url", "slack_targets_json", "slack_verify_ssl"]);
const BOT_KEYS = new Set([
  "slack_bot_token",
  "slack_alert_channel_id",
  "slack_default_escalation_channel_id",
  "slack_war_room_prefix",
  "slack_api_base_url",
]);

function isKeyConfigured(
  key: string,
  items: SanitizedSettingItem[],
  draft: Record<string, string>,
  clearKeys: string[],
): boolean {
  if (clearKeys.includes(key)) return false;
  if (draft[key]?.trim()) return true;
  const item = items.find((i) => i.key === key);
  return Boolean(item?.configured && item.source !== "default");
}

export function SlackSettingsSection({
  data,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys,
  allowLocked,
  healthCards,
  onChangeDraft,
  onClearKey,
  onNavigateNetworkPki,
}: SlackSettingsSectionProps) {
  const slackItems = data.settings.filter(
    (s) => s.category === "slack" && s.key !== "slack_enabled",
  );
  const modeItem = slackItems.find((s) => s.key === "slack_delivery_mode");
  const rawMode = (draft.slack_delivery_mode ?? modeItem?.value ?? "incoming_webhook").trim().toLowerCase();
  const activeMode: "incoming_webhook" | "bot_api" =
    rawMode === "bot_api" ? "bot_api" : "incoming_webhook";

  const webhookConfigured = isKeyConfigured("slack_webhook_url", slackItems, draft, clearKeys);
  const botConfigured = isKeyConfigured("slack_bot_token", slackItems, draft, clearKeys);
  const [altExpanded, setAltExpanded] = useState(() =>
    activeMode === "incoming_webhook" ? botConfigured : webhookConfigured,
  );
  const [channels, setChannels] = useState<SlackChannelInfo[]>([]);
  const [loadingChannels, setLoadingChannels] = useState(false);

  useEffect(() => {
    if (!botConfigured) {
      setChannels([]);
      return;
    }
    let cancelled = false;
    setLoadingChannels(true);
    void soclensApi
      .listSlackChannels()
      .then((res) => {
        if (cancelled) return;
        setChannels(Array.isArray(res?.channels) ? res.channels : []);
      })
      .catch(() => {
        if (cancelled) return;
        setChannels([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingChannels(false);
      });
    return () => {
      cancelled = true;
    };
  }, [botConfigured]);

  const channelOptions = useMemo<ComboboxOption[]>(
    () =>
      channels.map((ch) => ({
        value: ch.id,
        label: `#${ch.name} (${ch.id})`,
        badge: ch.is_private ? "Private" : "Public",
        keywords: [ch.id, ch.name],
      })),
    [channels],
  );

  const primarySet = activeMode === "incoming_webhook" ? WEBHOOK_KEYS : BOT_KEYS;
  const altSet = activeMode === "incoming_webhook" ? BOT_KEYS : WEBHOOK_KEYS;
  const primaryItems = slackItems.filter((i) => primarySet.has(i.key));
  const altItems = slackItems.filter((i) => altSet.has(i.key));
  const modeReadOnly = Boolean(modeItem && describeSettingSource(modeItem).isLocked && !allowLocked);

  const slackHealth = healthCards.filter((c) => c.id === "slack");

  function renderField(item: SanitizedSettingItem) {
    const val = draft[item.key] ?? "";
    const meta = describeSettingSource(item);
    const isCleared = clearKeys.includes(item.key);
    const isReadOnly = meta.isLocked && !allowLocked;

    if (item.key === "slack_verify_ssl") {
      const globalAllowInsecureCerts = resolveGlobalAllowInsecureCerts(draft, data.settings);
      return (
        <div
          key={item.key}
          data-testid={`tls-status-${item.key}`}
          className="flex flex-wrap items-center justify-between gap-3 py-2.5"
        >
          <div className="space-y-0.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
              {globalAllowInsecureCerts ? (
                <AlertTriangle className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
              )}
              <span>{item.label}</span>
            </div>
            <p className="text-[0.6875rem] text-muted-foreground">
              {globalAllowInsecureCerts
                ? "Global TLS verification is bypassed (Allow Insecure TLS Certificates is enabled in Network settings)."
                : "Controlled globally via Network -> Allow Insecure TLS Certificates."}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Badge
              variant={globalAllowInsecureCerts ? "warn" : "ok"}
              className="text-[0.625rem]"
            >
              {globalAllowInsecureCerts ? "Global: Insecure Allowed" : "Global: TLS Verified"}
            </Badge>
            {onNavigateNetworkPki && (
              <Button type="button" variant="ghost" size="xs" onClick={onNavigateNetworkPki}>
                Network TLS Settings →
              </Button>
            )}
          </div>
        </div>
      );
    }

    return (
      <div key={item.key} className="space-y-1.5 py-2.5 first:pt-0 last:pb-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="flex flex-wrap items-center gap-1.5 text-xs font-semibold text-bright" title={item.key}>
            {isReadOnly && <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />}
            <span>{item.label}</span>
            {showTechnicalKeys && (
              <span className="font-mono text-[0.65625rem] font-normal text-dim">({item.key})</span>
            )}
          </label>
          <div className="flex items-center gap-1.5">
            {isCleared && <Badge variant="destructive" className="text-[0.625rem]">Will clear</Badge>}
            <Badge variant={meta.variant} className="text-[0.625rem]">{meta.label}</Badge>
          </div>
        </div>
        {item.description && <p className="text-[0.6875rem] text-muted-foreground">{item.description}</p>}
        <div className="flex flex-wrap items-center gap-2">
          {item.key === "slack_alert_channel_id" ||
          item.key === "slack_default_escalation_channel_id" ? (
            <div className="min-w-[240px] flex-1">
              <SearchableCombobox
                ariaLabel={item.label}
                value={val}
                options={
                  val && !channelOptions.some((o) => o.value === val)
                    ? [{ value: val, label: `${val} (saved)` }, ...channelOptions]
                    : channelOptions
                }
                disabled={isReadOnly || !botConfigured}
                loading={loadingChannels}
                clearable
                placeholder={
                  botConfigured ? "Select Slack channel..." : "Configure Slack Bot Token first..."
                }
                searchPlaceholder="Search Slack channels..."
                emptyMessage="No Slack channels found."
                onValueChange={(next) => onChangeDraft(item.key, next)}
              />
            </div>
          ) : (
            <Input
              type={item.secret && !showSecrets ? "password" : "text"}
              value={val}
              disabled={isReadOnly}
              onChange={(e) => onChangeDraft(item.key, e.target.value)}
              placeholder={
                item.secret && item.configured
                  ? "Configured in vault — enter to replace"
                  : item.value && item.source !== "default"
                    ? item.value
                    : item.value || "Not set"
              }
              className="h-8 min-w-[240px] flex-1 font-mono text-xs"
              aria-label={item.label}
            />
          )}
          {!isReadOnly && (item.configured || val !== "") && (
            <Button type="button" variant="outline" size="xs" onClick={() => onClearKey(item.key)}>
              Clear
            </Button>
          )}
        </div>
      </div>
    );
  }

  return (
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="slack-settings-section">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-3">
        <div>
          <strong className="text-sm text-bright">Slack Delivery Mode</strong>
          <p className="text-[0.6875rem] text-muted-foreground">
            Use Incoming Webhooks by default (zero bot setup), or enable Bot API for channel picking, war rooms, and AI tools.
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          <Badge variant={webhookConfigured ? "ok" : "secondary"} className="text-[0.625rem]">
            {webhookConfigured ? "Webhook Configured" : "No Webhook"}
          </Badge>
          <Badge variant={botConfigured ? "cyan" : "secondary"} className="text-[0.625rem]">
            {botConfigured ? "Bot API Configured" : "No Bot Token"}
          </Badge>
        </div>
      </div>

      {slackHealth.length > 0 && (
        <div className="space-y-1.5">
          {slackHealth.map((card) => (
            <div
              key={card.id}
              className={cn(
                "flex items-center justify-between gap-2 rounded-md px-3 py-1.5 text-[0.6875rem]",
                card.ok ? "border border-ok/35 bg-ok-bg text-ok-bright" : "bg-surface text-muted-foreground",
              )}
            >
              <span>{!card.ok && card.error ? card.error : card.detail}</span>
              <Badge variant={card.ok ? "ok" : "secondary"}>{card.status}</Badge>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2" role="radiogroup" aria-label="Slack Delivery Mode">
        <button
          type="button"
          role="radio"
          aria-checked={activeMode === "incoming_webhook"}
          disabled={modeReadOnly}
          onClick={() => onChangeDraft("slack_delivery_mode", "incoming_webhook")}
          className={cn(
            "flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors",
            activeMode === "incoming_webhook"
              ? "border-ok/70 bg-ok-bg/25 text-bright"
              : "border-border bg-deep/60 text-muted-foreground hover:bg-hover",
          )}
        >
          <div className="flex w-full items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
              <Webhook className="h-3.5 w-3.5 text-ok-bright" />
              Incoming Webhook (Default)
            </span>
            <Badge variant={activeMode === "incoming_webhook" ? "ok" : "secondary"} className="text-[0.59375rem]">
              Recommended
            </Badge>
          </div>
          <span className="text-[0.6875rem] opacity-85">
            One-way Block Kit alerts to a channel webhook URL. No Slack App or Bot Token required.
          </span>
        </button>

        <button
          type="button"
          role="radio"
          aria-checked={activeMode === "bot_api"}
          disabled={modeReadOnly}
          onClick={() => onChangeDraft("slack_delivery_mode", "bot_api")}
          className={cn(
            "flex flex-col items-start gap-1 rounded-lg border p-3 text-left transition-colors",
            activeMode === "bot_api"
              ? "border-cyan/70 bg-cyan-bg/20 text-bright"
              : "border-border bg-deep/60 text-muted-foreground hover:bg-hover",
          )}
        >
          <div className="flex w-full items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
              <Bot className="h-3.5 w-3.5 text-cyan-bright" />
              Slack Bot API (Alternative)
            </span>
            <Badge variant={activeMode === "bot_api" ? "cyan" : "secondary"} className="text-[0.59375rem]">
              Full API
            </Badge>
          </div>
          <span className="text-[0.6875rem] opacity-85">
            Enables channel picker, private incident war rooms, and read-only Slack AI tools.
          </span>
        </button>
      </div>

      <div className="divide-y divide-border/35">{primaryItems.map(renderField)}</div>

      <div className="rounded-md border border-border/60 bg-deep/40">
        <button
          type="button"
          aria-expanded={altExpanded}
          onClick={() => setAltExpanded((v) => !v)}
          className="flex w-full items-center justify-between px-3 py-2 text-left text-xs font-semibold text-muted-foreground hover:text-bright"
        >
          <span className="inline-flex items-center gap-1.5">
            {altExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            {activeMode === "incoming_webhook"
              ? "Alternative: Slack Bot API (War Rooms & AI Read-Only Tools)"
              : "Optional Fallback: Incoming Webhook"}
          </span>
          {(activeMode === "incoming_webhook" ? botConfigured : webhookConfigured) && (
            <Badge variant="ok" className="text-[0.59375rem]">Configured</Badge>
          )}
        </button>
        {altExpanded && (
          <div className="divide-y divide-border/35 border-t border-border/50 px-3 py-2.5">
            {altItems.length > 0 ? (
              altItems.map(renderField)
            ) : (
              <p className="py-1 text-xs text-muted-foreground">
                No fields available for this delivery mode in the current profile.
              </p>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}
