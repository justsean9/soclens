import { useState } from "react";
import { ArrowLeft, PowerOff, RefreshCw, ShieldCheck, Wrench } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import {
  instancesJsonKey,
  isMultiInstanceIntegration,
} from "../../lib/integrationFields";
import { getToolsForIntegration } from "../../lib/toolCatalog";
import { cn } from "../../lib/utils";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorHealthCard,
  ConnectorSettings,
  StructuredSettingsPayload,
  UiBranding,
} from "../../types";
import { DangerZoneCard } from "./DangerZoneCard";
import {
  domainLabel,
  type IntegrationRuntimeSummary,
} from "./integrationCatalog";
import { NotificationTargetsTestBar } from "./NotificationTargetsTestBar";
import { SalesforceInstancesEditor } from "./SalesforceInstancesEditor";
import { SettingsCategoryPanel } from "./SettingsCategoryPanel";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
import { SettingsMultiInstanceCard } from "./SettingsMultiInstanceCard";
import { SlackSettingsSection } from "./SlackSettingsSection";
import { WebhookTargetsAndRulesEditor } from "./WebhookTargetsAndRulesEditor";

const EXTRA_HIDDEN_KEYS_BY_INTEGRATION: Record<string, readonly string[]> = {
  grafana: [
    "grafana_base_url",
    "grafana_auth_mode",
    "grafana_api_token",
    "grafana_username",
    "grafana_password",
    "grafana_org_id",
    "grafana_default_loki_uid",
    "grafana_default_prom_uid",
    "grafana_loki_direct_url",
    "grafana_instances_json",
  ],
  salesforce: [
    "salesforce_name",
    "salesforce_api_url",
    "salesforce_login_url",
    "salesforce_web_base_url",
    "salesforce_api_version",
    "salesforce_auth_mode",
    "salesforce_client_id",
    "salesforce_client_secret",
    "salesforce_username",
    "salesforce_password",
    "salesforce_security_token",
    "salesforce_refresh_token",
    "salesforce_access_token",
    "salesforce_instances_json",
  ],
  webhooks: [
    "webhook_targets_json",
    "webhook_rules_json",
  ],
};

interface IntegrationDetailViewProps {
  integrationId: string;
  summary: IntegrationRuntimeSummary | undefined;
  data: StructuredSettingsPayload;
  bootstrap?: BootstrapState;
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys: boolean;
  saving: boolean;
  allowLocked: boolean;
  healthCards: ConnectorHealthCard[];
  healthLoading: boolean;
  activeThemeId: string;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  onBack: () => void;
  onToggleEnabled: (integrationId: string, enabled: boolean) => Promise<void>;
  onTestHealth: () => void;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onSaveStructured: () => Promise<void>;
  onResetCategory: (categoryId: string) => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onSelectTheme: (id: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onNavigateNetworkPki: () => void;
  onStatus: (msg: string) => void;
}

export function IntegrationDetailView({
  integrationId,
  summary,
  data,
  bootstrap,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys,
  saving,
  allowLocked,
  healthCards,
  healthLoading,
  activeThemeId,
  preferences,
  policy,
  branding,
  settings,
  onBack,
  onToggleEnabled,
  onTestHealth,
  onChangeDraft,
  onClearKey,
  onSaveStructured,
  onResetCategory,
  onAppliedBootstrap,
  onSelectTheme,
  onSaveDesktopPrefs,
  onBootstrapUpdated,
  onSettingsUpdated,
  onNavigateNetworkPki,
  onStatus,
}: IntegrationDetailViewProps) {
  const [savingTools, setSavingTools] = useState(false);
  const [toolError, setToolError] = useState<string | null>(null);

  const title = summary?.descriptor.label ?? integrationId;
  const enabled = summary?.enabled ?? false;
  const enabledKey = summary?.descriptor.enabledKey ?? `${integrationId}_enabled`;
  const isGenericMultiInstance = isMultiInstanceIntegration(integrationId);
  const dynamicInstanceKeys = isGenericMultiInstance
    ? [
        instancesJsonKey(integrationId),
        ...data.settings
          .filter(
            (s) =>
              s.category === integrationId &&
              s.key.startsWith(`${integrationId}_instance_`),
          )
          .map((s) => s.key),
      ]
    : [];
  const integrationTools = getToolsForIntegration(integrationId);
  const disabledSet = new Set((policy.disabled_tools ?? []).map((t) => t.toLowerCase()));

  async function handleToggleTool(toolName: string, nextEnabled: boolean) {
    if (!bootstrap || !onBootstrapUpdated) return;
    setSavingTools(true);
    setToolError(null);
    try {
      const nextDisabled = new Set(policy.disabled_tools ?? []);
      if (nextEnabled) nextDisabled.delete(toolName);
      else nextDisabled.add(toolName);
      const nextPolicy: AIPolicyConfig = {
        ...policy,
        disabled_tools: Array.from(nextDisabled),
      };
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: nextPolicy,
        preferences: bootstrap.preferences,
        branding: bootstrap.branding,
      });
      onBootstrapUpdated(next);
      onStatus(`${toolName} ${nextEnabled ? "enabled" : "disabled"} for AI.`);
    } catch (err) {
      const msg = `Failed to update AI tool policy: ${String(err)}`;
      setToolError(msg);
      onStatus(msg);
    } finally {
      setSavingTools(false);
    }
  }

  return (
    <div className="space-y-4" data-testid={`integration-detail-${integrationId}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="ghost" size="xs" onClick={onBack}>
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Integrations
          </Button>
          <span className="text-xs text-dim">/</span>
          <h3 className="text-sm font-semibold text-bright">{title}</h3>
          {summary && (
            <Badge variant="secondary" className="text-[0.625rem]">
              {domainLabel(summary.descriptor.domain)}
            </Badge>
          )}
          <Badge variant={enabled ? "ok" : "secondary"} className="text-[0.625rem]">
            {enabled ? "Enabled" : "Disabled"}
          </Badge>
        </div>

        <div className="flex items-center gap-3">
          {enabled && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={healthLoading}
              onClick={onTestHealth}
            >
              <RefreshCw
                className={cn("h-3 w-3", healthLoading && "animate-spin")}
                aria-hidden="true"
              />
              {healthLoading ? "Testing..." : "Test Connection"}
            </Button>
          )}

          <label className="flex cursor-pointer items-center gap-2 rounded-md border border-border/60 bg-surface px-2.5 py-1 text-xs">
            <span className="font-medium text-bright">
              {enabled ? "Enabled" : "Disabled"}
            </span>
            <Switch
              aria-label={`Enable ${title}`}
              checked={enabled}
              disabled={saving}
              onCheckedChange={(nextVal) => void onToggleEnabled(integrationId, nextVal)}
            />
          </label>
        </div>
      </div>

      {!enabled ? (
        <Card
          data-testid={`integration-disabled-state-${integrationId}`}
          className="sl-card space-y-3 border-dashed border-border/70 bg-card/60 p-6 text-center"
        >
          <div className="mx-auto flex h-9 w-9 items-center justify-center rounded-full bg-surface text-muted-foreground">
            <PowerOff className="h-4 w-4" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-bright">{title} is disabled</h4>
            <p className="mx-auto max-w-md text-xs text-muted-foreground">
              Settings are hidden while this integration is disabled.{" "}
              {integrationTools.length > 0
                ? `All ${integrationTools.length} AI tool${integrationTools.length === 1 ? "" : "s"} are disabled and never exposed to the AI.`
                : "Outbound sync, health checks, and notifications are disabled."}
            </p>
          </div>
          <div className="pt-1">
            <Button
              type="button"
              size="xs"
              disabled={saving}
              onClick={() => void onToggleEnabled(integrationId, true)}
            >
              Enable {title}
            </Button>
          </div>
        </Card>
      ) : (
        <>
          {integrationId === "slack" ? (
            <SlackSettingsSection
              data={data}
              draft={draft}
              clearKeys={clearKeys}
              showSecrets={showSecrets}
              showTechnicalKeys={showTechnicalKeys}
              allowLocked={allowLocked}
              healthCards={healthCards}
              onChangeDraft={onChangeDraft}
              onClearKey={onClearKey}
              onNavigateNetworkPki={onNavigateNetworkPki}
            />
          ) : (
            <SettingsCategoryPanel
              data={data}
              selectedCat={integrationId}
              searchQuery=""
              hiddenKeys={[
                enabledKey,
                ...dynamicInstanceKeys,
                ...(EXTRA_HIDDEN_KEYS_BY_INTEGRATION[integrationId] ?? []),
              ]}
              draft={draft}
              clearKeys={clearKeys}
              showSecrets={showSecrets}
              showTechnicalKeys={showTechnicalKeys}
              hideInlineActions
              saving={saving}
              allowLocked={allowLocked}
              healthCards={healthCards}
              healthLoading={healthLoading}
              onTestHealth={onTestHealth}
              activeThemeId={activeThemeId}
              preferences={preferences}
              policy={policy}
              branding={branding}
              settings={settings}
              onChangeDraft={onChangeDraft}
              onClearKey={onClearKey}
              onSaveStructured={onSaveStructured}
              onResetCategory={() => onResetCategory(integrationId)}
              onAppliedBootstrap={onAppliedBootstrap}
              onSelectTheme={onSelectTheme}
              onSaveDesktopPrefs={onSaveDesktopPrefs}
              onBootstrapUpdated={onBootstrapUpdated}
              onSettingsUpdated={onSettingsUpdated}
              onNavigateNetworkPki={onNavigateNetworkPki}
              onStatus={onStatus}
            />
          )}

          {isGenericMultiInstance && (
            <SettingsMultiInstanceCard
              integrationId={integrationId}
              integrationLabel={title}
              enabledKey={enabledKey}
              data={data}
              bootstrap={bootstrap}
              draft={draft}
              healthCards={healthCards}
              saving={saving}
              onChangeDraft={onChangeDraft}
              onClearKey={onClearKey}
            />
          )}

          {integrationId === "salesforce" && (
            <SalesforceInstancesEditor
              targetProfile={data.target_profile}
              onAppliedBootstrap={onAppliedBootstrap}
              onStatus={onStatus}
            />
          )}

          {integrationId === "webhooks" && (
            <WebhookTargetsAndRulesEditor
              targetProfile={data.target_profile}
              onAppliedBootstrap={onAppliedBootstrap}
              onStatus={onStatus}
            />
          )}

          {(integrationId === "slack" ||
            integrationId === "teams" ||
            integrationId === "xmatters") && (
            <NotificationTargetsTestBar platform={integrationId} />
          )}

          {integrationTools.length > 0 && (
            <Card
              data-testid={`integration-tools-card-${integrationId}`}
              className="sl-card space-y-3 border-border/60 bg-card p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-2.5">
                <div className="flex items-center gap-2">
                  <Wrench className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                  <strong className="text-xs text-bright">
                    AI Read-Only Tools ({integrationTools.length})
                  </strong>
                </div>
                <Badge variant="cyan" className="text-[0.625rem]">
                  {integrationTools.filter((t) => !disabledSet.has(t.name.toLowerCase())).length} /{" "}
                  {integrationTools.length} Active
                </Badge>
              </div>
              <SettingsFeedbackBanner
                error={toolError}
                onDismissError={() => setToolError(null)}
              />
              {integrationId === "slack" &&
                !data.settings.some((s) => s.key === "slack_bot_token" && s.configured) &&
                !draft.slack_bot_token?.trim() && (
                  <p className="text-[0.6875rem] text-muted-foreground">
                    Slack read-only AI tools require Slack Bot API mode (Incoming Webhook mode is write-only outbound notifications).
                  </p>
                )}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {integrationTools.map((tool) => {
                  const toolEnabled = !disabledSet.has(tool.name.toLowerCase());
                  return (
                    <label
                      key={tool.name}
                      title={tool.description}
                      className="flex cursor-pointer items-center justify-between gap-2 rounded-md bg-surface px-2.5 py-2 text-xs transition-colors hover:bg-hover/70"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1 font-mono text-[0.6875rem] font-semibold text-bright">
                          <ShieldCheck className="h-3 w-3 shrink-0 text-accent-bright" aria-hidden="true" />
                          <span className="truncate">{tool.name}</span>
                        </div>
                        <div className="truncate text-[0.625rem] text-dim">{tool.label}</div>
                      </div>
                      <Switch
                        aria-label={`Allow tool ${tool.name}`}
                        checked={toolEnabled}
                        disabled={savingTools || !bootstrap || !onBootstrapUpdated}
                        onCheckedChange={(checked) => void handleToggleTool(tool.name, checked)}
                      />
                    </label>
                  );
                })}
              </div>
            </Card>
          )}

          <DangerZoneCard
            actions={[
              {
                id: `reset-${integrationId}`,
                title: `Reset ${title} configuration`,
                description:
                  "Clear all unlocked local profile values for this integration. Admin-locked database policies are untouched.",
                buttonLabel: "Reset Integration",
                confirmTitle: `Reset ${title}?`,
                confirmBody: `This clears all unlocked local settings stored under ${title} for profile "${data.target_profile}".`,
                disabled: saving,
                onConfirm: () => onResetCategory(integrationId),
              },
            ]}
          />
        </>
      )}
    </div>
  );
}
