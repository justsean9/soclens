import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { TimezoneCombobox } from "../../components/ui/timezone-combobox";
import { soclensApi } from "../../ipc/client";
import { describeSettingSource, resolveGlobalAllowInsecureCerts } from "../../lib/settingsUtils";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorHealthCard,
  ConnectorSettings,
  SanitizedSettingItem,
  StructuredSettingsPayload,
  UiBranding,
} from "../../types";
import { AiSettingsSection } from "./AiSettingsSection";
import { getAiProviderLabel } from "./aiProviderConfig";
import { AppearanceSection } from "./AppearanceSection";
import { DatabaseSettingsSection } from "./DatabaseSettingsSection";
import { GrafanaSettingsSection } from "./GrafanaSettingsSection";
import { HydratedUserPicker } from "./HydratedUserPicker";
import { ALL_INTEGRATION_IDS, matchIntegrationHealthCards } from "./integrationCatalog";
import { SettingsRow } from "./SettingsLayoutPrimitives";
import { UserProfileSection } from "./UserProfileSection";

const UNSET_CHOICE = "__unset__";

interface PresetOption {
  value: string;
  label: string;
}

const NUMERIC_PRESET_OPTIONS: Record<string, readonly PresetOption[]> = {
  token_expiry_warning_days: [
    { value: "7", label: "7 days" },
    { value: "14", label: "14 days" },
    { value: "30", label: "30 days" },
    { value: "60", label: "60 days" },
    { value: "90", label: "90 days" },
  ],
  max_ip_block_duration_days: [
    { value: "1", label: "1 day" },
    { value: "7", label: "7 days" },
    { value: "14", label: "14 days" },
    { value: "30", label: "30 days" },
    { value: "90", label: "90 days" },
    { value: "365", label: "365 days" },
  ],
  idle_auto_lock_minutes: [
    { value: "0", label: "Off / Manual" },
    { value: "5", label: "5 minutes" },
    { value: "15", label: "15 minutes" },
    { value: "30", label: "30 minutes" },
    { value: "60", label: "60 minutes" },
    { value: "120", label: "120 minutes" },
    { value: "480", label: "480 minutes (8h)" },
  ],
  salesforce_sync_interval_mins: [
    { value: "15", label: "15 minutes" },
    { value: "30", label: "30 minutes" },
    { value: "60", label: "60 minutes (1h)" },
    { value: "120", label: "120 minutes (2h)" },
    { value: "240", label: "240 minutes (4h)" },
    { value: "1440", label: "1440 minutes (24h)" },
  ],
};

function isPerConnectorTlsStatusItem(item: SanitizedSettingItem): boolean {
  const lower = item.key.toLowerCase();
  return lower === "verify_ssl" || lower.endsWith("_verify_ssl");
}

interface SettingsCategoryPanelProps {
  data: StructuredSettingsPayload;
  selectedCat: string;
  searchQuery: string;
  hiddenKeys?: readonly string[];
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys?: boolean;
  hideInlineActions?: boolean;
  saving: boolean;
  allowLocked?: boolean;
  healthCards?: ConnectorHealthCard[];
  healthLoading?: boolean;
  onTestHealth?: () => void;
  activeThemeId: string;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onSaveStructured: () => Promise<void>;
  onResetCategory: () => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onSelectTheme: (id: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onNavigateNetworkPki?: () => void;
  onStatus: (msg: string) => void;
}

export function SettingsCategoryPanel({
  data,
  selectedCat,
  searchQuery,
  hiddenKeys = [],
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys = false,
  hideInlineActions = false,
  saving,
  allowLocked = false,
  healthCards = [],
  healthLoading = false,
  onTestHealth,
  activeThemeId,
  preferences,
  policy,
  branding,
  settings,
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
}: SettingsCategoryPanelProps) {
  const q = searchQuery.trim().toLowerCase();

  const hiddenSet = useMemo(
    () => new Set(hiddenKeys.map((k) => k.toLowerCase())),
    [hiddenKeys],
  );
  const visibleItems: SanitizedSettingItem[] = useMemo(
    () =>
      (q
        ? data.settings.filter(
            (s) =>
              s.key.toLowerCase().includes(q) ||
              s.label.toLowerCase().includes(q) ||
              s.description.toLowerCase().includes(q) ||
              s.category.toLowerCase().includes(q),
          )
        : data.settings.filter((s) => s.category === selectedCat)
      ).filter((s) => !hiddenSet.has(s.key.toLowerCase())),
    [data.settings, hiddenSet, q, selectedCat],
  );

  const aiItems = useMemo(
    () => data.settings.filter((s) => s.category === "ai"),
    [data.settings],
  );

  const hasSnowFields = useMemo(
    () =>
      visibleItems.some(
        (item) =>
          item.key === "servicenow_default_assignment_group" ||
          item.key === "servicenow_default_category",
      ),
    [visibleItems],
  );
  const isSnowConfigured = useMemo(
    () =>
      settings.custom_fields?.servicenow_enabled === "true" ||
      data.settings.some(
        (s) =>
          s.category === "servicenow" &&
          s.configured &&
          (s.key.includes("url") || s.key.includes("user") || s.key.includes("token")),
      ),
    [data.settings, settings.custom_fields],
  );

  const [snowGroups, setSnowGroups] = useState<ComboboxOption[]>([]);
  const [snowCategories, setSnowCategories] = useState<ComboboxOption[]>([]);
  const [snowHydrating, setSnowHydrating] = useState(false);

  useEffect(() => {
    if (!hasSnowFields || !isSnowConfigured) {
      setSnowGroups([]);
      setSnowCategories([]);
      return;
    }
    let cancelled = false;
    setSnowHydrating(true);
    void soclensApi
      .hydrateServiceNowOptions({ table: "incident", limit: 100 })
      .then((res) => {
        if (cancelled) return;
        setSnowGroups(
          (res.groups ?? []).map((g) => ({
            value: g.name || g.sys_id,
            label: g.name || g.sys_id,
            description: g.description || g.sys_id,
          })),
        );
        setSnowCategories(
          (res.choices?.category ?? []).map((c) => ({
            value: c.value,
            label: c.label || c.value,
          })),
        );
      })
      .catch(() => {
        if (cancelled) return;
        setSnowGroups([]);
        setSnowCategories([]);
      })
      .finally(() => {
        if (!cancelled) setSnowHydrating(false);
      });
    return () => {
      cancelled = true;
    };
  }, [hasSnowFields, isSnowConfigured]);

  if (!q && selectedCat === "_user_profile") {
    return (
      <UserProfileSection
        preferences={preferences}
        settings={settings}
        policy={policy}
        branding={branding}
        draft={draft}
        settingItems={data.settings}
        userCredentials={data.user_credentials}
        targetProfile={data.target_profile}
        showTechnicalKeys={showTechnicalKeys}
        allowLocked={allowLocked}
        onChangeDraft={onChangeDraft}
        onSaveDesktopPrefs={onSaveDesktopPrefs}
        onAppliedBootstrap={onAppliedBootstrap}
        onBootstrapUpdated={onBootstrapUpdated}
        onSettingsUpdated={onSettingsUpdated}
        onStatus={onStatus}
      />
    );
  }

  if (!q && selectedCat === "_appearance") {
    return (
      <AppearanceSection
        activeThemeId={activeThemeId}
        preferences={preferences}
        onSelectTheme={onSelectTheme}
        onSaveDesktopPrefs={onSaveDesktopPrefs}
      />
    );
  }

  if (!q && selectedCat === "ai") {
    return (
      <div className="space-y-3">
        <AiSettingsSection
          items={aiItems}
          allSettings={data.settings}
          allowInsecureCerts={resolveGlobalAllowInsecureCerts(draft, data.settings, settings)}
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          allowLocked={allowLocked}
          onChange={onChangeDraft}
          onClearKey={onClearKey}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={onStatus}
        />
        {!hideInlineActions && (
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => void onResetCategory()}>
              Reset Category
            </Button>
            <Button type="button" size="sm" disabled={saving} onClick={() => void onSaveStructured()}>
              {saving ? "Saving..." : "Save AI Settings"}
            </Button>
          </div>
        )}
      </div>
    );
  }

  if (!q && selectedCat === "database") {
    const dbItems = data.settings.filter((s) => s.category === "database");
    return (
      <div className="space-y-3">
        <DatabaseSettingsSection
          items={dbItems}
          draft={draft}
          targetProfile={data.target_profile}
          activeProfile={data.active_profile}
          clearKeys={clearKeys}
          allowLocked={allowLocked}
          onChange={onChangeDraft}
          onClearKey={onClearKey}
          onApplied={onAppliedBootstrap}
          onStatus={onStatus}
        />
      </div>
    );
  }

  const catHealth = !q ? matchIntegrationHealthCards(selectedCat, healthCards) : [];

  return (
    <div className="space-y-3">
      {!q && selectedCat === "grafana" && (
        <GrafanaSettingsSection
          targetProfile={data.target_profile}
          items={visibleItems}
          showSecrets={showSecrets}
          allowLocked={allowLocked}
          allowInsecureCerts={resolveGlobalAllowInsecureCerts(draft, data.settings, settings)}
          onApplied={onAppliedBootstrap}
          onStatus={onStatus}
        />
      )}
      <Card className="sl-card space-y-3 border-border/60 bg-card p-5">
        {(q || !hideInlineActions) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-2.5">
            {q ? (
              <strong className="text-xs text-bright">
                {`Matching Settings (${visibleItems.length})`}
              </strong>
            ) : (
              <span />
            )}
            {!hideInlineActions && (
              <div className="flex items-center gap-2">
                {!q && onTestHealth && ALL_INTEGRATION_IDS.has(selectedCat) && (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={healthLoading}
                    onClick={onTestHealth}
                  >
                    <RefreshCw className={healthLoading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
                    {healthLoading ? "Testing..." : "Test Connection"}
                  </Button>
                )}
                {!q && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={saving}
                    onClick={() => void onResetCategory()}
                  >
                    Reset Category
                  </Button>
                )}
                <Button type="button" size="xs" disabled={saving} onClick={() => void onSaveStructured()}>
                  {saving ? "Saving..." : "Save Settings"}
                </Button>
              </div>
            )}
          </div>
        )}

        {catHealth.length > 0 && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {catHealth.map((card) => (
              <div
                key={card.id}
                className={
                  card.ok
                    ? "flex items-center justify-between gap-2 rounded-md border border-ok/35 bg-ok-bg px-3 py-1.5 text-[0.6875rem]"
                    : card.error
                      ? "flex items-center justify-between gap-2 rounded-md border border-destructive/45 bg-destructive-bg px-3 py-1.5 text-[0.6875rem]"
                      : "flex items-center justify-between gap-2 rounded-md bg-surface px-3 py-1.5 text-[0.6875rem]"
                }
              >
                <div className="min-w-0">
                  <strong className="text-bright">{card.label}:</strong>{" "}
                  <span
                    className={
                      card.ok
                        ? "text-ok-bright"
                        : card.error
                          ? "text-destructive-bright"
                          : "text-muted-foreground"
                    }
                  >
                    {!card.ok && card.error ? card.error : card.detail}
                  </span>
                </div>
                <Badge variant={card.ok ? "ok" : card.error ? "destructive" : "secondary"}>
                  {card.status}
                </Badge>
              </div>
            ))}
          </div>
        )}

        {visibleItems.length === 0 ? (
          <div className="py-4 text-xs text-muted-foreground">
            {q
              ? `No settings matched "${searchQuery}".`
              : "No editable keys in this section."}
          </div>
        ) : (
          <form
            onSubmit={(e) => e.preventDefault()}
            className="divide-y divide-border/40 rounded-lg border border-border/50 bg-deep/40"
          >
            {visibleItems.map((item) => {
              const val = draft[item.key] ?? "";
              const choices = item.choices ?? [];
              const meta = describeSettingSource(item);
              const isCleared = clearKeys.includes(item.key);
              const isReadOnly = meta.isLocked && !allowLocked;

              if (isPerConnectorTlsStatusItem(item)) {
                const globalAllowInsecureCerts = resolveGlobalAllowInsecureCerts(
                  draft,
                  data.settings,
                  settings,
                );
                return (
                  <div key={item.key} data-testid={`tls-status-${item.key}`}>
                    <SettingsRow
                      label={item.label}
                      description={
                        globalAllowInsecureCerts
                          ? "Global TLS verification is bypassed (Allow Insecure TLS Certificates is enabled in Network settings)."
                          : "Controlled globally via Network -> Allow Insecure TLS Certificates (currently verified)."
                      }
                      technicalKey={showTechnicalKeys ? item.key : undefined}
                      badge={
                        globalAllowInsecureCerts ? (
                          <AlertTriangle
                            className="h-3.5 w-3.5 text-warn-bright"
                            aria-hidden="true"
                          />
                        ) : (
                          <ShieldCheck
                            className="h-3.5 w-3.5 text-ok-bright"
                            aria-hidden="true"
                          />
                        )
                      }
                    >
                      <div className="flex flex-wrap items-center justify-end gap-2">
                        <Badge
                          variant={globalAllowInsecureCerts ? "warn" : "ok"}
                          className="text-[0.625rem]"
                        >
                          {globalAllowInsecureCerts
                            ? "Global: Insecure Allowed"
                            : "Global: TLS Verified"}
                        </Badge>
                        {onNavigateNetworkPki && selectedCat !== "network" && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={onNavigateNetworkPki}
                          >
                            Network TLS Settings →
                          </Button>
                        )}
                      </div>
                    </SettingsRow>
                  </div>
                );
              }

              const numericPresets = NUMERIC_PRESET_OPTIONS[item.key];
              const rowBadges = (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  {isReadOnly && (
                    <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />
                  )}
                  {q && (
                    <Badge variant="secondary" className="text-[0.59375rem]">
                      {item.category}
                    </Badge>
                  )}
                  {isCleared ? (
                    <Badge variant="destructive">WILL CLEAR</Badge>
                  ) : isReadOnly ? (
                    <Badge variant="secondary" className="text-[0.625rem]">
                      Managed by Org Admin
                    </Badge>
                  ) : (
                    <Badge variant={meta.variant}>{meta.label}</Badge>
                  )}
                </span>
              );

              let control: React.ReactNode;
              if (item.key === "soclens_timezone") {
                control = (
                  <TimezoneCombobox
                    id={`setting-input-${item.key}`}
                    value={val}
                    disabled={isReadOnly}
                    ariaLabel={item.label}
                    onChange={(next) => onChangeDraft(item.key, next)}
                  />
                );
              } else if (item.key === "splunk_es_user") {
                control = (
                  <HydratedUserPicker
                    integrationId="splunk"
                    integrationLabel="Splunk & Splunk ES"
                    value={val}
                    disabled={isReadOnly}
                    ariaLabel={item.label}
                    onChange={(next) => onChangeDraft(item.key, next)}
                    onStatus={onStatus}
                  />
                );
              } else if (
                item.key === "servicenow_default_assignment_group" ||
                item.key === "servicenow_default_category"
              ) {
                const isGroup = item.key === "servicenow_default_assignment_group";
                const baseOpts = isGroup ? snowGroups : snowCategories;
                const mergedOpts =
                  val && !baseOpts.some((o) => o.value === val)
                    ? [{ value: val, label: `${val} (saved)` }, ...baseOpts]
                    : baseOpts;
                control = (
                  <SearchableCombobox
                    id={`setting-input-${item.key}`}
                    value={val}
                    options={mergedOpts}
                    onValueChange={(next) => onChangeDraft(item.key, next)}
                    disabled={isReadOnly || !isSnowConfigured}
                    loading={snowHydrating}
                    clearable
                    ariaLabel={item.label}
                    placeholder={
                      !isSnowConfigured
                        ? "Connect ServiceNow first..."
                        : isGroup
                          ? "Select assignment group..."
                          : "Select category..."
                    }
                    searchPlaceholder={
                      isGroup ? "Search ServiceNow groups..." : "Search categories..."
                    }
                    emptyMessage={
                      isSnowConfigured
                        ? "No matching ServiceNow options."
                        : "ServiceNow is not configured."
                    }
                  />
                );
              } else if (numericPresets) {
                const hasCustomValue =
                  val !== "" && !numericPresets.some((p) => p.value === val);
                control = (
                  <Select
                    value={val !== "" ? val : UNSET_CHOICE}
                    disabled={isReadOnly}
                    onValueChange={(next) =>
                      onChangeDraft(item.key, next === UNSET_CHOICE ? "" : next)
                    }
                  >
                    <SelectTrigger id={`setting-input-${item.key}`} aria-label={item.label}>
                      <SelectValue placeholder="Select..." />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={UNSET_CHOICE}>(unset)</SelectItem>
                      {hasCustomValue && (
                        <SelectItem value={val}>{val} (saved custom)</SelectItem>
                      )}
                      {numericPresets.map((preset) => (
                        <SelectItem key={preset.value} value={preset.value}>
                          {preset.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                );
              } else if (choices.length > 0) {
                control = (
                  <Select
                    value={val ? val : UNSET_CHOICE}
                    disabled={isReadOnly}
                    onValueChange={(next) =>
                      onChangeDraft(item.key, next === UNSET_CHOICE ? "" : next)
                    }
                  >
                    <SelectTrigger id={`setting-input-${item.key}`} aria-label={item.label}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {choices.map((ch) => (
                        <SelectItem key={ch || UNSET_CHOICE} value={ch || UNSET_CHOICE}>
                          {ch
                            ? item.key === "rf_llm_provider"
                              ? getAiProviderLabel(ch)
                              : ch
                            : "(auto / unset)"}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                );
              } else {
                control = (
                  <Input
                    id={`setting-input-${item.key}`}
                    type={item.secret && !showSecrets ? "password" : "text"}
                    className="font-mono text-xs"
                    value={val}
                    disabled={isReadOnly}
                    onChange={(e) => onChangeDraft(item.key, e.target.value)}
                    placeholder={
                      item.secret && item.configured && !isCleared
                        ? showSecrets
                          ? `Configured (${meta.label}) — type to rotate`
                          : "Configured — leave blank to keep existing key"
                        : item.description
                    }
                  />
                );
              }

              return (
                <SettingsRow
                  key={item.key}
                  label={item.label}
                  htmlFor={`setting-input-${item.key}`}
                  description={item.description}
                  technicalKey={showTechnicalKeys ? item.key : undefined}
                  badge={rowBadges}
                  controlClassName="gap-1.5"
                >
                  <div className="min-w-0 flex-1">{control}</div>
                  {!isReadOnly && (item.configured || val !== "") && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => onClearKey(item.key)}
                    >
                      Clear
                    </Button>
                  )}
                </SettingsRow>
              );
            })}
          </form>
        )}

        {!hideInlineActions && (
          <div className="flex justify-end pt-1">
            <Button
              type="button"
              size="sm"
              disabled={saving}
              onClick={() => void onSaveStructured()}
            >
              {saving ? "Saving..." : "Save Settings"}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
