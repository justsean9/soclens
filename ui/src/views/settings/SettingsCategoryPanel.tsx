import { Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { describeSettingSource } from "../../lib/settingsUtils";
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
import { AppearanceSection } from "./AppearanceSection";
import { DatabaseSettingsSection } from "./DatabaseSettingsSection";
import { GrafanaSettingsSection } from "./GrafanaSettingsSection";
import { ALL_INTEGRATION_IDS, matchIntegrationHealthCards } from "./integrationCatalog";
import { SplunkEsUserPicker } from "./SplunkEsUserPicker";
import { UserProfileSection } from "./UserProfileSection";

const UNSET_CHOICE = "__unset__";

function isEnforcedTlsItem(item: SanitizedSettingItem): boolean {
  const lower = item.key.toLowerCase();
  if (lower === "verify_ssl" || lower.endsWith("_verify_ssl")) {
    return true;
  }
  return item.choices.length === 1 && item.choices[0] === "true";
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
    const aiItems = data.settings.filter((s) => s.category === "ai");
    return (
      <div className="space-y-3">
        <AiSettingsSection
          items={aiItems}
          draft={draft}
          showSecrets={showSecrets}
          allowLocked={allowLocked}
          onChange={onChangeDraft}
          onClearKey={onClearKey}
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

  const hiddenSet = new Set(hiddenKeys.map((k) => k.toLowerCase()));
  const visibleItems: SanitizedSettingItem[] = (
    q
      ? data.settings.filter(
          (s) =>
            s.key.toLowerCase().includes(q) ||
            s.label.toLowerCase().includes(q) ||
            s.description.toLowerCase().includes(q) ||
            s.category.toLowerCase().includes(q),
        )
      : data.settings.filter((s) => s.category === selectedCat)
  ).filter((s) => !hiddenSet.has(s.key.toLowerCase()));

  const catHealth = !q ? matchIntegrationHealthCards(selectedCat, healthCards) : [];

  return (
    <div className="space-y-3">
      {!q && selectedCat === "grafana" && (
        <GrafanaSettingsSection
          targetProfile={data.target_profile}
          items={visibleItems}
          showSecrets={showSecrets}
          allowLocked={allowLocked}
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
          <form onSubmit={(e) => e.preventDefault()} className="divide-y divide-border/35">
            {visibleItems.map((item) => {
              const val = draft[item.key] ?? "";
              const choices = item.choices ?? [];
              const meta = describeSettingSource(item);
              const isCleared = clearKeys.includes(item.key);
              const isReadOnly = meta.isLocked && !allowLocked;

              if (isEnforcedTlsItem(item)) {
                return (
                  <div
                    key={item.key}
                    data-testid={`tls-enforced-${item.key}`}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-bright" title={item.key}>
                        <ShieldCheck className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
                        <span>{item.label}</span>
                        {showTechnicalKeys && (
                          <span className="font-mono text-[0.65625rem] font-normal text-dim">
                            ({item.key})
                          </span>
                        )}
                      </div>
                      <p className="text-[0.6875rem] text-muted-foreground">
                        TLS Verification: Always Enforced. Use a custom PEM CA bundle for internal PKI.
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="ok" className="text-[0.625rem]">
                        Always Enforced
                      </Badge>
                      {onNavigateNetworkPki && selectedCat !== "network" && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={onNavigateNetworkPki}
                        >
                          Custom CA Bundle →
                        </Button>
                      )}
                    </div>
                  </div>
                );
              }

              return (
                <div key={item.key} className="space-y-1.5 py-3 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor={`setting-input-${item.key}`}
                      className="flex flex-wrap items-center gap-1.5 text-xs font-semibold text-bright"
                      title={item.key}
                    >
                      {isReadOnly && <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />}
                      <span>{item.label}</span>
                      {showTechnicalKeys && (
                        <span className="font-mono text-[0.65625rem] font-normal text-dim">
                          ({item.key})
                        </span>
                      )}
                      {q && (
                        <Badge variant="secondary" className="text-[0.59375rem]">
                          {item.category}
                        </Badge>
                      )}
                    </label>
                    <div className="flex items-center gap-1.5">
                      {isCleared ? (
                        <Badge variant="destructive">WILL CLEAR</Badge>
                      ) : isReadOnly ? (
                        <Badge variant="secondary" className="text-[0.625rem]">
                          Managed by Org Admin
                        </Badge>
                      ) : (
                        <Badge variant={meta.variant}>{meta.label}</Badge>
                      )}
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
                    </div>
                  </div>

                  {item.key === "splunk_es_user" ? (
                    <SplunkEsUserPicker
                      value={val}
                      disabled={isReadOnly}
                      onChange={(next) => onChangeDraft(item.key, next)}
                      onStatus={onStatus}
                    />
                  ) : choices.length > 0 ? (
                    <Select
                      value={val ? val : UNSET_CHOICE}
                      disabled={isReadOnly}
                      onValueChange={(next) =>
                        onChangeDraft(item.key, next === UNSET_CHOICE ? "" : next)
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {choices.map((ch) => (
                          <SelectItem key={ch || UNSET_CHOICE} value={ch || UNSET_CHOICE}>
                            {ch || "(auto / unset)"}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : (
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
                  )}
                  <div className="text-[0.6875rem] text-dim">{item.description}</div>
                </div>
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
