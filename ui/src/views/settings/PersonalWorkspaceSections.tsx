import { useState } from "react";
import { Check, FolderInput, Lock, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { isSettingLocked } from "../../lib/settingsUtils";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { cn } from "../../lib/utils";
import type {
  AppPreferences,
  ConnectorHealthCard,
  StructuredSettingsPayload,
} from "../../types";
import { DangerZoneCard } from "./DangerZoneCard";
import { getAiProviderLabel } from "./aiProviderConfig";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
import { SettingsGroup, SettingsRow } from "./SettingsLayoutPrimitives";
import {
  ALL_INTEGRATION_IDS,
  domainLabel,
  resolveIntegrationDescriptors,
  summarizeIntegration,
} from "./integrationCatalog";

/* ── Notifications & Chat (Instant Autosave) ──────────────────────────── */

interface NotificationsChatPanelProps {
  preferences: AppPreferences;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
}

export function NotificationsChatPanel({
  preferences,
  onSaveDesktopPrefs,
}: NotificationsChatPanelProps) {
  const [savedNotice, setSavedNotice] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();

  async function saveInstant(next: AppPreferences) {
    setErrorMsg(null);
    try {
      const ok = await onSaveDesktopPrefs(next);
      if (ok === false) {
        setSavedNotice(false);
        setErrorMsg("Failed to save notification & chat preferences.");
        return;
      }
      setSavedNotice(true);
      scheduleTimeout(() => setSavedNotice(false), 1800);
    } catch (err) {
      setSavedNotice(false);
      setErrorMsg(`Failed to save preferences: ${String(err)}`);
    }
  }

  return (
    <div className="space-y-4" data-testid="settings-notifications">
      <SettingsFeedbackBanner
        error={errorMsg}
        onDismissError={() => setErrorMsg(null)}
      />

      <SettingsGroup
        title="Desktop &amp; AI Chat Defaults"
        actions={
          savedNotice ? (
            <Badge variant="ok" className="gap-1 text-[0.625rem]">
              <Check className="h-3 w-3" aria-hidden="true" />
              Saved
            </Badge>
          ) : (
            <Badge variant="secondary" className="text-[0.625rem]">
              Auto-saves immediately
            </Badge>
          )
        }
      >
        {[
          {
            id: "notif-tray",
            title: "Minimize to System Tray on Close",
            desc: "Keep SOCLens running quietly in your desktop tray when closing the window.",
            checked: preferences.minimize_to_tray && !preferences.quit_on_close,
            onChange: (checked: boolean) =>
              void saveInstant({
                ...preferences,
                minimize_to_tray: checked,
                quit_on_close: !checked,
              }),
          },
          {
            id: "notif-os-alerts",
            title: "Native OS Notifications on Queue Sync",
            desc: "Alert you via desktop notification when new high-priority notables arrive.",
            checked: preferences.desktop_notifications,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, desktop_notifications: checked }),
          },
          {
            id: "notif-thinking",
            title: "Show AI Thinking Steps by Default",
            desc: "Expand model reasoning traces automatically in Threat Hunt and Queue Copilot.",
            checked: preferences.show_thinking,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_thinking: checked }),
          },
          {
            id: "notif-tools",
            title: "Show AI Tool Traces by Default",
            desc: "Display executed read-only connector queries inline beneath assistant replies.",
            checked: preferences.show_tools,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_tools: checked }),
          },
          {
            id: "notif-findings",
            title: "Show Matched Findings Badges by Default",
            desc: "Surface tenant knowledge matches and IOC hits directly on investigation threads.",
            checked: preferences.show_matched_findings,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_matched_findings: checked }),
          },
        ].map((row) => (
          <SettingsRow
            key={row.id}
            label={row.title}
            htmlFor={row.id}
            description={row.desc}
            controlClassName="sm:min-w-0"
          >
            <Switch id={row.id} checked={row.checked} onCheckedChange={row.onChange} />
          </SettingsRow>
        ))}
      </SettingsGroup>
    </div>
  );
}

/* ── Connected Services (Calm Analyst Read-Only Summary) ──────────────── */

interface ConnectedServicesSummaryProps {
  data: StructuredSettingsPayload;
  healthCards: ConnectorHealthCard[];
  draft: Record<string, string>;
  isAdmin: boolean;
  enabledIntegrations?: ReadonlySet<string>;
  onChangeDraft: (key: string, value: string) => void;
  onOpenIntegrationsHub?: () => void;
}

export function ConnectedServicesSummary({
  data,
  healthCards,
  draft,
  isAdmin,
  enabledIntegrations,
  onChangeDraft,
  onOpenIntegrationsHub,
}: ConnectedServicesSummaryProps) {
  const descriptors = resolveIntegrationDescriptors(data.categories);
  const configuredServices = descriptors
    .map((desc) => summarizeIntegration(desc, data.settings, healthCards, enabledIntegrations))
    .filter((s) => s.enabled);

  const unlockedWorkspaceOverrides = data.settings.filter(
    (item) =>
      item.scope === "workspace" &&
      !isSettingLocked(item) &&
      !item.privileged &&
      !item.secret &&
      (!ALL_INTEGRATION_IDS.has(item.category) ||
        !enabledIntegrations ||
        enabledIntegrations.has(item.category)),
  );

  return (
    <div className="space-y-4" data-testid="settings-connected-services">
      <SettingsGroup
        title="Organization Integrations"
        actions={
          isAdmin && onOpenIntegrationsHub ? (
            <Button type="button" variant="outline" size="xs" onClick={onOpenIntegrationsHub}>
              Manage in Integrations Hub →
            </Button>
          ) : undefined
        }
      >
        {configuredServices.length === 0 ? (
          <div className="px-4 py-5 text-center text-xs text-muted-foreground">
            No organization integrations are configured yet. Contact your SOC administrator to
            connect platforms.
          </div>
        ) : (
          configuredServices.map((svc) => {
            const rawDetail =
              svc.healthDetail &&
              !svc.healthDetail.toLowerCase().includes("configure credentials below")
                ? svc.healthDetail
                : svc.descriptor.description;
            const detailText = rawDetail.replace(/\s*\(add optional api keys below\)/i, "");
            return (
              <SettingsRow
                key={svc.descriptor.id}
                label={svc.descriptor.label}
                description={detailText}
                badge={
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      className={cn(
                        "h-2 w-2 rounded-full",
                        svc.status === "connected" ? "bg-ok-bright" : "bg-warn-bright",
                      )}
                      aria-hidden="true"
                    />
                    <Badge variant="secondary" className="text-[0.59375rem]">
                      {domainLabel(svc.descriptor.domain)}
                    </Badge>
                  </span>
                }
                controlClassName="sm:min-w-0"
              >
                <div className="flex items-center gap-2">
                  <span className="text-[0.6875rem] text-muted-foreground">{svc.statusLabel}</span>
                  <Badge variant="secondary" className="gap-1 text-[0.625rem]">
                    <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                    Managed by Org Admin
                  </Badge>
                </div>
              </SettingsRow>
            );
          })
        )}
      </SettingsGroup>

      {unlockedWorkspaceOverrides.length > 0 && (
        <SettingsGroup
          title="Unlocked Overrides"
          description="Workspace settings unlocked by your administrator for personal customization."
        >
          {unlockedWorkspaceOverrides.map((item) => {
            const choices = item.choices ?? [];
            const val = draft[item.key] ?? "";
            return (
              <SettingsRow
                key={item.key}
                label={item.label}
                htmlFor={`override-${item.key}`}
                description={item.description}
              >
                {choices.length > 0 ? (
                  <Select
                    value={val || "__unset__"}
                    onValueChange={(next) =>
                      onChangeDraft(item.key, next === "__unset__" ? "" : next)
                    }
                  >
                    <SelectTrigger id={`override-${item.key}`} aria-label={item.label}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {choices.map((ch) => (
                        <SelectItem key={ch || "__unset__"} value={ch || "__unset__"}>
                          {ch
                            ? item.key === "rf_llm_provider"
                              ? getAiProviderLabel(ch)
                              : ch
                            : "(auto / unset)"}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    id={`override-${item.key}`}
                    className="font-mono text-xs"
                    value={val}
                    onChange={(e) => onChangeDraft(item.key, e.target.value)}
                    placeholder={item.description}
                  />
                )}
              </SettingsRow>
            );
          })}
        </SettingsGroup>
      )}
    </div>
  );
}

/* ── Profiles & Storage (Progressive Disclosure + Danger Zone) ────────── */

interface ProfilesStoragePanelProps {
  data: StructuredSettingsPayload;
  isAdmin: boolean;
  rehydrating: boolean;
  saving: boolean;
  onSwitchProfile: (profile: string) => Promise<void>;
  onCreateProfile: (name: string) => Promise<void>;
  onRehydrate: () => Promise<void>;
  onImportPath: (path: string) => Promise<void>;
  onResetCurrentProfileOverrides: () => Promise<void>;
}

export function ProfilesStoragePanel({
  data,
  isAdmin,
  rehydrating,
  saving,
  onSwitchProfile,
  onCreateProfile,
  onRehydrate,
  onImportPath,
  onResetCurrentProfileOverrides,
}: ProfilesStoragePanelProps) {
  const [newProfile, setNewProfile] = useState("");
  const [importPath, setImportPath] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  async function runAction(fn: () => Promise<void>, okText?: string) {
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await fn();
      if (okText) setSuccessMsg(okText);
    } catch (err) {
      setErrorMsg(String(err));
    }
  }

  return (
    <div className="space-y-4" data-testid="settings-profiles-storage">
      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <SettingsGroup title="Storage &amp; Encryption">
        <SettingsRow
          label="Active Store"
          description="Local secret encryption status."
          controlClassName="sm:min-w-0"
        >
          <div className="flex items-center gap-1.5 font-mono text-[0.71875rem] text-bright">
            <ShieldCheck className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
            {data.encryption_summary || "Encrypted Local Vault"}
          </div>
        </SettingsRow>
        <SettingsRow
          label="Backend Dialect"
          description="Active database dialect and profile."
          controlClassName="sm:min-w-0"
        >
          <div className="font-mono text-[0.71875rem] text-bright">
            {data.db_backend || "sqlite"} · profile &ldquo;{data.target_profile}&rdquo;
          </div>
        </SettingsRow>
      </SettingsGroup>

      <SettingsGroup title="Configuration Profiles">
        <SettingsRow
          label="Active Profile"
          description="Switch between isolated configuration profiles."
        >
          <div className="flex items-center gap-2">
            <Select
              value={data.target_profile}
              disabled={!isAdmin}
              onValueChange={(v) => void runAction(() => onSwitchProfile(v), `Activated profile "${v}".`)}
            >
              <SelectTrigger className="h-8 w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {data.profiles.map((p) => (
                  <SelectItem key={p} value={p}>
                    {p === data.active_profile ? `${p} (Active)` : p}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={rehydrating}
              onClick={() => void runAction(() => onRehydrate(), "Re-hydrated settings from storage.")}
            >
              <RefreshCw
                className={cn("h-3 w-3", rehydrating && "animate-spin")}
                aria-hidden="true"
              />
              {rehydrating ? "Re-Hydrating..." : "Re-Hydrate"}
            </Button>
          </div>
        </SettingsRow>

        {isAdmin && (
          <>
            <SettingsRow
              label="Create Profile"
              htmlFor="new-profile-name"
              description="Create and activate a new configuration profile."
            >
              <div className="flex w-full items-center gap-2">
                <Input
                  id="new-profile-name"
                  className="h-8 flex-1 text-xs"
                  value={newProfile}
                  onChange={(e) => setNewProfile(e.target.value)}
                  placeholder="New profile name..."
                />
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={!newProfile.trim() || saving}
                  onClick={async () => {
                    const name = newProfile.trim();
                    if (!name) return;
                    await runAction(async () => {
                      await onCreateProfile(name);
                      setNewProfile("");
                    }, `Created & activated profile "${name}".`);
                  }}
                >
                  <Plus className="h-3 w-3" aria-hidden="true" />
                  Create
                </Button>
              </div>
            </SettingsRow>

            <SettingsRow
              label="Import Settings Store"
              htmlFor="import-settings-path"
              description="Import an existing encrypted settings.json file."
            >
              <div className="flex w-full items-center gap-2">
                <Input
                  id="import-settings-path"
                  className="h-8 flex-1 font-mono text-xs"
                  value={importPath}
                  onChange={(e) => setImportPath(e.target.value)}
                  placeholder="Path to settings.json..."
                />
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={!importPath.trim() || saving}
                  onClick={async () => {
                    const p = importPath.trim();
                    if (!p) return;
                    await runAction(async () => {
                      await onImportPath(p);
                      setImportPath("");
                    }, "Imported encrypted settings store.");
                  }}
                >
                  <FolderInput className="h-3 w-3" aria-hidden="true" />
                  Import
                </Button>
              </div>
            </SettingsRow>
          </>
        )}
      </SettingsGroup>

      <DangerZoneCard
        actions={[
          {
            id: "clear-local-overrides",
            title: "Clear unlocked local overrides",
            description:
              "Remove all unlocked local preference overrides in the active profile. Admin-locked database policies are never deleted.",
            buttonLabel: "Reset Local Overrides",
            confirmTitle: "Reset unlocked local overrides?",
            confirmBody: `This clears all unlocked personal keys in profile "${data.target_profile}". You can re-enter them at any time.`,
            disabled: saving,
            onConfirm: () =>
              runAction(
                () => onResetCurrentProfileOverrides(),
                `Cleared unlocked local overrides in "${data.target_profile}".`,
              ),
          },
        ]}
      />
    </div>
  );
}
