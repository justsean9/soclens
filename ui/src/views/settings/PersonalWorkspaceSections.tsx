import { useState } from "react";
import { Check, FolderInput, Lock, Plus, RefreshCw, ShieldCheck } from "lucide-react";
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
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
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
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="settings-notifications">
      <div className="flex items-center justify-between border-b border-border/45 pb-3">
        <div>
          <h3 className="text-sm font-semibold text-bright">Notifications &amp; Chat Defaults</h3>
          <p className="text-xs text-muted-foreground">
            Changes apply immediately across Threat Hunt and Queue Triage.
          </p>
        </div>
        {savedNotice ? (
          <Badge variant="ok" className="gap-1 text-[0.625rem]">
            <Check className="h-3 w-3" aria-hidden="true" />
            Saved
          </Badge>
        ) : (
          <Badge variant="secondary" className="text-[0.625rem]">
            Auto-saves immediately
          </Badge>
        )}
      </div>

      <SettingsFeedbackBanner
        error={errorMsg}
        onDismissError={() => setErrorMsg(null)}
      />

      <div className="divide-y divide-border/35">
        {[
          {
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
            title: "Native OS Notifications on Queue Sync",
            desc: "Alert you via desktop notification when new high-priority notables arrive.",
            checked: preferences.desktop_notifications,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, desktop_notifications: checked }),
          },
          {
            title: "Show AI Thinking Steps by Default",
            desc: "Expand model reasoning traces automatically in Threat Hunt and Queue Copilot.",
            checked: preferences.show_thinking,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_thinking: checked }),
          },
          {
            title: "Show AI Tool Traces by Default",
            desc: "Display executed read-only connector queries inline beneath assistant replies.",
            checked: preferences.show_tools,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_tools: checked }),
          },
          {
            title: "Show Matched Findings Badges by Default",
            desc: "Surface tenant knowledge matches and IOC hits directly on investigation threads.",
            checked: preferences.show_matched_findings,
            onChange: (checked: boolean) =>
              void saveInstant({ ...preferences, show_matched_findings: checked }),
          },
        ].map((row) => (
          <label
            key={row.title}
            className="flex cursor-pointer items-center justify-between gap-4 py-3 first:pt-0 last:pb-0"
          >
            <div>
              <div className="text-xs font-semibold text-bright">{row.title}</div>
              <div className="text-[0.6875rem] text-muted-foreground">{row.desc}</div>
            </div>
            <Switch checked={row.checked} onCheckedChange={row.onChange} />
          </label>
        ))}
      </div>
    </Card>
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
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/45 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-bright">Connected Services</h3>
            <p className="text-xs text-muted-foreground">
              Organization integrations currently active in this workspace.
            </p>
          </div>
          {isAdmin && onOpenIntegrationsHub && (
            <Button type="button" variant="outline" size="xs" onClick={onOpenIntegrationsHub}>
              Manage in Integrations Hub →
            </Button>
          )}
        </div>

        {configuredServices.length === 0 ? (
          <div className="rounded-md border border-dashed border-border/70 px-4 py-5 text-center text-xs text-muted-foreground">
            No organization integrations are configured yet. Contact your SOC administrator to
            connect platforms.
          </div>
        ) : (
          <div className="divide-y divide-border/35">
            {configuredServices.map((svc) => (
              <div
                key={svc.descriptor.id}
                className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className={cn(
                        "h-2 w-2 rounded-full",
                        svc.status === "connected" ? "bg-ok-bright" : "bg-warn-bright",
                      )}
                      aria-hidden="true"
                    />
                    <span className="text-xs font-semibold text-bright">
                      {svc.descriptor.label}
                    </span>
                    <Badge variant="secondary" className="text-[0.59375rem]">
                      {domainLabel(svc.descriptor.domain)}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-[0.6875rem] text-muted-foreground">
                    {svc.healthDetail || svc.descriptor.description}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <span className="text-[0.6875rem] text-muted-foreground">{svc.statusLabel}</span>
                  <Badge variant="secondary" className="gap-1 text-[0.625rem]">
                    <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                    Managed by Org Admin
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {unlockedWorkspaceOverrides.length > 0 && (
        <Card className="sl-card space-y-3 border-border/60 bg-card p-5">
          <div className="border-b border-border/45 pb-2.5">
            <h4 className="text-xs font-semibold text-bright">Unlocked Overrides</h4>
            <p className="text-[0.6875rem] text-muted-foreground">
              Workspace settings unlocked by your administrator for personal customization.
            </p>
          </div>
          <div className="space-y-3">
            {unlockedWorkspaceOverrides.map((item) => (
              <div
                key={item.key}
                className="grid grid-cols-1 items-center gap-2 md:grid-cols-[1fr_240px]"
              >
                <div>
                  <div className="text-xs font-semibold text-bright">{item.label}</div>
                  <div className="text-[0.6875rem] text-dim">{item.description}</div>
                </div>
                <Input
                  className="font-mono text-xs"
                  value={draft[item.key] ?? ""}
                  onChange={(e) => onChangeDraft(item.key, e.target.value)}
                  placeholder={item.description}
                />
              </div>
            ))}
          </div>
        </Card>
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
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="border-b border-border/45 pb-3">
          <h3 className="text-sm font-semibold text-bright">Local Profiles &amp; Encrypted Storage</h3>
          <p className="text-xs text-muted-foreground">
            Manage local configuration profiles, review store encryption, and re-sync from your
            active storage backend.
          </p>
        </div>

        <SettingsFeedbackBanner
          error={errorMsg}
          success={successMsg}
          onDismissError={() => setErrorMsg(null)}
          onDismissSuccess={() => setSuccessMsg(null)}
        />

        <div className="grid grid-cols-1 gap-3 rounded-md bg-surface/70 p-3 text-xs sm:grid-cols-2">
          <div>
            <span className="text-[0.6875rem] text-dim">Active Store</span>
            <div className="flex items-center gap-1.5 font-mono text-[0.71875rem] text-bright">
              <ShieldCheck className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
              {data.encryption_summary || "Encrypted Local Vault"}
            </div>
          </div>
          <div>
            <span className="text-[0.6875rem] text-dim">Backend Dialect</span>
            <div className="font-mono text-[0.71875rem] text-bright">
              {data.db_backend || "sqlite"} · profile &ldquo;{data.target_profile}&rdquo;
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Active Profile</label>
            <Select
              value={data.target_profile}
              disabled={!isAdmin}
              onValueChange={(v) => void runAction(() => onSwitchProfile(v), `Activated profile "${v}".`)}
            >
              <SelectTrigger className="h-8 w-52">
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
          </div>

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
            {rehydrating ? "Re-Hydrating..." : "Re-Hydrate from Storage"}
          </Button>
        </div>

        {isAdmin && (
          <div className="space-y-3 border-t border-border/40 pt-3">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 max-w-xs text-xs"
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
                Create Profile
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 max-w-md font-mono text-xs"
                value={importPath}
                onChange={(e) => setImportPath(e.target.value)}
                placeholder="Path to settings.json to import..."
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
                Import settings.json
              </Button>
            </div>
          </div>
        )}
      </Card>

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
