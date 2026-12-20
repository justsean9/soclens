import { Database, KeyRound, ShieldCheck, Wrench } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { FALLBACK_TOOL_CATALOG } from "../../lib/toolCatalog";
import type { WorkspaceProfile } from "../../types";
import { SettingsGroup, SettingsRow } from "./SettingsLayoutPrimitives";

export interface AppStatusSectionProps {
  workspace: WorkspaceProfile;
  keysConfigured: boolean;
  configuredSecretsCount?: number | null;
  keysTooltip?: string;
  readOnlyToolCount?: number;
  redactorActive?: boolean;
  encryptionSummary?: string;
  activeRunsCount?: number;
  onNavigateVault?: () => void;
}

/**
 * Non-secret runtime posture view (moved from the bottom status bar into Settings).
 * Never renders connection strings, DSNs, secrets, tokens, or host filesystem paths.
 */
export function AppStatusSection({
  workspace,
  keysConfigured,
  configuredSecretsCount,
  keysTooltip,
  readOnlyToolCount,
  redactorActive,
  encryptionSummary,
  activeRunsCount = 0,
  onNavigateVault,
}: AppStatusSectionProps) {
  const effectiveKeysReady = keysConfigured || (configuredSecretsCount ?? 0) > 0;
  const keysLabel = effectiveKeysReady
    ? configuredSecretsCount !== null && configuredSecretsCount !== undefined
      ? `Keys Ready (${configuredSecretsCount})`
      : "Keys Ready"
    : configuredSecretsCount === 0
      ? "Keys Setup (0)"
      : "Keys Setup";
  const toolCount =
    typeof readOnlyToolCount === "number" && Number.isFinite(readOnlyToolCount) && readOnlyToolCount >= 0
      ? Math.round(readOnlyToolCount)
      : FALLBACK_TOOL_CATALOG.length;
  const isRedactorActive = redactorActive === true;

  return (
    <div className="space-y-4" data-testid="settings-app-status">
      <SettingsGroup title="Workspace &amp; Storage">
        <SettingsRow
          label="Active Profile &amp; Backend"
          description="Currently mounted workspace profile and storage engine (no connection strings shown)."
        >
          <Badge variant="secondary" className="gap-1.5 font-mono text-[0.6875rem]">
            <Database className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>
              {workspace.slug} · {workspace.backend}
            </span>
          </Badge>
        </SettingsRow>
        <SettingsRow
          label="Vault Credentials"
          description={keysTooltip || "Readiness summary for configured connector and model keys."}
        >
          <div className="flex items-center gap-2">
            <Badge variant={effectiveKeysReady ? "ok" : "warn"} className="gap-1">
              <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{keysLabel}</span>
            </Badge>
            {onNavigateVault && (
              <Button type="button" variant="outline" size="xs" onClick={onNavigateVault}>
                Manage Vault
              </Button>
            )}
          </div>
        </SettingsRow>
        {encryptionSummary && (
          <SettingsRow
            label="Local Encryption"
            description="At-rest cipher suite protecting local settings and credentials."
          >
            <span className="font-mono text-xs text-foreground">{encryptionSummary}</span>
          </SettingsRow>
        )}
      </SettingsGroup>

      <SettingsGroup title="Security &amp; Runtime Posture">
        <SettingsRow
          label="Read-Only Tool Registry"
          description="Canonical read-only AI tools verified by deterministic query and egress guards."
        >
          <Badge variant="cyan" className="gap-1 font-mono">
            <Wrench className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{toolCount}</span>
          </Badge>
        </SettingsRow>
        <SettingsRow
          label="Streaming Secret Redactor"
          description="Pre-egress and persistence redaction pipeline for LLM prompts, streams, and logs."
        >
          <Badge variant={isRedactorActive ? "ok" : "destructive"} className="gap-1">
            <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{isRedactorActive ? "Active" : "Inactive"}</span>
          </Badge>
        </SettingsRow>
        <SettingsRow
          label="Active AI Runs"
          description="Live streaming investigations currently running across workspace views."
        >
          <Badge variant={activeRunsCount > 0 ? "cyan" : "secondary"} className="font-mono">
            {activeRunsCount}
          </Badge>
        </SettingsRow>
      </SettingsGroup>
    </div>
  );
}
