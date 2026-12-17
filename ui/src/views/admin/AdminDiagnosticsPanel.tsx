import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { soclensApi } from "../../ipc/client";
import { formatSyncReportSummary } from "../../lib/settingsUtils";
import { cn } from "../../lib/utils";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";
import { getAiProviderLabel } from "../settings/aiProviderConfig";
import { INTEGRATION_CATALOG } from "../settings/integrationCatalog";
import type {
  BootstrapState,
  ConnectorHealthCard,
  DatabaseConnectionTestResult,
} from "../../types";

function isHealthCardDisabled(cardId: string, enabledIntegrations?: string[]): boolean {
  if (!Array.isArray(enabledIntegrations)) return false;
  const enabledSet = new Set(enabledIntegrations);
  if (cardId.startsWith("grafana:")) {
    return !enabledSet.has("grafana");
  }
  const matchedDescriptor = INTEGRATION_CATALOG.find(
    (d) => d.id === cardId || (d.healthIds && d.healthIds.includes(cardId)),
  );
  if (!matchedDescriptor) return false;
  return !enabledSet.has(matchedDescriptor.id);
}

interface AdminDiagnosticsPanelProps {
  bootstrap: BootstrapState;
  onRefresh: () => Promise<void>;
  onStatus: (msg: string) => void;
}

export function AdminDiagnosticsPanel({
  bootstrap,
  onRefresh,
  onStatus,
}: AdminDiagnosticsPanelProps) {
  const [healthCards, setHealthCards] = useState<ConnectorHealthCard[]>([]);
  const [dbTest, setDbTest] = useState<DatabaseConnectionTestResult | null>(null);
  const [diagBusy, setDiagBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [syncMsg, setSyncMsg] = useState<string | null>(null);

  async function runDiagnostics() {
    setDiagBusy(true);
    setErrorMsg(null);
    try {
      const [cards, dbRes] = await Promise.all([
        soclensApi.testConnectorHealth(),
        soclensApi.testDatabaseConnection(undefined, bootstrap.active_workspace.backend),
      ]);
      if (Array.isArray(cards)) setHealthCards(cards);
      if (dbRes && typeof dbRes === "object") setDbTest(dbRes);
    } catch (err) {
      const msg = `Diagnostics check failed: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
    } finally {
      setDiagBusy(false);
    }
  }

  useEffect(() => {
    void runDiagnostics();
  }, []);

  return (
    <div className="space-y-4" data-testid="admin-diagnostics-panel">
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={diagBusy}
            onClick={() => void runDiagnostics()}
          >
            <RefreshCw className={cn("h-3 w-3", diagBusy && "animate-spin")} aria-hidden="true" />
            {diagBusy ? "Running..." : "Run Diagnostics"}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="xs"
            disabled={syncBusy}
            onClick={async () => {
              setSyncBusy(true);
              setErrorMsg(null);
              setSyncMsg(null);
              try {
                const report = await soclensApi.syncConnectorsDetailed();
                if (report && typeof report === "object" && "total_synced" in report) {
                  await onRefresh();
                  const summary = formatSyncReportSummary(report).summary;
                  setSyncMsg(summary);
                  onStatus(summary);
                } else {
                  const n = await soclensApi.syncConnectorsNow();
                  await onRefresh();
                  const summary = `Synced ${n ?? 0} item(s).`;
                  setSyncMsg(summary);
                  onStatus(summary);
                }
              } catch (err) {
                const msg = `Connector sync failed: ${String(err)}`;
                setErrorMsg(msg);
                onStatus(msg);
              } finally {
                setSyncBusy(false);
              }
            }}
          >
            {syncBusy ? "Syncing..." : "Sync Connectors Now"}
          </Button>
        </div>

        <SettingsFeedbackBanner
          error={errorMsg}
          success={syncMsg}
          onDismissError={() => setErrorMsg(null)}
          onDismissSuccess={() => setSyncMsg(null)}
        />

        <div className="grid grid-cols-[160px_1fr] gap-2 rounded-lg bg-surface p-3.5 text-xs">
          <span className="text-muted-foreground">Architecture</span>
          <span className="text-bright">Native Tauri v2 + Rust (0 listening TCP/UDP ports)</span>
          <span className="text-muted-foreground">Workspace &amp; Dialect</span>
          <span className="font-mono text-foreground">
            {bootstrap.active_workspace.name} ({bootstrap.active_workspace.backend})
          </span>
          <span className="text-muted-foreground">Analyst Identity</span>
          <span className="font-mono text-foreground">
            {bootstrap.identity.analyst_id} ({bootstrap.identity.source})
          </span>
          <span className="text-muted-foreground">LLM Provider</span>
          <span className="font-mono text-foreground">
            {bootstrap.settings.llm_provider
              ? getAiProviderLabel(bootstrap.settings.llm_provider)
              : "unset"}{" "}
            · {bootstrap.settings.llm_model || "auto"}
          </span>
          <span className="text-muted-foreground">Learning Mode</span>
          <span className="font-mono text-foreground">{bootstrap.policy.learning_mode}</span>
          <span className="text-muted-foreground">Database Status</span>
          <span className="font-mono text-foreground">
            {dbTest ? `${dbTest.dialect} — ${dbTest.detail}` : `${bootstrap.active_workspace.backend} active`}
          </span>
        </div>

        {healthCards.length > 0 && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {healthCards.map((c) => {
              const isDisabled = isHealthCardDisabled(c.id, bootstrap.enabled_integrations);
              const detailText = isDisabled
                ? "Disabled in Integrations Hub"
                : !c.ok && c.error
                  ? c.error
                  : c.detail;
              return (
                <Card
                  key={c.id}
                  className="flex items-center justify-between gap-2 border-border/55 bg-surface/60 p-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-bright">{c.label}</div>
                    <div
                      className={
                        !isDisabled && !c.ok && c.error
                          ? "truncate text-[0.6875rem] text-destructive-bright"
                          : "truncate text-[0.6875rem] text-muted-foreground"
                      }
                      title={detailText}
                    >
                      {detailText}
                    </div>
                  </div>
                  <Badge variant={isDisabled ? "secondary" : c.ok ? "ok" : c.error ? "destructive" : "secondary"}>
                    {isDisabled ? "Disabled" : c.status}
                  </Badge>
                </Card>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
