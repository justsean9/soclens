import { useEffect, useState } from "react";
import { Blocks, Lock } from "lucide-react";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { soclensApi } from "../ipc/client";
import type { AdminViewProps, StructuredSettingsPayload } from "../types";
import { AdminBrandingPanel } from "./admin/AdminBrandingPanel";
import { AdminDbControlledSection } from "./admin/AdminDbControlledSection";
import { AdminDiagnosticsPanel } from "./admin/AdminDiagnosticsPanel";
import { AiPolicyPanel } from "./admin/AiPolicyPanel";
import { PersonasPanel } from "./admin/PersonasPanel";
import { PluggableSourcesSection } from "./admin/PluggableSourcesSection";

export function AdminView({
  bootstrap,
  activeThemeId,
  personas,
  providers,
  onSelectTheme,
  onRefresh,
  onBootstrapUpdated,
  onRefreshPersonas,
  onSaveCustomProvider,
  onDeleteCustomProvider,
  onStatus,
  onOpenIntegrationsHub,
}: AdminViewProps & { onOpenIntegrationsHub?: () => void }) {
  const [tab, setTab] = useState("ai_policy");
  const [structured, setStructured] = useState<StructuredSettingsPayload | null>(null);
  const isAdmin = bootstrap.is_admin === true;

  useEffect(() => {
    if (!isAdmin) return;
    void soclensApi
      .getStructuredSettings()
      .then((res) => setStructured(res))
      .catch(() => {});
  }, [isAdmin]);

  if (!isAdmin) {
    return (
      <div className="flex h-full items-center justify-center bg-background p-6" data-testid="admin-denied-view">
        <Card className="max-w-md space-y-2 border-border/60 bg-card p-6 text-center">
          <Lock className="mx-auto h-5 w-5 text-warn-bright" aria-hidden="true" />
          <h2 className="text-sm font-bold text-bright">Administrator Privileges Required</h2>
          <p className="text-xs text-muted-foreground">
            Organization governance, AI policy, and connector administration are restricted to SOC
            administrators. Everyday tools (Sigma Studio and 16-Feed OSINT Lookup) are available in
            the Analyst Tools view.
          </p>
        </Card>
      </div>
    );
  }

  return (
    <div className="h-full overflow-y-auto bg-background p-4" data-testid="admin-view">
      <div className="mx-auto max-w-[1600px]">
        <Tabs value={tab} onValueChange={setTab}>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-border/50 pb-3">
            <div>
              <h2 className="text-sm font-bold text-bright">Administration Governance</h2>
              <p className="text-xs text-muted-foreground">
                AI policy, database-locked overrides, diagnostics, workspace branding, and personas.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onOpenIntegrationsHub && (
                <Button type="button" variant="outline" size="xs" onClick={onOpenIntegrationsHub}>
                  <Blocks className="h-3.5 w-3.5" aria-hidden="true" />
                  Integrations Hub →
                </Button>
              )}
              <TabsList className="flex-wrap">
                <TabsTrigger value="diagnostics" data-testid="admin-tab-diagnostics">Diagnostics &amp; DB</TabsTrigger>
                <TabsTrigger value="ai_policy" data-testid="admin-tab-ai_policy">AI Policy &amp; Tools</TabsTrigger>
                <TabsTrigger value="admin_locks" data-testid="admin-tab-admin_locks">Admin Locks &amp; Sources</TabsTrigger>
                <TabsTrigger value="branding" data-testid="admin-tab-branding">Interface Branding</TabsTrigger>
                <TabsTrigger value="personas" data-testid="admin-tab-personas">Personas Studio</TabsTrigger>
              </TabsList>
            </div>
          </div>

          <TabsContent value="diagnostics">
            <AdminDiagnosticsPanel
              bootstrap={bootstrap}
              onRefresh={onRefresh}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="ai_policy">
            <AiPolicyPanel
              bootstrap={bootstrap}
              onBootstrapUpdated={onBootstrapUpdated}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="admin_locks" className="space-y-4">
            <AdminDbControlledSection
              backend={bootstrap.active_workspace.backend}
              targetProfile={structured?.target_profile ?? "default"}
              settingSpecs={structured?.settings ?? []}
              onChanged={async (msg) => {
                const next = await soclensApi.rehydrateSettings().catch(() => null);
                if (next && typeof next === "object" && "settings" in next) {
                  onBootstrapUpdated(next);
                } else {
                  await onRefresh();
                }
                onStatus(msg);
              }}
              onStatus={onStatus}
            />
            <PluggableSourcesSection
              providers={providers ?? []}
              onSaveCustomProvider={onSaveCustomProvider}
              onDeleteCustomProvider={onDeleteCustomProvider}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="branding">
            <AdminBrandingPanel
              bootstrap={bootstrap}
              activeThemeId={activeThemeId}
              onSelectTheme={onSelectTheme}
              onBootstrapUpdated={onBootstrapUpdated}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="personas">
            <PersonasPanel
              personas={personas}
              onRefreshPersonas={onRefreshPersonas}
              onStatus={onStatus}
            />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
