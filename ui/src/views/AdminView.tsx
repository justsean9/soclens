import { useEffect, useState } from "react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { soclensApi } from "../ipc/client";
import { formatSyncReportSummary } from "../lib/settingsUtils";
import { SOCLENS_THEMES } from "../themes";
import type {
  AdminViewProps,
  ConnectorHealthCard,
  DatabaseConnectionTestResult,
  OsintLookupBundle,
} from "../types";
import { AdminSettingsPanel } from "./admin/AdminSettingsPanel";
import { AiPolicyPanel } from "./admin/AiPolicyPanel";
import { PersonasPanel } from "./admin/PersonasPanel";
import { SigmaStudioPanel } from "./admin/SigmaStudioPanel";
import { SigmaStudioWorkbench } from "./admin/SigmaStudioWorkbench";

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
}: AdminViewProps) {
  const [tab, setTab] = useState("detections");
  const [iocInput, setIocInput] = useState("");
  const [iocBundle, setIocBundle] = useState<OsintLookupBundle | null>(null);
  const [iocBusy, setIocBusy] = useState(false);

  const [healthCards, setHealthCards] = useState<ConnectorHealthCard[]>([]);
  const [dbTest, setDbTest] = useState<DatabaseConnectionTestResult | null>(null);
  const [diagBusy, setDiagBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);

  const [appTitle, setAppTitle] = useState(bootstrap.branding.app_title);
  const [subtitle, setSubtitle] = useState(bootstrap.branding.subtitle);
  const [logoText, setLogoText] = useState(bootstrap.branding.logo_text);
  const [accentColor, setAccentColor] = useState(bootstrap.branding.accent_color);
  const [bannerText, setBannerText] = useState(bootstrap.branding.banner_text);
  const [bannerTone, setBannerTone] = useState(bootstrap.branding.banner_tone || "info");

  useEffect(() => {
    setAppTitle(bootstrap.branding.app_title);
    setSubtitle(bootstrap.branding.subtitle);
    setLogoText(bootstrap.branding.logo_text);
    setAccentColor(bootstrap.branding.accent_color);
    setBannerText(bootstrap.branding.banner_text);
    setBannerTone(bootstrap.branding.banner_tone || "info");
  }, [bootstrap.branding]);

  async function runDiagnostics() {
    setDiagBusy(true);
    try {
      const [cards, dbRes] = await Promise.all([
        soclensApi.testConnectorHealth(),
        soclensApi.testDatabaseConnection(undefined, bootstrap.active_workspace.backend),
      ]);
      if (Array.isArray(cards)) setHealthCards(cards);
      if (dbRes && typeof dbRes === "object") setDbTest(dbRes);
    } catch (err) {
      onStatus(`Diagnostics check failed: ${String(err)}`);
    } finally {
      setDiagBusy(false);
    }
  }

  useEffect(() => {
    if (tab === "diagnostics") {
      void runDiagnostics();
    }
  }, [tab]);

  async function handleLookupIoc() {
    if (!iocInput.trim()) return;
    setIocBusy(true);
    try {
      const bundle = await soclensApi.lookupIocIntel(iocInput.trim());
      setIocBundle(bundle);
      onStatus(`OSINT lookup completed for ${bundle.indicator} (${bundle.kind}).`);
    } catch (err) {
      onStatus(`OSINT lookup failed: ${String(err)}`);
    } finally {
      setIocBusy(false);
    }
  }

  async function handleSaveBranding() {
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: bootstrap.policy,
        preferences: bootstrap.preferences,
        branding: {
          ...bootstrap.branding,
          app_title: appTitle,
          subtitle,
          logo_text: logoText,
          accent_color: accentColor,
          banner_text: bannerText,
          banner_tone: bannerTone,
        },
      });
      onBootstrapUpdated(next);
      onStatus("Interface branding updated.");
    } catch (err) {
      onStatus(`Failed to save branding: ${String(err)}`);
    }
  }

  return (
    <div className="h-full overflow-y-auto bg-background p-4">
      <div className="mx-auto max-w-[1600px]">
        <Tabs value={tab} onValueChange={setTab}>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-border/50 pb-3">
            <div>
              <h2 className="text-sm font-bold text-bright">SOCLens Admin Workbench</h2>
              <p className="text-xs text-muted-foreground">
                Diagnostics &amp; DB, Sigma Studio, OSINT, AI Policy &amp; Tools, Admin Settings, Branding, and Personas Studio.
              </p>
            </div>
            <TabsList className="flex-wrap">
              <TabsTrigger value="diagnostics">1. Diagnostics &amp; DB</TabsTrigger>
              <TabsTrigger value="detections">2. Detections &amp; Sigma</TabsTrigger>
              <TabsTrigger value="osint">3. IOC &amp; OSINT</TabsTrigger>
              <TabsTrigger value="ai_policy">4. AI Policy &amp; Tools (DB)</TabsTrigger>
              <TabsTrigger value="admin_settings">5. Admin Settings &amp; DB Sync</TabsTrigger>
              <TabsTrigger value="branding">6. Interface Branding</TabsTrigger>
              <TabsTrigger value="personas">7. Personas Studio</TabsTrigger>
              <TabsTrigger value="sigma_studio">8. Sigma Studio</TabsTrigger>
            </TabsList>
          </div>

          <TabsContent value="diagnostics" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-xs text-bright">System Doctor &amp; Active Storage Health</strong>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={diagBusy}
                  onClick={() => void runDiagnostics()}
                >
                  {diagBusy ? "Running..." : "Run Diagnostics"}
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  disabled={syncBusy}
                  onClick={async () => {
                    setSyncBusy(true);
                    try {
                      const report = await soclensApi.syncConnectorsDetailed();
                      if (report && typeof report === "object" && "total_synced" in report) {
                        await onRefresh();
                        onStatus(formatSyncReportSummary(report).summary);
                      } else {
                        const n = await soclensApi.syncConnectorsNow();
                        await onRefresh();
                        onStatus(`Synced ${n ?? 0} item(s).`);
                      }
                    } catch (err) {
                      onStatus(`Connector sync failed: ${String(err)}`);
                    } finally {
                      setSyncBusy(false);
                    }
                  }}
                >
                  {syncBusy ? "Syncing..." : "Sync Connectors Now"}
                </Button>
              </div>
            </div>

            <div className="grid max-w-3xl grid-cols-[170px_1fr] gap-2 rounded-lg bg-surface p-3.5 text-xs">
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
                {bootstrap.settings.llm_provider || "unset"} • {bootstrap.settings.llm_model || "auto"}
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
                {healthCards.map((c) => (
                  <Card key={c.id} className="flex items-center justify-between gap-2 border-border/55 bg-card p-2.5 text-xs">
                    <div className="min-w-0">
                      <div className="font-semibold text-bright">{c.label}</div>
                      <div
                        className={!c.ok && c.error ? "truncate text-[11px] text-destructive-bright" : "truncate text-[11px] text-muted-foreground"}
                        title={!c.ok && c.error ? c.error : c.detail}
                      >
                        {!c.ok && c.error ? c.error : c.detail}
                      </div>
                    </div>
                    <Badge variant={c.ok ? "ok" : c.error ? "destructive" : "secondary"}>
                      {c.status}
                    </Badge>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="detections">
            <SigmaStudioPanel onStatus={onStatus} />
          </TabsContent>

          <TabsContent value="osint" className="space-y-3">
            <div className="flex gap-2">
              <Input
                className="flex-1"
                placeholder="Enter IP, domain, URL, SHA256/MD5 hash, or CVE..."
                value={iocInput}
                onChange={(e) => setIocInput(e.target.value)}
              />
              <Button size="sm" disabled={iocBusy} onClick={() => void handleLookupIoc()}>
                {iocBusy ? "Querying..." : "Run 16-Feed Lookup"}
              </Button>
            </div>
            {iocBundle && (
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs">
                  <strong className="text-bright">{iocBundle.indicator}</strong>
                  <Badge variant="cyan">{iocBundle.kind}</Badge>
                </div>
                {iocBundle.feeds.map((r) => (
                  <Card key={r.feed} className="space-y-1 border-border/55 bg-card p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <strong className="text-bright">{r.feed}</strong>
                      <Badge variant="secondary">
                        {r.status} • {r.verdict}
                      </Badge>
                    </div>
                    <div className="text-muted-foreground">{r.summary}</div>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="ai_policy">
            <AiPolicyPanel
              bootstrap={bootstrap}
              onBootstrapUpdated={onBootstrapUpdated}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="admin_settings">
            <AdminSettingsPanel
              bootstrap={bootstrap}
              activeThemeId={activeThemeId}
              providers={providers}
              onSelectTheme={onSelectTheme}
              onBootstrapUpdated={onBootstrapUpdated}
              onRefresh={onRefresh}
              onSaveCustomProvider={onSaveCustomProvider}
              onDeleteCustomProvider={onDeleteCustomProvider}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="branding" className="max-w-xl space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">App Title</label>
                <Input value={appTitle} onChange={(e) => setAppTitle(e.target.value)} />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">Subtitle / Org Name</label>
                <Input value={subtitle} onChange={(e) => setSubtitle(e.target.value)} />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">Logo Monogram</label>
                <Input value={logoText} onChange={(e) => setLogoText(e.target.value)} />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">Accent Color (#hex)</label>
                <Input
                  className="font-mono"
                  value={accentColor}
                  onChange={(e) => setAccentColor(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">Banner Text</label>
                <Input value={bannerText} onChange={(e) => setBannerText(e.target.value)} />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-semibold text-bright">Banner Tone</label>
                <Select value={bannerTone} onValueChange={setBannerTone}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="info">info</SelectItem>
                    <SelectItem value="warn">warn</SelectItem>
                    <SelectItem value="ok">ok</SelectItem>
                    <SelectItem value="danger">danger</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1">
              <label className="text-xs font-semibold text-bright">Default UI Theme</label>
              <Select value={activeThemeId} onValueChange={onSelectTheme}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SOCLENS_THEMES.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name} ({t.mode})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <Button size="sm" onClick={() => void handleSaveBranding()}>
              Save Branding
            </Button>
          </TabsContent>

          <TabsContent value="personas">
            <PersonasPanel
              personas={personas}
              onRefreshPersonas={onRefreshPersonas}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="sigma_studio">
            <SigmaStudioWorkbench onStatus={onStatus} />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
