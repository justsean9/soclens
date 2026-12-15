import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Lock, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { ipcInvoke, soclensApi } from "../../ipc/client";
import { describeSettingSource } from "../../lib/settingsUtils";
import type {
  BootstrapState,
  GrafanaInstanceInput,
  GrafanaInstanceSecretInput,
  GrafanaInstanceSummary,
  GrafanaInstanceTestResult,
  SanitizedSettingItem,
} from "../../types";
import {
  GrafanaInstanceCard,
  type GrafanaDatasourceOption,
  type GrafanaDraftRow,
} from "./GrafanaInstanceCard";

interface GrafanaSettingsSectionProps {
  targetProfile: string;
  items: SanitizedSettingItem[];
  showSecrets: boolean;
  allowLocked?: boolean;
  allowInsecureCerts?: boolean;
  onApplied: (next: BootstrapState, message: string) => Promise<void>;
  onStatus: (msg: string) => void;
}

function toDraftRow(s: GrafanaInstanceSummary, idx: number): GrafanaDraftRow {
  return {
    _key: `${s.id || "inst"}_${idx}`,
    id: s.id,
    name: s.name,
    base_url: s.base_url,
    auth_mode: s.auth_mode === "basic" ? "basic" : "bearer",
    username: s.username || "",
    org_id: s.org_id || "",
    default_loki_uid: s.default_loki_uid || "",
    default_prom_uid: s.default_prom_uid || "",
    loki_direct_url: s.loki_direct_url || "",
    enabled: s.enabled,
    has_token: s.has_token,
    has_password: s.has_password,
    secret_source: s.secret_source || "unset",
    token_input: "",
    password_input: "",
    clear_token: false,
    clear_password: false,
  };
}

export function GrafanaSettingsSection({
  targetProfile,
  items,
  showSecrets,
  allowLocked = false,
  allowInsecureCerts = false,
  onApplied,
  onStatus,
}: GrafanaSettingsSectionProps) {
  const [rows, setRows] = useState<GrafanaDraftRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, GrafanaInstanceTestResult>>({});
  const [datasourcesById, setDatasourcesById] = useState<Record<string, GrafanaDatasourceOption[]>>({});
  const [hydratingIds, setHydratingIds] = useState<Record<string, boolean>>({});
  const [errorMsg, setErrorMsg] = useState("");

  const isLocked = useMemo(() => {
    if (allowLocked) return false;
    const lockedKeys = new Set(["grafana_instances_json", "grafana_base_url", "grafana_api_token"]);
    return items.some((it) => lockedKeys.has(it.key) && describeSettingSource(it).isLocked);
  }, [items, allowLocked]);

  async function hydrateDatasources(instanceId: string, refresh: boolean) {
    const id = instanceId.trim();
    if (!id) return;
    setHydratingIds((prev) => ({ ...prev, [id]: true }));
    try {
      const ds = await ipcInvoke<GrafanaDatasourceOption[]>("list_grafana_datasources", {
        instanceId: id,
        refresh,
      });
      if (Array.isArray(ds)) {
        setDatasourcesById((prev) => ({ ...prev, [id]: ds }));
      }
    } catch {
      // Quietly ignore when instance is not yet reachable/configured
    } finally {
      setHydratingIds((prev) => ({ ...prev, [id]: false }));
    }
  }

  async function loadInstances() {
    setLoading(true);
    setErrorMsg("");
    try {
      const list = await soclensApi.listGrafanaInstances();
      const mapped = Array.isArray(list) ? list.map(toDraftRow) : [];
      setRows(mapped);
      for (const row of mapped) {
        if (row.enabled && row.id.trim() && row.base_url.trim()) {
          void hydrateDatasources(row.id.trim(), false);
        }
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadInstances();
  }, [targetProfile]);

  function updateRow(rowKey: string, patch: Partial<GrafanaDraftRow>) {
    setRows((prev) => prev.map((r) => (r._key === rowKey ? { ...r, ...patch } : r)));
  }

  function handleAddInstance() {
    if (isLocked || rows.length >= 16) return;
    const existingIds = new Set(rows.map((r) => r.id));
    let n = rows.length + 1;
    let candidate = `grafana-${n}`;
    while (existingIds.has(candidate)) {
      n += 1;
      candidate = `grafana-${n}`;
    }
    setRows((prev) => [
      ...prev,
      {
        _key: `new_${Date.now()}_${n}`,
        id: candidate,
        name: `Grafana ${n}`,
        base_url: "",
        auth_mode: "bearer",
        username: "",
        org_id: "",
        default_loki_uid: "",
        default_prom_uid: "",
        loki_direct_url: "",
        enabled: true,
        has_token: false,
        has_password: false,
        secret_source: "unset",
        token_input: "",
        password_input: "",
        clear_token: false,
        clear_password: false,
      },
    ]);
  }

  function handleRemoveInstance(rowKey: string) {
    if (isLocked) return;
    setRows((prev) => prev.filter((r) => r._key !== rowKey));
  }

  async function handleSaveInstances() {
    if (isLocked) return;
    setSaving(true);
    setErrorMsg("");
    try {
      const instances: GrafanaInstanceInput[] = rows.map((r) => ({
        id: r.id.trim(),
        name: r.name.trim() || r.id.trim(),
        base_url: r.base_url.trim(),
        auth_mode: r.auth_mode === "basic" ? "basic" : "bearer",
        username: r.username.trim(),
        org_id: r.org_id.trim(),
        default_loki_uid: r.default_loki_uid.trim(),
        default_prom_uid: r.default_prom_uid.trim(),
        loki_direct_url: r.loki_direct_url.trim(),
        enabled: r.enabled,
      }));
      const instanceSecrets: Record<string, GrafanaInstanceSecretInput> = {};
      for (const r of rows) {
        const id = r.id.trim();
        if (!id) continue;
        const sec: GrafanaInstanceSecretInput = {};
        if (r.token_input.trim()) sec.api_token = r.token_input.trim();
        if (r.password_input.trim()) sec.password = r.password_input.trim();
        if (r.clear_token) sec.clear_token = true;
        if (r.clear_password) sec.clear_password = true;
        if (Object.keys(sec).length > 0) instanceSecrets[id] = sec;
      }
      const next = await soclensApi.saveGrafanaInstances(targetProfile, instances, instanceSecrets);
      await loadInstances();
      if (next && typeof next === "object" && "settings" in next) {
        await onApplied(next, `Saved ${instances.length} Grafana instance(s) cleanly.`);
      } else {
        onStatus(`Saved ${instances.length} Grafana instance(s).`);
      }
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      onStatus(`Failed to save Grafana instances: ${msg}`);
    } finally {
      setSaving(false);
    }
  }

  async function handleTestInstance(instanceId?: string) {
    const marker = instanceId ?? "__all__";
    setTestingId(marker);
    setErrorMsg("");
    try {
      const report = await soclensApi.testGrafanaConnection(instanceId);
      if (report && Array.isArray(report.results)) {
        setTestResults((prev) => {
          const next = { ...prev };
          for (const res of report.results) next[res.instance_id] = res;
          return next;
        });
        const okCount = report.results.filter((r) => r.ok).length;
        onStatus(
          report.results.length === 0
            ? "No Grafana instances configured to test."
            : `Grafana connection probe: ${okCount}/${report.results.length} healthy.`,
        );
        for (const res of report.results) {
          if (res.ok && res.instance_id) {
            void hydrateDatasources(res.instance_id, true);
          }
        }
      } else if (instanceId) {
        void hydrateDatasources(instanceId, true);
      }
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      onStatus(`Grafana test failed: ${msg}`);
    } finally {
      setTestingId(null);
    }
  }

  return (
    <Card className="sl-card space-y-3 border-border/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-2.5">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-xs text-bright">
              Grafana Instances (OSS, Enterprise &amp; Cloud)
            </strong>
            {allowInsecureCerts ? (
              <Badge variant="warn" className="gap-1">
                <AlertTriangle className="h-3 w-3" />
                Global TLS Bypassed
              </Badge>
            ) : (
              <Badge variant="ok" className="gap-1">
                <ShieldCheck className="h-3 w-3" />
                Global TLS Verified
              </Badge>
            )}
            <Badge variant="secondary">{rows.length} / 16</Badge>
            {isLocked && (
              <Badge variant="warn" className="gap-1">
                <Lock className="h-3 w-3" />
                Locked by Admin
              </Badge>
            )}
          </div>
          <div className="text-[0.6875rem] text-muted-foreground">
            Manage named Grafana clusters with isolated per-instance encrypted tokens or basic credentials. Secrets are never stored in metadata JSON.
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={isLocked || rows.length >= 16}
            onClick={handleAddInstance}
          >
            <Plus className="h-3 w-3" />
            Add Instance
          </Button>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={testingId !== null || rows.length === 0}
            onClick={() => void handleTestInstance(undefined)}
          >
            <RefreshCw className={testingId === "__all__" ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
            {testingId === "__all__" ? "Testing All..." : "Test All"}
          </Button>
          <Button
            type="button"
            variant="ok"
            size="xs"
            disabled={saving || isLocked}
            onClick={() => void handleSaveInstances()}
          >
            {saving ? "Saving..." : "Save Grafana Instances"}
          </Button>
        </div>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
        >
          {errorMsg}
        </div>
      )}

      {loading ? (
        <div className="py-3 text-xs text-muted-foreground">Loading Grafana instances...</div>
      ) : rows.length === 0 ? (
        <div className="rounded border border-dashed border-border p-4 text-center text-xs text-muted-foreground">
          No Grafana instances configured yet. Click &ldquo;Add Instance&rdquo; to connect a Grafana OSS, Enterprise, or Cloud workspace.
        </div>
      ) : (
        <div className="settings-instance-grid">
          {rows.map((row) => (
            <GrafanaInstanceCard
              key={row._key}
              row={row}
              probe={testResults[row.id]}
              datasources={datasourcesById[row.id.trim()] ?? []}
              hydratingDatasources={Boolean(hydratingIds[row.id.trim()])}
              isLocked={isLocked}
              showSecrets={showSecrets}
              allowInsecureCerts={allowInsecureCerts}
              testingId={testingId}
              onUpdate={updateRow}
              onTest={(id) => void handleTestInstance(id)}
              onRemove={handleRemoveInstance}
            />
          ))}
        </div>
      )}
    </Card>
  );
}
