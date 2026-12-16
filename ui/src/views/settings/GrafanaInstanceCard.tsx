import { RefreshCw, Trash2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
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
import { Switch } from "../../components/ui/switch";
import type { GrafanaInstanceInput, GrafanaInstanceTestResult } from "../../types";

export interface GrafanaDatasourceOption {
  uid: string;
  name: string;
  ds_type: string;
  is_default: boolean;
}

export interface GrafanaDraftRow extends GrafanaInstanceInput {
  _key: string;
  has_token: boolean;
  has_password: boolean;
  secret_source: string;
  token_input: string;
  password_input: string;
  clear_token: boolean;
  clear_password: boolean;
}

interface GrafanaInstanceCardProps {
  row: GrafanaDraftRow;
  probe?: GrafanaInstanceTestResult;
  datasources?: readonly GrafanaDatasourceOption[];
  hydratingDatasources?: boolean;
  isLocked: boolean;
  showSecrets: boolean;
  allowInsecureCerts?: boolean;
  testingId: string | null;
  onUpdate: (rowKey: string, patch: Partial<GrafanaDraftRow>) => void;
  onTest: (instanceId: string) => void;
  onRemove: (rowKey: string) => void;
}

function buildDatasourceOptions(
  datasources: readonly GrafanaDatasourceOption[],
  predicate: (ds: GrafanaDatasourceOption) => boolean,
  savedUid: string,
): ComboboxOption[] {
  const opts: ComboboxOption[] = datasources.filter(predicate).map((ds) => ({
    value: ds.uid,
    label: ds.name ? `${ds.name} (${ds.uid})` : ds.uid,
    badge: ds.is_default ? "Default" : ds.ds_type || undefined,
    keywords: [ds.uid, ds.name, ds.ds_type],
  }));
  const trimmed = savedUid.trim();
  if (trimmed && !opts.some((o) => o.value === trimmed)) {
    opts.unshift({
      value: trimmed,
      label: `${trimmed} (saved)`,
    });
  }
  return opts;
}

export function GrafanaInstanceCard({
  row,
  probe,
  datasources = [],
  hydratingDatasources = false,
  isLocked,
  showSecrets,
  allowInsecureCerts = false,
  testingId,
  onUpdate,
  onTest,
  onRemove,
}: GrafanaInstanceCardProps) {
  const isDefault = row.id === "default";
  const isBasic = row.auth_mode === "basic";
  const tag = row.id || row._key;

  const lokiOptions = buildDatasourceOptions(
    datasources,
    (ds) => ds.ds_type.toLowerCase().includes("loki"),
    row.default_loki_uid,
  );
  const promOptions = buildDatasourceOptions(
    datasources,
    (ds) => {
      const t = ds.ds_type.toLowerCase();
      return (
        t.includes("prometheus") ||
        t.includes("mimir") ||
        t.includes("cortex") ||
        t.includes("thanos")
      );
    },
    row.default_prom_uid,
  );

  return (
    <div
      data-testid={`grafana-instance-card-${tag}`}
      className="space-y-2.5 rounded-md bg-surface p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 pb-2">
        <div className="flex items-center gap-1.5">
          <strong className="text-xs text-bright">{row.name || row.id || "New Instance"}</strong>
          {isDefault && <Badge variant="cyan">Primary</Badge>}
          <Badge
            variant={allowInsecureCerts ? "warn" : "ok"}
            className="text-[0.625rem]"
          >
            {allowInsecureCerts ? "Global TLS Bypassed" : "Global TLS Verified"}
          </Badge>
        </div>
        <div className="flex items-center gap-2">
          <label className="flex cursor-pointer items-center gap-1.5 text-[0.6875rem] text-muted-foreground">
            <span>Enabled</span>
            <Switch
              aria-label={`Enable Grafana instance ${tag}`}
              checked={row.enabled}
              disabled={isLocked}
              onCheckedChange={(checked) => onUpdate(row._key, { enabled: checked })}
            />
          </label>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={testingId !== null || !row.id.trim()}
            onClick={() => onTest(row.id.trim())}
          >
            <RefreshCw className={testingId === row.id.trim() ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
            Test Connection
          </Button>
          {!isDefault && (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              aria-label={`Remove Grafana instance ${tag}`}
              disabled={isLocked}
              onClick={() => onRemove(row._key)}
            >
              <Trash2 className="h-3 w-3 text-destructive-bright" />
            </Button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">Instance ID</label>
          <Input
            aria-label={`Instance ID (${tag})`}
            className="h-7 font-mono text-xs"
            value={row.id}
            disabled={isLocked || isDefault}
            onChange={(e) => onUpdate(row._key, { id: e.target.value })}
            placeholder="prod-eu"
          />
        </div>
        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">Display Name</label>
          <Input
            aria-label={`Display Name (${tag})`}
            className="h-7 text-xs"
            value={row.name}
            disabled={isLocked}
            onChange={(e) => onUpdate(row._key, { name: e.target.value })}
            placeholder="Production SOC Grafana"
          />
        </div>
        <div className="space-y-1 sm:col-span-2">
          <label className="text-[0.6875rem] font-semibold text-bright">Base URL</label>
          <Input
            aria-label={`Base URL (${tag})`}
            className="h-7 font-mono text-xs"
            value={row.base_url}
            disabled={isLocked}
            onChange={(e) => onUpdate(row._key, { base_url: e.target.value })}
            placeholder="grafana.example.invalid"
          />
        </div>
        <div className="space-y-1">
          <span className="block text-[0.6875rem] font-semibold text-bright">Auth Mode</span>
          <Select
            value={row.auth_mode || "bearer"}
            disabled={isLocked}
            onValueChange={(val) => onUpdate(row._key, { auth_mode: val })}
          >
            <SelectTrigger aria-label={`Auth Mode (${tag})`} className="h-7 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="bearer">bearer (Service Account / API Token)</SelectItem>
              <SelectItem value="basic">basic (Username &amp; Password)</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">Org ID (Optional)</label>
          <Input
            aria-label={`Org ID (${tag})`}
            className="h-7 font-mono text-xs"
            value={row.org_id}
            disabled={isLocked}
            onChange={(e) => onUpdate(row._key, { org_id: e.target.value })}
            placeholder="1"
          />
        </div>

        {!isBasic ? (
          <div className="space-y-1 sm:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <label className="text-[0.6875rem] font-semibold text-bright">API Token</label>
              <div className="flex items-center gap-1">
                {row.clear_token ? (
                  <Badge variant="destructive">WILL CLEAR</Badge>
                ) : row.has_token ? (
                  <Badge variant="ok">Stored ({row.secret_source})</Badge>
                ) : (
                  <Badge variant="secondary">Unset</Badge>
                )}
                {!isLocked && row.has_token && !row.clear_token && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => onUpdate(row._key, { clear_token: true, token_input: "" })}
                  >
                    Clear
                  </Button>
                )}
              </div>
            </div>
            <Input
              type={showSecrets ? "text" : "password"}
              aria-label={`API Token (${tag})`}
              className="h-7 font-mono text-xs"
              value={row.token_input}
              disabled={isLocked}
              onChange={(e) =>
                onUpdate(row._key, { token_input: e.target.value, clear_token: false })
              }
              placeholder={
                row.has_token && !row.clear_token
                  ? "Configured (masked) — enter new token to rotate"
                  : "Enter Grafana service account token"
              }
            />
          </div>
        ) : (
          <>
            <div className="space-y-1">
              <label className="text-[0.6875rem] font-semibold text-bright">Username</label>
              <Input
                aria-label={`Username (${tag})`}
                className="h-7 font-mono text-xs"
                value={row.username}
                disabled={isLocked}
                onChange={(e) => onUpdate(row._key, { username: e.target.value })}
                placeholder="soc-readonly"
              />
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <label className="text-[0.6875rem] font-semibold text-bright">Password</label>
                <div className="flex items-center gap-1">
                  {row.clear_password ? (
                    <Badge variant="destructive">WILL CLEAR</Badge>
                  ) : row.has_password ? (
                    <Badge variant="ok">Stored</Badge>
                  ) : (
                    <Badge variant="secondary">Unset</Badge>
                  )}
                  {!isLocked && row.has_password && !row.clear_password && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => onUpdate(row._key, { clear_password: true, password_input: "" })}
                    >
                      Clear
                    </Button>
                  )}
                </div>
              </div>
              <Input
                type={showSecrets ? "text" : "password"}
                aria-label={`Password (${tag})`}
                className="h-7 font-mono text-xs"
                value={row.password_input}
                disabled={isLocked}
                onChange={(e) =>
                  onUpdate(row._key, { password_input: e.target.value, clear_password: false })
                }
                placeholder={
                  row.has_password && !row.clear_password
                    ? "Configured (masked) — type to rotate"
                    : "Enter Basic auth password"
                }
              />
            </div>
          </>
        )}

        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">Default Loki UID</label>
          <SearchableCombobox
            ariaLabel={`Default Loki UID (${tag})`}
            value={row.default_loki_uid}
            options={lokiOptions}
            disabled={isLocked}
            loading={hydratingDatasources}
            clearable
            placeholder="Select Loki datasource..."
            searchPlaceholder="Search Loki datasources..."
            emptyMessage="No Loki datasources found (Test Connection to hydrate)."
            onValueChange={(next) => onUpdate(row._key, { default_loki_uid: next })}
          />
        </div>
        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">Default Prom UID</label>
          <SearchableCombobox
            ariaLabel={`Default Prom UID (${tag})`}
            value={row.default_prom_uid}
            options={promOptions}
            disabled={isLocked}
            loading={hydratingDatasources}
            clearable
            placeholder="Select Prometheus / Mimir datasource..."
            searchPlaceholder="Search Prometheus / Mimir datasources..."
            emptyMessage="No Prometheus/Mimir datasources found (Test Connection to hydrate)."
            onValueChange={(next) => onUpdate(row._key, { default_prom_uid: next })}
          />
        </div>
        <div className="space-y-1 sm:col-span-2">
          <label className="text-[0.6875rem] font-semibold text-bright">Direct Loki URL (Optional)</label>
          <Input
            aria-label={`Direct Loki URL (${tag})`}
            className="h-7 font-mono text-xs"
            value={row.loki_direct_url}
            disabled={isLocked}
            onChange={(e) => onUpdate(row._key, { loki_direct_url: e.target.value })}
            placeholder="loki.example.invalid"
          />
        </div>
      </div>

      {probe && (
        <div
          className={
            probe.ok
              ? "rounded border border-ok/50 bg-ok-bg px-2.5 py-1.5 text-[0.6875rem] text-ok-bright"
              : "rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright"
          }
        >
          <div className="font-semibold">
            {probe.ok ? "Connected" : "Connection Failed"}:{" "}
            {probe.ok ? probe.detail : probe.error || probe.detail}
          </div>
          {probe.ok && (
            <div className="font-mono text-[0.65625rem]">
              Loki: {probe.loki_datasources} • Prom/Mimir: {probe.prom_datasources} • Total DS:{" "}
              {probe.total_datasources}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
