import { useEffect, useState } from "react";
import { CheckCircle2, Cloud, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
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
import { ticketingApi } from "../../ipc/ticketingApi";
import type { BootstrapState } from "../../types";
import type {
  SalesforceInstanceInput,
  SalesforceInstanceSecretInput,
  SalesforceInstanceSummary,
} from "../../types/ticketing";

export interface SalesforceInstancesEditorProps {
  targetProfile: string;
  onAppliedBootstrap?: (next: BootstrapState, message: string) => Promise<void> | void;
  onStatus: (msg: string) => void;
}

interface EditableInstance extends SalesforceInstanceInput {
  _key: string;
  client_secret_draft: string;
  password_draft: string;
  refresh_token_draft: string;
  access_token_draft: string;
  has_client_secret?: boolean;
  has_refresh_token?: boolean;
  has_access_token?: boolean;
}

let sfKeySeq = 1;
function nextSfKey(): string {
  sfKeySeq += 1;
  return `sf_row_${sfKeySeq}`;
}

function toEditable(s: SalesforceInstanceSummary): EditableInstance {
  return {
    _key: nextSfKey(),
    id: s.id,
    name: s.name,
    api_url: s.api_url,
    login_url: s.login_url,
    web_base_url: s.web_base_url,
    api_version: s.api_version || "v61.0",
    auth_mode: s.auth_mode || "oauth2_client_credentials",
    client_id: s.client_id,
    username: s.username,
    enabled: s.enabled,
    client_secret_draft: "",
    password_draft: "",
    refresh_token_draft: "",
    access_token_draft: "",
    has_client_secret: s.has_client_secret,
    has_refresh_token: s.has_refresh_token,
    has_access_token: s.has_access_token,
  };
}

export function SalesforceInstancesEditor({
  targetProfile,
  onAppliedBootstrap,
  onStatus,
}: SalesforceInstancesEditorProps) {
  const [instances, setInstances] = useState<EditableInstance[]>([]);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [hydrating, setHydrating] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    void ticketingApi
      .listSalesforceInstances()
      .then((list) => setInstances(list.map(toEditable)))
      .catch((e) => setErr(String(e)));
  }, []);

  function addInstance() {
    const idx = instances.length + 1;
    setInstances((prev) => [
      ...prev,
      {
        _key: nextSfKey(),
        id: `sf-${idx}`,
        name: `Salesforce Instance ${idx}`,
        api_url: "",
        login_url: "",
        web_base_url: "",
        api_version: "v61.0",
        auth_mode: "oauth2_client_credentials",
        client_id: "",
        username: "",
        enabled: true,
        client_secret_draft: "",
        password_draft: "",
        refresh_token_draft: "",
        access_token_draft: "",
      },
    ]);
  }

  function updateField(idx: number, patch: Partial<EditableInstance>) {
    setInstances((prev) => prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)));
  }

  async function handleSave() {
    setSaving(true);
    setErr(null);
    setBanner(null);
    try {
      const inputs: SalesforceInstanceInput[] = instances.map((i) => ({
        id: i.id.trim(),
        name: i.name.trim(),
        api_url: i.api_url.trim(),
        login_url: i.login_url.trim(),
        web_base_url: i.web_base_url.trim(),
        api_version: i.api_version.trim() || "v61.0",
        auth_mode: i.auth_mode,
        client_id: i.client_id.trim(),
        username: i.username.trim(),
        enabled: i.enabled,
      }));
      const submittedDrafts = new Map(
        instances.map((i) => [
          i._key,
          {
            client_secret: i.client_secret_draft,
            password: i.password_draft,
            refresh_token: i.refresh_token_draft,
            access_token: i.access_token_draft,
          },
        ]),
      );
      const secrets: Record<string, SalesforceInstanceSecretInput> = {};
      for (const i of instances) {
        const s: SalesforceInstanceSecretInput = {};
        if (i.client_secret_draft.trim()) s.client_secret = i.client_secret_draft.trim();
        if (i.password_draft.trim()) s.password = i.password_draft.trim();
        if (i.refresh_token_draft.trim()) s.refresh_token = i.refresh_token_draft.trim();
        if (i.access_token_draft.trim()) s.access_token = i.access_token_draft.trim();
        if (Object.keys(s).length > 0) secrets[i.id.trim()] = s;
      }
      const next = await ticketingApi.saveSalesforceInstances({
        profile: targetProfile,
        instances: inputs,
        instanceSecrets: secrets,
      });
      await onAppliedBootstrap?.(next, "Saved Salesforce Service Cloud instances.");
      setInstances((prev) =>
        prev.map((i) => {
          const sub = submittedDrafts.get(i._key);
          if (!sub) return i;
          return {
            ...i,
            has_client_secret: i.has_client_secret || Boolean(sub.client_secret.trim()),
            has_refresh_token: i.has_refresh_token || Boolean(sub.refresh_token.trim()),
            has_access_token: i.has_access_token || Boolean(sub.access_token.trim()),
            client_secret_draft: i.client_secret_draft === sub.client_secret ? "" : i.client_secret_draft,
            password_draft: i.password_draft === sub.password ? "" : i.password_draft,
            refresh_token_draft: i.refresh_token_draft === sub.refresh_token ? "" : i.refresh_token_draft,
            access_token_draft: i.access_token_draft === sub.access_token ? "" : i.access_token_draft,
          };
        }),
      );
      setBanner("Saved Salesforce instances & encrypted vault credentials.");
      onStatus("Saved Salesforce Service Cloud instances.");
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    setErr(null);
    setBanner(null);
    try {
      const rep = await ticketingApi.testSalesforceConnection();
      const okCount = rep.results.filter((r) => r.ok).length;
      setBanner(`Tested ${rep.results.length} instance(s): ${okCount} healthy.`);
    } catch (e) {
      setErr(String(e));
    } finally {
      setTesting(false);
    }
  }

  async function handleHydrate() {
    setHydrating(true);
    setErr(null);
    setBanner(null);
    try {
      const b = await ticketingApi.hydrateSalesforceReferenceData(undefined, 100);
      setBanner(
        `Hydrated ${b.accounts.length} accounts, ${b.users.length} users, ${b.queues.length} queues.`,
      );
    } catch (e) {
      setErr(String(e));
    } finally {
      setHydrating(false);
    }
  }

  return (
    <Card className="space-y-3 p-4" data-testid="salesforce-instances-editor">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cloud className="h-4 w-4 text-cyan-bright" />
          <div>
            <h4 className="text-xs font-semibold text-bright">
              Multi-Instance Salesforce Service Cloud
            </h4>
            <p className="text-[0.6875rem] text-muted-foreground">
              Configure multiple orgs with OAuth2 &amp; separated Lightning web URLs.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Button type="button" size="xs" variant="outline" onClick={addInstance}>
            <Plus className="mr-1 h-3 w-3" />
            Add Instance
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            disabled={testing}
            onClick={() => void handleTest()}
          >
            {testing ? "Testing..." : "Test Connections"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            disabled={hydrating}
            onClick={() => void handleHydrate()}
          >
            <RefreshCw className={`mr-1 h-3 w-3 ${hydrating ? "animate-spin" : ""}`} />
            Hydrate Metadata
          </Button>
          <Button type="button" size="xs" disabled={saving} onClick={() => void handleSave()}>
            <Save className="mr-1 h-3 w-3" />
            {saving ? "Saving..." : "Save Instances"}
          </Button>
        </div>
      </div>

      {instances.length === 0 ? (
        <div className="rounded border border-dashed border-border/60 p-3 text-xs text-muted-foreground">
          No multi-instance Salesforce entries yet. Click &ldquo;Add Instance&rdquo; to configure one.
        </div>
      ) : (
        <div className="space-y-3">
          {instances.map((inst, idx) => (
            <div
              key={inst._key}
              className="space-y-2 rounded-lg border border-border/55 bg-surface p-3"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge variant="meta" className="font-mono text-[0.625rem]">
                    {inst.id || `sf-${idx + 1}`}
                  </Badge>
                  <Switch
                    checked={inst.enabled}
                    onCheckedChange={(v) => updateField(idx, { enabled: v })}
                    aria-label={`Enable ${inst.name || inst.id}`}
                  />
                  <span className="text-[0.6875rem] text-muted-foreground">Enabled</span>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  aria-label={`Remove ${inst.name || inst.id || `instance ${idx + 1}`}`}
                  onClick={() => setInstances((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 className="h-3.5 w-3.5 text-destructive" />
                </Button>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  value={inst.id}
                  onChange={(e) => updateField(idx, { id: e.target.value })}
                  placeholder="Instance ID (e.g. primary)"
                  className="text-xs"
                />
                <Input
                  value={inst.name}
                  onChange={(e) => updateField(idx, { name: e.target.value })}
                  placeholder="Display Name"
                  className="text-xs"
                />
                <Select
                  value={inst.auth_mode}
                  onValueChange={(v) => updateField(idx, { auth_mode: v })}
                >
                  <SelectTrigger className="text-xs" aria-label="Auth Mode">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="oauth2_client_credentials">OAuth2 Client Credentials</SelectItem>
                    <SelectItem value="oauth2_refresh_token">OAuth2 Refresh Token</SelectItem>
                    <SelectItem value="oauth2_password">OAuth2 Password</SelectItem>
                    <SelectItem value="bearer_token">Bearer Token</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  value={inst.api_url}
                  onChange={(e) => updateField(idx, { api_url: e.target.value })}
                  placeholder="API Origin (org.my.salesforce.example)"
                  className="text-xs"
                />
                <Input
                  value={inst.web_base_url}
                  onChange={(e) => updateField(idx, { web_base_url: e.target.value })}
                  placeholder="Lightning Portal (org.lightning.force.example)"
                  className="text-xs"
                />
                <Input
                  value={inst.client_id}
                  onChange={(e) => updateField(idx, { client_id: e.target.value })}
                  placeholder="Connected App Client ID"
                  className="text-xs"
                />
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  type="password"
                  aria-label={`Client Secret (${inst.name || inst.id})`}
                  value={inst.client_secret_draft}
                  onChange={(e) => updateField(idx, { client_secret_draft: e.target.value })}
                  placeholder={
                    inst.has_client_secret ? "Client Secret saved (enter to replace)" : "Client Secret"
                  }
                  className="text-xs"
                />
                {inst.auth_mode === "oauth2_password" ? (
                  <Input
                    type="password"
                    aria-label={`Password (${inst.name || inst.id})`}
                    value={inst.password_draft}
                    onChange={(e) => updateField(idx, { password_draft: e.target.value })}
                    placeholder="Salesforce Password (+ Security Token)"
                    className="text-xs"
                  />
                ) : inst.auth_mode === "bearer_token" ? (
                  <Input
                    type="password"
                    aria-label={`Access Token (${inst.name || inst.id})`}
                    value={inst.access_token_draft}
                    onChange={(e) => updateField(idx, { access_token_draft: e.target.value })}
                    placeholder={
                      inst.has_access_token
                        ? "Bearer Access Token saved (enter to replace)"
                        : "Bearer Access Token"
                    }
                    className="text-xs"
                  />
                ) : (
                  <Input
                    type="password"
                    aria-label={`Refresh Token (${inst.name || inst.id})`}
                    value={inst.refresh_token_draft}
                    onChange={(e) => updateField(idx, { refresh_token_draft: e.target.value })}
                    placeholder={
                      inst.has_refresh_token
                        ? "Refresh/Bearer Token saved (enter to replace)"
                        : "Refresh or Bearer Token"
                    }
                    className="text-xs"
                  />
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {banner && (
        <div role="status" className="flex items-center gap-1.5 rounded border border-ok/40 bg-ok-bg/30 px-2.5 py-1.5 text-xs text-ok-bright">
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>{banner}</span>
        </div>
      )}
      {err && (
        <div role="alert" className="rounded border border-destructive/40 bg-destructive-bg/30 px-2.5 py-1.5 text-xs text-destructive-bright">
          {err}
        </div>
      )}
    </Card>
  );
}
