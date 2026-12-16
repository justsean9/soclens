import { useEffect, useState } from "react";
import { CheckCircle2, Plus, Save, Send, ShieldAlert, Trash2, Webhook } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { MultiSelectCombobox } from "../../components/ui/multi-select-combobox";
import type { ComboboxOption } from "../../components/ui/searchable-combobox";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { notificationsApi } from "../../ipc/notificationsApi";
import type { BootstrapState } from "../../types";
import type {
  NotificationRule,
  WebhookTargetInput,
  WebhookTargetSecretInput,
  WebhookTargetSummary,
} from "../../types/notifications";
import { INTEGRATION_CATALOG } from "./integrationCatalog";

const COOLDOWN_PRESETS: readonly { value: string; label: string }[] = [
  { value: "0", label: "0s (No cooldown)" },
  { value: "60", label: "60s (1 min)" },
  { value: "300", label: "300s (5 min)" },
  { value: "900", label: "900s (15 min)" },
  { value: "1800", label: "1800s (30 min)" },
  { value: "3600", label: "3600s (1 hour)" },
];

const SOURCE_OPTIONS: readonly ComboboxOption[] = INTEGRATION_CATALOG.map((item) => ({
  value: item.id,
  label: item.label,
  description: item.id,
  keywords: [item.id, item.label, item.domain],
}));

export interface WebhookTargetsAndRulesEditorProps {
  targetProfile: string;
  onAppliedBootstrap?: (next: BootstrapState, message: string) => Promise<void> | void;
  onStatus: (msg: string) => void;
}

interface EditableWebhook extends WebhookTargetInput {
  _key: string;
  auth_token_draft: string;
  signing_secret_draft: string;
  has_auth_token?: boolean;
  has_signing_secret?: boolean;
}

interface EditableRule extends NotificationRule {
  _key: string;
}

let whKeySeq = 1;
function nextWhKey(prefix: string): string {
  whKeySeq += 1;
  return `${prefix}_${whKeySeq}`;
}

function toEditableRule(r: NotificationRule): EditableRule {
  return {
    ...r,
    _key: nextWhKey("rule"),
  };
}

function toEditableWebhook(w: WebhookTargetSummary): EditableWebhook {
  return {
    _key: nextWhKey("wh"),
    id: w.id,
    name: w.name,
    kind: w.kind || "generic",
    url: w.url,
    method: w.method || "POST",
    auth_mode: w.auth_mode || "none",
    auth_header_name: w.auth_header_name || "Authorization",
    username: w.username || "",
    signature_header: w.signature_header || "X-SOCLens-Signature",
    custom_headers: w.custom_headers ?? [],
    payload_template: w.payload_template,
    default_recipients: w.default_recipients || "",
    allow_private_network: w.allow_private_network,
    allow_insecure_http: w.allow_insecure_http,
    timeout_secs: w.timeout_secs || 15,
    max_retries: w.max_retries ?? 1,
    enabled: w.enabled,
    auth_token_draft: "",
    signing_secret_draft: "",
    has_auth_token: w.has_auth_token,
    has_signing_secret: w.has_signing_secret,
  };
}

export function WebhookTargetsAndRulesEditor({
  targetProfile,
  onAppliedBootstrap,
  onStatus,
}: WebhookTargetsAndRulesEditorProps) {
  const [targets, setTargets] = useState<EditableWebhook[]>([]);
  const [rules, setRules] = useState<EditableRule[]>([]);
  const [savingTargets, setSavingTargets] = useState(false);
  const [savingRules, setSavingRules] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    void Promise.all([
      notificationsApi.listWebhookTargets(),
      notificationsApi.listNotificationRules(),
    ])
      .then(([t, r]) => {
        setTargets(t.map(toEditableWebhook));
        setRules(r.map(toEditableRule));
      })
      .catch((e) => setErr(String(e)));
  }, []);

  function addTarget() {
    const idx = targets.length + 1;
    setTargets((prev) => [
      ...prev,
      {
        _key: nextWhKey("wh"),
        id: `webhook-${idx}`,
        name: `Outbound Target ${idx}`,
        kind: "generic",
        url: "",
        method: "POST",
        auth_mode: "bearer",
        auth_header_name: "Authorization",
        username: "",
        signature_header: "X-SOCLens-Signature",
        custom_headers: [],
        payload_template: null,
        default_recipients: "",
        allow_private_network: false,
        allow_insecure_http: false,
        timeout_secs: 15,
        max_retries: 1,
        enabled: true,
        auth_token_draft: "",
        signing_secret_draft: "",
      },
    ]);
  }

  function addRule() {
    const idx = rules.length + 1;
    const defaultTargetIds = targets[0]?.id ? [targets[0].id] : [];
    setRules((prev) => [
      ...prev,
      {
        _key: nextWhKey("rule"),
        id: `rule-${idx}`,
        name: `Escalation Rule ${idx}`,
        enabled: false,
        target_ids: defaultTargetIds,
        sources: [],
        tenants: [],
        min_severity: "high",
        verdicts: ["true_positive"],
        cooldown_secs: 300,
      },
    ]);
  }

  async function handleSaveTargets() {
    setSavingTargets(true);
    setErr(null);
    setBanner(null);
    try {
      const inputs: WebhookTargetInput[] = targets.map(
        ({ _key: _k, auth_token_draft: _a, signing_secret_draft: _s, has_auth_token: _ha, has_signing_secret: _hs, ...rest }) => rest,
      );
      const secrets: Record<string, WebhookTargetSecretInput> = {};
      for (const t of targets) {
        const s: WebhookTargetSecretInput = {};
        if (t.auth_token_draft.trim()) s.auth_token = t.auth_token_draft.trim();
        if (t.signing_secret_draft.trim()) s.signing_secret = t.signing_secret_draft.trim();
        if (Object.keys(s).length > 0) secrets[t.id.trim()] = s;
      }
      const next = await notificationsApi.saveWebhookTargets({
        profile: targetProfile,
        targets: inputs,
        targetSecrets: secrets,
      });
      await onAppliedBootstrap?.(next, "Saved outbound webhook targets.");
      setTargets((prev) =>
        prev.map((t) => ({
          ...t,
          has_auth_token: t.has_auth_token || Boolean(t.auth_token_draft.trim()),
          has_signing_secret: t.has_signing_secret || Boolean(t.signing_secret_draft.trim()),
          auth_token_draft: "",
          signing_secret_draft: "",
        })),
      );
      setBanner("Saved outbound webhook targets.");
      onStatus("Saved outbound webhook targets.");
    } catch (e) {
      setErr(String(e));
    } finally {
      setSavingTargets(false);
    }
  }

  async function handleTestTarget(targetId: string) {
    setTestingId(targetId);
    setErr(null);
    setBanner(null);
    try {
      const res = await notificationsApi.testWebhookTarget(targetId, true);
      setBanner(`Target ${res.target_name}: ${res.detail} (HTTP ${res.status_code})`);
    } catch (e) {
      setErr(String(e));
    } finally {
      setTestingId(null);
    }
  }

  async function handleSaveRules() {
    setSavingRules(true);
    setErr(null);
    setBanner(null);
    try {
      const payload: NotificationRule[] = rules.map(
        ({ _key: _k, ...rest }) => rest,
      );
      const saved = await notificationsApi.saveNotificationRules(targetProfile, payload);
      setRules(saved.map(toEditableRule));
      setBanner(`Saved ${saved.length} policy-gated notification rule(s).`);
      onStatus("Saved notification routing rules.");
    } catch (e) {
      setErr(String(e));
    } finally {
      setSavingRules(false);
    }
  }

  return (
    <div className="space-y-4" data-testid="webhook-targets-rules-editor">
      <Card className="space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Webhook className="h-4 w-4 text-cyan-bright" />
            <div>
              <h4 className="text-xs font-semibold text-bright">Outbound Webhook Targets</h4>
              <p className="text-[0.6875rem] text-muted-foreground">
                HTTPS-enforced, SSRF-guarded receivers with optional HMAC-SHA256 &amp; Jinja templates.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Button type="button" size="xs" variant="outline" onClick={addTarget}>
              <Plus className="mr-1 h-3 w-3" />
              Add Target
            </Button>
            <Button type="button" size="xs" disabled={savingTargets} onClick={() => void handleSaveTargets()}>
              <Save className="mr-1 h-3 w-3" />
              {savingTargets ? "Saving..." : "Save Targets"}
            </Button>
          </div>
        </div>

        {targets.map((t, idx) => (
          <div key={t._key} className="space-y-2 rounded-lg border border-border/55 bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Badge variant="meta" className="font-mono text-[0.625rem]">
                  {t.id}
                </Badge>
                <Switch
                  aria-label={`Enable ${t.name || t.id}`}
                  checked={t.enabled}
                  onCheckedChange={(v) =>
                    setTargets((prev) => prev.map((x, i) => (i === idx ? { ...x, enabled: v } : x)))
                  }
                />
                <span className="text-[0.6875rem] text-muted-foreground">Enabled</span>
              </div>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  disabled={testingId === t.id}
                  onClick={() => void handleTestTarget(t.id)}
                >
                  <Send className="mr-1 h-3 w-3" />
                  {testingId === t.id ? "Testing..." : "Test"}
                </Button>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  aria-label={`Remove webhook target ${t.name || t.id}`}
                  onClick={() => setTargets((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 className="h-3.5 w-3.5 text-destructive" />
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                value={t.id}
                onChange={(e) =>
                  setTargets((prev) => prev.map((x, i) => (i === idx ? { ...x, id: e.target.value } : x)))
                }
                placeholder="Slug ID"
                className="text-xs"
              />
              <Input
                value={t.name}
                onChange={(e) =>
                  setTargets((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))
                }
                placeholder="Display Name"
                className="text-xs"
              />
              <Input
                value={t.url}
                onChange={(e) =>
                  setTargets((prev) => prev.map((x, i) => (i === idx ? { ...x, url: e.target.value } : x)))
                }
                placeholder="Receiver endpoint (soar.internal.example/hook)"
                className="text-xs"
              />
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Select
                value={t.method}
                onValueChange={(v) =>
                  setTargets((prev) => prev.map((x, i) => (i === idx ? { ...x, method: v } : x)))
                }
              >
                <SelectTrigger className="text-xs" aria-label="HTTP Method">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="POST">POST</SelectItem>
                  <SelectItem value="PUT">PUT</SelectItem>
                </SelectContent>
              </Select>
              <Input
                type="password"
                value={t.auth_token_draft}
                onChange={(e) =>
                  setTargets((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, auth_token_draft: e.target.value } : x)),
                  )
                }
                placeholder={t.has_auth_token ? "Auth token saved (replace)" : "Bearer / API Token"}
                className="text-xs"
              />
              <Input
                type="password"
                value={t.signing_secret_draft}
                onChange={(e) =>
                  setTargets((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, signing_secret_draft: e.target.value } : x)),
                  )
                }
                placeholder={
                  t.has_signing_secret ? "HMAC secret saved (replace)" : "HMAC-SHA256 Signing Secret"
                }
                className="text-xs"
              />
            </div>

            <Textarea
              rows={2}
              value={t.payload_template ?? ""}
              onChange={(e) =>
                setTargets((prev) =>
                  prev.map((x, i) =>
                    i === idx ? { ...x, payload_template: e.target.value || null } : x,
                  ),
                )
              }
              placeholder='Optional payload template (uses {{ title }}, {{ severity }}, {{ summary }})'
              className="font-mono text-[0.6875rem]"
            />
          </div>
        ))}
      </Card>

      <Card className="space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-warn-bright" />
            <div>
              <h4 className="text-xs font-semibold text-bright">Policy-Gated Routing Rules</h4>
              <p className="text-[0.6875rem] text-muted-foreground">
                Off by default. Automatically suppressed whenever the Global AI Kill Switch is active.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Button type="button" size="xs" variant="outline" onClick={addRule}>
              <Plus className="mr-1 h-3 w-3" />
              Add Rule
            </Button>
            <Button type="button" size="xs" disabled={savingRules} onClick={() => void handleSaveRules()}>
              <Save className="mr-1 h-3 w-3" />
              {savingRules ? "Saving..." : "Save Rules"}
            </Button>
          </div>
        </div>

        {rules.map((r, idx) => (
          <div key={r._key} className="space-y-2 rounded-lg border border-border/55 bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={`Enable rule ${r.name || r.id}`}
                  checked={r.enabled}
                  onCheckedChange={(v) =>
                    setRules((prev) => prev.map((x, i) => (i === idx ? { ...x, enabled: v } : x)))
                  }
                />
                <Input
                  aria-label={`Rule name ${idx + 1}`}
                  value={r.name}
                  onChange={(e) =>
                    setRules((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))
                  }
                  className="h-7 w-56 text-xs"
                />
              </div>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                aria-label={`Remove rule ${r.name || r.id}`}
                onClick={() => setRules((prev) => prev.filter((_, i) => i !== idx))}
              >
                <Trash2 className="h-3.5 w-3.5 text-destructive" />
              </Button>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
              <MultiSelectCombobox
                ariaLabel={`Target IDs for ${r.name || r.id}`}
                values={r.target_ids}
                options={targets.map((t) => ({
                  value: t.id,
                  label: t.name ? `${t.name} (${t.id})` : t.id,
                  badge: t.enabled ? undefined : "Disabled",
                  keywords: [t.id, t.name],
                }))}
                allowCustomTags={false}
                placeholder="Select target(s)..."
                searchPlaceholder="Search webhook targets..."
                emptyMessage="No webhook targets configured."
                onValuesChange={(next) =>
                  setRules((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, target_ids: next } : x)),
                  )
                }
              />
              <Select
                value={r.min_severity}
                onValueChange={(v) =>
                  setRules((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, min_severity: v } : x)),
                  )
                }
              >
                <SelectTrigger className="text-xs" aria-label="Minimum Severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High+</SelectItem>
                  <SelectItem value="medium">Medium+</SelectItem>
                  <SelectItem value="low">Low+</SelectItem>
                </SelectContent>
              </Select>
              <MultiSelectCombobox
                ariaLabel={`Sources for ${r.name || r.id}`}
                values={r.sources}
                options={SOURCE_OPTIONS}
                allowCustomTags={false}
                placeholder="All sources (filter...)"
                searchPlaceholder="Search alert sources..."
                emptyMessage="No matching sources."
                onValuesChange={(next) =>
                  setRules((prev) =>
                    prev.map((x, i) => (i === idx ? { ...x, sources: next } : x)),
                  )
                }
              />
              <Select
                value={String(r.cooldown_secs)}
                onValueChange={(v) =>
                  setRules((prev) =>
                    prev.map((x, i) =>
                      i === idx ? { ...x, cooldown_secs: Math.max(0, Number(v) || 0) } : x,
                    ),
                  )
                }
              >
                <SelectTrigger className="text-xs" aria-label={`Cooldown for ${r.name || r.id}`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {!COOLDOWN_PRESETS.some((p) => p.value === String(r.cooldown_secs)) && (
                    <SelectItem value={String(r.cooldown_secs)}>
                      {r.cooldown_secs}s (saved)
                    </SelectItem>
                  )}
                  {COOLDOWN_PRESETS.map((p) => (
                    <SelectItem key={p.value} value={p.value}>
                      {p.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        ))}
      </Card>

      {banner && (
        <div className="flex items-center gap-1.5 rounded border border-ok/40 bg-ok/10 px-2.5 py-1.5 text-xs text-ok-bright">
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>{banner}</span>
        </div>
      )}
      {err && (
        <div className="rounded border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
          {err}
        </div>
      )}
    </div>
  );
}
