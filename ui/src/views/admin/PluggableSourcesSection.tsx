import { useMemo, useState } from "react";
import { Loader2, Plug, Plus, Trash2, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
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
import type { AlertCategory, CustomProviderConfig, ProviderDescriptor, UiCardType } from "../../types";

export interface PluggableSourcesSectionProps {
  providers: ProviderDescriptor[];
  enabledIntegrations?: ReadonlySet<string>;
  onSaveCustomProvider?: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  onDeleteCustomProvider?: (providerId: string) => Promise<boolean | void>;
  onStatus?: (msg: string) => void;
}

const slugifyId = (raw: string) =>
  raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
const DEFAULT_FIELDS = { external_id: "id", title: "title", severity: "severity", tenant_id: "tenant_id", summary: "summary" };

const CATEGORY_OPTIONS: readonly { value: AlertCategory; label: string }[] = [
  { value: "email_security", label: "Email Security" },
  { value: "siem", label: "SIEM" },
  { value: "edr", label: "EDR / Endpoint" },
  { value: "threat_intel", label: "Threat Intel" },
  { value: "itsm", label: "ITSM / Ticketing" },
  { value: "incident_response", label: "Incident Response" },
  { value: "collaboration", label: "Collaboration / ChatOps" },
  { value: "identity", label: "Identity / IAM" },
  { value: "network_edge", label: "Network / Edge / WAF" },
  { value: "appsec", label: "AppSec / Code" },
  { value: "cloud", label: "Cloud / CNAPP" },
  { value: "vuln_mgmt", label: "Vulnerability Mgmt" },
  { value: "custom", label: "Custom" },
];

const CARD_TYPE_OPTIONS: readonly { value: UiCardType; label: string }[] = [
  { value: "email_security", label: "Email Security" },
  { value: "endpoint_process", label: "Endpoint Process" },
  { value: "siem_notable", label: "SIEM Notable" },
  { value: "threat_intel", label: "Threat Intel" },
  { value: "generic_kv", label: "Generic Key-Value" },
];

const AUTH_HEADER_PRESETS: readonly ComboboxOption[] = [
  { value: "Authorization", label: "Authorization", description: "Bearer / Basic standard header" },
  { value: "X-API-Key", label: "X-API-Key", description: "Common API key header" },
  { value: "X-Auth-Token", label: "X-Auth-Token", description: "Token header" },
  { value: "Api-Key", label: "Api-Key", description: "API key header" },
  { value: "X-Access-Token", label: "X-Access-Token", description: "Access token header" },
];

export function PluggableSourcesSection({
  providers,
  enabledIntegrations,
  onSaveCustomProvider,
  onDeleteCustomProvider,
  onStatus,
}: PluggableSourcesSectionProps) {
  const [formOpen, setFormOpen] = useState(false);
  const [name, setName] = useState("");
  const [sourceId, setSourceId] = useState("");
  const [badge, setBadge] = useState("");
  const [category, setCategory] = useState<AlertCategory>("email_security");
  const [cardType, setCardType] = useState<UiCardType>("email_security");
  const [pollUrl, setPollUrl] = useState("");
  const [authHeader, setAuthHeader] = useState("Authorization");
  const [authSecretKey, setAuthSecretKey] = useState("");
  const [itemsPath, setItemsPath] = useState("");
  const [fieldMap, setFieldMap] = useState<Record<string, string>>(DEFAULT_FIELDS);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; isError: boolean } | null>(null);

  const authHeaderOptions = useMemo<ComboboxOption[]>(() => {
    const trimmed = authHeader.trim();
    if (trimmed && !AUTH_HEADER_PRESETS.some((o) => o.value === trimmed)) {
      return [{ value: trimmed, label: trimmed }, ...AUTH_HEADER_PRESETS];
    }
    return [...AUTH_HEADER_PRESETS];
  }, [authHeader]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!onSaveCustomProvider) return;
    const cleanName = name.trim();
    const cleanId = slugifyId(sourceId || cleanName);
    if (!cleanName || !cleanId) {
      setFeedback({ text: "Enter a display name for the custom source.", isError: true });
      return;
    }
    setSaving(true);
    setFeedback(null);
    try {
      const cleanBadge =
        badge.trim().toUpperCase() ||
        cleanId.split("_").slice(0, 2).map((w) => w.slice(0, 3).toUpperCase()).join("-");
      await onSaveCustomProvider({
        id: cleanId, display_name: cleanName, short_badge: cleanBadge, category, ui_card_type: cardType,
        accent_color: "cyan", poll_url: pollUrl.trim(), auth_header: authHeader.trim(),
        auth_secret_key: authSecretKey.trim(), items_path: itemsPath.trim(),
        field_map: Object.fromEntries(Object.entries(fieldMap).map(([k, v]) => [k, v.trim() || undefined])),
        default_disposition: "undetermined",
      });
      const msg = `Saved custom source "${cleanName}" (${cleanBadge}).`;
      setFeedback({ text: msg, isError: false });
      onStatus?.(msg);
      setName(""); setSourceId(""); setBadge(""); setPollUrl(""); setAuthSecretKey(""); setItemsPath("");
      setFormOpen(false);
    } catch (err) {
      setFeedback({ text: `Could not save source: ${String(err)}`, isError: true });
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="sl-card space-y-2.5 border-border/60 bg-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Plug className="h-3.5 w-3.5 text-cyan-bright" />
          <strong className="text-xs text-bright">Pluggable Alert Sources</strong>
          <Badge variant="secondary" className="font-mono text-[0.625rem]">{providers.length}</Badge>
        </div>
        {onSaveCustomProvider && (
          <Button type="button" size="xs" variant={formOpen ? "ghost" : "outline"} onClick={() => { setFormOpen((v) => !v); setFeedback(null); }}>
            {formOpen ? <X className="h-3 w-3" /> : <Plus className="h-3 w-3" />}
            {formOpen ? "Hide Form" : "Add Custom Source"}
          </Button>
        )}
      </div>

      {feedback && (
        <div role={feedback.isError ? "alert" : "status"} className={feedback.isError ? "rounded border border-destructive/50 bg-destructive-bg px-2.5 py-1.5 text-xs text-destructive-bright" : "rounded border border-ok/40 bg-ok-bg px-2.5 py-1.5 text-xs text-ok-bright"}>
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {providers.map((p) => {
          const builtinEnabled = enabledIntegrations
            ? enabledIntegrations.has(p.id.toLowerCase())
            : p.configured;
          const badgeOk = p.builtin ? builtinEnabled : p.configured;
          const badgeLabel = p.builtin
            ? builtinEnabled
              ? "Enabled"
              : "Disabled"
            : p.configured
              ? "Configured"
              : "Unconfigured";
          return (
            <div key={p.id} className="flex items-center justify-between gap-2 rounded-md bg-surface px-2.5 py-2 text-xs">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <Badge variant="outline" className="shrink-0 font-mono text-[0.59375rem]">{p.short_badge}</Badge>
                  <span className="truncate font-semibold text-bright">{p.display_name}</span>
                </div>
                <div className="mt-0.5 truncate text-[0.65625rem] text-dim">{p.category.replace(/_/g, " ")} · {p.ui_card_type}</div>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Badge variant={badgeOk ? "ok" : "secondary"} className="text-[0.59375rem]">
                  {badgeLabel}
                </Badge>
                {!p.builtin && onDeleteCustomProvider && (
                  <Button type="button" size="icon" variant="ghost" className="h-6 w-6 text-destructive-bright" aria-label={`Delete custom source ${p.display_name}`} title={`Remove custom source ${p.display_name}`} onClick={() => void onDeleteCustomProvider(p.id)}>
                    <Trash2 className="h-3 w-3" />
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {formOpen && onSaveCustomProvider && (
        <form onSubmit={(e) => void handleSave(e)} className="space-y-2 rounded-md bg-surface p-3">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Display Name *</span>
              <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Custom SIEM Feed" className="h-7 text-xs" />
            </label>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Source ID</span>
              <Input value={sourceId} onChange={(e) => setSourceId(e.target.value)} placeholder={slugifyId(name) || "custom_siem_feed"} className="h-7 font-mono text-xs" />
            </label>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Badge</span>
              <Input value={badge} onChange={(e) => setBadge(e.target.value)} placeholder="CUSTOM" className="h-7 font-mono text-xs" />
            </label>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Category</span>
              <Select value={category} onValueChange={(v) => setCategory(v as AlertCategory)}>
                <SelectTrigger aria-label="Custom Source Category" className="h-7 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CATEGORY_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Card Type</span>
              <Select value={cardType} onValueChange={(v) => setCardType(v as UiCardType)}>
                <SelectTrigger aria-label="Custom Card Template" className="h-7 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CARD_TYPE_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">JSON Items Path</span>
              <Input value={itemsPath} onChange={(e) => setItemsPath(e.target.value)} placeholder="e.g. messagesBlocked" className="h-7 font-mono text-xs" />
            </label>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Poll Endpoint (Optional)</span>
              <Input value={pollUrl} onChange={(e) => setPollUrl(e.target.value)} placeholder="api.vendor.example/v1/alerts" className="h-7 font-mono text-xs" />
            </label>
            <div className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Auth Header</span>
              <SearchableCombobox
                ariaLabel="Auth Header"
                value={authHeader}
                options={authHeaderOptions}
                onValueChange={setAuthHeader}
                placeholder="Select auth header..."
                searchPlaceholder="Search auth headers..."
                emptyMessage="No matching auth header."
              />
            </div>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Vault Secret Key</span>
              <Input value={authSecretKey} onChange={(e) => setAuthSecretKey(e.target.value)} placeholder="custom_siem_feed_key" className="h-7 font-mono text-xs" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {Object.keys(DEFAULT_FIELDS).map((k) => (
              <label key={k} className="space-y-0.5">
                <span className="text-[0.625rem] text-dim">{k}</span>
                <Input value={fieldMap[k] ?? ""} onChange={(e) => setFieldMap((prev) => ({ ...prev, [k]: e.target.value }))} className="h-7 font-mono text-[0.6875rem]" />
              </label>
            ))}
          </div>
          <div className="flex justify-end gap-1.5 pt-1">
            <Button type="button" size="xs" variant="ghost" onClick={() => setFormOpen(false)}>Cancel</Button>
            <Button type="submit" size="xs" variant="cyan" disabled={saving || !name.trim()}>
              {saving ? <Loader2 className="h-3 w-3 animate-spin" /> : <Plus className="h-3 w-3" />}Save Custom Source
            </Button>
          </div>
        </form>
      )}
    </Card>
  );
}
