import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Lock, RefreshCw } from "lucide-react";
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
import { soclensApi } from "../../ipc/client";
import { describeSettingSource } from "../../lib/settingsUtils";
import { cn } from "../../lib/utils";
import type { AiModelsCatalog, SanitizedSettingItem } from "../../types";

interface AiSettingsSectionProps {
  items: SanitizedSettingItem[];
  draft: Record<string, string>;
  showSecrets: boolean;
  allowLocked?: boolean;
  onChange: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onStatus: (msg: string) => void;
}

const AUTO_SENTINEL = "__auto__";
const MANUAL_SENTINEL = "__manual__";

const AI_PROVIDERS = [
  { value: "ollama", label: "Ollama (Local LLM)" },
  { value: "openai", label: "OpenAI / OpenAI-Compatible" },
  { value: "anthropic", label: "Anthropic Claude" },
  { value: "gemini", label: "Google Gemini" },
  { value: "m365_copilot", label: "Microsoft 365 Copilot (Graph Chat)" },
  { value: "copilot_studio", label: "Copilot Studio Direct (D2E)" },
  { value: "copilot_directline", label: "Copilot Studio (Direct Line v3)" },
  { value: "security_copilot", label: "Microsoft Security Copilot" },
];

const PROVIDER_ACCORDIONS: { id: string; label: string; desc: string; keys: string[]; isCopilot?: boolean }[] = [
  {
    id: "ollama",
    label: "Ollama (Local LLM)",
    desc: "Local Ollama endpoint (e.g. 127.0.0.1:11434) and TLS settings.",
    keys: ["rf_llm_base_url"],
  },
  {
    id: "openai",
    label: "OpenAI / OpenAI-Compatible",
    desc: "OpenAI or compatible gateway base URL and API key.",
    keys: ["rf_llm_base_url", "rf_llm_api_key"],
  },
  {
    id: "anthropic",
    label: "Anthropic Claude",
    desc: "Native Anthropic Messages API key and optional custom gateway URL.",
    keys: ["anthropic_api_key", "rf_llm_base_url"],
  },
  {
    id: "gemini",
    label: "Google Gemini",
    desc: "Google AI Studio / Gemini Developer API key and optional endpoint.",
    keys: ["gemini_api_key", "rf_llm_base_url"],
  },
  {
    id: "m365_copilot",
    label: "Microsoft 365 Copilot (Graph Chat)",
    desc: "Enterprise M365 Copilot Chat over Microsoft Graph with Entra ID OAuth 2.0.",
    isCopilot: true,
    keys: [
      "ms_copilot_auth_mode",
      "ms_copilot_tenant_id",
      "ms_copilot_client_id",
      "ms_copilot_client_secret",
      "ms_copilot_graph_base_url",
      "ms_copilot_web_grounding",
      "ms_copilot_bearer_token",
    ],
  },
  {
    id: "copilot_studio",
    label: "Copilot Studio Direct (D2E + Microsoft Auth)",
    desc: "Direct-to-Engine Power Platform API with Entra ID authentication.",
    isCopilot: true,
    keys: [
      "ms_copilot_auth_mode",
      "ms_copilot_tenant_id",
      "ms_copilot_client_id",
      "ms_copilot_client_secret",
      "ms_copilot_d2e_url",
      "ms_copilot_environment_id",
      "ms_copilot_agent_schema",
      "ms_copilot_bearer_token",
    ],
  },
  {
    id: "copilot_directline",
    label: "Copilot Studio (Direct Line v3)",
    desc: "Bot Framework Direct Line v3 / Token Endpoint with optional Entra ID SSO.",
    isCopilot: true,
    keys: [
      "ms_copilot_directline_url",
      "ms_copilot_token_endpoint",
      "ms_copilot_directline_secret",
      "ms_copilot_auth_mode",
      "ms_copilot_tenant_id",
      "ms_copilot_client_id",
      "ms_copilot_bearer_token",
    ],
  },
  {
    id: "security_copilot",
    label: "Microsoft Security Copilot",
    desc: "Security Copilot workspace and Entra ID authentication settings.",
    isCopilot: true,
    keys: [
      "ms_copilot_auth_mode",
      "ms_copilot_tenant_id",
      "ms_copilot_client_id",
      "ms_copilot_client_secret",
      "ms_security_copilot_workspace",
      "ms_copilot_bearer_token",
    ],
  },
];

export function AiSettingsSection({
  items,
  draft,
  showSecrets,
  allowLocked = false,
  onChange,
  onClearKey,
  onStatus,
}: AiSettingsSectionProps) {
  const byKey = useMemo(() => new Map(items.map((it) => [it.key, it])), [items]);
  const effProvider = (draft.rf_llm_provider || "").trim().toLowerCase() || "ollama";
  const providerSpec = byKey.get("rf_llm_provider");
  const modelSpec = byKey.get("rf_llm_model");
  const effortSpec = byKey.get("rf_llm_reasoning_effort");
  const providerLocked = Boolean(providerSpec && describeSettingSource(providerSpec).isLocked && !allowLocked);
  const modelLocked = Boolean(modelSpec && describeSettingSource(modelSpec).isLocked && !allowLocked);
  const effortLocked = Boolean(effortSpec && describeSettingSource(effortSpec).isLocked && !allowLocked);

  const [catalog, setCatalog] = useState<AiModelsCatalog | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState("");
  const [manualModelMode, setManualModelMode] = useState(false);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => ({
    [effProvider]: true,
  }));
  const [oauthInfo, setOauthInfo] = useState<{
    user_code: string;
    verification_uri: string;
    message: string;
  } | null>(null);
  const [oauthBusy, setOauthBusy] = useState(false);

  async function fetchModels(providerArg: string, probe: boolean) {
    setProbing(true);
    setProbeError("");
    try {
      const res = await soclensApi.listAiModels(
        providerArg || undefined,
        draft.rf_llm_base_url || undefined,
        probe,
      );
      if (res && typeof res === "object") {
        setCatalog(res);
        if (probe) {
          const entry = res.providers?.find((p) => p.provider === providerArg);
          if (entry && !entry.ok && entry.error) {
            setProbeError(entry.error);
            onStatus(`Model probe (${providerArg}): ${entry.error}`);
          } else {
            const cnt = entry?.models?.length ?? 0;
            onStatus(`Discovered ${cnt} model(s) for ${providerArg}.`);
          }
        }
      }
    } catch (err) {
      setProbeError(String(err));
    } finally {
      setProbing(false);
    }
  }

  useEffect(() => {
    void fetchModels(effProvider, false);
  }, [effProvider]);

  const providerEntry = catalog?.providers?.find((p) => p.provider === effProvider);
  const availableModels = providerEntry?.models ?? [];
  const defaultModelHint = catalog?.provider_defaults?.[effProvider] || catalog?.default_model || "";
  const curModel = (draft.rf_llm_model ?? "").trim();
  const isCustomModel =
    manualModelMode || (curModel !== "" && !availableModels.includes(curModel));
  const modelSelectVal = isCustomModel
    ? MANUAL_SENTINEL
    : curModel === ""
      ? AUTO_SENTINEL
      : curModel;

  async function handleStartOauth() {
    const tenantId = (draft.ms_copilot_tenant_id || "").trim();
    const clientId = (draft.ms_copilot_client_id || "").trim();
    if (!tenantId || !clientId) {
      onStatus("Enter MS Entra ID Tenant ID and Client ID before signing in.");
      return;
    }
    setOauthBusy(true);
    try {
      const prompt = await soclensApi.startCopilotOauth(tenantId, clientId);
      setOauthInfo(prompt);
      onStatus(prompt.message || `Device code issued: ${prompt.user_code}`);
    } catch (err) {
      onStatus(`Microsoft OAuth device flow failed: ${String(err)}`);
    } finally {
      setOauthBusy(false);
    }
  }

  function renderField(spec: SanitizedSettingItem) {
    const val = draft[spec.key] ?? "";
    const choices = spec.choices ?? [];
    const meta = describeSettingSource(spec);
    const isReadOnly = meta.isLocked && !allowLocked;

    return (
      <div key={spec.key} className="space-y-1">
        <div className="flex items-center justify-between gap-2">
          <label className="flex items-center gap-1 text-[11.5px] font-semibold text-bright">
            {isReadOnly && <Lock className="h-3 w-3 text-warn-bright" />}
            <span>{spec.label}</span>{" "}
            <span className="font-mono text-[10.5px] font-normal text-dim">({spec.key})</span>
          </label>
          <div className="flex items-center gap-1">
            {spec.configured && <Badge variant={meta.variant}>{meta.label}</Badge>}
            {!isReadOnly && (spec.configured || val !== "") && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => onClearKey(spec.key)}
              >
                Clear
              </Button>
            )}
          </div>
        </div>

        {choices.length > 0 ? (
          <Select
            value={val === "" ? AUTO_SENTINEL : val}
            disabled={isReadOnly}
            onValueChange={(next) => onChange(spec.key, next === AUTO_SENTINEL ? "" : next)}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {choices.map((ch) => (
                <SelectItem key={ch || AUTO_SENTINEL} value={ch || AUTO_SENTINEL}>
                  {ch || "Auto / Default"}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <Input
            type={spec.secret && !showSecrets ? "password" : "text"}
            className="font-mono"
            value={val}
            disabled={isReadOnly}
            onChange={(e) => onChange(spec.key, e.target.value)}
            placeholder={
              spec.configured && spec.secret
                ? `Configured (${meta.label}) — leave blank to keep existing key`
                : spec.description
            }
          />
        )}
        <div className="text-[10.5px] text-dim">{spec.description}</div>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <Card className="sl-card space-y-3 border-border/60 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-xs text-bright">AI Provider, Model &amp; Reasoning Defaults</strong>
            <div className="text-[11px] text-muted-foreground">
              Configure the default LLM backend, probe live Ollama/OpenAI/Gemini models, and set reasoning effort.
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Badge variant={probeError ? "warn" : "cyan"}>
              {probing
                ? "Probing..."
                : probeError
                  ? "Probe error"
                  : `${availableModels.length} model(s)`}
            </Badge>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={probing}
              onClick={() => void fetchModels(effProvider, true)}
            >
              <RefreshCw className={cn("h-3 w-3", probing && "animate-spin")} />
              Refresh Models
            </Button>
          </div>
        </div>

        {probeError && (
          <div
            role="alert"
            className="rounded border border-destructive/60 bg-destructive-bg px-3 py-1.5 text-[11px] text-destructive-bright"
          >
            <strong>Model probe failed ({effProvider}):</strong> {probeError}
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <div className="flex items-center justify-between gap-1">
              <label className="text-[11.5px] font-semibold text-bright">
                Default AI Provider <span className="font-mono text-[10.5px] text-dim">(rf_llm_provider)</span>
              </label>
              {providerSpec?.configured && (
                <Badge variant={describeSettingSource(providerSpec).variant} className="text-[9.5px]">
                  {describeSettingSource(providerSpec).label}
                </Badge>
              )}
            </div>
            <Select
              value={(draft.rf_llm_provider || "").trim() || AUTO_SENTINEL}
              disabled={providerLocked}
              onValueChange={(next) => {
                const resolved = next === AUTO_SENTINEL ? "" : next;
                onChange("rf_llm_provider", resolved);
                setManualModelMode(false);
                if (resolved) setOpenGroups((prev) => ({ ...prev, [resolved]: true }));
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={AUTO_SENTINEL}>Auto / Unset (Use Provider Fallback)</SelectItem>
                {AI_PROVIDERS.map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label className="text-[11.5px] font-semibold text-bright">
              AI Reasoning Effort <span className="font-mono text-[10.5px] text-dim">(rf_llm_reasoning_effort)</span>
            </label>
            <Select
              value={(draft.rf_llm_reasoning_effort || "").trim() || AUTO_SENTINEL}
              disabled={effortLocked}
              onValueChange={(next) =>
                onChange("rf_llm_reasoning_effort", next === AUTO_SENTINEL ? "" : next)
              }
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={AUTO_SENTINEL}>auto (Provider Default)</SelectItem>
                <SelectItem value="low">low</SelectItem>
                <SelectItem value="medium">medium</SelectItem>
                <SelectItem value="high">high</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="text-[11.5px] font-semibold text-bright">
            Default AI / LLM Model <span className="font-mono text-[10.5px] text-dim">(rf_llm_model)</span>
          </label>
          <Select
            value={modelSelectVal}
            disabled={modelLocked}
            onValueChange={(next) => {
              if (next === AUTO_SENTINEL) {
                setManualModelMode(false);
                onChange("rf_llm_model", "");
              } else if (next === MANUAL_SENTINEL) {
                setManualModelMode(true);
              } else {
                setManualModelMode(false);
                onChange("rf_llm_model", next);
              }
            }}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={AUTO_SENTINEL}>
                Auto (Provider Default{defaultModelHint ? `: ${defaultModelHint}` : ""})
              </SelectItem>
              {availableModels.map((m) => (
                <SelectItem key={m} value={m}>
                  {m}
                </SelectItem>
              ))}
              <SelectItem value={MANUAL_SENTINEL}>(Custom / Manual Model Name)</SelectItem>
            </SelectContent>
          </Select>

          {isCustomModel && (
            <Input
              className="mt-1.5 font-mono"
              value={draft.rf_llm_model ?? ""}
              disabled={modelLocked}
              onFocus={() => setManualModelMode(true)}
              onChange={(e) => {
                setManualModelMode(true);
                onChange("rf_llm_model", e.target.value);
              }}
              placeholder="Enter custom model identifier (e.g. gpt-4o, llama3.1:70b)"
            />
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {byKey.get("rf_llm_verify_ssl") && renderField(byKey.get("rf_llm_verify_ssl")!)}
          {byKey.get("llm_visible_providers") && renderField(byKey.get("llm_visible_providers")!)}
        </div>
      </Card>

      <div className="px-1 text-xs font-bold text-bright">
        Per-LLM Provider Settings (Click a provider to expand)
      </div>

      {PROVIDER_ACCORDIONS.map((grp) => {
        const grpSpecs = grp.keys
          .map((k) => byKey.get(k))
          .filter((s): s is SanitizedSettingItem => Boolean(s));
        if (grpSpecs.length === 0) return null;
        const isActive = grp.id === effProvider;
        const isOpen = Boolean(openGroups[grp.id]);
        const hasConfiguredKey = grpSpecs.some((s) => s.secret && s.configured);

        return (
          <Card
            key={grp.id}
            className={cn(
              "sl-card overflow-hidden border-border/60",
              isActive && "border-accent-brand/70",
            )}
          >
            <button
              type="button"
              onClick={() => setOpenGroups((prev) => ({ ...prev, [grp.id]: !prev[grp.id] }))}
              className="flex w-full items-center justify-between gap-2 bg-header/75 px-3.5 py-2.5 text-left transition-colors hover:bg-hover/70"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  {isOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                  )}
                  <strong className="text-xs text-bright">{grp.label}</strong>
                  {isActive && <Badge variant="cyan">ACTIVE PROVIDER</Badge>}
                  {hasConfiguredKey && <Badge variant="ok">KEY HYDRATED</Badge>}
                </div>
                <div className="pl-5 text-[11px] text-muted-foreground">{grp.desc}</div>
              </div>
              <Badge variant="secondary">{grpSpecs.length} settings</Badge>
            </button>

            {isOpen && (
              <div className="space-y-3 border-t border-border/45 p-3.5">
                {grp.isCopilot && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-surface px-3 py-2">
                    <div className="text-[11px] text-muted-foreground">
                      Authenticate interactively via Microsoft Entra ID Device Code Flow.
                    </div>
                    <Button
                      type="button"
                      variant="cyan"
                      size="xs"
                      disabled={oauthBusy}
                      onClick={() => void handleStartOauth()}
                    >
                      {oauthBusy ? "Requesting Code..." : "Sign in with Microsoft..."}
                    </Button>
                  </div>
                )}

                {grp.isCopilot && oauthInfo && (
                  <div className="rounded border border-cyan/50 bg-cyan-bg px-3 py-2 text-xs text-foreground">
                    <div>
                      <strong>Device Code:</strong>{" "}
                      <code className="font-mono text-bright">{oauthInfo.user_code}</code>
                    </div>
                    <div>
                      <strong>Verification URL:</strong>{" "}
                      <code className="font-mono text-cyan-bright">{oauthInfo.verification_uri}</code>
                    </div>
                    <div className="mt-0.5 text-[11px] text-muted-foreground">{oauthInfo.message}</div>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {grpSpecs.map((spec) => renderField(spec))}
                </div>
              </div>
            )}
          </Card>
        );
      })}
    </div>
  );
}
