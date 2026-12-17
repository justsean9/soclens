import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, ChevronDown, ChevronRight, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { MultiSelectCombobox } from "../../components/ui/multi-select-combobox";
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
import { soclensApi } from "../../ipc/client";
import { describeSettingSource, resolveGlobalAllowInsecureCerts } from "../../lib/settingsUtils";
import { cn } from "../../lib/utils";
import type {
  AccessibleSwarmModelsReport,
  AiModelsCatalog,
  SanitizedSettingItem,
} from "../../types";
import {
  AI_PROVIDERS,
  getAiProviderLabel,
  normalizeUiAiProviderId,
  PROVIDER_ACCORDIONS,
} from "./aiProviderConfig";
import {
  extractDetectedDialect,
  hasUnsavedProviderDraft,
  mergeProbedEntryIntoCatalog,
  partitionDraftModels,
  PROVIDER_PRIMARY_SECRET_KEY,
  PROVIDER_URL_KEY,
} from "./aiSettingsHelpers";
import { AiTaskRoutingPanel } from "./AiTaskRoutingPanel";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
import {
  SettingsGroup,
  SettingsProviderRow,
  SettingsRow,
} from "./SettingsLayoutPrimitives";

interface AiSettingsSectionProps {
  items: SanitizedSettingItem[];
  allSettings?: SanitizedSettingItem[];
  allowInsecureCerts?: boolean;
  draft: Record<string, string>;
  clearKeys?: string[];
  showSecrets: boolean;
  showTechnicalKeys?: boolean;
  allowLocked?: boolean;
  onChange: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onNavigateNetworkPki?: () => void;
  onStatus: (msg: string) => void;
}

const AUTO_SENTINEL = "__auto__";
const MANUAL_SENTINEL = "__manual__";

const VISIBLE_PROVIDER_OPTIONS: ComboboxOption[] = AI_PROVIDERS.map((p) => ({
  value: p.value,
  label: p.label,
  keywords: [p.value, p.label],
}));

export function AiSettingsSection({
  items,
  allSettings,
  allowInsecureCerts,
  draft,
  clearKeys = [],
  showSecrets,
  showTechnicalKeys = false,
  allowLocked = false,
  onChange,
  onClearKey,
  onNavigateNetworkPki,
  onStatus,
}: AiSettingsSectionProps) {
  const globalAllowInsecureCerts =
    allowInsecureCerts ??
    resolveGlobalAllowInsecureCerts(draft, allSettings ?? items);
  const byKey = useMemo(() => new Map(items.map((it) => [it.key, it])), [items]);
  const effProvider = normalizeUiAiProviderId(draft.rf_llm_provider || "") || "ollama";
  const providerSpec = byKey.get("rf_llm_provider");
  const modelSpec = byKey.get("rf_llm_model");
  const effortSpec = byKey.get("rf_llm_reasoning_effort");
  const visibleSpec = byKey.get("llm_visible_providers");
  const providerLocked = Boolean(providerSpec && describeSettingSource(providerSpec).isLocked && !allowLocked);
  const modelLocked = Boolean(modelSpec && describeSettingSource(modelSpec).isLocked && !allowLocked);
  const effortLocked = Boolean(effortSpec && describeSettingSource(effortSpec).isLocked && !allowLocked);
  const visibleLocked = Boolean(visibleSpec && describeSettingSource(visibleSpec).isLocked && !allowLocked);

  const [catalog, setCatalog] = useState<AiModelsCatalog | null>(null);
  const [accessibleModels, setAccessibleModels] = useState<AccessibleSwarmModelsReport | null>(null);
  const [probing, setProbing] = useState(false);
  const [probingProviderId, setProbingProviderId] = useState<string | null>(null);
  const [probeError, setProbeError] = useState("");
  const [manualModelMode, setManualModelMode] = useState(false);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => ({
    [effProvider]: true,
  }));
  useEffect(() => {
    setOpenGroups((prev) => (prev[effProvider] ? prev : { ...prev, [effProvider]: true }));
  }, [effProvider]);
  const [oauthInfo, setOauthInfo] = useState<{
    user_code: string;
    verification_uri: string;
    message: string;
  } | null>(null);
  const [oauthError, setOauthError] = useState<string | null>(null);
  const [oauthBusy, setOauthBusy] = useState(false);

  const probeSingleProviderDraft = useCallback(
    async (targetProv: string): Promise<AiModelsCatalog | null> => {
      const urlKey = PROVIDER_URL_KEY[targetProv];
      const secKey = PROVIDER_PRIMARY_SECRET_KEY[targetProv];
      const rawUrl = urlKey ? (draft[urlKey] ?? "").trim() : "";
      const rawSec = secKey ? (draft[secKey] ?? "").trim() : "";
      const fallbackSec =
        targetProv === "openai" ? (draft.rf_llm_api_key ?? "").trim() : "";
      const effectiveSec =
        rawSec && rawSec !== "********"
          ? rawSec
          : fallbackSec && fallbackSec !== "********"
            ? fallbackSec
            : "";

      const res = await soclensApi.testOnboardingAiConnection({
        provider: targetProv,
        model: (draft.rf_llm_model ?? "").trim() || null,
        baseUrl: rawUrl || null,
        apiKey: effectiveSec || null,
        reasoningEffort: (draft.rf_llm_reasoning_effort ?? "").trim() || null,
        copilotAuthMode: targetProv.includes("copilot")
          ? (draft.ms_copilot_auth_mode ?? "").trim() || null
          : null,
        copilotTenantId: targetProv.includes("copilot")
          ? (draft.ms_copilot_tenant_id ?? "").trim() || null
          : null,
        copilotClientId: targetProv.includes("copilot")
          ? (draft.ms_copilot_client_id ?? "").trim() || null
          : null,
        copilotClientSecret: targetProv.includes("copilot")
          ? ((draft.ms_copilot_client_secret ?? "").trim() !== "********"
              ? (draft.ms_copilot_client_secret ?? "").trim() || null
              : null)
          : null,
      });

      const { chatModels, embeddingModels } = partitionDraftModels(
        Array.isArray(res.models) ? res.models : [],
      );
      const detectedDialect =
        targetProv === "ollama" ? extractDetectedDialect(res, rawUrl) : null;
      const syntheticEntry = {
        provider: targetProv,
        configured: true,
        ok: res.ok,
        live_verified: res.ok,
        detected_dialect: detectedDialect,
        models: chatModels,
        embedding_models: embeddingModels,
        base_url: rawUrl,
        error: res.ok ? null : res.error || res.detail || "Connection probe failed.",
      };
      setCatalog((prev) => mergeProbedEntryIntoCatalog(prev, syntheticEntry));
      if (!res.ok) {
        const msg = syntheticEntry.error ?? "Connection probe failed.";
        if (targetProv === effProvider) setProbeError(msg);
        onStatus(`Model probe (${targetProv}): ${msg}`);
      } else {
        if (targetProv === effProvider) setProbeError("");
        onStatus(
          res.detail || `Discovered ${chatModels.length} model(s) for ${getAiProviderLabel(targetProv)}.`,
        );
      }
      return null;
    },
    [draft, effProvider, onStatus],
  );

  const refreshModels = useCallback(
    async (probe: boolean, forceRefresh: boolean, targetOverride?: string) => {
      const targetProv = targetOverride || effProvider;
      setProbing(true);
      if (targetOverride) setProbingProviderId(targetOverride);
      setProbeError("");
      try {
        const [catRes, accRes] = await Promise.all([
          soclensApi.listAiModels(undefined, undefined, probe),
          soclensApi.listSwarmAccessibleModels(forceRefresh).catch(() => null),
        ]);
        let resolvedCat = catRes && typeof catRes === "object" ? catRes : null;
        if (resolvedCat) {
          setCatalog(resolvedCat);
        }
        if (probe && hasUnsavedProviderDraft(targetProv, byKey, draft, clearKeys)) {
          await probeSingleProviderDraft(targetProv);
        } else if (probe && resolvedCat) {
          let entry = resolvedCat.providers?.find((p) => p.provider === targetProv);
          if ((!entry || (!entry.ok && !entry.error)) && targetProv) {
            const targeted = await soclensApi
              .listAiModels(targetProv, undefined, true)
              .catch(() => null);
            const targetedEntry = targeted?.providers?.find((p) => p.provider === targetProv);
            if (targetedEntry) {
              entry = targetedEntry;
              resolvedCat = mergeProbedEntryIntoCatalog(resolvedCat, targetedEntry);
              setCatalog(resolvedCat);
            }
          }
          if (entry && !entry.ok) {
            const errMsg =
              entry.error || `${getAiProviderLabel(targetProv)} is not configured.`;
            setProbeError(errMsg);
            onStatus(`Model probe (${targetProv}): ${errMsg}`);
          } else {
            const cnt = entry?.models?.length ?? 0;
            onStatus(`Discovered ${cnt} model(s) for ${getAiProviderLabel(targetProv)}.`);
          }
        }
        if (accRes && typeof accRes === "object") {
          setAccessibleModels(accRes);
        }
      } catch (err) {
        setProbeError(String(err));
      } finally {
        setProbing(false);
        setProbingProviderId(null);
      }
    },
    [byKey, clearKeys, draft, effProvider, onStatus, probeSingleProviderDraft],
  );

  useEffect(() => {
    void refreshModels(true, false);
    // Re-probe whenever saved structured settings `items` refresh (including secret rotation).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items]);

  const providerEntry = catalog?.providers?.find((p) => p.provider === effProvider);
  const availableModels = useMemo(() => {
    const set = new Set<string>(providerEntry?.models ?? []);
    for (const m of accessibleModels?.models ?? []) {
      if (m.provider === effProvider && m.model_id) {
        set.add(m.model_id);
      }
    }
    return Array.from(set);
  }, [providerEntry, accessibleModels, effProvider]);

  const defaultModelHint = catalog?.provider_defaults?.[effProvider] || catalog?.default_model || "";
  const curModel = (draft.rf_llm_model ?? "").trim();
  const isCustomModel =
    manualModelMode || (curModel !== "" && !availableModels.includes(curModel));
  const modelComboValue = isCustomModel
    ? MANUAL_SENTINEL
    : curModel === ""
      ? AUTO_SENTINEL
      : curModel;

  const modelComboOptions = useMemo<ComboboxOption[]>(() => {
    const providerLabel = AI_PROVIDERS.find((p) => p.value === effProvider)?.label ?? effProvider;
    const opts: ComboboxOption[] = [
      {
        value: AUTO_SENTINEL,
        label: `Auto (Provider Default${defaultModelHint ? `: ${defaultModelHint}` : ""})`,
        group: "Defaults",
        badge: "Auto",
      },
      ...availableModels.map((m) => ({
        value: m,
        label: m,
        group: providerLabel,
        badge: providerEntry?.ok ? "Live" : undefined,
      })),
      {
        value: MANUAL_SENTINEL,
        label: "(Custom / Manual Model Name)",
        group: "Custom",
      },
    ];
    return opts;
  }, [availableModels, defaultModelHint, effProvider, providerEntry?.ok]);

  const visibleProvidersList = useMemo(
    () =>
      (draft.llm_visible_providers ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    [draft.llm_visible_providers],
  );

  async function handleStartOauth() {
    const tenantId = (draft.ms_copilot_tenant_id || "").trim();
    const clientId = (draft.ms_copilot_client_id || "").trim();
    setOauthError(null);
    if (!tenantId || !clientId) {
      const msg = "Enter MS Entra ID Tenant ID and Client ID before signing in.";
      setOauthError(msg);
      onStatus(msg);
      return;
    }
    setOauthBusy(true);
    try {
      const prompt = await soclensApi.startCopilotOauth(tenantId, clientId);
      setOauthInfo(prompt);
      onStatus(prompt.message || `Device code issued: ${prompt.user_code}`);
    } catch (err) {
      const msg = `Microsoft OAuth device flow failed: ${String(err)}`;
      setOauthError(msg);
      onStatus(msg);
    } finally {
      setOauthBusy(false);
    }
  }

  function formatSourceBadgeLabel(label: string): string {
    return label === "LOCAL" ? "LOCAL CONFIG" : label;
  }

  function clearStaleFallbackBaseUrlIfNeeded(changedKey: string) {
    if (
      changedKey !== "rf_llm_base_url" &&
      (changedKey.endsWith("_base_url") || changedKey === "rf_llm_provider")
    ) {
      const fallbackShared = byKey.get("rf_llm_base_url");
      if (
        fallbackShared &&
        (fallbackShared.configured || (draft.rf_llm_base_url ?? "").trim() !== "") &&
        !clearKeys.includes("rf_llm_base_url")
      ) {
        onClearKey("rf_llm_base_url");
      }
    }
  }

  function handleFieldChange(key: string, value: string) {
    clearStaleFallbackBaseUrlIfNeeded(key);
    onChange(key, value);
  }

  function handleFieldClear(key: string) {
    clearStaleFallbackBaseUrlIfNeeded(key);
    onClearKey(key);
  }

  function renderField(spec: SanitizedSettingItem) {
    const val = draft[spec.key] ?? "";
    const choices = spec.choices ?? [];
    const meta = describeSettingSource(spec);
    const isCleared = clearKeys.includes(spec.key);
    const isReadOnly = meta.isLocked && !allowLocked;
    const inputId = `ai-setting-${spec.key}`;
    const descId = `${inputId}-desc`;

    return (
      <div key={spec.key} className="space-y-1">
        <div className="flex items-center justify-between gap-2">
          <label
            htmlFor={inputId}
            className="flex items-center gap-1 text-[11.5px] font-semibold text-bright"
          >
            {isReadOnly && <Lock className="h-3 w-3 text-warn-bright" />}
            <span>{spec.label}</span>
            {showTechnicalKeys && (
              <span className="font-mono text-[0.65625rem] font-normal text-dim">({spec.key})</span>
            )}
          </label>
          <div className="flex items-center gap-1">
            {isCleared ? (
              <Badge variant="destructive">WILL CLEAR</Badge>
            ) : (
              spec.configured && (
                <Badge variant={meta.variant}>{formatSourceBadgeLabel(meta.label)}</Badge>
              )
            )}
            {!isReadOnly && !isCleared && (spec.configured || val !== "") && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => handleFieldClear(spec.key)}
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
            onValueChange={(next) => handleFieldChange(spec.key, next === AUTO_SENTINEL ? "" : next)}
          >
            <SelectTrigger id={inputId} aria-describedby={descId}>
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
            id={inputId}
            type={spec.secret && !showSecrets ? "password" : "text"}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-describedby={descId}
            className="font-mono"
            value={val}
            disabled={isReadOnly}
            onChange={(e) => handleFieldChange(spec.key, e.target.value)}
            placeholder={
              isCleared
                ? "Will clear on save — enter a new value to replace"
                : spec.configured && spec.secret
                  ? `Configured (${meta.label}) — leave blank to keep existing key`
                  : spec.description
            }
          />
        )}
        <div id={descId} className="text-[0.65625rem] text-dim">{spec.description}</div>
      </div>
    );
  }

  const visibleAccordions = useMemo(
    () =>
      PROVIDER_ACCORDIONS.map((grp) => ({
        grp,
        grpSpecs: grp.keys
          .filter((k) => {
            if (k !== "rf_llm_base_url") return true;
            const s = byKey.get(k);
            return Boolean(s && (s.configured || (draft[k] ?? "").trim() !== ""));
          })
          .map((k) => byKey.get(k))
          .filter((s): s is SanitizedSettingItem => Boolean(s)),
      })).filter(({ grpSpecs }) => grpSpecs.length > 0),
    [byKey, draft],
  );

  return (
    <form onSubmit={(e) => e.preventDefault()} className="space-y-4">
      <SettingsGroup
        title="Default Model &amp; Provider"
        description="Configure the default LLM backend, probe live models, and set reasoning effort."
        actions={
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
              onClick={() => void refreshModels(true, true)}
            >
              <RefreshCw className={cn("h-3 w-3", probing && "animate-spin")} />
              Refresh Models
            </Button>
          </div>
        }
      >
        {probeError && (
          <div
            role="alert"
            className="mx-4 my-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-1.5 text-[0.6875rem] text-destructive-bright"
          >
            <strong>Model probe failed ({effProvider}):</strong> {probeError}
          </div>
        )}

        <SettingsRow
          label="Default AI Provider"
          technicalKey={showTechnicalKeys ? "rf_llm_provider" : undefined}
          badge={
            providerSpec?.configured ? (
              <Badge variant={describeSettingSource(providerSpec).variant} className="text-[9.5px]">
                {formatSourceBadgeLabel(describeSettingSource(providerSpec).label)}
              </Badge>
            ) : undefined
          }
          description="Primary LLM provider used when no task-specific override is selected."
        >
          <Select
            value={(draft.rf_llm_provider || "").trim() || AUTO_SENTINEL}
            disabled={providerLocked}
            onValueChange={(next) => {
              const resolved = next === AUTO_SENTINEL ? "" : next;
              handleFieldChange("rf_llm_provider", resolved);
              setManualModelMode(false);
              if (resolved) setOpenGroups((prev) => ({ ...prev, [resolved]: true }));
            }}
          >
            <SelectTrigger aria-label="Default AI Provider">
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
        </SettingsRow>

        <SettingsRow
          label="Default AI / LLM Model"
          technicalKey={showTechnicalKeys ? "rf_llm_model" : undefined}
          description="Hydrated from live-probed configured providers."
        >
          <div className="w-full space-y-1.5">
            <SearchableCombobox
              ariaLabel="Default AI / LLM Model"
              value={modelComboValue}
              options={modelComboOptions}
              loading={probing}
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
            />
            {isCustomModel && (
              <Input
                className="font-mono text-xs"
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
        </SettingsRow>

        <SettingsRow
          label="AI Reasoning Effort"
          technicalKey={showTechnicalKeys ? "rf_llm_reasoning_effort" : undefined}
          description="Reasoning depth for models supporting effort levels."
        >
          <Select
            value={(draft.rf_llm_reasoning_effort || "").trim() || AUTO_SENTINEL}
            disabled={effortLocked}
            onValueChange={(next) =>
              onChange("rf_llm_reasoning_effort", next === AUTO_SENTINEL ? "" : next)
            }
          >
            <SelectTrigger aria-label="AI Reasoning Effort">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={AUTO_SENTINEL}>auto (Provider Default)</SelectItem>
              <SelectItem value="low">low</SelectItem>
              <SelectItem value="medium">medium</SelectItem>
              <SelectItem value="high">high</SelectItem>
            </SelectContent>
          </Select>
        </SettingsRow>

        <SettingsRow
          label="Visible AI Analyst Providers"
          technicalKey={showTechnicalKeys ? "llm_visible_providers" : undefined}
          description="Limit which AI providers analysts can pick in Threat Hunt & Queue Copilot (blank = all)."
        >
          <MultiSelectCombobox
            ariaLabel="Visible AI Analyst Providers"
            values={visibleProvidersList}
            options={VISIBLE_PROVIDER_OPTIONS}
            disabled={visibleLocked}
            placeholder="+ All providers visible"
            searchPlaceholder="Filter AI providers..."
            onValuesChange={(vals) => onChange("llm_visible_providers", vals.join(","))}
          />
        </SettingsRow>

        {byKey.get("rf_llm_verify_ssl") && (() => {
          const tlsItem = byKey.get("rf_llm_verify_ssl")!;
          return (
            <div data-testid={`tls-status-${tlsItem.key}`} className="px-4 py-3">
              <SettingsRow
                label={tlsItem.label}
                description={
                  globalAllowInsecureCerts
                    ? "Global TLS verification is bypassed (Allow Insecure TLS Certificates is enabled in Network settings)."
                    : "Controlled globally via Network -> Allow Insecure TLS Certificates (currently verified)."
                }
                technicalKey={showTechnicalKeys ? tlsItem.key : undefined}
                badge={
                  globalAllowInsecureCerts ? (
                    <AlertTriangle className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
                  )
                }
              >
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <Badge
                    variant={globalAllowInsecureCerts ? "warn" : "ok"}
                    className="text-[0.625rem]"
                  >
                    {globalAllowInsecureCerts
                      ? "Global: Insecure Allowed"
                      : "Global: TLS Verified"}
                  </Badge>
                  {onNavigateNetworkPki && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={onNavigateNetworkPki}
                    >
                      Network TLS Settings →
                    </Button>
                  )}
                </div>
              </SettingsRow>
            </div>
          );
        })()}
        {byKey.get("learning_mode") && (
          <div className="px-4 py-3">{renderField(byKey.get("learning_mode")!)}</div>
        )}
        {byKey.get("ai_learning_mode") && (
          <div className="px-4 py-3">{renderField(byKey.get("ai_learning_mode")!)}</div>
        )}
      </SettingsGroup>

      <SettingsGroup
        title="Provider Credentials &amp; Endpoints"
        description="Click a provider to expand and configure its API key or endpoint."
      >
        {visibleAccordions.length === 0 ? (
          <div className="px-4 py-4 text-xs text-muted-foreground">
            No per-provider credential or endpoint keys are exposed for this profile. Configure the
            default provider above or contact your SOC administrator for organization-managed keys.
          </div>
        ) : (
          visibleAccordions.map(({ grp, grpSpecs }) => {
            const isActive = grp.id === effProvider;
            const isOpen = Boolean(openGroups[grp.id]);
            const hasConfiguredKey = grpSpecs.some((s) => s.secret && s.configured && !clearKeys.includes(s.key));
            const grpCatalog = catalog?.providers?.find((p) => p.provider === grp.id);
            const urlKey = PROVIDER_URL_KEY[grp.id];
            const hasConfiguredEndpoint = Boolean(
              urlKey && ((draft[urlKey] ?? "").trim() !== "" || (byKey.get(urlKey)?.configured && !clearKeys.includes(urlKey))),
            );
            const isProbingThis = probing && probingProviderId === grp.id;

            return (
              <div key={grp.id} className={cn(isActive && "bg-accent-active/10")}>
                <SettingsProviderRow
                  label={grp.label}
                  description={grp.desc}
                  icon={
                    isOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    )
                  }
                  badge={
                    <span className="flex flex-wrap items-center gap-1.5">
                      {isActive && <Badge variant="cyan">ACTIVE PROVIDER</Badge>}
                      {grp.id === "ollama" && grpCatalog?.detected_dialect && (
                        <Badge variant="ok">
                          DETECTED:{" "}
                          {grpCatalog.detected_dialect === "openai_compat"
                            ? "OPENAI-COMPAT"
                            : "OLLAMA"}
                        </Badge>
                      )}
                      {hasConfiguredEndpoint ? (
                        <Badge variant="secondary">ENDPOINT CONFIGURED</Badge>
                      ) : (
                        grp.id === "ollama" && <Badge variant="secondary">DEFAULT LOCALHOST</Badge>
                      )}
                      {hasConfiguredKey && <Badge variant="ok">KEY HYDRATED</Badge>}
                    </span>
                  }
                  actions={
                    <div className="flex items-center gap-1.5">
                      {isOpen && !grp.isCopilot && (
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={probing}
                          onClick={() => void refreshModels(true, true, grp.id)}
                        >
                          <RefreshCw className={cn("h-3 w-3", isProbingThis && "animate-spin")} />
                          {isProbingThis ? "Testing..." : "Test & Hydrate"}
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        aria-expanded={isOpen}
                        onClick={() =>
                          setOpenGroups((prev) => ({ ...prev, [grp.id]: !prev[grp.id] }))
                        }
                      >
                        {isOpen ? "Collapse" : `Configure (${grpSpecs.length})`}
                      </Button>
                    </div>
                  }
                />

                {isOpen && (
                  <div className="space-y-3 border-t border-border/40 bg-deep/30 px-4 py-3">
                    {grp.isCopilot && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-surface px-3 py-2">
                        <div className="text-[0.6875rem] text-muted-foreground">
                          {grp.id === "copilot_directline"
                            ? "Paste a Direct Line secret (Copilot Studio -> Settings -> Security -> Web channel security) or Token Endpoint below. Entra ID sign-in is optional."
                            : "Authenticate interactively via Microsoft Entra ID Device Code Flow."}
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

                    {grp.isCopilot && oauthError && (
                      <SettingsFeedbackBanner
                        error={oauthError}
                        onDismissError={() => setOauthError(null)}
                      />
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
                        <div className="mt-0.5 text-[0.6875rem] text-muted-foreground">{oauthInfo.message}</div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      {grpSpecs.map((spec) => renderField(spec))}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </SettingsGroup>

      <AiTaskRoutingPanel
        catalog={catalog}
        accessibleModels={accessibleModels}
        draft={draft}
        allowLocked={allowLocked}
        showTechnicalKeys={showTechnicalKeys}
        onChange={onChange}
        onStatus={onStatus}
      />
    </form>
  );
}
