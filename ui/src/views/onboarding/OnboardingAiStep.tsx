import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  PlugZap,
  Sparkles,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import type { OnboardingNetworkConfig } from "../../types";
import { AI_PROVIDERS } from "../settings/aiProviderConfig";
import type { OnboardingAiDraft } from "./onboardingState";

export interface OnboardingAiStepProps {
  aiDraft: OnboardingAiDraft;
  networkConfig: OnboardingNetworkConfig | null;
  onChangeAiDraft: (patch: Partial<OnboardingAiDraft>) => void;
}

const DEFAULT_MODEL_PLACEHOLDERS: Record<string, string> = {
  openai: "gpt-4.1",
  anthropic: "claude-sonnet-4-20250514",
  gemini: "gemini-2.5-flash",
  ollama: "llama3.1:8b",
  m365_copilot: "m365-copilot",
  copilot_studio: "copilot-studio",
  copilot_directline: "copilot-directline",
  security_copilot: "security-copilot",
};

const DEFAULT_BASE_URL_PLACEHOLDERS: Record<string, string> = {
  openai: "api.openai.com/v1 (optional)",
  anthropic: "api.anthropic.com (optional)",
  gemini: "generativelanguage.googleapis.com (optional)",
  ollama: "127.0.0.1:11434 or 127.0.0.1:1234/v1",
  copilot_directline: "directline.botframework.com/v3/directline (optional)",
};

export function OnboardingAiStep({
  aiDraft,
  networkConfig,
  onChangeAiDraft,
}: OnboardingAiStepProps) {
  const [showApiKey, setShowApiKey] = useState(false);
  const [showCopilotSecret, setShowCopilotSecret] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    status: "untested" | "ok" | "error";
    latencyMs?: number | null;
    detail?: string;
    error?: string | null;
  }>({ status: "untested" });
  const [discoveredModels, setDiscoveredModels] = useState<string[]>([]);
  const [baseUrlError, setBaseUrlError] = useState<string | null>(null);

  const isDirectLine = aiDraft.provider === "copilot_directline";
  const isCopilot = aiDraft.provider.includes("copilot") && !isDirectLine;
  const isOllama = aiDraft.provider === "ollama";

  function validateBaseUrl(raw: string): string | null {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (!/^https?:\/\/\S+$/i.test(trimmed)) {
      return "Base URL must use an http or https scheme.";
    }
    return null;
  }

  async function handleTestAiConnection() {
    const urlErr = validateBaseUrl(aiDraft.baseUrl);
    if (urlErr) {
      setBaseUrlError(urlErr);
      return;
    }
    setBaseUrlError(null);
    setTesting(true);
    try {
      const res = await soclensApi.testOnboardingAiConnection({
        provider: aiDraft.provider,
        model: aiDraft.model.trim() || null,
        baseUrl: aiDraft.baseUrl.trim() || null,
        apiKey: aiDraft.apiKey.trim() || null,
        reasoningEffort: aiDraft.reasoningEffort.trim() || null,
        copilotAuthMode: isCopilot ? aiDraft.copilotAuthMode : null,
        copilotTenantId: isCopilot ? aiDraft.copilotTenantId.trim() || null : null,
        copilotClientId: isCopilot ? aiDraft.copilotClientId.trim() || null : null,
        copilotClientSecret: isCopilot ? aiDraft.copilotClientSecret.trim() || null : null,
        network: networkConfig ?? undefined,
      });
      if (res.ok) {
        const models = Array.isArray(res.models) ? res.models : [];
        setDiscoveredModels(models);
        if (!aiDraft.model.trim() && models.length > 0) {
          onChangeAiDraft({ enabled: true, model: models[0] });
        } else {
          onChangeAiDraft({ enabled: true });
        }
        setTestResult({
          status: "ok",
          latencyMs: res.latency_ms,
          detail: res.detail || "AI endpoint verified.",
          error: null,
        });
      } else {
        setTestResult({
          status: "error",
          latencyMs: res.latency_ms,
          detail: res.detail,
          error: res.error || res.detail || "AI connection test failed.",
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setTestResult({ status: "error", error: msg, detail: msg });
    } finally {
      setTesting(false);
    }
  }

  return (
    <div className="space-y-4">
      <fieldset className="space-y-3.5 rounded-lg border border-border bg-card p-4">
        <legend className="flex items-center gap-1.5 px-1 text-xs font-semibold text-bright">
          <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
          <span>LLM &amp; Copilot Provider</span>
        </legend>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="onboarding-ai-provider" className="block text-xs font-semibold text-bright">
              AI Provider
            </label>
            <select
              id="onboarding-ai-provider"
              name="aiProvider"
              value={aiDraft.provider}
              onChange={(e) => {
                setDiscoveredModels([]);
                setTestResult({ status: "untested" });
                onChangeAiDraft({ enabled: true, provider: e.target.value });
              }}
              className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
            >
              {AI_PROVIDERS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label htmlFor="onboarding-ai-model" className="block text-xs font-semibold text-bright">
              Default Model
            </label>
            <Input
              id="onboarding-ai-model"
              name="aiModel"
              type="text"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={aiDraft.model}
              onChange={(e) => onChangeAiDraft({ enabled: true, model: e.target.value })}
              placeholder={DEFAULT_MODEL_PLACEHOLDERS[aiDraft.provider] ?? "Select or enter model"}
              className="font-mono text-xs"
            />
          </div>
        </div>

        {discoveredModels.length > 0 && (
          <div className="space-y-1.5">
            <span className="block text-[0.6875rem] font-medium text-muted-foreground">
              Discovered Models (click to select):
            </span>
            <div className="flex flex-wrap gap-1.5">
              {discoveredModels.slice(0, 12).map((modelName) => (
                <Button
                  key={modelName}
                  type="button"
                  size="xs"
                  variant={aiDraft.model === modelName ? "default" : "outline"}
                  onClick={() => onChangeAiDraft({ enabled: true, model: modelName })}
                  className="font-mono text-[0.65625rem]"
                >
                  {modelName}
                </Button>
              ))}
            </div>
          </div>
        )}

        {!isCopilot ? (
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="onboarding-ai-base-url" className="block text-xs font-semibold text-bright">
                  {isOllama
                    ? "Local LLM Base URL"
                    : isDirectLine
                      ? "Direct Line Base URL (Optional)"
                      : "Custom Base URL (Optional)"}
                </label>
                <Input
                  id="onboarding-ai-base-url"
                  name="aiBaseUrl"
                  type="url"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={aiDraft.baseUrl}
                  onChange={(e) => {
                    onChangeAiDraft({ enabled: true, baseUrl: e.target.value });
                    if (baseUrlError) setBaseUrlError(null);
                  }}
                  onBlur={() => setBaseUrlError(validateBaseUrl(aiDraft.baseUrl))}
                  aria-invalid={baseUrlError ? "true" : "false"}
                  aria-describedby={baseUrlError ? "onboarding-ai-base-url-err" : undefined}
                  placeholder={DEFAULT_BASE_URL_PLACEHOLDERS[aiDraft.provider] ?? "Enter base URL"}
                  className={cn("font-mono text-xs", baseUrlError && "border-destructive")}
                />
                {baseUrlError && (
                  <p
                    id="onboarding-ai-base-url-err"
                    className="flex items-center gap-1 text-[0.6875rem] text-destructive-bright"
                  >
                    <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{baseUrlError}</span>
                  </p>
                )}
              </div>

              {aiDraft.provider === "openai" && (
                <div className="space-y-1">
                  <label htmlFor="onboarding-ai-reasoning" className="block text-xs font-semibold text-bright">
                    Reasoning Effort (Optional)
                  </label>
                  <select
                    id="onboarding-ai-reasoning"
                    name="aiReasoningEffort"
                    value={aiDraft.reasoningEffort}
                    onChange={(e) =>
                      onChangeAiDraft({ enabled: true, reasoningEffort: e.target.value })
                    }
                    className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
                  >
                    <option value="">Default</option>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                  </select>
                </div>
              )}
            </div>

            <div className="space-y-1">
              <label htmlFor="onboarding-ai-api-key" className="block text-xs font-semibold text-bright">
                {isOllama
                  ? "Local LLM API Key (Optional)"
                  : isDirectLine
                    ? "Direct Line Secret"
                    : "API Key"}
              </label>
              <div className="flex items-center gap-1.5">
                <Input
                  id="onboarding-ai-api-key"
                  name="aiApiKey"
                  type={showApiKey ? "text" : "password"}
                  autoComplete="new-password"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={aiDraft.apiKey}
                  onChange={(e) => onChangeAiDraft({ enabled: true, apiKey: e.target.value })}
                  placeholder={
                    isOllama
                      ? "Optional bearer token (leave blank for keyless Ollama / LM Studio)"
                      : isDirectLine
                        ? "Paste Direct Line secret from Copilot Studio -> Settings -> Security -> Web channel security"
                        : "Paste provider API key (encrypted in local vault)"
                  }
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-pressed={showApiKey}
                  aria-label={showApiKey ? "Hide AI API key" : "Show AI API key"}
                  onClick={() => setShowApiKey((v) => !v)}
                >
                  {showApiKey ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="onboarding-copilot-auth" className="block text-xs font-semibold text-bright">
                  Microsoft Auth Mode
                </label>
                <select
                  id="onboarding-copilot-auth"
                  name="copilotAuthMode"
                  value={aiDraft.copilotAuthMode}
                  onChange={(e) =>
                    onChangeAiDraft({ enabled: true, copilotAuthMode: e.target.value })
                  }
                  className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
                >
                  <option value="entra_device_code">Entra Device Code</option>
                  <option value="entra_interactive">Entra Interactive</option>
                  <option value="entra_client_credentials">Entra Client Credentials</option>
                  <option value="token">Direct Bearer Token</option>
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="onboarding-copilot-tenant" className="block text-xs font-semibold text-bright">
                  Entra Tenant ID
                </label>
                <Input
                  id="onboarding-copilot-tenant"
                  name="copilotTenantId"
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={aiDraft.copilotTenantId}
                  onChange={(e) =>
                    onChangeAiDraft({ enabled: true, copilotTenantId: e.target.value })
                  }
                  placeholder="Tenant GUID or domain"
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="onboarding-copilot-client" className="block text-xs font-semibold text-bright">
                  Entra Client ID
                </label>
                <Input
                  id="onboarding-copilot-client"
                  name="copilotClientId"
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={aiDraft.copilotClientId}
                  onChange={(e) =>
                    onChangeAiDraft({ enabled: true, copilotClientId: e.target.value })
                  }
                  placeholder="App Registration Client ID"
                  className="font-mono text-xs"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="onboarding-copilot-secret" className="block text-xs font-semibold text-bright">
                  Entra Client Secret (Optional)
                </label>
                <div className="flex items-center gap-1.5">
                  <Input
                    id="onboarding-copilot-secret"
                    name="copilotClientSecret"
                    type={showCopilotSecret ? "text" : "password"}
                    autoComplete="new-password"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={aiDraft.copilotClientSecret}
                    onChange={(e) =>
                      onChangeAiDraft({ enabled: true, copilotClientSecret: e.target.value })
                    }
                    className="font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    aria-pressed={showCopilotSecret}
                    aria-label={showCopilotSecret ? "Hide Copilot client secret" : "Show Copilot client secret"}
                    onClick={() => setShowCopilotSecret((v) => !v)}
                  >
                    {showCopilotSecret ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </Button>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2.5 pt-1">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={testing}
            onClick={() => void handleTestAiConnection()}
            data-testid="test-onboarding-ai-btn"
          >
            {testing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <PlugZap className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
            )}
            <span>{testing ? "Testing AI Connection..." : "Test AI Connection"}</span>
          </Button>

          {testResult.status === "ok" && (
            <Badge variant="ok" className="text-[0.625rem]">
              {typeof testResult.latencyMs === "number"
                ? `Connected · ${testResult.latencyMs}ms`
                : "Connected"}
            </Badge>
          )}
          {testResult.status === "error" && (
            <Badge variant="destructive" className="text-[0.625rem]">
              Failed
            </Badge>
          )}
        </div>

        {testResult.status !== "untested" && (
          <div
            role={testResult.status === "error" ? "alert" : "status"}
            className={cn(
              "flex items-start gap-2 rounded-md border px-3 py-2 text-xs",
              testResult.status === "ok"
                ? "border-ok/40 bg-ok-bg/40 text-ok-bright"
                : "border-destructive/50 bg-destructive-bg/40 text-destructive-bright",
            )}
          >
            {testResult.status === "ok" ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            )}
            <span>
              {testResult.status === "ok"
                ? testResult.detail
                : testResult.error || testResult.detail}
            </span>
          </div>
        )}
      </fieldset>
    </div>
  );
}
