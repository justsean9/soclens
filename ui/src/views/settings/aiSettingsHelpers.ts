import type {
  AiModelsCatalog,
  AiProviderModelsInfo,
  OnboardingConnectionTestResult,
  SanitizedSettingItem,
} from "../../types";

export const PROVIDER_PRIMARY_SECRET_KEY: Record<string, string> = {
  ollama: "ollama_api_key",
  openai: "openai_api_key",
  anthropic: "anthropic_api_key",
  gemini: "gemini_api_key",
  copilot_directline: "ms_copilot_directline_secret",
};

export const PROVIDER_URL_KEY: Record<string, string> = {
  ollama: "ollama_base_url",
  openai: "openai_base_url",
  anthropic: "anthropic_base_url",
  gemini: "gemini_base_url",
  copilot_directline: "ms_copilot_directline_url",
};

export function extractDetectedDialect(
  res: Pick<OnboardingConnectionTestResult, "detail">,
  explicitUrl: string,
): "ollama" | "openai_compat" | null {
  const d = (res.detail || "").toLowerCase();
  if (d.includes("openai_compat")) return "openai_compat";
  if (d.includes("ollama")) return "ollama";
  const u = explicitUrl.trim().toLowerCase();
  if (u.endsWith("/v1") || u.endsWith("/models") || u.endsWith("/chat/completions")) {
    return "openai_compat";
  }
  return null;
}

export function hasUnsavedProviderDraft(
  providerId: string,
  byKey: Map<string, SanitizedSettingItem>,
  draft: Record<string, string>,
  clearKeys: string[],
): boolean {
  const urlKey = PROVIDER_URL_KEY[providerId];
  const secKey = PROVIDER_PRIMARY_SECRET_KEY[providerId];
  if (urlKey) {
    const spec = byKey.get(urlKey);
    const savedVal = (spec?.value ?? "").trim();
    const draftVal = (draft[urlKey] ?? "").trim();
    if (clearKeys.includes(urlKey) || draftVal !== savedVal) {
      return true;
    }
  }
  if (secKey) {
    const draftSec = (draft[secKey] ?? "").trim();
    if (clearKeys.includes(secKey) || (draftSec !== "" && draftSec !== "********")) {
      return true;
    }
  }
  if (providerId === "openai") {
    const gen = (draft.rf_llm_api_key ?? "").trim();
    if (clearKeys.includes("rf_llm_api_key") || (gen !== "" && gen !== "********")) {
      return true;
    }
  }
  return false;
}

export function mergeProbedEntryIntoCatalog(
  base: AiModelsCatalog | null,
  entry: AiProviderModelsInfo,
): AiModelsCatalog {
  const prevProviders = base?.providers ?? [];
  const nextProviders = prevProviders.some((p) => p.provider === entry.provider)
    ? prevProviders.map((p) => (p.provider === entry.provider ? entry : p))
    : [...prevProviders, entry];
  return {
    default_provider: base?.default_provider ?? entry.provider,
    default_model: base?.default_model ?? "",
    provider_defaults: base?.provider_defaults ?? {},
    embedding_models: base?.embedding_models,
    providers: nextProviders,
  };
}

export function partitionDraftModels(models: string[]): {
  chatModels: string[];
  embeddingModels: string[];
} {
  const chatModels: string[] = [];
  const embeddingModels: string[] = [];
  for (const m of models) {
    const clean = m.trim();
    if (!clean) continue;
    if (clean.toLowerCase().includes("embed")) {
      if (!embeddingModels.includes(clean)) embeddingModels.push(clean);
    } else if (!chatModels.includes(clean)) {
      chatModels.push(clean);
    }
  }
  return { chatModels, embeddingModels };
}
