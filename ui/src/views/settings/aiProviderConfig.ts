export interface AiProviderAccordionConfig {
  id: string;
  label: string;
  desc: string;
  keys: string[];
  isCopilot?: boolean;
}

export const AI_PROVIDERS = [
  { value: "ollama", label: "Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)" },
  { value: "openai", label: "OpenAI (Cloud / Enterprise Gateway)" },
  { value: "anthropic", label: "Anthropic Claude" },
  { value: "gemini", label: "Google Gemini" },
  { value: "m365_copilot", label: "Microsoft 365 Copilot (Graph Chat)" },
  { value: "copilot_studio", label: "Copilot Studio Direct (D2E)" },
  { value: "copilot_directline", label: "Copilot Studio (Direct Line v3)" },
  { value: "security_copilot", label: "Microsoft Security Copilot" },
];

export function normalizeUiAiProviderId(providerId: string): string {
  const low = (providerId || "").trim().toLowerCase();
  if (low === "local" || low === "local_llm") return "ollama";
  return low;
}

export function getAiProviderLabel(providerId: string): string {
  const norm = normalizeUiAiProviderId(providerId);
  return AI_PROVIDERS.find((p) => p.value === norm)?.label ?? providerId;
}

export function getAiProviderShortLabel(providerId: string): string {
  const norm = normalizeUiAiProviderId(providerId);
  switch (norm) {
    case "ollama":
      return "Local LLM";
    case "openai":
      return "OpenAI";
    case "anthropic":
      return "Anthropic";
    case "gemini":
      return "Gemini";
    case "m365_copilot":
      return "M365 Copilot";
    case "copilot_studio":
      return "Copilot Studio";
    case "copilot_directline":
      return "Direct Line";
    case "security_copilot":
      return "Security Copilot";
    default:
      return providerId || "Auto";
  }
}

export const PROVIDER_ACCORDIONS: AiProviderAccordionConfig[] = [
  {
    id: "ollama",
    label: "Local / Self-Hosted LLM (Ollama, LM Studio, vLLM)",
    desc: "Auto-detects Ollama (/api/tags) and OpenAI-compatible (/v1/models) local or LAN servers (LM Studio, vLLM, llama.cpp, LocalAI).",
    keys: ["ollama_base_url", "ollama_api_key", "rf_llm_base_url"],
  },
  {
    id: "openai",
    label: "OpenAI (Cloud / Enterprise Gateway)",
    desc: "Cloud OpenAI or enterprise HTTPS gateway API key and optional base URL.",
    keys: ["openai_api_key", "openai_base_url", "rf_llm_api_key"],
  },
  {
    id: "anthropic",
    label: "Anthropic Claude",
    desc: "Native Anthropic Messages API key and optional HTTPS gateway URL.",
    keys: ["anthropic_api_key", "anthropic_base_url"],
  },
  {
    id: "gemini",
    label: "Google Gemini",
    desc: "Google AI Studio / Gemini Developer API key and optional HTTPS endpoint.",
    keys: ["gemini_api_key", "gemini_base_url"],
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
    desc: "Copilot Studio Direct Line secret (Web channel security) or Token Endpoint with optional Entra ID SSO.",
    isCopilot: true,
    keys: [
      "ms_copilot_directline_secret",
      "ms_copilot_directline_url",
      "ms_copilot_token_endpoint",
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
