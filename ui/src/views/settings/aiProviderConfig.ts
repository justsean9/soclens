export interface AiProviderAccordionConfig {
  id: string;
  label: string;
  desc: string;
  keys: string[];
  isCopilot?: boolean;
}

export const AI_PROVIDERS = [
  { value: "ollama", label: "Ollama (Local LLM)" },
  { value: "openai", label: "OpenAI / OpenAI-Compatible" },
  { value: "anthropic", label: "Anthropic Claude" },
  { value: "gemini", label: "Google Gemini" },
  { value: "m365_copilot", label: "Microsoft 365 Copilot (Graph Chat)" },
  { value: "copilot_studio", label: "Copilot Studio Direct (D2E)" },
  { value: "copilot_directline", label: "Copilot Studio (Direct Line v3)" },
  { value: "security_copilot", label: "Microsoft Security Copilot" },
];

export const PROVIDER_ACCORDIONS: AiProviderAccordionConfig[] = [
  {
    id: "ollama",
    label: "Ollama (Local LLM)",
    desc: "Local or LAN Ollama endpoint (supports HTTP and HTTPS, e.g. 127.0.0.1:11434) and TLS settings.",
    keys: ["rf_llm_base_url"],
  },
  {
    id: "openai",
    label: "OpenAI / OpenAI-Compatible",
    desc: "OpenAI or compatible gateway base URL and API key.",
    keys: ["rf_llm_base_url", "openai_api_key", "rf_llm_api_key"],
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
