import type {
  AiModelsCatalog,
  SwarmDraftPlan,
  SwarmWorkerAssignment,
} from "../../types";

export function buildInitialSwarmDraft(
  objective: string,
  enabledIntegrations: string[],
  catalog: AiModelsCatalog | null,
): SwarmDraftPlan {
  const providers = catalog?.providers ?? [];
  const firstOf = (prov: string, fallbackProv: string, fallbackModel: string) => {
    const found = providers.find((p) => p.provider === prov && p.models.length > 0);
    if (found) return { provider: found.provider, model_id: found.models[0] };
    const anyProv = providers.find((p) => p.models.length > 0);
    if (anyProv) return { provider: anyProv.provider, model_id: anyProv.models[0] };
    return { provider: fallbackProv, model_id: fallbackModel };
  };
  const siem = firstOf("openai", "openai", "gpt-4o");
  const edr = firstOf("anthropic", "anthropic", "claude-sonnet-4");
  const osint = firstOf("gemini", "gemini", "gemini-2.5-pro");
  const skeptic = firstOf("openai", "openai", "o3-mini");

  const workers: SwarmWorkerAssignment[] = [
    {
      role: "siem_hunter",
      name: "@siem-hunter",
      provider: siem.provider,
      model_id: siem.model_id,
      enabled: true,
      task_summary: "Run adaptive_search SPL pivots across SIEM logs",
    },
    {
      role: "edr_forensics",
      name: "@edr-forensics",
      provider: edr.provider,
      model_id: edr.model_id,
      enabled: true,
      task_summary: "Inspect EDR process lineage and host telemetry",
    },
    {
      role: "ti_osint",
      name: "@ti-osint",
      provider: osint.provider,
      model_id: osint.model_id,
      enabled: true,
      task_summary: "Correlate IOCs across passive OSINT feeds",
    },
    {
      role: "skeptic_verifier",
      name: "@skeptic-verifier",
      provider: skeptic.provider,
      model_id: skeptic.model_id,
      enabled: true,
      task_summary: "Challenge findings with counter-hypotheses (read-only)",
    },
  ];

  return {
    objective,
    coordinator_provider: siem.provider,
    coordinator_model: siem.model_id,
    enabled_integrations: enabledIntegrations,
    workers,
    ready_to_launch: true,
  };
}
