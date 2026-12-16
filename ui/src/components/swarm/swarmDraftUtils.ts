import type {
  AccessibleSwarmModel,
  AccessibleSwarmModelsReport,
  SwarmDraftPlan,
  SwarmRole,
  SwarmWorkerAssignment,
} from "../../types";

const DEFAULT_ROLE_LABELS: Record<SwarmRole, { name: string; task_summary: string }> = {
  coordinator: { name: "@coordinator", task_summary: "Orchestrate Swarm investigation" },
  siem_hunter: { name: "@siem-hunter", task_summary: "Run adaptive_search SPL pivots across SIEM logs" },
  edr_forensics: { name: "@edr-forensics", task_summary: "Inspect EDR process lineage and host telemetry" },
  ti_osint: { name: "@ti-osint", task_summary: "Correlate IOCs across passive OSINT feeds" },
  cloud_saas: { name: "@cloud-saas", task_summary: "Investigate identity, cloud, and SaaS logs" },
  sigma_engineer: { name: "@sigma-engineer", task_summary: "Author and validate Sigma/SPL/S1QL rules" },
  skeptic_verifier: {
    name: "@skeptic-verifier",
    task_summary: "Challenge findings with counter-hypotheses (read-only)",
  },
};

export function pickAccessibleModel(
  role: SwarmRole,
  accessible: AccessibleSwarmModelsReport | null,
): AccessibleSwarmModel | null {
  const models = accessible?.models ?? [];
  if (models.length === 0) return null;

  const needsTools = role !== "coordinator" && role !== "skeptic_verifier";
  if (needsTools) {
    const toolCapable = models.find((m) => m.supports_tools);
    if (toolCapable) return toolCapable;
  }
  if (accessible?.default_provider && accessible?.default_model) {
    const def = models.find(
      (m) =>
        m.provider === accessible.default_provider &&
        m.model_id === accessible.default_model,
    );
    if (def) return def;
  }
  return models[0] ?? null;
}

export function getDraftWorkers(draft: SwarmDraftPlan): SwarmWorkerAssignment[] {
  if (Array.isArray(draft.recommended_workers) && draft.recommended_workers.length > 0) {
    return draft.recommended_workers;
  }
  if (Array.isArray(draft.workers) && draft.workers.length > 0) {
    return draft.workers;
  }
  return [];
}

export function normalizeDraftWorkers(workers: SwarmWorkerAssignment[]): SwarmWorkerAssignment[] {
  return workers.map((w) => {
    const meta = DEFAULT_ROLE_LABELS[w.role] ?? {
      name: `@${w.role}`,
      task_summary: "Specialist Swarm worker",
    };
    return {
      ...w,
      name: w.name || meta.name,
      task_summary: w.task_summary || w.instruction || meta.task_summary,
      provider: w.provider ?? "",
      model_id: w.model_id ?? "",
    };
  });
}

export function buildInitialSwarmDraft(
  objective: string,
  enabledIntegrations: string[],
  accessible: AccessibleSwarmModelsReport | null,
): SwarmDraftPlan {
  const coord = pickAccessibleModel("coordinator", accessible);
  const roles: SwarmRole[] = ["siem_hunter", "edr_forensics", "ti_osint", "skeptic_verifier"];
  const workers: SwarmWorkerAssignment[] = roles.map((role) => {
    const picked = pickAccessibleModel(role, accessible);
    const meta = DEFAULT_ROLE_LABELS[role];
    return {
      role,
      name: meta.name,
      provider: picked?.provider ?? "",
      model_id: picked?.model_id ?? "",
      enabled: true,
      task_summary: meta.task_summary,
    };
  });

  return {
    objective,
    coordinator_provider: coord?.provider ?? "",
    coordinator_model: coord?.model_id ?? "",
    enabled_integrations: enabledIntegrations,
    recommended_workers: workers,
    ready_to_launch: Boolean(accessible && accessible.models.length > 0),
  };
}

export function reconcileDraftWithAccessibleModels(
  draft: SwarmDraftPlan,
  accessible: AccessibleSwarmModelsReport | null,
): SwarmDraftPlan {
  const models = accessible?.models ?? [];
  const hasModel = (prov?: string, mid?: string) =>
    Boolean(
      prov &&
        mid &&
        models.some((m) => m.provider === prov && m.model_id === mid),
    );

  const coordValid = hasModel(draft.coordinator_provider, draft.coordinator_model);
  const fallbackCoord = pickAccessibleModel("coordinator", accessible);

  const rawWorkers = normalizeDraftWorkers(getDraftWorkers(draft));
  const nextWorkers = rawWorkers.map((w) => {
    if (hasModel(w.provider, w.model_id)) {
      return w;
    }
    const picked = pickAccessibleModel(w.role, accessible);
    return {
      ...w,
      provider: picked?.provider ?? "",
      model_id: picked?.model_id ?? "",
    };
  });

  const { workers: _ignoredWorkers, ...rest } = draft;
  return {
    ...rest,
    coordinator_provider: coordValid ? draft.coordinator_provider : fallbackCoord?.provider ?? "",
    coordinator_model: coordValid ? draft.coordinator_model : fallbackCoord?.model_id ?? "",
    recommended_workers: nextWorkers,
  };
}
