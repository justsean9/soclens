import { ipcInvoke } from "./client";

export type SigmaDialect = "spl" | "kql" | "logql" | "s1ql";

export type SigmaValidationTargetKind = "splunk" | "loki";

export const ALL_SIGMA_DIALECTS: readonly SigmaDialect[] = [
  "spl",
  "kql",
  "logql",
  "s1ql",
] as const;

export interface SigmaTranspileRequest {
  yaml: string;
  targets: SigmaDialect[];
  pipeline?: string | null;
}

export interface SigmaDialectResult {
  target: SigmaDialect;
  query: string | null;
  warnings: string[];
  error: string | null;
}

export interface SigmaTranspileResponse {
  rule_title: string | null;
  rule_id: string | null;
  results: SigmaDialectResult[];
}

export interface SigmaValidateLiveRequest {
  target: SigmaValidationTargetKind;
  query: string;
  earliest?: string | null;
  latest?: string | null;
}

export interface SigmaValidateLiveResponse {
  target: SigmaValidationTargetKind;
  valid: boolean;
  syntax_ok: boolean;
  execution_ms: number;
  match_count: number | null;
  sample_events: unknown[];
  diagnostics: string[];
  error: string | null;
}

export interface SigmaValidationTargetStatus {
  target: SigmaValidationTargetKind;
  label: string;
  endpoint: string;
  configured: boolean;
  healthy: boolean;
  message: string | null;
}

export const sigmaStudioApi = {
  transpile: (args: SigmaTranspileRequest) =>
    ipcInvoke<SigmaTranspileResponse>("sigma_transpile", {
      yaml: args.yaml,
      targets: args.targets,
      pipeline: args.pipeline ?? null,
    }),

  validateLive: (args: SigmaValidateLiveRequest) =>
    ipcInvoke<SigmaValidateLiveResponse>("sigma_validate_live", {
      target: args.target,
      query: args.query,
      earliest: args.earliest ?? null,
      latest: args.latest ?? null,
    }),

  validationTargets: () =>
    ipcInvoke<SigmaValidationTargetStatus[]>("sigma_validation_targets", {}),
};
