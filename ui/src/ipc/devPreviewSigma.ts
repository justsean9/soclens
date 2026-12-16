import type {
  SigmaDialect,
  SigmaTranspileResponse,
  SigmaValidateLiveResponse,
  SigmaValidationTargetStatus,
} from "./sigmaStudioApi";

type PreviewHandler = (args: Record<string, unknown>) => unknown;

export function buildSigmaStudioDevPreviewHandlers(): Record<string, PreviewHandler> {
  return {
    sigma_transpile: (a): SigmaTranspileResponse => {
      const targets: SigmaDialect[] = Array.isArray(a.targets)
        ? (a.targets as SigmaDialect[])
        : ["spl", "kql", "logql", "s1ql"];
      const yaml = String(a.yaml ?? "");
      const titleMatch = yaml.match(/^title:\s*(.+)$/m);
      const idMatch = yaml.match(/^id:\s*(.+)$/m);
      return {
        rule_title: titleMatch ? titleMatch[1].trim() : "Preview Sigma Rule",
        rule_id: idMatch ? idMatch[1].trim() : null,
        results: targets.map((target) => ({
          target,
          query:
            target === "spl"
              ? 'index=endpoint (Image="*\powershell.exe" OR Image="*\pwsh.exe") CommandLine="*-enc*"'
              : target === "kql"
                ? 'DeviceProcessEvents | where FileName endswith "powershell.exe" and ProcessCommandLine contains "-enc"'
                : target === "logql"
                  ? '{job="windows-sysmon"} |= "powershell.exe" |= "-enc"'
                  : 'SrcProcName endswith "powershell.exe" AND SrcProcCmdLine contains "-enc"',
          warnings:
            target === "logql"
              ? ["Preview fallback: mapped Windows process_creation to syslog stream"]
              : [],
          error: null,
        })),
      };
    },
    sigma_validation_targets: (): SigmaValidationTargetStatus[] => [
      {
        target: "splunk",
        label: "Splunk (splunk-dev-splunk-1)",
        endpoint: "splunk-dev-splunk-1:8089",
        configured: true,
        healthy: true,
        message: "Preview mock healthy",
      },
      {
        target: "loki",
        label: "Grafana Loki",
        endpoint: "loki.example.invalid:3100",
        configured: true,
        healthy: true,
        message: "Preview mock healthy",
      },
    ],
    sigma_validate_live: (a): SigmaValidateLiveResponse => ({
      target: a.target === "loki" ? "loki" : "splunk",
      valid: true,
      syntax_ok: true,
      execution_ms: 42,
      match_count: 1,
      sample_events: [
        {
          host: "WS-FIN-042.example.com",
          user: "j.doe",
          query_preview: String(a.query ?? ""),
        },
      ],
      diagnostics: ["Read-only validation completed in preview mode."],
      error: null,
    }),
  };
}
