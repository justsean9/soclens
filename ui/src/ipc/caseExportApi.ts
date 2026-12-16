import { ipcInvoke, isLiveTauriRuntime } from "./client";

export type CaseExportFormat = "markdown" | "ocsf_json" | "stix2_json";

export interface CaseExportOutput {
  filename: string;
  mime_type: string;
  content: string;
  redaction_count: number;
}

const hasTauri = isLiveTauriRuntime;

export const caseExportApi = {
  exportBundle: async (args: {
    scopeType: "queue" | "channel";
    scopeId: string;
    format: CaseExportFormat;
    fallbackTitle?: string;
    fallbackSummary?: string;
  }): Promise<CaseExportOutput> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const ext =
        args.format === "markdown"
          ? "md"
          : args.format === "ocsf_json"
            ? "ocsf.json"
            : "stix2.json";
      const safeId = args.scopeId.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 40) || "case";
      const title = args.fallbackTitle || `SOCLens ${args.scopeType} ${args.scopeId}`;
      const summary = args.fallbackSummary || "Redacted investigation summary (dev preview).";
      const content =
        args.format === "markdown"
          ? `# SOCLens Investigation Brief: ${title}\n\n- **Scope:** \`${args.scopeType}\` (\`${args.scopeId}\`)\n\n## Executive Summary\n\n${summary}\n`
          : args.format === "ocsf_json"
            ? JSON.stringify(
                {
                  class_uid: 2001,
                  metadata: { version: "1.3.0", product: { name: "SOCLens" } },
                  finding_info: { uid: args.scopeId, title, desc: summary },
                },
                null,
                2,
              )
            : JSON.stringify(
                {
                  type: "bundle",
                  id: `bundle--preview-${safeId}`,
                  objects: [
                    {
                      type: "incident",
                      spec_version: "2.1",
                      id: `incident--preview-${safeId}`,
                      name: title,
                      description: summary,
                    },
                  ],
                },
                null,
                2,
              );
      return {
        filename: `soclens-${safeId}.${ext}`,
        mime_type: args.format === "markdown" ? "text/markdown" : "application/json",
        content,
        redaction_count: 0,
      };
    }
    if (!hasTauri()) {
      throw new Error("SOCLens desktop runtime is required.");
    }
    return ipcInvoke<CaseExportOutput>("export_investigation_bundle", {
      scopeType: args.scopeType,
      scopeId: args.scopeId,
      format: args.format,
    });
  },
};
