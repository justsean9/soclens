import { useEffect, useMemo, useState } from "react";
import { soclensApi } from "../ipc/client";
import {
  FALLBACK_TOOL_CATALOG,
  filterToolsByEnabledIntegrations,
} from "../lib/toolCatalog";
import type { ToolDefinition } from "../types";

export function useAvailableTools(
  includePolicyDisabled: boolean,
  enabledIntegrations?: readonly string[],
  disabledTools?: readonly string[],
  skip = false,
): ToolDefinition[] {
  const enabledKey = (enabledIntegrations ?? []).join(",");
  const disabledKey = (disabledTools ?? []).join(",");

  const fallbackTools = useMemo(() => {
    const byInteg = enabledIntegrations
      ? filterToolsByEnabledIntegrations(FALLBACK_TOOL_CATALOG, enabledIntegrations)
      : FALLBACK_TOOL_CATALOG;
    if (includePolicyDisabled || !disabledTools || disabledTools.length === 0) {
      return byInteg;
    }
    const disabledSet = new Set(disabledTools.map((t) => t.toLowerCase()));
    return byInteg.filter((t) => !disabledSet.has(t.name.toLowerCase()));
  }, [includePolicyDisabled, enabledKey, disabledKey]);

  const [tools, setTools] = useState<ToolDefinition[]>(fallbackTools);

  useEffect(() => {
    setTools(fallbackTools);
  }, [fallbackTools]);

  useEffect(() => {
    if (skip) return;
    let cancelled = false;
    const req = includePolicyDisabled
      ? soclensApi.listAvailableTools(true)
      : soclensApi.listAvailableTools();
    void req
      .then((list) => {
        if (!cancelled && Array.isArray(list) && list.length > 0) {
          setTools(list);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [includePolicyDisabled, enabledKey, disabledKey, skip]);

  return tools;
}
