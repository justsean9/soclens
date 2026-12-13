import { useEffect, useMemo, useState } from "react";
import type { TenantKnowledgeSummary } from "../components/chat/KnowledgeContextPopover";
import { paneKey } from "../components/chat/tileLayout";
import { useAvailableTools } from "./useAvailableTools";
import { formatIpcError, soclensApi } from "../ipc/client";
import type {
  AiModelsCatalog,
  ChatToolConfig,
  DiscoveredTenant,
  SocLearningEntry,
  ToolDefinition,
} from "../types";

export interface UseFreeChatModelsAndKnowledgeOptions {
  availableToolsProp?: ToolDefinition[];
  llmProvider?: string;
  llmBaseUrl?: string;
  provider: string;
  setProvider: (p: string) => void;
  activeThreadId?: string;
  activeChannelKey: string;
  discoveredTenants: DiscoveredTenant[];
  pendingKnowledgeCount: number;
  syncRevision: number;
  toolConfigRevision: number;
}

export function useFreeChatModelsAndKnowledge({
  availableToolsProp,
  llmProvider,
  llmBaseUrl,
  provider,
  setProvider,
  activeThreadId,
  activeChannelKey,
  discoveredTenants,
  pendingKnowledgeCount,
  syncRevision,
  toolConfigRevision,
}: UseFreeChatModelsAndKnowledgeOptions) {
  const fetchedTools = useAvailableTools(
    false,
    undefined,
    undefined,
    availableToolsProp !== undefined,
  );
  const effectiveTools = availableToolsProp ?? fetchedTools;

  const [modelsCatalog, setModelsCatalog] = useState<AiModelsCatalog | null>(null);
  const [probingModels, setProbingModels] = useState(false);
  const [modelProbeError, setModelProbeError] = useState("");
  const [knowledgeEntries, setKnowledgeEntries] = useState<SocLearningEntry[]>([]);
  const [knowledgeRefreshNonce, setKnowledgeRefreshNonce] = useState(0);
  const [toolConfigsByKey, setToolConfigsByKey] = useState<Record<string, ChatToolConfig>>({});
  const [localToolConfigRevision, setLocalToolConfigRevision] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setModelProbeError("");
    void soclensApi
      .listAiModels(undefined, llmBaseUrl || undefined, false)
      .then((cat) => {
        if (cancelled || !cat) return;
        setModelsCatalog(cat);
        if (!llmProvider && cat.default_provider) {
          setProvider(cat.default_provider);
        }
      })
      .catch((err) => {
        if (!cancelled) setModelProbeError(formatIpcError(err));
      });
    return () => {
      cancelled = true;
    };
  }, [llmProvider, llmBaseUrl, setProvider]);

  useEffect(() => {
    let cancelled = false;
    void soclensApi
      .listKnowledge(undefined, undefined)
      .then((list) => {
        if (!cancelled && Array.isArray(list)) {
          setKnowledgeEntries(list);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [pendingKnowledgeCount, syncRevision, knowledgeRefreshNonce]);

  useEffect(() => {
    if (!activeThreadId) return;
    let cancelled = false;
    void soclensApi
      .getChatToolConfig("channel", activeThreadId, "default")
      .then((cfg) => {
        if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") {
          setToolConfigsByKey((prev) => ({
            ...prev,
            [activeChannelKey || paneKey("channel", activeThreadId, "default")]: cfg,
          }));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [activeThreadId, activeChannelKey, toolConfigRevision]);

  async function handleRefreshModels() {
    setProbingModels(true);
    setModelProbeError("");
    try {
      const cat = await soclensApi.listAiModels(
        provider || undefined,
        llmBaseUrl || undefined,
        true,
      );
      if (cat && typeof cat === "object") {
        setModelsCatalog(cat);
        const info = cat.providers?.find(
          (p) => p.provider.toLowerCase() === provider.toLowerCase(),
        );
        if (info && !info.ok && info.error) {
          setModelProbeError(info.error);
        }
      }
    } catch (err) {
      setModelProbeError(formatIpcError(err));
    } finally {
      setProbingModels(false);
    }
  }

  const { activeKnowledgeCount, tenantSummaries, mappedPct } = useMemo(() => {
    let approved = 0;
    let mapped = 0;
    const byTenant = new Map<string, number>();
    for (const dt of discoveredTenants) {
      const tid = (dt.tenant_id || "").trim();
      if (tid && tid.toLowerCase() !== "global" && !byTenant.has(tid)) {
        byTenant.set(tid, 0);
      }
    }
    for (const entry of knowledgeEntries) {
      if (entry.status === "approved") approved += 1;
      const tid = (entry.tenant_id || "").trim();
      if (tid && tid.toLowerCase() !== "global") {
        mapped += 1;
        byTenant.set(tid, (byTenant.get(tid) ?? 0) + 1);
      } else if (entry.tenant_scope === "global") {
        mapped += 1;
      }
    }
    const summaries: TenantKnowledgeSummary[] = Array.from(byTenant.entries())
      .map(([tenantId, count]) => ({ tenantId, count }))
      .sort((a, b) => b.count - a.count || a.tenantId.localeCompare(b.tenantId));
    const pct = knowledgeEntries.length > 0 ? Math.round((mapped / knowledgeEntries.length) * 100) : 100;
    return {
      activeKnowledgeCount: approved,
      tenantSummaries: summaries,
      mappedPct: pct,
    };
  }, [knowledgeEntries, discoveredTenants]);

  return {
    effectiveTools,
    modelsCatalog,
    probingModels,
    modelProbeError,
    handleRefreshModels,
    activeKnowledgeCount,
    tenantSummaries,
    mappedPct,
    setKnowledgeRefreshNonce,
    toolConfigsByKey,
    setToolConfigsByKey,
    localToolConfigRevision,
    setLocalToolConfigRevision,
  };
}
