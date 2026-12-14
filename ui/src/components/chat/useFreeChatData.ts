import { useEffect, useMemo, useState } from "react";
import { soclensApi } from "../../ipc/client";
import type {
  AiModelsCatalog,
  Channel,
  ChatGroup,
  ChatMessage,
  ChatSendOptions,
  ChatToolConfig,
  ConnectorSettings,
  DiscoveredTenant,
  Persona,
  SocLearningEntry,
} from "../../types";
import { AUTO_SENTINEL } from "../../views/chat/HuntHeaderBar";
import { DEFAULT_CHAT_TOOL_CONFIG } from "./ChatToolPickerModal";
import type { TenantKnowledgeSummary } from "./KnowledgeContextPopover";
import { paneKey } from "./tileLayout";

export interface ToolPickerTarget {
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  title: string;
  config?: ChatToolConfig;
}

function formatMessagesMarkdown(title: string, msgs: ChatMessage[]): string {
  const header = `# ${title}\n\n`;
  const body = msgs
    .map((m) => {
      const who = m.role === "user" ? "Analyst" : m.author || "SOCLens AI";
      const ts = m.created_at ? ` (${m.created_at})` : "";
      return `## ${who}${ts}\n\n${m.content}\n`;
    })
    .join("\n---\n\n");
  return header + (body || "_No messages yet._\n");
}

function downloadMarkdown(filename: string, content: string) {
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

interface UseFreeChatDataParams {
  activeThread: Channel | undefined;
  activeChannelKey: string;
  settings: ConnectorSettings;
  provider: string;
  model: string;
  reasoningEffort: string;
  lookback: string;
  activePersona: Persona | null;
  pendingKnowledgeCount: number;
  syncRevision: number;
  toolConfigRevision: number;
  discoveredTenants: DiscoveredTenant[];
  setProvider: (p: string) => void;
  setLocalGroups: React.Dispatch<React.SetStateAction<ChatGroup[]>>;
  onNewThread: (groupId?: string | null) => Promise<Channel | void> | void;
  onDeleteThread?: (id: string) => Promise<void>;
  onClearThread?: (id: string) => Promise<void>;
  onDuplicateThread?: (id: string) => Promise<void>;
  onPinThread?: (id: string, pinned: boolean) => Promise<void>;
  onSendMessage: (prompt: string, opts?: ChatSendOptions) => Promise<void> | void;
  onSendScopedMessage?: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => Promise<void> | void;
  onBootstrapRefresh?: () => Promise<void> | void;
  replaceTileChat: (paneId: string, st: "channel" | "queue", sid: string, sub: string) => void;
}

export function useFreeChatData({
  activeThread,
  activeChannelKey,
  settings,
  provider,
  model,
  reasoningEffort,
  lookback,
  activePersona,
  pendingKnowledgeCount,
  syncRevision,
  toolConfigRevision,
  discoveredTenants,
  setProvider,
  setLocalGroups,
  onNewThread,
  onDeleteThread,
  onClearThread,
  onDuplicateThread,
  onPinThread,
  onSendMessage,
  onSendScopedMessage,
  onBootstrapRefresh,
  replaceTileChat,
}: UseFreeChatDataParams) {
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
      .listAiModels(undefined, settings.llm_base_url || undefined, false)
      .then((cat) => {
        if (cancelled || !cat) return;
        setModelsCatalog(cat);
        if (!settings.llm_provider && cat.default_provider) {
          setProvider(cat.default_provider);
        }
      })
      .catch((err) => {
        if (!cancelled) setModelProbeError(String(err));
      });

    return () => {
      cancelled = true;
    };
  }, [settings.llm_provider, settings.llm_base_url, setProvider]);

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
    if (!activeThread?.id) return;
    let cancelled = false;
    void soclensApi
      .getChatToolConfig("channel", activeThread.id, "default")
      .then((cfg) => {
        if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") {
          setToolConfigsByKey((prev) => ({
            ...prev,
            [paneKey("channel", activeThread.id, "default")]: cfg,
          }));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [activeThread?.id, toolConfigRevision]);

  const activeToolConfig =
    toolConfigsByKey[activeChannelKey] ?? activeThread?.tool_config ?? DEFAULT_CHAT_TOOL_CONFIG;

  async function handleRefreshModels() {
    setProbingModels(true);
    setModelProbeError("");
    try {
      const cat = await soclensApi.listAiModels(
        provider || undefined,
        settings.llm_base_url || undefined,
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
      setModelProbeError(String(err));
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

  function buildSendOptions(cfg: ChatToolConfig = activeToolConfig): ChatSendOptions {
    const resolvedModel = model === AUTO_SENTINEL || !model ? undefined : model;
    return {
      providerOverride: provider || undefined,
      modelOverride: resolvedModel,
      reasoningEffort:
        reasoningEffort === AUTO_SENTINEL || reasoningEffort === "auto"
          ? undefined
          : reasoningEffort,
      enableTools: cfg.tools_enabled,
      personaPrompt: activePersona?.system_prompt || undefined,
      toolConfig: cfg,
    };
  }

  function handleSendPrompt(rawPrompt: string) {
    const trimmed = rawPrompt.trim();
    if (!trimmed) return;
    const finalPrompt =
      lookback !== "-7d" && !trimmed.startsWith("/")
        ? `[Sweep Window: ${lookback}] ${trimmed}`
        : trimmed;
    const opts = buildSendOptions();
    if (onSendScopedMessage && activeThread?.id) {
      void onSendScopedMessage("channel", activeThread.id, "default", finalPrompt, opts);
    } else {
      void onSendMessage(finalPrompt, opts);
    }
  }

  async function handleCreateNewForSlot(paneId: string) {
    const created = await onNewThread();
    if (created && typeof created === "object" && "id" in created && created.id) {
      replaceTileChat(paneId, "channel", created.id, "default");
    }
  }

  async function handleToggleGroupCollapse(group: ChatGroup) {
    const nextCollapsed = !group.is_collapsed;
    setLocalGroups((prev) =>
      prev.map((g) => (g.id === group.id ? { ...g, is_collapsed: nextCollapsed } : g)),
    );
    try {
      await soclensApi.updateChatGroup(group.id, { isCollapsed: nextCollapsed });
      await onBootstrapRefresh?.();
    } catch {
      // keep optimistic toggle in mocked environments
    }
  }

  async function handleRenameChannel(channelId: string, name: string) {
    await soclensApi.renameChannel(channelId, name);
    await onBootstrapRefresh?.();
  }

  async function handleClearChannel(channelId: string) {
    if (onClearThread) {
      await onClearThread(channelId);
    } else {
      await soclensApi.clearChannelMessages(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handleDeleteChannel(channelId: string) {
    if (onDeleteThread) {
      await onDeleteThread(channelId);
    } else {
      await soclensApi.deleteChannel(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handleDuplicateChannel(channelId: string) {
    if (onDuplicateThread) {
      await onDuplicateThread(channelId);
    } else {
      await soclensApi.duplicateChannel(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handlePinChannel(channelId: string, pinned: boolean) {
    if (onPinThread) {
      await onPinThread(channelId, pinned);
    } else {
      await soclensApi.setChannelPinned(channelId, pinned);
      await onBootstrapRefresh?.();
    }
  }

  async function handleExportChannelMarkdown(ch: Channel) {
    try {
      const msgs = await soclensApi.getChatMessages("channel", ch.id, "default");
      const md = formatMessagesMarkdown(ch.name, Array.isArray(msgs) ? msgs : []);
      const safeName = (ch.slug || ch.name || "chat").replace(/[^a-z0-9-_]+/gi, "-").toLowerCase();
      downloadMarkdown(`${safeName}.md`, md);
    } catch {
      // ignore export error
    }
  }

  async function handleRenameGroup(gid: string, name: string) {
    await soclensApi.updateChatGroup(gid, { name });
    const list = await soclensApi.listChatGroups().catch(() => null);
    if (Array.isArray(list)) setLocalGroups(list);
    await onBootstrapRefresh?.();
  }

  async function handleDeleteGroup(gid: string) {
    await soclensApi.deleteChatGroup(gid);
    const list = await soclensApi.listChatGroups().catch(() => null);
    if (Array.isArray(list)) setLocalGroups(list);
    await onBootstrapRefresh?.();
  }

  return {
    modelsCatalog,
    probingModels,
    modelProbeError,
    setModelProbeError,
    activeToolConfig,
    setToolConfigsByKey,
    localToolConfigRevision,
    bumpToolConfigRevision: () => setLocalToolConfigRevision((v) => v + 1),
    bumpKnowledgeRefresh: () => setKnowledgeRefreshNonce((v) => v + 1),
    activeKnowledgeCount,
    tenantSummaries,
    mappedPct,
    handleRefreshModels,
    handleSendPrompt,
    handleCreateNewForSlot,
    handleToggleGroupCollapse,
    handleRenameChannel,
    handleClearChannel,
    handleDeleteChannel,
    handleDuplicateChannel,
    handlePinChannel,
    handleExportChannelMarkdown,
    handleRenameGroup,
    handleDeleteGroup,
  };
}
