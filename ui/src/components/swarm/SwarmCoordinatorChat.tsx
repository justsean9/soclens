import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Lock,
  Plus,
  RefreshCw,
  Send,
  Settings,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Textarea } from "../ui/textarea";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { SwarmDraftPlanCard } from "./SwarmDraftPlanCard";
import type {
  AccessibleSwarmModelsReport,
  SwarmDraftPlan,
  SwarmKickoffContext,
  SwarmPlanMessage,
  SwarmWorkerState,
} from "../../types";

const STARTER_PROMPTS = [
  "Research 1.1.1.1",
  "Hunt suspicious PowerShell beacons",
  "Correlate active SIEM & EDR alerts",
];

export interface SwarmCoordinatorChatProps {
  kickoffContext?: SwarmKickoffContext | null;
  boundTenantId?: string;
  killSwitchEngaged: boolean;
  canLaunch: boolean;
  isRunning: boolean;
  planningBusy: boolean;
  messages: SwarmPlanMessage[];
  workers: SwarmWorkerState[];
  draft: SwarmDraftPlan | null;
  planCollapsed: boolean;
  planLaunched: boolean;
  accessibleModels: AccessibleSwarmModelsReport | null;
  modelsLoading: boolean;
  enabledIntegrations: string[];
  onSendMessage: (text: string) => Promise<void>;
  onUpdateDraft: (next: SwarmDraftPlan) => void;
  onTogglePlanCollapsed: () => void;
  onDismissDraft: () => void;
  onResetConversation: () => void;
  onRefreshModels: () => void;
  onOpenSettings?: () => void;
  onApproveAndLaunch: () => void;
  onStop: () => void;
}

export function SwarmCoordinatorChat({
  kickoffContext,
  boundTenantId,
  killSwitchEngaged,
  canLaunch,
  isRunning,
  planningBusy,
  messages,
  workers,
  draft,
  planCollapsed,
  planLaunched,
  accessibleModels,
  modelsLoading,
  enabledIntegrations,
  onSendMessage,
  onUpdateDraft,
  onTogglePlanCollapsed,
  onDismissDraft,
  onResetConversation,
  onRefreshModels,
  onOpenSettings,
  onApproveAndLaunch,
  onStop,
}: SwarmCoordinatorChatProps) {
  const [input, setInput] = useState("");
  const endRef = useRef<HTMLDivElement | null>(null);

  const models = accessibleModels?.models ?? [];
  const hasAccessibleModels = models.length > 0;
  const providerCount = accessibleModels?.configured_providers.length ?? 0;
  const noModelsBlocking = !isRunning && !modelsLoading && accessibleModels !== null && !hasAccessibleModels;

  useEffect(() => {
    endRef.current?.scrollIntoView?.({ block: "end" });
  }, [messages.length, planningBusy, isRunning, workers.length]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || planningBusy || noModelsBlocking) return;
    setInput("");
    await onSendMessage(trimmed);
  }

  const resolvedBoundTenant =
    kickoffContext?.scopeType === "queue"
      ? (boundTenantId ?? kickoffContext.tenantId ?? "").trim()
      : "";

  return (
    <Card
      data-testid="swarm-coordinator-chat"
      className="flex h-full min-h-[460px] flex-col gap-2.5 overflow-hidden border-0 bg-transparent p-3.5 shadow-none"
    >
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <Bot className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
          <h2 className="text-xs font-bold text-bright">Swarm Coordinator</h2>
          <Badge variant={hasAccessibleModels ? "ok" : "warn"} className="text-[10px]">
            {modelsLoading
              ? "Probing access..."
              : `${models.length} accessible (${providerCount} provider${providerCount === 1 ? "" : "s"})`}
          </Badge>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={modelsLoading || isRunning}
            onClick={onRefreshModels}
            data-testid="swarm-refresh-models-btn"
            className="gap-1"
          >
            <RefreshCw className={`h-3 w-3 ${modelsLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            Refresh Models
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(messages.length > 1 || draft !== null) && (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={isRunning || planningBusy}
              onClick={onResetConversation}
              data-testid="swarm-new-hunt-btn"
              className="gap-1"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              New Hunt
            </Button>
          )}
          {kickoffContext ? (
            <Badge variant="cyan" data-testid="swarm-context-pill">
              {kickoffContext.scopeType === "queue" ? "Alert: " : "Channel: "}
              {kickoffContext.scopeLabel || kickoffContext.scopeId}
            </Badge>
          ) : (
            <Badge variant="secondary" data-testid="swarm-context-pill">
              Standalone Swarm
            </Badge>
          )}
          {resolvedBoundTenant && (
            <Badge
              variant="outline"
              aria-readonly="true"
              data-testid="swarm-bound-tenant-pill"
              title="Server-bound tenant from Queue alert (read-only)"
              className="gap-1 font-mono text-[10px]"
            >
              <Lock className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
              {resolvedBoundTenant}
            </Badge>
          )}
          <Badge
            variant={killSwitchEngaged ? "destructive" : "ok"}
            data-testid="swarm-killswitch-status"
            className="gap-1"
          >
            {killSwitchEngaged ? (
              <>
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                Kill Switch ENGAGED
              </>
            ) : (
              <>
                <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                Kill Switch Armed
              </>
            )}
          </Badge>
        </div>
      </div>

      {accessibleModels?.warnings && accessibleModels.warnings.length > 0 && (
        <div
          role="status"
          data-testid="swarm-models-warnings"
          className="shrink-0 space-y-1 rounded border border-warn/40 bg-warn-bg/40 px-2.5 py-2 text-[11px] text-warn-bright"
        >
          {accessibleModels.warnings.map((w, idx) => (
            <div key={idx} className="flex items-start gap-1.5">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {noModelsBlocking && (
        <div
          role="alert"
          data-testid="swarm-no-accessible-models"
          className="shrink-0 space-y-2 rounded border border-destructive/50 bg-destructive-bg/40 p-2.5 text-xs text-destructive-bright"
        >
          <div className="font-semibold">
            No accessible Swarm models detected for your current credentials.
          </div>
          <p className="text-[11px] text-foreground/85">
            Configure an API key or local endpoint in AI Settings, or refresh models after updating credentials.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={onRefreshModels}
              className="gap-1"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              Retry Discovery
            </Button>
            {onOpenSettings && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={onOpenSettings}
                className="gap-1"
              >
                <Settings className="h-3 w-3" aria-hidden="true" />
                Open AI Settings
              </Button>
            )}
          </div>
        </div>
      )}

      <div
        aria-live="polite"
        className="min-h-0 flex-1 space-y-2.5 overflow-y-auto pr-1"
        data-testid="swarm-coordinator-messages"
      >
        {messages.map((m, idx) => (
          <div
            key={`${m.role}-${idx}`}
            className={`rounded-md border px-3 py-2 text-xs ${
              m.role === "user"
                ? "ml-6 border-cyan/30 bg-cyan/10 text-bright"
                : "mr-2 border-border/60 bg-surface text-foreground"
            }`}
          >
            <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
              {m.role === "user" ? "Analyst" : "@coordinator"}
            </div>
            {m.role === "assistant" ? (
              <ChatMarkdown content={m.content} />
            ) : (
              <div className="whitespace-pre-wrap">{m.content}</div>
            )}
          </div>
        ))}

        {messages.length <= 1 && !draft && !isRunning && !planningBusy && (
          <div className="flex flex-wrap gap-1.5 pt-1" data-testid="swarm-starter-prompts">
            {STARTER_PROMPTS.map((prompt) => (
              <Button
                key={prompt}
                type="button"
                variant="secondary"
                size="xs"
                disabled={killSwitchEngaged || noModelsBlocking}
                onClick={() => setInput(prompt)}
                className="gap-1 text-[11px]"
              >
                <Sparkles className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
                {prompt}
              </Button>
            ))}
          </div>
        )}

        {planningBusy && (
          <div className="mr-2 rounded-md border border-border/60 bg-surface px-3 py-2 text-xs text-muted-foreground">
            Coordinator is thinking...
          </div>
        )}

        {isRunning && workers.length > 0 && (
          <div
            data-testid="swarm-live-progress"
            className="mr-2 space-y-1.5 rounded-md border border-cyan/30 bg-surface/90 px-3 py-2 text-xs"
          >
            <div className="text-[10px] font-semibold uppercase tracking-wide text-cyan-bright">
              Live Swarm Progress
            </div>
            <div className="flex flex-wrap gap-1.5">
              {workers.map((w) => (
                <Badge
                  key={w.id}
                  variant={
                    w.status === "completed"
                      ? "ok"
                      : w.status === "running"
                        ? "cyan"
                        : w.status === "error" || w.status === "aborted"
                          ? "destructive"
                          : "secondary"
                  }
                  className="gap-1 font-mono text-[10px]"
                >
                  <span>{w.name}</span>
                  <span>{w.status}</span>
                  {typeof w.latency_ms === "number" && <span>({w.latency_ms}ms)</span>}
                </Badge>
              ))}
            </div>
          </div>
        )}

        <div ref={endRef} />
      </div>

      {draft && (
        <div className={planCollapsed ? "shrink-0" : "max-h-[45%] shrink-0 overflow-y-auto"}>
          <SwarmDraftPlanCard
            draft={draft}
            accessibleModels={accessibleModels}
            modelsLoading={modelsLoading}
            enabledIntegrations={enabledIntegrations}
            canLaunch={canLaunch}
            isRunning={isRunning}
            killSwitchEngaged={killSwitchEngaged}
            collapsed={planCollapsed}
            launched={planLaunched}
            onToggleCollapsed={onTogglePlanCollapsed}
            onDismiss={onDismissDraft}
            onUpdateDraft={onUpdateDraft}
            onApproveAndLaunch={onApproveAndLaunch}
            onStop={onStop}
          />
        </div>
      )}

      <form onSubmit={(e) => void handleSubmit(e)} className="shrink-0 space-y-2 border-t border-border/50 pt-2.5">
        <label className="block">
          <span className="sr-only">Message Swarm Coordinator</span>
          <Textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void handleSubmit(e);
              }
            }}
            rows={2}
            disabled={killSwitchEngaged}
            placeholder={
              isRunning
                ? "Steer the active Swarm mission conversationally..."
                : "Describe what to investigate, refine workers, or ask a follow-up..."
            }
            data-testid="swarm-coordinator-input"
            className="text-xs"
          />
        </label>
        <div className="flex items-center justify-between gap-2">
          <span className="text-[10.5px] text-muted-foreground">
            {isRunning
              ? "Messages steer @coordinator in real time."
              : "Ask @coordinator to investigate, refine workers, or explain findings."}
          </span>
          <Button
            type="submit"
            size="sm"
            variant="cyan"
            disabled={killSwitchEngaged || planningBusy || !input.trim() || noModelsBlocking}
            data-testid="swarm-coordinator-send"
            className="gap-1.5"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            {isRunning ? "Steer" : "Send"}
          </Button>
        </div>
      </form>
    </Card>
  );
}
