import { useState } from "react";
import { AlertTriangle, Bot, Send, ShieldCheck } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Textarea } from "../ui/textarea";
import { SwarmDraftPlanCard } from "./SwarmDraftPlanCard";
import type {
  AccessibleSwarmModelsReport,
  SwarmDraftPlan,
  SwarmKickoffContext,
  SwarmPlanMessage,
} from "../../types";

export interface SwarmCoordinatorChatProps {
  kickoffContext?: SwarmKickoffContext | null;
  killSwitchEngaged: boolean;
  canLaunch: boolean;
  isRunning: boolean;
  planningBusy: boolean;
  messages: SwarmPlanMessage[];
  draft: SwarmDraftPlan | null;
  accessibleModels: AccessibleSwarmModelsReport | null;
  modelsLoading: boolean;
  enabledIntegrations: string[];
  onSendMessage: (text: string) => Promise<void>;
  onUpdateDraft: (next: SwarmDraftPlan) => void;
  onRefreshModels: () => void;
  onOpenSettings?: () => void;
  onApproveAndLaunch: () => void;
  onStop: () => void;
}

export function SwarmCoordinatorChat({
  kickoffContext,
  killSwitchEngaged,
  canLaunch,
  isRunning,
  planningBusy,
  messages,
  draft,
  accessibleModels,
  modelsLoading,
  enabledIntegrations,
  onSendMessage,
  onUpdateDraft,
  onRefreshModels,
  onOpenSettings,
  onApproveAndLaunch,
  onStop,
}: SwarmCoordinatorChatProps) {
  const [input, setInput] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || planningBusy) return;
    setInput("");
    await onSendMessage(trimmed);
  }

  return (
    <Card
      data-testid="swarm-coordinator-chat"
      className="flex h-full min-h-[420px] flex-col justify-between gap-3 border-border/70 bg-card p-3.5"
    >
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-2">
          <div className="flex items-center gap-2">
            <Bot className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <h2 className="text-xs font-bold text-bright">Swarm Coordinator</h2>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {kickoffContext ? (
              <Badge variant="cyan" data-testid="swarm-context-pill">
                {kickoffContext.scopeType === "queue" ? "Alert: " : "Channel: "}
                {kickoffContext.scopeLabel || kickoffContext.scopeId}
              </Badge>
            ) : (
              <Badge variant="secondary" data-testid="swarm-context-pill">
                Standalone Hunt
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

        <div
          aria-live="polite"
          className="max-h-[260px] space-y-2 overflow-y-auto pr-1"
          data-testid="swarm-coordinator-messages"
        >
          {messages.map((m, idx) => (
            <div
              key={`${m.role}-${idx}`}
              className={`rounded-md border px-2.5 py-2 text-xs ${
                m.role === "user"
                  ? "ml-6 border-cyan/30 bg-cyan/10 text-bright"
                  : "mr-4 border-border/60 bg-surface text-foreground"
              }`}
            >
              <div className="mb-0.5 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                {m.role === "user" ? "Analyst" : "@coordinator"}
              </div>
              <div className="whitespace-pre-wrap">{m.content}</div>
            </div>
          ))}
          {planningBusy && (
            <div className="mr-4 rounded-md border border-border/60 bg-surface px-2.5 py-2 text-xs text-muted-foreground">
              Coordinator is updating the Swarm plan...
            </div>
          )}
        </div>

        {draft && (
          <SwarmDraftPlanCard
            draft={draft}
            accessibleModels={accessibleModels}
            modelsLoading={modelsLoading}
            enabledIntegrations={enabledIntegrations}
            canLaunch={canLaunch}
            isRunning={isRunning}
            killSwitchEngaged={killSwitchEngaged}
            onUpdateDraft={onUpdateDraft}
            onRefreshModels={onRefreshModels}
            onOpenSettings={onOpenSettings}
            onApproveAndLaunch={onApproveAndLaunch}
            onStop={onStop}
          />
        )}
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-2 border-t border-border/50 pt-2.5">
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
                : "Describe your hunt objective, refine workers, or type \"launch\"..."
            }
            data-testid="swarm-coordinator-input"
            className="text-xs"
          />
        </label>
        <div className="flex items-center justify-between gap-2">
          <span className="text-[10.5px] text-muted-foreground">
            {isRunning
              ? "Messages steer @coordinator in real time."
              : "Free-form planning — select only from your accessible models."}
          </span>
          <Button
            type="submit"
            size="sm"
            variant="cyan"
            disabled={killSwitchEngaged || planningBusy || !input.trim()}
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
