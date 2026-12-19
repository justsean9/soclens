import { useEffect, useId, useRef, useState } from "react";
import {
  BookOpenCheck,
  Check,
  Copy,
  FileCode2,
  FileDown,
  FileText,
  Loader2,
  MessageSquarePlus,
  X,
} from "lucide-react";
import { formatIpcError, soclensApi } from "../../ipc/client";
import { copyTextSafely } from "../../lib/clipboard";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { EvidenceExportModal } from "../dispatch/EvidenceExportModal";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import type {
  ChatMessage,
  LearningProposalCard,
  ProposedLearningItem,
  SwarmCloseoutHandoff,
  SwarmMission,
} from "../../types";

export interface SwarmHandoffBarProps {
  workspaceId: string;
  tenantId: string;
  mission: SwarmMission | null;
  canOperate: boolean;
  onCloseoutReady?: (handoff: SwarmCloseoutHandoff, mission: SwarmMission) => void;
  onSendToSigmaStudio?: (sigmaRules: string[], mission: SwarmMission) => void;
  onPostedToChat?: (message: ChatMessage, mission: SwarmMission) => void;
  onLearningProposed?: (card: LearningProposalCard, mission: SwarmMission) => void;
  onLearningCommitted?: (count: number, status: "approved" | "pending") => void;
  onStatus?: (msg: string) => void;
}

function useNativeDialogSync(open: boolean) {
  const ref = useRef<HTMLDialogElement | null>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog || !open) return;
    if (!dialog.hasAttribute("open")) {
      if (typeof dialog.showModal === "function") dialog.showModal();
      else dialog.setAttribute("open", "");
    }
    return () => {
      if (dialog.hasAttribute("open")) {
        if (typeof dialog.close === "function") dialog.close();
        else dialog.removeAttribute("open");
      }
    };
  }, [open]);
  return ref;
}

export function SwarmHandoffBar({
  workspaceId,
  tenantId,
  mission,
  canOperate,
  onCloseoutReady,
  onSendToSigmaStudio,
  onPostedToChat,
  onLearningProposed,
  onLearningCommitted,
  onStatus,
}: SwarmHandoffBarProps) {
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [handoff, setHandoff] = useState<{ missionId: string; data: SwarmCloseoutHandoff } | null>(
    null,
  );
  const [closeoutOpen, setCloseoutOpen] = useState(false);
  const [copiedCloseout, setCopiedCloseout] = useState(false);
  const [learnCard, setLearnCard] = useState<LearningProposalCard | null>(null);
  const [learnItems, setLearnItems] = useState<ProposedLearningItem[]>([]);
  const [exportOpen, setExportOpen] = useState(false);

  const closeoutDialogRef = useNativeDialogSync(closeoutOpen && handoff !== null);
  const learnDialogRef = useNativeDialogSync(learnCard !== null);
  const closeoutTitleId = useId();
  const learnTitleId = useId();

  useEffect(() => {
    setHandoff(null);
    setCloseoutOpen(false);
    setLearnCard(null);
    setLearnItems([]);
    setExportOpen(false);
  }, [mission?.id]);

  if (!mission || mission.status === "running") return null;

  async function fetchCloseout(): Promise<SwarmCloseoutHandoff> {
    if (!mission) throw new Error("No active mission.");
    if (handoff && handoff.missionId === mission.id) return handoff.data;
    const data = await soclensApi.formatSwarmCloseoutHandoff(workspaceId, tenantId, mission.id);
    setHandoff({ missionId: mission.id, data });
    return data;
  }

  async function handleCloseout() {
    if (!mission) return;
    setBusyAction("closeout");
    setCopiedCloseout(false);
    try {
      const data = await fetchCloseout();
      setCloseoutOpen(true);
      onCloseoutReady?.(data, mission);
      onStatus?.("Formatted Swarm closeout handoff.");
    } catch (err) {
      onStatus?.(`Closeout failed: ${formatIpcError(err)}`);
    } finally {
      setBusyAction(null);
    }
  }

  async function handlePostToChat() {
    if (!mission) return;
    setBusyAction("chat");
    try {
      const msg = await soclensApi.postSwarmSummaryToChat(workspaceId, tenantId, mission.id);
      onPostedToChat?.(msg, mission);
      onStatus?.("Posted Swarm summary to originating chat thread.");
    } catch (err) {
      onStatus?.(`Post to chat failed: ${formatIpcError(err)}`);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSendSigma() {
    if (!mission) return;
    setBusyAction("sigma");
    try {
      const data = await fetchCloseout();
      if (data.sigma_rules.length === 0) {
        onStatus?.("No Sigma YAML rules found in this Swarm mission.");
        return;
      }
      onSendToSigmaStudio?.(data.sigma_rules, mission);
      onStatus?.(`Sent ${data.sigma_rules.length} Sigma rule(s) to Sigma Studio.`);
    } catch (err) {
      onStatus?.(`Sigma handoff failed: ${formatIpcError(err)}`);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleProposeLearn() {
    if (!mission) return;
    setBusyAction("learn");
    try {
      const card = await soclensApi.proposeSwarmLearnings(workspaceId, tenantId, mission.id);
      setLearnCard(card);
      setLearnItems(Array.isArray(card.items) ? card.items.map((i) => ({ ...i })) : []);
      onLearningProposed?.(card, mission);
    } catch (err) {
      onStatus?.(`Propose /learn failed: ${formatIpcError(err)}`);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCommitSelected(targetStatus: "approved" | "pending") {
    const selected = learnItems.filter((i) => i.selected);
    if (selected.length === 0) {
      onStatus?.("Select at least one proposed lesson first.");
      return;
    }
    setBusyAction(`learn_${targetStatus}`);
    try {
      for (const item of selected) {
        await soclensApi.addKnowledgeEntry({
          tenantId: item.tenant_scope === "global" ? "global" : item.tenant_id || tenantId,
          tenantField: item.tenant_field || "tenant",
          category: item.category || "triage_runbook",
          title: item.title,
          lesson: item.lesson,
          tags: item.tags,
          status: targetStatus,
        });
      }
      setLearnCard(null);
      setLearnItems([]);
      onLearningCommitted?.(selected.length, targetStatus);
      onStatus?.(
        targetStatus === "approved"
          ? `Approved ${selected.length} Swarm learning entry(ies).`
          : `Staged ${selected.length} Swarm learning entry(ies) for review.`,
      );
    } catch (err) {
      onStatus?.(`Saving learning failed: ${formatIpcError(err)}`);
    } finally {
      setBusyAction(null);
    }
  }

  const busy = busyAction !== null;

  return (
    <>
      <div
        data-testid="swarm-handoff-bar"
        className="mb-2 flex shrink-0 flex-wrap items-center gap-1.5 rounded-md border border-border/70 bg-bar/70 px-2.5 py-1.5"
      >
        <span className="mr-1 text-[10.5px] font-semibold uppercase tracking-wide text-muted-foreground">
          SOC Handoffs
        </span>
        <Button
          type="button"
          size="xs"
          variant="secondary"
          disabled={busy}
          data-testid="swarm-handoff-closeout-btn"
          onClick={() => void handleCloseout()}
          className="gap-1"
        >
          {busyAction === "closeout" ? (
            <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
          ) : (
            <FileText className="h-3 w-3" aria-hidden="true" />
          )}
          Closeout Note
        </Button>
        {canOperate && (
          <Button
            type="button"
            size="xs"
            variant="secondary"
            disabled={busy}
            data-testid="swarm-handoff-chat-btn"
            onClick={() => void handlePostToChat()}
            className="gap-1"
          >
            {busyAction === "chat" ? (
              <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
            ) : (
              <MessageSquarePlus className="h-3 w-3" aria-hidden="true" />
            )}
            Post to Chat
          </Button>
        )}
        <Button
          type="button"
          size="xs"
          variant="secondary"
          disabled={busy}
          data-testid="swarm-handoff-sigma-btn"
          onClick={() => void handleSendSigma()}
          className="gap-1"
        >
          {busyAction === "sigma" ? (
            <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
          ) : (
            <FileCode2 className="h-3 w-3" aria-hidden="true" />
          )}
          Send to Sigma Studio
        </Button>
        {canOperate && (
          <Button
            type="button"
            size="xs"
            variant="cyan"
            disabled={busy}
            data-testid="swarm-handoff-learn-btn"
            onClick={() => void handleProposeLearn()}
            className="gap-1"
          >
            {busyAction === "learn" ? (
              <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
            ) : (
              <BookOpenCheck className="h-3 w-3" aria-hidden="true" />
            )}
            Propose /learn
          </Button>
        )}
        <Button
          type="button"
          size="xs"
          variant="outline"
          disabled={busy}
          data-testid="swarm-handoff-export-btn"
          onClick={() => setExportOpen(true)}
          className="gap-1"
        >
          <FileDown className="h-3 w-3" aria-hidden="true" />
          Case Export
        </Button>
      </div>

      {closeoutOpen && handoff && (
        <dialog
          ref={closeoutDialogRef}
          data-testid="swarm-closeout-dialog"
          aria-labelledby={closeoutTitleId}
          onCancel={(e) => {
            e.preventDefault();
            setCloseoutOpen(false);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              setCloseoutOpen(false);
            }
          }}
          className="sl-native-dialog w-full max-w-2xl flex-col rounded-lg border border-border-strong bg-card p-0 text-foreground shadow-2xl overscroll-contain backdrop:overflow-hidden backdrop:overscroll-contain open:flex"
        >
          <div className="flex items-center justify-between gap-2 border-b border-border bg-bar px-4 py-3">
            <h2 id={closeoutTitleId} className="text-sm font-bold text-bright">
              Swarm Closeout Note
            </h2>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  void copyTextSafely(handoff.data.closeout_markdown).then((ok) => {
                    if (ok) setCopiedCloseout(true);
                  });
                }}
                className="gap-1"
              >
                {copiedCloseout ? (
                  <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
                {copiedCloseout ? "Copied" : "Copy Markdown"}
              </Button>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                autoFocus
                onClick={() => setCloseoutOpen(false)}
                aria-label="Close closeout dialog"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                Close
              </Button>
            </div>
          </div>
          <div className="max-h-[70vh] space-y-3 overflow-y-auto p-4 overscroll-contain">
            {handoff.data.confirmed_entities.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {handoff.data.confirmed_entities.map((ent) => (
                  <Badge key={ent} variant="secondary" className="font-mono text-[10px]">
                    {ent}
                  </Badge>
                ))}
              </div>
            )}
            <ChatMarkdown content={handoff.data.closeout_markdown} />
          </div>
        </dialog>
      )}

      {learnCard && (
        <dialog
          ref={learnDialogRef}
          data-testid="swarm-learn-proposal-dialog"
          aria-labelledby={learnTitleId}
          onCancel={(e) => {
            e.preventDefault();
            setLearnCard(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              setLearnCard(null);
            }
          }}
          className="sl-native-dialog w-full max-w-2xl flex-col rounded-lg border border-border-strong bg-card p-0 text-foreground shadow-2xl overscroll-contain backdrop:overflow-hidden backdrop:overscroll-contain open:flex"
        >
          <div className="flex items-center justify-between gap-2 border-b border-border bg-bar px-4 py-3">
            <div className="flex items-center gap-2">
              <h2 id={learnTitleId} className="text-sm font-bold text-bright">
                Review Proposed SOC Learnings
              </h2>
              <Badge variant="cyan">Manual Approval Required</Badge>
            </div>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label="Close learning proposal dialog"
              onClick={() => setLearnCard(null)}
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
          <div className="max-h-[60vh] space-y-2.5 overflow-y-auto p-4 overscroll-contain">
            {learnItems.length === 0 ? (
              <p className="py-4 text-center text-xs text-muted-foreground">
                No confirmed findings qualified for new learning proposals.
              </p>
            ) : (
              learnItems.map((item) => (
                <div
                  key={item.proposal_id}
                  className="space-y-1.5 rounded-md border border-border/70 bg-surface p-3"
                >
                  <div className="flex items-start gap-2">
                    <Checkbox
                      checked={item.selected}
                      aria-label={`Select proposal ${item.title}`}
                      onChange={(e) =>
                        setLearnItems((prev) =>
                          prev.map((x) =>
                            x.proposal_id === item.proposal_id
                              ? { ...x, selected: e.target.checked }
                              : x,
                          ),
                        )
                      }
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-bright">{item.title}</span>
                        <Badge variant="secondary">{item.category}</Badge>
                        <Badge variant="outline">
                          {item.tenant_scope === "global" ? "global" : `tenant:${item.tenant_id}`}
                        </Badge>
                      </div>
                      <ChatMarkdown content={item.lesson} />
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
          <div className="flex items-center justify-end gap-2 border-t border-border bg-bar px-4 py-2.5">
            <Button
              type="button"
              size="xs"
              variant="ghost"
              autoFocus
              disabled={busy}
              onClick={() => setLearnCard(null)}
            >
              Dismiss
            </Button>
            {learnItems.length > 0 && (
              <>
                <Button
                  type="button"
                  size="xs"
                  variant="secondary"
                  disabled={busy}
                  data-testid="swarm-learn-stage-btn"
                  onClick={() => void handleCommitSelected("pending")}
                >
                  Stage for Review
                </Button>
                <Button
                  type="button"
                  size="xs"
                  variant="ok"
                  disabled={busy}
                  data-testid="swarm-learn-approve-btn"
                  onClick={() => void handleCommitSelected("approved")}
                >
                  Approve Selected
                </Button>
              </>
            )}
          </div>
        </dialog>
      )}

      {exportOpen && (
        <EvidenceExportModal
          open={exportOpen}
          onOpenChange={setExportOpen}
          scopeType={mission.scope_type === "queue" ? "queue" : "channel"}
          scopeId={mission.scope_id || "ch_general_hunt"}
          fallbackTitle={mission.title}
          fallbackSummary={mission.objective}
        />
      )}
    </>
  );
}
