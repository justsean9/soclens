import { useEffect, useState } from "react";
import { BookOpenCheck, Check, Pencil, Sparkles, X } from "lucide-react";
import { soclensApi } from "../../ipc/client";
import type { LearningProposalCard, ProposedLearningItem } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Checkbox } from "../ui/checkbox";
import { Input } from "../ui/input";
import { Textarea } from "../ui/textarea";

const CATEGORIES = [
  "environment_fact",
  "false_positive_baseline",
  "triage_runbook",
  "playbook",
  "escalation_rule",
  "benign_tool",
  "watchlist",
  "takeaway",
];

interface LearningProposalCardViewProps {
  messageId: string;
  card: LearningProposalCard;
  onResolved?: (updated: LearningProposalCard) => void;
}

export function LearningProposalCardView({
  messageId,
  card,
  onResolved,
}: LearningProposalCardViewProps) {
  const [cardState, setCardState] = useState<LearningProposalCard>(card);
  const [draftItems, setDraftItems] = useState<ProposedLearningItem[]>(card.items);
  const [tagDrafts, setTagDrafts] = useState<Record<string, string>>({});
  const [editingId, setEditingId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setCardState(card);
    setDraftItems(card.items);
    setTagDrafts({});
    setEditingId(null);
    setError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [messageId, card.status]);

  const isProposed = cardState.status === "proposed";
  const selectedItems = draftItems.filter((item) => item.selected);
  const committedCount = cardState.committed_ids.length;

  const statusBadge =
    cardState.status === "approved" ? (
      <Badge variant="ok">Submitted to Knowledge ({committedCount})</Badge>
    ) : cardState.status === "staged" ? (
      <Badge variant="cyan">Staged for Review ({committedCount})</Badge>
    ) : cardState.status === "dismissed" ? (
      <Badge variant="secondary">Dismissed</Badge>
    ) : (
      <Badge variant="cyan">Awaiting Approval</Badge>
    );

  function updateItem(proposalId: string, patch: Partial<ProposedLearningItem>) {
    setDraftItems((prev) =>
      prev.map((item) => (item.proposal_id === proposalId ? { ...item, ...patch } : item)),
    );
  }

  async function handleCommit(targetStatus: "approved" | "pending") {
    if (selectedItems.length === 0) {
      setError("Select at least one learning item to submit.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await soclensApi.commitLearningProposals(messageId, selectedItems, targetStatus);
      setCardState(res.updated_card);
      setDraftItems(res.updated_card.items);
      setEditingId(null);
      onResolved?.(res.updated_card);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDismiss() {
    setBusy(true);
    setError(null);
    try {
      const updated = await soclensApi.dismissLearningProposal(messageId);
      setCardState(updated);
      setDraftItems(updated.items);
      setEditingId(null);
      onResolved?.(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      data-testid="learning-proposal-card"
      data-status={cardState.status}
      className="mt-2.5 border-border-strong bg-bar/80 p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {isProposed ? <Sparkles className="h-4 w-4 shrink-0 text-accent-bright" /> : <BookOpenCheck className="h-4 w-4 shrink-0 text-ok-bright" />}
          <strong className="text-xs font-semibold text-bright">This is what I want to learn</strong>
          {cardState.source_summary && (
            <span className="truncate rounded border border-border bg-deep px-2 py-0.5 text-[0.625rem] text-dim">
              {cardState.source_summary}
            </span>
          )}
        </div>
        {statusBadge}
      </div>

      <div className="mt-2.5 space-y-2">
        {draftItems.map((item) => {
          const isEditing = isProposed && editingId === item.proposal_id;
          const scopeLabel =
            item.tenant_scope === "global"
              ? "global"
              : `tenant:${item.tenant_id || "default"}`;

          if (isEditing) {
            return (
              <div
                key={item.proposal_id}
                className="space-y-2 rounded-lg border border-accent-brand/50 bg-deep p-2.5 text-xs"
              >
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <Input
                    aria-label={`Title for ${item.title}`}
                    value={item.title}
                    onChange={(e) => updateItem(item.proposal_id, { title: e.target.value })}
                    placeholder="Title"
                    className="h-7 text-xs sm:col-span-2"
                  />
                  <select
                    aria-label={`Category for ${item.title}`}
                    value={item.category}
                    onChange={(e) => updateItem(item.proposal_id, { category: e.target.value })}
                    className="h-7 rounded-md border border-input bg-card px-2 text-xs text-foreground"
                  >
                    {CATEGORIES.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <select
                    aria-label={`Scope for ${item.title}`}
                    value={item.tenant_scope === "global" ? "global" : "tenant"}
                    onChange={(e) =>
                      updateItem(item.proposal_id, { tenant_scope: e.target.value })
                    }
                    className="h-7 rounded-md border border-input bg-card px-2 text-xs text-foreground"
                  >
                    <option value="tenant">tenant</option>
                    <option value="global">global</option>
                  </select>
                  <Input
                    aria-label={`Tenant ID for ${item.title}`}
                    value={item.tenant_id}
                    disabled={item.tenant_scope === "global"}
                    onChange={(e) => updateItem(item.proposal_id, { tenant_id: e.target.value })}
                    placeholder="Tenant ID"
                    className="h-7 font-mono text-xs sm:col-span-2"
                  />
                </div>

                <Textarea
                  rows={2}
                  aria-label={`Lesson for ${item.title}`}
                  value={item.lesson}
                  onChange={(e) => updateItem(item.proposal_id, { lesson: e.target.value })}
                  className="text-xs"
                />

                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    aria-label={`Tags for ${item.title}`}
                    value={tagDrafts[item.proposal_id] ?? item.tags.join(", ")}
                    onChange={(e) =>
                      setTagDrafts((prev) => ({ ...prev, [item.proposal_id]: e.target.value }))
                    }
                    onBlur={() => {
                      const raw = tagDrafts[item.proposal_id];
                      if (raw === undefined) return;
                      updateItem(item.proposal_id, {
                        tags: raw.split(",").map((t) => t.trim()).filter(Boolean),
                      });
                    }}
                    placeholder="tag1, tag2"
                    className="h-7 flex-1 font-mono text-[0.6875rem]"
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="secondary"
                    onClick={() => {
                      const raw = tagDrafts[item.proposal_id];
                      if (raw !== undefined) {
                        updateItem(item.proposal_id, {
                          tags: raw.split(",").map((t) => t.trim()).filter(Boolean),
                        });
                      }
                      setEditingId(null);
                    }}
                  >
                    <Check className="h-3 w-3" />
                    Done
                  </Button>
                </div>
              </div>
            );
          }

          return (
            <div
              key={item.proposal_id}
              className="rounded-lg border border-border/80 bg-deep/85 p-2.5 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex min-w-0 flex-1 items-start gap-2">
                  {isProposed && (
                    <Checkbox
                      aria-label={`Select learning: ${item.title}`}
                      checked={item.selected}
                      disabled={busy}
                      onChange={(e) =>
                        updateItem(item.proposal_id, { selected: e.target.checked })
                      }
                      className="mt-0.5"
                    />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-bright">{item.title}</span>
                      <Badge variant="secondary" className="font-mono text-[0.59375rem]">
                        {item.category}
                      </Badge>
                      <Badge variant="cyan" className="font-mono text-[0.59375rem]">
                        {scopeLabel}
                      </Badge>
                    </div>
                    <p className="mt-1 leading-relaxed text-foreground">{item.lesson}</p>
                    {item.rationale && (
                      <p className="mt-1 text-[0.6875rem] text-muted-foreground">
                        Why: {item.rationale}
                      </p>
                    )}
                    {item.tags.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {item.tags.map((tag, tIdx) => (
                          <span
                            key={`${tag}-${tIdx}`}
                            className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[0.59375rem] text-dim"
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
                {isProposed && (
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    aria-label={`Edit learning: ${item.title}`}
                    disabled={busy}
                    onClick={() => setEditingId(item.proposal_id)}
                    className="h-6 px-1.5 text-dim hover:text-bright"
                  >
                    <Pencil className="h-3 w-3" />
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {error && (
        <div role="alert" className="mt-2 rounded border border-destructive/50 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright">
          {error}
        </div>
      )}

      {isProposed && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-2.5">
          <span className="text-[0.6875rem] text-muted-foreground">
            {selectedItems.length} of {draftItems.length} selected
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              size="xs"
              variant="ghost"
              disabled={busy}
              onClick={() => void handleDismiss()}
              className="text-muted-foreground hover:text-bright"
            >
              <X className="h-3 w-3" />
              Dismiss
            </Button>
            <Button
              type="button"
              size="xs"
              variant="secondary"
              disabled={busy || selectedItems.length === 0}
              onClick={() => void handleCommit("pending")}
            >
              Stage as Pending
            </Button>
            <Button
              type="button"
              size="xs"
              className="sl-btn-primary"
              disabled={busy || selectedItems.length === 0}
              onClick={() => void handleCommit("approved")}
            >
              <Check className="h-3 w-3" />
              Approve &amp; Submit to Knowledge
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}
