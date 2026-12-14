import { useEffect, useRef, useState } from "react";
import { KeyRound, Lock, Send, ShieldAlert } from "lucide-react";
import { soclensApi } from "../../ipc/client";
import { RoleElevationModal } from "../../views/auth/RoleElevationModal";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Textarea } from "../ui/textarea";
import type { AuthStatusPayload, SwarmEscalationRequest } from "../../types";

export interface SwarmTier1GateCardProps {
  workspaceId: string;
  analystId: string;
  escalations: SwarmEscalationRequest[];
  defaultScopeType?: string;
  defaultScopeId?: string;
  onSubmitEscalation: (scopeType: string, scopeId: string, reason: string) => Promise<void>;
  onElevated?: () => Promise<void> | void;
}

export function SwarmTier1GateCard({
  analystId,
  escalations,
  defaultScopeType = "channel",
  defaultScopeId = "ch_general_hunt",
  onSubmitEscalation,
  onElevated,
}: SwarmTier1GateCardProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [reason, setReason] = useState(
    "Suspicious multi-host encoded PowerShell beacons require Tier-2 Investigation Swarm correlation.",
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tier2Configured, setTier2Configured] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusPayload | null>(null);
  const [elevationModalOpen, setElevationModalOpen] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void Promise.all([
      soclensApi.getRoleElevationStatus().catch(() => null),
      soclensApi.getAuthStatus().catch(() => null),
    ]).then(([roleStatus, auth]) => {
      if (cancelled) return;
      const t2 = roleStatus?.policies.find((p) => p.role_name === "tier2");
      setTier2Configured(Boolean(t2?.configured && t2?.enabled));
      if (auth) setAuthStatus(auth);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  function openDialog() {
    setError("");
    dialogRef.current?.showModal();
  }

  function closeDialog() {
    dialogRef.current?.close();
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = reason.trim();
    if (!trimmed) {
      setError("Please provide an investigation justification.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onSubmitEscalation(defaultScopeType, defaultScopeId, trimmed);
      closeDialog();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      data-testid="swarm-tier1-gate"
      className="border-warn/50 bg-warn-bg/30 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-warn-bright" aria-hidden="true" />
            <h2 className="text-sm font-bold text-bright">
              Tier-1 Analyst Access — Read-Only Swarm View
            </h2>
            <Badge variant="warn">Fail-Closed RBAC</Badge>
          </div>
          <p className="max-w-2xl text-xs text-muted-foreground">
            Signed in as <code className="font-mono text-bright">{analystId}</code> (Tier-1).
            Launching autonomous Investigation Swarms, steering workers, and managing schedules require
            Tier-2 Analyst or Admin privileges. You have read-only access to shared mission
            Evidence Ledgers below.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {tier2Configured && authStatus && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setElevationModalOpen(true)}
              data-testid="swarm-unlock-tier2-btn"
              className="gap-1.5"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              Unlock Tier 2
            </Button>
          )}
          <Button
            type="button"
            variant="cyan"
            size="sm"
            onClick={openDialog}
            data-testid="request-tier2-escalation-btn"
            className="gap-1.5"
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            Request Tier-2 Swarm Escalation
          </Button>
        </div>
      </div>

      {authStatus && (
        <RoleElevationModal
          open={elevationModalOpen}
          initialTargetRole="tier2"
          authStatus={authStatus}
          onClose={() => setElevationModalOpen(false)}
          onElevated={async () => {
            await onElevated?.();
          }}
        />
      )}

      {escalations.length > 0 && (
        <div className="mt-3 space-y-1.5 border-t border-border/50 pt-2.5">
          <div className="text-[11px] font-semibold text-muted-foreground">
            Recent Escalation Requests ({escalations.length})
          </div>
          <div className="flex flex-wrap gap-2">
            {escalations.slice(0, 3).map((esc) => (
              <div
                key={esc.id}
                className="flex items-center gap-2 rounded border border-border/60 bg-surface px-2.5 py-1 text-[11px]"
              >
                <Badge variant="cyan">{esc.status}</Badge>
                <span className="max-w-[260px] truncate text-foreground">{esc.reason}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <dialog
        ref={dialogRef}
        aria-labelledby="tier2-escalation-title"
        className="sl-native-dialog w-full max-w-md rounded-lg border border-border-strong bg-card p-5 text-foreground shadow-2xl"
      >
        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 id="tier2-escalation-title" className="text-sm font-bold text-bright">
              Request Tier-2 Swarm Escalation
            </h3>
            <Badge variant="warn">Audited IPC</Badge>
          </div>
          <p className="text-xs text-muted-foreground">
            Submit an audited escalation request for Tier-2 or Admin review.
          </p>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-bright">Escalation Justification</span>
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={3}
              className="text-xs"
              placeholder="Describe IOCs, scope, and why multi-agent Swarm correlation is needed..."
            />
          </label>
          {error && (
            <div className="rounded border border-danger/50 bg-danger-bg px-2.5 py-1.5 text-xs text-danger-bright">
              {error}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" variant="ghost" size="sm" onClick={closeDialog}>
              Cancel
            </Button>
            <Button type="submit" variant="cyan" size="sm" disabled={busy} className="gap-1.5">
              <Send className="h-3.5 w-3.5" aria-hidden="true" />
              {busy ? "Submitting..." : "Submit Escalation"}
            </Button>
          </div>
        </form>
      </dialog>
    </Card>
  );
}
