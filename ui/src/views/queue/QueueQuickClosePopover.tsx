import { useEffect, useId, useMemo, useRef, useState, type CSSProperties, type RefObject } from "react";
import { AlertCircle, Check, ExternalLink, Loader2 } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  findProviderStatusOption,
  formatFallbackStatusLabel,
  getDispositionValidationError,
  getQuickCloseTargetStatuses,
  getSelectableDispositionsForTarget,
  isDispositionRequiredForTarget,
  isDispositionValidForTarget,
} from "../../lib/esWorkflow/workflow";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, ProviderOption } from "../../types";

type NativeToggleEvent = Event & { newState?: string };
type AnchorStyle = CSSProperties & { anchorName?: string; positionAnchor?: string };

export function supportsNativeQuickPopover(): boolean {
  return typeof HTMLElement !== "undefined" && typeof HTMLElement.prototype.showPopover === "function";
}

function supportsCssPositionArea(): boolean {
  return typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area: block-end");
}

export function quickCloseAnchorStyle(anchorName: string): AnchorStyle | undefined {
  return supportsCssPositionArea() ? { anchorName } : undefined;
}

export interface QueueQuickClosePopoverProps {
  id: string;
  anchorName: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  submitting: boolean;
  onQuickClose: (args: { status: string; disposition: string; comment: string }) => Promise<boolean | void>;
  onOpenFullCloseout: (seed: { status: string; disposition: string; note: string }) => void;
  onClose: () => void;
}

export function QueueQuickClosePopover({
  id,
  anchorName,
  triggerRef,
  alert,
  provider,
  submitting,
  onQuickClose,
  onOpenFullCloseout,
  onClose,
}: QueueQuickClosePopoverProps) {
  const popRef = useRef<HTMLDivElement | null>(null);
  const dispSelectId = useId();
  const noteInputId = useId();
  const nativePopover = supportsNativeQuickPopover();
  const anchorSupported = supportsCssPositionArea();

  const closeTargets = useMemo(() => getQuickCloseTargetStatuses(alert, provider), [alert, provider]);

  const initialTarget = useMemo(() => {
    const aiStatus = alert.ai_triage?.recommended_status;
    if (aiStatus) {
      const matched = findProviderStatusOption(aiStatus, provider);
      if (matched && closeTargets.all.some((t) => t.value === matched.value)) return matched.value;
    }
    return closeTargets.standard[0]?.value ?? closeTargets.custom[0]?.value ?? "";
  }, [alert.ai_triage?.recommended_status, closeTargets, provider]);

  const [selectedTarget, setSelectedTarget] = useState(initialTarget);
  const [disposition, setDisposition] = useState("");
  const [quickNote, setQuickNote] = useState("");

  useEffect(() => {
    setSelectedTarget(initialTarget);
  }, [initialTarget, alert.id]);

  const selectableDispositions = useMemo(
    () => getSelectableDispositionsForTarget(selectedTarget, provider),
    [selectedTarget, provider],
  );

  useEffect(() => {
    const candidates = [alert.ai_triage?.recommended_disposition, alert.disposition];
    let picked = "";
    for (const c of candidates) {
      if (c && isDispositionValidForTarget(selectedTarget, c, provider)) {
        const opt = selectableDispositions.find(
          (d) => d.value.toLowerCase() === c.trim().toLowerCase(),
        );
        if (opt) {
          picked = opt.value;
          break;
        }
      }
    }
    setDisposition(picked);
  }, [alert.id, alert.ai_triage?.recommended_disposition, alert.disposition, selectedTarget, provider, selectableDispositions]);

  useEffect(() => {
    const el = popRef.current;
    if (!el || typeof el.showPopover !== "function") return;
    try {
      if (!el.matches(":popover-open")) el.showPopover();
    } catch {
      /* ignore if already open */
    }
    if (!anchorSupported && triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      const popW = el.offsetWidth || 320;
      const popH = el.offsetHeight || 280;
      const left = Math.max(8, Math.min(window.innerWidth - popW - 8, rect.right - popW));
      const top = rect.top > popH + 12 ? rect.top - popH - 6 : Math.min(window.innerHeight - 16, rect.bottom + 6);
      el.style.position = "fixed";
      el.style.left = `${left}px`;
      el.style.top = `${Math.max(8, top)}px`;
      el.style.right = "auto";
      el.style.bottom = "auto";
    }
    const onToggle = (ev: Event) => {
      if ((ev as NativeToggleEvent).newState === "closed") onClose();
    };
    el.addEventListener("toggle", onToggle);
    return () => {
      el.removeEventListener("toggle", onToggle);
      try {
        if (el.matches(":popover-open")) el.hidePopover();
      } catch {
        /* ignore */
      }
    };
  }, [anchorSupported, onClose, triggerRef]);

  const dispRequired = isDispositionRequiredForTarget(selectedTarget, provider);
  const dispError = selectedTarget ? getDispositionValidationError(selectedTarget, disposition, provider) : null;
  const targetOpt: ProviderOption | undefined = closeTargets.all.find((t) => t.value === selectedTarget);
  const targetLabel = targetOpt?.label || formatFallbackStatusLabel(selectedTarget);
  const submitLabel = submitting ? "Closing..." : `Close as ${targetLabel}`;

  const style: AnchorStyle | undefined = !nativePopover
    ? { display: "block" }
    : anchorSupported
      ? { positionAnchor: anchorName }
      : undefined;

  const renderTargetBtn = (opt: ProviderOption) => {
    const active = selectedTarget === opt.value;
    return (
      <button
        key={opt.value}
        type="button"
        data-testid={`quick-close-target-${opt.value}`}
        title={opt.label}
        aria-pressed={active}
        onClick={() => setSelectedTarget(opt.value)}
        className={cn(
          "flex w-full min-w-0 items-center justify-between gap-2 rounded border px-2 py-1 text-left text-xs transition-colors",
          active
            ? "border-accent-brand bg-accent-active font-semibold text-bright"
            : "border-border/70 bg-deep/70 text-foreground hover:border-border-strong hover:bg-hover",
        )}
      >
        <span className="min-w-0 truncate">{opt.label}</span>
        {active && <Check className="h-3 w-3 shrink-0 text-ok-bright" aria-hidden="true" />}
      </button>
    );
  };

  return (
    <div
      id={id}
      ref={popRef}
      popover="auto"
      data-testid="quick-close-popover"
      aria-label="Quick Closeout Options"
      style={style}
      className={cn(
        !nativePopover && "absolute bottom-full right-0 z-50 mb-1.5",
        "w-80 max-w-[calc(100vw-1rem)] overflow-x-hidden rounded-md border border-border-strong bg-card p-3 shadow-2xl",
      )}
    >
      <div className="min-w-0 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[0.6875rem] font-bold uppercase tracking-wider text-dim">
            Quick Closeout · {provider.display_name}
          </span>
        </div>

        {closeTargets.standard.length > 0 && (
          <div className="space-y-1">
            <div className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Standard</div>
            <div className="space-y-1">{closeTargets.standard.map(renderTargetBtn)}</div>
          </div>
        )}

        {closeTargets.custom.length > 0 && (
          <div className="space-y-1 border-t border-border/60 pt-2">
            <div className="text-[0.625rem] font-semibold uppercase tracking-wider text-cyan-bright">
              Custom End Statuses
            </div>
            <div className="sl-scroll-thin max-h-36 space-y-1 overflow-y-auto pr-0.5">
              {closeTargets.custom.map(renderTargetBtn)}
            </div>
          </div>
        )}

        <div className="space-y-1 border-t border-border/60 pt-2">
          <label htmlFor={dispSelectId} className="block text-[0.65625rem] font-semibold text-muted-foreground">
            Disposition{dispRequired ? " *" : ""}
          </label>
          <select
            id={dispSelectId}
            aria-label="Quick Closeout Disposition"
            value={disposition}
            onChange={(e) => setDisposition(e.target.value)}
            className="h-7 w-full rounded border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          >
            <option value="">Select disposition...</option>
            {selectableDispositions.map((d) => (
              <option key={d.value} value={d.value}>
                {d.label}
              </option>
            ))}
          </select>
          {dispError && (
            <div
              role="alert"
              data-testid="quick-close-disposition-error"
              className="flex items-start gap-1 text-[0.65625rem] text-warn-bright"
            >
              <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{dispError}</span>
            </div>
          )}
        </div>

        <div className="space-y-1">
          <label htmlFor={noteInputId} className="block text-[0.65625rem] font-semibold text-muted-foreground">
            Quick Note (optional)
          </label>
          <Input
            id={noteInputId}
            aria-label="Quick closeout note"
            value={quickNote}
            onChange={(e) => setQuickNote(e.target.value)}
            placeholder="Optional closeout note..."
            className="h-7 px-2 text-xs"
          />
        </div>

        <div className="flex min-w-0 flex-wrap items-center justify-between gap-1.5 border-t border-border/60 pt-2">
          <Button
            type="button"
            size="xs"
            variant="ghost"
            data-testid="quick-close-open-full-btn"
            onClick={() => {
              onClose();
              onOpenFullCloseout({ status: selectedTarget, disposition, note: quickNote });
            }}
            className="h-7 min-w-0 max-w-full shrink-0 px-2 text-[0.6875rem]"
          >
            <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="truncate">Open Full Closeout…</span>
          </Button>
          <Button
            type="button"
            size="xs"
            variant="ok"
            data-testid="quick-close-submit-btn"
            title={submitLabel}
            disabled={submitting || !selectedTarget || Boolean(dispError)}
            onClick={async () => {
              const ok = await onQuickClose({ status: selectedTarget, disposition, comment: quickNote });
              if (ok !== false) onClose();
            }}
            className="ml-auto h-7 min-w-0 max-w-full px-2.5 text-[0.6875rem]"
          >
            {submitting ? (
              <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
            ) : (
              <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
            )}
            <span className="min-w-0 truncate">{submitLabel}</span>
          </Button>
        </div>
      </div>
    </div>
  );
}
