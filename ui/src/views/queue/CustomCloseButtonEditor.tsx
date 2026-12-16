import { useState } from "react";
import { Plus, X } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { isStatusClosed } from "../../lib/alertProviders";
import type { CustomCloseButton, ProviderDescriptor } from "../../types";

export interface CustomCloseButtonEditorProps {
  provider: ProviderDescriptor;
  onAddButton: (btn: CustomCloseButton) => void;
  onCancel: () => void;
}

const SELECT_CLS =
  "h-7 w-full rounded border border-input bg-deep px-2 text-[0.6875rem] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background";

export function CustomCloseButtonEditor({
  provider,
  onAddButton,
  onCancel,
}: CustomCloseButtonEditorProps) {
  const defaultClosedStatus =
    provider.statuses.find((s) => s.is_closed || isStatusClosed(s.value, provider))?.value ??
    provider.statuses[provider.statuses.length - 1]?.value ??
    "closed";
  const defaultDisp = provider.dispositions[0]?.value ?? "undetermined";

  const [label, setLabel] = useState("");
  const [status, setStatus] = useState(defaultClosedStatus);
  const [disposition, setDisposition] = useState(defaultDisp);
  const [tone, setTone] = useState<NonNullable<CustomCloseButton["tone"]>>("ok");
  const [defaultNote, setDefaultNote] = useState("");
  const [allProviders, setAllProviders] = useState(false);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cleanLabel = label.trim();
    if (!cleanLabel) return;
    onAddButton({
      id: `custom_btn_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      providerId: allProviders ? "*" : provider.id,
      label: cleanLabel,
      status,
      disposition,
      defaultNote: defaultNote.trim() || undefined,
      tone,
    });
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="space-y-2 rounded-md border border-cyan/40 bg-deep/85 p-2.5 text-[0.6875rem]"
    >
      <div className="flex items-center justify-between">
        <span className="font-semibold text-bright">
          New Custom Close Button ({provider.display_name})
        </span>
        <button
          type="button"
          aria-label="Cancel custom button"
          onClick={onCancel}
          className="text-dim hover:text-bright"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className="space-y-1">
          <span className="text-[0.65625rem] font-medium text-muted-foreground">Button Label *</span>
          <Input
            aria-label="Custom Button Label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="e.g. Closed - Tune Needed"
            className="h-7 text-[0.6875rem]"
            autoFocus
          />
        </label>
        <label className="space-y-1">
          <span className="text-[0.65625rem] font-medium text-muted-foreground">Tone</span>
          <select
            aria-label="Custom Button Tone"
            value={tone}
            onChange={(e) => setTone(e.target.value as NonNullable<CustomCloseButton["tone"]>)}
            className={SELECT_CLS}
          >
            <option value="ok">Positive / Benign (Green)</option>
            <option value="danger">Malicious / Escalate (Red)</option>
            <option value="warn">Caution / Tuning (Amber)</option>
            <option value="neutral">Neutral</option>
          </select>
        </label>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className="space-y-1">
          <span className="text-[0.65625rem] font-medium text-muted-foreground">Status</span>
          <select
            aria-label="Custom Button Status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className={SELECT_CLS}
          >
            {provider.statuses.map((st) => (
              <option key={st.value} value={st.value}>
                {st.label}
              </option>
            ))}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[0.65625rem] font-medium text-muted-foreground">Disposition</span>
          <select
            aria-label="Custom Button Disposition"
            value={disposition}
            onChange={(e) => setDisposition(e.target.value)}
            className={SELECT_CLS}
          >
            {provider.dispositions.map((d) => (
              <option key={d.value} value={d.value}>
                {d.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label className="block space-y-1">
        <span className="text-[0.65625rem] font-medium text-muted-foreground">
          Default Note Template (Optional)
        </span>
        <Input
          aria-label="Custom Button Default Note"
          value={defaultNote}
          onChange={(e) => setDefaultNote(e.target.value)}
          placeholder="Optional note auto-filled when clicking this button..."
          className="h-7 text-[0.6875rem]"
        />
      </label>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
        <label className="flex cursor-pointer items-center gap-1.5 text-[0.65625rem] text-muted-foreground">
          <Checkbox
            checked={allProviders}
            onChange={(e) => setAllProviders(e.target.checked)}
          />
          <span>Show on all providers</span>
        </label>
        <div className="flex items-center gap-1.5">
          <Button type="button" size="xs" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
          <Button type="submit" size="xs" variant="cyan" disabled={!label.trim()}>
            <Plus className="h-3 w-3" />Save Custom Button
          </Button>
        </div>
      </div>
    </form>
  );
}
