import { useEffect, useState } from "react";
import { Lock, Save } from "lucide-react";
import { Button } from "../../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../../../components/ui/dialog";
import { Input } from "../../../components/ui/input";
import { Switch } from "../../../components/ui/switch";
import type {
  FieldSemanticType,
  FieldTargetSection,
  ProviderFieldMapping,
  UpsertProviderFieldMappingInput,
} from "../../../types";

export const TARGET_SECTION_OPTIONS: Array<{ value: FieldTargetSection; label: string }> = [
  { value: "overview", label: "Overview" },
  { value: "telemetry", label: "Telemetry" },
  { value: "entities", label: "Entities / IOCs" },
  { value: "risk_mitre", label: "Risk & MITRE" },
  { value: "compliance", label: "Compliance" },
  { value: "custom_pinned", label: "Pinned Custom Fields" },
  { value: "hidden_internal", label: "Hide in Internal Metadata" },
];

export const SEMANTIC_TYPE_OPTIONS: Array<{ value: FieldSemanticType; label: string }> = [
  { value: "plain", label: "Plain Text" },
  { value: "badge", label: "Status / Tag Badge" },
  { value: "ioc_ip", label: "IOC: IP Address" },
  { value: "ioc_domain", label: "IOC: Domain" },
  { value: "ioc_user", label: "IOC: User / Account" },
  { value: "ioc_host", label: "IOC: Hostname / Asset" },
  { value: "ioc_hash", label: "IOC: File Hash" },
  { value: "ioc_url", label: "IOC: URL" },
  { value: "tenant", label: "Tenant / Customer" },
  { value: "query", label: "Search Query / Command" },
  { value: "timestamp", label: "Timestamp" },
  { value: "ticket_ref", label: "Ticket / Case Ref" },
  { value: "json_block", label: "Formatted Code / JSON" },
];

export interface FieldMappingPopoverProps {
  open: boolean;
  providerId: string;
  providerDisplayName: string;
  fieldPath: string;
  existing?: ProviderFieldMapping;
  isAdmin: boolean;
  onClose: () => void;
  onSave: (input: UpsertProviderFieldMappingInput) => Promise<unknown>;
}

export function FieldMappingPopover({
  open,
  providerId,
  providerDisplayName,
  fieldPath,
  existing,
  isAdmin,
  onClose,
  onSave,
}: FieldMappingPopoverProps) {
  const [scopeProvider, setScopeProvider] = useState(existing?.provider_id ?? providerId);
  const [displayLabel, setDisplayLabel] = useState(
    existing?.display_label ?? (fieldPath.split(".").pop() || fieldPath),
  );
  const [targetSection, setTargetSection] = useState<string>(existing?.target_section ?? "overview");
  const [semanticType, setSemanticType] = useState<string>(existing?.semantic_type ?? "plain");
  const [description, setDescription] = useState(existing?.description ?? "");
  const [lockedForAnalysts, setLockedForAnalysts] = useState(existing?.locked_for_analysts ?? false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setScopeProvider(existing?.provider_id ?? providerId);
    setDisplayLabel(existing?.display_label ?? (fieldPath.split(".").pop() || fieldPath));
    setTargetSection(existing?.target_section ?? "overview");
    setSemanticType(existing?.semantic_type ?? "plain");
    setDescription(existing?.description ?? "");
    setLockedForAnalysts(existing?.locked_for_analysts ?? false);
    setError(null);
  }, [open, providerId, fieldPath, existing]);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await onSave({
        id: existing?.id,
        provider_id: scopeProvider,
        field_path: fieldPath,
        display_label: displayLabel,
        target_section: targetSection,
        semantic_type: semanticType,
        description,
        locked_for_analysts: isAdmin ? lockedForAnalysts : false,
      });
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) onClose(); }}>
      <DialogContent
        aria-label={`Map Field ${fieldPath}`}
        className="flex max-h-[90vh] max-w-md flex-col overflow-hidden bg-popover p-4"
      >
        <DialogHeader className="border-b border-border/55 pb-2">
          <DialogTitle className="text-xs font-bold text-bright">
            {existing ? "Edit Shared Field Mapping" : "Map Field for Team DB"}
            <span className="sr-only"> — Map Field {fieldPath}</span>
          </DialogTitle>
          <DialogDescription className="font-mono text-[0.65625rem] text-cyan-bright">
            {fieldPath}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="min-h-0 flex-1 space-y-3 overflow-y-auto pt-1 text-xs">
          {error && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright">
              {error}
            </div>
          )}

          <div className="space-y-1">
            <label htmlFor="pfm-display-label" className="text-[0.65625rem] font-semibold uppercase tracking-wider text-dim">
              Display Label
            </label>
            <Input
              id="pfm-display-label"
              value={displayLabel}
              onChange={(e) => setDisplayLabel(e.target.value)}
              placeholder="e.g. Tenant FI"
              required
              className="h-8 text-xs"
            />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <label htmlFor="pfm-target-section" className="text-[0.65625rem] font-semibold uppercase tracking-wider text-dim">
                Target Section
              </label>
              <select
                id="pfm-target-section"
                aria-label="Target Section"
                value={targetSection}
                onChange={(e) => setTargetSection(e.target.value)}
                className="h-8 w-full rounded-md border border-border bg-deep px-2 text-xs text-foreground"
              >
                {TARGET_SECTION_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="pfm-semantic-type" className="text-[0.65625rem] font-semibold uppercase tracking-wider text-dim">
                Semantic Type
              </label>
              <select
                id="pfm-semantic-type"
                aria-label="Semantic Type"
                value={semanticType}
                onChange={(e) => setSemanticType(e.target.value)}
                className="h-8 w-full rounded-md border border-border bg-deep px-2 text-xs text-foreground"
              >
                {SEMANTIC_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-[0.65625rem] font-semibold uppercase tracking-wider text-dim">
              Provider Scope
            </label>
            <select
              aria-label="Provider Scope"
              value={scopeProvider}
              onChange={(e) => setScopeProvider(e.target.value)}
              className="h-8 w-full rounded-md border border-border bg-deep px-2 text-xs text-foreground"
            >
              <option value={providerId}>{providerDisplayName} ({providerId})</option>
              <option value="*">All Providers (*)</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[0.65625rem] font-semibold uppercase tracking-wider text-dim">
              Notes (Optional)
            </label>
            <Input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Analyst guidance for this field..."
              className="h-8 text-xs"
            />
          </div>

          {isAdmin && (
            <label className="flex cursor-pointer items-center justify-between rounded border border-border/60 bg-surface px-2.5 py-2">
              <span className="inline-flex items-center gap-1.5 text-[0.6875rem] font-medium text-foreground">
                <Lock className="h-3 w-3 text-warn-bright" />
                Lock mapping for non-admin analysts
              </span>
              <Switch checked={lockedForAnalysts} onCheckedChange={setLockedForAnalysts} />
            </label>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <Button type="button" size="xs" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" size="xs" variant="ok" disabled={saving}>
              <Save className="h-3 w-3" />
              {saving ? "Saving..." : "Save to Shared DB"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
