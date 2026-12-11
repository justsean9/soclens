import type {
  AlertQueueItem,
  ProviderDescriptor,
  ServiceNowRecordTable,
} from "../../types";

export const TRIO_SELECT_CLS =
  "h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background";

export function buildDefaultEscalationSummary(alert: AlertQueueItem, closeoutNote?: string): string {
  const note = (closeoutNote ?? "").trim();
  if (note) return note;
  const draft = alert.ai_triage?.draft_closeout_note?.trim();
  if (draft) return draft;
  const iocs = alert.entities.slice(0, 5).join(", ");
  return [
    `${alert.external_id} (${alert.severity.toUpperCase()}): ${alert.title}`,
    alert.tenant_id ? `Tenant: ${alert.tenant_id}` : "",
    alert.summary || "",
    iocs ? `Entities: ${iocs}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

export interface TrioDialogSharedProps {
  open: boolean;
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  defaultTable?: ServiceNowRecordTable;
  defaultCloseSource?: boolean;
  onOpenChange: (open: boolean) => void;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}
