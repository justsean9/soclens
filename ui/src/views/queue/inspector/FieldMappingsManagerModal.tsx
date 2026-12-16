import { useMemo, useState } from "react";
import { Database, Lock, Pencil, Trash2 } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../../../components/ui/dialog";
import { Input } from "../../../components/ui/input";
import type { ProviderFieldMapping } from "../../../types";

export interface FieldMappingsManagerModalProps {
  open: boolean;
  mappings: ProviderFieldMapping[];
  isAdmin: boolean;
  onClose: () => void;
  onEdit: (mapping: ProviderFieldMapping) => void;
  onDelete: (id: string) => Promise<boolean>;
}

export function FieldMappingsManagerModal({
  open,
  mappings,
  isAdmin,
  onClose,
  onEdit,
  onDelete,
}: FieldMappingsManagerModalProps) {
  const [search, setSearch] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return mappings;
    return mappings.filter(
      (m) =>
        m.field_path.toLowerCase().includes(q) ||
        m.display_label.toLowerCase().includes(q) ||
        m.provider_id.toLowerCase().includes(q) ||
        m.target_section.toLowerCase().includes(q),
    );
  }, [mappings, search]);

  if (!open) return null;

  async function handleDelete(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await onDelete(id);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) onClose(); }}>
      <DialogContent
        aria-label="Manage Shared Field Mappings"
        className="flex max-h-[80vh] w-full max-w-2xl flex-col overflow-hidden bg-popover p-4"
      >
        <DialogHeader className="border-b border-border/55 pb-2">
          <DialogTitle className="flex items-center gap-2 text-xs font-bold text-bright">
            <Database className="h-4 w-4 text-cyan-bright" />
            <span>Shared DB Field Mappings ({mappings.length})</span>
          </DialogTitle>
          <DialogDescription className="sr-only">
            Search, edit, or delete shared provider field mappings.
          </DialogDescription>
        </DialogHeader>

        <div className="flex items-center gap-2">
          <Input
            aria-label="Filter shared field mappings"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter mappings by path, label, or provider..."
            className="h-7 text-xs"
          />
        </div>

        {error && (
          <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright">
            {error}
          </div>
        )}

        <div className="sl-scroll-thin min-h-0 flex-1 overflow-auto rounded-md border border-border/60 bg-table">
          {filtered.length === 0 ? (
            <div className="p-6 text-center text-xs text-muted-foreground">
              No shared field mappings match your filter.
            </div>
          ) : (
            <table className="w-full border-collapse text-left text-[0.6875rem]">
              <caption className="sr-only">Shared database field mappings</caption>
              <thead className="sticky top-0 border-b border-border/60 bg-table-head text-[0.625rem] uppercase text-dim">
                <tr>
                  <th scope="col" className="px-2.5 py-1.5">Provider</th>
                  <th scope="col" className="px-2.5 py-1.5">Field Path</th>
                  <th scope="col" className="px-2.5 py-1.5">Label</th>
                  <th scope="col" className="px-2.5 py-1.5">Section / Type</th>
                  <th scope="col" className="px-2.5 py-1.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/45">
                {filtered.map((m) => {
                  const locked = m.locked_for_analysts && !isAdmin;
                  return (
                    <tr key={m.id} className="hover:bg-hover/70">
                      <td className="px-2.5 py-1.5 font-mono text-[0.65625rem] text-foreground">
                        {m.provider_id}
                      </td>
                      <td className="px-2.5 py-1.5 font-mono text-bright">{m.field_path}</td>
                      <td className="px-2.5 py-1.5 font-medium text-bright">
                        <span className="inline-flex items-center gap-1">
                          {m.display_label}
                          {m.locked_for_analysts && (
                            <Lock className="h-2.5 w-2.5 text-warn-bright" aria-label="Locked" />
                          )}
                        </span>
                      </td>
                      <td className="px-2.5 py-1.5">
                        <div className="flex flex-wrap gap-1">
                          <Badge variant="secondary" className="px-1.5 py-0 text-[0.59375rem]">
                            {m.target_section}
                          </Badge>
                          <Badge variant="outline" className="px-1.5 py-0 font-mono text-[0.59375rem]">
                            {m.semantic_type}
                          </Badge>
                        </div>
                      </td>
                      <td className="px-2.5 py-1.5 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            type="button"
                            size="icon"
                            variant="ghost"
                            className="h-6 w-6"
                            disabled={locked}
                            aria-label={`Edit mapping ${m.display_label}`}
                            title={locked ? "Locked by administrator" : "Edit mapping"}
                            onClick={() => onEdit(m)}
                          >
                            <Pencil className="h-3 w-3" />
                          </Button>
                          <Button
                            type="button"
                            size="icon"
                            variant="ghost"
                            className="h-6 w-6 text-destructive-bright"
                            disabled={locked || busyId === m.id}
                            aria-label={`Delete mapping ${m.display_label}`}
                            title={locked ? "Locked by administrator" : "Delete mapping"}
                            onClick={() => void handleDelete(m.id)}
                          >
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
