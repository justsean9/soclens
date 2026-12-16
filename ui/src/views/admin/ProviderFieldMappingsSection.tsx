import { useMemo, useState } from "react";
import { Database, Lock, Plus, RefreshCw, Trash2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { useProviderFieldMappings } from "../../hooks/useProviderFieldMappings";
import type { ProviderDescriptor, ProviderFieldMapping } from "../../types";
import { FieldMappingPopover } from "../queue/inspector/FieldMappingPopover";

export interface ProviderFieldMappingsSectionProps {
  backend: string;
  providers: ProviderDescriptor[];
  isAdmin: boolean;
  onStatus?: (msg: string) => void;
}

export function ProviderFieldMappingsSection({
  backend,
  providers,
  isAdmin,
  onStatus,
}: ProviderFieldMappingsSectionProps) {
  const { allMappings, loading, upsertMapping, deleteMapping, reload } = useProviderFieldMappings();
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState<{
    providerId: string;
    fieldPath: string;
    existing?: ProviderFieldMapping;
  } | null>(null);
  const [newPath, setNewPath] = useState("");
  const [newProvider, setNewProvider] = useState("*");

  const filtered = allMappings.filter((m) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      m.provider_id.toLowerCase().includes(q) ||
      m.field_path.toLowerCase().includes(q) ||
      m.display_label.toLowerCase().includes(q)
    );
  });

  const providerOptions = useMemo<ComboboxOption[]>(
    () => [
      { value: "*", label: "All Providers (*)", keywords: ["all", "global", "*"] },
      ...providers.map((p) => ({
        value: p.id,
        label: `${p.display_name} (${p.id})`,
        group: p.category.replace(/_/g, " "),
        keywords: [p.id, p.display_name, p.short_badge],
      })),
    ],
    [providers],
  );

  return (
    <Card className="sl-card space-y-3 border-border/60 bg-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Database className="h-3.5 w-3.5 text-cyan-bright" />
          <strong className="text-xs text-bright">
            Shared Provider Field Mappings
          </strong>
          <Badge variant={backend === "postgres" ? "cyan" : "secondary"}>{backend}</Badge>
          <Badge variant={allMappings.length > 0 ? "ok" : "secondary"}>
            {allMappings.length} Mapping{allMappings.length === 1 ? "" : "s"}
          </Badge>
        </div>
        <Button type="button" variant="outline" size="xs" disabled={loading} onClick={() => void reload()}>
          <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
          Reload
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-md bg-surface p-2.5">
        <div className="w-full sm:w-64">
          <SearchableCombobox
            ariaLabel="Mapping Provider"
            value={newProvider}
            options={providerOptions}
            onValueChange={setNewProvider}
            placeholder="Select provider..."
            searchPlaceholder="Search providers..."
            emptyMessage="No matching providers."
          />
        </div>
        <Input
          value={newPath}
          onChange={(e) => setNewPath(e.target.value)}
          placeholder="JSON field path (e.g. tenant_code or custom.bunit)..."
          className="h-7 flex-1 font-mono text-[0.6875rem]"
        />
        <Button
          type="button"
          size="xs"
          variant="ok"
          disabled={!newPath.trim()}
          onClick={() => {
            setEditing({ providerId: newProvider, fieldPath: newPath.trim() });
            setNewPath("");
          }}
        >
          <Plus className="h-3 w-3" />
          Map Field
        </Button>
      </div>

      <Input
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        placeholder="Filter mappings..."
        className="h-7 text-[0.6875rem]"
      />

      {filtered.length === 0 ? (
        <div className="rounded border border-dashed border-border p-3 text-center text-[0.6875rem] text-muted-foreground">
          No shared field mappings defined yet. Map any unmapped field from the Alert Inspector or above.
        </div>
      ) : (
        <div className="sl-table-surface max-h-56 overflow-auto rounded-md border border-border/60 bg-table">
          <table className="w-full border-collapse text-left text-[0.6875rem]">
            <caption className="sr-only">Shared provider field mappings</caption>
            <thead className="sticky top-0 border-b border-border/60 bg-table-head text-[0.625rem] uppercase text-dim">
              <tr>
                <th scope="col" className="px-2.5 py-1.5">Provider</th>
                <th scope="col" className="px-2.5 py-1.5">Path</th>
                <th scope="col" className="px-2.5 py-1.5">Label</th>
                <th scope="col" className="px-2.5 py-1.5">Target</th>
                <th scope="col" className="px-2.5 py-1.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/45">
              {filtered.map((m) => (
                <tr key={m.id} className="hover:bg-hover/70">
                  <td className="px-2.5 py-1.5 font-mono text-foreground">{m.provider_id}</td>
                  <td className="px-2.5 py-1.5 font-mono text-bright">{m.field_path}</td>
                  <td className="px-2.5 py-1.5 text-bright">
                    <span className="inline-flex items-center gap-1">
                      {m.display_label}
                      {m.locked_for_analysts && <Lock className="h-2.5 w-2.5 text-warn-bright" />}
                    </span>
                  </td>
                  <td className="px-2.5 py-1.5">
                    <Badge variant="secondary" className="px-1.5 py-0 text-[0.59375rem]">
                      {m.target_section} / {m.semantic_type}
                    </Badge>
                  </td>
                  <td className="px-2.5 py-1.5 text-right">
                    <div className="inline-flex items-center gap-1">
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        onClick={() =>
                          setEditing({
                            providerId: m.provider_id,
                            fieldPath: m.field_path,
                            existing: m,
                          })
                        }
                      >
                        Edit
                      </Button>
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        className="h-6 w-6 text-destructive-bright"
                        aria-label={`Delete mapping ${m.field_path}`}
                        onClick={() =>
                          void deleteMapping(m.id)
                            .then(() => {
                              onStatus?.(`Deleted field mapping '${m.field_path}'.`);
                            })
                            .catch((err) => {
                              onStatus?.(`Failed to delete field mapping: ${String(err)}`);
                            })
                        }
                      >
                        <Trash2 className="h-3 w-3" />
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {editing && (
        <FieldMappingPopover
          open
          providerId={editing.providerId}
          providerDisplayName={
            providers.find((p) => p.id === editing.providerId)?.display_name ?? editing.providerId
          }
          fieldPath={editing.fieldPath}
          existing={editing.existing}
          isAdmin={isAdmin}
          onClose={() => setEditing(null)}
          onSave={async (inp) => {
            const saved = await upsertMapping(inp);
            onStatus?.(`Saved shared mapping '${saved.field_path}' -> '${saved.display_label}'.`);
          }}
        />
      )}
    </Card>
  );
}
