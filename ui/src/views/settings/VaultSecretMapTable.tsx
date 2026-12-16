import { useMemo, useState } from "react";
import { Code2, Plus, Trash2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { Textarea } from "../../components/ui/textarea";

export interface SecretKeyMetadata {
  key: string;
  label: string;
  category: string;
}

export interface VaultMapRow {
  id: string;
  key: string;
  path: string;
}

/**
 * Parse a backend `vault_secret_map` value (comma-separated, newline-separated, or flat JSON object)
 * into structured key/path rows without altering stored paths.
 */
export function parseVaultSecretMap(raw: string): VaultMapRow[] {
  const trimmed = (raw || "").trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return Object.entries(parsed).map(([k, v], idx) => ({
          id: `row_${idx}_${k}`,
          key: k.trim(),
          path: typeof v === "string" ? v.trim() : String(v ?? "").trim(),
        }));
      }
    } catch {
      // Fall through to comma/newline parsing
    }
  }

  const rows: VaultMapRow[] = [];
  const entries = trimmed.split(/[\n,]+/);
  entries.forEach((entry, idx) => {
    const clean = entry.trim();
    if (!clean) return;
    const eqIdx = clean.indexOf("=");
    if (eqIdx === -1) {
      rows.push({ id: `row_${idx}`, key: clean, path: "" });
    } else {
      rows.push({
        id: `row_${idx}`,
        key: clean.slice(0, eqIdx).trim(),
        path: clean.slice(eqIdx + 1).trim(),
      });
    }
  });
  return rows;
}

/**
 * Serialize structured rows back to canonical comma-separated `key=path` format expected by Rust backend.
 */
export function serializeVaultSecretMap(rows: VaultMapRow[]): string {
  return rows
    .map((r) => ({ key: r.key.trim(), path: r.path.trim() }))
    .filter((r) => r.key.length > 0 || r.path.length > 0)
    .map((r) => `${r.key}=${r.path}`)
    .join(", ");
}

interface VaultSecretMapTableProps {
  value: string;
  disabled?: boolean;
  secretKeySuggestions?: string[];
  secretKeyMetadata?: readonly SecretKeyMetadata[];
  onChange: (nextSerialized: string) => void;
}

export function VaultSecretMapTable({
  value,
  disabled = false,
  secretKeySuggestions = [],
  secretKeyMetadata = [],
  onChange,
}: VaultSecretMapTableProps) {
  const [rawMode, setRawMode] = useState(false);
  const [draftRows, setDraftRows] = useState<VaultMapRow[]>(() => parseVaultSecretMap(value));
  const [lastExternalValue, setLastExternalValue] = useState(value);

  if (value !== lastExternalValue) {
    setLastExternalValue(value);
    const serializedCurrent = serializeVaultSecretMap(draftRows);
    if (value.trim() !== serializedCurrent.trim()) {
      setDraftRows(parseVaultSecretMap(value));
    }
  }

  const keyOptions = useMemo<ComboboxOption[]>(() => {
    const seen = new Set<string>();
    const opts: ComboboxOption[] = [];
    for (const meta of secretKeyMetadata) {
      if (!meta.key || seen.has(meta.key)) continue;
      seen.add(meta.key);
      opts.push({
        value: meta.key,
        label: meta.label ? `${meta.label} (${meta.key})` : meta.key,
        description: meta.key,
        group: meta.category || undefined,
        keywords: [meta.key, meta.label, meta.category],
      });
    }
    for (const k of Array.from(new Set(secretKeySuggestions)).sort()) {
      if (!k || seen.has(k)) continue;
      seen.add(k);
      opts.push({ value: k, label: k });
    }
    return opts;
  }, [secretKeyMetadata, secretKeySuggestions]);

  function commitRows(nextRows: VaultMapRow[]) {
    setDraftRows(nextRows);
    const serialized = serializeVaultSecretMap(nextRows);
    setLastExternalValue(serialized);
    onChange(serialized);
  }

  function handleUpdateRow(index: number, patch: Partial<Pick<VaultMapRow, "key" | "path">>) {
    const next = draftRows.map((row, i) => (i === index ? { ...row, ...patch } : row));
    commitRows(next);
  }

  function handleAddRow() {
    const next = [
      ...draftRows,
      { id: `row_${Date.now()}_${draftRows.length}`, key: "", path: "pam://" },
    ];
    setDraftRows(next);
  }

  function handleRemoveRow(index: number) {
    const next = draftRows.filter((_, i) => i !== index);
    commitRows(next);
  }

  return (
    <div className="space-y-2.5 rounded-lg border border-border/60 bg-surface/60 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <strong className="text-xs text-bright">Secret Path Mappings</strong>
            <Badge variant="secondary" className="font-mono text-[0.625rem]">
              {draftRows.filter((r) => r.key.trim()).length} mapped
            </Badge>
          </div>
          <p className="text-[0.6875rem] text-muted-foreground">
            Map SOCLens setting keys to PAM / Vault secret paths (for example{" "}
            <code className="font-mono text-[0.65625rem]">splunk_token → pam://secret/soc/splunk</code>).
          </p>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => setRawMode((prev) => !prev)}
            aria-pressed={rawMode}
          >
            <Code2 className="h-3 w-3" aria-hidden="true" />
            {rawMode ? "Structured Table" : "Raw Text"}
          </Button>
          {!rawMode && !disabled && (
            <Button type="button" variant="outline" size="xs" onClick={handleAddRow}>
              <Plus className="h-3 w-3" aria-hidden="true" />
              Add Mapping
            </Button>
          )}
        </div>
      </div>

      {rawMode ? (
        <Textarea
          aria-label="Vault secret mapping raw value"
          className="min-h-[84px] font-mono text-xs"
          disabled={disabled}
          value={value}
          onChange={(e) => {
            setLastExternalValue(e.target.value);
            setDraftRows(parseVaultSecretMap(e.target.value));
            onChange(e.target.value);
          }}
          placeholder="splunk_token=pam://secret/soc/splunk, s1_api_token=pam://secret/soc/s1"
        />
      ) : (
        <>
          {draftRows.length === 0 ? (
            <div className="flex items-center justify-between rounded-md border border-dashed border-border/70 px-3 py-2.5 text-xs text-muted-foreground">
              <span>No PAM secret mappings configured yet.</span>
              {!disabled && (
                <Button type="button" variant="outline" size="xs" onClick={handleAddRow}>
                  <Plus className="h-3 w-3" aria-hidden="true" />
                  Add First Mapping
                </Button>
              )}
            </div>
          ) : (
            <div className="space-y-1.5">
              <div className="grid grid-cols-[minmax(160px,1fr)_minmax(200px,1.5fr)_auto] gap-2 px-1 text-[0.65625rem] font-semibold uppercase tracking-wide text-dim">
                <span>Setting Key</span>
                <span>PAM / Vault Path</span>
                <span className="sr-only">Actions</span>
              </div>
              {draftRows.map((row, idx) => {
                const rowOptions =
                  row.key && !keyOptions.some((o) => o.value === row.key)
                    ? [{ value: row.key, label: row.key }, ...keyOptions]
                    : keyOptions;
                return (
                  <div
                    key={row.id}
                    className="grid grid-cols-[minmax(160px,1fr)_minmax(200px,1.5fr)_auto] items-center gap-2"
                  >
                    <SearchableCombobox
                      ariaLabel={`Mapping ${idx + 1} setting key`}
                      value={row.key}
                      options={rowOptions}
                      disabled={disabled}
                      placeholder="Select secret key..."
                      searchPlaceholder="Search secret setting keys..."
                      emptyMessage="No matching secret keys."
                      onValueChange={(nextKey) => handleUpdateRow(idx, { key: nextKey })}
                    />
                    <Input
                      aria-label={`Mapping ${idx + 1} secret path`}
                      className="h-8 font-mono text-xs"
                      disabled={disabled}
                      value={row.path}
                      onChange={(e) => handleUpdateRow(idx, { path: e.target.value })}
                      placeholder="pam://secret/soc/splunk#token"
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={disabled}
                      aria-label={`Remove mapping ${row.key || idx + 1}`}
                      onClick={() => handleRemoveRow(idx)}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-muted-foreground hover:text-destructive-bright" />
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
