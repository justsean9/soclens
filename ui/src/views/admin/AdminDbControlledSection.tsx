import { useCallback, useEffect, useMemo, useState } from "react";
import { Database, Lock, RefreshCw, Trash2, Unlock } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import type { AdminControlledSettingItem, SanitizedSettingItem } from "../../types";
import { ALL_INTEGRATION_IDS, INTEGRATION_ENABLED_KEYS } from "../settings/integrationCatalog";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";

interface AdminDbControlledSectionProps {
  backend: string;
  targetProfile: string;
  settingSpecs: SanitizedSettingItem[];
  enabledIntegrations?: ReadonlySet<string>;
  showTechnicalKeys?: boolean;
  onChanged: (message: string) => Promise<void>;
  onStatus: (msg: string) => void;
}

export function AdminDbControlledSection({
  backend,
  targetProfile,
  settingSpecs,
  enabledIntegrations,
  showTechnicalKeys = false,
  onChanged,
  onStatus,
}: AdminDbControlledSectionProps) {
  const [rows, setRows] = useState<AdminControlledSettingItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const [keyInput, setKeyInput] = useState("");
  const [valueInput, setValueInput] = useState("");
  const [categoryInput, setCategoryInput] = useState("general");
  const [isSensitive, setIsSensitive] = useState(false);
  const [lockedForAnalysts, setLockedForAnalysts] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const loadRows = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const list = await soclensApi.listAdminControlledSettings(targetProfile);
      setRows(Array.isArray(list) ? list : []);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, [targetProfile]);

  useEffect(() => {
    void loadRows();
  }, [loadRows]);

  function handleSelectSpecKey(rawKey: string) {
    setKeyInput(rawKey);
    const spec = settingSpecs.find((s) => s.key === rawKey.trim());
    if (spec) {
      setCategoryInput(spec.category);
      setIsSensitive(spec.secret);
    }
  }

  function handleEditRow(row: AdminControlledSettingItem) {
    setKeyInput(row.key);
    setCategoryInput(row.category || "general");
    setIsSensitive(row.is_sensitive);
    setLockedForAnalysts(row.locked_for_analysts);
    setValueInput(row.is_sensitive ? "" : row.value_display);
  }

  async function handleUpsert() {
    setActionError(null);
    setActionSuccess(null);
    const cleanKey = keyInput.trim();
    if (!cleanKey) {
      const msg = "Setting key is required to save a DB-controlled setting.";
      setActionError(msg);
      onStatus(msg);
      return;
    }
    const existing = rows.find((r) => r.key === cleanKey);
    const effectiveVal =
      valueInput.trim() === "" && existing?.is_sensitive ? "********" : valueInput.trim();
    if (!effectiveVal) {
      const msg = "Enter a value for the DB-controlled setting.";
      setActionError(msg);
      onStatus(msg);
      return;
    }
    setSubmitting(true);
    try {
      const updated = await soclensApi.upsertAdminControlledSetting({
        profile: targetProfile,
        key: cleanKey,
        value: effectiveVal,
        category: categoryInput.trim() || "general",
        isSensitive,
        lockedForAnalysts,
      });
      if (Array.isArray(updated)) setRows(updated);
      else await loadRows();
      setKeyInput("");
      setValueInput("");
      const okMsg = `Saved DB-controlled setting '${cleanKey}' (${lockedForAnalysts ? "locked" : "unlocked"}).`;
      setActionSuccess(okMsg);
      await onChanged(okMsg);
    } catch (err) {
      const msg = `Failed to save DB-controlled setting: ${String(err)}`;
      setActionError(msg);
      onStatus(msg);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleToggleLock(row: AdminControlledSettingItem, nextLocked: boolean) {
    setBusyKey(row.key);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await soclensApi.upsertAdminControlledSetting({
        profile: targetProfile,
        key: row.key,
        value: row.is_sensitive ? "********" : row.value_display,
        category: row.category || "general",
        isSensitive: row.is_sensitive,
        lockedForAnalysts: nextLocked,
      });
      if (Array.isArray(updated)) setRows(updated);
      else await loadRows();
      const okMsg = `Updated analyst lock for '${row.key}' -> ${nextLocked ? "LOCKED" : "UNLOCKED"}.`;
      setActionSuccess(okMsg);
      await onChanged(okMsg);
    } catch (err) {
      const msg = `Failed to toggle lock for '${row.key}': ${String(err)}`;
      setActionError(msg);
      onStatus(msg);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleDelete(key: string) {
    setBusyKey(key);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await soclensApi.deleteAdminControlledSetting(key, targetProfile);
      if (Array.isArray(updated)) setRows(updated);
      else await loadRows();
      const okMsg = `Removed DB-controlled setting '${key}'.`;
      setActionSuccess(okMsg);
      await onChanged(okMsg);
    } catch (err) {
      const msg = `Failed to delete DB-controlled setting '${key}': ${String(err)}`;
      setActionError(msg);
      onStatus(msg);
    } finally {
      setBusyKey(null);
    }
  }

  const settingKeyOptions = useMemo<ComboboxOption[]>(() => {
    const filtered = settingSpecs.filter(
      (s) =>
        !enabledIntegrations ||
        !ALL_INTEGRATION_IDS.has(s.category) ||
        enabledIntegrations.has(s.category) ||
        INTEGRATION_ENABLED_KEYS.has(s.key),
    );
    const opts: ComboboxOption[] = filtered.map((s) => ({
      value: s.key,
      label: s.label ? `${s.label} (${s.key})` : s.key,
      description: s.key,
      group: s.category || "general",
      keywords: [s.key, s.label, s.category],
    }));
    const trimmed = keyInput.trim();
    if (trimmed && !opts.some((o) => o.value === trimmed)) {
      opts.unshift({ value: trimmed, label: trimmed });
    }
    return opts;
  }, [settingSpecs, enabledIntegrations, keyInput]);

  const categoryOptions = useMemo<ComboboxOption[]>(() => {
    const cats = new Set<string>(["general"]);
    for (const s of settingSpecs) {
      if (s.category) cats.add(s.category);
    }
    if (categoryInput.trim()) cats.add(categoryInput.trim());
    return Array.from(cats)
      .sort()
      .map((cat) => ({
        value: cat,
        label: cat.replace(/_/g, " "),
        keywords: [cat],
      }));
  }, [settingSpecs, categoryInput]);

  return (
    <Card className="sl-card space-y-3 border-border/60 bg-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Database className="h-3.5 w-3.5 text-cyan-bright" />
          <strong className="text-xs text-bright">
            DB-Controlled Organization Settings
            {showTechnicalKeys && (
              <span className="ml-1.5 font-mono text-[0.65625rem] font-normal text-dim">
                (admin_controlled_settings)
              </span>
            )}
          </strong>
          <Badge variant={backend === "postgres" ? "cyan" : "secondary"}>
            {backend}
          </Badge>
          <Badge variant={rows.length > 0 ? "ok" : "secondary"}>
            {rows.length} Row{rows.length === 1 ? "" : "s"}
          </Badge>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={loading}
          onClick={() => void loadRows()}
        >
          <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
          {loading ? "Loading..." : "Reload DB Rows"}
        </Button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-1.5 text-xs text-destructive-bright"
        >
          <span>Failed to load admin_controlled_settings: {error}</span>
          <Button type="button" variant="outline" size="xs" onClick={() => void loadRows()}>
            Retry
          </Button>
        </div>
      )}

      <SettingsFeedbackBanner
        error={actionError}
        success={actionSuccess}
        onDismissError={() => setActionError(null)}
        onDismissSuccess={() => setActionSuccess(null)}
      />

      <div className="grid grid-cols-1 gap-2 rounded-md bg-surface p-2.5 md:grid-cols-12">
        <div className="md:col-span-3">
          <SearchableCombobox
            ariaLabel="Admin DB Setting Key"
            value={keyInput}
            options={settingKeyOptions}
            onValueChange={handleSelectSpecKey}
            placeholder="Select setting key..."
            searchPlaceholder="Search setting keys..."
            emptyMessage="No matching setting keys."
          />
        </div>
        <div className="md:col-span-4">
          <Input
            aria-label="Admin DB Setting Value"
            type={isSensitive ? "password" : "text"}
            value={valueInput}
            onChange={(e) => setValueInput(e.target.value)}
            placeholder={
              isSensitive
                ? "Enter secret value (blank keeps existing when editing)"
                : "Enter value..."
            }
            className="h-8 font-mono text-[0.6875rem]"
          />
        </div>
        <div className="md:col-span-2">
          <SearchableCombobox
            ariaLabel="Admin DB Setting Category"
            value={categoryInput}
            options={categoryOptions}
            onValueChange={setCategoryInput}
            placeholder="Category..."
            searchPlaceholder="Search categories..."
            emptyMessage="No matching categories."
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 md:col-span-3">
          <label className="flex cursor-pointer items-center gap-1 text-[0.65625rem] text-muted-foreground">
            <Switch checked={isSensitive} onCheckedChange={setIsSensitive} />
            <span>Secret</span>
          </label>
          <label className="flex cursor-pointer items-center gap-1 text-[0.65625rem] text-muted-foreground">
            <Switch checked={lockedForAnalysts} onCheckedChange={setLockedForAnalysts} />
            <span>Lock</span>
          </label>
          <Button
            type="button"
            variant="ok"
            size="xs"
            disabled={submitting}
            onClick={() => void handleUpsert()}
          >
            {submitting ? "Saving..." : "Push to DB"}
          </Button>
        </div>
      </div>

      {rows.length === 0 ? (
        <div className="rounded border border-dashed border-border p-3 text-center text-[0.6875rem] text-muted-foreground">
          {loading
            ? "Loading admin_controlled_settings from database..."
            : "No DB-controlled setting rows stored yet. Add a connector URL or API key above to distribute to all analysts."}
        </div>
      ) : (
        <div className="sl-table-surface max-h-64 overflow-auto rounded-md border border-border/60 bg-table">
          <table className="w-full border-collapse text-left text-[0.6875rem]">
            <caption className="sr-only">Database-controlled organization settings</caption>
            <thead className="sticky top-0 border-b border-border/60 bg-table-head text-[0.625rem] uppercase text-dim">
              <tr>
                <th scope="col" className="px-2.5 py-1.5">Key</th>
                <th scope="col" className="px-2.5 py-1.5">Category</th>
                <th scope="col" className="px-2.5 py-1.5">Value</th>
                <th scope="col" className="px-2.5 py-1.5">Analyst Lock</th>
                <th scope="col" className="px-2.5 py-1.5">Updated By</th>
                <th scope="col" className="px-2.5 py-1.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/45">
              {rows.map((row) => (
                <tr key={row.key} className="transition-colors hover:bg-hover/75">
                  <td className="px-2.5 py-1.5 font-mono font-semibold text-bright">
                    {row.key}
                    {row.is_sensitive && (
                      <Badge variant="warn" className="ml-1.5 px-1 py-0 text-[0.5625rem]">
                        SECRET
                      </Badge>
                    )}
                  </td>
                  <td className="px-2.5 py-1.5 text-muted-foreground">{row.category || "general"}</td>
                  <td className="max-w-[220px] truncate px-2.5 py-1.5 font-mono text-foreground" title={row.value_display}>
                    {row.value_display || (row.configured ? "********" : "—")}
                  </td>
                  <td className="px-2.5 py-1.5">
                    <button
                      type="button"
                      disabled={busyKey === row.key}
                      onClick={() => void handleToggleLock(row, !row.locked_for_analysts)}
                      className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[0.625rem] hover:bg-accent"
                    >
                      {row.locked_for_analysts ? (
                        <>
                          <Lock className="h-2.5 w-2.5 text-warn-bright" />
                          <span className="text-warn-bright">Locked</span>
                        </>
                      ) : (
                        <>
                          <Unlock className="h-2.5 w-2.5 text-ok-bright" />
                          <span className="text-ok-bright">Editable</span>
                        </>
                      )}
                    </button>
                  </td>
                  <td className="px-2.5 py-1.5 text-dim">{row.updated_by || "admin"}</td>
                  <td className="px-2.5 py-1.5 text-right">
                    <div className="inline-flex items-center gap-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => handleEditRow(row)}
                      >
                        Edit
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6 text-destructive-bright"
                        disabled={busyKey === row.key}
                        aria-label={`Delete DB setting ${row.key}`}
                        onClick={() => void handleDelete(row.key)}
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
    </Card>
  );
}
