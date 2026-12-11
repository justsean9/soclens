import { useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { soclensApi } from "../../ipc/client";
import { describeSettingSource, isMaskedSecretPlaceholder } from "../../lib/settingsUtils";
import type {
  BootstrapState,
  DatabaseConnectionTestResult,
  SanitizedSettingItem,
} from "../../types";

interface DatabaseSettingsSectionProps {
  items: SanitizedSettingItem[];
  draft: Record<string, string>;
  targetProfile: string;
  clearKeys: string[];
  allowLocked?: boolean;
  onChange: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onApplied: (next: BootstrapState, message: string) => Promise<void>;
  onStatus: (msg: string) => void;
}

export function DatabaseSettingsSection({
  items,
  draft,
  targetProfile,
  clearKeys,
  allowLocked = false,
  onChange,
  onClearKey,
  onApplied,
  onStatus,
}: DatabaseSettingsSectionProps) {
  const [showDsn, setShowDsn] = useState(false);
  const [testing, setTesting] = useState(false);
  const [applying, setApplying] = useState(false);
  const [testResult, setTestResult] = useState<DatabaseConnectionTestResult | null>(null);

  const backend = (draft.db_backend || "sqlite").trim().toLowerCase() || "sqlite";
  const dsnVal = draft.db_dsn ?? "";
  const backendSpec = items.find((it) => it.key === "db_backend");
  const dsnSpec = items.find((it) => it.key === "db_dsn");
  const backendMeta = backendSpec ? describeSettingSource(backendSpec) : null;
  const dsnMeta = dsnSpec ? describeSettingSource(dsnSpec) : null;
  const backendLocked = Boolean(backendMeta?.isLocked && !allowLocked);
  const dsnLocked = Boolean(dsnMeta?.isLocked && !allowLocked);
  const isMaskedPlaceholder = isMaskedSecretPlaceholder(dsnVal);
  const dsnCleared = clearKeys.includes("db_dsn");
  const hasStoredDsn = Boolean(dsnSpec?.configured && !dsnCleared);

  async function handleTestDb() {
    setTesting(true);
    try {
      const argDsn =
        backend === "postgres" && dsnVal.trim() && !isMaskedPlaceholder
          ? dsnVal.trim()
          : undefined;
      const res = await soclensApi.testDatabaseConnection(argDsn, backend);
      setTestResult(res);
      onStatus(res.detail);
    } catch (err) {
      const msg = String(err);
      setTestResult({ ok: false, dialect: backend, detail: msg });
      onStatus(msg);
    } finally {
      setTesting(false);
    }
  }

  async function handleSaveAndApplyDsn() {
    setApplying(true);
    try {
      let applyMsg = "Database configuration saved.";
      const trimmedDsn = dsnVal.trim();
      const hasNewDsn = Boolean(trimmedDsn && !isMaskedPlaceholder);

      if (backend === "sqlite") {
        applyMsg = await soclensApi.configureDatabaseBackend(undefined);
      } else if (hasNewDsn) {
        applyMsg = await soclensApi.configureDatabaseBackend(trimmedDsn);
      } else if (isMaskedPlaceholder || hasStoredDsn) {
        applyMsg = "PostgreSQL DSN preserved from encrypted store.";
      } else {
        throw new Error("PostgreSQL DSN is required when db_backend is postgres.");
      }

      // Send ONLY database keys so we never clobber unrelated hydrated API keys
      const updates: Record<string, string> = { db_backend: backend };
      if (hasNewDsn) {
        updates.db_dsn = trimmedDsn;
      } else if (backend === "postgres" && (isMaskedPlaceholder || hasStoredDsn)) {
        updates.db_dsn = "********";
      }
      const dbClearKeys = clearKeys.filter((k) => k === "db_backend" || k === "db_dsn");

      const next = await soclensApi.saveStructuredSettings(
        targetProfile,
        updates,
        dbClearKeys,
      );
      await onApplied(next, applyMsg);
    } catch (err) {
      onStatus(`Database save failed: ${String(err)}`);
    } finally {
      setApplying(false);
    }
  }

  return (
    <Card className="sl-card space-y-3 border-border/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <strong className="text-xs text-bright">Database Engine &amp; PostgreSQL DSN</strong>
          <div className="text-[11px] text-muted-foreground">
            Switch between local-first SQLite and shared Team PostgreSQL (LISTEN/NOTIFY real-time sync).
          </div>
        </div>
        <Badge variant={backend === "postgres" ? "cyan" : "ok"}>
          Dialect: {backend}
        </Badge>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-[11.5px] font-semibold text-bright">
            Database Backend <span className="font-mono text-[10.5px] text-dim">(db_backend)</span>
          </label>
          <Select
            value={backend === "postgres" ? "postgres" : "sqlite"}
            disabled={backendLocked}
            onValueChange={(val) => onChange("db_backend", val)}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="sqlite">sqlite (Local-First Desktop DB)</SelectItem>
              <SelectItem value="postgres">postgres (Shared Team PostgreSQL)</SelectItem>
            </SelectContent>
          </Select>
          <div className="text-[10.5px] text-dim">
            Local SQLite runs zero-config; PostgreSQL enables real-time multi-analyst sync.
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-center justify-between gap-2">
            <label className="text-[11.5px] font-semibold text-bright">
              PostgreSQL DSN <span className="font-mono text-[10.5px] text-dim">(db_dsn)</span>
            </label>
            <div className="flex items-center gap-1">
              {dsnMeta && dsnSpec?.configured && (
                <Badge variant={dsnMeta.variant}>{dsnMeta.label}</Badge>
              )}
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setShowDsn((prev) => !prev)}
              >
                {showDsn ? "Mask" : "Show"}
              </Button>
              {!dsnLocked && (dsnSpec?.configured || dsnVal !== "") && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => onClearKey("db_dsn")}
                >
                  Clear
                </Button>
              )}
            </div>
          </div>
          <Input
            type={showDsn ? "text" : "password"}
            className="font-mono"
            value={dsnVal}
            disabled={backend !== "postgres" || dsnLocked}
            onChange={(e) => onChange("db_dsn", e.target.value)}
            placeholder={
              hasStoredDsn
                ? "Configured (unchanged) — enter new postgres:// DSN to update"
                : "postgres://soclens:secret@db.example.com:5432/soclens"
            }
          />
          <div className="text-[10.5px] text-dim">
            Connection URI when db_backend=postgres (encrypted at rest). Remote hosts enforce TLS (verify-full default, or append ?sslmode=require / ?sslrootcert=...).
          </div>
        </div>
      </div>

      {testResult && (
        <div
          className={
            testResult.ok
              ? "rounded border border-ok/60 bg-ok-bg px-3 py-2 text-xs text-ok-bright"
              : "rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
          }
        >
          <strong>{testResult.ok ? "Connection Verified" : "Connection Failed"}</strong> (
          {testResult.dialect}): {testResult.detail}
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2 pt-1">
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={testing}
          onClick={() => void handleTestDb()}
        >
          {testing ? "Testing..." : "Test DB Connection"}
        </Button>
        <Button
          type="button"
          variant="default"
          size="sm"
          disabled={applying || (backendLocked && dsnLocked)}
          onClick={() => void handleSaveAndApplyDsn()}
        >
          {applying ? "Applying..." : "Save & Apply DSN"}
        </Button>
      </div>
    </Card>
  );
}
