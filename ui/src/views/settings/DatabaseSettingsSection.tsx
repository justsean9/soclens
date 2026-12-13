import { useEffect, useRef, useState } from "react";
import { RotateCcw } from "lucide-react";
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
import type { SectionSaveActions } from "./PersonalIdentityVault";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface DatabaseSettingsSectionProps {
  items: SanitizedSettingItem[];
  draft?: Record<string, string>;
  targetProfile: string;
  clearKeys?: string[];
  showTechnicalKeys?: boolean;
  allowLocked?: boolean;
  onChange?: (key: string, value: string) => void;
  onClearKey?: (key: string) => void;
  onApplied: (next: BootstrapState, message: string) => Promise<void>;
  onDirtyStateChange?: (dirty: boolean, actions: SectionSaveActions) => void;
  onStatus: (msg: string) => void;
}

export function DatabaseSettingsSection({
  items,
  targetProfile,
  showTechnicalKeys = false,
  allowLocked = false,
  onApplied,
  onDirtyStateChange,
  onStatus,
}: DatabaseSettingsSectionProps) {
  const backendSpec = items.find((it) => it.key === "db_backend");
  const dsnSpec = items.find((it) => it.key === "db_dsn");

  const initBackend = (backendSpec?.value || "sqlite").trim().toLowerCase() || "sqlite";
  const initDsn =
    dsnSpec?.secret && dsnSpec?.value && isMaskedSecretPlaceholder(dsnSpec.value)
      ? ""
      : dsnSpec?.value ?? "";

  const [backendDraft, setBackendDraft] = useState(initBackend);
  const [dsnDraft, setDsnDraft] = useState(initDsn);
  const [clearDsn, setClearDsn] = useState(false);

  const [showDsn, setShowDsn] = useState(false);
  const [testing, setTesting] = useState(false);
  const [applying, setApplying] = useState(false);
  const [testResult, setTestResult] = useState<DatabaseConnectionTestResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    setBackendDraft(initBackend);
    setDsnDraft(initDsn);
    setClearDsn(false);
  }, [initBackend, initDsn]);

  const backend = backendDraft.trim().toLowerCase() || "sqlite";
  const backendMeta = backendSpec ? describeSettingSource(backendSpec) : null;
  const dsnMeta = dsnSpec ? describeSettingSource(dsnSpec) : null;
  const backendLocked = Boolean(backendMeta?.isLocked && !allowLocked);
  const dsnLocked = Boolean(dsnMeta?.isLocked && !allowLocked);
  const isMaskedPlaceholder = isMaskedSecretPlaceholder(dsnDraft);
  const hasStoredDsn = Boolean(dsnSpec?.configured && !clearDsn);

  const isDirty = backend !== initBackend || dsnDraft !== initDsn || clearDsn;

  function handleDiscard() {
    setBackendDraft(initBackend);
    setDsnDraft(initDsn);
    setClearDsn(false);
    setErrorMsg(null);
    setSuccessMsg(null);
  }

  async function handleTestDb() {
    setTesting(true);
    setErrorMsg(null);
    try {
      const argDsn =
        backend === "postgres" && dsnDraft.trim() && !isMaskedPlaceholder
          ? dsnDraft.trim()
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

  async function handleSaveAndApplyDsn(): Promise<boolean> {
    setApplying(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      let applyMsg = "Database configuration saved.";
      const trimmedDsn = dsnDraft.trim();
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

      const updates: Record<string, string> = { db_backend: backend };
      if (hasNewDsn) {
        updates.db_dsn = trimmedDsn;
      } else if (backend === "postgres" && (isMaskedPlaceholder || hasStoredDsn)) {
        updates.db_dsn = "********";
      }
      const dbClearKeys = clearDsn ? ["db_dsn"] : [];

      const next = await soclensApi.saveStructuredSettings(
        targetProfile,
        updates,
        dbClearKeys,
      );
      await onApplied(next, applyMsg);
      setSuccessMsg(applyMsg);
      setClearDsn(false);
      return true;
    } catch (err) {
      const msg = `Database save failed: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
      return false;
    } finally {
      setApplying(false);
    }
  }

  const actionsRef = useRef<SectionSaveActions>({
    save: handleSaveAndApplyDsn,
    discard: handleDiscard,
  });
  actionsRef.current = { save: handleSaveAndApplyDsn, discard: handleDiscard };

  useEffect(() => {
    onDirtyStateChange?.(isDirty, {
      save: () => actionsRef.current.save(),
      discard: () => actionsRef.current.discard(),
    });
  }, [isDirty, onDirtyStateChange]);

  return (
    <Card className="sl-card space-y-3 border-border/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <strong className="text-xs text-bright">Database Engine &amp; PostgreSQL DSN</strong>
          <div className="text-[0.6875rem] text-muted-foreground">
            Switch between local-first SQLite and shared Team PostgreSQL (LISTEN/NOTIFY real-time sync).
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {isDirty && (
            <Badge variant="warn" className="text-[0.625rem]">
              Unsaved changes
            </Badge>
          )}
          <Badge variant={backend === "postgres" ? "cyan" : "ok"}>
            Dialect: {backend}
          </Badge>
        </div>
      </div>

      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-[0.71875rem] font-semibold text-bright">
            Database Backend{" "}
            {showTechnicalKeys && (
              <span className="font-mono text-[0.65625rem] text-dim">(db_backend)</span>
            )}
          </label>
          <Select
            value={backend === "postgres" ? "postgres" : "sqlite"}
            disabled={backendLocked}
            onValueChange={(val) => {
              setBackendDraft(val);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="sqlite">sqlite (Local-First Desktop DB)</SelectItem>
              <SelectItem value="postgres">postgres (Shared Team PostgreSQL)</SelectItem>
            </SelectContent>
          </Select>
          <div className="text-[0.65625rem] text-dim">
            Local SQLite runs zero-config; PostgreSQL enables real-time multi-analyst sync.
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-center justify-between gap-2">
            <label className="text-[0.71875rem] font-semibold text-bright">
              PostgreSQL DSN{" "}
              {showTechnicalKeys && (
                <span className="font-mono text-[0.65625rem] text-dim">(db_dsn)</span>
              )}
            </label>
            <div className="flex items-center gap-1">
              {clearDsn ? (
                <Badge variant="destructive">WILL CLEAR</Badge>
              ) : (
                dsnMeta &&
                dsnSpec?.configured && (
                  <Badge variant={dsnMeta.variant}>{dsnMeta.label}</Badge>
                )
              )}
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setShowDsn((prev) => !prev)}
              >
                {showDsn ? "Mask" : "Show"}
              </Button>
              {!dsnLocked && (dsnSpec?.configured || dsnDraft !== "") && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    setDsnDraft("");
                    setClearDsn(true);
                    setErrorMsg(null);
                    setSuccessMsg(null);
                  }}
                >
                  Clear
                </Button>
              )}
            </div>
          </div>
          <Input
            type={showDsn ? "text" : "password"}
            className="font-mono"
            value={dsnDraft}
            disabled={backend !== "postgres" || dsnLocked}
            onChange={(e) => {
              setDsnDraft(e.target.value);
              setClearDsn(false);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
            placeholder={
              hasStoredDsn
                ? "Configured (unchanged) — enter new postgres:// DSN to update"
                : "postgres://soclens:secret@db.example.com:5432/soclens"
            }
          />
          <div className="text-[0.65625rem] text-dim">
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
        {isDirty && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={applying}
            onClick={handleDiscard}
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            Discard
          </Button>
        )}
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
