import { useEffect, useRef, useState } from "react";
import { Database, RotateCcw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { formatIpcError, soclensApi } from "../../ipc/client";
import { describeSettingSource, isMaskedSecretPlaceholder } from "../../lib/settingsUtils";
import type {
  BootstrapState,
  DatabaseConnectionTestResult,
  SanitizedSettingItem,
} from "../../types";
import type { SectionSaveActions } from "./PersonalIdentityVault";
import { PostgresConnectionFields } from "./PostgresConnectionFields";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface DatabaseSettingsSectionProps {
  items: SanitizedSettingItem[];
  draft?: Record<string, string>;
  targetProfile: string;
  activeProfile?: string;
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
  activeProfile,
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
      const msg = formatIpcError(err);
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
      let applyMsg = "Database configuration saved and hot-swapped.";
      const trimmedDsn = dsnDraft.trim();
      const hasNewDsn = Boolean(trimmedDsn && !isMaskedPlaceholder);
      const effectiveActiveProfile = activeProfile ?? targetProfile;
      let configuredLiveBackend = false;

      if (backend === "sqlite") {
        applyMsg = await soclensApi.configureDatabaseBackend(undefined);
        configuredLiveBackend = true;
      } else if (hasNewDsn) {
        applyMsg = await soclensApi.configureDatabaseBackend(trimmedDsn);
        configuredLiveBackend = true;
      } else if (isMaskedPlaceholder || hasStoredDsn) {
        applyMsg = "PostgreSQL DSN preserved from encrypted store.";
      } else {
        throw new Error("PostgreSQL connection details are required when db_backend is postgres.");
      }

      let next: BootstrapState;
      if (configuredLiveBackend && targetProfile === effectiveActiveProfile && !clearDsn) {
        next = await soclensApi.getBootstrapState();
      } else {
        const updates: Record<string, string> = { db_backend: backend };
        if (hasNewDsn) {
          updates.db_dsn = trimmedDsn;
        } else if (backend === "postgres" && (isMaskedPlaceholder || hasStoredDsn)) {
          updates.db_dsn = "********";
        }
        const dbClearKeys = clearDsn ? ["db_dsn"] : [];
        next = await soclensApi.saveStructuredSettings(targetProfile, updates, dbClearKeys);
      }
      await onApplied(next, applyMsg);
      setSuccessMsg(applyMsg);
      setClearDsn(false);
      return true;
    } catch (err) {
      const msg = `Database save failed: ${formatIpcError(err)}`;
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
    <Card className="sl-card space-y-4 border-border/60 p-4" data-testid="settings-database-section">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-start gap-2.5">
          <Database className="mt-0.5 h-4 w-4 shrink-0 text-cyan-bright" aria-hidden="true" />
          <div>
            <strong className="text-xs text-bright">Database Connection &amp; Backend</strong>
            <div className="text-[0.6875rem] text-muted-foreground">
              Connect to local SQLite or a shared Team PostgreSQL workspace. Changes apply live
              without restarting.
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {isDirty && (
            <Badge variant="warn" className="text-[0.625rem]">
              Unsaved changes
            </Badge>
          )}
          <Badge variant={initBackend === "postgres" ? "cyan" : "ok"} data-testid="db-active-status-badge">
            Active: {initBackend === "postgres" ? "Team PostgreSQL" : "Local SQLite"}
          </Badge>
          {clearDsn ? (
            <Badge variant="destructive">WILL CLEAR DSN</Badge>
          ) : (
            dsnMeta &&
            dsnSpec?.configured && (
              <Badge variant={dsnMeta.variant}>{dsnMeta.label}</Badge>
            )
          )}
        </div>
      </div>

      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <div className="space-y-1">
        <div className="flex items-center justify-between gap-2">
          <label className="text-[0.71875rem] font-semibold text-bright">
            Database Backend{" "}
            {showTechnicalKeys && (
              <span className="font-mono text-[0.65625rem] text-dim">(db_backend)</span>
            )}
          </label>
          {backend === "postgres" && !dsnLocked && (dsnSpec?.configured || dsnDraft !== "") && (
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
              Clear Stored DSN
            </Button>
          )}
        </div>
        <Select
          value={backend === "postgres" ? "postgres" : "sqlite"}
          disabled={backendLocked}
          onValueChange={(val) => {
            setBackendDraft(val);
            setErrorMsg(null);
            setSuccessMsg(null);
          }}
        >
          <SelectTrigger data-testid="db-backend-select">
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

      {backend === "postgres" && (
        <div className="rounded-md border border-border/60 bg-surface/40 p-3">
          <PostgresConnectionFields
            value={dsnDraft}
            disabled={dsnLocked}
            hasStoredDsn={hasStoredDsn}
            showTechnicalKeys={showTechnicalKeys}
            onChange={(nextUri) => {
              setDsnDraft(nextUri);
              setClearDsn(false);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
          />
        </div>
      )}

      {testResult && (
        <div
          data-testid="db-test-result"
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
          data-testid="db-test-connection-btn"
          onClick={() => void handleTestDb()}
        >
          {testing ? "Testing..." : "Test DB Connection"}
        </Button>
        <Button
          type="button"
          variant="default"
          size="sm"
          disabled={applying || (backendLocked && dsnLocked)}
          data-testid="db-save-apply-btn"
          onClick={() => void handleSaveAndApplyDsn()}
        >
          {applying ? "Applying..." : "Save & Apply"}
        </Button>
      </div>
    </Card>
  );
}
