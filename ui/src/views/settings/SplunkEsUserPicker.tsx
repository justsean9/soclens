import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import type { SplunkEsUser } from "../../types";

interface SplunkEsUserPickerProps {
  value: string;
  disabled?: boolean;
  ariaLabel?: string;
  onChange: (value: string) => void;
  onStatus?: (msg: string) => void;
}

function formatUserOption(user: SplunkEsUser): string {
  const real = user.realname.trim();
  if (real && real.toLowerCase() !== user.username.trim().toLowerCase()) {
    return `${real} (${user.username})`;
  }
  return user.username;
}

export function SplunkEsUserPicker({
  value,
  disabled = false,
  ariaLabel = "Splunk ES User Profile (Default Owner)",
  onChange,
  onStatus,
}: SplunkEsUserPickerProps) {
  const [users, setUsers] = useState<SplunkEsUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [manualMode, setManualMode] = useState(false);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  const hydrateUsers = useCallback(async (refresh: boolean) => {
    setLoading(true);
    setErrorMsg("");
    try {
      const list = await soclensApi.listSplunkEsUsers(refresh);
      const safe = Array.isArray(list) ? list.filter((u) => u && typeof u.username === "string" && u.username.trim()) : [];
      setUsers(safe);
      if (safe.length > 0 && refresh) {
        setManualMode(false);
        onStatusRef.current?.(`Hydrated ${safe.length} Splunk ES user(s).`);
      } else if (safe.length === 0 && refresh) {
        onStatusRef.current?.("No Splunk ES users returned (configure Splunk host & credentials first).");
      }
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      if (refresh) {
        onStatusRef.current?.(`Failed to hydrate Splunk ES users: ${msg}`);
      }
    } finally {
      setLoading(false);
      setLoadedOnce(true);
    }
  }, []);

  useEffect(() => {
    void hydrateUsers(false);
  }, [hydrateUsers]);

  const trimmedValue = value.trim();
  const hasSavedNotInList =
    trimmedValue.length > 0 &&
    !users.some((u) => u.username.toLowerCase() === trimmedValue.toLowerCase());
  const useDropdown = users.length > 0 && !manualMode;

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5">
        {useDropdown ? (
          <select
            aria-label={ariaLabel}
            value={value}
            disabled={disabled}
            onChange={(e) => onChange(e.target.value)}
            className="flex h-8 w-full rounded-md border border-border bg-deep px-2.5 py-1 font-mono text-xs text-bright shadow-sm transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent-brand disabled:cursor-not-allowed disabled:opacity-50"
          >
            <option value="">-- Select Splunk ES User --</option>
            {hasSavedNotInList && (
              <option value={trimmedValue}>{`${trimmedValue} (saved)`}</option>
            )}
            {users.map((u) => (
              <option key={u.username} value={u.username}>
                {formatUserOption(u)}
              </option>
            ))}
          </select>
        ) : (
          <Input
            aria-label={ariaLabel}
            value={value}
            disabled={disabled}
            onChange={(e) => onChange(e.target.value)}
            placeholder="Splunk ES username (e.g. jdoe)"
            className="font-mono"
          />
        )}

        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={disabled || loading}
          onClick={() => void hydrateUsers(true)}
          title="Hydrate live users from Splunk ES"
          className="shrink-0"
        >
          <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
          <span>{loading ? "Loading..." : "Refresh Users"}</span>
        </Button>

        {users.length > 0 && !disabled && (
          <Button
            type="button"
            variant="ghost"
            size="xs"
            onClick={() => setManualMode((v) => !v)}
            className="shrink-0 text-[0.65625rem]"
          >
            {manualMode ? "Use Dropdown" : "Manual"}
          </Button>
        )}
      </div>

      {errorMsg ? (
        <div className="text-[0.65625rem] text-warn-bright">
          Splunk ES user hydration unavailable: {errorMsg}
        </div>
      ) : loadedOnce && users.length === 0 ? (
        <div className="text-[0.65625rem] text-dim">
          Connect Splunk ES or click Refresh Users to populate the live owner dropdown (manual fallback active).
        </div>
      ) : users.length > 0 ? (
        <div className="text-[0.65625rem] text-dim">
          Hydrated {users.length} active Splunk ES user{users.length === 1 ? "" : "s"} for self-assignment &amp; closeout.
        </div>
      ) : null}
    </div>
  );
}
