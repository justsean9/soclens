import * as React from "react";
import { RefreshCw } from "lucide-react";
import { cn } from "../../lib/utils";
import { Button } from "../../components/ui/button";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../../components/ui/searchable-combobox";
import { ipcInvoke } from "../../ipc/client";

export interface IntegrationUserOption {
  value?: string;
  label?: string;
  id?: string;
  username?: string;
  display_name?: string;
  email?: string | null;
  role?: string;
  active?: boolean;
  source?: string;
}

interface NormalizedUserOption {
  value: string;
  label: string;
  email?: string;
  role?: string;
  active?: boolean;
}

function normalizeUserOption(raw: IntegrationUserOption | null | undefined): NormalizedUserOption | null {
  if (!raw || typeof raw !== "object") return null;
  const value = (typeof raw.value === "string" ? raw.value : typeof raw.id === "string" ? raw.id : "").trim();
  if (!value) return null;
  const username = (raw.username ?? "").trim();
  const displayName = (raw.display_name ?? "").trim();
  const label =
    (raw.label ?? "").trim() ||
    (displayName && username && displayName.toLowerCase() !== username.toLowerCase()
      ? `${displayName} (${username})`
      : displayName || username || value);
  return {
    value,
    label,
    email: raw.email?.trim() || undefined,
    role: raw.role?.trim() || undefined,
    active: raw.active,
  };
}

export interface IntegrationUsersResponse {
  integration_id?: string;
  users: IntegrationUserOption[];
  hydrated?: boolean;
  source?: string;
  error?: string | null;
}

export interface HydratedUserPickerProps {
  integrationId: string;
  integrationLabel: string;
  value: string;
  disabled?: boolean;
  ariaLabel?: string;
  refreshKey?: number | string;
  onChange: (value: string) => void;
  onStatus?: (msg: string) => void;
  fetcher?: (integrationId: string, refresh: boolean) => Promise<IntegrationUsersResponse>;
}

function defaultFetcher(
  integrationId: string,
  refresh: boolean,
): Promise<IntegrationUsersResponse> {
  return ipcInvoke<IntegrationUsersResponse>("list_integration_users", {
    integrationId,
    refresh,
  });
}

export function HydratedUserPicker({
  integrationId,
  integrationLabel,
  value,
  disabled = false,
  ariaLabel,
  refreshKey,
  onChange,
  onStatus,
  fetcher = defaultFetcher,
}: HydratedUserPickerProps) {
  const [users, setUsers] = React.useState<NormalizedUserOption[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState("");

  const fetcherRef = React.useRef(fetcher);
  fetcherRef.current = fetcher;
  const onStatusRef = React.useRef(onStatus);
  onStatusRef.current = onStatus;
  const requestIdRef = React.useRef(0);

  const hydrate = React.useCallback(
    async (refresh: boolean) => {
      const reqId = ++requestIdRef.current;
      setLoading(true);
      setErrorMsg("");
      try {
        const res = await fetcherRef.current(integrationId, refresh);
        if (reqId !== requestIdRef.current) return;

        const safeUsers = Array.isArray(res?.users)
          ? res.users.map(normalizeUserOption).filter((u): u is NormalizedUserOption => u !== null)
          : [];
        setUsers(safeUsers);

        if (res?.error) {
          setErrorMsg(res.error);
          if (refresh) {
            onStatusRef.current?.(`Failed to hydrate ${integrationLabel} users: ${res.error}`);
          }
        } else if (refresh) {
          if (safeUsers.length > 0) {
            onStatusRef.current?.(
              `Hydrated ${safeUsers.length} ${integrationLabel} user(s).`,
            );
          } else {
            onStatusRef.current?.(
              `No ${integrationLabel} users returned (connect & configure ${integrationLabel} first).`,
            );
          }
        }
      } catch (err) {
        if (reqId !== requestIdRef.current) return;
        const msg = err instanceof Error ? err.message : String(err);
        setUsers([]);
        setErrorMsg(msg);
        if (refresh) {
          onStatusRef.current?.(`Failed to hydrate ${integrationLabel} users: ${msg}`);
        }
      } finally {
        if (reqId === requestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [integrationId, integrationLabel],
  );

  React.useEffect(() => {
    void hydrate(false);
  }, [hydrate, refreshKey]);

  const options = React.useMemo<ComboboxOption[]>(() => {
    const list: ComboboxOption[] = users.map((u) => ({
      value: u.value,
      label: u.label || u.value,
      description: [u.email, u.role].filter(Boolean).join(" · ") || undefined,
      badge: u.active === false ? "Inactive" : undefined,
      keywords: [u.value, u.label, u.email ?? "", u.role ?? ""].filter(Boolean),
    }));

    const trimmedValue = value.trim();
    if (
      trimmedValue &&
      !users.some((u) => u.value.toLowerCase() === trimmedValue.toLowerCase())
    ) {
      list.unshift({
        value: trimmedValue,
        label: `${trimmedValue} (saved — not in current directory)`,
        badge: "Saved",
        keywords: [trimmedValue, "saved"],
      });
    }

    return list;
  }, [users, value]);

  const isEmptyDirectory = users.length === 0;
  const comboboxDisabled = disabled || (isEmptyDirectory && options.length === 0);
  const emptyPlaceholder = errorMsg
    ? errorMsg
    : `Connect & configure ${integrationLabel} to hydrate users`;

  return (
    <div className="space-y-1">
      <div className="flex items-center gap-1.5">
        <SearchableCombobox
          value={value}
          options={options}
          onValueChange={onChange}
          placeholder={
            isEmptyDirectory ? emptyPlaceholder : `Select ${integrationLabel} user...`
          }
          searchPlaceholder={`Search ${integrationLabel} users...`}
          emptyMessage={`No matching ${integrationLabel} users.`}
          disabled={comboboxDisabled}
          loading={loading}
          clearable
          ariaLabel={ariaLabel ?? `${integrationLabel} User`}
        />
        <Button
          type="button"
          variant="outline"
          size="icon"
          disabled={disabled || loading}
          onClick={() => void hydrate(true)}
          aria-label={`Refresh ${integrationLabel} users`}
          title={`Refresh ${integrationLabel} users`}
          className="h-8 w-8 shrink-0"
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", loading && "animate-spin")}
            aria-hidden="true"
          />
        </Button>
      </div>
      {errorMsg && options.length > 0 && (
        <p className="text-[0.65625rem] text-warn-bright">{errorMsg}</p>
      )}
    </div>
  );
}
