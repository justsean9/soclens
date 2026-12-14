import { useEffect, useId, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";

export type PostgresTlsMode = "verify-full" | "verify-ca" | "require";

export interface PostgresFields {
  host: string;
  port: string;
  database: string;
  username: string;
  password: string;
  sslMode: PostgresTlsMode;
  sslRootCert: string;
}

const DEFAULT_FIELDS: PostgresFields = {
  host: "",
  port: "5432",
  database: "soclens",
  username: "",
  password: "",
  sslMode: "verify-full",
  sslRootCert: "",
};

export function parsePostgresUri(uri: string): PostgresFields {
  const trimmed = uri.trim();
  if (!trimmed) return { ...DEFAULT_FIELDS };
  try {
    const normalized = trimmed.replace(/^postgresql:\/\//i, "postgres://");
    const parsed = new URL(normalized.startsWith("postgres://") ? normalized : `postgres://${normalized}`);
    const sslModeRaw = parsed.searchParams.get("sslmode")?.toLowerCase();
    const sslMode: PostgresTlsMode =
      sslModeRaw === "verify-ca" || sslModeRaw === "require" ? sslModeRaw : "verify-full";
    return {
      host: parsed.hostname || "",
      port: parsed.port || "5432",
      database: parsed.pathname ? decodeURIComponent(parsed.pathname.replace(/^\//, "")) : "soclens",
      username: parsed.username ? decodeURIComponent(parsed.username) : "",
      password: parsed.password ? decodeURIComponent(parsed.password) : "",
      sslMode,
      sslRootCert: parsed.searchParams.get("sslrootcert") ?? "",
    };
  } catch {
    return { ...DEFAULT_FIELDS };
  }
}

export function buildPostgresUri(fields: PostgresFields): string {
  const host = fields.host.trim();
  if (!host) return "";
  const port = fields.port.trim() || "5432";
  const database = encodeURIComponent(fields.database.trim() || "soclens");
  const user = fields.username.trim() ? encodeURIComponent(fields.username.trim()) : "";
  const pass = fields.password ? encodeURIComponent(fields.password) : "";
  const auth = user ? (pass ? `${user}:${pass}@` : `${user}@`) : "";
  const params = new URLSearchParams();
  params.set("sslmode", fields.sslMode || "verify-full");
  if (fields.sslRootCert.trim()) {
    params.set("sslrootcert", fields.sslRootCert.trim());
  }
  return `postgres://${auth}${host}:${port}/${database}?${params.toString()}`;
}

export interface PostgresConnectionFieldsProps {
  value: string;
  disabled?: boolean;
  hasStoredDsn?: boolean;
  showTechnicalKeys?: boolean;
  onChange: (nextUri: string) => void;
}

export function PostgresConnectionFields({
  value,
  disabled = false,
  hasStoredDsn = false,
  showTechnicalKeys = false,
  onChange,
}: PostgresConnectionFieldsProps) {
  const hostId = useId();
  const portId = useId();
  const dbId = useId();
  const userId = useId();
  const passId = useId();
  const sslId = useId();
  const caId = useId();
  const rawUriId = useId();

  const [rawMode, setRawMode] = useState(false);
  const [showSecret, setShowSecret] = useState(false);
  const [fields, setFields] = useState<PostgresFields>(() => parsePostgresUri(value));

  useEffect(() => {
    setFields(parsePostgresUri(value));
  }, [value]);

  function updateField<K extends keyof PostgresFields>(key: K, nextVal: PostgresFields[K]) {
    const nextFields = { ...fields, [key]: nextVal };
    setFields(nextFields);
    onChange(buildPostgresUri(nextFields));
  }

  return (
    <div className="space-y-3" data-testid="postgres-connection-fields">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[0.71875rem] font-semibold text-bright">
          PostgreSQL Connection{" "}
          {showTechnicalKeys && (
            <span className="font-mono text-[0.65625rem] text-dim">(db_dsn)</span>
          )}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="xs"
            data-testid="pg-toggle-raw-uri"
            onClick={() => setRawMode((prev) => !prev)}
          >
            {rawMode ? "Structured Form" : "Raw URI"}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-pressed={showSecret}
            onClick={() => setShowSecret((prev) => !prev)}
          >
            {showSecret ? (
              <>
                <EyeOff className="h-3 w-3" aria-hidden="true" />
                Mask
              </>
            ) : (
              <>
                <Eye className="h-3 w-3" aria-hidden="true" />
                Show
              </>
            )}
          </Button>
        </div>
      </div>

      {rawMode ? (
        <div className="space-y-1">
          <label htmlFor={rawUriId} className="block text-[0.6875rem] font-semibold text-bright">
            PostgreSQL Connection URI
          </label>
          <Input
            id={rawUriId}
            type={showSecret ? "text" : "password"}
            className="font-mono text-xs"
            value={value}
            disabled={disabled}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="none"
            onChange={(e) => onChange(e.target.value)}
            placeholder={
              hasStoredDsn
                ? "Configured (unchanged) — enter new postgres:// URI to update"
                : "postgres://soclens:secret@db.example.com:5432/soclens?sslmode=verify-full"
            }
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={hostId} className="block text-[0.6875rem] font-semibold text-bright">
              Host
            </label>
            <Input
              id={hostId}
              type="text"
              className="font-mono text-xs"
              value={fields.host}
              disabled={disabled}
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              onChange={(e) => updateField("host", e.target.value)}
              placeholder={hasStoredDsn ? "Configured (unchanged)" : "db.example.com"}
            />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <label htmlFor={portId} className="block text-[0.6875rem] font-semibold text-bright">
                Port
              </label>
              <Input
                id={portId}
                type="text"
                inputMode="numeric"
                className="font-mono text-xs"
                value={fields.port}
                disabled={disabled}
                onChange={(e) => updateField("port", e.target.value)}
                placeholder="5432"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor={dbId} className="block text-[0.6875rem] font-semibold text-bright">
                Database
              </label>
              <Input
                id={dbId}
                type="text"
                className="font-mono text-xs"
                value={fields.database}
                disabled={disabled}
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="none"
                onChange={(e) => updateField("database", e.target.value)}
                placeholder="soclens"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor={userId} className="block text-[0.6875rem] font-semibold text-bright">
              Username
            </label>
            <Input
              id={userId}
              type="text"
              autoComplete="username"
              className="font-mono text-xs"
              value={fields.username}
              disabled={disabled}
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              onChange={(e) => updateField("username", e.target.value)}
              placeholder="soclens"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor={passId} className="block text-[0.6875rem] font-semibold text-bright">
              Password
            </label>
            <Input
              id={passId}
              type={showSecret ? "text" : "password"}
              autoComplete="current-password"
              className="font-mono text-xs"
              value={fields.password}
              disabled={disabled}
              onChange={(e) => updateField("password", e.target.value)}
              placeholder={hasStoredDsn ? "Configured (unchanged)" : "Database password"}
            />
          </div>

          <div className="space-y-1">
            <label htmlFor={sslId} className="block text-[0.6875rem] font-semibold text-bright">
              TLS Mode
            </label>
            <Select
              value={fields.sslMode}
              disabled={disabled}
              onValueChange={(v) => updateField("sslMode", v as PostgresTlsMode)}
            >
              <SelectTrigger id={sslId}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="verify-full">verify-full (Recommended)</SelectItem>
                <SelectItem value="verify-ca">verify-ca</SelectItem>
                <SelectItem value="require">require</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label htmlFor={caId} className="block text-[0.6875rem] font-semibold text-bright">
              CA Cert Path (Optional)
            </label>
            <Input
              id={caId}
              type="text"
              className="font-mono text-xs"
              value={fields.sslRootCert}
              disabled={disabled}
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              onChange={(e) => updateField("sslRootCert", e.target.value)}
              placeholder="/path/to/ca-bundle.pem"
            />
          </div>
        </div>
      )}

      <p className="text-[0.65625rem] text-dim">
        Encrypted at rest. Remote hosts enforce TLS (verify-full default). Changes hot-swap without
        restarting SOCLens.
      </p>
    </div>
  );
}
