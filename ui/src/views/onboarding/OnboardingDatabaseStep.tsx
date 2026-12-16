import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  HardDrive,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { PostgresOnboardingProbe } from "../../types";
import type { SetupMode } from "./OnboardingModeStep";

export type PgTlsMode = "verify-full" | "verify-ca" | "require";

export interface PgConnectionFields {
  inputMode: "structured" | "raw";
  host: string;
  port: string;
  database: string;
  username: string;
  password: string;
  tlsMode: PgTlsMode;
  sslRootCert: string;
  rawUri: string;
}

export function buildPostgresUrl(fields: PgConnectionFields): string {
  if (fields.inputMode === "raw") {
    return fields.rawUri.trim();
  }
  const host = fields.host.trim() || "localhost";
  const port = fields.port.trim() || "5432";
  const db = encodeURIComponent(fields.database.trim() || "soclens");
  const user = encodeURIComponent(fields.username.trim() || "soclens");
  const auth = fields.password
    ? `${user}:${encodeURIComponent(fields.password)}`
    : user;
  const params = new URLSearchParams();
  params.set("sslmode", fields.tlsMode || "verify-full");
  if (fields.sslRootCert.trim()) {
    params.set("sslrootcert", fields.sslRootCert.trim());
  }
  return `postgresql://${auth}@${host}:${port}/${db}?${params.toString()}`;
}

export interface OnboardingDatabaseStepProps {
  setupMode: SetupMode;
  seedDemoAlerts: boolean;
  allowInsecureCerts: boolean;
  pgFields: PgConnectionFields;
  probeResult: PostgresOnboardingProbe | null;
  probeError: string | null;
  probing: boolean;
  dsnError: string | null;
  onChangeSeedDemoAlerts: (checked: boolean) => void;
  onChangeAllowInsecureCerts: (checked: boolean) => void;
  onChangePgFields: (patch: Partial<PgConnectionFields>) => void;
  onProbeDatabase: () => void;
}

function NetworkTlsCard({
  allowInsecureCerts,
  onChangeAllowInsecureCerts,
}: {
  allowInsecureCerts: boolean;
  onChangeAllowInsecureCerts: (checked: boolean) => void;
}) {
  return (
    <div
      className={cn(
        "rounded-lg border p-3.5 space-y-2.5",
        allowInsecureCerts
          ? "border-warn/50 bg-warn-bg/25"
          : "border-border bg-card",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {allowInsecureCerts ? (
            <AlertTriangle className="h-4 w-4 text-warn-bright" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-ok-bright" aria-hidden="true" />
          )}
          <span className="text-xs font-semibold text-bright">
            Network &amp; TLS Certificates
          </span>
        </div>
        {allowInsecureCerts ? (
          <Badge variant="warn">Insecure Certs Allowed</Badge>
        ) : (
          <Badge variant="ok">Strict TLS 1.2+ Verified</Badge>
        )}
      </div>

      <div className="flex items-start gap-2.5">
        <Checkbox
          id="onboarding-allow-insecure-certs"
          checked={allowInsecureCerts}
          onChange={(e) => onChangeAllowInsecureCerts(e.target.checked)}
          className="mt-0.5"
        />
        <div className="space-y-1">
          <label
            htmlFor="onboarding-allow-insecure-certs"
            className="cursor-pointer text-xs font-semibold text-bright"
          >
            Allow insecure TLS certificates (global)
          </label>
          <p className="text-xs text-muted-foreground">
            Bypasses TLS certificate verification globally for all connectors, AI
            providers, OSINT feeds, PAM vaults, and PostgreSQL connections. Leave
            off unless required for self-signed certs or an SSL-inspecting proxy
            without a custom CA bundle.
          </p>
          {allowInsecureCerts && (
            <p className="text-[0.6875rem] text-warn-bright">
              PostgreSQL connections will skip certificate verification while keeping
              TLS encryption active.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

export function OnboardingDatabaseStep({
  setupMode,
  seedDemoAlerts,
  allowInsecureCerts,
  pgFields,
  probeResult,
  probeError,
  probing,
  dsnError,
  onChangeSeedDemoAlerts,
  onChangeAllowInsecureCerts,
  onChangePgFields,
  onProbeDatabase,
}: OnboardingDatabaseStepProps) {
  const [showPgPassword, setShowPgPassword] = useState(false);

  if (setupMode === "local_sqlite") {
    return (
      <fieldset className="space-y-4">
        <legend className="sr-only">Local SQLite Storage Options</legend>
        <div className="rounded-lg border border-border bg-surface-subtle p-4 space-y-2">
          <div className="flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-accent" aria-hidden="true" />
            <span className="text-xs font-semibold text-bright">
              Encrypted Local SQLite Workstation
            </span>
            <Badge variant="ok">Zero Server Setup</Badge>
          </div>
          <p className="text-xs text-muted-foreground">
            Your hunt channels, alert queue, forensic audit log, and knowledge
            base will be stored locally in an encrypted SQLite database inside
            your OS user data directory:
          </p>
          <p className="rounded border border-border bg-deep px-2.5 py-1.5 font-mono text-[0.71875rem] text-accent-soft">
            {"<appDataDir>/soclens/soclens.db"}
          </p>
        </div>

        <div className="flex items-start gap-2.5 rounded-lg border border-border bg-card p-3.5">
          <Checkbox
            id="seed-demo-alerts"
            checked={seedDemoAlerts}
            onChange={(e) => onChangeSeedDemoAlerts(e.target.checked)}
            className="mt-0.5"
          />
          <div className="space-y-0.5">
            <label
              htmlFor="seed-demo-alerts"
              className="cursor-pointer text-xs font-semibold text-bright"
            >
              Seed sample demo alerts
            </label>
            <p className="text-xs text-muted-foreground">
              Populate the local triage queue with realistic synthetic SOC
              alerts so you can explore workflows immediately.
            </p>
          </div>
        </div>
        <NetworkTlsCard
          allowInsecureCerts={allowInsecureCerts}
          onChangeAllowInsecureCerts={onChangeAllowInsecureCerts}
        />
      </fieldset>
    );
  }

  const isRaw = pgFields.inputMode === "raw";

  return (
    <fieldset className="space-y-4">
      <legend className="sr-only">PostgreSQL Connection Details</legend>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Database className="h-4 w-4 text-accent" aria-hidden="true" />
          <span>
            {setupMode === "team_admin"
              ? "Target PostgreSQL database to initialize"
              : "Team PostgreSQL workspace connection"}
          </span>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-pressed={isRaw}
          onClick={() =>
            onChangePgFields({
              inputMode: isRaw ? "structured" : "raw",
            })
          }
        >
          {isRaw ? "Use Structured Form" : "Use Raw URI"}
        </Button>
      </div>

      {isRaw ? (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <label
            htmlFor="pg-raw-uri"
            className="block text-xs font-semibold text-bright"
          >
            PostgreSQL Connection URI
          </label>
          <p id="pg-raw-uri-req" className="text-[0.6875rem] text-muted-foreground">
            Must start with <code className="font-mono">postgres://</code> or{" "}
            <code className="font-mono">postgresql://</code> with TLS enabled.
          </p>
          <Input
            id="pg-raw-uri"
            name="pgRawUri"
            type="text"
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="none"
            required
            value={pgFields.rawUri}
            onChange={(e) => onChangePgFields({ rawUri: e.target.value })}
            aria-invalid={dsnError ? "true" : "false"}
            aria-describedby={
              dsnError ? "pg-raw-uri-req pg-dsn-err" : "pg-raw-uri-req"
            }
            placeholder="postgresql://soclens@db.example.com:5432/soclens?sslmode=verify-full"
            className="font-mono"
          />
        </div>
      ) : (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2 space-y-1">
              <label htmlFor="pg-host" className="block text-xs font-semibold text-bright">
                Host
              </label>
              <Input
                id="pg-host"
                name="pgHost"
                type="text"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="none"
                required
                value={pgFields.host}
                onChange={(e) => onChangePgFields({ host: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="pg-port" className="block text-xs font-semibold text-bright">
                Port
              </label>
              <Input
                id="pg-port"
                name="pgPort"
                type="text"
                inputMode="numeric"
                required
                value={pgFields.port}
                onChange={(e) => onChangePgFields({ port: e.target.value })}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="pg-database" className="block text-xs font-semibold text-bright">
                Database
              </label>
              <Input
                id="pg-database"
                name="pgDatabase"
                type="text"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="none"
                required
                value={pgFields.database}
                onChange={(e) => onChangePgFields({ database: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="pg-username" className="block text-xs font-semibold text-bright">
                Username
              </label>
              <Input
                id="pg-username"
                name="pgUsername"
                type="text"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="none"
                required
                value={pgFields.username}
                onChange={(e) => onChangePgFields({ username: e.target.value })}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="pg-password" className="block text-xs font-semibold text-bright">
                Password
              </label>
              <div className="flex items-center gap-1.5">
                <Input
                  id="pg-password"
                  name="pgPassword"
                  type={showPgPassword ? "text" : "password"}
                  autoComplete="new-password"
                  value={pgFields.password}
                  onChange={(e) => onChangePgFields({ password: e.target.value })}
                  className="font-mono"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-pressed={showPgPassword}
                  aria-label={showPgPassword ? "Hide database password" : "Show database password"}
                  onClick={() => setShowPgPassword((v) => !v)}
                >
                  {showPgPassword ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="pg-tls-mode" className="block text-xs font-semibold text-bright">
                TLS Mode
              </label>
              <select
                id="pg-tls-mode"
                name="pgTlsMode"
                value={pgFields.tlsMode}
                onChange={(e) =>
                  onChangePgFields({ tlsMode: e.target.value as PgTlsMode })
                }
                className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
              >
                <option value="verify-full">verify-full (Recommended)</option>
                <option value="verify-ca">verify-ca</option>
                <option value="require">require</option>
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="pg-ca-cert" className="block text-xs font-semibold text-bright">
              CA Certificate Path (Optional)
            </label>
            <Input
              id="pg-ca-cert"
              name="pgCaCert"
              type="text"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              placeholder="/path/to/org-postgres-ca.pem"
              value={pgFields.sslRootCert}
              onChange={(e) => onChangePgFields({ sslRootCert: e.target.value })}
              className="font-mono"
            />
          </div>
        </div>
      )}

      {dsnError && (
        <p
          id="pg-dsn-err"
          className="flex items-center gap-1.5 text-xs text-destructive-bright"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{dsnError}</span>
        </p>
      )}

      <NetworkTlsCard
        allowInsecureCerts={allowInsecureCerts}
        onChangeAllowInsecureCerts={onChangeAllowInsecureCerts}
      />

      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          variant="secondary"
          onClick={onProbeDatabase}
          disabled={probing}
        >
          {probing ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {probing ? "Testing & Inspecting..." : "Test & Inspect Workspace"}
        </Button>
      </div>

      {probeError && (
        <div className="rounded-md border border-destructive/60 bg-destructive-bg p-3 text-xs text-destructive-bright flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{probeError}</span>
        </div>
      )}

      {probeResult && (
        <div
          className={cn(
            "rounded-lg border border-ok/50 bg-surface-subtle p-3.5 space-y-2.5",
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-ok-bright" aria-hidden="true" />
              <span className="text-xs font-semibold text-bright">
                {probeResult.workspace_name || "PostgreSQL Workspace Inspected"}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant={probeResult.tls_verified ? "ok" : "warn"}>
                {probeResult.tls_verified ? "TLS Verified" : "TLS Unverified"}
              </Badge>
              <Badge variant={probeResult.schema_initialized ? "ok" : "secondary"}>
                {probeResult.schema_initialized
                  ? `Schema v${probeResult.schema_version ?? "?"}`
                  : "Schema Uninitialized"}
              </Badge>
            </div>
          </div>

          <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Active PG User:</dt>
              <dd className="font-mono text-bright">{probeResult.pg_session_user}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Write Admin Settings:</dt>
              <dd className="font-semibold text-bright">
                {probeResult.can_write_admin_settings ? "Yes" : "No"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">PAM References:</dt>
              <dd className="font-semibold text-bright">
                {probeResult.uses_pam_references
                  ? probeResult.pam_provider || "Enabled"
                  : "None"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Encrypted Admin Secrets:</dt>
              <dd className="font-semibold text-bright">
                {probeResult.has_encrypted_admin_secrets ? "Present" : "None"}
              </dd>
            </div>
          </dl>

          {probeResult.enabled_integrations.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[0.6875rem] text-muted-foreground">
                Enabled Integrations:
              </span>
              {probeResult.enabled_integrations.map((name) => (
                <Badge key={name} variant="meta">
                  {name}
                </Badge>
              ))}
            </div>
          )}
        </div>
      )}
    </fieldset>
  );
}
