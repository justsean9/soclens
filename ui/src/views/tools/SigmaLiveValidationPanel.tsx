import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Play,
  RefreshCw,
  Server,
  XCircle,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import type {
  SigmaValidateLiveResponse,
  SigmaValidationTargetKind,
  SigmaValidationTargetStatus,
} from "../../ipc/sigmaStudioApi";

export interface SigmaLiveValidationPanelProps {
  targets: SigmaValidationTargetStatus[];
  targetsLoading: boolean;
  targetsError: string | null;
  splQuery: string | null;
  logqlQuery: string | null;
  earliest: string;
  latest: string;
  onEarliestChange: (value: string) => void;
  onLatestChange: (value: string) => void;
  onRefreshTargets: () => void;
  onValidate: (target: SigmaValidationTargetKind, query: string) => void;
  validatingTarget: SigmaValidationTargetKind | null;
  validationResults: Partial<Record<SigmaValidationTargetKind, SigmaValidateLiveResponse>>;
  validationErrors: Partial<Record<SigmaValidationTargetKind, string>>;
}

function findTarget(
  targets: SigmaValidationTargetStatus[],
  kind: SigmaValidationTargetKind,
): SigmaValidationTargetStatus | undefined {
  return targets.find((t) => t.target === kind);
}

function targetBadgeMeta(status: SigmaValidationTargetStatus | undefined): {
  label: string;
  variant: "ok" | "warn" | "destructive" | "secondary";
} {
  if (!status) {
    return { label: "Unknown", variant: "secondary" };
  }
  if (!status.configured) {
    return { label: "Not Configured", variant: "secondary" };
  }
  if (status.healthy) {
    return { label: "Healthy", variant: "ok" };
  }
  return { label: "Unhealthy", variant: "destructive" };
}

export function SigmaLiveValidationPanel({
  targets,
  targetsLoading,
  targetsError,
  splQuery,
  logqlQuery,
  earliest,
  latest,
  onEarliestChange,
  onLatestChange,
  onRefreshTargets,
  onValidate,
  validatingTarget,
  validationResults,
  validationErrors,
}: SigmaLiveValidationPanelProps) {
  const [expandedEvents, setExpandedEvents] = useState<
    Partial<Record<SigmaValidationTargetKind, boolean>>
  >({});

  const splunkTarget = findTarget(targets, "splunk");
  const lokiTarget = findTarget(targets, "loki");

  const canValidateSplunk =
    Boolean(splQuery && splQuery.trim().length > 0) &&
    Boolean(splunkTarget?.configured) &&
    validatingTarget === null;

  const canValidateLoki =
    Boolean(logqlQuery && logqlQuery.trim().length > 0) &&
    Boolean(lokiTarget?.configured) &&
    validatingTarget === null;

  const splunkDisabledReason = !splunkTarget?.configured
    ? "Splunk validation target is not configured"
    : !splQuery?.trim()
      ? "Transpile a Sigma rule to SPL first"
      : undefined;

  const lokiDisabledReason = !lokiTarget?.configured
    ? "Loki validation target is not configured"
    : !logqlQuery?.trim()
      ? "Transpile a Sigma rule to LogQL first"
      : undefined;

  const targetCards: Array<{
    kind: SigmaValidationTargetKind;
    defaultLabel: string;
    buttonLabel: string;
    dialectLabel: string;
    status: SigmaValidationTargetStatus | undefined;
    query: string | null;
    canValidate: boolean;
    disabledReason?: string;
  }> = [
    {
      kind: "splunk",
      defaultLabel: "Splunk (splunk-dev-splunk-1)",
      buttonLabel: "Validate in Splunk",
      dialectLabel: "SPL",
      status: splunkTarget,
      query: splQuery,
      canValidate: canValidateSplunk,
      disabledReason: splunkDisabledReason,
    },
    {
      kind: "loki",
      defaultLabel: "Grafana Loki",
      buttonLabel: "Validate in Loki",
      dialectLabel: "LogQL",
      status: lokiTarget,
      query: logqlQuery,
      canValidate: canValidateLoki,
      disabledReason: lokiDisabledReason,
    },
  ];

  return (
    <section
      aria-label="Live Validation"
      className="space-y-3 border-t border-border pt-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Server className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          <div>
            <h3 className="text-xs font-semibold text-bright">
              Live Target Validation (Read-Only)
            </h3>
            <p className="text-[0.6875rem] text-muted-foreground">
              Execute bounded syntax and sample-match checks against configured Splunk and Loki targets.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <label
              htmlFor="sigma-validate-earliest"
              className="text-[0.6875rem] font-medium text-muted-foreground"
            >
              Earliest
            </label>
            <Input
              id="sigma-validate-earliest"
              aria-label="Validation earliest time"
              value={earliest}
              onChange={(e) => onEarliestChange(e.target.value)}
              placeholder="-24h"
              className="h-7 w-24 font-mono text-[0.6875rem]"
            />
          </div>
          <div className="flex items-center gap-1.5">
            <label
              htmlFor="sigma-validate-latest"
              className="text-[0.6875rem] font-medium text-muted-foreground"
            >
              Latest
            </label>
            <Input
              id="sigma-validate-latest"
              aria-label="Validation latest time"
              value={latest}
              onChange={(e) => onLatestChange(e.target.value)}
              placeholder="now"
              className="h-7 w-20 font-mono text-[0.6875rem]"
            />
          </div>
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={targetsLoading}
            onClick={onRefreshTargets}
            aria-label="Refresh validation targets"
          >
            <RefreshCw
              className={targetsLoading ? "h-3 w-3 animate-spin" : "h-3 w-3"}
              aria-hidden="true"
            />
            {targetsLoading ? "Checking..." : "Refresh Targets"}
          </Button>
        </div>
      </div>

      {targetsError && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-md border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Failed to load validation targets: {targetsError}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {targetCards.map((item) => {
          const badge = targetBadgeMeta(item.status);
          const isRunning = validatingTarget === item.kind;
          const result = validationResults[item.kind];
          const callError = validationErrors[item.kind];
          const eventsOpen = Boolean(expandedEvents[item.kind]);

          return (
            <Card
              key={item.kind}
              data-testid={`sigma-validation-card-${item.kind}`}
              className="flex flex-col gap-2.5 bg-bar p-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <strong className="text-xs text-bright">
                      {item.status?.label || item.defaultLabel}
                    </strong>
                    <Badge variant={badge.variant}>{badge.label}</Badge>
                  </div>
                  <div className="truncate font-mono text-[0.65625rem] text-muted-foreground">
                    {item.status?.endpoint || "No endpoint configured"}
                  </div>
                  {item.status?.message && (
                    <div className="text-[0.6875rem] text-muted-foreground">
                      {item.status.message}
                    </div>
                  )}
                </div>

                <Button
                  type="button"
                  variant="cyan"
                  size="xs"
                  disabled={!item.canValidate}
                  title={item.disabledReason}
                  onClick={() => {
                    if (item.query) onValidate(item.kind, item.query);
                  }}
                >
                  <Play className="h-3 w-3" aria-hidden="true" />
                  {isRunning ? `Validating ${item.dialectLabel}...` : item.buttonLabel}
                </Button>
              </div>

              {item.disabledReason && !isRunning && (
                <div className="text-[0.6875rem] text-muted-foreground">
                  {item.disabledReason}
                </div>
              )}

              {callError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded border border-destructive/60 bg-destructive-bg px-2.5 py-2 text-[0.71875rem] text-destructive-bright"
                >
                  <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{callError}</span>
                </div>
              )}

              {result && (
                <div
                  data-testid={`sigma-validation-result-${item.kind}`}
                  className="space-y-2 rounded border border-border bg-deep p-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={result.valid ? "ok" : "destructive"}>
                      {result.valid ? (
                        <CheckCircle2 className="mr-1 h-3 w-3" aria-hidden="true" />
                      ) : (
                        <XCircle className="mr-1 h-3 w-3" aria-hidden="true" />
                      )}
                      {result.valid ? "Valid" : "Invalid"}
                    </Badge>
                    <Badge variant={result.syntax_ok ? "ok" : "warn"}>
                      {result.syntax_ok ? "Syntax OK" : "Syntax Error"}
                    </Badge>
                    <span className="inline-flex items-center gap-1 font-mono text-[0.6875rem] text-muted-foreground">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {result.execution_ms} ms
                    </span>
                    {result.match_count !== null && (
                      <span className="font-mono text-[0.6875rem] text-bright">
                        {result.match_count} match{result.match_count === 1 ? "" : "es"}
                      </span>
                    )}
                  </div>

                  {result.error && (
                    <div
                      role="alert"
                      className="rounded border border-destructive/50 bg-destructive-bg px-2 py-1.5 text-[0.6875rem] text-destructive-bright"
                    >
                      {result.error}
                    </div>
                  )}

                  {result.diagnostics.length > 0 && (
                    <ul
                      aria-label={`${item.kind} diagnostics`}
                      className="list-disc space-y-0.5 pl-4 text-[0.6875rem] text-muted-foreground"
                    >
                      {result.diagnostics.map((diag, idx) => (
                        <li key={`${item.kind}-diag-${idx}`}>{diag}</li>
                      ))}
                    </ul>
                  )}

                  {result.sample_events.length > 0 && (
                    <div className="pt-1">
                      <button
                        type="button"
                        aria-expanded={eventsOpen}
                        onClick={() =>
                          setExpandedEvents((prev) => ({
                            ...prev,
                            [item.kind]: !prev[item.kind],
                          }))
                        }
                        className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-cyan-bright hover:underline focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                      >
                        {eventsOpen ? (
                          <ChevronDown className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3 w-3" aria-hidden="true" />
                        )}
                        Sample Events ({result.sample_events.length})
                      </button>
                      {eventsOpen && (
                        <pre className="mt-1.5 max-h-48 overflow-auto rounded border border-border bg-background p-2 font-mono text-[0.65625rem] text-foreground">
                          {JSON.stringify(result.sample_events, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </section>
  );
}
