import { useCallback, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { FileCode2, Lock, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { pushToast } from "../../components/redesign/toastStore";
import { isPrivateOrReservedTarget } from "../../components/redesign/tools/offlineDecoders";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import { threatApi } from "../../ipc/threatApi";
import { maskOptimisticPrompt } from "../../lib/promptRedaction";
import { cn } from "../../lib/utils";
import { ThreatDetailDrawer } from "./ThreatDetailDrawer";
import { ThreatSidebarSlot } from "./ThreatSidebarSlot";
import {
  isRfCtiModule,
  RF_MODULE_LABELS,
  RF_STATUS_META,
  type RfCapabilitiesReport,
  type RfCapabilityEntry,
  type RfCtiModule,
  type RfCtiQueryResult,
  type RfStatusTone,
  type ThreatDetailSelection,
} from "./threatTypes";

export interface ThreatViewProps {
  onOpenSigmaStudio?: (yaml: string, title?: string) => void;
  portalSidebar?: boolean;
  portalTopbar?: boolean;
  className?: string;
}

const TONE_TO_BADGE: Record<RfStatusTone, "ok" | "warn" | "destructive" | "cyan" | "secondary"> = {
  ok: "ok",
  warn: "warn",
  destructive: "destructive",
  cyan: "cyan",
  secondary: "secondary",
};

interface NormalizedRow {
  id: string;
  title: string;
  description: string;
  badgeText: string;
  badgeVariant: "purple" | "destructive" | "sevHigh" | "cyan" | "meta";
  metaRight?: string;
  detail: ThreatDetailSelection;
  sigmaYaml?: string | null;
}

function normalizeRows(result: RfCtiQueryResult): NormalizedRow[] {
  const { untrusted_source: untrustedSource, untrusted_notice: untrustedNotice } = result.data;
  const moduleLabel = RF_MODULE_LABELS[result.module];
  const base = (
    id: string,
    title: string,
    subtitle: string | undefined,
    fields: Array<{ label: string; value: string }>,
    sigmaYaml?: string | null,
  ): ThreatDetailSelection => ({ id, moduleLabel, title, subtitle, untrustedSource, untrustedNotice, fields, sigmaYaml });

  switch (result.module) {
    case "detection_rules":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.title,
        description: i.description,
        badgeText: i.rule_type,
        badgeVariant: "purple",
        sigmaYaml: i.sigma_yaml,
        detail: base(i.id, i.title, `Type: ${i.rule_type}`, [
          { label: "Rule ID", value: i.id },
          { label: "Rule Type", value: i.rule_type },
          { label: "Description", value: i.description },
        ], i.sigma_yaml),
      }));
    case "vulnerabilities_v2":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.cve,
        description: i.summary,
        badgeText: `Risk ${i.risk_score}`,
        badgeVariant: i.risk_score >= 85 ? "destructive" : "sevHigh",
        metaRight: i.criticality,
        detail: base(i.id, i.cve, `Risk score: ${i.risk_score} (${i.criticality})`, [
          { label: "CVE", value: i.cve },
          { label: "Risk Score", value: String(i.risk_score) },
          { label: "Criticality", value: i.criticality },
          { label: "Summary", value: i.summary },
        ]),
      }));
    case "analyst_notes":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.title,
        description: i.summary,
        badgeText: i.topics[0] ?? "Note",
        badgeVariant: "meta",
        metaRight: i.published_at,
        detail: base(i.id, i.title, i.published_at, [
          { label: "Published", value: i.published_at },
          { label: "Topics", value: i.topics.join(", ") },
          { label: "Summary", value: i.summary },
        ]),
      }));
    case "threat_maps":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.name,
        description: i.description,
        badgeText: i.category,
        badgeVariant: "cyan",
        detail: base(i.id, i.name, i.category, [
          { label: "ID", value: i.id },
          { label: "Category", value: i.category },
          { label: "Description", value: i.description },
        ]),
      }));
    case "lists":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.name,
        description: i.owner,
        badgeText: i.list_type,
        badgeVariant: "meta",
        detail: base(i.id, i.name, `Type: ${i.list_type}`, [
          { label: "ID", value: i.id },
          { label: "List Type", value: i.list_type },
          { label: "Owner", value: i.owner },
        ]),
      }));
    case "identity_credentials":
      return result.data.items.map((i, idx) => ({
        id: `${i.login}-${idx}`,
        title: i.login,
        description: `${i.domain} · ${i.dump_name}`,
        badgeText: "Redacted",
        badgeVariant: "meta",
        metaRight: i.exposed_at,
        detail: base(`${i.login}-${idx}`, i.login, i.dump_name, [
          { label: "Domain", value: i.domain },
          { label: "Exposure", value: i.dump_name },
          { label: "Exposed At", value: i.exposed_at },
          { label: "Redacted Record", value: JSON.stringify(i.raw_redacted, null, 2) },
        ]),
      }));
    case "collective_insights":
      return result.data.items.map((i) => ({
        id: i.id,
        title: i.ioc,
        description: i.source,
        badgeText: `${i.sightings} sightings`,
        badgeVariant: "cyan",
        metaRight: i.last_seen,
        detail: base(i.id, i.ioc, `Sightings: ${i.sightings}`, [
          { label: "IOC", value: i.ioc },
          { label: "Sightings", value: String(i.sightings) },
          { label: "Source", value: i.source },
          { label: "Last Seen", value: i.last_seen },
        ]),
      }));
  }
}

function redactError(err: unknown): string {
  return maskOptimisticPrompt(err instanceof Error ? err.message : String(err));
}

/**
 * Dedicated Recorded Future CTI workbench view.
 * Projects module navigation into `#sidebar-view-slot` (or inline fallback) and renders
 * an Elevation 1 floating sheet plus detached Elevation 2 `ThreatDetailDrawer`.
 */
export function ThreatView({
  onOpenSigmaStudio,
  portalSidebar = true,
  portalTopbar = true,
  className,
}: ThreatViewProps) {
  const [report, setReport] = useState<RfCapabilitiesReport | null>(null);
  const [selectedId, setSelectedId] = useState<string>("overview");
  const [probing, setProbing] = useState(false);
  const [loadingQuery, setLoadingQuery] = useState(false);
  const [lookupInput, setLookupInput] = useState("");
  const [lookingUpIoc, setLookingUpIoc] = useState(false);
  const [filterText, setFilterText] = useState("");
  const [queryResult, setQueryResult] = useState<RfCtiQueryResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [detailItem, setDetailItem] = useState<ThreatDetailSelection | null>(null);
  const [sidebarSlotEl, setSidebarSlotEl] = useState<HTMLElement | null>(null);
  const [topbarSlotEl, setTopbarSlotEl] = useState<HTMLElement | null>(null);

  useEffect(() => {
    setSidebarSlotEl(portalSidebar ? document.getElementById("sidebar-view-slot") : null);
    setTopbarSlotEl(portalTopbar ? document.getElementById("topbar-view-slot") : null);
  }, [portalSidebar, portalTopbar]);

  const runProbe = useCallback(async () => {
    setProbing(true);
    setErrorMsg(null);
    try {
      const next = await threatApi.probeCapabilities();
      setReport(next);
      setSelectedId((prev) => {
        if (prev === "overview") return "overview";
        const exists =
          next.capabilities.some((c) => c.id === prev) ||
          next.separate_auth_modules.some((c) => c.id === prev);
        return exists ? prev : "overview";
      });
    } catch (err) {
      const safe = redactError(err);
      setErrorMsg(safe);
      pushToast({ tone: "error", title: "Capability probe failed", message: safe, source: "threat" });
    } finally {
      setProbing(false);
    }
  }, []);

  const handleIocLookup = useCallback(async () => {
    const clean = lookupInput.trim();
    if (!clean) return;
    if (isPrivateOrReservedTarget(clean)) {
      const msg = "Blocked: private, loopback, link-local, or reserved indicators cannot be sent to external OSINT feeds.";
      setErrorMsg(msg);
      pushToast({ tone: "warning", title: "Lookup blocked", message: msg, source: "threat" });
      return;
    }
    setLookingUpIoc(true);
    setErrorMsg(null);
    try {
      const bundle = await soclensApi.lookupIocIntel(clean);
      const feeds = Array.isArray(bundle?.feeds) ? bundle.feeds : [];
      setDetailItem({
        id: `ioc-${clean}`,
        moduleLabel: "IOC Enrichment",
        title: clean,
        subtitle: `${feeds.length} feed response(s)`,
        untrustedSource: "recorded_future_osint",
        untrustedNotice: "External threat intelligence is untrusted data — verify before taking action.",
        fields:
          feeds.length > 0
            ? feeds.slice(0, 12).map((f) => ({
                label: f.display_name || f.feed,
                value: `${f.verdict || f.status}${f.summary ? ` — ${maskOptimisticPrompt(f.summary)}` : ""}`,
              }))
            : [{ label: "Result", value: "No external intelligence hits returned." }],
      });
    } catch (err) {
      const safe = redactError(err);
      setErrorMsg(safe);
      pushToast({ tone: "error", title: "IOC lookup failed", message: safe, source: "threat" });
    } finally {
      setLookingUpIoc(false);
    }
  }, [lookupInput]);

  useEffect(() => {
    void runProbe();
  }, [runProbe]);

  const selectedEntry: RfCapabilityEntry | null = useMemo(() => {
    if (!report) return null;
    return (
      report.capabilities.find((c) => c.id === selectedId) ??
      report.separate_auth_modules.find((c) => c.id === selectedId) ??
      null
    );
  }, [report, selectedId]);

  const runModuleQuery = useCallback(async (mod: RfCtiModule, query?: string) => {
    setLoadingQuery(true);
    setErrorMsg(null);
    try {
      setQueryResult(await threatApi.queryCtiModule({ module: mod, query, limit: 50 }));
    } catch (err) {
      const safe = redactError(err);
      setQueryResult(null);
      setErrorMsg(safe);
      pushToast({ tone: "error", title: "Threat intel query failed", message: safe, source: "threat" });
    } finally {
      setLoadingQuery(false);
    }
  }, []);

  useEffect(() => {
    if (!report || !selectedEntry) return;
    if (!selectedEntry.active || !isRfCtiModule(selectedEntry.id)) {
      setQueryResult(null);
      return;
    }
    void runModuleQuery(selectedEntry.id, filterText);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report, selectedEntry?.id, selectedEntry?.active]);

  const handleOpenSigma = useCallback(
    (yaml: string, title?: string) => {
      if (onOpenSigmaStudio) {
        onOpenSigmaStudio(yaml, title);
        pushToast({ tone: "success", title: "Sent rule to Sigma Studio", message: title ?? "Insikt Detection Rule", source: "threat" });
      } else {
        pushToast({ tone: "warning", title: "Sigma Studio handler unavailable", message: "Rule cannot be opened until Sigma Studio navigation is wired.", source: "threat" });
      }
    },
    [onOpenSigmaStudio],
  );

  const sidebarNode = (
    <ThreatSidebarSlot
      report={report}
      selectedModule={selectedId}
      probing={probing}
      onSelectModule={(id) => {
        setSelectedId(id);
        setDetailItem(null);
      }}
      onReprobe={() => void runProbe()}
    />
  );

  const isOverview = selectedId === "overview";
  const allProbedRows = useMemo(
    () => (report ? [...report.capabilities, ...report.separate_auth_modules] : []),
    [report],
  );
  const activeBreadcrumb = isOverview
    ? "Overview & Capabilities"
    : selectedEntry?.name ?? selectedId;

  const headerActions = (
    <div className="flex min-w-0 flex-1 items-center justify-between gap-2">
      <div className="flex min-w-0 items-center gap-2 text-[0.8125rem]">
        <span className="font-medium text-muted-foreground">Threat</span>
        <span className="text-dim">/</span>
        <span className="truncate font-semibold text-bright">{activeBreadcrumb}</span>
        {report ? (
          <span className="hidden items-center gap-1.5 text-[0.6875rem] text-muted-foreground sm:inline-flex">
            <span className="text-dim">·</span>
            <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden="true" />
            <span>Recorded Future</span>
            <span className="text-dim">·</span>
            <span className="tabular-nums">{report.active_count}/{report.total_probed} APIs active</span>
          </span>
        ) : null}
      </div>
      <Button
        variant="ghost"
        size="xs"
        data-testid="rf-reprobe-btn"
        disabled={probing}
        onClick={() => void runProbe()}
        className="h-7 shrink-0 rounded-full px-2.5 text-[0.6875rem] text-muted-foreground hover:bg-hover hover:text-bright"
      >
        <RefreshCw className={cn("h-3 w-3", probing && "animate-spin")} aria-hidden="true" />
        {probing ? "Probing..." : "Re-Probe Key"}
      </Button>
    </div>
  );

  const statusMeta = selectedEntry ? RF_STATUS_META[selectedEntry.status] : null;
  const activeCtiSelected = Boolean(!isOverview && selectedEntry?.active && isRfCtiModule(selectedEntry.id));
  const rows = useMemo(() => (queryResult ? normalizeRows(queryResult) : []), [queryResult]);

  function statusDotClass(entry: RfCapabilityEntry): string {
    if (entry.active) return "bg-ok";
    if (entry.status === "missing_data_permissions" || entry.status === "rate_limited") return "bg-warn";
    return "bg-dim";
  }

  function statusTextClass(entry: RfCapabilityEntry): string {
    if (entry.active) return "text-ok";
    if (entry.status === "missing_data_permissions" || entry.status === "rate_limited") return "text-warn";
    return "text-muted-foreground";
  }

  return (
    <div
      data-testid="threat-view"
      className={cn("flex h-full min-h-0 flex-1 overflow-hidden bg-transparent", className)}
    >
      {sidebarSlotEl ? createPortal(sidebarNode, sidebarSlotEl) : null}
      {topbarSlotEl ? createPortal(headerActions, topbarSlotEl) : null}

      <div className="flex min-h-0 flex-1 overflow-hidden">
        {!sidebarSlotEl ? (
          <div className="hidden w-60 shrink-0 overflow-hidden bg-elev-shell sm:flex sm:flex-col">
            {sidebarNode}
          </div>
        ) : null}

        <div
          className="sl-scroll-thin flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-6 py-5 pb-[calc(var(--dock-offset-bottom,80px)+16px)]"
          style={{ containerType: "inline-size" }}
        >
          {!topbarSlotEl ? (
            <div className="flex flex-wrap items-center justify-between gap-2 pb-1">
              {headerActions}
            </div>
          ) : null}

          {errorMsg ? (
            <div data-testid="rf-error-banner" role="alert" className="rounded-lg border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright">
              {errorMsg}
            </div>
          ) : null}

          {isOverview ? (
            <div className="mx-auto flex w-full max-w-[1040px] flex-col gap-5">
              <div className="space-y-1">
                <h1 className="text-xl font-bold tracking-tight text-bright">Recorded Future Intelligence</h1>
                <p className="text-xs text-muted-foreground">
                  Capability-probed API entitlements, separate-auth status, and live indicator enrichment.
                </p>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleIocLookup();
                }}
                className="flex items-center gap-2"
              >
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-dim" aria-hidden="true" />
                  <Input
                    value={lookupInput}
                    onChange={(e) => setLookupInput(e.target.value)}
                    placeholder="Enrich IP, domain, hash, CVE, or threat actor via Recorded Future..."
                    aria-label="Recorded Future IOC lookup"
                    className="h-9 rounded-lg border-border-rim bg-input-bg pl-9 text-xs focus-visible:border-accent-brand"
                  />
                </div>
                <Button
                  type="submit"
                  size="sm"
                  disabled={lookingUpIoc || !lookupInput.trim()}
                  className="h-9 rounded-lg px-4 text-xs font-semibold"
                >
                  {lookingUpIoc ? "Looking up..." : "Lookup"}
                </Button>
              </form>

              <section aria-label="Probed API Capabilities" className="space-y-2">
                <div className="flex items-center justify-between px-1">
                  <h2 className="text-[0.6875rem] font-semibold uppercase tracking-wider text-dim">
                    Probed API Capabilities
                  </h2>
                  {report ? (
                    <span className="font-mono text-[0.65625rem] tabular-nums text-muted-foreground">
                      {report.active_count} active / {allProbedRows.length} total
                    </span>
                  ) : null}
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-border-hairline text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
                        <th className="py-2 pr-3">Capability</th>
                        <th className="py-2 pr-3">Probe Endpoint</th>
                        <th className="py-2 pr-3">Required RF Module</th>
                        <th className="py-2 text-right">Token Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {allProbedRows.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-8 text-center text-muted-foreground">
                            {probing ? "Probing Recorded Future API capabilities..." : "No capability probe data available yet."}
                          </td>
                        </tr>
                      ) : (
                        allProbedRows.map((entry) => (
                          <tr
                            key={entry.id}
                            data-testid={`rf-cap-row-${entry.id}`}
                            onClick={() => {
                              setSelectedId(entry.id);
                              setDetailItem(null);
                            }}
                            className="cursor-pointer border-b border-border-hairline transition-colors hover:bg-hover"
                          >
                            <td className="py-2.5 pr-3 font-medium text-bright">{entry.name}</td>
                            <td className="py-2.5 pr-3 font-mono text-[0.6875rem] text-muted-foreground">
                              {entry.method} {entry.path}
                            </td>
                            <td className="py-2.5 pr-3 text-muted-foreground">
                              {entry.separate_auth ? "Separate OAuth / Key" : "Standard API Key"}
                            </td>
                            <td className="py-2.5 text-right whitespace-nowrap">
                              <span className={cn("inline-flex items-center gap-1.5 font-mono text-[0.6875rem]", statusTextClass(entry))}>
                                <span className={cn("h-1.5 w-1.5 rounded-full", statusDotClass(entry))} aria-hidden="true" />
                                {entry.status_label || RF_STATUS_META[entry.status].label}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          ) : null}

          {!isOverview && selectedEntry && !selectedEntry.active && statusMeta ? (
            <section data-testid="rf-locked-notice" className="flex flex-col gap-2 rounded-xl border border-border-rim bg-surface p-4">
              <div className="flex flex-wrap items-center gap-2">
                <Lock className="h-4 w-4 text-warn-bright" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-bright">{selectedEntry.name}</h3>
                <Badge variant={TONE_TO_BADGE[statusMeta.tone]}>{selectedEntry.status_label || statusMeta.label}</Badge>
              </div>
              <p className="text-xs font-medium text-foreground">{statusMeta.shortNotice}</p>
              <p className="text-xs text-muted-foreground">{maskOptimisticPrompt(selectedEntry.detail)}</p>
              <p className="text-[11px] text-dim">{statusMeta.remediation}</p>
            </section>
          ) : null}

          {activeCtiSelected && selectedEntry ? (
            <section className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative min-w-[200px] flex-1">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-dim" aria-hidden="true" />
                  <Input
                    value={filterText}
                    onChange={(e) => setFilterText(e.target.value)}
                    placeholder={`Filter ${selectedEntry.name}...`}
                    aria-label={`Filter ${selectedEntry.name}`}
                    className="h-8 rounded-lg border-border-rim bg-input-bg pl-8 text-xs focus-visible:border-accent-brand"
                  />
                </div>
                <Button size="sm" disabled={loadingQuery} onClick={() => isRfCtiModule(selectedEntry.id) && void runModuleQuery(selectedEntry.id, filterText)}>
                  {loadingQuery ? "Loading..." : "Search"}
                </Button>
              </div>

              {queryResult ? (
                <>
                  <div data-testid="rf-untrusted-notice" className="flex items-center gap-2 rounded-lg border border-warn/40 bg-warn-bg px-3 py-1.5 text-[11px] text-warn-bright">
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{queryResult.data.untrusted_notice}</span>
                  </div>
                  <div className="divide-y divide-border-hairline">
                    {rows.length === 0 ? (
                      <p className="py-6 text-center text-xs text-muted-foreground">No records matched.</p>
                    ) : (
                      rows.map((row) => (
                        <div
                          key={row.id}
                          data-testid={`rf-row-${row.id}`}
                          className="flex flex-wrap items-start justify-between gap-3 px-2 py-3 transition-colors hover:bg-hover"
                        >
                          <button
                            type="button"
                            onClick={() => setDetailItem(row.detail)}
                            className="min-w-0 flex-1 space-y-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold text-bright">{row.title}</span>
                              <Badge variant={row.badgeVariant}>{row.badgeText}</Badge>
                              {row.metaRight ? <span className="text-[11px] text-dim">{row.metaRight}</span> : null}
                            </div>
                            <p className="break-words text-xs text-muted-foreground">{row.description}</p>
                          </button>
                          {row.sigmaYaml ? (
                            <Button size="xs" data-testid={`rf-open-sigma-${row.id}`} onClick={() => handleOpenSigma(row.sigmaYaml as string, row.title)}>
                              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                              Open in Sigma Studio
                            </Button>
                          ) : null}
                        </div>
                      ))
                    )}
                  </div>
                </>
              ) : loadingQuery ? (
                <p className="py-6 text-center text-xs text-muted-foreground">Loading threat intelligence records...</p>
              ) : null}
            </section>
          ) : null}

          {!isOverview && selectedEntry && selectedEntry.active && !isRfCtiModule(selectedEntry.id) ? (
            <section className="rounded-xl border border-border-rim bg-surface p-4 text-xs text-muted-foreground">
              <div className="mb-1 flex items-center gap-2 text-bright">
                <span className="font-semibold">{selectedEntry.name}</span>
                <Badge variant="ok">{selectedEntry.status_label}</Badge>
              </div>
              <p>Probe succeeded in {selectedEntry.latency_ms} ms ({selectedEntry.method} {selectedEntry.path}).</p>
            </section>
          ) : null}
        </div>
      </div>

      <ThreatDetailDrawer item={detailItem} onClose={() => setDetailItem(null)} onOpenSigmaStudio={onOpenSigmaStudio} />
    </div>
  );
}
