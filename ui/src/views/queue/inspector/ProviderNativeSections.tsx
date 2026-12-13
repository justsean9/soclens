import { useEffect, useMemo, useState } from "react";
import {
  Check, Copy, ExternalLink, Lock, MapPin, MessageSquare, Search, Shield,
} from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Card } from "../../../components/ui/card";
import { cn } from "../../../lib/utils";
import { useSafeTimeout } from "../../../hooks/useSafeTimeout";
import type { AlertQueueItem, ProviderDescriptor, ProviderFieldMapping } from "../../../types";
import {
  ComplianceChipRow,
  DrilldownQueryCard,
  MitreStrip,
  MonospaceCopyWell,
  ScoreGaugeBar,
  SeverityBars,
  TlpBadge,
} from "./NativeHeroWidgets";
import type { ProviderNativeBlueprint } from "./providerLayouts";
import {
  type FlattenedJsonField,
  interpolateSplunkTokens,
  lookupAnyPath,
  lookupJsonPath,
  unwrapDisplayValue,
} from "./rawJsonExplorer";

export interface ProviderNativeSectionsProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  blueprint: ProviderNativeBlueprint;
  flattenedFields: FlattenedJsonField[];
  onPivotToHunt: (query: string) => void;
  onAskCopilot: (prompt: string) => void;
  onOpenInSource?: (alertId: string) => void;
  onOpenMapField: (fieldPath: string, existing?: ProviderFieldMapping) => void;
}

interface ResolvedDisplayField {
  label: string;
  value: string;
  path: string;
  group: string;
  semantic: string;
  mapping?: ProviderFieldMapping;
}

const SECTION_LABEL_FOR_MAPPED: Record<string, string> = {
  overview: "Overview",
  telemetry: "Telemetry",
  entities: "Entities",
  risk_mitre: "Risk & MITRE",
  compliance: "Compliance",
  custom_pinned: "Pinned Custom",
};

function copyText(text: string) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function collectStringArray(root: unknown, paths?: readonly string[]): string[] {
  if (!paths || paths.length === 0) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (val: string) => {
    const clean = val.trim();
    if (!clean) return;
    const low = clean.toLowerCase();
    if (seen.has(low)) return;
    seen.add(low);
    out.push(clean);
  };
  for (const p of paths) {
    const raw = lookupJsonPath(root, p);
    if (Array.isArray(raw)) {
      for (const item of raw) {
        if (typeof item === "string" || typeof item === "number") {
          add(String(item));
        } else if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          const cand =
            rec.id ?? rec.technique_id ?? rec.name ?? rec.definition ?? rec.label ?? "";
          if (cand) add(String(cand));
        }
      }
    } else if (typeof raw === "string") {
      for (const part of raw.split(",")) add(part);
    }
  }
  return out;
}

export function computeClaimedNativePaths(
  alert: AlertQueueItem,
  blueprint: ProviderNativeBlueprint,
  flattenedFields: FlattenedJsonField[],
): Set<string> {
  const claimed = new Set<string>();
  const raw = alert.raw_json;
  for (const p of blueprint.descriptionPaths) {
    if (lookupJsonPath(raw, p) !== undefined) claimed.add(p.toLowerCase());
  }
  for (const kpi of blueprint.kpiSpecs ?? []) {
    const hit = lookupAnyPath(raw, kpi.paths);
    if (hit) claimed.add(hit.path.toLowerCase());
  }
  for (const f of blueprint.fields) {
    const hit = lookupAnyPath(raw, f.paths);
    if (hit) claimed.add(hit.path.toLowerCase());
  }
  for (const w of blueprint.codeWells ?? []) {
    const hit = lookupAnyPath(raw, w.paths);
    if (hit) claimed.add(hit.path.toLowerCase());
  }
  if (blueprint.queryField) {
    for (const p of [...blueprint.queryField.labelPaths, ...blueprint.queryField.queryPaths]) {
      if (lookupJsonPath(raw, p) !== undefined) claimed.add(p.toLowerCase());
    }
  }
  for (const ff of flattenedFields) {
    if (ff.mapping && ff.mapping.target_section !== "hidden_internal") {
      claimed.add(ff.path.toLowerCase());
    }
  }
  return claimed;
}

export function ProviderNativeSections({
  alert,
  provider,
  blueprint,
  flattenedFields,
  onPivotToHunt,
  onAskCopilot,
  onOpenInSource,
  onOpenMapField,
}: ProviderNativeSectionsProps) {
  const [activeGroup, setActiveGroup] = useState("All");
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();
  const raw = alert.raw_json;

  useEffect(() => {
    setActiveGroup("All");
  }, [alert.id]);

  const nativeDescription = useMemo(() => {
    const hit = lookupAnyPath(raw, blueprint.descriptionPaths);
    if (hit) return hit.value;
    return alert.summary || "";
  }, [raw, blueprint.descriptionPaths, alert.summary]);

  const kpis = useMemo(() => {
    return (blueprint.kpiSpecs ?? [])
      .map((k) => {
        const hit = lookupAnyPath(raw, k.paths);
        if (!hit) return null;
        const num = Number(hit.value);
        return {
          ...k,
          value: hit.value,
          numValue: Number.isFinite(num) ? num : null,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [raw, blueprint.kpiSpecs]);

  const resolvedFields = useMemo<ResolvedDisplayField[]>(() => {
    const list: ResolvedDisplayField[] = [
      {
        label: "Event ID",
        value: alert.external_id,
        path: "event_id",
        group: blueprint.groupOrder?.[0] ?? "Overview",
        semantic: "plain",
      },
      {
        label: "Tenant / Site",
        value: alert.tenant_id || "—",
        path: "tenant_id",
        group: blueprint.groupOrder?.[0] ?? "Overview",
        semantic: "tenant",
      },
      {
        label: "Owner",
        value: alert.assignee || "unassigned",
        path: "owner",
        group: blueprint.groupOrder?.[0] ?? "Overview",
        semantic: "plain",
      },
    ];
    const seenLabels = new Set(list.map((x) => x.label.toLowerCase()));
    const seenPaths = new Set<string>();

    // Promoted DB-mapped fields first so team mappings override/enrich native rows cleanly
    for (const ff of flattenedFields) {
      if (!ff.mapping || ff.isEmpty || ff.mapping.target_section === "hidden_internal") continue;
      const grp = SECTION_LABEL_FOR_MAPPED[ff.mapping.target_section] ?? "Mapped Fields";
      list.push({
        label: ff.mapping.display_label,
        value: ff.displayValue,
        path: ff.path,
        group: grp,
        semantic: ff.mapping.semantic_type,
        mapping: ff.mapping,
      });
      seenLabels.add(ff.mapping.display_label.toLowerCase());
      seenPaths.add(ff.path.toLowerCase());
    }

    for (const spec of blueprint.fields) {
      if (seenLabels.has(spec.label.toLowerCase())) continue;
      const hit = lookupAnyPath(raw, spec.paths);
      if (!hit || seenPaths.has(hit.path.toLowerCase())) continue;
      seenLabels.add(spec.label.toLowerCase());
      seenPaths.add(hit.path.toLowerCase());
      list.push({
        label: spec.label,
        value: hit.value,
        path: hit.path,
        group: spec.group,
        semantic: spec.semantic ?? "plain",
      });
    }

    for (const f of alert.evidence?.facts ?? []) {
      if (!f.value || seenLabels.has(f.label.toLowerCase())) continue;
      seenLabels.add(f.label.toLowerCase());
      list.push({
        label: f.label,
        value: f.value,
        path: f.label.toLowerCase().replace(/\s+/g, "_"),
        group: blueprint.groupOrder?.[0] ?? "Overview",
        semantic: "plain",
      });
    }
    return list;
  }, [alert, blueprint, flattenedFields, raw]);

  const groups = useMemo(() => {
    const present = Array.from(new Set(resolvedFields.map((f) => f.group)));
    if (blueprint.groupOrder) {
      present.sort((a, b) => {
        const ia = blueprint.groupOrder!.indexOf(a);
        const ib = blueprint.groupOrder!.indexOf(b);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      });
    }
    return present.length > 1 ? ["All", ...present] : [];
  }, [resolvedFields, blueprint.groupOrder]);

  const visibleFields = useMemo(() => {
    if (activeGroup === "All" || groups.length === 0) return resolvedFields;
    return resolvedFields.filter((f) => f.group === activeGroup);
  }, [resolvedFields, activeGroup, groups.length]);

  const drilldown = useMemo(() => {
    if (!blueprint.queryField) return null;
    const qHit = lookupAnyPath(raw, blueprint.queryField.queryPaths);
    if (!qHit) return null;
    const lHit = lookupAnyPath(raw, blueprint.queryField.labelPaths);
    const query = blueprint.queryField.interpolateTokens
      ? interpolateSplunkTokens(qHit.value, raw)
      : qHit.value;
    const label = lHit
      ? blueprint.queryField.interpolateTokens
        ? interpolateSplunkTokens(lHit.value, raw)
        : lHit.value
      : undefined;
    return { title: blueprint.queryField.title, label, query };
  }, [raw, blueprint.queryField]);

  const codeWells = useMemo(() => {
    return (blueprint.codeWells ?? [])
      .map((w) => {
        const hit = lookupAnyPath(raw, w.paths);
        return hit ? { label: w.label, value: hit.value } : null;
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [raw, blueprint.codeWells]);

  const complianceItems = useMemo(
    () => collectStringArray(raw, blueprint.compliancePaths),
    [raw, blueprint.compliancePaths],
  );
  const tlpItems = useMemo(
    () => collectStringArray(raw, blueprint.tlpPaths),
    [raw, blueprint.tlpPaths],
  );
  const mitreItems = useMemo(
    () => collectStringArray(raw, blueprint.mitrePaths),
    [raw, blueprint.mitrePaths],
  );

  return (
    <div className="space-y-3">
      <Card
        data-testid="provider-native-overview"
        className="sl-card overflow-hidden border-border/60 bg-card"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/75 px-3 py-2 text-xs font-bold text-bright">
          <span className="inline-flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5 text-accent-soft" />
            {blueprint.overviewTitle}
          </span>
          <div className="flex items-center gap-2">
            {tlpItems.map((t) => (
              <TlpBadge key={t} value={t} />
            ))}
            <span className="font-mono text-[0.65625rem] font-normal text-dim">{alert.external_id}</span>
            {onOpenInSource && alert.source !== "demo" && (
              <button
                type="button"
                onClick={() => onOpenInSource(alert.id)}
                title={`Open this event in ${provider.display_name}`}
                className="inline-flex items-center gap-1 rounded border border-border bg-deep px-1.5 py-0.5 text-[0.65625rem] font-medium text-cyan-bright transition-colors hover:border-cyan/60 hover:bg-hover hover:text-bright"
              >
                <span>Open in {provider.display_name}</span>
                <ExternalLink className="h-2.5 w-2.5" />
              </button>
            )}
          </div>
        </div>

        {nativeDescription && (
          <div
            data-testid="native-alert-description"
            className="border-b border-border/45 bg-surface/35 px-3 py-2.5"
          >
            <div className="mb-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim">
              Description
            </div>
            <p className="sl-prose-cap whitespace-pre-wrap text-xs leading-relaxed text-foreground">
              {nativeDescription}
            </p>
          </div>
        )}

        {kpis.length > 0 && (
          <div className="grid grid-cols-2 gap-2 border-b border-border/45 bg-surface/20 p-3 sm:grid-cols-4">
            {kpis.map((k) => (
              <div key={k.label} className="rounded-md border border-border/55 bg-deep/70 px-2.5 py-2">
                {k.kind === "score" && k.numValue !== null ? (
                  <ScoreGaugeBar label={k.label} value={k.numValue} max={k.max ?? 100} />
                ) : (
                  <>
                    <div className="text-[0.59375rem] font-semibold uppercase tracking-wider text-dim">
                      {k.label}
                    </div>
                    <div className="mt-1">
                      {k.kind === "severity_bars" ? (
                        <SeverityBars value={k.value} />
                      ) : (
                        <Badge variant="meta" className="font-mono text-[0.65625rem] capitalize">
                          {unwrapDisplayValue(k.value)}
                        </Badge>
                      )}
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        )}

        {(complianceItems.length > 0 || mitreItems.length > 0) && (
          <div className="space-y-2 border-b border-border/45 bg-surface/20 px-3 py-2">
            <ComplianceChipRow items={complianceItems} />
            <MitreStrip items={mitreItems} />
          </div>
        )}

        {groups.length > 0 && (
          <div className="flex flex-wrap items-center gap-1 border-b border-border/45 bg-surface/30 px-3 py-1.5">
            {groups.map((grp) => (
              <button
                key={grp}
                type="button"
                onClick={() => setActiveGroup(grp)}
                className={cn(
                  "rounded-full border px-2 py-0.5 text-[0.65625rem] font-medium transition-colors",
                  activeGroup === grp
                    ? "border-primary-border bg-accent-active text-bright"
                    : "border-border/70 bg-deep/60 text-muted-foreground hover:border-border-strong hover:text-bright",
                )}
              >
                {grp}
              </button>
            ))}
          </div>
        )}

        <div className="grid grid-cols-1 gap-px bg-border/50 text-xs sm:grid-cols-2">
          {visibleFields.map((f) => (
            <div key={`${f.group}:${f.path}:${f.label}`} className="group relative bg-card px-3 py-2">
              <div className="flex items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1 text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
                  {f.label}
                  {f.mapping && (
                    <Badge variant="cyan" className="px-1 py-0 text-[0.53125rem]">
                      {f.mapping.locked_for_analysts && <Lock className="mr-0.5 h-2 w-2" />}
                      Mapped
                    </Badge>
                  )}
                </span>
                <div className="flex items-center gap-0.5 opacity-80 transition-opacity group-hover:opacity-100">
                  <button
                    type="button"
                    title="Copy value"
                    onClick={() => {
                      copyText(f.value);
                      setCopiedPath(f.path);
                      scheduleTimeout(() => setCopiedPath(null), 1100);
                    }}
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
                  >
                    {copiedPath === f.path ? (
                      <Check className="h-3 w-3 text-ok-bright" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                  </button>
                  <button
                    type="button"
                    title="Hunt in 7d Threat Hunt"
                    onClick={() =>
                      onPivotToHunt(`Sweep ${f.label} (${f.value}) for tenant ${alert.tenant_id || "all"}`)
                    }
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-accent-soft"
                  >
                    <Search className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    title="Ask AI Copilot"
                    onClick={() =>
                      onAskCopilot(`Investigate ${f.label} = ${f.value} on ${alert.external_id}`)
                    }
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-cyan-bright"
                  >
                    <MessageSquare className="h-3 w-3" />
                  </button>
                  {f.path !== "event_id" && f.path !== "tenant_id" && f.path !== "owner" && (
                    <button
                      type="button"
                      title={f.mapping ? "Edit shared field mapping" : "Map field for team DB"}
                      onClick={() => onOpenMapField(f.path, f.mapping)}
                      className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
                    >
                      <MapPin className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>
              <div className="mt-0.5 break-all font-mono text-[0.6875rem] text-bright">
                {f.semantic === "badge" ? (
                  <Badge variant="meta" className="font-mono text-[0.625rem]">
                    {f.value}
                  </Badge>
                ) : (
                  f.value
                )}
              </div>
            </div>
          ))}
        </div>

        {codeWells.map((w) => (
          <MonospaceCopyWell key={w.label} label={w.label} value={w.value} />
        ))}
      </Card>

      {drilldown && (
        <DrilldownQueryCard
          title={drilldown.title}
          label={drilldown.label}
          query={drilldown.query}
          onPivotToHunt={onPivotToHunt}
        />
      )}
    </div>
  );
}
