import { useEffect, useMemo, useState } from "react";
import { Check, Copy, ExternalLink, Lock, MapPin, MessageSquare, Search, Shield } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Card } from "../../../components/ui/card";
import { useSafeTimeout } from "../../../hooks/useSafeTimeout";
import {
  formatCompactExternalId,
  formatDispositionFallbackLabel,
  formatHumanTimestamp,
  formatOwnerDisplay,
  formatRelativeTimestamp,
  formatStatusFallbackLabel,
  formatStructuredFieldValue,
  toIsoTimestamp,
} from "../../../lib/queueFormatters";
import { buildAlertHydrationExtras, hydrateQueueText } from "../../../lib/queueHydrate";
import { cn } from "../../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, ProviderFieldMapping } from "../../../types";
import {
  ComplianceChipRow, DrilldownQueryCard, MitreStrip, MonospaceCopyWell, ScoreGaugeBar,
  SeverityBars, TlpBadge,
} from "./NativeHeroWidgets";
import type { ProviderNativeBlueprint } from "./providerLayouts";
import {
  type FlattenedJsonField, interpolateSplunkTokens, lookupAnyPath, lookupJsonPath, unwrapDisplayValue,
} from "./rawJsonExplorer";

export interface ProviderNativeSectionsProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  blueprint: ProviderNativeBlueprint;
  flattenedFields: FlattenedJsonField[];
  timezone?: string | null;
  onPivotToHunt: (query: string) => void;
  onAskCopilot: (prompt: string) => void;
  onOpenInSource?: (alertId: string) => void;
  onOpenMapField: (fieldPath: string, existing?: ProviderFieldMapping) => void;
}

interface ResolvedDisplayField {
  label: string;
  value: string;
  rawValue?: unknown;
  rawTemplate?: string | null;
  displayOverride?: string;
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

const HYDRATABLE_FIELD_PATHS = new Set([
  "rule_title", "orig_rule_title", "rule_description", "orig_rule_description", "description",
]);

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
        if (typeof item === "string" || typeof item === "number") add(String(item));
        else if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          const cand = rec.id ?? rec.technique_id ?? rec.name ?? rec.definition ?? rec.label ?? "";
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
  for (const p of blueprint.descriptionPaths) if (lookupJsonPath(raw, p) !== undefined) claimed.add(p.toLowerCase());
  for (const kpi of blueprint.kpiSpecs ?? []) { const h = lookupAnyPath(raw, kpi.paths); if (h) claimed.add(h.path.toLowerCase()); }
  for (const f of blueprint.fields) { const h = lookupAnyPath(raw, f.paths); if (h) claimed.add(h.path.toLowerCase()); }
  for (const w of blueprint.codeWells ?? []) { const h = lookupAnyPath(raw, w.paths); if (h) claimed.add(h.path.toLowerCase()); }
  if (blueprint.queryField) {
    for (const p of [...blueprint.queryField.labelPaths, ...blueprint.queryField.queryPaths]) {
      if (lookupJsonPath(raw, p) !== undefined) claimed.add(p.toLowerCase());
    }
  }
  for (const ff of flattenedFields) {
    if (ff.mapping && ff.mapping.target_section !== "hidden_internal") claimed.add(ff.path.toLowerCase());
  }
  return claimed;
}

function renderNativeFieldValue(f: ResolvedDisplayField, timezone?: string | null) {
  if (f.semantic === "timestamp") {
    const cand = f.rawValue ?? f.value;
    const iso = toIsoTimestamp(cand);
    if (iso) {
      return (
        <span className="inline-flex flex-wrap items-baseline gap-1.5">
          <time dateTime={iso} title={`${iso} (raw: ${f.value})`}>{formatHumanTimestamp(cand, timezone)}</time>
          <span className="text-[0.625rem] font-normal text-dim">({formatRelativeTimestamp(cand)})</span>
        </span>
      );
    }
  }
  if (f.semantic === "status" || f.semantic === "disposition" || f.semantic === "badge") {
    const label =
      f.semantic === "status" && (/^\d+$/.test(f.value) || f.value.includes("_") || f.value.startsWith("investigation:"))
        ? formatStatusFallbackLabel(f.value)
        : f.semantic === "disposition" && (/^disposition:/i.test(f.value) || /^\d+$/.test(f.value) || f.value.includes("_"))
          ? formatDispositionFallbackLabel(f.value)
          : f.value;
    return (
      <Badge variant="meta" className="font-mono text-[0.625rem]" title={label !== f.value ? `Raw: ${f.value}` : undefined}>
        {label}
      </Badge>
    );
  }

  const formatted = formatStructuredFieldValue(f.path, f.rawValue ?? f.value, timezone);
  if (formatted.kind === "timestamp" && formatted.iso) {
    return (
      <span className="inline-flex flex-wrap items-baseline gap-1.5">
        <time dateTime={formatted.iso} title={`${formatted.iso} (raw: ${formatted.rawText})`}>{formatted.text}</time>
        {formatted.relative && <span className="text-[0.625rem] font-normal text-dim">({formatted.relative})</span>}
      </span>
    );
  }
  if (formatted.kind === "chips" && formatted.items && formatted.items.length > 0) {
    return (
      <div className="flex flex-wrap gap-1 pt-0.5">
        {formatted.items.slice(0, 12).map((item, idx) => (
          <Badge key={`${item}-${idx}`} variant="outline" className="font-mono text-[0.625rem]">{item}</Badge>
        ))}
        {formatted.items.length > 12 && <span className="text-[0.625rem] text-dim">+{formatted.items.length - 12} more</span>}
      </div>
    );
  }
  if (formatted.kind === "bytes" || formatted.kind === "duration") {
    return <span title={`Raw: ${formatted.rawText}`}>{formatted.text}</span>;
  }
  if (formatted.kind === "boolean") {
    return <Badge variant={formatted.boolValue ? "cyan" : "outline"} className="font-mono text-[0.625rem]">{formatted.text}</Badge>;
  }
  if (formatted.kind === "sentinel") return <span className="italic text-dim">{formatted.text}</span>;
  if ((formatted.kind === "json_object" || formatted.kind === "json_array") && formatted.parsedJson !== undefined) {
    return (
      <details className="space-y-1">
        <summary className="cursor-pointer text-[0.6875rem] text-bright hover:text-cyan-bright">{formatted.text}</summary>
        <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-border/50 bg-deep/85 p-1.5 text-[0.625rem] text-foreground">
          {formatted.rawText}
        </pre>
      </details>
    );
  }
  return (
    <span title={f.rawTemplate ? `Raw template: ${f.rawTemplate}` : f.displayOverride ? f.value : undefined}>
      {f.displayOverride ?? formatted.text}
    </span>
  );
}

export function ProviderNativeSections({
  alert, provider, blueprint, flattenedFields, timezone,
  onPivotToHunt, onAskCopilot, onOpenInSource, onOpenMapField,
}: ProviderNativeSectionsProps) {
  const [activeGroup, setActiveGroup] = useState("All");
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();
  const raw = alert.raw_json;
  const alertExtras = useMemo(() => buildAlertHydrationExtras(alert), [alert]);

  useEffect(() => { setActiveGroup("All"); }, [alert.id]);

  const nativeDescription = useMemo(() => {
    const hit = lookupAnyPath(raw, blueprint.descriptionPaths);
    const base = hit ? hit.value : alert.summary || "";
    return base ? hydrateQueueText(base, raw, alertExtras) : "";
  }, [raw, blueprint.descriptionPaths, alert.summary, alertExtras]);

  const kpis = useMemo(() => (blueprint.kpiSpecs ?? [])
    .map((k) => {
      const hit = lookupAnyPath(raw, k.paths);
      if (!hit) return null;
      const num = Number(hit.value);
      return { ...k, value: hit.value, numValue: Number.isFinite(num) ? num : null };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null), [raw, blueprint.kpiSpecs]);

  const resolvedFields = useMemo<ResolvedDisplayField[]>(() => {
    const compactId = formatCompactExternalId(alert.external_id);
    const firstGroup = blueprint.groupOrder?.[0] ?? "Overview";
    const list: ResolvedDisplayField[] = [
      {
        label: "Event ID", value: alert.external_id,
        displayOverride: compactId !== alert.external_id ? compactId : undefined,
        path: "event_id", group: firstGroup, semantic: "plain",
      },
      { label: "Tenant / Site", value: alert.tenant_id || "—", path: "tenant_id", group: firstGroup, semantic: "tenant" },
      { label: "Owner", value: formatOwnerDisplay(alert.assignee, raw), path: "owner", group: firstGroup, semantic: "plain" },
    ];
    const seenLabels = new Set(list.map((x) => x.label.toLowerCase()));
    const seenPaths = new Set<string>();

    for (const ff of flattenedFields) {
      if (!ff.mapping || ff.isEmpty || ff.mapping.target_section === "hidden_internal") continue;
      list.push({
        label: ff.mapping.display_label, value: ff.displayValue, rawValue: ff.rawValue,
        path: ff.path, group: SECTION_LABEL_FOR_MAPPED[ff.mapping.target_section] ?? "Mapped Fields",
        semantic: ff.mapping.semantic_type, mapping: ff.mapping,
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
      const leaf = (hit.path.split(".").pop() ?? hit.path).toLowerCase();
      let displayVal = hit.value;
      let rawTemplate: string | null = null;
      if (HYDRATABLE_FIELD_PATHS.has(leaf) && hit.value.includes("$")) {
        const hydrated = hydrateQueueText(hit.value, raw, alertExtras, { collapseWhitespace: true });
        if (hydrated !== hit.value) { rawTemplate = hit.value; displayVal = hydrated; }
      }
      list.push({
        label: spec.label, value: displayVal, rawValue: rawTemplate ? displayVal : hit.raw,
        rawTemplate, path: hit.path, group: spec.group, semantic: spec.semantic ?? "plain",
      });
    }

    for (const f of alert.evidence?.facts ?? []) {
      if (!f.value || seenLabels.has(f.label.toLowerCase())) continue;
      seenLabels.add(f.label.toLowerCase());
      list.push({
        label: f.label, value: f.value, path: f.label.toLowerCase().replace(/\s+/g, "_"),
        group: firstGroup, semantic: "plain",
      });
    }
    return list;
  }, [alert, alertExtras, blueprint, flattenedFields, raw]);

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

  const visibleFields = useMemo(
    () => (activeGroup === "All" || groups.length === 0 ? resolvedFields : resolvedFields.filter((f) => f.group === activeGroup)),
    [resolvedFields, activeGroup, groups.length],
  );

  const drilldown = useMemo(() => {
    if (!blueprint.queryField) return null;
    const qHit = lookupAnyPath(raw, blueprint.queryField.queryPaths);
    if (!qHit) return null;
    const lHit = lookupAnyPath(raw, blueprint.queryField.labelPaths);
    const query = blueprint.queryField.interpolateTokens
      ? hydrateQueueText(qHit.value, raw, alertExtras, { collapseWhitespace: true })
      : qHit.value;
    const label = lHit
      ? (blueprint.queryField.interpolateTokens ? interpolateSplunkTokens(lHit.value, raw) : lHit.value)
      : undefined;
    return { title: blueprint.queryField.title, label, query };
  }, [raw, blueprint.queryField, alertExtras]);

  const codeWells = useMemo(() => (blueprint.codeWells ?? [])
    .map((w) => { const hit = lookupAnyPath(raw, w.paths); return hit ? { label: w.label, value: hit.value } : null; })
    .filter((x): x is NonNullable<typeof x> => x !== null), [raw, blueprint.codeWells]);

  const complianceItems = useMemo(() => collectStringArray(raw, blueprint.compliancePaths), [raw, blueprint.compliancePaths]);
  const tlpItems = useMemo(() => collectStringArray(raw, blueprint.tlpPaths), [raw, blueprint.tlpPaths]);
  const mitreItems = useMemo(() => collectStringArray(raw, blueprint.mitrePaths), [raw, blueprint.mitrePaths]);

  return (
    <div className="space-y-3">
      <Card data-testid="provider-native-overview" className="sl-card overflow-hidden border-border/60 bg-card">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/75 px-3 py-2 text-xs font-bold text-bright">
          <span className="inline-flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5 text-accent-soft" />{blueprint.overviewTitle}
          </span>
          <div className="flex items-center gap-2">
            {tlpItems.map((t) => <TlpBadge key={t} value={t} />)}
            <span className="font-mono text-[0.65625rem] font-normal text-dim" title={alert.external_id}>
              {formatCompactExternalId(alert.external_id)}
            </span>
            {onOpenInSource && alert.source !== "demo" && (
              <button
                type="button" onClick={() => onOpenInSource(alert.id)}
                title={`Open this event in ${provider.display_name}`}
                className="inline-flex items-center gap-1 rounded border border-border bg-deep px-1.5 py-0.5 text-[0.65625rem] font-medium text-cyan-bright transition-colors hover:border-cyan/60 hover:bg-hover hover:text-bright"
              >
                <span>Open in {provider.display_name}</span><ExternalLink className="h-2.5 w-2.5" />
              </button>
            )}
          </div>
        </div>

        {nativeDescription && (
          <div data-testid="native-alert-description" className="border-b border-border/45 bg-surface/35 px-3 py-2.5">
            <div className="mb-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim">Description</div>
            <p className="sl-prose-cap whitespace-pre-wrap text-xs leading-relaxed text-foreground">{nativeDescription}</p>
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
                    <div className="text-[0.59375rem] font-semibold uppercase tracking-wider text-dim">{k.label}</div>
                    <div className="mt-1">
                      {k.kind === "severity_bars" ? (
                        <SeverityBars value={k.value} />
                      ) : (
                        <Badge variant="meta" className="font-mono text-[0.65625rem] capitalize">{unwrapDisplayValue(k.value)}</Badge>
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
                key={grp} type="button" onClick={() => setActiveGroup(grp)}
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
                      {f.mapping.locked_for_analysts && <Lock className="mr-0.5 h-2 w-2" />}Mapped
                    </Badge>
                  )}
                </span>
                <div className="flex items-center gap-0.5 opacity-80 transition-opacity group-hover:opacity-100">
                  <button
                    type="button" title="Copy value"
                    onClick={() => { copyText(f.value); setCopiedPath(f.path); scheduleTimeout(() => setCopiedPath(null), 1100); }}
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
                  >
                    {copiedPath === f.path ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
                  </button>
                  <button
                    type="button" title="Hunt in 7d Threat Hunt"
                    onClick={() => onPivotToHunt(`Sweep ${f.label} (${f.value}) for tenant ${alert.tenant_id || "all"}`)}
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-accent-soft"
                  >
                    <Search className="h-3 w-3" />
                  </button>
                  <button
                    type="button" title="Ask AI Copilot"
                    onClick={() => onAskCopilot(`Investigate ${f.label} = ${f.value} on ${alert.external_id}`)}
                    className="rounded p-0.5 text-dim hover:bg-hover hover:text-cyan-bright"
                  >
                    <MessageSquare className="h-3 w-3" />
                  </button>
                  {f.path !== "event_id" && f.path !== "tenant_id" && f.path !== "owner" && (
                    <button
                      type="button" title={f.mapping ? "Edit shared field mapping" : "Map field for team DB"}
                      onClick={() => onOpenMapField(f.path, f.mapping)}
                      className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
                    >
                      <MapPin className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>
              <div className="mt-0.5 break-all font-mono text-[0.6875rem] text-bright">
                {renderNativeFieldValue(f, timezone)}
              </div>
            </div>
          ))}
        </div>

        {codeWells.map((w) => <MonospaceCopyWell key={w.label} label={w.label} value={w.value} />)}
      </Card>

      {drilldown && (
        <DrilldownQueryCard
          title={drilldown.title} label={drilldown.label} query={drilldown.query} onPivotToHunt={onPivotToHunt}
        />
      )}
    </div>
  );
}
