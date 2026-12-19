import { useMemo, useState } from "react";
import {
  AlertTriangle, ArrowRight, Check, ChevronDown, ChevronRight, Copy, Cpu, FileText,
  Globe, Link2, Mail, MessageSquare, Network, Paperclip, Search, ShieldAlert, ShieldCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { useProviderFieldMappings } from "../../hooks/useProviderFieldMappings";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { formatBytes } from "../../lib/queueFormatters";
import { cn } from "../../lib/utils";
import type {
  AlertQueueItem, EmailEvidence, EndpointEvidence, NetworkEvidence, NormalizedObservable,
  ProviderDescriptor, ProviderFieldMapping,
} from "../../types";
import { DynamicFieldsExplorer } from "./inspector/DynamicFieldsExplorer";
import { FieldMappingPopover } from "./inspector/FieldMappingPopover";
import { FieldMappingsManagerModal } from "./inspector/FieldMappingsManagerModal";
import { resolveProviderBlueprint } from "./inspector/providerLayouts";
import { computeClaimedNativePaths, ProviderNativeSections } from "./inspector/ProviderNativeSections";
import { extractMappedObservables, flattenRawJson, lookupJsonPath } from "./inspector/rawJsonExplorer";

export interface SourceEvidenceCardProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  mode?: "summary" | "full";
  isAdmin?: boolean;
  timezone?: string | null;
  configuredTenantField?: string | null;
  tenantAliases?: readonly string[] | string | null;
  onPivotToHunt: (query: string) => void;
  onAskCopilot: (prompt: string) => void;
  onOpenInSource?: (alertId: string) => void;
}

const defangIndicator = (v: string) => v.replace(/@/g, "[@]").replace(/\./g, "[.]");

function inferKind(val: string): string {
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) return "email";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(val)) return "ip";
  if (/^[a-f0-9]{32,64}$/i.test(val)) return "hash";
  if (/^CVE-\d{4}-\d{4,}$/i.test(val)) return "cve";
  if (val.includes(".") && !val.includes(" ")) return /^(srv-|win-|ws-)/i.test(val) ? "host" : "domain";
  return "entity";
}

function extractDomain(val?: string | null): string {
  if (!val) return "";
  const clean = val.replace(/[<>]/g, "").trim().toLowerCase();
  const at = clean.lastIndexOf("@");
  return at >= 0 ? clean.slice(at + 1) : clean;
}

function authVariant(r?: string | null): "ok" | "destructive" | "warn" | "secondary" {
  const l = (r || "none").toLowerCase();
  if (l === "pass" || l === "aligned") return "ok";
  if (l === "fail") return "destructive";
  if (l === "softfail" || l === "temperror" || l === "neutral") return "warn";
  return "secondary";
}

function verdictTone(v?: string | null): "destructive" | "warn" | "ok" | "secondary" {
  const l = (v || "").toLowerCase();
  if (l === "malicious" || l === "phishing" || l === "threat") return "destructive";
  if (l === "suspicious" || l === "warn") return "warn";
  if (l === "benign" || l === "clean" || l === "internal") return "ok";
  return "secondary";
}

function copyText(text: string) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function EmailSecurityPanel({
  email, mode, onPivotToHunt, onAskCopilot,
}: {
  email: EmailEvidence; mode: "summary" | "full";
  onPivotToHunt: (q: string) => void; onAskCopilot: (p: string) => void;
}) {
  const [showBody, setShowBody] = useState(mode === "full");
  const [showHeaders, setShowHeaders] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();

  const senderDom = email.sender_domain?.toLowerCase() || extractDomain(email.sender_email);
  const rpDom = extractDomain(email.return_path);
  const rtDom = extractDomain(email.reply_to);
  const rpMismatch = Boolean(rpDom && senderDom && rpDom !== senderDom);
  const rtMismatch = Boolean(email.reply_to && email.reply_to.toLowerCase() !== email.sender_email.toLowerCase() && rtDom !== senderDom);

  const copyWithFlash = (k: string, val: string) => {
    copyText(val); setCopiedKey(k); scheduleTimeout(() => setCopiedKey((c) => (c === k ? null : c)), 1200);
  };

  return (
    <Card className="sl-card overflow-hidden border-border/60 bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/75 px-3 py-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-bold text-bright">
          <Mail className="h-3.5 w-3.5 text-cyan-bright" />Email Security Inspection
        </span>
        <div className="flex flex-wrap items-center gap-1">
          {email.quarantine_status && <Badge variant={email.quarantine_status.toLowerCase().includes("quarant") ? "ok" : "warn"} className="text-[0.625rem]">{email.quarantine_status}</Badge>}
          {email.pab_reported && <Badge variant="cyan" className="text-[0.625rem]">PAB Reported</Badge>}
          {email.is_simulated_phish && <Badge variant="purple" className="text-[0.625rem]">Simulated Phish</Badge>}
          {email.threat_type && <Badge variant="destructive" className="text-[0.625rem]">{email.threat_type}</Badge>}
        </div>
      </div>

      <div className="divide-y divide-border/60 text-xs">
        <div className="grid grid-cols-[92px_1fr] gap-2 px-3 py-1.5"><span className="text-muted-foreground">Subject</span><span className="font-semibold text-bright">{email.subject || "(no subject)"}</span></div>
        <div className="grid grid-cols-[92px_1fr] gap-2 px-3 py-1.5"><span className="text-muted-foreground">From</span><span className="break-all font-mono text-[0.6875rem] text-foreground">{email.sender_display_name ? `${email.sender_display_name} ` : ""}&lt;{email.sender_email}&gt;</span></div>
        {email.return_path && (
          <div className="grid grid-cols-[92px_1fr] items-center gap-2 px-3 py-1.5">
            <span className="text-muted-foreground">Return-Path</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="break-all font-mono text-[0.6875rem] text-foreground">{email.return_path}</span>
              {rpMismatch && <Badge variant="warn" className="px-1.5 py-0 text-[0.59375rem]"><AlertTriangle className="mr-0.5 h-2.5 w-2.5" />Mismatch</Badge>}
            </div>
          </div>
        )}
        {email.reply_to && (
          <div className="grid grid-cols-[92px_1fr] items-center gap-2 px-3 py-1.5">
            <span className="text-muted-foreground">Reply-To</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="break-all font-mono text-[0.6875rem] text-foreground">{email.reply_to}</span>
              {rtMismatch && <Badge variant="destructive" className="px-1.5 py-0 text-[0.59375rem]"><AlertTriangle className="mr-0.5 h-2.5 w-2.5" />External Reply-To</Badge>}
            </div>
          </div>
        )}
        <div className="grid grid-cols-[92px_1fr] gap-2 px-3 py-1.5"><span className="text-muted-foreground">Recipients</span><span className="break-all font-mono text-[0.6875rem] text-foreground">{email.recipients.join(", ") || "—"}</span></div>
        {email.detecting_engine && <div className="grid grid-cols-[92px_1fr] gap-2 px-3 py-1.5"><span className="text-muted-foreground">Engine</span><span className="text-foreground">{email.detecting_engine}</span></div>}
        <div className="grid grid-cols-[92px_1fr] items-center gap-2 px-3 py-2">
          <span className="text-muted-foreground">Auth Checks</span>
          <div className="flex flex-wrap gap-1.5">
            {(["spf", "dkim", "dmarc"] as const).map((k) => (
              <Badge key={k} variant={authVariant(email.auth[k])} className="font-mono text-[0.625rem]">{k.toUpperCase()}: {(email.auth[k] || "none").toUpperCase()}</Badge>
            ))}
          </div>
        </div>
      </div>

      {email.links.length > 0 && (
        <div className="border-t border-border/40 bg-surface/55 p-3">
          <div className="mb-1.5 inline-flex items-center gap-1.5 text-[0.65625rem] font-bold uppercase tracking-wider text-dim">
            <Link2 className="h-3 w-3" />Extracted Links ({email.links.length})
          </div>
          <div className="divide-y divide-border/35">
            {email.links.map((lnk, idx) => (
              <div key={`${lnk.final_domain}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 py-1.5 text-[0.6875rem] first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="break-all font-mono text-foreground">{lnk.display_url}</div>
                  <div className="flex flex-wrap gap-1.5 text-[0.625rem] text-dim">
                    <span>Domain: {lnk.final_domain}</span>
                    {lnk.domain_age_days != null && <span>· Age: {lnk.domain_age_days}d</span>}
                    {lnk.detections && <span>· Detections: {lnk.detections}</span>}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Badge variant={verdictTone(lnk.verdict)} className="px-1.5 py-0 text-[0.59375rem]">{lnk.verdict || "unknown"}</Badge>
                  <Button type="button" size="xs" variant="ghost" title="Copy defanged link" onClick={() => copyWithFlash(`l-${idx}`, defangIndicator(lnk.display_url))}>
                    {copiedKey === `l-${idx}` ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
                  </Button>
                  <Button type="button" size="xs" variant="ghost" title="Hunt domain in 7d Threat Hunt" onClick={() => onPivotToHunt(`Sweep domain ${lnk.final_domain} across the last 7 days`)}>
                    <Search className="h-3 w-3" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {email.attachments.length > 0 && (
        <div className="border-t border-border/40 bg-surface/55 p-3">
          <div className="mb-1.5 inline-flex items-center gap-1.5 text-[0.65625rem] font-bold uppercase tracking-wider text-dim">
            <Paperclip className="h-3 w-3" />Attachments ({email.attachments.length})
          </div>
          <div className="divide-y divide-border/35">
            {email.attachments.map((att, idx) => (
              <div key={`${att.filename}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 py-1.5 text-[0.6875rem] first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5 font-medium text-bright">
                    <span>{att.filename}</span>
                    {att.size_bytes ? <span className="text-[0.625rem] text-dim">({formatBytes(att.size_bytes)})</span> : null}
                    <span className="font-mono text-[0.625rem] text-dim">{att.content_type}</span>
                  </div>
                  {att.sha256 && <div className="truncate font-mono text-[0.625rem] text-muted-foreground">SHA-256: {att.sha256}</div>}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Badge variant={verdictTone(att.verdict)} className="px-1.5 py-0 text-[0.59375rem]">{att.verdict || "unknown"}</Badge>
                  {att.sha256 && (
                    <Button type="button" size="xs" variant="ghost" title="Copy SHA-256" onClick={() => copyWithFlash(`a-${idx}`, att.sha256)}>
                      {copiedKey === `a-${idx}` ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
                    </Button>
                  )}
                  <Button type="button" size="xs" variant="ghost" title="Ask AI Copilot about attachment" onClick={() => onAskCopilot(`Analyze attachment ${att.filename} (SHA-256 ${att.sha256 || "n/a"})`)}>
                    <MessageSquare className="h-3 w-3" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {(email.body_preview || email.headers.length > 0) && (
        <div className="space-y-2 border-t border-border/40 px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            {email.body_preview && <Button type="button" size="xs" variant="outline" onClick={() => setShowBody((v) => !v)}><FileText className="h-3 w-3" />{showBody ? "Hide Safe Text Snippet" : "View Safe Text Snippet"}</Button>}
            {email.headers.length > 0 && <Button type="button" size="xs" variant="outline" onClick={() => setShowHeaders((v) => !v)}>{showHeaders ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}Raw Headers ({email.headers.length})</Button>}
          </div>
          {showBody && email.body_preview && <pre className="sl-prose-cap max-h-44 overflow-auto whitespace-pre-wrap rounded-md bg-deep/85 p-2.5 font-mono text-[0.6875rem] leading-relaxed text-foreground">{email.body_preview}</pre>}
          {showHeaders && email.headers.length > 0 && (
            <div className="max-h-48 overflow-auto rounded-md bg-deep/85 p-2 font-mono text-[0.65625rem]">
              {email.headers.map(([k, v], i) => (
                <div key={`${k}-${i}`} className="grid grid-cols-[140px_1fr] gap-2 border-b border-border/40 py-0.5 last:border-b-0">
                  <span className="truncate font-semibold text-accent-soft">{k}</span>
                  <span className="break-all text-muted-foreground">{v}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function EndpointProcessPanel({ endpoint }: { endpoint: EndpointEvidence }) {
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  const rows: Array<[string, string]> = [
    ["Host", endpoint.hostname || ""],
    ["User", endpoint.username || endpoint.user || ""],
    ["OS / Agent", [endpoint.os_name || endpoint.os, endpoint.agent_version].filter(Boolean).join(" · ")],
    ["Site", endpoint.site_name || ""],
    ["Process", endpoint.parent_process ? `${endpoint.parent_process} → ${endpoint.process_name || "?"}` : endpoint.process_name || ""],
    ["File Path", endpoint.file_path || ""],
    ["SHA-256", endpoint.sha256 || endpoint.sha1 || ""],
    ["Mitigation", endpoint.mitigation_status || ""],
  ].filter(([, v]) => Boolean(v)) as Array<[string, string]>;

  return (
    <Card className="sl-card overflow-hidden border-border/60 bg-card">
      <div className="flex items-center justify-between border-b border-border/45 bg-surface/75 px-3 py-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-bold text-bright">
          <Cpu className="h-3.5 w-3.5 text-purple" />Endpoint &amp; Process Telemetry
        </span>
        <div className="flex items-center gap-1.5">
          {endpoint.is_isolated && <Badge variant="warn">Host Isolated</Badge>}
          {endpoint.network_status && <Badge variant="secondary">{endpoint.network_status}</Badge>}
        </div>
      </div>
      <div className="grid grid-cols-1 gap-px bg-border/50 text-xs sm:grid-cols-2">
        {rows.map(([k, v]) => (
          <div key={k} className="bg-card px-3 py-1.5">
            <div className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">{k}</div>
            <div className="mt-0.5 break-all font-mono text-[0.6875rem] text-bright">{v}</div>
          </div>
        ))}
      </div>
      {endpoint.command_line && (
        <div className="border-t border-border/40 bg-surface/55 p-3">
          <div className="mb-1 flex items-center justify-between">
            <span className="text-[0.65625rem] font-bold uppercase tracking-wider text-dim">Command Line</span>
            <Button type="button" size="xs" variant="ghost" onClick={() => { copyText(endpoint.command_line || ""); setCopied(true); scheduleTimeout(() => setCopied(false), 1200); }}>
              {copied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}{copied ? "Copied" : "Copy"}
            </Button>
          </div>
          <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-deep/85 p-2 font-mono text-[0.6875rem] text-foreground">
            {endpoint.command_line}
          </pre>
        </div>
      )}
    </Card>
  );
}

function NetworkFlowPanel({ network }: { network: NetworkEvidence }) {
  const bytesOutText = network.bytes_out != null ? formatBytes(network.bytes_out) : "";
  const bytesInText = network.bytes_in != null ? formatBytes(network.bytes_in) : "";
  const hasMitre = Boolean(network.mitre_techniques && network.mitre_techniques.length > 0);
  if (!network.src_ip && !network.dest_ip && !hasMitre && !bytesOutText && !bytesInText) {
    return null;
  }
  return (
    <Card className="sl-card overflow-hidden border-border/60 bg-card">
      <div className="flex items-center justify-between border-b border-border/45 bg-surface/75 px-3 py-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-bold text-bright"><Network className="h-3.5 w-3.5 text-cyan-bright" />Network &amp; SIEM Flow</span>
        <div className="flex items-center gap-1.5">
          {network.action && <Badge variant={/block|deny/i.test(network.action) ? "warn" : "secondary"}>{network.action}</Badge>}
          {network.protocol && <Badge variant="outline" className="font-mono text-[0.625rem]">{network.protocol}</Badge>}
        </div>
      </div>
      {(network.src_ip || network.dest_ip || bytesOutText || bytesInText) && (
        <div className="flex flex-wrap items-center gap-2 border-b border-border/40 bg-surface/55 px-3 py-2 font-mono text-[0.71875rem]">
          {(network.src_ip || network.dest_ip) && (
            <>
              <span className="rounded bg-card px-2 py-0.5 text-bright">{network.src_ip || network.src_host || "?"}{network.src_port ? `:${network.src_port}` : ""}</span>
              <ArrowRight className="h-3.5 w-3.5 text-dim" />
              <span className="rounded bg-card px-2 py-0.5 text-bright">{network.dest_ip || network.dest_host || network.dest_domain || "?"}{network.dest_port ? `:${network.dest_port}` : ""}</span>
            </>
          )}
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            {bytesOutText && <Badge variant="outline" className="font-mono text-[0.625rem]" title={`${network.bytes_out} bytes out`}>↑ {bytesOutText}</Badge>}
            {bytesInText && <Badge variant="outline" className="font-mono text-[0.625rem]" title={`${network.bytes_in} bytes in`}>↓ {bytesInText}</Badge>}
            {network.event_count != null && <Badge variant="secondary" className="font-mono text-[0.625rem]">{network.event_count} events</Badge>}
          </div>
        </div>
      )}
      {hasMitre && (
        <div className="flex flex-wrap items-center gap-1.5 px-3 py-2">
          <span className="text-[0.65625rem] font-semibold text-dim">MITRE:</span>
          {network.mitre_techniques!.map((t) => <Badge key={t} variant="purple" className="font-mono text-[0.625rem]">{t}</Badge>)}
        </div>
      )}
    </Card>
  );
}

export function SourceEvidenceCard({
  alert, provider, mode = "summary", isAdmin = true, timezone, configuredTenantField, tenantAliases,
  onPivotToHunt, onAskCopilot, onOpenInSource,
}: SourceEvidenceCardProps) {
  const [activeObsKey, setActiveObsKey] = useState<string | null>(null);
  const [copiedObs, setCopiedObs] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();
  const [mappingTarget, setMappingTarget] = useState<{ fieldPath: string; existing?: ProviderFieldMapping } | null>(null);
  const [managerOpen, setManagerOpen] = useState(false);

  const { mappings, allMappings, upsertMapping, deleteMapping } = useProviderFieldMappings(provider.id);

  const evidence = alert.evidence ?? null;
  const cardType = evidence?.ui_card_type || provider.ui_card_type || "generic_kv";
  const blueprint = useMemo(
    () => resolveProviderBlueprint(provider.id, { configuredTenantField, tenantAliases }),
    [provider.id, configuredTenantField, tenantAliases],
  );

  const { fields: flattenedFields, truncated } = useMemo(
    () => flattenRawJson(alert.raw_json, provider.id, mappings),
    [alert.raw_json, provider.id, mappings],
  );

  const claimedPaths = useMemo(
    () => computeClaimedNativePaths(alert, blueprint, flattenedFields),
    [alert, blueprint, flattenedFields],
  );

  const mappedObservables = useMemo(
    () => extractMappedObservables(flattenedFields),
    [flattenedFields],
  );

  const observables = useMemo<NormalizedObservable[]>(() => {
    const out: NormalizedObservable[] = [...(evidence?.observables ?? []), ...mappedObservables];
    const seen = new Set(out.map((o) => o.value.toLowerCase()));
    for (const ent of alert.entities) {
      if (!ent || seen.has(ent.toLowerCase())) continue;
      seen.add(ent.toLowerCase());
      out.push({ kind: inferKind(ent), value: ent, role: "entity", reputation: null, detail: null });
    }
    return out;
  }, [evidence?.observables, mappedObservables, alert.entities]);

  const rfRiskScore = useMemo(() => {
    const raw = alert.raw_json as Record<string, unknown> | undefined;
    const score =
      raw?.risk_score ??
      raw?.riskScore ??
      raw?.score ??
      lookupJsonPath(raw, "panel_status.risk_score");
    return typeof score === "number" ? Math.max(0, Math.min(100, score)) : null;
  }, [alert.raw_json]);

  return (
    <div className="space-y-3">
      {cardType === "email_security" && evidence?.email && (
        <EmailSecurityPanel email={evidence.email} mode={mode} onPivotToHunt={onPivotToHunt} onAskCopilot={onAskCopilot} />
      )}
      {evidence?.endpoint && <EndpointProcessPanel endpoint={evidence.endpoint} />}
      {evidence?.network && <NetworkFlowPanel network={evidence.network} />}
      {cardType === "threat_intel" && rfRiskScore !== null && (
        <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
          <div className="flex items-center justify-between text-xs">
            <span className="inline-flex items-center gap-1.5 font-bold text-bright">
              <Globe className="h-3.5 w-3.5 text-cyan-bright" />Threat Intelligence Risk Score
            </span>
            <Badge variant={rfRiskScore >= 75 ? "destructive" : rfRiskScore >= 40 ? "warn" : "ok"}>{rfRiskScore} / 100</Badge>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-deep">
            <div className={cn("h-full rounded-full", rfRiskScore >= 75 ? "bg-destructive" : rfRiskScore >= 40 ? "bg-warn" : "bg-ok")} style={{ width: `${rfRiskScore}%` }} />
          </div>
        </Card>
      )}

      <ProviderNativeSections
        alert={alert} provider={provider} blueprint={blueprint} flattenedFields={flattenedFields} timezone={timezone}
        onPivotToHunt={onPivotToHunt} onAskCopilot={onAskCopilot} onOpenInSource={onOpenInSource}
        onOpenMapField={(fieldPath, existing) => setMappingTarget({ fieldPath, existing })}
      />

      {observables.length > 0 && (
        <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
          <div className="flex items-center justify-between">
            <span className="text-[0.6875rem] font-bold uppercase tracking-wider text-dim">Enriched IOCs &amp; Entities ({observables.length})</span>
            <span className="text-[0.625rem] text-dim">Click chip to copy, hunt, or ask AI</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {observables.map((obs) => {
              const key = `${obs.kind}:${obs.value}`;
              const open = activeObsKey === key;
              const rep = (obs.reputation || "").toLowerCase();
              const dotClass = rep === "malicious" ? "bg-destructive" : rep === "suspicious" ? "bg-warn" : /benign|internal|clean/.test(rep) ? "bg-ok" : "bg-cyan";
              return (
                <div key={key} className="relative">
                  <button
                    type="button" onClick={() => setActiveObsKey((c) => (c === key ? null : key))}
                    title={obs.detail || `${obs.kind}: ${obs.value}`}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[0.65625rem] transition-colors",
                      open ? "border-primary-border bg-accent-active text-bright" : "border-border bg-deep text-foreground hover:border-border-strong hover:bg-hover",
                    )}
                  >
                    <span className={cn("h-1.5 w-1.5 rounded-full", dotClass)} />
                    <span className="text-[0.5625rem] font-bold uppercase text-dim">{obs.kind}</span>
                    <span className="max-w-[200px] truncate">{obs.value}</span>
                    {obs.reputation && <span className="text-[0.59375rem] text-muted-foreground">· {obs.reputation}</span>}
                  </button>
                  {open && (
                    <div className="sl-popover absolute left-0 top-full z-30 mt-1 w-64 rounded-md border border-border-strong bg-popover p-2 shadow-xl">
                      <div className="mb-1.5 flex items-center justify-between gap-1 border-b border-border pb-1">
                        <span className="truncate font-mono text-[0.65625rem] font-semibold text-bright">{obs.value}</span>
                        {rep === "malicious" ? <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-destructive-bright" /> : <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-ok-bright" />}
                      </div>
                      {obs.detail && <div className="mb-1.5 text-[0.65625rem] text-muted-foreground">{obs.detail}</div>}
                      <div className="grid grid-cols-1 gap-1">
                        <Button type="button" size="xs" variant="ghost" className="justify-start" onClick={() => { copyText(obs.value); setCopiedObs(key); scheduleTimeout(() => setCopiedObs(null), 1000); }}>
                          {copiedObs === key ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}Copy Indicator
                        </Button>
                        <Button type="button" size="xs" variant="ghost" className="justify-start" onClick={() => { copyText(defangIndicator(obs.value)); setActiveObsKey(null); }}>
                          <Copy className="h-3 w-3" />Copy Defanged
                        </Button>
                        <Button type="button" size="xs" variant="ghost" className="justify-start text-accent-soft" onClick={() => { setActiveObsKey(null); onPivotToHunt(`Sweep IOC ${obs.value} across the last 7 days for tenant ${alert.tenant_id || "all"}`); }}>
                          <Search className="h-3 w-3" />Search in 7d AI Threat Hunt
                        </Button>
                        <Button type="button" size="xs" variant="ghost" className="justify-start text-cyan-bright" onClick={() => { setActiveObsKey(null); onAskCopilot(`Investigate observable ${obs.value} (${obs.kind}) in context of ${alert.external_id} for tenant ${alert.tenant_id || "default"}.`); }}>
                          <MessageSquare className="h-3 w-3" />Ask AI Copilot
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </Card>
      )}
      <DynamicFieldsExplorer
        fields={flattenedFields} claimedPaths={claimedPaths} truncated={truncated}
        tenantId={alert.tenant_id || "global"} externalId={alert.external_id} mode={mode} timezone={timezone}
        onPivotToHunt={onPivotToHunt} onAskCopilot={onAskCopilot}
        onOpenMapField={(fieldPath, existing) => setMappingTarget({ fieldPath, existing })}
        onOpenManageMappings={() => setManagerOpen(true)}
      />

      {mappingTarget && (
        <FieldMappingPopover
          open providerId={provider.id} providerDisplayName={provider.display_name}
          fieldPath={mappingTarget.fieldPath} existing={mappingTarget.existing} isAdmin={isAdmin}
          onClose={() => setMappingTarget(null)} onSave={upsertMapping}
        />
      )}

      <FieldMappingsManagerModal
        open={managerOpen} mappings={allMappings} isAdmin={isAdmin} onClose={() => setManagerOpen(false)}
        onEdit={(m) => { setManagerOpen(false); setMappingTarget({ fieldPath: m.field_path, existing: m }); }}
        onDelete={deleteMapping}
      />
    </div>
  );
}
