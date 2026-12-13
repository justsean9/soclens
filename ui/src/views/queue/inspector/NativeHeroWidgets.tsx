import { useState } from "react";
import { Check, Copy, Search, Shield, Terminal } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card } from "../../../components/ui/card";
import { cn } from "../../../lib/utils";
import { useSafeTimeout } from "../../../hooks/useSafeTimeout";

function copySafe(text: string) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

export function SeverityBars({ value }: { value: string }) {
  const low = value.trim().toLowerCase();
  const level =
    low === "critical" || low === "1" || low === "5"
      ? 3
      : low === "high" || low === "2" || low === "4"
        ? 3
        : low === "medium" || low === "moderate" || low === "3"
          ? 2
          : 1;
  const tone =
    low === "critical"
      ? "bg-destructive"
      : low === "high"
        ? "bg-warn"
        : low === "medium" || low === "moderate"
          ? "bg-cyan"
          : "bg-muted-foreground";
  return (
    <span className="inline-flex items-center gap-1.5" title={`Severity: ${value}`}>
      <span className="inline-flex items-end gap-0.5">
        {[1, 2, 3].map((i) => (
          <span
            key={i}
            className={cn("h-2.5 w-1 rounded-sm", i <= level ? tone : "bg-border")}
          />
        ))}
      </span>
      <span className="font-mono text-[0.6875rem] font-semibold capitalize text-bright">{value}</span>
    </span>
  );
}

export function ScoreGaugeBar({
  label,
  value,
  max = 100,
}: {
  label: string;
  value: number;
  max?: number;
}) {
  const pct = Math.max(0, Math.min(100, (value / Math.max(1, max)) * 100));
  const barTone =
    pct >= 75 ? "bg-destructive" : pct >= 45 ? "bg-warn" : pct >= 20 ? "bg-cyan" : "bg-ok";
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2 text-[0.65625rem]">
        <span className="font-semibold uppercase tracking-wider text-dim">{label}</span>
        <span className="font-mono font-bold text-bright">
          {value}
          <span className="text-muted-foreground">/{max}</span>
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-deep">
        <div className={cn("h-full rounded-full transition-all", barTone)} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function TlpBadge({ value }: { value: string }) {
  const low = value.trim().toLowerCase();
  const variant = low.includes("red")
    ? "destructive"
    : low.includes("amber")
      ? "warn"
      : low.includes("green")
        ? "ok"
        : "secondary";
  return (
    <Badge variant={variant} className="font-mono text-[0.625rem] uppercase">
      {value}
    </Badge>
  );
}

export function ComplianceChipRow({ items }: { items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="inline-flex items-center gap-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim">
        <Shield className="h-3 w-3 text-cyan-bright" />
        Compliance
      </span>
      {items.map((item) => (
        <Badge key={item} variant="outline" className="font-mono text-[0.625rem]">
          {item}
        </Badge>
      ))}
    </div>
  );
}

export function MitreStrip({ items }: { items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">MITRE ATT&amp;CK</span>
      {items.map((t) => (
        <Badge key={t} variant="purple" className="font-mono text-[0.625rem]">
          {t}
        </Badge>
      ))}
    </div>
  );
}

export function MonospaceCopyWell({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  return (
    <div className="border-t border-border/45 bg-surface/55 p-3">
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-[0.65625rem] font-bold uppercase tracking-wider text-dim">{label}</span>
        <Button
          type="button"
          size="xs"
          variant="ghost"
          onClick={() => {
            copySafe(value);
            setCopied(true);
            scheduleTimeout(() => setCopied(false), 1200);
          }}
        >
          {copied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border/50 bg-deep/90 p-2 font-mono text-[0.6875rem] leading-relaxed text-foreground">
        {value}
      </pre>
    </div>
  );
}

export function DrilldownQueryCard({
  title,
  label,
  query,
  onPivotToHunt,
}: {
  title: string;
  label?: string;
  query: string;
  onPivotToHunt: (q: string) => void;
}) {
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  return (
    <Card className="sl-card overflow-hidden border-border/60 bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/75 px-3 py-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-bold text-bright">
          <Terminal className="h-3.5 w-3.5 text-cyan-bright" />
          {title}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant="ghost"
            onClick={() => {
              copySafe(query);
              setCopied(true);
              scheduleTimeout(() => setCopied(false), 1200);
            }}
          >
            {copied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
            {copied ? "Copied Query" : "Copy Query"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => onPivotToHunt(`Run this search to investigate: ${query}`)}
          >
            <Search className="h-3 w-3 text-cyan-bright" />
            Run in Threat Hunt
          </Button>
        </div>
      </div>
      <div className="space-y-1.5 p-3">
        {label && <div className="text-[0.6875rem] font-medium text-muted-foreground">{label}</div>}
        <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-border/50 bg-deep/90 p-2 font-mono text-[0.6875rem] text-cyan-bright">
          {query}
        </pre>
      </div>
    </Card>
  );
}
