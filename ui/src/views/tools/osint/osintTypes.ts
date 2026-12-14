import type { AlertQueueItem, OsintFeedHit, OsintLookupBundle } from "../../../types";

export type DetectedIocKind =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "sha256"
  | "sha1"
  | "md5"
  | "cve"
  | "email"
  | "unknown";

export type HitBucket =
  | "malicious"
  | "suspicious"
  | "info"
  | "clean"
  | "error"
  | "needs_key"
  | "not_applicable";

export type ResultsFilter = "active" | "findings" | "info_clean" | "errors";

export interface DetectedIndicatorInfo {
  kind: DetectedIocKind;
  normalized: string;
  isBlockedPrivate: boolean;
  blockReason?: string;
}

export interface CompositeVerdict {
  level: "malicious" | "suspicious" | "clean" | "info" | "blocked" | "unavailable";
  label: string;
  maxScore: number | null;
  counts: {
    malicious: number;
    suspicious: number;
    info: number;
    clean: number;
    error: number;
    needsKey: number;
    notApplicable: number;
  };
  activeHits: OsintFeedHit[];
  hiddenHits: OsintFeedHit[];
}

export interface SynthesizedContextItem {
  label: string;
  value: string;
  pivotValue?: string;
}

export interface QueueIocCandidate {
  value: string;
  kind: DetectedIocKind;
  alertCount: number;
  maxSeverity: string;
  alertId: string;
}

const URL_SCHEME_RE = /^(?:h(?:xx|tt)ps?):\/\//i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

export function refangIndicator(raw: string): string {
  return raw
    .trim()
    .replace(/^hxxps:/i, "https:")
    .replace(/^hxxp:/i, "http:")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\[@\]/g, "@");
}

export function defangIndicator(raw: string): string {
  const clean = raw.trim();
  if (!clean) return "";
  return clean
    .replace(/^https:/i, "hxxps:")
    .replace(/^http:/i, "hxxp:")
    .replace(/\./g, "[.]");
}

export function isNonPublicIpv4(ip: string): boolean {
  const m = IPV4_RE.exec(ip);
  if (!m) return false;
  const o = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (o.some((n) => n < 0 || n > 255)) return true;
  if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true;
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;
  if (o[0] === 169 && o[1] === 254) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  if (o[0] === 192 && o[1] === 168) return true;
  if (o[0] === 192 && o[1] === 0 && o[2] === 2) return true;
  if (o[0] === 198 && o[1] === 51 && o[2] === 100) return true;
  if (o[0] === 203 && o[1] === 0 && o[2] === 113) return true;
  if (o[0] >= 224) return true;
  return false;
}

export function isPrivateOrInternalHost(host: string): string | null {
  const low = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!low) return null;
  if (low === "localhost" || low.endsWith(".localhost") || low.endsWith(".local") || low.endsWith(".internal")) {
    return "Local/internal hostnames are blocked from outbound OSINT egress.";
  }
  if (IPV4_RE.test(low) && isNonPublicIpv4(low)) {
    return "Private, loopback, link-local, or reserved IPv4 addresses are blocked.";
  }
  if (low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd")) {
    return "Loopback, link-local, or ULA IPv6 addresses are blocked.";
  }
  if (/^0x[0-9a-f]+$/i.test(low) || /^\d+$/.test(low)) {
    return "Obfuscated numeric/hex IP addresses are blocked.";
  }
  return null;
}

export function detectIndicatorKind(raw: string): DetectedIndicatorInfo {
  const normalized = refangIndicator(raw);
  if (!normalized) {
    return { kind: "unknown", normalized: "", isBlockedPrivate: false };
  }
  if (/^CVE-\d{4}-\d{4,7}$/i.test(normalized)) {
    return { kind: "cve", normalized: normalized.toUpperCase(), isBlockedPrivate: false };
  }
  if (URL_SCHEME_RE.test(normalized)) {
    let blockReason: string | null = null;
    try {
      const parsed = new URL(normalized);
      blockReason = isPrivateOrInternalHost(parsed.hostname);
    } catch {
      blockReason = null;
    }
    return {
      kind: "url",
      normalized,
      isBlockedPrivate: Boolean(blockReason),
      blockReason: blockReason ?? undefined,
    };
  }
  if (/^[a-f0-9]{64}$/i.test(normalized)) {
    return { kind: "sha256", normalized: normalized.toLowerCase(), isBlockedPrivate: false };
  }
  if (/^[a-f0-9]{40}$/i.test(normalized)) {
    return { kind: "sha1", normalized: normalized.toLowerCase(), isBlockedPrivate: false };
  }
  if (/^[a-f0-9]{32}$/i.test(normalized)) {
    return { kind: "md5", normalized: normalized.toLowerCase(), isBlockedPrivate: false };
  }
  if (IPV4_RE.test(normalized)) {
    const blockReason = isPrivateOrInternalHost(normalized);
    return {
      kind: "ipv4",
      normalized,
      isBlockedPrivate: Boolean(blockReason),
      blockReason: blockReason ?? undefined,
    };
  }
  if (normalized.includes(":") && /^[0-9a-f:]+$/i.test(normalized.replace(/^\[|\]$/g, ""))) {
    const blockReason = isPrivateOrInternalHost(normalized);
    return {
      kind: "ipv6",
      normalized,
      isBlockedPrivate: Boolean(blockReason),
      blockReason: blockReason ?? undefined,
    };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
    const domain = normalized.split("@")[1] ?? "";
    const blockReason = isPrivateOrInternalHost(domain);
    return {
      kind: "email",
      normalized: normalized.toLowerCase(),
      isBlockedPrivate: Boolean(blockReason),
      blockReason: blockReason ?? undefined,
    };
  }
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(normalized)) {
    const blockReason = isPrivateOrInternalHost(normalized);
    return {
      kind: "domain",
      normalized: normalized.toLowerCase(),
      isBlockedPrivate: Boolean(blockReason),
      blockReason: blockReason ?? undefined,
    };
  }
  const blockReason = isPrivateOrInternalHost(normalized);
  return {
    kind: "unknown",
    normalized,
    isBlockedPrivate: Boolean(blockReason),
    blockReason: blockReason ?? undefined,
  };
}

export function classifyHitBucket(hit: OsintFeedHit): HitBucket {
  const s = hit.status.toLowerCase();
  const v = hit.verdict.toLowerCase();
  if (s === "needs_key" || s === "unconfigured" || v === "unconfigured") return "needs_key";
  if (s === "not_applicable") return "not_applicable";
  if (s === "blocked" || s === "auth_error" || s === "rate_limited" || s === "unavailable" || s === "error") {
    return "error";
  }
  if (v.includes("malicious") || v.includes("critical") || v.includes("high")) return "malicious";
  if (v.includes("suspicious") || v.includes("medium") || v.includes("low")) return "suspicious";
  if (v.includes("clean") || v.includes("benign") || v.includes("no match") || v.includes("not found")) {
    return "clean";
  }
  if (s === "ok" || v === "info") return "info";
  return "error";
}

export function isActiveBucket(bucket: HitBucket): boolean {
  return bucket !== "needs_key" && bucket !== "not_applicable";
}

const BUCKET_ORDER: Record<HitBucket, number> = {
  malicious: 0,
  suspicious: 1,
  info: 2,
  clean: 3,
  error: 4,
  not_applicable: 5,
  needs_key: 6,
};

export function computeCompositeVerdict(bundle: OsintLookupBundle): CompositeVerdict {
  const counts = {
    malicious: 0,
    suspicious: 0,
    info: 0,
    clean: 0,
    error: 0,
    needsKey: 0,
    notApplicable: 0,
  };
  let maxScore: number | null = null;
  const activeHits: OsintFeedHit[] = [];
  const hiddenHits: OsintFeedHit[] = [];

  for (const hit of bundle.feeds) {
    const bucket = classifyHitBucket(hit);
    if (bucket === "malicious") counts.malicious += 1;
    else if (bucket === "suspicious") counts.suspicious += 1;
    else if (bucket === "info") counts.info += 1;
    else if (bucket === "clean") counts.clean += 1;
    else if (bucket === "error") counts.error += 1;
    else if (bucket === "needs_key") counts.needsKey += 1;
    else if (bucket === "not_applicable") counts.notApplicable += 1;

    if (typeof hit.score === "number" && (maxScore === null || hit.score > maxScore)) {
      maxScore = hit.score;
    }

    if (isActiveBucket(bucket)) {
      activeHits.push(hit);
    } else {
      hiddenHits.push(hit);
    }
  }

  activeHits.sort((a, b) => {
    const ba = BUCKET_ORDER[classifyHitBucket(a)];
    const bb = BUCKET_ORDER[classifyHitBucket(b)];
    if (ba !== bb) return ba - bb;
    return (b.score ?? -1) - (a.score ?? -1);
  });

  if (bundle.kind === "blocked") {
    return { level: "blocked", label: "Blocked by SSRF Guard", maxScore, counts, activeHits, hiddenHits };
  }
  if (counts.malicious > 0) {
    return { level: "malicious", label: "Malicious Signal", maxScore, counts, activeHits, hiddenHits };
  }
  if (counts.suspicious > 0) {
    return { level: "suspicious", label: "Suspicious Activity", maxScore, counts, activeHits, hiddenHits };
  }
  if (counts.clean > 0 && counts.info === 0) {
    return { level: "clean", label: "No Threats Observed", maxScore, counts, activeHits, hiddenHits };
  }
  if (activeHits.length > 0 && counts.error < activeHits.length) {
    return { level: "info", label: "Contextual Intel", maxScore, counts, activeHits, hiddenHits };
  }
  return { level: "unavailable", label: "No Active Data", maxScore, counts, activeHits, hiddenHits };
}

function findMetricValue(hit: OsintFeedHit | undefined, labelMatch: string): string | null {
  if (!hit?.metrics) return null;
  const low = labelMatch.toLowerCase();
  const found = hit.metrics.find((m) => m.label.toLowerCase().includes(low));
  return found?.value ?? null;
}

export function extractSynthesizedContext(bundle: OsintLookupBundle): SynthesizedContextItem[] {
  const byId = new Map(bundle.feeds.map((f) => [f.feed.toLowerCase(), f]));
  const items: SynthesizedContextItem[] = [];

  const rdap = byId.get("rdap_bgp");
  const shodan = byId.get("shodan_internetdb");
  const crt = byId.get("crt_sh");
  const nvd = byId.get("nvd_epss");
  const kev = byId.get("cisa_kev");
  const osv = byId.get("osv_dev");

  const asn = findMetricValue(rdap, "origin asn");
  const holder = findMetricValue(rdap, "organization");
  const prefix = findMetricValue(rdap, "bgp prefix");
  const ports = findMetricValue(shodan, "open ports");
  const shodanCves = findMetricValue(shodan, "known cves");
  const ctCerts = findMetricValue(crt, "ct certificates");
  const uniqueCns = findMetricValue(crt, "unique cns");
  const issuer = findMetricValue(crt, "latest issuer");
  const cvss = findMetricValue(nvd, "cvss score");
  const epss = findMetricValue(nvd, "epss probability");
  const kevVendor = findMetricValue(kev, "vendor / product");
  const kevDue = findMetricValue(kev, "due date");
  const osvPkgs = findMetricValue(osv, "affected packages");

  if (asn) items.push({ label: "ASN / Holder", value: holder ? `${asn} · ${holder}` : asn });
  if (prefix) items.push({ label: "BGP Prefix", value: prefix });
  if (ports) items.push({ label: "Open Ports", value: ports });
  if (shodanCves && shodanCves !== "None") {
    const firstCve = shodanCves.split(",")[0]?.trim();
    items.push({ label: "Exposed CVEs", value: shodanCves, pivotValue: firstCve });
  }
  if (ctCerts) items.push({ label: "CT Certificates", value: uniqueCns ? `${ctCerts} (${uniqueCns} CNs)` : ctCerts });
  if (issuer) items.push({ label: "Latest Issuer", value: issuer });
  if (cvss) items.push({ label: "NVD CVSS", value: cvss });
  if (epss) items.push({ label: "FIRST EPSS", value: epss });
  if (kevVendor) items.push({ label: "CISA KEV", value: kevDue ? `${kevVendor} (Due ${kevDue})` : kevVendor });
  if (osvPkgs) items.push({ label: "OSV Affected", value: `${osvPkgs} package(s)` });

  return items.slice(0, 5);
}

export function extractQueueIocs(queueItems: AlertQueueItem[]): QueueIocCandidate[] {
  const map = new Map<string, QueueIocCandidate>();
  const sevRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

  const addCandidate = (raw: string, alert: AlertQueueItem) => {
    const info = detectIndicatorKind(raw);
    if (info.kind === "unknown" || info.isBlockedPrivate || !info.normalized) return;
    const key = info.normalized.toLowerCase();
    const existing = map.get(key);
    const alertSev = (alert.severity || "medium").toLowerCase();
    if (existing) {
      existing.alertCount += 1;
      if ((sevRank[alertSev] ?? 0) > (sevRank[existing.maxSeverity] ?? 0)) {
        existing.maxSeverity = alertSev;
        existing.alertId = alert.id;
      }
    } else {
      map.set(key, {
        value: info.normalized,
        kind: info.kind,
        alertCount: 1,
        maxSeverity: alertSev,
        alertId: alert.id,
      });
    }
  };

  for (const alert of queueItems) {
    for (const ent of alert.entities ?? []) addCandidate(ent, alert);
    const ev = alert.evidence;
    if (ev?.network?.src_ip) addCandidate(ev.network.src_ip, alert);
    if (ev?.network?.dest_ip) addCandidate(ev.network.dest_ip, alert);
    if (ev?.endpoint?.sha256) addCandidate(ev.endpoint.sha256, alert);
    if (ev?.endpoint?.sha1) addCandidate(ev.endpoint.sha1, alert);
    if (ev?.email?.sender_domain) addCandidate(ev.email.sender_domain, alert);
    for (const link of ev?.email?.links ?? []) {
      if (link.final_domain) addCandidate(link.final_domain, alert);
    }
    for (const att of ev?.email?.attachments ?? []) {
      if (att.sha256) addCandidate(att.sha256, alert);
    }
    const text = `${alert.title} ${alert.summary}`;
    const cves = text.match(CVE_RE) ?? [];
    for (const cve of cves) addCandidate(cve, alert);
  }

  return Array.from(map.values())
    .sort((a, b) => (sevRank[b.maxSeverity] ?? 0) - (sevRank[a.maxSeverity] ?? 0) || b.alertCount - a.alertCount)
    .slice(0, 16);
}

export function isSafeExternalHttpsUrl(raw?: string | null): raw is string {
  if (!raw || typeof raw !== "string") return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function formatTriageMarkdown(bundle: OsintLookupBundle): string {
  const composite = computeCompositeVerdict(bundle);
  const lines: string[] = [
    `### OSINT Enrichment: \`${defangIndicator(bundle.indicator)}\` (${bundle.kind})`,
    `- **Composite Verdict:** ${composite.label}${composite.maxScore !== null ? ` (Max Score: ${composite.maxScore}/100)` : ""}`,
    `- **Active Feed Coverage:** ${composite.activeHits.length} active (${composite.counts.malicious} malicious, ${composite.counts.suspicious} suspicious, ${composite.counts.info + composite.counts.clean} info/clean)`,
    "",
  ];
  for (const hit of composite.activeHits) {
    const title = hit.display_name || hit.feed;
    lines.push(`- **${title}** [${hit.verdict}]: ${hit.summary}`);
  }
  return lines.join("\n");
}

export function formatHuntPrompt(bundle: OsintLookupBundle): string {
  const composite = computeCompositeVerdict(bundle);
  const findings = composite.activeHits
    .filter((h) => {
      const b = classifyHitBucket(h);
      return b === "malicious" || b === "suspicious" || b === "info";
    })
    .slice(0, 6)
    .map((h) => `${h.display_name || h.feed}: ${h.summary}`)
    .join("; ");
  return `Investigate indicator \`${defangIndicator(bundle.indicator)}\` (${bundle.kind}) across SIEM/EDR telemetry. OSINT verdict: ${composite.label}. Key enrichment: ${findings || "None"}. Check for matching connections, executions, or related alerts.`;
}
