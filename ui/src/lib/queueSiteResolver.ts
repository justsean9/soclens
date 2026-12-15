import type { AlertQueueItem, ProviderFieldMapping } from "../types";
import { lookupJsonPath } from "../views/queue/inspector/rawJsonExplorer";

export interface ResolvedAlertSite {
  site: string;
  sitePrefix: string;
  fromMapping: boolean;
}

const RAW_JSON_SITE_PATHS: readonly string[] = [
  "siteName",
  "site_name",
  "agentRealtimeInfo.siteName",
  "agentDetectionInfo.siteName",
  "site.name",
];

function extractScalarString(raw: unknown): string {
  if (raw === null || raw === undefined) return "";
  if (typeof raw === "string") return raw.trim();
  if (typeof raw === "number" || typeof raw === "boolean") return String(raw);
  if (typeof raw === "object" && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    if (typeof rec.display_value === "string" && rec.display_value.trim()) {
      return rec.display_value.trim();
    }
    if (typeof rec.value === "string" && rec.value.trim()) {
      return rec.value.trim();
    }
    if (typeof rec.name === "string" && rec.name.trim()) {
      return rec.name.trim();
    }
  }
  return "";
}

function isSiteMapping(mapping: ProviderFieldMapping): boolean {
  if (/\bsite\b/i.test(mapping.display_label || "")) return true;
  const path = (mapping.field_path || "").trim();
  return /(?:^|\.)(?:site_name|siteName)$/i.test(path);
}

/**
 * Compute the roll-up prefix for a resolved site name:
 * segment before the first `-` or `_` + `-*`, or the full site if unhyphenated.
 */
export function computeSitePrefix(site: string): string {
  const trimmed = site.trim();
  if (!trimmed) return "unassigned-site";
  const sepIdx = trimmed.search(/[-_]/);
  if (sepIdx > 0) {
    return `${trimmed.slice(0, sepIdx)}-*`;
  }
  return trimmed;
}

/**
 * Resolve the effective site and sitePrefix for an alert using strict precedence:
 * 1. ProviderFieldMapping for item.source (or "*") matching /\bsite\b/i or ending with site_name/siteName
 * 2. item.evidence?.endpoint?.site_name
 * 3. raw_json keys: siteName, site_name, agentRealtimeInfo.siteName, agentDetectionInfo.siteName, site.name
 * 4. item.tenant_id || "unassigned-site"
 */
export function resolveAlertSite(
  item: AlertQueueItem,
  mappings: readonly ProviderFieldMapping[] = [],
): ResolvedAlertSite {
  const rawJson = item.raw_json;
  const sourceNorm = (item.source || "").trim().toLowerCase();

  if (rawJson && typeof rawJson === "object" && mappings.length > 0) {
    const exactMappings: ProviderFieldMapping[] = [];
    const wildcardMappings: ProviderFieldMapping[] = [];
    for (const m of mappings) {
      if (!isSiteMapping(m)) continue;
      const pid = (m.provider_id || "").trim().toLowerCase();
      if (pid === sourceNorm) {
        exactMappings.push(m);
      } else if (pid === "*") {
        wildcardMappings.push(m);
      }
    }

    for (const m of [...exactMappings, ...wildcardMappings]) {
      const val = extractScalarString(lookupJsonPath(rawJson, m.field_path));
      if (val) {
        return {
          site: val,
          sitePrefix: computeSitePrefix(val),
          fromMapping: true,
        };
      }
    }
  }

  const endpointSite = (item.evidence?.endpoint?.site_name ?? "").trim();
  if (endpointSite) {
    return {
      site: endpointSite,
      sitePrefix: computeSitePrefix(endpointSite),
      fromMapping: false,
    };
  }

  if (rawJson && typeof rawJson === "object") {
    for (const path of RAW_JSON_SITE_PATHS) {
      const val = extractScalarString(lookupJsonPath(rawJson, path));
      if (val) {
        return {
          site: val,
          sitePrefix: computeSitePrefix(val),
          fromMapping: false,
        };
      }
    }
  }

  const fallback = (item.tenant_id || "").trim() || "unassigned-site";
  return {
    site: fallback,
    sitePrefix: computeSitePrefix(fallback),
    fromMapping: false,
  };
}
