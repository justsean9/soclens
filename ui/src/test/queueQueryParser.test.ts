import { describe, expect, it } from "vitest";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import {
  MAX_QUERY_LENGTH,
  MAX_QUERY_TOKENS,
  buildQueueAutocomplete,
  getQueryTokenValues,
  globMatch,
  matchesQueueQuery,
  parseQueueQuery,
  setQueryToken,
} from "../lib/queueQueryParser";
import type { AlertQueueItem, ProviderFieldMapping } from "../types";

function makeAlert(overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id: "alert-1",
    workspace_id: "ws_default",
    source: "sentinel_one",
    external_id: "S1-1001",
    title: "Encoded PowerShell Execution",
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "alice",
    tenant_id: "acme-prod",
    entities: ["ws-fin-042", "198.51.100.10", "T1059.001"],
    summary: "powershell.exe -enc SQBFAFgA",
    raw_json: {
      siteName: "mdr-acme-east",
      custom_tag: "vip-endpoint",
      nested: { env: "production" },
    },
    occurred_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    unread: true,
    ai_triage: {
      status: "ready",
      verdict: "true_positive",
      confidence: 92,
      executive_summary: "Malicious encoded command",
      reasoning_steps: [],
      recommended_disposition: "true_positive",
      recommended_actions: [],
      draft_closeout_note: "",
      matched_memory_ids: [],
      similar_alert_ids: ["alert-2"],
    },
    evidence: {
      ui_card_type: "endpoint_process",
      endpoint: {
        hostname: "ws-fin-042",
        site_name: "mdr-acme-east",
        username: "jdoe",
        process_name: "powershell.exe",
      },
      network: {
        src_ip: "198.51.100.10",
        dest_ip: "203.0.113.5",
        mitre_techniques: ["T1059.001"],
      },
      facts: [],
      observables: [{ kind: "ip", value: "203.0.113.5", role: "c2", reputation: "malicious" }],
    },
    ...overrides,
  };
}

describe("queueQueryParser", () => {
  it("matches case-insensitive globs with * and ?", () => {
    expect(globMatch("mdr-*", "MDR-Acme-East")).toBe(true);
    expect(globMatch("mdr-*", "globex-west")).toBe(false);
    expect(globMatch("ws-???-042", "ws-fin-042")).toBe(true);
    expect(globMatch("ws-???-042", "ws-finance-042")).toBe(false);
    expect(globMatch("a**b", "ab")).toBe(true);
  });

  it("is immune to ReDoS on pathological wildcard patterns (linear-time)", () => {
    const evilPattern = "a*a*a*a*a*a*a*a*a*a*b";
    const longInput = `${"a".repeat(4096)}c`;
    const start = performance.now();
    const matched = globMatch(evilPattern, longInput);
    const elapsedMs = performance.now() - start;

    expect(matched).toBe(false);
    expect(elapsedMs).toBeLessThan(50);
  });

  it("parses bare terms, quoted phrases, negation, comma-OR, and enforces bounds", () => {
    const parsed = parseQueueQuery('mdr-* "Encoded PowerShell" -verdict:fp !site:test-* sev:crit,high');
    expect(parsed.truncated).toBe(false);
    expect(parsed.tokens).toHaveLength(5);
    expect(parsed.tokens[0]).toMatchObject({ key: null, values: ["mdr-*"], negated: false, hasWildcard: true });
    expect(parsed.tokens[1]).toMatchObject({ key: null, values: ["Encoded PowerShell"], negated: false });
    expect(parsed.tokens[2]).toMatchObject({ key: "verdict", values: ["fp"], negated: true });
    expect(parsed.tokens[3]).toMatchObject({ key: "site", values: ["test-*"], negated: true, hasWildcard: true });
    expect(parsed.tokens[4]).toMatchObject({ key: "sev", values: ["crit", "high"], negated: false });

    const overLen = "a ".repeat(MAX_QUERY_LENGTH);
    const bounded = parseQueueQuery(overLen);
    expect(bounded.truncated).toBe(true);
    expect(bounded.raw.length).toBe(MAX_QUERY_LENGTH);
    expect(bounded.tokens.length).toBeLessThanOrEqual(MAX_QUERY_TOKENS);
  });

  it("evaluates structured keys, numeric confidence, negation, and mapped fields", () => {
    const alert = makeAlert({
      notes: [{ id: "n1", text: "checked", author: "alice", created_at: new Date().toISOString() }],
    });
    const mappings: ProviderFieldMapping[] = [
      {
        id: "m1",
        provider_id: "sentinel_one",
        field_path: "nested.env",
        display_label: "Environment Tier",
        target_section: "overview",
        semantic_type: "badge",
        description: "",
        locked_for_analysts: false,
        created_by: "admin",
        updated_by: "admin",
        created_at: "",
        updated_at: "",
      },
    ];
    const ctx = {
      resolvedSite: "mdr-acme-east",
      currentAnalystId: "alice",
      mappings,
      clusterAlertIds: new Set(["alert-1"]),
    };

    expect(matchesQueueQuery(alert, parseQueueQuery("site:mdr-* sev:crit,high conf:>=90"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("conf:<90"), ctx)).toBe(false);
    expect(matchesQueueQuery(alert, parseQueueQuery("verdict:tp -verdict:fp owner:me"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("owner:unassigned"), ctx)).toBe(false);
    expect(matchesQueueQuery(alert, parseQueueQuery("host:ws-fin-* ip:203.0.113.* user:jdoe mitre:T1059*"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("has:cluster has:notes has:ai has:similar"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("has:drift"), ctx)).toBe(false);
    expect(matchesQueueQuery(alert, parseQueueQuery("field:custom_tag=vip-* environment_tier:prod*"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("status:open source:S1"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("status:closed"), ctx)).toBe(false);
  });

  it("treats removed sla: filters as inert after SLA removal", () => {
    const now = Date.now();
    const openAlert = makeAlert({
      severity: "critical",
      occurred_at: new Date(now - 60 * 60_000).toISOString(),
    });
    expect(matchesQueueQuery(openAlert, parseQueueQuery("sla:breached"), { nowMs: now })).toBe(false);
    expect(matchesQueueQuery(openAlert, parseQueueQuery("sla:at_risk"), { nowMs: now })).toBe(false);
    // Deprecated queueSla stub always returns status "closed", which queueQueryParser maps to non-breached ("ok").
    expect(matchesQueueQuery(openAlert, parseQueueQuery("sla:ok"), { nowMs: now })).toBe(true);
  });

  it("supports two-way setQueryToken and getQueryTokenValues while preserving other tokens", () => {
    const initial = 'mdr-* -verdict:fp sev:high "Encoded PowerShell"';
    expect(getQueryTokenValues(initial, "severity")).toEqual(["high"]);

    const updated = setQueryToken(initial, "sev", ["critical", "high"]);
    expect(getQueryTokenValues(updated, "sev")).toEqual(["critical", "high"]);
    expect(updated).toContain("-verdict:fp");
    expect(updated).toContain("mdr-*");

    const cleared = setQueryToken(updated, "sev", []);
    expect(getQueryTokenValues(cleared, "sev")).toEqual([]);
    expect(cleared).toContain("-verdict:fp");
  });

  it("builds live autocomplete suggestions for keys and values", () => {
    const items = [makeAlert()];
    const siteMap = new Map([["alert-1", "mdr-acme-east"]]);

    const keySuggestions = buildQueueAutocomplete("si", 2, items, siteMap, DEFAULT_BUILT_IN_PROVIDERS);
    expect(keySuggestions.some((s) => s.insertText === "site:")).toBe(true);

    const valSuggestions = buildQueueAutocomplete("site:mdr", 8, items, siteMap, DEFAULT_BUILT_IN_PROVIDERS);
    expect(valSuggestions[0]).toMatchObject({ insertText: "site:mdr-acme-east", count: 1 });
  });
});
