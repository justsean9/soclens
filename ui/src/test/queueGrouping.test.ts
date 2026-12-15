import { describe, expect, it } from "vitest";
import {
  buildQueueGroups,
  computeAlertClusters,
  isSingleTenantSelection,
} from "../lib/queueGrouping";
import { computeSitePrefix, resolveAlertSite } from "../lib/queueSiteResolver";
import type { AlertQueueItem, ProviderFieldMapping } from "../types";

const BASE_TIME = Date.parse("2026-12-15T00:00:00Z");

function makeAlert(id: string, overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id,
    workspace_id: "ws_default",
    source: "sentinel_one",
    external_id: `EXT-${id}`,
    title: `Alert ${id}`,
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "acme-corp",
    entities: [],
    summary: "",
    raw_json: {},
    occurred_at: new Date(BASE_TIME).toISOString(),
    updated_at: new Date(BASE_TIME).toISOString(),
    unread: true,
    ...overrides,
  };
}

describe("queueSiteResolver", () => {
  it("resolves site using strict precedence: mapping > endpoint.site_name > raw_json > tenant_id", () => {
    const mapping: ProviderFieldMapping = {
      id: "m1",
      provider_id: "sentinel_one",
      field_path: "custom.site_code",
      display_label: "Customer Site",
      target_section: "overview",
      semantic_type: "plain",
      description: "",
      locked_for_analysts: false,
      created_by: "admin",
      updated_by: "admin",
      created_at: "",
      updated_at: "",
    };

    const a1 = makeAlert("a1", {
      raw_json: { custom: { site_code: "mdr-mapped-west" }, siteName: "raw-site" },
      evidence: { ui_card_type: "endpoint_process", endpoint: { site_name: "endpoint-site" }, facts: [], observables: [] },
    });
    expect(resolveAlertSite(a1, [mapping])).toEqual({
      site: "mdr-mapped-west",
      sitePrefix: "mdr-*",
      fromMapping: true,
    });

    const a2 = makeAlert("a2", {
      raw_json: { siteName: "raw-site" },
      evidence: { ui_card_type: "endpoint_process", endpoint: { site_name: "endpoint_east_1" }, facts: [], observables: [] },
    });
    expect(resolveAlertSite(a2, [])).toEqual({
      site: "endpoint_east_1",
      sitePrefix: "endpoint-*",
      fromMapping: false,
    });

    const a3 = makeAlert("a3", { raw_json: { agentRealtimeInfo: { siteName: "globex-eu" } } });
    expect(resolveAlertSite(a3, []).site).toBe("globex-eu");

    const a4 = makeAlert("a4", { tenant_id: "" });
    expect(resolveAlertSite(a4, []).site).toBe("unassigned-site");
    expect(computeSitePrefix("singleword")).toBe("singleword");
  });
});

describe("queueGrouping & tenant isolation", () => {
  it("enforces fail-closed isSingleTenantSelection", () => {
    expect(isSingleTenantSelection([]).ok).toBe(false);
    expect(isSingleTenantSelection([makeAlert("1", { tenant_id: "" })]).ok).toBe(false);
    expect(
      isSingleTenantSelection([makeAlert("1", { tenant_id: "Acme" }), makeAlert("2", { tenant_id: "acme" })]),
    ).toEqual({ ok: true, tenantId: "Acme", distinctTenants: ["acme"] });
    expect(
      isSingleTenantSelection([makeAlert("1", { tenant_id: "acme" }), makeAlert("2", { tenant_id: "globex" })]),
    ).toEqual({ ok: false, tenantId: null, distinctTenants: ["acme", "globex"] });
  });

  it("NEGATIVE SECURITY TEST: never clusters alerts across different tenants even with identical IP, hostname, SHA256, rule, site, or similar_alert_ids", () => {
    const sharedSha = "a".repeat(64);
    const acmeAlert = makeAlert("a-acme", {
      tenant_id: "acme-prod",
      title: "Suspicious Lateral Movement",
      ai_triage: {
        status: "ready",
        verdict: "true_positive",
        confidence: 95,
        executive_summary: "",
        reasoning_steps: [],
        recommended_disposition: "true_positive",
        recommended_actions: [],
        draft_closeout_note: "",
        matched_memory_ids: [],
        similar_alert_ids: ["a-globex"],
      },
      evidence: {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "ws-fin-042", site_name: "shared-site", sha256: sharedSha },
        network: { src_ip: "203.0.113.88", rule_name: "Mimikatz" },
        facts: [],
        observables: [{ kind: "ip", value: "203.0.113.88", role: "c2", reputation: "malicious" }],
      },
    });

    const globexAlert = makeAlert("a-globex", {
      tenant_id: "globex-prod",
      title: "Suspicious Lateral Movement",
      ai_triage: {
        status: "ready",
        verdict: "true_positive",
        confidence: 95,
        executive_summary: "",
        reasoning_steps: [],
        recommended_disposition: "true_positive",
        recommended_actions: [],
        draft_closeout_note: "",
        matched_memory_ids: [],
        similar_alert_ids: ["a-acme"],
      },
      evidence: {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "ws-fin-042", site_name: "shared-site", sha256: sharedSha },
        network: { src_ip: "203.0.113.88", rule_name: "Mimikatz" },
        facts: [],
        observables: [{ kind: "ip", value: "203.0.113.88", role: "c2", reputation: "malicious" }],
      },
    });

    const siteMap = new Map([
      ["a-acme", "shared-site"],
      ["a-globex", "shared-site"],
    ]);

    const { clusters, clusterByAlertId } = computeAlertClusters([acmeAlert, globexAlert], siteMap);
    expect(clusters).toHaveLength(0);
    expect(clusterByAlertId.size).toBe(0);
  });

  it("clusters same-tenant alerts by hostname and public IP within 24h, ignoring localhost, RFC1918, and >24h gaps", () => {
    const a1 = makeAlert("a1", {
      tenant_id: "acme",
      occurred_at: new Date(BASE_TIME).toISOString(),
      evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "ws-fin-042" }, facts: [], observables: [] },
    });
    const a2 = makeAlert("a2", {
      tenant_id: "ACME",
      occurred_at: new Date(BASE_TIME + 2 * 3600_000).toISOString(),
      evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "ws-fin-042" }, facts: [], observables: [] },
    });
    const a3Old = makeAlert("a3", {
      tenant_id: "acme",
      occurred_at: new Date(BASE_TIME + 30 * 3600_000).toISOString(),
      evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "ws-fin-042" }, facts: [], observables: [] },
    });
    const localhostA = makeAlert("l1", {
      tenant_id: "acme",
      evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "localhost" }, network: { src_ip: "10.0.0.5" }, facts: [], observables: [] },
    });
    const localhostB = makeAlert("l2", {
      tenant_id: "acme",
      evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "localhost" }, network: { src_ip: "10.0.0.5" }, facts: [], observables: [] },
    });

    const siteMap = new Map<string, string>();
    const { clusters } = computeAlertClusters([a1, a2, a3Old, localhostA, localhostB], siteMap);
    expect(clusters).toHaveLength(1);
    expect(clusters[0].alertIds).toEqual(["a1", "a2"]);
  });

  it("builds queue groups with single-tenant FP review and correlate guards", () => {
    const fpOpen = makeAlert("fp1", {
      tenant_id: "acme",
      evidence: { ui_card_type: "endpoint_process", endpoint: { site_name: "mdr-acme-east" }, facts: [], observables: [] },
      ai_triage: {
        status: "ready",
        verdict: "false_positive",
        confidence: 95,
        executive_summary: "",
        reasoning_steps: [],
        recommended_disposition: "false_positive",
        recommended_actions: [],
        draft_closeout_note: "",
        matched_memory_ids: [],
        similar_alert_ids: [],
      },
    });
    const tpOpen = makeAlert("tp1", {
      tenant_id: "globex",
      evidence: { ui_card_type: "endpoint_process", endpoint: { site_name: "mdr-globex-west" }, facts: [], observables: [] },
    });

    const siteMap = new Map([
      ["fp1", "mdr-acme-east"],
      ["tp1", "mdr-globex-west"],
    ]);

    const prefixGroups = buildQueueGroups([fpOpen, tpOpen], "site_prefix", { siteByAlertId: siteMap });
    expect(prefixGroups).toHaveLength(1);
    expect(prefixGroups[0].label).toBe("mdr-*");
    // Multi-tenant group MUST fail closed on fpReviewCount and canCorrelate
    expect(prefixGroups[0].singleTenant.ok).toBe(false);
    expect(prefixGroups[0].fpReviewCount).toBe(0);
    expect(prefixGroups[0].canCorrelate).toBe(false);

    const siteGroups = buildQueueGroups([fpOpen, tpOpen], "site", { siteByAlertId: siteMap });
    const acmeGroup = siteGroups.find((g) => g.label === "mdr-acme-east");
    expect(acmeGroup?.singleTenant.ok).toBe(true);
    expect(acmeGroup?.fpReviewCount).toBe(1);
    expect(acmeGroup?.fpReviewAlertIds).toEqual(["fp1"]);
  });
});
