import React from "react";
import { render, renderHook, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { useQueueFilteringAndSort } from "../hooks/useQueueFilteringAndSort";
import { useQueueViewDerived } from "../hooks/useQueueViewDerived";
import { DEFAULT_BUILT_IN_PROVIDERS, DEFAULT_QUEUE_UI_PREFS, resolveProviderDescriptor } from "./alertProviders";
import { getIntegrationFieldSpecs } from "./integrationFields";
import {
  buildQueueGroups,
  computeAlertClusters,
  DEFAULT_GROUP_BY_TENANT,
  isSingleTenantSelection,
  resolvePrimaryEntity,
  summarizeVerdicts,
} from "./queueGrouping";
import { buildQueueAutocomplete, matchesQueueQuery, parseQueueQuery } from "./queueQueryParser";
import {
  resetWorkspaceUiStateStore,
  sanitizeWorkspaceUiState,
  saveWorkspaceUiStatePatch,
} from "./workspaceUiState";
import type { AlertQueueItem, DiscoveredTenant, ProviderDescriptor } from "../types";
import { AppSidebarQueueTree } from "../views/queue/AppSidebarQueueTree";
import { QueueCommandBar, TIMEFRAME_OPTIONS } from "../views/queue/QueueCommandBar";

vi.mock("../hooks/useProviderFieldMappings", () => ({
  useProviderFieldMappings: () => ({ allMappings: [] }),
}));

const BASE_TIME = Date.parse("2026-12-19T12:00:00Z");

const CUSTOM_ES_PROVIDER: ProviderDescriptor = {
  ...DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "splunk_es")!,
  workflow_enforced: true,
  require_disposition_on_close: true,
  default_disposition: "disposition:6",
  statuses: [
    { value: "1", label: "New", is_closed: false, is_custom: false, is_default: true, rank: 1 },
    { value: "2", label: "In-progress", is_closed: false, is_custom: false, rank: 2 },
    { value: "5", label: "Closed", is_closed: true, is_custom: false, rank: 5 },
    { value: "6", label: "Escalated to Client - sus", is_closed: true, is_custom: true, rank: 6 },
    { value: "7", label: "Escalated to client - mal", is_closed: true, is_custom: true, rank: 7 },
  ],
  dispositions: [
    { value: "disposition:1", label: "True Positive", tone: "danger" },
    { value: "disposition:2", label: "Benign Positive", tone: "warn" },
    { value: "disposition:3", label: "False Positive", tone: "ok" },
    { value: "disposition:6", label: "Undetermined", tone: "neutral", is_default: true },
    { value: "disposition:7", label: "Confirmed Client Escalation", tone: "danger" },
    { value: "disposition:8", label: "Known Scanner Noise", tone: "ok" },
    { value: "disposition:9", label: "Duplicate Suppressed", tone: "neutral" },
  ],
};

function makeAlert(id: string, overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id,
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: `ES-${id}`,
    title: `Finding ${id}`,
    severity: "medium",
    status: "1",
    disposition: "disposition:6",
    assignee: "",
    tenant_id: "FI_1042",
    entities: [],
    summary: "",
    raw_json: {},
    occurred_at: new Date(BASE_TIME).toISOString(),
    updated_at: new Date(BASE_TIME).toISOString(),
    unread: true,
    ...overrides,
  };
}

const resolveCustomProv = (src: string) =>
  src === "splunk_es" ? CUSTOM_ES_PROVIDER : resolveProviderDescriptor(src, [CUSTOM_ES_PROVIDER]);

describe("Queue Tenant Mapping, Filtering, Sorting & Grouping (TDD)", () => {
  it("groups by status sorted strictly by workflow rank (New -> In-progress -> custom End Statuses -> Closed)", () => {
    const alerts = [
      makeAlert("c1", { status: "5", status_label: "Closed" }),
      makeAlert("c2", { status: "5", status_label: "Closed" }),
      makeAlert("c3", { status: "5", status_label: "Closed" }),
      makeAlert("e1", { status: "6", status_label: "Escalated to Client - sus" }),
      makeAlert("ip1", { status: "2", status_label: "In-progress" }),
      makeAlert("n1", { status: "1", status_label: "New" }),
    ];

    const groups = buildQueueGroups(alerts, "status", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    expect(groups.map((g) => g.label)).toEqual([
      "New",
      "In-progress",
      "Escalated to Client - sus",
      "Closed",
    ]);
  });

  it("groups by entity using primary host, user, or IP entity (case-insensitive, skipping MITRE IDs when host/IP exists)", () => {
    const alerts = [
      makeAlert("h1", {
        entities: ["T1059.001", "srv-app-01.example.com"],
        evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "ws-fin-042.example.com" }, facts: [], observables: [] },
      }),
      makeAlert("h2", {
        evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "WS-FIN-042.example.com" }, facts: [], observables: [] },
      }),
      makeAlert("u1", {
        evidence: { ui_card_type: "endpoint_process", endpoint: { username: "jdoe@example.com" }, facts: [], observables: [] },
      }),
      makeAlert("ip1", {
        entities: ["T1110.003", "198.51.100.44"],
      }),
      makeAlert("empty1", { entities: [] }),
    ];

    const groups = buildQueueGroups(alerts, "entity", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    expect(groups.map((g) => g.label)).toContain("ws-fin-042.example.com");
    const hostGroup = groups.find((g) => g.key === "ws-fin-042.example.com");
    expect(hostGroup?.count).toBe(2);
    expect(groups.some((g) => g.label === "jdoe@example.com")).toBe(true);
    expect(groups.some((g) => g.label === "198.51.100.44")).toBe(true);
    expect(groups[groups.length - 1]?.label).toBe("No Entity");
  });

  it("groups by severity strictly by severity rank (Critical > High > Medium > Low > Info), NOT alphabetically or by count", () => {
    const alerts = [
      makeAlert("i1", { severity: "info" }),
      makeAlert("i2", { severity: "info" }),
      makeAlert("l1", { severity: "low" }),
      makeAlert("l2", { severity: "low" }),
      makeAlert("l3", { severity: "low" }),
      makeAlert("m1", { severity: "medium" }),
      makeAlert("h1", { severity: "high" }),
      makeAlert("c1", { severity: "critical" }),
    ];

    const groups = buildQueueGroups(alerts, "severity", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    expect(groups.map((g) => g.label)).toEqual(["Critical", "High", "Medium", "Low", "Info"]);
  });

  it("groups by verdict using resolveDispositionDisplayLabel (never raw disposition:7) and counts custom dispositions without marking them untriaged", () => {
    const alerts = [
      makeAlert("v1", { disposition: "disposition:7" }),
      makeAlert("v2", { disposition: "disposition:8" }),
      makeAlert("v3", { disposition: "disposition:9" }),
      makeAlert("v4", { disposition: "disposition:6" }),
    ];

    const breakdown = summarizeVerdicts(alerts, resolveCustomProv);
    expect(breakdown).toEqual({ tp: 1, fp: 1, benign: 0, suspicious: 0, other: 1, untriaged: 1 });

    const groups = buildQueueGroups(alerts, "verdict", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    const labels = groups.map((g) => g.label);
    expect(labels).toContain("Confirmed Client Escalation");
    expect(labels).toContain("Known Scanner Noise");
    expect(labels).toContain("Duplicate Suppressed");
    expect(labels).toContain("Undetermined");
    expect(labels.some((l) => l.includes("disposition:"))).toBe(false);

    const customDangerGroup = groups.find((g) => g.label === "Confirmed Client Escalation")!;
    expect(customDangerGroup.verdictCounts.tp).toBe(1);
    expect(customDangerGroup.verdictCounts.untriaged).toBe(0);

    const customOkGroup = groups.find((g) => g.label === "Known Scanner Noise")!;
    expect(customOkGroup.verdictCounts.fp).toBe(1);
    expect(customOkGroup.verdictCounts.untriaged).toBe(0);

    const customNeutralGroup = groups.find((g) => g.label === "Duplicate Suppressed")!;
    expect(customNeutralGroup.verdictCounts.other).toBe(1);
    expect(customNeutralGroup.verdictCounts.untriaged).toBe(0);
  });

  it("groups by tenant case-insensitively and labels empty tenant_id as Unscoped", () => {
    const alerts = [
      makeAlert("t1", { tenant_id: "fi_1042" }),
      makeAlert("t2", { tenant_id: "FI_1042" }),
      makeAlert("t3", { tenant_id: "" }),
    ];

    const groups = buildQueueGroups(alerts, "tenant", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    expect(groups).toHaveLength(2);
    expect(groups[0].count).toBe(2);
    expect(groups[0].label).toBe("FI_1042");
    expect(groups[1].label).toBe("Unscoped");
    expect(groups[1].count).toBe(1);
  });

  it("matches tenant: facet, raw_json._soclens_raw_rule_title + description, and custom status:/verdict: in queueQueryParser", () => {
    const bigRaw: Record<string, unknown> = {};
    for (let i = 0; i < 95; i += 1) bigRaw[`extra_field_${i}`] = `val_${i}`;
    bigRaw._soclens_raw_rule_title = "Suspicious Login for $org_fi$ on $dest$";
    bigRaw.rule_description = "Repeated authentication failures from 203.0.113.55";

    const alert = makeAlert("q1", {
      tenant_id: "FI_2088",
      title: "Suspicious Login for FI_2088 on dc01.example.com",
      status: "6",
      status_label: "Escalated to Client - sus",
      disposition: "disposition:7",
      raw_json: bigRaw,
    });

    const ctx = { provider: CUSTOM_ES_PROVIDER, resolveProv: resolveCustomProv };
    expect(matchesQueueQuery(alert, parseQueueQuery("tenant:fi_2088"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("tenant:fi_9999"), ctx)).toBe(false);
    expect(matchesQueueQuery(alert, parseQueueQuery("$org_fi$"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("203.0.113.55"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery('status:"Escalated to Client"'), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("status:closed"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("verdict:tp"), ctx)).toBe(true);
    expect(matchesQueueQuery(alert, parseQueueQuery("verdict:untriaged"), ctx)).toBe(false);
    expect(matchesQueueQuery(alert, parseQueueQuery('verdict:"Confirmed Client"'), ctx)).toBe(true);

    const unscoped = makeAlert("q2", { tenant_id: "" });
    expect(matchesQueueQuery(unscoped, parseQueueQuery("tenant:unscoped"), ctx)).toBe(true);

    const ac = buildQueueAutocomplete("tenant:", 7, [alert], new Map(), [CUSTOM_ES_PROVIDER], ["FI_3195"]);
    expect(ac.some((s) => s.insertText === "tenant:FI_2088")).toBe(true);
    expect(ac.some((s) => s.insertText === "tenant:FI_3195")).toBe(true);
  });

  it("includes splunk_es_tenant_aliases right beside splunk_es_tenant_field in integrationFields", () => {
    const splunkSpecs = getIntegrationFieldSpecs("splunk");
    const tenantIdx = splunkSpecs.findIndex((f) => f.key === "splunk_es_tenant_field");
    const aliasIdx = splunkSpecs.findIndex((f) => f.key === "splunk_es_tenant_aliases");
    expect(tenantIdx).toBeGreaterThanOrEqual(0);
    expect(aliasIdx).toBe(tenantIdx + 1);
  });

  it("filters tenants case-insensitively, merges discoveredTenants, and sorts deterministically by status, assignee, and verdict", () => {
    const discoveredTenants: DiscoveredTenant[] = [
      { tenant_id: "FI_1042", tenant_field: "org_id", source: "splunk_es", last_seen_at: new Date(BASE_TIME).toISOString() },
      { tenant_id: "FI_3195", tenant_field: "org_id", source: "splunk_es", last_seen_at: new Date(BASE_TIME).toISOString() },
    ];
    const items = [
      makeAlert("a1", { tenant_id: "fi_1042", status: "5", status_label: "Closed", assignee: "bob-10", disposition: "disposition:8" }),
      makeAlert("a2", { tenant_id: "FI_1042", status: "2", status_label: "In-progress", assignee: "bob-2", disposition: "disposition:7" }),
      makeAlert("a3", { tenant_id: "FI_1042", status: "6", status_label: "Escalated to Client - sus", assignee: "alice", disposition: "disposition:6" }),
      makeAlert("a4", { tenant_id: "FI_2088", status: "1", status_label: "New", assignee: "", disposition: "disposition:1" }),
    ];

    const baseOpts = {
      items,
      providers: [CUSTOM_ES_PROVIDER],
      prefs: DEFAULT_QUEUE_UI_PREFS,
      currentAnalystId: "alice",
      activePresetId: "",
      disabledSources: new Set<string>(),
      timeframe: "any",
      customFrom: "",
      customTo: "",
      search: "",
      tenantFilter: "fi_1042",
      severity: "ALL",
      lifecycle: "ALL",
      verdictFilter: "__all__",
      sortDir: "asc" as const,
      resolveProv: resolveCustomProv,
      groupBy: "status" as const,
      discoveredTenants,
    };

    const { result: statusSort } = renderHook(() =>
      useQueueFilteringAndSort({ ...baseOpts, sortKey: "status" }),
    );
    expect(statusSort.current.filtered.map((a) => a.id)).toEqual(["a2", "a3", "a1"]);
    expect(statusSort.current.distinctTenants).toEqual(["FI_1042", "FI_2088", "FI_3195"]);
    expect(statusSort.current.sidebarTenants).toEqual([
      { id: "FI_1042", label: "FI_1042", count: 1, source: "splunk_es" },
      { id: "FI_2088", label: "FI_2088", count: 1, source: "splunk_es" },
      { id: "FI_3195", label: "FI_3195", count: 0, source: "splunk_es" },
    ]);

    const { result: assigneeSort } = renderHook(() =>
      useQueueFilteringAndSort({ ...baseOpts, tenantFilter: "__all__", sortKey: "assignee" }),
    );
    expect(assigneeSort.current.filtered.map((a) => a.id)).toEqual(["a3", "a2", "a1", "a4"]);

    const { result: assigneeDesc } = renderHook(() =>
      useQueueFilteringAndSort({ ...baseOpts, tenantFilter: "__all__", sortKey: "assignee", sortDir: "desc" }),
    );
    expect(assigneeDesc.current.filtered.map((a) => a.id)).toEqual(["a4", "a1", "a2", "a3"]);

    const { result: verdictSort } = renderHook(() =>
      useQueueFilteringAndSort({ ...baseOpts, tenantFilter: "__all__", sortKey: "verdict" }),
    );
    // Labels alphabetically: Confirmed Client Escalation (a2) < Known Scanner Noise (a1) < True Positive (a4) < Undetermined (a3)
    expect(verdictSort.current.filtered.map((a) => a.id)).toEqual(["a2", "a1", "a4", "a3"]);
  });

  it("persists new groupBy (status, entity) and sortKey (status, assignee, verdict) in workspaceUiState", () => {
    resetWorkspaceUiStateStore();
    const cleanStatus = sanitizeWorkspaceUiState({
      queue: { groupBy: "status", sortKey: "assignee" },
    });
    expect(cleanStatus.queue.groupBy).toBe("status");
    expect(cleanStatus.queue.sortKey).toBe("assignee");

    const cleanEntity = sanitizeWorkspaceUiState({
      queue: { groupBy: "entity", sortKey: "verdict" },
    });
    expect(cleanEntity.queue.groupBy).toBe("entity");
    expect(cleanEntity.queue.sortKey).toBe("verdict");

    const patched = saveWorkspaceUiStatePatch("queue", {
      groupBy: "entity",
      sortKey: "status",
    });
    expect(patched.queue.groupBy).toBe("entity");
    expect(patched.queue.sortKey).toBe("status");
  });

  it("populates worstSeverity & verdictSummary in useQueueViewDerived and syncs grouping over post-sparkline displayAlerts", () => {
    const a1 = makeAlert("s1", {
      severity: "critical",
      disposition: "disposition:7",
      occurred_at: new Date(BASE_TIME).toISOString(),
    });
    const a2 = makeAlert("s2", {
      severity: "low",
      disposition: "disposition:8",
      occurred_at: new Date(BASE_TIME - 3 * 3_600_000).toISOString(),
    });
    const preSparklineGroups = buildQueueGroups([a1, a2], "tenant", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    const { result } = renderHook(() =>
      useQueueViewDerived({
        search: "",
        setSearch: vi.fn(),
        items: [a1, a2],
        providers: [CUSTOM_ES_PROVIDER],
        allPresets: [],
        siteByAlertId: new Map(),
        clusterByAlertId: new Map(),
        groups: preSparklineGroups,
        selectedAlert: null,
        displayAlerts: [a1],
      }),
    );

    expect(result.current.displayGroups).toHaveLength(1);
    expect(result.current.displayGroups[0].count).toBe(1);
    expect(result.current.cardGroups).toHaveLength(1);
    expect(result.current.cardGroups[0].items.map((i) => i.id)).toEqual(["s1"]);
    expect(result.current.cardGroups[0].worstSeverity).toBe("critical");
    expect(result.current.cardGroups[0].verdictSummary).toBe("1 TP");

    const { result: directGrouped } = renderHook(() =>
      useQueueViewDerived({
        search: "",
        setSearch: vi.fn(),
        items: [a1, a2],
        providers: [CUSTOM_ES_PROVIDER],
        allPresets: [],
        siteByAlertId: new Map(),
        clusterByAlertId: new Map(),
        groups: preSparklineGroups,
        selectedAlert: null,
        displayAlerts: [a2],
        groupBy: "severity",
        resolveProv: resolveCustomProv,
      }),
    );
    expect(directGrouped.current.displayGroups.map((g) => g.label)).toEqual(["Low"]);
    expect(directGrouped.current.cardGroups[0].verdictSummary).toBe("1 FP");
  });

  it("renders All Time timeframe option with activeFilterCount === 0 on reset, tenant filter, Status/Entity group options, native popover=auto, and Expand/Collapse All", async () => {
    expect(TIMEFRAME_OPTIONS[0]).toEqual({ value: "any", label: "All Time" });

    const user = userEvent.setup();
    const onTenantFilterChange = vi.fn();
    const onGroupByChange = vi.fn();
    const onExpandAllGroups = vi.fn();
    const onCollapseAllGroups = vi.fn();

    render(
      React.createElement(QueueCommandBar, {
        query: "",
        onQueryChange: vi.fn(),
        onSaveView: vi.fn(),
        groupBy: "status",
        onGroupByChange,
        selectedSeverities: [],
        onToggleSeverity: vi.fn(),
        selectedVerdicts: [],
        onToggleVerdict: vi.fn(),
        availableSites: ["mdr-example"],
        selectedSites: [],
        onToggleSite: vi.fn(),
        timeframe: "any",
        onTimeframeChange: vi.fn(),
        onResetFilters: vi.fn(),
        viewMode: "table",
        visibleCols: {
          source: true, severity: true, tenant: true, rule: true, notes: true,
          assignee: true, time: true, id: false, status: false, entities: false, verdict: false,
        },
        onToggleColumn: vi.fn(),
        onResetColumns: vi.fn(),
        density: "comfortable",
        onDensityChange: vi.fn(),
        autoAdvance: true,
        onToggleAutoAdvance: vi.fn(),
        showSparkline: false,
        onToggleSparkline: vi.fn(),
        tenants: ["FI_1042", "FI_2088"],
        tenantFilter: "__all__",
        onTenantFilterChange,
        onExpandAllGroups,
        onCollapseAllGroups,
      }),
    );

    // activeFilterCount === 0 when timeframe is "any" -> no filter badge count rendered
    const filtersBtn = screen.getByRole("button", { name: /^Filters$/i });
    expect(filtersBtn).toHaveTextContent("Filters");
    expect(filtersBtn).not.toHaveTextContent("1");

    // Expand / Collapse all buttons visible when grouped
    await user.click(screen.getByRole("button", { name: /Expand all groups/i }));
    expect(onExpandAllGroups).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: /Collapse all groups/i }));
    expect(onCollapseAllGroups).toHaveBeenCalledTimes(1);

    // Open Filters popover -> native popover="auto", All Time selected, Tenant selector works
    await user.click(filtersBtn);
    const filtersPop = screen.getByTestId("queue-filters-popover");
    expect(filtersPop).toHaveAttribute("popover", "auto");
    const tfSelect = within(filtersPop).getByLabelText("Timeframe") as HTMLSelectElement;
    expect(tfSelect.value).toBe("any");
    expect(within(tfSelect).getByRole("option", { name: "All Time" })).toBeInTheDocument();

    const tenantSelect = within(filtersPop).getByLabelText("Tenant") as HTMLSelectElement;
    await user.selectOptions(tenantSelect, "FI_1042");
    expect(onTenantFilterChange).toHaveBeenCalledWith("FI_1042");

    // Open Group By popover -> native popover="auto" with Status and Entity options
    await user.click(screen.getByRole("button", { name: /Group alerts by/i }));
    const groupPop = screen.getByRole("listbox", { name: /Group by options/i });
    expect(groupPop).toHaveAttribute("popover", "auto");
    expect(within(groupPop).getByRole("option", { name: "Status" })).toBeInTheDocument();
    await user.click(within(groupPop).getByRole("option", { name: "Entity" }));
    expect(onGroupByChange).toHaveBeenCalledWith("entity");
  });

  it("renders collapsible Tenants section in AppSidebarQueueTree with open counts, case-insensitive highlight, and All Tenants reset", async () => {
    const user = userEvent.setup();
    const onSelectTenant = vi.fn();

    render(
      React.createElement(AppSidebarQueueTree, {
        queues: [],
        aiTriageBuckets: [],
        activePresetId: "all_open",
        onSelectPreset: vi.fn(),
        sources: [],
        allSourcesEnabled: true,
        onToggleSource: vi.fn(),
        onEnableAllSources: vi.fn(),
        savedViews: [],
        onSaveCurrentView: vi.fn(),
        onDeleteSavedView: vi.fn(),
        tenants: [
          { id: "FI_1042", label: "FI_1042", count: 4 },
          { id: "FI_2088", label: "FI_2088", count: 0 },
        ],
        activeTenantFilter: "fi_1042",
        onSelectTenant,
      }),
    );

    const section = screen.getByTestId("queue-sidebar-tenants");
    const fi1042Btn = within(section).getByTestId("queue-sidebar-tenant-fi_1042");
    expect(fi1042Btn).toHaveAttribute("aria-pressed", "true");
    expect(fi1042Btn).toHaveTextContent("4");

    const fi2088Btn = within(section).getByTestId("queue-sidebar-tenant-fi_2088");
    expect(fi2088Btn).toHaveAttribute("aria-pressed", "false");
    expect(fi2088Btn).toHaveTextContent("0");

    await user.click(within(section).getByTestId("queue-sidebar-tenant-__all__"));
    expect(onSelectTenant).toHaveBeenCalledWith("__all__");
  });

  it("defaults groupByTenant = true for 2-level Tenant-First -> IOC-First Auto-Clusters and allows toggling flat", () => {
    expect(DEFAULT_GROUP_BY_TENANT).toBe(true);
    const shaA = "a".repeat(64);
    const shaB = "b".repeat(64);
    const alerts = [
      makeAlert("t1-1", {
        tenant_id: "acme-corp",
        title: "Encoded PowerShell A",
        evidence: {
          ui_card_type: "endpoint_process",
          endpoint: { hostname: "ws-acme-01", username: "alice", sha256: shaA },
          network: { src_ip: "203.0.113.10", rule_name: "Encoded PowerShell" },
          facts: [],
          observables: [],
        },
      }),
      makeAlert("t1-2", {
        tenant_id: "ACME-CORP",
        title: "Encoded PowerShell B",
        evidence: {
          ui_card_type: "endpoint_process",
          endpoint: { hostname: "ws-acme-02", username: "bob", sha256: shaA },
          network: { src_ip: "198.51.100.22", rule_name: "Encoded PowerShell" },
          facts: [],
          observables: [],
        },
      }),
      makeAlert("t1-solo", {
        tenant_id: "acme-corp",
        title: "Standalone Event",
        evidence: { ui_card_type: "endpoint_process", endpoint: { hostname: "ws-acme-99" }, facts: [], observables: [] },
      }),
      makeAlert("t2-1", {
        tenant_id: "globex-corp",
        title: "Malware Hash Match 1",
        evidence: {
          ui_card_type: "endpoint_process",
          endpoint: { hostname: "ws-glx-01", sha256: shaB },
          facts: [],
          observables: [],
        },
      }),
      makeAlert("t2-2", {
        tenant_id: "globex-corp",
        title: "Malware Hash Match 2",
        evidence: {
          ui_card_type: "endpoint_process",
          endpoint: { hostname: "ws-glx-02", sha256: shaB },
          facts: [],
          observables: [],
        },
      }),
    ];

    const nested = buildQueueGroups(alerts, "clusters", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });

    // Level 1: Tenants (default groupByTenant = true)
    expect(nested).toHaveLength(2);
    expect(nested[0].isTenantContainer).toBe(true);
    expect(nested[0].label).toBe("ACME-CORP");
    expect(nested[0].count).toBe(3);
    expect(nested[0].singleTenant.ok).toBe(true);
    // Level 2: IOC-first cluster nested strictly inside acme-corp + Standalone Alerts
    expect(nested[0].subgroups).toHaveLength(2);
    expect(nested[0].subgroups?.[0].cluster?.pivotKind).toBe("sha256");
    expect(nested[0].subgroups?.[0].sublabel).toBe("Shared SHA256");
    expect(nested[0].subgroups?.[0].count).toBe(2);
    expect(nested[0].subgroups?.[1].label).toBe("Standalone Alerts");

    expect(nested[1].isTenantContainer).toBe(true);
    expect(nested[1].label).toBe("globex-corp");
    expect(nested[1].subgroups).toHaveLength(1);
    expect(nested[1].subgroups?.[0].cluster?.pivotKind).toBe("sha256");

    // Toggleable flat mode (groupByTenant = false) keeps clusters tenant-isolated
    const flat = buildQueueGroups(alerts, "clusters", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
      groupByTenant: false,
    });
    expect(flat.every((g) => !g.isTenantContainer)).toBe(true);
    expect(flat.map((g) => g.label)).toContain("Standalone Alerts");
    expect(flat.filter((g) => Boolean(g.cluster))).toHaveLength(2);
    for (const g of flat) {
      expect(g.singleTenant.ok).toBe(true);
    }
  });

  it("prioritizes IOC pivots strictly: SHA256 > public IP > external domain/sender > user > endpoint host > rule title", () => {
    const sha = "c".repeat(64);
    const pair = (idSuffix: string, evidence: AlertQueueItem["evidence"], title = "Shared Rule Title") => [
      makeAlert(`${idSuffix}-1`, { tenant_id: "acme", title, evidence }),
      makeAlert(`${idSuffix}-2`, { tenant_id: "acme", title, evidence }),
    ];

    const shaCluster = computeAlertClusters(
      pair("sha", {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "ws-01", username: "jdoe", sha256: sha },
        network: { src_ip: "203.0.113.5", dest_domain: "evil.example", rule_name: "Same Rule" },
        email: { sender_email: "phish@evil.example", sender_domain: "evil.example", recipients: [], cc: [], subject: "Hi", auth: { spf: "", dkim: "", dmarc: "" }, pab_reported: false, is_simulated_phish: false, attachments: [], links: [], headers: [] },
        facts: [],
        observables: [],
      }),
      new Map(),
    ).clusters[0];
    expect(shaCluster?.pivotKind).toBe("sha256");
    expect(shaCluster?.reason).toBe("Shared SHA256");

    const ipCluster = computeAlertClusters(
      pair("ip", {
        ui_card_type: "siem_notable",
        endpoint: { hostname: "ws-01", username: "jdoe" },
        network: { src_ip: "203.0.113.5", dest_domain: "evil.example", rule_name: "Same Rule" },
        facts: [],
        observables: [],
      }),
      new Map(),
    ).clusters[0];
    expect(ipCluster?.pivotKind).toBe("public_ip");
    expect(ipCluster?.reason).toBe("Shared Public IP");

    const domainCluster = computeAlertClusters(
      pair("dom", {
        ui_card_type: "email_security",
        endpoint: { hostname: "ws-01", username: "jdoe" },
        email: { sender_email: "phish@evil.example", sender_domain: "evil.example", recipients: [], cc: [], subject: "Hi", auth: { spf: "", dkim: "", dmarc: "" }, pab_reported: false, is_simulated_phish: false, attachments: [], links: [], headers: [] },
        network: { rule_name: "Same Rule" },
        facts: [],
        observables: [],
      }),
      new Map(),
    ).clusters[0];
    expect(domainCluster?.pivotKind).toBe("domain_sender");

    const userCluster = computeAlertClusters(
      pair("usr", {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "ws-01", username: "jdoe" },
        network: { rule_name: "Same Rule" },
        facts: [],
        observables: [],
      }),
      new Map(),
    ).clusters[0];
    expect(userCluster?.pivotKind).toBe("user");
    expect(userCluster?.reason).toBe("Shared User");

    const hostCluster = computeAlertClusters(
      pair("hst", {
        ui_card_type: "endpoint_process",
        endpoint: { hostname: "ws-01" },
        network: { rule_name: "Same Rule" },
        facts: [],
        observables: [],
      }),
      new Map(),
    ).clusters[0];
    expect(hostCluster?.pivotKind).toBe("host");
    expect(hostCluster?.reason).toBe("Shared Host");

    const ruleCluster = computeAlertClusters(
      pair("rul", {
        ui_card_type: "siem_notable",
        network: { rule_name: "Rare Detection Rule" },
        facts: [],
        observables: [],
      }),
      new Map([
        ["rul-1", "site-alpha"],
        ["rul-2", "site-alpha"],
      ]),
    ).clusters[0];
    expect(ruleCluster?.pivotKind).toBe("rule");
    expect(ruleCluster?.reason).toBe("Same Rule & Site");

    // Verify strict priority ordering numbers
    expect(shaCluster!.pivotPriority!).toBeLessThan(ipCluster!.pivotPriority!);
    expect(ipCluster!.pivotPriority!).toBeLessThan(domainCluster!.pivotPriority!);
    expect(domainCluster!.pivotPriority!).toBeLessThan(userCluster!.pivotPriority!);
    expect(userCluster!.pivotPriority!).toBeLessThan(hostCluster!.pivotPriority!);
    expect(hostCluster!.pivotPriority!).toBeLessThan(ruleCluster!.pivotPriority!);
  });

  it("never clusters on Splunk instance hostnames (splunk-dev, sh-*, idx-*), private IPs, or across tenants, and keeps unscoped bulk guards fail-closed", () => {
    const splunkAlerts = [
      makeAlert("sp-1", {
        tenant_id: "acme",
        title: "Unique Finding Alpha",
        evidence: {
          ui_card_type: "siem_notable",
          endpoint: { hostname: "splunk-dev" },
          network: { src_ip: "10.1.2.3" },
          facts: [],
          observables: [{ kind: "ip", value: "10.1.2.3", role: "src", reputation: "malicious" }],
        },
      }),
      makeAlert("sp-2", {
        tenant_id: "acme",
        title: "Unique Finding Beta",
        evidence: {
          ui_card_type: "siem_notable",
          endpoint: { hostname: "splunk-dev" },
          network: { src_ip: "10.1.2.3" },
          facts: [],
          observables: [{ kind: "ip", value: "10.1.2.3", role: "src", reputation: "malicious" }],
        },
      }),
      makeAlert("sh-1", {
        tenant_id: "acme",
        title: "Search Head Gamma",
        evidence: { ui_card_type: "siem_notable", endpoint: { hostname: "sh-01.splunk.example" }, facts: [], observables: [] },
      }),
      makeAlert("sh-2", {
        tenant_id: "acme",
        title: "Search Head Delta",
        evidence: { ui_card_type: "siem_notable", endpoint: { hostname: "sh-01.splunk.example" }, facts: [], observables: [] },
      }),
      makeAlert("idx-1", {
        tenant_id: "acme",
        title: "Indexer Epsilon",
        evidence: { ui_card_type: "siem_notable", endpoint: { hostname: "idx-02.internal" }, facts: [], observables: [] },
      }),
      makeAlert("idx-2", {
        tenant_id: "acme",
        title: "Indexer Zeta",
        evidence: { ui_card_type: "siem_notable", endpoint: { hostname: "idx-02.internal" }, facts: [], observables: [] },
      }),
    ];

    expect(computeAlertClusters(splunkAlerts, new Map()).clusters).toHaveLength(0);

    // Cross-tenant identical SHA256 + public IP + user must NEVER cluster
    const sha = "d".repeat(64);
    const crossTenant = [
      makeAlert("ct-1", {
        tenant_id: "tenant-one",
        title: "Shared Threat",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha, username: "alice", hostname: "ws-1" }, network: { src_ip: "198.51.100.77" }, facts: [], observables: [] },
      }),
      makeAlert("ct-2", {
        tenant_id: "tenant-two",
        title: "Shared Threat",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha, username: "alice", hostname: "ws-1" }, network: { src_ip: "198.51.100.77" }, facts: [], observables: [] },
      }),
      makeAlert("un-1", { tenant_id: "", title: "No Tenant A", evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] } }),
      makeAlert("un-2", { tenant_id: "", title: "No Tenant B", evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] } }),
    ];
    expect(computeAlertClusters(crossTenant, new Map()).clusters).toHaveLength(0);
    expect(isSingleTenantSelection([crossTenant[0], crossTenant[1]]).ok).toBe(false);
    expect(isSingleTenantSelection([crossTenant[2], crossTenant[3]]).ok).toBe(false);

    const nested = buildQueueGroups(crossTenant, "clusters", {
      siteByAlertId: new Map(),
      resolveProv: resolveCustomProv,
    });
    const unscoped = nested.find((g) => g.key === "__unscoped__");
    expect(unscoped).toBeDefined();
    expect(unscoped?.singleTenant.ok).toBe(false);
    expect(unscoped?.canCorrelate).toBe(false);
    expect(unscoped?.fpReviewCount).toBe(0);
  });

  it("rejects empty-string and placeholder SHA-256 digests and clusters Windows AD alerts by user", () => {
    const emptySha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const newlineSha = "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b";
    const zerosSha = "0".repeat(64);
    const fsSha = "f".repeat(64);

    const placeholderAlerts = [
      makeAlert("ph-1", {
        tenant_id: "2185",
        title: "Unique AD Event Alpha",
        entities: [emptySha],
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: emptySha }, facts: [], observables: [] },
      }),
      makeAlert("ph-2", {
        tenant_id: "2185",
        title: "Unique AD Event Beta",
        entities: [emptySha],
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: emptySha }, facts: [], observables: [] },
      }),
      makeAlert("ph-3", {
        tenant_id: "2185",
        title: "Unique AD Event Gamma",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: newlineSha }, facts: [], observables: [] },
      }),
      makeAlert("ph-4", {
        tenant_id: "2185",
        title: "Unique AD Event Delta",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: newlineSha }, facts: [], observables: [] },
      }),
      makeAlert("ph-5", {
        tenant_id: "2185",
        title: "Unique AD Event Epsilon",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: zerosSha }, facts: [], observables: [] },
      }),
      makeAlert("ph-6", {
        tenant_id: "2185",
        title: "Unique AD Event Zeta",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: zerosSha }, facts: [], observables: [] },
      }),
      makeAlert("ph-7", {
        tenant_id: "2185",
        title: "Unique AD Event Eta",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: fsSha }, facts: [], observables: [] },
      }),
      makeAlert("ph-8", {
        tenant_id: "2185",
        title: "Unique AD Event Theta",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: fsSha }, facts: [], observables: [] },
      }),
    ];
    expect(computeAlertClusters(placeholderAlerts, new Map()).clusters).toHaveLength(0);

    const adAlerts = [
      makeAlert("ad-1", {
        tenant_id: "2185",
        title: "[2185] Windows AD Privilege Change A",
        entities: [emptySha],
        evidence: { ui_card_type: "siem_notable", endpoint: { sha256: emptySha }, facts: [], observables: [] },
        raw_json: { TargetUserName: "alice.smith", SubjectUserName: "DC01$" },
      }),
      makeAlert("ad-2", {
        tenant_id: "2185",
        title: "[2185] Windows AD Privilege Change B",
        entities: [emptySha],
        evidence: { ui_card_type: "siem_notable", facts: [], observables: [] },
        raw_json: { target_users: ["ALICE.SMITH"], risk_object_type: "user", risk_object: "alice.smith" },
      }),
      makeAlert("ad-3", {
        tenant_id: "2185",
        title: "[2185] Windows AD Privilege Change C",
        entities: [emptySha],
        evidence: { ui_card_type: "siem_notable", facts: [], observables: [] },
        raw_json: { TargetUserName: "bob.jones", SubjectUserName: "DC01$" },
      }),
    ];
    const adClusters = computeAlertClusters(adAlerts, new Map()).clusters;
    expect(adClusters).toHaveLength(1);
    expect(adClusters[0].pivotKind).toBe("user");
    expect(adClusters[0].reason).toBe("Shared User");
    expect(adClusters[0].alertIds.sort()).toEqual(["ad-1", "ad-2"]);
  });

  it("blocks cross-tenant :: and __no_tenant_ collisions, bounds broadcast arrays, and strips invisible/BiDi chars", () => {
    // 1. Delimiter collision via `::` inside resolvedSite/title vs tenant_id
    const colonCollision = [
      makeAlert("col-1", { tenant_id: "tenant-a", title: "alice" }),
      makeAlert("col-2", {
        tenant_id: "tenant-a::rule_site::s1",
        title: "Different Title",
        raw_json: { TargetUserName: "alice" },
      }),
    ];
    const siteMap = new Map([["col-1", "s1::user"]]);
    expect(computeAlertClusters(colonCollision, siteMap).clusters).toHaveLength(0);

    // 2. Empty tenant_id + id="victim1" vs literal tenant_id="__no_tenant_victim1"
    const unscopedCollision = [
      makeAlert("victim1", { tenant_id: "", title: "Shared Rule", raw_json: { TargetUserName: "bob" } }),
      makeAlert("other2", {
        tenant_id: "__no_tenant_victim1",
        title: "Shared Rule",
        raw_json: { TargetUserName: "bob" },
      }),
    ];
    expect(computeAlertClusters(unscopedCollision, new Map()).clusters).toHaveLength(0);

    // 3. 100k-element repeated-string array must be skipped quickly without bridging
    const hugeUsers = new Array<string>(100_000).fill("alice.smith");
    const dosAlerts = [
      makeAlert("dos-1", { tenant_id: "2185", title: "Alpha", raw_json: { target_users: hugeUsers } }),
      makeAlert("dos-2", { tenant_id: "2185", title: "Beta", raw_json: { target_users: hugeUsers } }),
    ];
    expect(computeAlertClusters(dosAlerts, new Map()).clusters).toHaveLength(0);

    // 4. Invisible Unicode / BiDi chars must not bypass machine-account/SYSTEM filters or taint labels
    const uniAlerts = [
      makeAlert("uni-1", {
        tenant_id: "2185",
        title: "Unique A",
        raw_json: { TargetUserName: "DC01$\u200B", SubjectUserName: "NT AUTHORITY\\SYSTEM\u200B" },
      }),
      makeAlert("uni-2", {
        tenant_id: "2185",
        title: "Unique B",
        raw_json: { TargetUserName: "DC01$\u200B", SubjectUserName: "NT AUTHORITY\\SYSTEM\u200B" },
      }),
      makeAlert("uni-3", {
        tenant_id: "2185",
        title: "Unique C",
        raw_json: { TargetUserName: "carol\u202E.lee" },
      }),
      makeAlert("uni-4", {
        tenant_id: "2185",
        title: "Unique D",
        raw_json: { TargetUserName: "carol.lee" },
      }),
    ];
    const uniClusters = computeAlertClusters(uniAlerts, new Map()).clusters;
    expect(uniClusters).toHaveLength(1);
    expect(uniClusters[0].label).toBe("carol.lee");
    expect(uniClusters[0].alertIds.sort()).toEqual(["uni-3", "uni-4"]);

    // 5. resolvePrimaryEntity ignores machine/SYSTEM accounts and reads array target_users
    expect(
      resolvePrimaryEntity(
        makeAlert("rpe-1", {
          entities: [],
          raw_json: { user: "DC01$", SubjectUserName: "NT AUTHORITY\\SYSTEM", target_users: ["alice.smith"] },
        }),
      ),
    ).toBe("alice.smith");

    // 6. Extended BiDi/control chars (LRM U+200E, RLM U+200F, C1 NEL U+0085) rejected/stripped
    const extUniAlerts = [
      makeAlert("xu-1", {
        tenant_id: "2185",
        title: "Unique E",
        raw_json: { TargetUserName: "DC01$\u200E", SubjectUserName: "NT AUTHORITY\\SYSTEM\u200F" },
      }),
      makeAlert("xu-2", {
        tenant_id: "2185",
        title: "Unique F",
        raw_json: { TargetUserName: "DC01$\u0085", SubjectUserName: "NT AUTHORITY\\SYSTEM\u200F" },
      }),
      makeAlert("xu-3", { tenant_id: "2185", title: "Unique G", raw_json: { TargetUserName: "carol\u200F.lee" } }),
      makeAlert("xu-4", { tenant_id: "2185", title: "Unique H", raw_json: { TargetUserName: "carol.lee" } }),
    ];
    const extClusters = computeAlertClusters(extUniAlerts, new Map()).clusters;
    expect(extClusters).toHaveLength(1);
    expect(extClusters[0].label).toBe("carol.lee");
    expect(extClusters[0].alertIds.sort()).toEqual(["xu-3", "xu-4"]);

    // 7. Deeply nested array in target_users must not throw RangeError
    let nestedArr: unknown = "alice.smith";
    for (let i = 0; i < 200; i += 1) {
      nestedArr = [nestedArr];
    }
    expect(
      resolvePrimaryEntity(
        makeAlert("rpe-nested", {
          entities: [],
          raw_json: { target_users: nestedArr },
        }),
      ),
    ).toBe("");

    // 8. Soft hyphen U+00AD, ALM U+061C, tag char U+E0001, and SHA-256("{}") rejected/stripped
    const emptyObjSha = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
    const moreUniAlerts = [
      makeAlert("mu-1", {
        tenant_id: "2185",
        title: "Unique I",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: emptyObjSha }, facts: [], observables: [] },
        raw_json: { TargetUserName: "DC01$\u00AD", SubjectUserName: "NT AUTHORITY\\SYSTEM\u061C" },
      }),
      makeAlert("mu-2", {
        tenant_id: "2185",
        title: "Unique J",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: emptyObjSha }, facts: [], observables: [] },
        raw_json: { TargetUserName: "DC01$\u{E0001}", SubjectUserName: "NT AUTHORITY\\SYSTEM\u061C" },
      }),
    ];
    expect(computeAlertClusters(moreUniAlerts, new Map()).clusters).toHaveLength(0);
  });
});
