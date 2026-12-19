import React from "react";
import { render, renderHook, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { useQueueFilteringAndSort } from "../hooks/useQueueFilteringAndSort";
import { useQueueViewDerived } from "../hooks/useQueueViewDerived";
import { DEFAULT_BUILT_IN_PROVIDERS, DEFAULT_QUEUE_UI_PREFS, resolveProviderDescriptor } from "./alertProviders";
import { getIntegrationFieldSpecs } from "./integrationFields";
import { buildQueueGroups, summarizeVerdicts } from "./queueGrouping";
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
});
