import { describe, expect, it, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { KnowledgeView } from "../views/KnowledgeView";
import { buildAttackGraphAndTimeline } from "../lib/attackGraph";
import { resolveDispositionDisplayLabel, resolveStatusDisplayLabel } from "../lib/alertProviders";
import type { AIPolicyConfig, AlertQueueItem, DiscoveredTenant, SocLearningEntry } from "../types";

const mockInvoke = vi.fn();

vi.mock("../ipc/client", async () => {
  const actual = await vi.importActual<typeof import("../ipc/client")>("../ipc/client");
  return {
    ...actual,
    soclensApi: {
      ...actual.soclensApi,
      listKnowledge: () => mockInvoke("list_knowledge"),
      listDiscoveredTenants: () => mockInvoke("list_discovered_tenants"),
      updateKnowledgeEntry: (args: Record<string, unknown>) =>
        mockInvoke("update_knowledge_entry", args),
      reviewKnowledgeItem: (id: string, status: string) =>
        mockInvoke("review_knowledge_item", { id, status }),
      runKnowledgeDiscovery: () => mockInvoke("run_knowledge_discovery"),
      listKnowledgeEntities: () => mockInvoke("list_knowledge_entities"),
      getEntityNeighborhood: (entityId: string) =>
        mockInvoke("get_entity_neighborhood", { entityId }),
      consolidateKnowledgeBase: () => mockInvoke("consolidate_knowledge_base"),
      deleteKnowledgeEntry: (id: string) => mockInvoke("delete_knowledge_entry", { id }),
      rebuildKnowledgeEntityMap: () => mockInvoke("rebuild_knowledge_entity_map"),
    },
  };
});

const BASE_POLICY: AIPolicyConfig = {
  kill_switch_engaged: false,
  max_tool_steps: 12,
  learning_mode: "manual",
  env_tenant_fields: ["tenant", "customer_code", "site_name"],
  disabled_tools: [],
  max_identical_tool_calls: 2,
  max_same_tool_failures: 10,
};

const SAMPLE_TENANTS: DiscoveredTenant[] = [
  { tenant_id: "contoso-prod", tenant_field: "customer_code", source: "splunk_es", last_seen_at: "2026-12-06T22:10:26.946Z" },
  { tenant_id: "fabrikam-fin", tenant_field: "customer_code", source: "checkpoint_harmony_email", last_seen_at: "2026-12-06T22:10:26.946Z" },
  { tenant_id: "meridian-ops", tenant_field: "customer_code", source: "crowdstrike", last_seen_at: "2026-12-06T22:10:26.946Z" },
];

const SAMPLE_ENTRIES: SocLearningEntry[] = [
  {
    id: "lrn_contoso_1",
    tenant_id: "contoso-prod",
    tenant_field: "customer_code",
    tenant_scope: "tenant",
    category: "false_positive_baseline",
    title: "Authorized Vulnerability Scanner Baseline (198.51.100.25)",
    lesson: "Host vuln-scan-01.contoso.example (198.51.100.25) executes authorized TCP port sweeps Tuesdays 02:00Z.",
    status: "approved",
    source: "splunk_es",
    tags: ["scanner", "baseline"],
    created_at: "2026-12-06T22:10:26.946Z",
  },
  {
    id: "lrn_contoso_2",
    tenant_id: "contoso-prod",
    tenant_field: "customer_code",
    tenant_scope: "tenant",
    category: "playbook",
    title: "Macro-Spawned PowerShell C2 Staging Signature",
    lesson: "winword.exe spawning powershell.exe -EncodedCommand contacting external HTTPS hosts is high-confidence true positive.",
    status: "approved",
    source: "crowdstrike",
    tags: ["powershell", "macro"],
    created_at: "2026-12-05T18:30:00.000Z",
  },
  {
    id: "lrn_fabrikam_1",
    tenant_id: "fabrikam-fin",
    tenant_field: "customer_code",
    tenant_scope: "tenant",
    category: "environment_fact",
    title: "External CPA Audit Encrypted PDF Allowlist",
    lesson: "Quarterly encrypted PDF packages from audit-partner@partner.example are expected for controller@fabrikam.example.",
    status: "pending",
    source: "checkpoint_harmony_email",
    tags: ["email", "dmarc"],
    created_at: "2026-12-04T12:00:00.000Z",
  },
  {
    id: "lrn_meridian_1",
    tenant_id: "meridian-ops",
    tenant_field: "customer_code",
    tenant_scope: "tenant",
    category: "benign_tool",
    title: "Nightly Signed Backup Agent Snapshot Window",
    lesson: "Backup agent snapshots run daily at 03:00Z across meridian-ops.",
    status: "approved",
    source: "crowdstrike",
    tags: ["backup"],
    created_at: "2026-12-03T08:15:00.000Z",
  },
];

describe("KnowledgeView streamlined chrome, inline editor & micro-copy", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_knowledge") return SAMPLE_ENTRIES;
      if (cmd === "list_discovered_tenants") return SAMPLE_TENANTS;
      if (cmd === "update_knowledge_entry") {
        const existing = SAMPLE_ENTRIES.find((e) => e.id === args?.id) ?? SAMPLE_ENTRIES[0];
        return {
          ...existing,
          category: String(args?.category ?? existing.category),
          title: String(args?.title ?? existing.title),
          lesson: String(args?.lesson ?? existing.lesson),
          tags: (args?.tags as string[]) ?? existing.tags,
        };
      }
      return null;
    });
  });

  it("renders unified 3-tab Knowledge Base with Tenant Overview, Entity Map, consolidation, and process graph typing", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_knowledge") return SAMPLE_ENTRIES;
      if (cmd === "list_discovered_tenants") return SAMPLE_TENANTS;
      if (cmd === "list_knowledge_entities") {
        return [
          {
            entity_id: "ent_1",
            entity_type: "host",
            canonical_name: "srv-backup-14.corp.example",
            display_name: "srv-backup-14.corp.example",
            tenant_id: "meridian-ops",
            aliases: ["srv-backup-14"],
            attributes: {},
            source: "splunk_es",
            confidence: 0.95,
            sighting_count: 3,
            risk_level: "low",
            first_seen_at: "2026-12-03T08:15:00.000Z",
            last_seen_at: "2026-12-03T08:15:00.000Z",
          },
        ];
      }
      if (cmd === "consolidate_knowledge_base") {
        return { noise_pruned: 4, duplicates_merged: 1, remaining_entries: 4 };
      }
      if (cmd === "update_knowledge_entry") {
        const existing = SAMPLE_ENTRIES.find((e) => e.id === args?.id) ?? SAMPLE_ENTRIES[0];
        return {
          ...existing,
          category: String(args?.category ?? existing.category),
          title: String(args?.title ?? existing.title),
          lesson: String(args?.lesson ?? existing.lesson),
          tags: (args?.tags as string[]) ?? existing.tags,
        };
      }
      return null;
    });

    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={SAMPLE_TENANTS}
        isAdmin={true}
        timezone="UTC"
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
        onOpenView={vi.fn()}
        onUseInThreatHunt={vi.fn(async () => {})}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    expect(screen.queryByText(/\b1 entries\b/i)).toBeNull();

    // Formatted human-readable date with exact ISO tooltip (no raw ISO rendered inline)
    const timeEl = document.querySelector("time") as HTMLElement;
    expect(timeEl).toBeTruthy();
    expect(timeEl.getAttribute("title")).toBe("2026-12-06T22:10:26.946Z");
    expect(timeEl.textContent).not.toContain("2026-12-06T22:10:26.946Z");

    // Switch to Tenants tab
    await user.click(screen.getByRole("tab", { name: /^Tenants\s*\(/i }));
    const overviewTab = await screen.findByTestId("tenant-overview-tab");
    expect(overviewTab).toBeTruthy();
    expect(within(overviewTab).getByText("contoso-prod")).toBeTruthy();
    expect(within(overviewTab).getByText("fabrikam-fin")).toBeTruthy();

    // Switch to Entity Map & IOCs tab
    await user.click(screen.getByRole("tab", { name: /Entity Map & IOCs/i }));
    expect(await screen.findByTestId("entity-map-tab")).toBeTruthy();
    expect(await screen.findByTestId("entity-row-srv-backup-14.corp.example")).toBeTruthy();

    // Clean Noise & Deduplicate via Utilities menu
    await user.click(screen.getByTestId("kb-utilities-menu-btn"));
    await user.click(screen.getByRole("menuitem", { name: /Clean Noise & Deduplicate/i }));
    expect(await screen.findByTestId("consolidation-banner")).toBeTruthy();

    // Attack graph classifies .exe processes, service accounts, and change tickets accurately (never as domain)
    const sampleAlert = {
      id: "al_proc_test",
      workspace_id: "ws_default",
      source: "splunk_es",
      external_id: "pt-14",
      title: "Veeam Backup Snapshot",
      severity: "low",
      status: "open",
      disposition: "none",
      assignee: "",
      tenant_id: "purple-team-lab",
      entities: ["srv-backup-14.corp.example", "Veeam.Backup.Agent.exe", "svc-nessus-prod", "CHG0001001"],
      summary: "Backup agent snapshot",
      raw_json: {},
      occurred_at: "2026-12-06T00:00:00.000Z",
      updated_at: "2026-12-06T00:00:00.000Z",
      unread: true,
    } as AlertQueueItem;
    const graph = buildAttackGraphAndTimeline(sampleAlert);
    expect(graph.nodes.find((n) => n.label === "Veeam.Backup.Agent.exe")?.kind).toBe("process");
    expect(graph.nodes.find((n) => n.label === "svc-nessus-prod")?.kind).toBe("service_account");
    expect(graph.nodes.find((n) => n.label === "CHG0001001")?.kind).toBe("change_ticket");
  });

  it("gates Learning Policy drawer controls to read-only for non-admin analysts", async () => {
    const user = userEvent.setup();
    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={SAMPLE_TENANTS}
        isAdmin={false}
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
        onOpenView={vi.fn()}
        onUseInThreatHunt={vi.fn(async () => {})}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));

    const drawer = await screen.findByRole("dialog", { name: /Learning Policy/i });
    expect(within(drawer).getByText(/Read-only view/i)).toBeTruthy();
    expect(within(drawer).getByText(/Manual-Only Learning Active/i)).toBeTruthy();
    expect(within(drawer).queryByRole("checkbox", { name: /Auto-Learn/i })).toBeNull();
    expect(within(drawer).getByLabelText("Tenant Fields")).toBeDisabled();
  });

  it("supports inline lesson editing with deterministic secret-guard validation", async () => {
    const user = userEvent.setup();
    const onStatus = vi.fn();
    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={SAMPLE_TENANTS}
        isAdmin={true}
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={onStatus}
        onOpenView={vi.fn()}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    await user.click(screen.getByRole("button", { name: /Edit Lesson/i }));

    const titleInput = screen.getByLabelText("Lesson Title");
    const bodyInput = screen.getByLabelText("Factual Lesson");
    const tagsInput = screen.getByLabelText("Edit Lesson Tags");
    const saveBtn = screen.getByRole("button", { name: /Save Changes/i });

    // Secret guard blocks saving when a raw API token is entered
    const fakeToken = "sk-" + "abc1234567890xyz";
    fireEvent.change(bodyInput, {
      target: { value: `Scanner uses token ${fakeToken} for auth` },
    });
    expect(saveBtn).toBeDisabled();
    expect(screen.getByText(/Potential secret\/token string detected/i)).toBeTruthy();

    // Redacting the secret re-enables saving and persists via update_knowledge_entry
    fireEvent.change(titleInput, { target: { value: "Updated Scanner Baseline" } });
    fireEvent.change(bodyInput, {
      target: { value: "Authorized scanner 198.51.100.25 runs Tuesdays 02:00Z." },
    });
    fireEvent.change(tagsInput, { target: { value: "scanner, verified" } });

    expect(saveBtn).not.toBeDisabled();
    await user.click(saveBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("update_knowledge_entry", {
        id: "lrn_contoso_1",
        category: "false_positive_baseline",
        title: "Updated Scanner Baseline",
        lesson: "Authorized scanner 198.51.100.25 runs Tuesdays 02:00Z.",
        tags: ["scanner", "verified"],
      });
    });
    expect(onStatus).toHaveBeenCalledWith("Updated knowledge lesson: Updated Scanner Baseline");
  });

  it("fails closed to non-admin read-only mode when isAdmin prop is omitted", async () => {
    const user = userEvent.setup();
    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={SAMPLE_TENANTS}
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
        onOpenView={vi.fn()}
        onUseInThreatHunt={vi.fn(async () => {})}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    for (const btn of screen.getAllByRole("button", { name: /^Approve$/i })) {
      expect(btn).toBeDisabled();
    }
    for (const btn of screen.getAllByRole("button", { name: /^Reject$/i })) {
      expect(btn).toBeDisabled();
    }

    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));
    const drawer = await screen.findByRole("dialog", { name: /Learning Policy/i });
    expect(within(drawer).getByText(/Read-only view/i)).toBeTruthy();
    expect(within(drawer).getByText(/Manual-Only Learning Active/i)).toBeTruthy();
    expect(within(drawer).getByLabelText("Tenant Fields")).toBeDisabled();
  });

  it("ignores stale open/undetermined labels on closed alerts", () => {
    const closedAlert = {
      id: "q_closed_1",
      source: "splunk_es",
      status: "closed",
      status_label: "New",
      disposition: "true_positive",
      disposition_label: "Undetermined",
      title: "Closed Notable",
      severity: "high",
      tenant_id: "purple-team-lab",
      entities: [],
      summary: "",
      occurred_at: "2026-12-12T00:00:00Z",
    } as unknown as AlertQueueItem;
    expect(resolveStatusDisplayLabel(closedAlert, null)).toBe("Closed");
    expect(resolveDispositionDisplayLabel(closedAlert, null)).toBe("True Positive");
  });

  it("shows AI Lessons stats only on library tab, deduplicates categories, and unifies terminology", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_knowledge") return SAMPLE_ENTRIES;
      if (cmd === "list_discovered_tenants") return SAMPLE_TENANTS;
      if (cmd === "list_knowledge_entities") return [];
      return [];
    });

    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={SAMPLE_TENANTS}
        isAdmin={true}
        timezone="UTC"
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
        onOpenView={vi.fn()}
        onUseInThreatHunt={vi.fn(async () => {})}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);

    // 1st tab is Splunk Telemetry; click AI Lessons tab to verify stats visibility
    const tabs = screen.getAllByRole("tab");
    expect(tabs[0].textContent).toMatch(/Splunk Telemetry/i);
    await user.click(screen.getByRole("tab", { name: /AI Lessons/i }));
    expect(screen.getByTestId("ai-lessons-stats")).toBeInTheDocument();

    // Inspector tabs have no numbered prefixes and button has no trailing arrow
    expect(screen.getByRole("tab", { name: /^Lesson Editor & Guard$/i })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /^AI Retrieval Simulator$/i })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /^Environment Map$/i })).toBeInTheDocument();
    const huntBtn = screen.getByRole("button", { name: /Use in AI Threat Hunt/i });
    expect(huntBtn.textContent).not.toContain("→");

    // Switching to Tenants hides AI Lessons stats and shows unified CTA + meta badge for 0 static refs
    await user.click(screen.getByRole("tab", { name: /^Tenants\s*\(/i }));
    expect(screen.queryByTestId("ai-lessons-stats")).toBeNull();
    const tenantTab = await screen.findByTestId("tenant-overview-tab");
    expect(tenantTab.className).toContain("items-start");
    expect(within(tenantTab).getAllByRole("button", { name: /Teach Lesson/i }).length).toBeGreaterThan(0);
    expect(within(tenantTab).queryByRole("button", { name: /Teach Rule/i })).toBeNull();

    // Open Teach Lesson modal and verify deduplicated category dropdown + accessible form labels
    await user.click(screen.getAllByRole("button", { name: /^Teach Lesson$/i })[0]);
    const dialog = await screen.findByRole("dialog");
    const categorySelect = within(dialog).getByLabelText("Lesson Category") as HTMLSelectElement;
    const fpOptions = Array.from(categorySelect.options).filter(
      (opt) => opt.text === "False-Positive Baseline",
    );
    expect(fpOptions).toHaveLength(1);
    expect(within(dialog).getByLabelText(/Lesson Title/i)).toHaveAttribute("aria-required", "true");
    expect(within(dialog).getByLabelText(/Factual Lesson/i)).toHaveAttribute("aria-required", "true");
  });

  it("renders tenant-first sidebar slot with Shared footer, Splunk Telemetry tab, and keeps global strictly in Static Reference", async () => {
    const user = userEvent.setup();
    const tenantsWithGlobal: DiscoveredTenant[] = [
      ...SAMPLE_TENANTS,
      {
        tenant_id: "global",
        tenant_field: "customer_code",
        source: "system",
        last_seen_at: "2026-12-06T22:10:26.946Z",
      },
    ];
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_knowledge") return SAMPLE_ENTRIES;
      if (cmd === "list_discovered_tenants") return tenantsWithGlobal;
      if (cmd === "list_knowledge_entities") return [];
      return [];
    });

    render(
      <KnowledgeView
        policy={BASE_POLICY}
        discoveredTenants={tenantsWithGlobal}
        isAdmin={true}
        timezone="UTC"
        onUpdatePolicy={vi.fn(async () => {})}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
        onOpenView={vi.fn()}
        onUseInThreatHunt={vi.fn(async () => {})}
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);

    // Tenant filter dropdown in AI Lessons excludes "global"
    const tenantSelect = screen.getByLabelText("Filter by tenant") as HTMLSelectElement;
    expect(Array.from(tenantSelect.options).some((o) => o.value === "global")).toBe(false);

    // Sidebar shows non-global tenants and pinned Shared (Non-Tenant) footer
    expect(screen.queryByTestId("kb-tenant-row-global")).toBeNull();
    const footer = screen.getByTestId("kb-shared-footer");
    expect(within(footer).getByRole("button", { name: /Global Reference/i })).toBeInTheDocument();
    expect(within(footer).getByRole("button", { name: /Sigma Studio/i })).toBeInTheDocument();

    // Splunk Telemetry tab renders hierarchy and opens detached detail drawer
    await user.click(screen.getByRole("tab", { name: /Splunk Telemetry/i }));
    expect(await screen.findByTestId("splunk-telemetry-tab")).toBeInTheDocument();

    // Global Reference opens Static Reference scoped strictly to global
    await user.click(within(footer).getByRole("button", { name: /Global Reference/i }));
    expect(await screen.findByTestId("static-global-scope-banner")).toBeInTheDocument();
  });
});
