import { describe, expect, it, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { KnowledgeView } from "../views/KnowledgeView";
import type { AIPolicyConfig, DiscoveredTenant, SocLearningEntry } from "../types";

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
    },
  };
});

const BASE_POLICY: AIPolicyConfig = {
  kill_switch_engaged: false,
  max_tool_steps: 12,
  learning_mode: "manual",
  env_tenant_fields: ["tenant", "customer_code", "site_name"],
  auto_splunk_learning_enabled: true,
  auto_s1_learning_enabled: true,
  auto_rf_learning_enabled: true,
  auto_grafana_learning_enabled: false,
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

  it("defaults Per-Tenant Overview to collapsed and fixes pluralization, labels, zero-active styling, and dates", async () => {
    const user = userEvent.setup();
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
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);

    // Collapsed by default: tenant cards are not mounted until Expand is clicked
    expect(screen.queryByText("All Knowledge")).toBeNull();
    const expandBtn = screen.getByRole("button", { name: /Expand/i });
    expect(expandBtn.getAttribute("aria-expanded")).toBe("false");

    await user.click(expandBtn);

    // Proper singular/plural and plain active/pending labels
    expect(screen.queryByText(/\b1 entries\b/i)).toBeNull();
    expect(screen.queryByText(/\b\d+ act\b/i)).toBeNull();
    expect(screen.queryByText(/\b\d+ pend\b/i)).toBeNull();

    const fabrikamBtn = screen.getByRole("button", { name: /fabrikam-fin/i });
    expect(within(fabrikamBtn).getByText(/1 entry • 1 pending/i)).toBeTruthy();
    const zeroActiveBadge = within(fabrikamBtn).getByText("0 active");
    expect(zeroActiveBadge.className).toContain("text-muted-foreground");
    expect(zeroActiveBadge.className).not.toContain("text-ok");

    const contosoBtn = screen.getByRole("button", { name: /contoso-prod/i });
    expect(within(contosoBtn).getByText(/2 entries/i)).toBeTruthy();
    expect(within(contosoBtn).getByText("2 active").className).toContain("text-ok-bright");

    // Formatted human-readable date with exact ISO tooltip (no raw ISO rendered inline)
    const timeEl = document.querySelector("time") as HTMLElement;
    expect(timeEl).toBeTruthy();
    expect(timeEl.getAttribute("title")).toBe("2026-12-06T22:10:26.946Z");
    expect(timeEl.textContent).not.toContain("2026-12-06T22:10:26.946Z");
    expect(timeEl.textContent).toMatch(/Dec 6, 2026/i);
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
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));

    const drawer = await screen.findByRole("dialog", { name: /Self-Learning Policy/i });
    expect(within(drawer).getByText(/Read-only view/i)).toBeTruthy();
    expect(within(drawer).getByLabelText("Self-Learning Mode")).toBeDisabled();
    expect(within(drawer).getByRole("checkbox", { name: /Auto-Learn Splunk/i })).toBeDisabled();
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
      />,
    );

    await screen.findAllByText(/Authorized Vulnerability Scanner Baseline/i);
    expect(screen.getByRole("button", { name: /^Approve$/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /^Reject$/i })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));
    const drawer = await screen.findByRole("dialog", { name: /Self-Learning Policy/i });
    expect(within(drawer).getByText(/Read-only view/i)).toBeTruthy();
    expect(within(drawer).getByLabelText("Self-Learning Mode")).toBeDisabled();
  });
});
