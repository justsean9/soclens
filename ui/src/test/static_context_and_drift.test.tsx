import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { StaticContextTab } from "../views/knowledge/StaticContextTab";
import { EntityDriftPanel } from "../views/knowledge/EntityDriftPanel";
import { EntityMapTab } from "../views/knowledge/EntityMapTab";
import { LearningPolicyDrawer } from "../views/knowledge/LearningPolicyDrawer";
import { KnowledgeView } from "../views/KnowledgeView";
import type { AIPolicyConfig, EntityMappingSuggestion, SocEntity, StaticContextEntry } from "../types";

const { mockInvoke } = vi.hoisted(() => ({
  mockInvoke: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const BASE_POLICY: AIPolicyConfig = {
  kill_switch_engaged: false,
  max_tool_steps: 8,
  learning_mode: "manual",
  env_tenant_fields: ["tenant"],
  grafana_enabled: true,
};

const SAMPLE_ENTRY: StaticContextEntry = {
  id: "stc_1",
  tenant_id: "acme-corp",
  kind: "asset_identity",
  key: "srv-bak-01.acme.example",
  aliases: ["srv-bak-01"],
  title: "Acme Backup Server",
  body: "Primary Veeam backup node",
  priority: "high",
  bunit: "IT-Ops",
  owner: "backup@acme.example",
  category_tags: ["backup"],
  expected_ips: ["10.85.15.88"],
  expected_processes: ["Veeam.Backup.Agent.exe"],
  predicates: [],
  source: "manual_ui",
  created_at: "2026-12-12T10:00:00Z",
  updated_at: "2026-12-12T10:00:00Z",
};

const SAMPLE_SUGGESTION: EntityMappingSuggestion = {
  suggestion_id: "sug_1",
  tenant_id: "acme-corp",
  entity_id: "ent_1",
  entity_type: "host",
  entity_name: "srv-bak-01.acme.example",
  kind: "unexpected_process",
  severity: "high",
  title: "Unexpected Process on srv-bak-01.acme.example: powershell.exe",
  reason: "Observed powershell.exe outside expected processes.",
  observed_value: "powershell.exe",
  expected_value: "Veeam.Backup.Agent.exe",
  recommended_static_kind: "asset_identity",
  recommended_action: "Map or teach",
  status: "open",
  created_at: "2026-12-12T10:00:00Z",
  updated_at: "2026-12-12T10:00:00Z",
};

describe("Static Context, Manual Learning & Entity Drift UI", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("renders StaticContextTab, adds an entry, and runs Splunk ES CSV bulk import", async () => {
    const user = userEvent.setup();
    const onRefresh = vi.fn(async () => {});
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "upsert_static_context") return { ...SAMPLE_ENTRY, id: "stc_2", key: "srv-app-02.acme.example" };
      if (cmd === "import_static_context_bulk") {
        return { imported: 2, skipped: 1, skipped_reasons: ["Row 4: prompt-injection blocked"] };
      }
      return null;
    });

    render(
      <StaticContextTab
        entries={[SAMPLE_ENTRY]}
        tenants={["acme-corp"]}
        activeTenant="acme-corp"
        onRefresh={onRefresh}
        onStatus={() => {}}
      />,
    );

    expect(screen.getByText("srv-bak-01.acme.example")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Add Entry/i }));
    await user.type(screen.getByPlaceholderText("srv-bak-01.acme.example"), "srv-app-02.acme.example");
    await user.click(screen.getByRole("button", { name: /Save Static Entry/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "upsert_static_context",
        expect.objectContaining({
          entry: expect.objectContaining({ key: "srv-app-02.acme.example" }),
        }),
      );
    });

    await user.click(screen.getByRole("button", { name: /Bulk Import/i }));
    await user.click(screen.getByRole("button", { name: /Fill Splunk ES CSV Sample/i }));
    await user.click(screen.getByRole("button", { name: /Import Entries/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "import_static_context_bulk",
        expect.objectContaining({ format: "splunk_es_csv", tenantId: "acme-corp" }),
      );
      expect(screen.getByText(/Row 4: prompt-injection blocked/i)).toBeInTheDocument();
    });
  });

  it("resolves entity drift suggestions via Map to Static Context, Teach Lesson, and Dismiss", async () => {
    const user = userEvent.setup();
    const onResolved = vi.fn(async () => {});
    mockInvoke.mockResolvedValue({ ...SAMPLE_SUGGESTION, status: "accepted" });

    render(<EntityDriftPanel suggestions={[SAMPLE_SUGGESTION]} onResolved={onResolved} />);

    await user.click(screen.getByRole("button", { name: /Map to Static Context/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("resolve_entity_suggestion", {
        suggestionId: "sug_1",
        action: "map_static",
      });
    });

    await user.click(screen.getByRole("button", { name: /Teach Lesson/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("resolve_entity_suggestion", {
        suggestionId: "sug_1",
        action: "teach_lesson",
      });
    });

    await user.click(screen.getByRole("button", { name: /Dismiss/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("resolve_entity_suggestion", {
        suggestionId: "sug_1",
        action: "dismiss",
      });
    });
  });

  it("enforces Manual-Only Learning UI with zero Auto-Learn or Scan Platforms controls", async () => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_static_context") return [SAMPLE_ENTRY];
      if (cmd === "list_entity_suggestions") return [SAMPLE_SUGGESTION];
      return [];
    });

    render(
      <KnowledgeView
        policy={BASE_POLICY}
        isAdmin={true}
        onUpdatePolicy={async () => {}}
        onRefreshBootstrap={async () => {}}
        onStatus={() => {}}
        onOpenView={() => {}}
      />,
    );

    expect(screen.queryByRole("button", { name: /Scan Platforms/i })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Static Reference/i })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Entity Map & Exposure/i })).toBeInTheDocument();

    render(
      <LearningPolicyDrawer
        open={true}
        onOpenChange={() => {}}
        policy={BASE_POLICY}
        prefixChars={0}
        isAdmin={true}
        onUpdatePolicy={async () => {}}
        onStatus={() => {}}
      />,
    );

    expect(screen.getByText(/Manual-Only Learning Active/i)).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Auto-Learn/i })).not.toBeInTheDocument();
  });

  it("renders EntityDriftPanel once in EntityMapTab and uses responsive SVG viewBox", async () => {
    const sampleEntity: SocEntity = {
      entity_id: "ent_1",
      entity_type: "host",
      canonical_name: "srv-bak-01.acme.example",
      display_name: "srv-bak-01.acme.example",
      tenant_id: "acme-corp",
      aliases: [],
      attributes: {},
      source: "splunk_es",
      confidence: 0.95,
      sighting_count: 5,
      risk_level: "low",
      first_seen_at: "2026-12-12T10:00:00Z",
      last_seen_at: "2026-12-12T10:00:00Z",
    };

    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_entity_neighborhood") {
        return {
          entity: sampleEntity,
          neighbors: [],
          edges: [],
          linked_learnings: [],
          linked_alerts: [],
          linked_static_context: [],
          open_suggestions: [SAMPLE_SUGGESTION],
        };
      }
      return null;
    });

    render(
      <EntityMapTab
        entities={[sampleEntity]}
        suggestions={[SAMPLE_SUGGESTION]}
        selectedEntityId="ent_1"
        tenantFilter="__all__"
        onSelectEntity={() => {}}
        onTeachForEntity={() => {}}
        onStatus={() => {}}
      />,
    );

    expect(screen.getByPlaceholderText("Search entities...")).toBeInTheDocument();
    const svg = screen.getByRole("img", { name: /Knowledge entity relationship graph/i });
    expect(svg.getAttribute("viewBox")).toBe("0 0 720 440");
    expect(svg.getAttribute("preserveAspectRatio")).toBe("xMidYMid meet");

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_entity_neighborhood", expect.anything());
    });
    // Drift panel must only appear once (top summary strip, not duplicated in right inspector)
    expect(screen.getAllByText(/Entity Exposure & Drift Suggestions/i)).toHaveLength(1);
  });
});
