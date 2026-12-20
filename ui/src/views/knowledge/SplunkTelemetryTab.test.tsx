import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { KnowledgeSidebarSlot } from "./KnowledgeSidebarSlot";
import { SplunkTelemetryTab, type SplunkTelemetrySnapshot } from "./SplunkTelemetryTab";
import { KnowledgeDetailDrawer, type KnowledgeDetailItem } from "./KnowledgeDetailDrawer";
import { TenantOverviewTab } from "./TenantOverviewTab";
import { EntityMapTab } from "./EntityMapTab";
import type { DiscoveredTenant, SocEntity } from "../../types";

function makeSeededTenants(count: number): DiscoveredTenant[] {
  return Array.from({ length: count }, (_, idx) => {
    const num = String(idx + 1).padStart(2, "0");
    return {
      tenant_id: `tenant-${num}.example`,
      tenant_field: "customer_code",
      source: "splunk_es",
      last_seen_at: "2026-12-19T12:00:00.000Z",
    };
  });
}

const SAMPLE_SNAPSHOT: SplunkTelemetrySnapshot = {
  tenant_id: "tenant-01.example",
  synced_at: "2026-12-19T12:00:00.000Z",
  total_events: 14820,
  silent_source_count: 1,
  indexes: [
    {
      index: "wineventlog",
      event_count: 14820,
      last_seen_at: "2026-12-19T11:55:00.000Z",
      cim_models: ["Authentication", "Endpoint.Processes"],
      sourcetypes: [
        {
          sourcetype: "XmlWinEventLog:Security",
          event_count: 14500,
          last_seen_at: "2026-12-19T11:55:00.000Z",
          cim_models: ["Authentication"],
          sources: [
            {
              source: "WinEventLog:Security",
              event_count: 14500,
              last_seen_at: "2026-12-19T11:55:00.000Z",
              cim_models: ["Authentication"],
              silent_over_24h: false,
              host_count: 42,
              sample_fields: ["user", "src_ip", "action"],
            },
            {
              source: "WinEventLog:ArchivedCollector",
              event_count: 320,
              last_seen_at: "2026-12-16T08:00:00.000Z",
              cim_models: ["Endpoint.Processes"],
              silent_over_24h: true,
              host_count: 3,
              sample_fields: ["host", "process_name"],
            },
          ],
        },
      ],
    },
  ],
};

describe("Tenant-First Knowledge (52+ Tenants, Telemetry Hierarchy, Detached Drawer)", () => {
  it("handles 52+ seeded tenants with live search, All/Issues/Pinned pills, accordions, and pinned Shared footer", async () => {
    const user = userEvent.setup();
    const tenants = [
      ...makeSeededTenants(52),
      {
        tenant_id: "global",
        tenant_field: "customer_code",
        source: "system",
        last_seen_at: "2026-12-19T12:00:00.000Z",
      },
    ];
    const onSelectSection = vi.fn();
    const onOpenGlobalReference = vi.fn();
    const onOpenSigmaStudio = vi.fn();

    render(
      <KnowledgeSidebarSlot
        tenants={tenants}
        selectedTenantId="tenant-01.example"
        activeSection="telemetry"
        issueCountsByTenant={{ "tenant-03.example": 2, "tenant-17.example": 1 }}
        onSelectTenantSection={onSelectSection}
        onOpenGlobalReference={onOpenGlobalReference}
        onOpenSigmaStudio={onOpenSigmaStudio}
      />,
    );

    // Excludes "global" from tenant accordion rows
    expect(screen.queryByTestId("kb-tenant-row-global")).toBeNull();
    expect(screen.getAllByTestId(/^kb-tenant-row-/)).toHaveLength(52);

    // Pinned Shared (Non-Tenant) footer is always present with Global Reference & Sigma Studio
    const footer = screen.getByTestId("kb-shared-footer");
    expect(within(footer).getByText(/Shared \(Non-Tenant\)/i)).toBeInTheDocument();
    expect(within(footer).getByRole("button", { name: /Global Reference/i })).toBeInTheDocument();
    expect(within(footer).getByRole("button", { name: /Sigma Studio/i })).toBeInTheDocument();

    await user.click(within(footer).getByRole("button", { name: /Global Reference/i }));
    expect(onOpenGlobalReference).toHaveBeenCalledTimes(1);
    await user.click(within(footer).getByRole("button", { name: /Sigma Studio/i }));
    expect(onOpenSigmaStudio).toHaveBeenCalledTimes(1);

    // Filter pills: Issues shows only tenants with issues
    await user.click(screen.getByRole("button", { name: /^Issues/i }));
    expect(screen.getAllByTestId(/^kb-tenant-row-/)).toHaveLength(2);
    expect(screen.getByTestId("kb-tenant-row-tenant-03.example")).toBeInTheDocument();

    // Pin tenant-03 and switch to Pinned pill
    await user.click(screen.getByRole("button", { name: /Pin tenant tenant-03\.example/i }));
    await user.click(screen.getByRole("button", { name: /^Pinned/i }));
    expect(screen.getAllByTestId(/^kb-tenant-row-/)).toHaveLength(1);
    expect(screen.getByTestId("kb-tenant-row-tenant-03.example")).toBeInTheDocument();

    // Switch back to All and search live
    await user.click(screen.getByRole("button", { name: /^All/i }));
    await user.type(screen.getByLabelText(/Search tenants/i), "tenant-52");
    expect(screen.getAllByTestId(/^kb-tenant-row-/)).toHaveLength(1);

    // Expand accordion and verify all 4 tenant subsections
    await user.click(screen.getByTestId("kb-tenant-toggle-tenant-52.example"));
    const accordion = screen.getByTestId("kb-tenant-row-tenant-52.example");
    expect(within(accordion).getByRole("button", { name: /Splunk Telemetry/i })).toBeInTheDocument();
    expect(within(accordion).getByRole("button", { name: /Entity Map & IOCs/i })).toBeInTheDocument();
    expect(within(accordion).getByRole("button", { name: /Static Reference/i })).toBeInTheDocument();
    expect(within(accordion).getByRole("button", { name: /AI Lessons/i })).toBeInTheDocument();

    await user.click(within(accordion).getByRole("button", { name: /Splunk Telemetry/i }));
    expect(onSelectSection).toHaveBeenCalledWith("tenant-52.example", "telemetry");
  });

  it("renders PlanetScale-style Index -> Sourcetype -> Source -> CIM hierarchy with silent-source badge and opens detail drawer", async () => {
    const user = userEvent.setup();
    const onSelectDetail = vi.fn();

    render(
      <SplunkTelemetryTab
        tenantId="tenant-01.example"
        adapter={{ loadTelemetry: vi.fn(async () => SAMPLE_SNAPSHOT) }}
        onSelectDetail={onSelectDetail}
      />,
    );

    expect(await screen.findByText("wineventlog")).toBeInTheDocument();
    expect(screen.getByText(/1 silent \(>24h\)/i)).toBeInTheDocument();

    // Expand Index -> Sourcetype -> Source
    await user.click(screen.getByRole("button", { name: /wineventlog/i }));
    expect(await screen.findByText("XmlWinEventLog:Security")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /XmlWinEventLog:Security/i }));

    expect(await screen.findByText("WinEventLog:Security")).toBeInTheDocument();
    const silentBadge = screen.getByTestId("silent-source-badge");
    expect(silentBadge).toHaveTextContent(/Silent >24h/i);
    expect(screen.getAllByText("Authentication").length).toBeGreaterThan(0);

    // Click source row to open detached inspector
    await user.click(screen.getByRole("button", { name: /WinEventLog:ArchivedCollector/i }));
    expect(onSelectDetail).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "telemetry",
        title: "WinEventLog:ArchivedCollector",
        silentOver24h: true,
      }),
    );
  });

  it("renders detached Elevation 2 KnowledgeDetailDrawer and closes cleanly", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const item: KnowledgeDetailItem = {
      kind: "telemetry",
      tenantId: "tenant-01.example",
      level: "source",
      title: "WinEventLog:OldCollector",
      index: "wineventlog",
      sourcetype: "XmlWinEventLog:Security",
      eventCount: 320,
      lastSeenAt: "2026-12-16T08:00:00.000Z",
      cimModels: ["Endpoint.Processes"],
      silentOver24h: true,
      hostCount: 3,
      sampleFields: ["host", "process_name"],
    };

    render(<KnowledgeDetailDrawer item={item} timezone="UTC" onClose={onClose} />);
    const drawer = screen.getByTestId("knowledge-detail-drawer");
    expect(drawer).toHaveAttribute("data-elevation", "2");
    expect(within(drawer).getByText("WinEventLog:OldCollector")).toBeInTheDocument();
    expect(within(drawer).getByText(/Silent >24h/i)).toBeInTheDocument();

    await user.click(within(drawer).getByRole("button", { name: /Close inspector/i }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("excludes global tenant from TenantOverviewTab and EntityMapTab", async () => {
    const tenants: DiscoveredTenant[] = [
      { tenant_id: "global", tenant_field: "customer_code", source: "system", last_seen_at: "2026-12-19T00:00:00Z" },
      { tenant_id: "acme.example", tenant_field: "customer_code", source: "splunk_es", last_seen_at: "2026-12-19T00:00:00Z" },
    ];
    const entities: SocEntity[] = [
      {
        entity_id: "ent_global",
        entity_type: "host",
        canonical_name: "shared-host.example",
        display_name: "shared-host.example",
        tenant_id: "global",
        aliases: [],
        attributes: {},
        source: "manual",
        confidence: 1,
        sighting_count: 1,
        risk_level: "low",
        first_seen_at: "2026-12-19T00:00:00Z",
        last_seen_at: "2026-12-19T00:00:00Z",
      },
      {
        entity_id: "ent_acme",
        entity_type: "host",
        canonical_name: "srv-acme-01.example",
        display_name: "srv-acme-01.example",
        tenant_id: "acme.example",
        aliases: [],
        attributes: {},
        source: "splunk_es",
        confidence: 0.9,
        sighting_count: 4,
        risk_level: "low",
        first_seen_at: "2026-12-19T00:00:00Z",
        last_seen_at: "2026-12-19T00:00:00Z",
      },
    ];

    const { rerender } = render(
      <TenantOverviewTab
        entries={[]}
        entities={entities}
        discoveredTenants={tenants}
        onViewTenantRules={vi.fn()}
        onViewTenantEntities={vi.fn()}
        onTeachTenantRule={vi.fn()}
      />,
    );
    expect(screen.queryByText("global")).toBeNull();
    expect(screen.getByText("acme.example")).toBeInTheDocument();

    rerender(
      <EntityMapTab
        entities={entities}
        selectedEntityId=""
        tenantFilter="__all__"
        onSelectEntity={vi.fn()}
        onTeachForEntity={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("entity-row-shared-host.example")).toBeNull();
    expect(await screen.findByTestId("entity-row-srv-acme-01.example")).toBeInTheDocument();
  });
});
