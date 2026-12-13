import type {
  BootstrapState,
  ServiceNowHydrateOptionsResult,
} from "../types";
import type {
  SalesforceAddCommentRequest,
  SalesforceAssignCaseResult,
  SalesforceCase,
  SalesforceCaseDetail,
  SalesforceCaseFilter,
  SalesforceConnectionTestReport,
  SalesforceCreateCaseRequest,
  SalesforceCreatedRecord,
  SalesforceEscalateAndCloseInput,
  SalesforceEscalateAndCloseResult,
  SalesforceHydrationBundle,
  SalesforceInstanceInput,
  SalesforceInstanceSecretInput,
  SalesforceInstanceSummary,
  SalesforceUpdateCaseRequest,
  ServiceNowCreateInput,
  ServiceNowCreateRecordResult,
  ServiceNowRecordDetailResult,
  ServiceNowSearchResult,
  ServiceNowUpdateInput,
  ServiceNowUpdateRecordResult,
} from "../types/ticketing";
import { ipcInvoke, isLiveTauriRuntime } from "./client";

const hasTauri = isLiveTauriRuntime;

function assertDesktopRuntime(): void {
  if (!hasTauri()) {
    throw new Error("SOCLens desktop runtime is required.");
  }
}

export const ticketingApi = {
  // ── ServiceNow Standalone (6 commands) ────────────────────────────
  servicenowSearchRecords: async (args?: {
    table?: string;
    query?: string;
    limit?: number;
  }): Promise<ServiceNowSearchResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      const tbl = args?.table || "sn_customerservice_case";
      const q = (args?.query || "").trim().toLowerCase();
      const filtered = m.DEV_PREVIEW_SNOW_RECORDS.filter(
        (r) =>
          (!args?.table || r.table === tbl) &&
          (!q ||
            r.number.toLowerCase().includes(q) ||
            r.short_description.toLowerCase().includes(q)),
      );
      return { ok: true, table: tbl, records: filtered, message: "Preview records loaded." };
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowSearchResult>("servicenow_search_records", {
      table: args?.table ?? null,
      query: args?.query ?? null,
      limit: args?.limit ?? null,
    });
  },

  servicenowGetRecord: async (
    sysIdOrNumber: string,
    table?: string,
  ): Promise<ServiceNowRecordDetailResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      const hit =
        m.DEV_PREVIEW_SNOW_DETAILS[sysIdOrNumber] ??
        ({
          ok: true,
          table: table || "sn_customerservice_case",
          record:
            m.DEV_PREVIEW_SNOW_RECORDS.find(
              (r) => r.sys_id === sysIdOrNumber || r.number === sysIdOrNumber,
            ) ?? m.DEV_PREVIEW_SNOW_RECORDS[0],
          journal_entries: [],
          attachments: [],
          message: "Preview record detail.",
        } satisfies ServiceNowRecordDetailResult);
      return hit;
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowRecordDetailResult>("servicenow_get_record", {
      table: table ?? null,
      sysIdOrNumber,
    });
  },

  servicenowCreateRecord: async (
    input: ServiceNowCreateInput,
  ): Promise<ServiceNowCreateRecordResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        ok: true,
        table: input.table || "sn_customerservice_case",
        sys_id: "snow-preview-new",
        number: "CS0099001",
        request_number: "",
        url: "servicenow.example/nav_to.do?uri=sn_customerservice_case.do?sys_id=snow-preview-new",
        message: "Created ServiceNow record (dev preview).",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowCreateRecordResult>("servicenow_create_record", { input });
  },

  servicenowUpdateRecord: async (
    input: ServiceNowUpdateInput,
  ): Promise<ServiceNowUpdateRecordResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        ok: true,
        record: {
          sys_id: input.sys_id,
          number: "CS0041920",
          table: input.table || "sn_customerservice_case",
          state: input.state || "2",
          assigned_to: input.assigned_to || "analyst.demo",
          assignment_group: input.assignment_group || "SOC Tier 2",
          url: "servicenow.example/nav_to.do",
        },
        message: "Updated ServiceNow record (dev preview).",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowUpdateRecordResult>("servicenow_update_record", { input });
  },

  servicenowAssignToMe: async (
    sysId: string,
    table?: string,
  ): Promise<ServiceNowUpdateRecordResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        ok: true,
        record: {
          sys_id: sysId,
          number: "CS0041920",
          table: table || "sn_customerservice_case",
          state: "2",
          assigned_to: "analyst.demo",
          assignment_group: "SOC Tier 2",
          url: "servicenow.example/nav_to.do",
        },
        message: "Assigned to current analyst (dev preview).",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowUpdateRecordResult>("servicenow_assign_to_me", {
      table: table ?? null,
      sysId,
    });
  },

  servicenowRefreshHydrationCache: async (
    table?: string,
  ): Promise<ServiceNowHydrateOptionsResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        ok: true,
        table: table || "sn_customerservice_case",
        accounts: [],
        contacts: [],
        products: [],
        groups: [],
        assignees: [],
        cis: [],
        catalog_items: [],
        choices: {},
        warnings: [],
        message: "Refreshed ServiceNow hydration cache (dev preview).",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<ServiceNowHydrateOptionsResult>("servicenow_refresh_hydration_cache", {
      table: table ?? null,
    });
  },

  // ── Salesforce Service Cloud (11 commands) ────────────────────────
  listSalesforceInstances: async (): Promise<SalesforceInstanceSummary[]> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      return m.DEV_PREVIEW_SF_INSTANCES;
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceInstanceSummary[]>("list_salesforce_instances");
  },

  saveSalesforceInstances: async (args: {
    profile: string;
    instances: SalesforceInstanceInput[];
    instanceSecrets?: Record<string, SalesforceInstanceSecretInput>;
  }): Promise<BootstrapState> => {
    return ipcInvoke<BootstrapState>("save_salesforce_instances", {
      profile: args.profile,
      instances: args.instances,
      instanceSecrets: args.instanceSecrets ?? null,
    });
  },

  testSalesforceConnection: async (
    instanceId?: string,
  ): Promise<SalesforceConnectionTestReport> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        ok: true,
        results: [
          {
            instance_id: instanceId || "primary",
            name: "SOC Service Cloud (Preview)",
            api_url: "soc-preview.my.salesforce.example",
            ok: true,
            detail: "OAuth2 & REST API v61.0 healthy (dev preview).",
            error: null,
          },
        ],
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceConnectionTestReport>("test_salesforce_connection", {
      instanceId: instanceId ?? null,
    });
  },

  hydrateSalesforceReferenceData: async (
    instanceId?: string,
    limit?: number,
  ): Promise<SalesforceHydrationBundle> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      return m.DEV_PREVIEW_SF_HYDRATION;
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceHydrationBundle>("hydrate_salesforce_reference_data", {
      instanceId: instanceId ?? null,
      limit: limit ?? null,
    });
  },

  getSalesforceHydratedReferenceData: async (
    instanceId?: string,
  ): Promise<SalesforceHydrationBundle | null> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      return m.DEV_PREVIEW_SF_HYDRATION;
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceHydrationBundle | null>(
      "get_salesforce_hydrated_reference_data",
      { instanceId: instanceId ?? null },
    );
  },

  searchSalesforceCases: async (
    filter: SalesforceCaseFilter,
    instanceId?: string,
  ): Promise<SalesforceCase[]> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      const kw = (filter.keyword || "").trim().toLowerCase();
      return m.DEV_PREVIEW_SF_CASES.filter(
        (c) =>
          (!filter.status || c.status === filter.status) &&
          (!filter.priority || c.priority === filter.priority) &&
          (!kw ||
            c.subject.toLowerCase().includes(kw) ||
            c.case_number.toLowerCase().includes(kw)),
      );
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceCase[]>("search_salesforce_cases", {
      instanceId: instanceId ?? null,
      filter,
    });
  },

  getSalesforceCase: async (
    caseId: string,
    instanceId?: string,
  ): Promise<SalesforceCaseDetail> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const m = await import("./devPreviewTicketing");
      return (
        m.DEV_PREVIEW_SF_CASE_DETAILS[caseId] ?? {
          case: m.DEV_PREVIEW_SF_CASES[0],
          comments: [],
        }
      );
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceCaseDetail>("get_salesforce_case", {
      instanceId: instanceId ?? null,
      caseId,
    });
  },

  createSalesforceCase: async (args: {
    instanceId?: string;
    request: SalesforceCreateCaseRequest;
    confirmed: boolean;
  }): Promise<SalesforceCreatedRecord> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        id: "500000000000099AAA",
        success: true,
        web_url: "soc-preview.lightning.force.example/lightning/r/Case/500000000000099AAA/view",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceCreatedRecord>("create_salesforce_case", {
      instanceId: args.instanceId ?? null,
      request: args.request,
      confirmed: args.confirmed,
    });
  },

  updateSalesforceCase: async (args: {
    instanceId?: string;
    caseId: string;
    request: SalesforceUpdateCaseRequest;
    confirmed: boolean;
  }): Promise<void> => {
    if (import.meta.env.DEV && !hasTauri()) return;
    assertDesktopRuntime();
    return ipcInvoke<void>("update_salesforce_case", {
      instanceId: args.instanceId ?? null,
      caseId: args.caseId,
      request: args.request,
      confirmed: args.confirmed,
    });
  },

  assignSalesforceCase: async (args: {
    instanceId?: string;
    caseId: string;
    ownerId?: string;
    assignToMe: boolean;
    confirmed: boolean;
  }): Promise<SalesforceAssignCaseResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return {
        case_id: args.caseId,
        owner_id: args.ownerId || "005000000000001AAA",
        resolved_via_identity: args.assignToMe,
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceAssignCaseResult>("assign_salesforce_case", {
      instanceId: args.instanceId ?? null,
      caseId: args.caseId,
      ownerId: args.ownerId ?? null,
      assignToMe: args.assignToMe,
      confirmed: args.confirmed,
    });
  },

  addSalesforceCaseComment: async (args: {
    instanceId?: string;
    request: SalesforceAddCommentRequest;
    confirmed: boolean;
    publishedConfirmed: boolean;
  }): Promise<SalesforceCreatedRecord> => {
    if (import.meta.env.DEV && !hasTauri()) {
      return { id: "00a000000000099AAA", success: true, web_url: null };
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceCreatedRecord>("add_salesforce_case_comment", {
      instanceId: args.instanceId ?? null,
      request: args.request,
      confirmed: args.confirmed,
      publishedConfirmed: args.publishedConfirmed,
    });
  },

  escalateToSalesforceAndCloseSource: async (
    input: SalesforceEscalateAndCloseInput,
  ): Promise<SalesforceEscalateAndCloseResult> => {
    if (import.meta.env.DEV && !hasTauri()) {
      const noteBase = (input.ai_description || input.description || input.subject).trim();
      const closingNote = `${noteBase} Escalated via SF Case 500000000000099AAA`;
      return {
        ok: true,
        salesforce_ok: true,
        case_id: "500000000000099AAA",
        case_url: "soc-preview.lightning.force.example/lightning/r/Case/500000000000099AAA/view",
        instance_id: input.instance_id || "primary",
        closing_note: closingNote,
        source_closed: input.close_source,
        source_synced: input.close_source,
        source_message: input.close_source
          ? "Closed source alert (dev preview)."
          : "Source alert left open (close_source=false).",
        message: "Created Salesforce Case 500000000000099AAA (dev preview).",
      };
    }
    assertDesktopRuntime();
    return ipcInvoke<SalesforceEscalateAndCloseResult>(
      "escalate_to_salesforce_and_close_source",
      { input },
    );
  },
};
