import type {
  SalesforceCase,
  SalesforceCaseDetail,
  SalesforceHydrationBundle,
  SalesforceInstanceSummary,
  ServiceNowIncidentRecord,
  ServiceNowRecordDetailResult,
} from "../types/ticketing";

export const DEV_PREVIEW_SNOW_RECORDS: ServiceNowIncidentRecord[] = [
  {
    sys_id: "snow-case-001",
    number: "CS0041920",
    table: "sn_customerservice_case",
    short_description: "Contoso SOC: Suspicious encoded PowerShell on win-wks-042.contoso.example",
    description: "Escalated from Splunk ES notable. Analyst investigating LOLBin child process.",
    state: "10",
    state_label: "Open",
    priority: "2",
    impact: "2",
    urgency: "2",
    category: "Security",
    assignment_group: "SOC Tier 2",
    assigned_to: "analyst.demo",
    caller_id: "secops.bot",
    cmdb_ci: "win-wks-042.contoso.example",
    company: "Contoso Example Corp",
    close_code: "",
    close_notes: "",
    created_on: "2026-12-11T18:10:00Z",
    updated_on: "2026-12-11T19:05:00Z",
    url: "servicenow.example/nav_to.do?uri=sn_customerservice_case.do?sys_id=snow-case-001",
    account: "Contoso Example Corp",
    contact: "alice.sec@contoso.example",
  },
  {
    sys_id: "snow-inc-002",
    number: "INC0098412",
    table: "incident",
    short_description: "Fabrikam: Impossible travel MFA prompt burst",
    description: "Okta + Defender XDR correlated login from 198.51.100.44.",
    state: "2",
    state_label: "In Progress",
    priority: "1",
    impact: "1",
    urgency: "1",
    category: "Identity",
    assignment_group: "IR Containment",
    assigned_to: "",
    caller_id: "soclens",
    cmdb_ci: "idp-sso.fabrikam.example",
    company: "Fabrikam Example",
    close_code: "",
    close_notes: "",
    created_on: "2026-12-11T17:42:00Z",
    updated_on: "2026-12-11T18:50:00Z",
    url: "servicenow.example/nav_to.do?uri=incident.do?sys_id=snow-inc-002",
  },
];

export const DEV_PREVIEW_SNOW_DETAILS: Record<string, ServiceNowRecordDetailResult> = {
  "snow-case-001": {
    ok: true,
    table: "sn_customerservice_case",
    record: DEV_PREVIEW_SNOW_RECORDS[0],
    journal_entries: [
      {
        sys_id: "j-1",
        element: "work_notes",
        value: "Internal triage: verified parent process was winword.exe; isolating host.",
        created_by: "analyst.demo",
        created_on: "2026-12-11T18:30:00Z",
      },
      {
        sys_id: "j-2",
        element: "comments",
        value: "We are investigating an anomalous PowerShell execution on win-wks-042.",
        created_by: "analyst.demo",
        created_on: "2026-12-11T18:45:00Z",
      },
    ],
    attachments: [],
    message: "Loaded ServiceNow record (dev preview).",
  },
};

export const DEV_PREVIEW_SF_INSTANCES: SalesforceInstanceSummary[] = [
  {
    id: "primary",
    name: "SOC Service Cloud (Preview)",
    api_url: "soc-preview.my.salesforce.example",
    login_url: "login.salesforce.example",
    web_base_url: "soc-preview.lightning.force.example",
    api_version: "v61.0",
    auth_mode: "oauth2_client_credentials",
    client_id: "preview_client_id",
    username: "soc-integration@contoso.example",
    enabled: true,
    has_client_secret: true,
    has_password: false,
    has_refresh_token: false,
    has_access_token: false,
    secret_source: "preview",
  },
];

export const DEV_PREVIEW_SF_HYDRATION: SalesforceHydrationBundle = {
  instance_id: "primary",
  hydrated_at: "2026-12-11T19:00:00Z",
  users: [
    {
      id: "005000000000001AAA",
      name: "Alice Analyst",
      email: "alice@contoso.example",
      username: "alice@contoso.example",
      is_active: true,
    },
    {
      id: "005000000000002AAA",
      name: "Bob Responder",
      email: "bob@contoso.example",
      username: "bob@contoso.example",
      is_active: true,
    },
  ],
  queues: [
    {
      id: "00G000000000001AAA",
      name: "SOC Escalation Queue",
      developer_name: "SOC_Escalation_Queue",
      email: "soc-queue@contoso.example",
    },
  ],
  accounts: [
    {
      id: "001000000000001AAA",
      name: "Contoso Example Corp",
      account_type: "Enterprise",
      industry: "Technology",
      account_number: "ACC-1001",
      website: "contoso.example",
    },
    {
      id: "001000000000002AAA",
      name: "Fabrikam Example Ltd",
      account_type: "Managed SOC",
      industry: "Finance",
      account_number: "ACC-1002",
      website: "fabrikam.example",
    },
  ],
  contacts: [
    {
      id: "003000000000001AAA",
      name: "Jane CISO",
      email: "jane.ciso@contoso.example",
      account_id: "001000000000001AAA",
      title: "CISO",
    },
  ],
  picklists: {
    status: [
      { value: "New", label: "New", active: true, default_value: true },
      { value: "Working", label: "Working", active: true, default_value: false },
      { value: "Escalated", label: "Escalated", active: true, default_value: false },
      { value: "Closed", label: "Closed", active: true, default_value: false },
    ],
    priority: [
      { value: "Critical", label: "Critical", active: true, default_value: false },
      { value: "High", label: "High", active: true, default_value: false },
      { value: "Medium", label: "Medium", active: true, default_value: true },
      { value: "Low", label: "Low", active: true, default_value: false },
    ],
    origin: [
      { value: "SOCLens", label: "SOCLens", active: true, default_value: true },
      { value: "SIEM", label: "SIEM", active: true, default_value: false },
      { value: "EDR", label: "EDR", active: true, default_value: false },
    ],
    case_type: [
      { value: "Security Incident", label: "Security Incident", active: true, default_value: true },
      { value: "Threat Hunt", label: "Threat Hunt", active: true, default_value: false },
      { value: "False Positive Tuning", label: "False Positive Tuning", active: true, default_value: false },
    ],
    reason: [
      { value: "Suspicious Activity", label: "Suspicious Activity", active: true, default_value: true },
      { value: "Confirmed Compromise", label: "Confirmed Compromise", active: true, default_value: false },
      { value: "Benign Authorized", label: "Benign Authorized", active: true, default_value: false },
    ],
    record_types: [],
  },
  warnings: [],
};

export const DEV_PREVIEW_SF_CASES: SalesforceCase[] = [
  {
    id: "500000000000001AAA",
    case_number: "00001042",
    subject: "Contoso: Cobalt Strike Beacon IOC 192.0.2.55 Investigation",
    description: "Detected outbound TLS beacon to c2.malicious.example (192.0.2.55).",
    status: "Working",
    priority: "High",
    origin: "SOCLens",
    case_type: "Security Incident",
    reason: "Suspicious Activity",
    owner_id: "005000000000001AAA",
    owner_name: "Alice Analyst",
    account_id: "001000000000001AAA",
    account_name: "Contoso Example Corp",
    contact_id: "003000000000001AAA",
    contact_name: "Jane CISO",
    created_date: "2026-12-11T16:20:00Z",
    last_modified_date: "2026-12-11T18:55:00Z",
    is_closed: false,
    web_url: "soc-preview.lightning.force.example/lightning/r/Case/500000000000001AAA/view",
  },
];

export const DEV_PREVIEW_SF_CASE_DETAILS: Record<string, SalesforceCaseDetail> = {
  "500000000000001AAA": {
    case: DEV_PREVIEW_SF_CASES[0],
    comments: [
      {
        id: "00a000000000001AAA",
        parent_id: "500000000000001AAA",
        comment_body: "Internal triage note: correlated 192.0.2.55 across Splunk DNS logs.",
        is_published: false,
        created_by_id: "005000000000001AAA",
        created_by_name: "Alice Analyst",
        created_date: "2026-12-11T17:10:00Z",
      },
    ],
  },
};
