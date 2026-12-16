import { useCallback, useEffect, useRef, useState } from "react";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import { Cloud, Plus, RefreshCw, Search, Ticket } from "lucide-react";
import { SalesforceCaseDialog } from "../../components/dispatch/SalesforceCaseDialog";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { ticketingApi } from "../../ipc/ticketingApi";
import { soclensApi } from "../../ipc/client";
import type {
  SalesforceCase,
  SalesforceCaseDetail,
  SalesforceInstanceSummary,
  ServiceNowIncidentRecord,
  ServiceNowRecordDetailResult,
} from "../../types/ticketing";
import { CaseDetailDrawer } from "./CaseDetailDrawer";

export interface CasesTicketsPanelProps {
  onStatus: (msg: string) => void;
}

export function CasesTicketsPanel({ onStatus }: CasesTicketsPanelProps) {
  const savedToolsRef = useRef(loadWorkspaceUiState().tools);
  const [provider, setProvider] = useState<"servicenow" | "salesforce">(() => savedToolsRef.current.casesProvider);
  const [searchQuery, setSearchQuery] = useState(() => getEphemeralUiState().casesSearch);
  const [loadingList, setLoadingList] = useState(false);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [hydrating, setHydrating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // ServiceNow state
  const [snowTable, setSnowTable] = useState(() => savedToolsRef.current.snowTable);
  const [snowRecords, setSnowRecords] = useState<ServiceNowIncidentRecord[]>([]);
  const [selectedSnowId, setSelectedSnowId] = useState<string | null>(() => savedToolsRef.current.selectedSnowId);
  const [snowDetail, setSnowDetail] = useState<ServiceNowRecordDetailResult | null>(null);

  // Salesforce state
  const [sfInstances, setSfInstances] = useState<SalesforceInstanceSummary[]>([]);
  const [sfInstanceId, setSfInstanceId] = useState<string>(() => savedToolsRef.current.sfInstanceId);
  const [sfCases, setSfCases] = useState<SalesforceCase[]>([]);
  const [selectedSfId, setSelectedSfId] = useState<string | null>(() => savedToolsRef.current.selectedSfId);
  const [sfDetail, setSfDetail] = useState<SalesforceCaseDetail | null>(null);
  const [sfCreateOpen, setSfCreateOpen] = useState(false);
  const [currentAnalystId, setCurrentAnalystId] = useState<string>("");
  const [currentAnalystName, setCurrentAnalystName] = useState<string>("");
  const casesMountedRef = useRef(false);

  useEffect(() => {
    if (!casesMountedRef.current) {
      casesMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("tools", {
      casesProvider: provider,
      snowTable,
      sfInstanceId,
      selectedSnowId,
      selectedSfId,
    });
  }, [provider, snowTable, sfInstanceId, selectedSnowId, selectedSfId]);

  const [debouncedSearch, setDebouncedSearch] = useState(searchQuery);
  const listSeqRef = useRef(0);
  const detailSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    updateEphemeralUiState({ casesSearch: searchQuery });
    const id = setTimeout(() => setDebouncedSearch(searchQuery), 250);
    return () => clearTimeout(id);
  }, [searchQuery]);

  const loadList = useCallback(async () => {
    const seq = ++listSeqRef.current;
    setLoadingList(true);
    setError(null);
    try {
      if (provider === "servicenow") {
        const res = await ticketingApi.servicenowSearchRecords({
          table: snowTable,
          query: debouncedSearch.trim() || undefined,
          limit: 30,
        });
        if (!mountedRef.current || seq !== listSeqRef.current) return;
        setSnowRecords(res.records ?? []);
        const records = res.records ?? [];
        if (records.length > 0 && (!snowDetail || !selectedSnowId || !records.some((r) => r.sys_id === selectedSnowId))) {
          void selectSnowRecord(records.find((r) => r.sys_id === selectedSnowId) ?? records[0]);
        }
      } else {
        const cases = await ticketingApi.searchSalesforceCases(
          { keyword: debouncedSearch.trim() || undefined, limit: 30 },
          sfInstanceId || undefined,
        );
        if (!mountedRef.current || seq !== listSeqRef.current) return;
        setSfCases(cases);
        if (cases.length > 0 && (!sfDetail || !selectedSfId || !cases.some((c) => c.id === selectedSfId))) {
          void selectSfCase(cases.find((c) => c.id === selectedSfId) ?? cases[0]);
        }
      }
    } catch (err) {
      if (!mountedRef.current || seq !== listSeqRef.current) return;
      setError(String(err));
    } finally {
      if (mountedRef.current && seq === listSeqRef.current) {
        setLoadingList(false);
      }
    }
  }, [provider, snowTable, debouncedSearch, sfInstanceId]);

  useEffect(() => {
    void soclensApi
      .getBootstrapState()
      .then((boot) => {
        if (!mountedRef.current) return;
        setCurrentAnalystId(boot?.identity?.analyst_id ?? "");
        setCurrentAnalystName(boot?.identity?.display_name ?? "");
      })
      .catch(() => {});
    void ticketingApi
      .listSalesforceInstances()
      .then((list) => {
        setSfInstances(list);
        const first = list.find((i) => i.enabled) ?? list[0];
        if (first && !sfInstanceId) setSfInstanceId(first.id);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  async function selectSnowRecord(rec: ServiceNowIncidentRecord) {
    const seq = ++detailSeqRef.current;
    setSelectedSnowId(rec.sys_id);
    setLoadingDetail(true);
    setError(null);
    try {
      const detail = await ticketingApi.servicenowGetRecord(rec.sys_id, snowTable);
      if (!mountedRef.current || seq !== detailSeqRef.current) return;
      setSnowDetail(detail);
    } catch (err) {
      if (!mountedRef.current || seq !== detailSeqRef.current) return;
      setError(String(err));
    } finally {
      if (mountedRef.current && seq === detailSeqRef.current) {
        setLoadingDetail(false);
      }
    }
  }

  async function selectSfCase(c: SalesforceCase) {
    const seq = ++detailSeqRef.current;
    setSelectedSfId(c.id);
    setLoadingDetail(true);
    setError(null);
    try {
      const detail = await ticketingApi.getSalesforceCase(c.id, sfInstanceId || undefined);
      if (!mountedRef.current || seq !== detailSeqRef.current) return;
      setSfDetail(detail);
    } catch (err) {
      if (!mountedRef.current || seq !== detailSeqRef.current) return;
      setError(String(err));
    } finally {
      if (mountedRef.current && seq === detailSeqRef.current) {
        setLoadingDetail(false);
      }
    }
  }

  async function handleRefreshHydration() {
    setHydrating(true);
    setError(null);
    try {
      if (provider === "servicenow") {
        const res = await ticketingApi.servicenowRefreshHydrationCache(snowTable);
        onStatus(res.message || "Refreshed ServiceNow hydration cache.");
      } else {
        const bundle = await ticketingApi.hydrateSalesforceReferenceData(
          sfInstanceId || undefined,
          100,
        );
        onStatus(
          `Hydrated Salesforce (${bundle.accounts.length} accounts, ${bundle.users.length} users).`,
        );
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setHydrating(false);
    }
  }

  async function reloadCurrentDetail() {
    await loadList();
    if (provider === "servicenow" && selectedSnowId) {
      const detail = await ticketingApi.servicenowGetRecord(selectedSnowId, snowTable);
      setSnowDetail(detail);
    } else if (provider === "salesforce" && selectedSfId) {
      const detail = await ticketingApi.getSalesforceCase(selectedSfId, sfInstanceId || undefined);
      setSfDetail(detail);
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-col gap-3" data-testid="cases-tickets-panel">
      <Card className="shrink-0 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Tabs
            value={provider}
            onValueChange={(v) => {
              setProvider(v as "servicenow" | "salesforce");
              setError(null);
            }}
          >
            <TabsList>
              <TabsTrigger value="servicenow" data-testid="cases-provider-snow" className="gap-1.5">
                <Ticket className="h-3.5 w-3.5" />
                ServiceNow
              </TabsTrigger>
              <TabsTrigger value="salesforce" data-testid="cases-provider-sf" className="gap-1.5">
                <Cloud className="h-3.5 w-3.5" />
                Salesforce Service Cloud
              </TabsTrigger>
            </TabsList>
          </Tabs>

          <div className="flex flex-wrap items-center gap-2">
            {provider === "servicenow" ? (
              <Select
                value={snowTable}
                onValueChange={(nextTable) => {
                  setSnowTable(nextTable);
                  setSelectedSnowId(null);
                  setSnowDetail(null);
                }}
              >
                <SelectTrigger className="w-64 text-xs" aria-label="ServiceNow Table">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="sn_customerservice_case">CSM Cases (sn_customerservice_case)</SelectItem>
                  <SelectItem value="sc_req_item">Catalog RITMs (sc_req_item)</SelectItem>
                  <SelectItem value="incident">ITSM Incidents (incident)</SelectItem>
                  <SelectItem value="sn_si_incident">SecOps SIR (sn_si_incident)</SelectItem>
                </SelectContent>
              </Select>
            ) : (
              <Select
                value={sfInstanceId || "primary"}
                onValueChange={(nextId) => {
                  setSfInstanceId(nextId);
                  setSelectedSfId(null);
                  setSfDetail(null);
                }}
              >
                <SelectTrigger className="w-48 text-xs" aria-label="Salesforce Instance">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {sfInstances.length === 0 ? (
                    <SelectItem value="primary">Primary Instance</SelectItem>
                  ) : (
                    sfInstances.map((i) => (
                      <SelectItem key={i.id} value={i.id}>
                        {i.name || i.id}
                      </SelectItem>
                    ))
                  )}
                </SelectContent>
              </Select>
            )}

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void loadList();
                }}
                placeholder="Search number or keyword..."
                className="h-8 w-56 pl-8 text-xs xl:w-72"
              />
            </div>

            <Button type="button" size="xs" variant="outline" onClick={() => void loadList()}>
              Search
            </Button>

            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={hydrating}
              onClick={() => void handleRefreshHydration()}
              data-testid="refresh-ticketing-hydration"
            >
              <RefreshCw className={`mr-1 h-3 w-3 ${hydrating ? "animate-spin" : ""}`} />
              <span>Sync Metadata</span>
            </Button>

            {provider === "salesforce" && (
              <Button
                type="button"
                size="xs"
                onClick={() => setSfCreateOpen(true)}
                data-testid="cases-new-sf-case"
              >
                <Plus className="mr-1 h-3 w-3" />
                <span>New SF Case</span>
              </Button>
            )}
          </div>
        </div>
      </Card>

      {error && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      )}

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-[minmax(340px,420px)_minmax(0,1fr)] xl:grid-cols-[minmax(380px,460px)_minmax(0,1fr)] 3xl:grid-cols-[minmax(420px,520px)_minmax(0,1fr)]">
        <Card className="flex min-h-[220px] flex-col divide-y divide-border/40 overflow-hidden lg:min-h-0">
          <div className="flex shrink-0 items-center justify-between bg-surface px-3 py-2 text-xs font-semibold text-bright">
            <span>
              {provider === "servicenow"
                ? `ServiceNow Records (${snowRecords.length})`
                : `Salesforce Cases (${sfCases.length})`}
            </span>
            {loadingList && <RefreshCw className="h-3.5 w-3.5 animate-spin text-dim" />}
          </div>
          <div className="min-h-0 flex-1 divide-y divide-border/30 overflow-y-auto">
            {provider === "servicenow" ? (
              snowRecords.length === 0 ? (
                <div className="p-4 text-xs text-muted-foreground">No ServiceNow records found.</div>
              ) : (
                snowRecords.map((rec) => (
                  <button
                    key={rec.sys_id}
                    type="button"
                    onClick={() => void selectSnowRecord(rec)}
                    className={`w-full px-3 py-2.5 text-left transition-colors hover:bg-accent/40 ${
                      selectedSnowId === rec.sys_id ? "bg-accent/60" : ""
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="cyan" className="font-mono text-[0.625rem]">
                        {rec.number}
                      </Badge>
                      <span className="text-[0.625rem] text-dim">{rec.state_label || rec.state}</span>
                    </div>
                    <div className="mt-1 line-clamp-2 text-xs font-medium text-bright">
                      {rec.short_description}
                    </div>
                    <div className="mt-0.5 text-[0.65625rem] text-muted-foreground">
                      {rec.company || rec.account || "No Account"} · {rec.assigned_to || "Unassigned"}
                    </div>
                  </button>
                ))
              )
            ) : sfCases.length === 0 ? (
              <div className="p-4 text-xs text-muted-foreground">No Salesforce cases found.</div>
            ) : (
              sfCases.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => void selectSfCase(c)}
                  className={`w-full px-3 py-2.5 text-left transition-colors hover:bg-accent/40 ${
                    selectedSfId === c.id ? "bg-accent/60" : ""
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="cyan" className="font-mono text-[0.625rem]">
                      #{c.case_number}
                    </Badge>
                    <span className="text-[0.625rem] text-dim">
                      {c.status} · {c.priority}
                    </span>
                  </div>
                  <div className="mt-1 line-clamp-2 text-xs font-medium text-bright">
                    {c.subject}
                  </div>
                  <div className="mt-0.5 text-[0.65625rem] text-muted-foreground">
                    {c.account_name || "No Account"} · {c.owner_name || "Unassigned"}
                  </div>
                </button>
              ))
            )}
          </div>
        </Card>

        <div className="flex min-h-0 flex-col overflow-y-auto">
          <CaseDetailDrawer
            provider={provider}
            snowTable={snowTable}
            snowDetail={snowDetail}
            sfInstanceId={sfInstanceId || undefined}
            sfDetail={sfDetail}
            loading={loadingDetail}
            currentAnalystId={currentAnalystId}
            currentAnalystName={currentAnalystName}
            onUpdated={reloadCurrentDetail}
            onStatus={onStatus}
          />
        </div>
      </div>

      <SalesforceCaseDialog
        open={sfCreateOpen}
        onOpenChange={setSfCreateOpen}
        onCreated={(msg) => {
          onStatus(msg);
          void loadList();
        }}
      />
    </div>
  );
}
