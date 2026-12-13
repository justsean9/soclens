import { useEffect, useRef, useState } from "react";
import { FileCode2, Grid3X3, Radar, Ticket } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { usePersistentScroll } from "../hooks/usePersistentScroll";
import type { ToolsTabId } from "../lib/navigation";
import { loadWorkspaceUiState, saveWorkspaceUiStatePatch } from "../lib/workspaceUiState";
import type { AlertQueueItem } from "../types";
import { CasesTicketsPanel } from "./tools/CasesTicketsPanel";
import { MitreAttackHeatmapPanel } from "./tools/MitreAttackHeatmapPanel";
import { OsintLookupPanel } from "./tools/OsintLookupPanel";
import { SigmaStudioWorkbench } from "./tools/SigmaStudioWorkbench";

export interface ToolsViewProps {
  initialTab?: ToolsTabId;
  initialIndicator?: string;
  navigationRevision?: number;
  queueItems?: AlertQueueItem[];
  onOpenAlert?: (alertId: string) => void;
  onPivotToHunt?: (prompt: string) => void;
  onStatus: (msg: string) => void;
}

export function ToolsView({
  initialTab,
  initialIndicator,
  navigationRevision = 0,
  queueItems = [],
  onOpenAlert,
  onPivotToHunt,
  onStatus,
}: ToolsViewProps) {
  const [tab, setTab] = useState<ToolsTabId>(() => initialTab ?? loadWorkspaceUiState().tools.activeTab);
  const mountedRef = useRef(false);
  const scrollBind = usePersistentScroll("tools-view");

  useEffect(() => {
    if (initialTab !== undefined) setTab(initialTab);
  }, [initialTab, navigationRevision]);

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("tools", { activeTab: tab });
  }, [tab]);

  return (
    <div ref={scrollBind.ref} onScroll={scrollBind.onScroll} className="h-full overflow-y-auto bg-background p-4" data-testid="tools-view">
      <div className="mx-auto max-w-[1600px]">
        <Tabs value={tab} onValueChange={(v) => setTab(v as ToolsTabId)}>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-border/50 pb-3">
            <div>
              <h2 className="text-sm font-bold text-bright">Analyst Tools</h2>
              <p className="text-xs text-muted-foreground">
                Transpile Sigma rules, run 16-feed passive OSINT enrichment, manage ServiceNow &amp;
                Salesforce cases, and inspect MITRE ATT&amp;CK coverage.
              </p>
            </div>
            <TabsList>
              <TabsTrigger value="sigma" data-testid="tools-tab-sigma" className="gap-1.5">
                <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                Sigma Studio
              </TabsTrigger>
              <TabsTrigger value="osint" data-testid="tools-tab-osint" className="gap-1.5">
                <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                IOC &amp; OSINT Lookup
              </TabsTrigger>
              <TabsTrigger value="cases" data-testid="tools-tab-cases" className="gap-1.5">
                <Ticket className="h-3.5 w-3.5" aria-hidden="true" />
                Cases &amp; Tickets
              </TabsTrigger>
              <TabsTrigger value="attack" data-testid="tools-tab-attack" className="gap-1.5">
                <Grid3X3 className="h-3.5 w-3.5" aria-hidden="true" />
                ATT&amp;CK Matrix
              </TabsTrigger>
            </TabsList>
          </div>

          <TabsContent value="sigma">
            <SigmaStudioWorkbench onStatus={onStatus} />
          </TabsContent>

          <TabsContent value="osint">
            <OsintLookupPanel
              initialIndicator={initialIndicator}
              navigationRevision={navigationRevision}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="cases">
            <CasesTicketsPanel onStatus={onStatus} />
          </TabsContent>

          <TabsContent value="attack">
            <MitreAttackHeatmapPanel
              queueItems={queueItems}
              onOpenAlert={onOpenAlert}
              onPivotToHunt={onPivotToHunt}
            />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
