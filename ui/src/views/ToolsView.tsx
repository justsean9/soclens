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
    <div
      className="flex h-full min-h-0 flex-col bg-background p-4"
      data-testid="tools-view"
    >
      <div className="mx-auto flex h-full min-h-0 w-full max-w-[1600px] flex-col">
        <Tabs
          value={tab}
          onValueChange={(v) => setTab(v as ToolsTabId)}
          className="flex min-h-0 flex-1 flex-col"
        >
          <div className="shrink-0 space-y-2.5 border-b border-border/50 pb-3">
            <div>
              <h2 className="text-sm font-bold text-bright">Analyst Tools</h2>
              <p className="text-xs text-muted-foreground">
                Transpile Sigma rules, run 16-feed passive OSINT enrichment, manage ServiceNow &amp;
                Salesforce cases, and inspect MITRE ATT&amp;CK coverage.
              </p>
            </div>
            <div className="flex items-center">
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
          </div>

          <TabsContent
            value="sigma"
            ref={scrollBind.ref}
            onScroll={scrollBind.onScroll}
            className="mt-3 min-h-0 flex-1 overflow-y-auto"
          >
            <SigmaStudioWorkbench onStatus={onStatus} />
          </TabsContent>

          <TabsContent
            value="osint"
            ref={scrollBind.ref}
            onScroll={scrollBind.onScroll}
            className="mt-3 min-h-0 flex-1 overflow-y-auto"
          >
            <OsintLookupPanel
              initialIndicator={initialIndicator}
              navigationRevision={navigationRevision}
              onStatus={onStatus}
            />
          </TabsContent>

          <TabsContent value="cases" className="mt-3 flex min-h-0 flex-1 flex-col">
            <CasesTicketsPanel onStatus={onStatus} />
          </TabsContent>

          <TabsContent
            value="attack"
            ref={scrollBind.ref}
            onScroll={scrollBind.onScroll}
            className="mt-3 min-h-0 flex-1 overflow-y-auto"
          >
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
