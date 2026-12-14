import { useEffect, useMemo, useRef, useState } from "react";
import { soclensApi } from "../../ipc/client";
import { getEphemeralUiState, updateEphemeralUiState } from "../../lib/workspaceUiState";
import type {
  AlertQueueItem,
  OsintFeedCatalogResponse,
  OsintFeedHit,
  OsintLookupBundle,
} from "../../types";
import { OsintBulkDialog } from "./osint/OsintBulkDialog";
import { OsintCommandBar } from "./osint/OsintCommandBar";
import { OsintDefaultView } from "./osint/OsintDefaultView";
import { OsintFeedInspectorSheet } from "./osint/OsintFeedInspectorSheet";
import { OsintResultsView } from "./osint/OsintResultsView";

interface OsintLookupPanelProps {
  initialIndicator?: string;
  navigationRevision?: number;
  queueItems?: AlertQueueItem[];
  onOpenAlert?: (alertId: string) => void;
  onPivotToHunt?: (prompt: string) => void;
  onOpenOsintSettings?: () => void;
  onStatus: (msg: string) => void;
}

const MAX_HISTORY_ITEMS = 12;

export function OsintLookupPanel({
  initialIndicator,
  navigationRevision = 0,
  queueItems = [],
  onPivotToHunt,
  onOpenOsintSettings,
  onStatus,
}: OsintLookupPanelProps) {
  const [iocInput, setIocInput] = useState(
    () => initialIndicator?.trim() || getEphemeralUiState().osintInput,
  );
  const [iocBundle, setIocBundle] = useState<OsintLookupBundle | null>(
    () => getEphemeralUiState().osintBundle,
  );
  const [history, setHistory] = useState<OsintLookupBundle[]>(
    () => getEphemeralUiState().osintHistory ?? [],
  );
  const [catalog, setCatalog] = useState<OsintFeedCatalogResponse | null>(null);
  const [iocBusy, setIocBusy] = useState(false);
  const [inspectedHit, setInspectedHit] = useState<OsintFeedHit | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const lookupSeqRef = useRef(0);

  useEffect(() => {
    if (initialIndicator && initialIndicator.trim()) {
      setIocInput(initialIndicator.trim());
    }
  }, [initialIndicator, navigationRevision]);

  useEffect(() => {
    updateEphemeralUiState({
      osintInput: iocInput,
      osintBundle: iocBundle,
      osintHistory: history,
    });
  }, [iocInput, iocBundle, history]);

  useEffect(() => {
    let active = true;
    void soclensApi
      .getOsintFeedCatalog()
      .then((res) => {
        if (active && res && Array.isArray(res.feeds)) {
          setCatalog(res);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const activeFeedCount = useMemo(
    () => (catalog?.feeds ?? []).filter((f) => f.enabled && f.configured).length,
    [catalog],
  );

  function pushToHistory(bundle: OsintLookupBundle) {
    setHistory((prev) => {
      const filtered = prev.filter(
        (item) => item.indicator.toLowerCase() !== bundle.indicator.toLowerCase(),
      );
      return [bundle, ...filtered].slice(0, MAX_HISTORY_ITEMS);
    });
  }

  async function handleLookupIoc(indicatorOverride?: string) {
    const clean = (indicatorOverride ?? iocInput).trim();
    if (!clean) return;
    if (indicatorOverride) {
      setIocInput(clean);
    }
    const seq = ++lookupSeqRef.current;
    setIocBusy(true);
    try {
      const bundle = await soclensApi.lookupIocIntel(clean);
      if (seq !== lookupSeqRef.current) return;
      setIocBundle(bundle);
      pushToHistory(bundle);
      onStatus(`OSINT lookup completed for ${bundle.indicator} (${bundle.kind}).`);
    } catch (err) {
      if (seq !== lookupSeqRef.current) return;
      onStatus(`OSINT lookup failed: ${String(err)}`);
    } finally {
      if (seq === lookupSeqRef.current) {
        setIocBusy(false);
      }
    }
  }

  function handleSelectHistory(bundle: OsintLookupBundle) {
    setIocInput(bundle.indicator);
    setIocBundle(bundle);
  }

  return (
    <div
      className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden"
      data-testid="osint-lookup-panel"
    >
      <OsintCommandBar
        iocInput={iocInput}
        onChangeInput={setIocInput}
        onSubmit={(override) => void handleLookupIoc(override)}
        onOpenBulk={() => setBulkOpen(true)}
        busy={iocBusy}
        activeFeedCount={activeFeedCount}
        recentHistory={history}
        onSelectHistory={handleSelectHistory}
      />

      {iocBundle ? (
        <OsintResultsView
          bundle={iocBundle}
          onClear={() => setIocBundle(null)}
          onInspectHit={setInspectedHit}
          onPivotIndicator={(ind) => void handleLookupIoc(ind)}
          onPivotToHunt={onPivotToHunt}
          onOpenOsintSettings={onOpenOsintSettings}
          onStatus={onStatus}
        />
      ) : (
        <OsintDefaultView
          catalog={catalog}
          queueItems={queueItems}
          recentHistory={history}
          onEnrichIndicator={(ind) => void handleLookupIoc(ind)}
          onSelectHistory={handleSelectHistory}
          onOpenOsintSettings={onOpenOsintSettings}
        />
      )}

      <OsintFeedInspectorSheet
        hit={inspectedHit}
        onClose={() => setInspectedHit(null)}
        onPivotIndicator={(ind) => void handleLookupIoc(ind)}
        onStatus={onStatus}
      />

      <OsintBulkDialog
        open={bulkOpen}
        onOpenChange={setBulkOpen}
        onSelectBundle={(b) => {
          handleSelectHistory(b);
          pushToHistory(b);
        }}
        onStatus={onStatus}
      />
    </div>
  );
}
