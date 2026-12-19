import { useCallback, useEffect, useRef, useState } from "react";
import { formatIpcError, soclensApi } from "../ipc/client";
import {
  computeDefaultQueueUiPrefs, DEFAULT_BUILT_IN_PROVIDERS, loadQueueUiPrefs,
  mergeQueueUiPrefs, persistQueueUiPrefs, resolveProviderDescriptor,
} from "../lib/alertProviders";
import type {
  AlertQueueItem, CloseoutActionResult, CustomProviderConfig, ProviderDescriptor, QueueUiPrefs,
} from "../types";

export interface ExecuteProviderActionArgs {
  alertId: string;
  actionId: string;
  status: string;
  disposition: string;
  comment: string;
  teachKnowledge?: boolean;
  extraParams?: Record<string, unknown>;
}

export interface BulkCloseoutArgs {
  alertIds: string[];
  status?: string;
  disposition?: string;
  comment?: string;
  useAiDrafts?: boolean;
}

export interface ImportAlertPayloadArgs {
  payload: string;
  formatHint?: string;
  providerId?: string;
  tenantId?: string;
  autoTriage?: boolean;
}

export interface UseQueueActionsOptions {
  initialQueuePrefs?: Partial<QueueUiPrefs> | null;
  onStatus?: (msg: string) => void;
  onRefreshBootstrap?: () => Promise<void> | void;
  onAlertMutated?: (alert: AlertQueueItem) => void;
}

export interface UseQueueActionsResult {
  providers: ProviderDescriptor[];
  providersLoading: boolean;
  refreshingEsWorkflow: boolean;
  refreshProviders: () => Promise<ProviderDescriptor[]>;
  refreshEsWorkflowMetadata: (instanceId?: string) => Promise<ProviderDescriptor[]>;
  resolveProvider: (source: string) => ProviderDescriptor;
  queueUiPrefs: QueueUiPrefs;
  updateQueueUiPrefs: (patch: Partial<QueueUiPrefs>) => void;
  resetQueueUiPrefs: () => void;
  triagingAlertIds: ReadonlySet<string>;
  runAiTriage: (alertId: string, force?: boolean) => Promise<AlertQueueItem | null>;
  refineCloseoutNote: (alertId: string, currentNote: string, style: string, disposition: string) => Promise<string>;
  executeProviderAction: (args: ExecuteProviderActionArgs) => Promise<CloseoutActionResult | null>;
  bulkCloseoutAlerts: (args: BulkCloseoutArgs) => Promise<CloseoutActionResult[]>;
  importAlertPayload: (args: ImportAlertPayloadArgs) => Promise<AlertQueueItem[]>;
  saveCustomProvider: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  deleteCustomProvider: (providerId: string) => Promise<boolean>;
  findSimilarAlerts: (alertId: string) => Promise<AlertQueueItem[]>;
  fetchAlertNotes: (alertId: string) => Promise<AlertQueueItem | null>;
  addAlertNote: (alertId: string, note: string) => Promise<CloseoutActionResult | null>;
}

export function useQueueActions(options: UseQueueActionsOptions = {}): UseQueueActionsResult {
  const { initialQueuePrefs, onStatus, onRefreshBootstrap, onAlertMutated } = options;
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;
  const onRefreshBootstrapRef = useRef(onRefreshBootstrap);
  onRefreshBootstrapRef.current = onRefreshBootstrap;
  const onAlertMutatedRef = useRef(onAlertMutated);
  onAlertMutatedRef.current = onAlertMutated;
  const [providers, setProviders] = useState<ProviderDescriptor[]>(DEFAULT_BUILT_IN_PROVIDERS);
  const [providersLoading, setProvidersLoading] = useState(false);
  const [refreshingEsWorkflow, setRefreshingEsWorkflow] = useState(false);
  const esWorkflowInFlightRef = useRef(false);
  const mountedRef = useRef(true);
  const [queueUiPrefs, setQueueUiPrefs] = useState<QueueUiPrefs>(() =>
    mergeQueueUiPrefs(loadQueueUiPrefs(), initialQueuePrefs),
  );
  const [triagingAlertIds, setTriagingAlertIds] = useState<Set<string>>(() => new Set());
  const inFlightTriageRef = useRef<Set<string>>(new Set());
  const prefsSyncTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hydratedInitialPrefsRef = useRef(false);

  useEffect(() => {
    if (!initialQueuePrefs || hydratedInitialPrefsRef.current) return;
    hydratedInitialPrefsRef.current = true;
    setQueueUiPrefs((prev) => {
      const merged = mergeQueueUiPrefs(prev, initialQueuePrefs);
      persistQueueUiPrefs(merged);
      return merged;
    });
  }, [initialQueuePrefs]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (prefsSyncTimerRef.current) clearTimeout(prefsSyncTimerRef.current);
    };
  }, []);

  const refreshProviders = useCallback(async (): Promise<ProviderDescriptor[]> => {
    setProvidersLoading(true);
    try {
      const list = await soclensApi.listAlertProviders();
      if (Array.isArray(list) && list.length > 0) {
        if (mountedRef.current) setProviders(list);
        return list;
      }
    } catch { /* fallback to built-in descriptors */ } finally {
      if (mountedRef.current) setProvidersLoading(false);
    }
    return DEFAULT_BUILT_IN_PROVIDERS;
  }, []);

  const refreshEsWorkflowMetadata = useCallback(
    async (instanceId?: string, silent = false): Promise<ProviderDescriptor[]> => {
      if (esWorkflowInFlightRef.current) return providers;
      esWorkflowInFlightRef.current = true;
      if (!silent && mountedRef.current) setRefreshingEsWorkflow(true);
      try {
        const list = await soclensApi.refreshEsWorkflowMetadata(instanceId);
        if (Array.isArray(list) && list.length > 0) {
          if (mountedRef.current) setProviders(list);
          if (!silent) onStatusRef.current?.("Refreshed Splunk ES workflow statuses & dispositions.");
          return list;
        }
      } catch (err) {
        if (!silent) onStatusRef.current?.(`ES workflow refresh failed: ${formatIpcError(err)}`);
      } finally {
        esWorkflowInFlightRef.current = false;
        if (!silent && mountedRef.current) setRefreshingEsWorkflow(false);
      }
      return providers;
    },
    [providers],
  );

  useEffect(() => { void refreshProviders(); }, [refreshProviders]);

  const hasConfiguredSplunkEs = providers.some((p) => p.id === "splunk_es" && p.configured);
  useEffect(() => {
    if (!hasConfiguredSplunkEs) return;
    const timer = setInterval(() => {
      void refreshEsWorkflowMetadata(undefined, true);
    }, 5 * 60_000);
    return () => clearInterval(timer);
  }, [hasConfiguredSplunkEs, refreshEsWorkflowMetadata]);

  const resolveProvider = useCallback(
    (source: string) => resolveProviderDescriptor(source, providers),
    [providers],
  );

  const schedulePrefsPersist = useCallback((next: QueueUiPrefs) => {
    persistQueueUiPrefs(next);
    if (prefsSyncTimerRef.current) clearTimeout(prefsSyncTimerRef.current);
    prefsSyncTimerRef.current = setTimeout(() => {
      void soclensApi.saveQueueUiPrefs(next).catch(() => {});
    }, 180);
  }, []);

  const updateQueueUiPrefs = useCallback((patch: Partial<QueueUiPrefs>) => {
    setQueueUiPrefs((prev) => {
      const next = mergeQueueUiPrefs(prev, patch);
      schedulePrefsPersist(next);
      return next;
    });
  }, [schedulePrefsPersist]);

  const resetQueueUiPrefs = useCallback(() => {
    const defaults = computeDefaultQueueUiPrefs();
    setQueueUiPrefs(defaults);
    schedulePrefsPersist(defaults);
  }, [schedulePrefsPersist]);

  const runAiTriage = useCallback(async (alertId: string, force = false): Promise<AlertQueueItem | null> => {
    if (!alertId || inFlightTriageRef.current.has(alertId)) return null;
    inFlightTriageRef.current.add(alertId);
    setTriagingAlertIds((prev) => {
      const next = new Set(prev);
      next.add(alertId);
      return next;
    });
    try {
      const updated = await soclensApi.runAlertAiTriage(alertId, force);
      if (updated && typeof updated === "object" && "id" in updated) {
        onAlertMutatedRef.current?.(updated);
        onStatusRef.current?.(`AI triage ready for ${updated.external_id || alertId}.`);
        return updated;
      }
      return null;
    } catch (err) {
      onStatusRef.current?.(`AI triage failed: ${String(err)}`);
      return null;
    } finally {
      inFlightTriageRef.current.delete(alertId);
      setTriagingAlertIds((prev) => {
        if (!prev.has(alertId)) return prev;
        const next = new Set(prev);
        next.delete(alertId);
        return next;
      });
    }
  }, []);

  const refineCloseoutNote = useCallback(
    async (alertId: string, currentNote: string, style: string, disposition: string): Promise<string> => {
      try {
        const refined = await soclensApi.refineCloseoutNote(alertId, currentNote, style, disposition);
        if (typeof refined === "string" && refined.trim().length > 0) return refined;
      } catch (err) {
        onStatus?.(`Note refinement failed: ${String(err)}`);
      }
      return currentNote;
    },
    [onStatus],
  );

  const executeProviderAction = useCallback(async (args: ExecuteProviderActionArgs): Promise<CloseoutActionResult | null> => {
    try {
      const result = await soclensApi.executeProviderAction(args);
      if (result && typeof result === "object" && "alert" in result && result.alert) {
        onAlertMutated?.(result.alert);
        await onRefreshBootstrap?.();
        onStatus?.(result.upstream_message || `Executed ${args.actionId} on ${result.alert.external_id || args.alertId}.`);
        return result;
      }
      await soclensApi.closeoutAlert(args.alertId, args.status, args.disposition, args.comment);
      await onRefreshBootstrap?.();
      return null;
    } catch (err) {
      onStatus?.(`Provider action failed: ${formatIpcError(err)}`);
      throw err;
    }
  }, [onAlertMutated, onRefreshBootstrap, onStatus]);

  const bulkCloseoutAlerts = useCallback(async (args: BulkCloseoutArgs): Promise<CloseoutActionResult[]> => {
    if (args.alertIds.length === 0) return [];
    try {
      const results = await soclensApi.bulkCloseoutAlerts(args);
      const list = Array.isArray(results) ? results : [];
      await onRefreshBootstrap?.();
      const failed = list.filter((r) => r?.alert?.status === "error" || r?.alert?.status === "not_found").length;
      const closed = list.length - failed;
      onStatus?.(
        failed > 0
          ? `Closed ${closed} alert(s); ${failed} failed.`
          : `Closed ${closed || args.alertIds.length} alert(s).`,
      );
      return list;
    } catch (err) {
      onStatus?.(`Bulk closeout failed: ${formatIpcError(err)}`);
      throw err;
    }
  }, [onRefreshBootstrap, onStatus]);

  const importAlertPayload = useCallback(async (args: ImportAlertPayloadArgs): Promise<AlertQueueItem[]> => {
    try {
      const imported = await soclensApi.importAlertPayload(args.payload, {
        formatHint: args.formatHint, providerId: args.providerId,
        tenantId: args.tenantId, autoTriage: args.autoTriage,
      });
      const list = Array.isArray(imported) ? imported : [];
      await onRefreshBootstrap?.();
      if (list.length > 0) {
        onAlertMutated?.(list[0]);
        onStatus?.(`Imported ${list.length} alert(s) into Queue.`);
      }
      return list;
    } catch (err) {
      onStatus?.(`Alert import failed: ${String(err)}`);
      throw err;
    }
  }, [onAlertMutated, onRefreshBootstrap, onStatus]);

  const saveCustomProvider = useCallback(async (config: CustomProviderConfig): Promise<ProviderDescriptor | null> => {
    try {
      const saved = await soclensApi.saveCustomProvider(config);
      await refreshProviders();
      onStatus?.(`Saved alert provider "${config.display_name}".`);
      return saved && typeof saved === "object" && "id" in saved ? saved : null;
    } catch (err) {
      onStatus?.(`Failed to save provider: ${String(err)}`);
      throw err;
    }
  }, [onStatus, refreshProviders]);

  const deleteCustomProvider = useCallback(async (providerId: string): Promise<boolean> => {
    try {
      await soclensApi.deleteCustomProvider(providerId);
      await refreshProviders();
      onStatus?.(`Removed custom provider "${providerId}".`);
      return true;
    } catch (err) {
      onStatus?.(`Failed to delete provider: ${String(err)}`);
      return false;
    }
  }, [onStatus, refreshProviders]);

  const findSimilarAlerts = useCallback(async (alertId: string): Promise<AlertQueueItem[]> => {
    try {
      const list = await soclensApi.findSimilarAlerts(alertId);
      return Array.isArray(list) ? list : [];
    } catch {
      return [];
    }
  }, []);

  const fetchAlertNotes = useCallback(async (alertId: string): Promise<AlertQueueItem | null> => {
    try {
      const updated = await soclensApi.fetchAlertNotes(alertId);
      if (updated && typeof updated === "object" && "id" in updated) {
        onAlertMutatedRef.current?.(updated);
        return updated;
      }
      return null;
    } catch {
      return null;
    }
  }, []);

  const addAlertNote = useCallback(async (alertId: string, note: string): Promise<CloseoutActionResult | null> => {
    const trimmed = note.trim();
    if (!trimmed) return null;
    try {
      const result = await soclensApi.addAlertNote(alertId, trimmed);
      if (result && typeof result === "object" && "alert" in result && result.alert) {
        onAlertMutatedRef.current?.(result.alert);
        await onRefreshBootstrapRef.current?.();
        onStatusRef.current?.(result.upstream_message || `Added note to ${result.alert.external_id || alertId}.`);
        return result;
      }
      return null;
    } catch (err) {
      onStatusRef.current?.(`Add note failed: ${formatIpcError(err)}`);
      throw err;
    }
  }, []);

  return {
    providers, providersLoading, refreshingEsWorkflow, refreshProviders,
    refreshEsWorkflowMetadata, resolveProvider,
    queueUiPrefs, updateQueueUiPrefs, resetQueueUiPrefs, triagingAlertIds,
    runAiTriage, refineCloseoutNote, executeProviderAction, bulkCloseoutAlerts,
    importAlertPayload, saveCustomProvider, deleteCustomProvider, findSimilarAlerts,
    fetchAlertNotes, addAlertNote,
  };
}
