import { useCallback, useEffect, useState } from "react";
import { ipcListen, soclensApi } from "../ipc/client";
import type {
  ProviderFieldMapping,
  UpsertProviderFieldMappingInput,
  WorkspaceSyncEvent,
} from "../types";

type Listener = (rows: ProviderFieldMapping[]) => void;

let cachedMappings: ProviderFieldMapping[] = [];
let loadedOnce = false;
let inflightLoad: Promise<ProviderFieldMapping[]> | null = null;
const listeners = new Set<Listener>();
let syncListenerInstalled = false;
let syncUnlisten: (() => void) | null = null;
let syncListenerToken = 0;

function notifyAll(next: ProviderFieldMapping[]) {
  cachedMappings = next;
  for (const fn of listeners) {
    fn(next);
  }
}

export function resetProviderFieldMappingsStore() {
  cachedMappings = [];
  loadedOnce = false;
  inflightLoad = null;
  syncListenerToken += 1;
  syncListenerInstalled = false;
  if (syncUnlisten) {
    syncUnlisten();
    syncUnlisten = null;
  }
  listeners.clear();
}

export async function refreshProviderFieldMappings(): Promise<ProviderFieldMapping[]> {
  if (inflightLoad) return inflightLoad;
  inflightLoad = soclensApi
    .listProviderFieldMappings()
    .then((rows) => {
      loadedOnce = true;
      const safe = Array.isArray(rows) ? rows : [];
      notifyAll(safe);
      return safe;
    })
    .catch(() => {
      // Gracefully fall back to cached/empty list when mocked or offline
      loadedOnce = true;
      return cachedMappings;
    })
    .finally(() => {
      inflightLoad = null;
    });
  return inflightLoad;
}

function ensureSyncSubscription() {
  if (syncListenerInstalled) return;
  syncListenerInstalled = true;
  const token = ++syncListenerToken;
  void ipcListen<WorkspaceSyncEvent>("workspace:sync_event", (evt) => {
    if (evt?.event_type === "field_mappings_updated") {
      void refreshProviderFieldMappings();
    }
  })
    .then((unlisten) => {
      if (token !== syncListenerToken || listeners.size === 0) {
        unlisten();
        if (token === syncListenerToken) {
          syncListenerInstalled = false;
        }
        return;
      }
      syncUnlisten = unlisten;
    })
    .catch(() => {
      if (token === syncListenerToken) {
        syncListenerInstalled = false;
      }
    });
}

export function useProviderFieldMappings(providerId?: string) {
  const [allMappings, setAllMappings] = useState<ProviderFieldMapping[]>(cachedMappings);
  const [loading, setLoading] = useState(!loadedOnce);

  useEffect(() => {
    listeners.add(setAllMappings);
    ensureSyncSubscription();
    if (!loadedOnce) {
      setLoading(true);
      void refreshProviderFieldMappings().finally(() => setLoading(false));
    } else {
      setAllMappings(cachedMappings);
      setLoading(false);
    }
    return () => {
      listeners.delete(setAllMappings);
      if (listeners.size === 0) {
        syncListenerToken += 1;
        syncListenerInstalled = false;
        if (syncUnlisten) {
          syncUnlisten();
          syncUnlisten = null;
        }
      }
    };
  }, []);

  const upsertMapping = useCallback(async (input: UpsertProviderFieldMappingInput) => {
    const saved = await soclensApi.upsertProviderFieldMapping(input);
    const next = [
      ...cachedMappings.filter(
        (m) =>
          m.id !== saved.id &&
          !(
            m.provider_id === saved.provider_id &&
            m.field_path.toLowerCase() === saved.field_path.toLowerCase()
          ),
      ),
      saved,
    ].sort((a, b) => a.provider_id.localeCompare(b.provider_id) || a.field_path.localeCompare(b.field_path));
    notifyAll(next);
    return saved;
  }, []);

  const deleteMapping = useCallback(async (id: string) => {
    const ok = await soclensApi.deleteProviderFieldMapping(id);
    if (ok) {
      notifyAll(cachedMappings.filter((m) => m.id !== id));
    }
    return ok;
  }, []);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      return await refreshProviderFieldMappings();
    } finally {
      setLoading(false);
    }
  }, []);

  const normalizedPid = providerId?.trim().toLowerCase();
  const mappings = normalizedPid
    ? allMappings.filter((m) => m.provider_id === normalizedPid || m.provider_id === "*")
    : allMappings;

  return {
    mappings,
    allMappings,
    loading,
    upsertMapping,
    deleteMapping,
    reload,
  };
}
