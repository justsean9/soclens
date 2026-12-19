import { useCallback, useEffect, useRef } from "react";
import { ipcListen, soclensApi } from "../../ipc/client";
import type {
  SwarmHypothesis,
  SwarmMission,
  SwarmSequencedEvent,
  SwarmTaskNode,
  WorkspaceSyncEvent,
} from "../../types";

const MISSION_SEQ_CURSORS = new Map<string, number>();

export function makeSwarmCursorKey(workspaceId: string, tenantId: string, missionId: string): string {
  return `${workspaceId}:${tenantId}:${missionId}`;
}

export function getSwarmCursor(workspaceId: string, tenantId: string, missionId: string): number {
  return MISSION_SEQ_CURSORS.get(makeSwarmCursorKey(workspaceId, tenantId, missionId)) ?? 0;
}

export function advanceSwarmCursor(
  workspaceId: string,
  tenantId: string,
  missionId: string,
  seqId: number | undefined | null,
): number {
  const key = makeSwarmCursorKey(workspaceId, tenantId, missionId);
  const prev = MISSION_SEQ_CURSORS.get(key) ?? 0;
  if (typeof seqId !== "number" || !Number.isFinite(seqId) || seqId <= prev) {
    return prev;
  }
  MISSION_SEQ_CURSORS.set(key, seqId);
  return seqId;
}

export function clearSwarmCursors(): void {
  MISSION_SEQ_CURSORS.clear();
}

export function upsertSwarmHypothesis(
  list: SwarmHypothesis[],
  incoming: SwarmHypothesis,
): SwarmHypothesis[] {
  const idx = list.findIndex((h) => h.id === incoming.id);
  if (idx < 0) return [...list, incoming];
  const next = list.slice();
  next[idx] = incoming;
  return next;
}

export function upsertSwarmTask(list: SwarmTaskNode[], incoming: SwarmTaskNode): SwarmTaskNode[] {
  const idx = list.findIndex((t) => t.id === incoming.id);
  if (idx < 0) return [...list, incoming];
  const next = list.slice();
  next[idx] = incoming;
  return next;
}

export interface UseSwarmLiveSyncParams {
  workspaceId: string;
  tenantId: string;
  activeMissionId: string;
  missions: SwarmMission[];
  onSequencedEvents: (events: SwarmSequencedEvent[]) => void;
  onRunningMissionsChange: (runningIds: string[]) => void;
  onMissionListDirty?: () => void;
}

export function useSwarmLiveSync({
  workspaceId,
  tenantId,
  activeMissionId,
  missions,
  onSequencedEvents,
  onRunningMissionsChange,
  onMissionListDirty,
}: UseSwarmLiveSyncParams) {
  const callbacksRef = useRef({
    onSequencedEvents,
    onRunningMissionsChange,
    onMissionListDirty,
  });
  callbacksRef.current = { onSequencedEvents, onRunningMissionsChange, onMissionListDirty };

  const activeMissionIdRef = useRef(activeMissionId);
  activeMissionIdRef.current = activeMissionId;

  const mountedRef = useRef(true);
  const inFlightReplayRef = useRef<Set<string>>(new Set());
  const replayedKeysRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    mountedRef.current = true;
    const inFlight = inFlightReplayRef.current;
    const replayed = replayedKeysRef.current;
    return () => {
      mountedRef.current = false;
      inFlight.clear();
      replayed.clear();
    };
  }, []);

  const replayMissionEvents = useCallback(
    async (missionId: string) => {
      if (!missionId || !workspaceId || !tenantId) return;
      const key = makeSwarmCursorKey(workspaceId, tenantId, missionId);
      if (inFlightReplayRef.current.has(key)) return;
      inFlightReplayRef.current.add(key);
      try {
        const afterSeqId = getSwarmCursor(workspaceId, tenantId, missionId);
        const batch = await soclensApi.getSwarmEventsSince(
          workspaceId,
          tenantId,
          missionId,
          afterSeqId,
          200,
        );
        if (!mountedRef.current || !Array.isArray(batch) || batch.length === 0) return;
        const sorted = [...batch].sort((a, b) => a.seq_id - b.seq_id);
        const currentCursor = getSwarmCursor(workspaceId, tenantId, missionId);
        const fresh = sorted.filter((e) => e.seq_id > currentCursor);
        if (fresh.length === 0) return;
        advanceSwarmCursor(workspaceId, tenantId, missionId, fresh[fresh.length - 1].seq_id);
        callbacksRef.current.onSequencedEvents(fresh);
      } catch {
        /* ignore transient replay errors; next sync event retries from unchanged cursor */
      } finally {
        inFlightReplayRef.current.delete(key);
      }
    },
    [workspaceId, tenantId],
  );

  // Rehydrate runningMissionIds, seed monotonic cursors, and replay running missions once per mount.
  useEffect(() => {
    const runningIds: string[] = [];
    for (const m of missions) {
      if (typeof m.last_seq_id === "number" && m.last_seq_id > 0) {
        advanceSwarmCursor(workspaceId, tenantId, m.id, m.last_seq_id);
      }
      if (m.status === "running") {
        runningIds.push(m.id);
        const key = makeSwarmCursorKey(workspaceId, tenantId, m.id);
        if (!replayedKeysRef.current.has(key)) {
          replayedKeysRef.current.add(key);
          void replayMissionEvents(m.id);
        }
      }
    }
    callbacksRef.current.onRunningMissionsChange(runningIds);
  }, [missions, workspaceId, tenantId, replayMissionEvents]);

  // Subscribe to workspace:sync_event for cross-view / shared PostgreSQL live updates.
  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;

    void ipcListen<WorkspaceSyncEvent>("workspace:sync_event", (evt) => {
      if (disposed || !evt) return;
      const isSwarmEvent =
        evt.scope_type === "swarm" ||
        (typeof evt.event_type === "string" && evt.event_type.startsWith("swarm_"));
      if (!isSwarmEvent) return;

      const targetMissionId = evt.scope_id || activeMissionIdRef.current;
      if (targetMissionId) {
        void replayMissionEvents(targetMissionId);
      }
      if (
        evt.event_type === "swarm_mission_created" ||
        evt.event_type === "swarm_mission_updated" ||
        evt.event_type === "swarm_mission_completed" ||
        evt.event_type === "swarm_mission_status_changed" ||
        evt.event_type === "swarm_updated"
      ) {
        callbacksRef.current.onMissionListDirty?.();
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        /* ignore in environments without event plugin */
      });

    return () => {
      disposed = true;
      unlisten?.();
      unlisten = null;
    };
  }, [replayMissionEvents]);

  const recordSeqId = useCallback(
    (missionId: string, seqId: number | undefined | null) =>
      advanceSwarmCursor(workspaceId, tenantId, missionId, seqId),
    [workspaceId, tenantId],
  );

  return { replayMissionEvents, recordSeqId };
}
