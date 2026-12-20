import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import { unlockToastStore } from "../components/redesign/toastStore";
import { formatIpcError, ipcListen, soclensApi } from "../ipc/client";
import type { AuthStatusPayload, BootstrapState } from "../types";

export interface UseIdleAutoLockOptions {
  enabled: boolean;
  idleMinutes: number;
  onLocked?: () => void;
}

export function useIdleAutoLock({
  enabled,
  idleMinutes,
  onLocked,
}: UseIdleAutoLockOptions) {
  const onLockedRef = useRef(onLocked);
  onLockedRef.current = onLocked;

  useEffect(() => {
    if (!enabled || idleMinutes <= 0) return;

    const timeoutMs = idleMinutes * 60_000;
    let timerId: number | null = null;

    const resetTimer = () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
      timerId = window.setTimeout(() => {
        void soclensApi
          .lockWorkspace()
          .then(() => onLockedRef.current?.())
          .catch(() => { /* ignore */ });
      }, timeoutMs);
    };

    resetTimer();
    window.addEventListener("pointerdown", resetTimer, { passive: true });
    window.addEventListener("keydown", resetTimer, { passive: true });

    return () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
      window.removeEventListener("pointerdown", resetTimer);
      window.removeEventListener("keydown", resetTimer);
    };
  }, [enabled, idleMinutes]);
}

export interface UseAppAuthLifecycleOptions {
  mountedRef: RefObject<boolean>;
  clearSensitiveState: () => void;
  loadUnlockedWorkspace: () => Promise<void>;
  applyBootstrap: (state: BootstrapState) => void;
  loadBootstrap: () => Promise<void>;
  loadPendingKnowledge: () => Promise<void>;
  refreshPersonas: () => Promise<void>;
  refreshActiveRuns: () => Promise<void>;
  setBootstrapError: (msg: string) => void;
  setStatusBanner: (msg: string) => void;
}

export function useAppAuthLifecycle({
  mountedRef,
  clearSensitiveState,
  loadUnlockedWorkspace,
  applyBootstrap,
  loadBootstrap,
  loadPendingKnowledge,
  refreshPersonas,
  refreshActiveRuns,
  setBootstrapError,
  setStatusBanner,
}: UseAppAuthLifecycleOptions) {
  const [authStatus, setAuthStatus] = useState<AuthStatusPayload | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [roleElevationTarget, setRoleElevationTarget] = useState<"tier2" | "admin" | null>(null);
  const authSeqRef = useRef(0);

  const refreshAuthAndBoot = useCallback(async () => {
    const seq = ++authSeqRef.current;
    try {
      setBootstrapError("");
      const status = await soclensApi.getAuthStatus();
      if (!mountedRef.current || seq !== authSeqRef.current) return;
      setAuthStatus(status);
      setAuthLoading(false);
      if (status.phase === "unlocked") {
        await loadUnlockedWorkspace();
      } else {
        clearSensitiveState();
      }
    } catch (err) {
      if (!mountedRef.current || seq !== authSeqRef.current) return;
      setAuthLoading(false);
      setBootstrapError(formatIpcError(err));
    }
  }, [clearSensitiveState, loadUnlockedWorkspace, mountedRef, setBootstrapError]);

  useEffect(() => {
    void refreshAuthAndBoot();
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlistenFn: (() => void) | null = null;
    void ipcListen<{ phase?: string }>("auth:state_changed", (payload) => {
      if (disposed) return;
      const seq = ++authSeqRef.current;
      if (payload && typeof payload.phase === "string" && payload.phase !== "unlocked") {
        clearSensitiveState();
        setAuthStatus((prev) =>
          prev
            ? { ...prev, phase: payload.phase as AuthStatusPayload["phase"] }
            : prev,
        );
      }
      void soclensApi
        .getAuthStatus()
        .then((next) => {
          if (disposed || !mountedRef.current || seq !== authSeqRef.current) return;
          setAuthStatus(next);
          if (next.phase === "unlocked") {
            void loadUnlockedWorkspace();
          } else {
            clearSensitiveState();
          }
        })
        .catch(() => { /* ignore */ });
    }).then((fn) => {
      if (disposed) fn();
      else unlistenFn = fn;
    });
    return () => {
      disposed = true;
      unlistenFn?.();
    };
  }, [clearSensitiveState, loadUnlockedWorkspace, mountedRef]);

  const handleAuthUnlocked = useCallback(
    (nextBootstrap: BootstrapState) => {
      const seq = ++authSeqRef.current;
      unlockToastStore();
      applyBootstrap(nextBootstrap);
      void soclensApi
        .getAuthStatus()
        .then((s) => {
          if (mountedRef.current && seq === authSeqRef.current) setAuthStatus(s);
        })
        .catch(() => { /* ignore */ });
      void refreshPersonas().catch(() => { /* ignore */ });
      void refreshActiveRuns().catch(() => { /* ignore */ });
      void loadPendingKnowledge();
    },
    [applyBootstrap, loadPendingKnowledge, mountedRef, refreshActiveRuns, refreshPersonas],
  );

  const handleLockWorkspace = useCallback(async () => {
    const seq = ++authSeqRef.current;
    try {
      await soclensApi.lockWorkspace();
      clearSensitiveState();
      const next = await soclensApi.getAuthStatus();
      if (mountedRef.current && seq === authSeqRef.current) setAuthStatus(next);
    } catch (err) {
      if (mountedRef.current && seq === authSeqRef.current) {
        setStatusBanner(`Failed to lock workspace: ${formatIpcError(err)}`);
      }
    }
  }, [clearSensitiveState, mountedRef, setStatusBanner]);

  const handleDropElevatedRole = useCallback(async () => {
    const seq = authSeqRef.current;
    try {
      await soclensApi.dropElevatedRole();
      const next = await soclensApi.getAuthStatus();
      if (!mountedRef.current || seq !== authSeqRef.current) return;
      setAuthStatus(next);
      await loadBootstrap();
      if (mountedRef.current && seq === authSeqRef.current) {
        setStatusBanner("Session role dropped back to Tier 1.");
      }
    } catch (err) {
      if (mountedRef.current && seq === authSeqRef.current) {
        setStatusBanner(`Failed to drop role: ${formatIpcError(err)}`);
      }
    }
  }, [loadBootstrap, mountedRef, setStatusBanner]);

  const handleIdleLocked = useCallback(() => {
    authSeqRef.current += 1;
    clearSensitiveState();
    setAuthStatus((prev) => (prev ? { ...prev, phase: "locked" } : prev));
  }, [clearSensitiveState]);

  useIdleAutoLock({
    enabled: authStatus?.phase === "unlocked",
    idleMinutes: authStatus?.idle_auto_lock_minutes ?? 0,
    onLocked: handleIdleLocked,
  });

  return {
    authStatus,
    setAuthStatus,
    authLoading,
    roleElevationTarget,
    setRoleElevationTarget,
    refreshAuthAndBoot,
    handleAuthUnlocked,
    handleLockWorkspace,
    handleDropElevatedRole,
  };
}
