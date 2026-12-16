import { useCallback, useEffect, useRef, useState } from "react";
import { soclensApi } from "../ipc/client";
import type { BootstrapState } from "../types";

interface UseKillSwitchDialogArgs {
  bootstrap: BootstrapState | null;
  onLoadBootstrap: () => Promise<void>;
  onRefreshActiveRuns: () => Promise<void>;
  onStatus: (msg: string) => void;
}

export function useKillSwitchDialog({
  bootstrap,
  onLoadBootstrap,
  onRefreshActiveRuns,
  onStatus,
}: UseKillSwitchDialogArgs) {
  const [targetEngaged, setTargetEngaged] = useState<boolean | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const isOpenRef = useRef(false);
  const isAdmin = bootstrap?.is_admin === true;

  isOpenRef.current = targetEngaged !== null && isAdmin;

  useEffect(() => {
    if (!isAdmin && targetEngaged !== null && !submittingRef.current) {
      setTargetEngaged(null);
    }
  }, [isAdmin, targetEngaged]);

  const requestKillSwitch = useCallback(
    (nextEngaged: boolean) => {
      if (!bootstrap || bootstrap.is_admin !== true || submittingRef.current) return;
      setTargetEngaged(nextEngaged);
    },
    [bootstrap],
  );

  const closeDialog = useCallback(() => {
    if (submittingRef.current) return;
    setTargetEngaged(null);
  }, []);

  const confirmKillSwitch = useCallback(async () => {
    if (
      !bootstrap ||
      bootstrap.is_admin !== true ||
      targetEngaged === null ||
      submittingRef.current
    ) {
      return;
    }
    const intended = targetEngaged;
    submittingRef.current = true;
    setSubmitting(true);
    try {
      await soclensApi.setKillSwitch(intended);
      await onLoadBootstrap();
      await onRefreshActiveRuns();
      onStatus(
        intended
          ? "Global AI Kill Switch ENGAGED."
          : "Global AI Kill Switch released.",
      );
    } catch (err) {
      onStatus(`Kill Switch toggle failed: ${String(err)}`);
    } finally {
      submittingRef.current = false;
      setSubmitting(false);
      setTargetEngaged(null);
    }
  }, [bootstrap, targetEngaged, onLoadBootstrap, onRefreshActiveRuns, onStatus]);

  return {
    targetEngaged: isAdmin ? targetEngaged : null,
    isOpenRef,
    submitting,
    requestKillSwitch,
    closeDialog,
    confirmKillSwitch,
  };
}
