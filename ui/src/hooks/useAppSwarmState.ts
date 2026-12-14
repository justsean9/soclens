import { useCallback, useEffect, useState } from "react";
import { soclensApi } from "../ipc/client";
import type {
  BootstrapState,
  CallerRbacRoleInfo,
  SwarmKickoffContext,
  ViewId,
} from "../types";

export function parseSwarmSlashPrompt(rawPrompt: string): string | null {
  const trimmed = rawPrompt.trim();
  if (trimmed === "/swarm") return "";
  if (trimmed.startsWith("/swarm ") || trimmed.startsWith("/swarm\t") || trimmed.startsWith("/swarm\n")) {
    return trimmed.slice("/swarm".length).trim();
  }
  return null;
}

export function useAppSwarmState(
  bootstrap: BootstrapState | null,
  setActiveView: (v: ViewId) => void,
) {
  const [callerRbac, setCallerRbac] = useState<CallerRbacRoleInfo | undefined>(undefined);
  const [swarmKickoffContext, setSwarmKickoffContext] = useState<SwarmKickoffContext | null>(null);

  useEffect(() => {
    if (!bootstrap) return;
    let cancelled = false;
    void soclensApi
      .getCallerRbacRole()
      .then((info) => {
        if (!cancelled && info) setCallerRbac(info);
      })
      .catch(() => {
        /* fallback to bootstrap-derived role */
      });
    return () => {
      cancelled = true;
    };
  }, [bootstrap]);

  const handleEscalateToSwarm = useCallback(
    (ctx: SwarmKickoffContext) => {
      setSwarmKickoffContext(ctx);
      setActiveView("swarm");
    },
    [setActiveView],
  );

  return {
    callerRbac,
    setCallerRbac,
    swarmKickoffContext,
    setSwarmKickoffContext,
    handleEscalateToSwarm,
  };
}
