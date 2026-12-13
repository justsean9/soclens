import { useCallback, useEffect, useRef } from "react";

/**
 * Schedules timeouts that are automatically cleared when the owning component unmounts.
 */
export function useSafeTimeout() {
  const timersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const id of timers) clearTimeout(id);
      timers.clear();
    };
  }, []);

  return useCallback((fn: () => void, delayMs: number) => {
    const id = setTimeout(() => {
      timersRef.current.delete(id);
      fn();
    }, delayMs);
    timersRef.current.add(id);
    return id;
  }, []);
}
