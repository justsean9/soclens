import { useCallback, useEffect, useRef } from "react";
import { getScrollPosition, setScrollPosition } from "../lib/workspaceUiState";

/**
 * Restores and records an element's vertical scrollTop in the in-session ephemeral store.
 */
export function usePersistentScroll<T extends HTMLElement = HTMLDivElement>(key: string) {
  const ref = useRef<T | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const savedTop = getScrollPosition(key);
    if (savedTop > 0 && typeof requestAnimationFrame === "function") {
      const raf = requestAnimationFrame(() => {
        if (ref.current) ref.current.scrollTop = savedTop;
      });
      return () => cancelAnimationFrame(raf);
    }
    if (savedTop > 0) {
      el.scrollTop = savedTop;
    }
    return undefined;
  }, [key]);

  const onScroll = useCallback(
    (e: React.UIEvent<T>) => {
      setScrollPosition(key, e.currentTarget.scrollTop);
    },
    [key],
  );

  return { ref, onScroll };
}
