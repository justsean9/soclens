import { useEffect, useRef, type MutableRefObject } from "react";
import { VIEW_SHORTCUT_KEYS } from "../lib/navigation";
import { DEFAULT_UI_ZOOM, stepUiZoom } from "../lib/uiZoom";
import type { ViewId } from "../types";

interface UseAppKeyboardShortcutsOpts {
  isAdminRef: MutableRefObject<boolean>;
  uiZoomRef: MutableRefObject<number>;
  killSwitchOpenRef?: MutableRefObject<boolean>;
  onSelectView: (v: ViewId) => void;
  onToggleCommandPalette: () => void;
  onToggleShortcuts: () => void;
  onCloseModals: () => void;
  onChangeUiZoom: (zoom: number) => void;
  onResetUiZoom: () => void;
}

export function useAppKeyboardShortcuts(opts: UseAppKeyboardShortcutsOpts) {
  const optsRef = useRef(opts);
  optsRef.current = opts;

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const cur = optsRef.current;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        if (cur.killSwitchOpenRef?.current) return;
        e.preventDefault();
        cur.onToggleCommandPalette();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && !e.altKey) {
        if (e.key === "=" || e.key === "+") {
          e.preventDefault();
          cur.onChangeUiZoom(stepUiZoom(cur.uiZoomRef.current, 1));
          return;
        }
        if (e.key === "-" || e.key === "_") {
          e.preventDefault();
          cur.onChangeUiZoom(stepUiZoom(cur.uiZoomRef.current, -1));
          return;
        }
        if (e.key === "0") {
          e.preventDefault();
          cur.onResetUiZoom();
          return;
        }
      }
      if (e.key === "Escape") {
        cur.onCloseModals();
        return;
      }
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (!inInput && e.key === "?") {
        e.preventDefault();
        cur.onToggleShortcuts();
        return;
      }
      if (e.altKey && VIEW_SHORTCUT_KEYS[e.key]) {
        e.preventDefault();
        const nextView = VIEW_SHORTCUT_KEYS[e.key];
        if (nextView === "admin" && !cur.isAdminRef.current) {
          cur.onSelectView("settings");
          return;
        }
        cur.onSelectView(nextView);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
}

export { DEFAULT_UI_ZOOM };
