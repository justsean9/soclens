import { useEffect, useLayoutEffect, useRef, type RefObject } from "react";
import { ipcListen } from "../ipc/client";
import { isImeComposing, resolveViewShortcutDigit } from "../lib/keyboard";
import { VIEW_SHORTCUT_KEYS } from "../lib/navigation";
import { DEFAULT_UI_ZOOM, stepUiZoom } from "../lib/uiZoom";
import type { ViewId } from "../types";

interface UseAppKeyboardShortcutsOpts {
  isAdminRef: RefObject<boolean>;
  uiZoomRef: RefObject<number>;
  killSwitchOpenRef?: RefObject<boolean>;
  onSelectView: (v: ViewId) => void;
  onToggleCommandPalette: () => void;
  onToggleShortcuts: () => void;
  onCloseModals: () => void;
  onChangeUiZoom: (zoom: number) => void;
  onResetUiZoom: () => void;
  onLockWorkspace?: () => void;
}

export function useAppKeyboardShortcuts(opts: UseAppKeyboardShortcutsOpts) {
  const optsRef = useRef(opts);
  useLayoutEffect(() => {
    optsRef.current = opts;
  });

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (isImeComposing(e)) return;
      const cur = optsRef.current;
      if (
        (e.metaKey || e.ctrlKey) &&
        !e.altKey &&
        !e.shiftKey &&
        e.key === ","
      ) {
        if (cur.killSwitchOpenRef?.current) return;
        e.preventDefault();
        cur.onSelectView("settings");
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && !e.altKey && e.key.toLowerCase() === "l") {
        if (cur.onLockWorkspace) {
          e.preventDefault();
          cur.onLockWorkspace();
          return;
        }
      }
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
      if (!inInput && e.altKey && !e.ctrlKey && !e.metaKey) {
        const digit = resolveViewShortcutDigit(e);
        if (digit && VIEW_SHORTCUT_KEYS[digit]) {
          e.preventDefault();
          cur.onSelectView(VIEW_SHORTCUT_KEYS[digit]);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void ipcListen<unknown>("app:open-settings", () => {
      if (disposed || optsRef.current.killSwitchOpenRef?.current) return;
      optsRef.current.onSelectView("settings");
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        // Ignore listener setup errors outside the Tauri runtime.
      });
    return () => {
      disposed = true;
      unlisten?.();
      unlisten = null;
    };
  }, []);
}

export { DEFAULT_UI_ZOOM };
