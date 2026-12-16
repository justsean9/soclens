/**
 * Detect whether a keyboard event is part of an active IME composition session.
 * Covers standard `isComposing` as well as WebKit/Safari's keyCode 229 fallback.
 */
export function isImeComposing(e: {
  nativeEvent?: { isComposing?: boolean; keyCode?: number };
  isComposing?: boolean;
  keyCode?: number;
}): boolean {
  return Boolean(
    e.nativeEvent?.isComposing ||
      e.isComposing ||
      e.nativeEvent?.keyCode === 229 ||
      e.keyCode === 229,
  );
}

/**
 * Detect whether the current runtime platform is macOS / iOS (Apple).
 */
export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  const plat = navigator.platform || "";
  const ua = navigator.userAgent || "";
  return /Mac|iPhone|iPad|iPod/i.test(plat) || /Mac OS X|Macintosh/i.test(ua);
}

/**
 * Return the OS-appropriate submit shortcut glyph ("⌘↵" on macOS, "Ctrl+↵" elsewhere).
 */
export function formatSubmitShortcut(): "⌘↵" | "Ctrl+↵" {
  return isMacPlatform() ? "⌘↵" : "Ctrl+↵";
}
