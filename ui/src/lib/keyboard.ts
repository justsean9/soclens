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

/**
 * Resolve a primary-view shortcut digit ("1".."6") from physical `e.code` first,
 * so macOS Option+digit dead-key/accented `e.key` values (¡, ™, £, ¢, ∞, §) still route.
 */
export function resolveViewShortcutDigit(
  e: Pick<KeyboardEvent, "key" | "code">,
): string | null {
  const fromCode = /^Digit([1-6])$/.exec(e.code ?? "")?.[1];
  if (fromCode) return fromCode;
  return /^[1-6]$/.test(e.key) ? e.key : null;
}
