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
