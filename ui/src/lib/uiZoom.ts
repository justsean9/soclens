export const UI_ZOOM_STEPS = [0.75, 0.85, 0.9, 1.0, 1.1, 1.25, 1.4, 1.5] as const;

export interface TextScalePreset {
  id: string;
  label: string;
  shortLabel: string;
  scale: number;
}

export const TEXT_SCALE_PRESETS: readonly TextScalePreset[] = [
  { id: "compact", label: "Compact", shortLabel: "S", scale: 0.9 },
  { id: "default", label: "Default", shortLabel: "M", scale: 1.0 },
  { id: "comfortable", label: "Comfortable", shortLabel: "L", scale: 1.1 },
  { id: "large", label: "Large", shortLabel: "XL", scale: 1.2 },
  { id: "xl", label: "XL", shortLabel: "2XL", scale: 1.3 },
] as const;

export const DEFAULT_UI_ZOOM = 1.0;
export const DEFAULT_TEXT_SCALE = 1.0;

export function clampUiZoom(value: number | undefined | null): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return DEFAULT_UI_ZOOM;
  return Math.min(1.5, Math.max(0.75, Math.round(value * 100) / 100));
}

export function clampTextScale(value: number | undefined | null): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return DEFAULT_TEXT_SCALE;
  return Math.min(1.3, Math.max(0.9, Math.round(value * 100) / 100));
}

export function stepUiZoom(current: number, direction: 1 | -1): number {
  const clamped = clampUiZoom(current);
  if (direction > 0) {
    const next = UI_ZOOM_STEPS.find((s) => s > clamped + 0.001);
    return next ?? UI_ZOOM_STEPS[UI_ZOOM_STEPS.length - 1];
  }
  for (let i = UI_ZOOM_STEPS.length - 1; i >= 0; i--) {
    if (UI_ZOOM_STEPS[i] < clamped - 0.001) {
      return UI_ZOOM_STEPS[i];
    }
  }
  return UI_ZOOM_STEPS[0];
}

export function formatZoomPercent(zoom: number): string {
  return `${Math.round(clampUiZoom(zoom) * 100)}%`;
}

export function getEffectiveUiZoom(): number {
  if (typeof document === "undefined") return DEFAULT_UI_ZOOM;
  const raw = document.documentElement.style.getPropertyValue("--ui-zoom");
  const parsed = Number.parseFloat(raw);
  return Number.isFinite(parsed) && parsed > 0 ? clampUiZoom(parsed) : DEFAULT_UI_ZOOM;
}

export function applyUiZoomAndTextScale(uiZoom: number, textScale: number): void {
  if (typeof document === "undefined") return;
  const z = clampUiZoom(uiZoom);
  const t = clampTextScale(textScale);
  const root = document.documentElement;
  root.style.zoom = String(z);
  root.style.setProperty("--ui-zoom", String(z));
  root.style.setProperty("--text-scale", String(t));
  root.style.fontSize = `${16 * t}px`;
}
