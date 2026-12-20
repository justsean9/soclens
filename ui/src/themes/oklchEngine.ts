import { contrastRatio, parseColor, type Rgba } from "./contrast";

export type ThemeMode = "dark" | "light";
export type ThemeCategory = "cyberpunk" | "ide" | "light" | "stylized";

export interface CustomThemeSeed {
  mode: ThemeMode;
  base: string;
  accent: string;
  contrast: number; // 0..100
}

export interface ThemePresetSeed {
  id: string;
  name: string;
  category: ThemeCategory;
  mode: ThemeMode;
  description: string;
  base: string;
  accent: string;
  secondary?: string;
  contrast: number;
  overrides?: Partial<Record<string, string>>;
}

export interface Oklch {
  l: number; // 0..1
  c: number; // 0..~0.4
  h: number; // 0..360
}

export const DEFAULT_CUSTOM_SEED: CustomThemeSeed = {
  mode: "dark",
  base: "#0e0e12",
  accent: "#c084fc",
  contrast: 65,
};

const STRICT_HEX6_RE = /^#[0-9a-fA-F]{6}$/;

export function isStrictHex6(value: string): boolean {
  return STRICT_HEX6_RE.test(value.trim());
}

function srgbToLinear(v: number): number {
  const c = v / 255;
  return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

function linearToSrgb(v: number): number {
  const clamped = Math.max(0, Math.min(1, v));
  const s = clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * Math.pow(clamped, 1 / 2.4) - 0.055;
  return Math.round(Math.max(0, Math.min(255, s * 255)));
}

export function hexToOklch(hex: string): Oklch {
  const rgba = parseColor(hex) ?? [21, 20, 27, 1];
  const r = srgbToLinear(rgba[0]);
  const g = srgbToLinear(rgba[1]);
  const b = srgbToLinear(rgba[2]);

  const l_ = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m_ = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s_ = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);

  const l = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_;
  const a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_;
  const bOk = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_;

  const c = Math.hypot(a, bOk);
  let h = (Math.atan2(bOk, a) * 180) / Math.PI;
  if (h < 0) h += 360;
  return { l: clamp(l, 0, 1), c, h: Number.isFinite(h) ? h : 0 };
}

function oklchToLinearRgb(l: number, c: number, h: number): [number, number, number] {
  const rad = (h * Math.PI) / 180;
  const a = c * Math.cos(rad);
  const b = c * Math.sin(rad);

  const l_ = l + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = l - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = l - 0.0894841775 * a - 1.2914855480 * b;

  const l3 = l_ * l_ * l_;
  const m3 = m_ * m_ * m_;
  const s3 = s_ * s_ * s_;

  return [
    4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3,
    -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3,
    -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3,
  ];
}

function inGamut(rgb: [number, number, number]): boolean {
  return rgb[0] >= -1e-4 && rgb[0] <= 1.0001 && rgb[1] >= -1e-4 && rgb[1] <= 1.0001 && rgb[2] >= -1e-4 && rgb[2] <= 1.0001;
}

export function oklchToHex(l: number, c: number, h: number): string {
  const lc = clamp(l, 0, 1);
  let cc = Math.max(0, c);
  let rgb = oklchToLinearRgb(lc, cc, h);
  if (!inGamut(rgb)) {
    let lo = 0;
    let hi = cc;
    for (let i = 0; i < 14; i++) {
      const mid = (lo + hi) / 2;
      if (inGamut(oklchToLinearRgb(lc, mid, h))) {
        lo = mid;
      } else {
        hi = mid;
      }
    }
    cc = lo;
    rgb = oklchToLinearRgb(lc, cc, h);
  }
  const toHex = (n: number) => linearToSrgb(n).toString(16).padStart(2, "0");
  return `#${toHex(rgb[0])}${toHex(rgb[1])}${toHex(rgb[2])}`;
}

function hexToRgbaString(hex: string, alpha: number): string {
  const rgba = parseColor(hex) ?? [128, 128, 128, 1];
  return `rgba(${rgba[0]}, ${rgba[1]}, ${rgba[2]}, ${alpha})`;
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function ensureContrast(
  fg: Oklch,
  bgHex: string,
  minRatio: number,
  direction: "lighter" | "darker",
): string {
  const bgRgba: Rgba = parseColor(bgHex) ?? [15, 20, 30, 1];
  let l = clamp(fg.l, 0, 1);
  let c = fg.c;
  for (let i = 0; i < 42; i++) {
    const candidate = oklchToHex(l, c, fg.h);
    const fgRgba = parseColor(candidate);
    if (fgRgba && contrastRatio(fgRgba, bgRgba) >= minRatio) {
      return candidate;
    }
    l = direction === "lighter" ? Math.min(1, l + 0.025) : Math.max(0, l - 0.025);
    if ((direction === "lighter" && l > 0.92) || (direction === "darker" && l < 0.14)) {
      c *= 0.85;
    }
  }
  return direction === "lighter" ? "#ffffff" : "#000000";
}

function bestButtonFg(btnBgHex: string): string {
  const bg = parseColor(btnBgHex) ?? [31, 111, 235, 1];
  const whiteRatio = contrastRatio([255, 255, 255, 1], bg);
  const blackRatio = contrastRatio([10, 12, 18, 1], bg);
  return whiteRatio >= blackRatio ? "#ffffff" : "#0a0c12";
}

/**
 * Derive a complete, WCAG AA contrast-verified SOCLens token map from a compact OKLCH seed.
 */
export function deriveTokensFromSeed(seed: {
  mode: ThemeMode;
  base: string;
  accent: string;
  secondary?: string;
  contrast: number;
  overrides?: Partial<Record<string, string>>;
}): Record<string, string> {
  const isDark = seed.mode === "dark";
  const safeContrast = Number.isFinite(seed.contrast) ? seed.contrast : 50;
  const k = clamp(safeContrast, 0, 100) / 100; // 0..1
  const rawBase = hexToOklch(seed.base);
  const rawAccent = hexToOklch(seed.accent);
  const rawSecondary = seed.secondary
    ? hexToOklch(seed.secondary)
    : { l: rawAccent.l, c: Math.min(rawAccent.c, 0.16), h: (rawAccent.h + 150) % 360 };

  const baseChroma = Math.min(rawBase.c, isDark ? 0.065 : 0.028);
  const baseL = isDark
    ? clamp(rawBase.l, 0.05, 0.24) - (k > 0.85 ? (k - 0.85) * 0.45 : 0)
    : clamp(rawBase.l, 0.91, 0.99);
  const hBase = rawBase.h;
  const hAcc = rawAccent.h;
  const step = isDark ? 0.024 + k * 0.012 : 0.018 + k * 0.012;

  const bgShell = oklchToHex(
    clamp(isDark ? baseL - step * 1.15 : baseL - step * 2.2, 0.02, 0.96),
    baseChroma * 0.9,
    hBase,
  );
  const bgDeep = bgShell;
  const bgHeader = bgShell;
  const bgBar = bgShell;
  const bgInput = oklchToHex(
    clamp(isDark ? baseL - step * 0.55 : Math.min(1, baseL + step * 0.6), 0.03, 1),
    baseChroma * 0.95,
    hBase,
  );
  const bgCanvas = oklchToHex(clamp(isDark ? baseL + step * 0.5 : Math.min(1, baseL + step * 0.8), 0.05, 1), baseChroma, hBase);
  const bgSurface = oklchToHex(clamp(isDark ? baseL + step * 1.6 : Math.min(0.995, baseL + step * 0.4), 0.06, 0.995), baseChroma * 0.95, hBase);
  const bgPanel = oklchToHex(clamp(isDark ? baseL + step * 2.2 : Math.min(1, baseL + step * 0.9), 0.08, 1), baseChroma * 0.95, hBase);
  const bgHover = oklchToHex(clamp(isDark ? baseL + step * 3.1 : baseL - step * 1.6, 0.1, 0.95), baseChroma * 1.1, hBase);
  const bgBtn = oklchToHex(clamp(isDark ? baseL + step * 2.8 : baseL - step * 1.2, 0.1, 0.96), baseChroma * 1.05, hBase);
  const bgActive = oklchToHex(
    clamp(isDark ? baseL + step * 3.2 : baseL - step * 2.8, 0.14, 0.92),
    Math.min(0.085, Math.max(baseChroma * 1.4, rawAccent.c * 0.38)),
    hAcc,
  );

  const dir = isDark ? "lighter" : "darker";
  const textTarget = k >= 0.9 ? 7.2 : 5.2 + k * 2.0;
  const mutedTarget = k >= 0.9 ? 5.6 : 4.7 + k * 0.8;
  const dimTarget = k >= 0.9 ? 4.8 : 4.55 + k * 0.35;
  const contrastBg = isDark ? bgPanel : bgDeep;

  const textBright = isDark ? "#ffffff" : "#0b101b";
  const text = ensureContrast({ l: isDark ? 0.93 : 0.22, c: baseChroma * 0.45, h: hBase }, contrastBg, textTarget, dir);
  const textMuted = ensureContrast({ l: isDark ? 0.77 : 0.36, c: baseChroma * 0.65, h: hBase }, contrastBg, mutedTarget, dir);
  const textDim = ensureContrast({ l: isDark ? 0.68 : 0.42, c: baseChroma * 0.55, h: hBase }, contrastBg, dimTarget, dir);

  const border = oklchToHex(
    clamp(isDark ? baseL + step * (4.0 + k * 2.4) : baseL - step * (3.2 + k * 2.4), 0.18, 0.86),
    baseChroma * 1.15,
    hBase,
  );
  const borderStrong = ensureContrast(
    { l: isDark ? 0.58 + k * 0.16 : 0.48 - k * 0.14, c: baseChroma * 1.35, h: hBase },
    bgSurface,
    k >= 0.9 ? 4.5 : 3.2,
    dir,
  );

  const accent = ensureContrast(
    { l: isDark ? Math.max(0.68, rawAccent.l) : Math.min(0.52, rawAccent.l), c: clamp(rawAccent.c, 0.08, 0.24), h: hAcc },
    bgSurface,
    4.6,
    dir,
  );
  const accentBright = ensureContrast(
    { l: isDark ? Math.min(0.84, rawAccent.l + 0.1) : Math.max(0.38, rawAccent.l - 0.08), c: clamp(rawAccent.c, 0.08, 0.22), h: hAcc },
    bgSurface,
    5.2,
    dir,
  );
  const accentSoft = ensureContrast(
    { l: isDark ? 0.84 : 0.44, c: clamp(rawAccent.c * 0.75, 0.06, 0.18), h: hAcc },
    bgSurface,
    5.2,
    dir,
  );
  const accentSecondary = ensureContrast(
    { l: isDark ? Math.max(0.70, rawSecondary.l) : Math.min(0.50, rawSecondary.l), c: clamp(rawSecondary.c, 0.10, 0.22), h: rawSecondary.h },
    bgSurface,
    4.6,
    dir,
  );

  // Ensure primary button background achieves >= 4.5:1 against either white or near-black foreground.
  let btnBg = oklchToHex(
    clamp(isDark ? Math.min(0.62, Math.max(0.46, rawAccent.l)) : Math.min(0.52, Math.max(0.38, rawAccent.l)), 0.34, 0.68),
    clamp(rawAccent.c, 0.10, 0.24),
    hAcc,
  );
  let btnFg = bestButtonFg(btnBg);
  if (contrastRatio(parseColor(btnFg)!, parseColor(btnBg)!) < 4.55) {
    btnBg = ensureContrast({ l: 0.46, c: clamp(rawAccent.c, 0.10, 0.22), h: hAcc }, "#ffffff", 4.7, "darker");
    btnFg = "#ffffff";
  }
  const btnHover = oklchToHex(clamp(hexToOklch(btnBg).l + (isDark ? -0.05 : -0.06), 0.25, 0.72), clamp(rawAccent.c, 0.10, 0.24), hAcc);
  const btnBorder = accentBright;

  // Semantic status colors guaranteed >= 4.6:1 on bgSurface.
  const ok = ensureContrast({ l: isDark ? 0.74 : 0.45, c: 0.15, h: 145 }, bgSurface, 4.6, dir);
  const okBright = ensureContrast({ l: isDark ? 0.82 : 0.38, c: 0.16, h: 145 }, bgSurface, 5.2, dir);
  const warn = ensureContrast({ l: isDark ? 0.76 : 0.48, c: 0.14, h: 78 }, bgSurface, 4.6, dir);
  const warnBright = ensureContrast({ l: isDark ? 0.84 : 0.42, c: 0.15, h: 78 }, bgSurface, 5.2, dir);
  const danger = ensureContrast({ l: isDark ? 0.70 : 0.48, c: 0.18, h: 24 }, bgSurface, 4.6, dir);
  const dangerBright = ensureContrast({ l: isDark ? 0.78 : 0.42, c: 0.17, h: 24 }, bgSurface, 5.2, dir);
  const sevHigh = ensureContrast({ l: isDark ? 0.74 : 0.50, c: 0.17, h: 48 }, bgSurface, 4.6, dir);
  const purple = ensureContrast({ l: isDark ? 0.76 : 0.46, c: 0.16, h: 300 }, bgSurface, 4.6, dir);
  const cyan = ensureContrast(
    { l: isDark ? 0.78 : 0.46, c: clamp(rawSecondary.c, 0.10, 0.17), h: rawSecondary.h },
    bgSurface,
    4.6,
    dir,
  );
  const cyanBright = ensureContrast(
    { l: isDark ? 0.86 : 0.40, c: clamp(rawSecondary.c, 0.09, 0.16), h: rawSecondary.h },
    bgSurface,
    5.2,
    dir,
  );

  const tokens: Record<string, string> = {
    "--bg-shell": bgShell,
    "--bg-canvas": bgCanvas,
    "--bg-deep": bgDeep,
    "--bg-header": bgHeader,
    "--bg-bar": bgBar,
    "--bg-input": bgInput,
    "--bg-surface": bgSurface,
    "--bg-panel": bgPanel,
    "--bg-hover": bgHover,
    "--bg-active": bgActive,
    "--bg-btn": bgBtn,
    "--border": border,
    "--border-strong": borderStrong,
    "--accent": accent,
    "--accent-bright": accentBright,
    "--accent-soft": accentSoft,
    "--accent-secondary": accentSecondary,
    "--btn-primary-bg": btnBg,
    "--btn-primary-hover": btnHover,
    "--btn-primary-fg": btnFg,
    "--btn-primary-border": btnBorder,
    "--text": text,
    "--text-muted": textMuted,
    "--text-dim": textDim,
    "--text-bright": textBright,
    "--ok": ok,
    "--ok-bright": okBright,
    "--ok-bg": hexToRgbaString(ok, isDark ? 0.15 : 0.12),
    "--warn": warn,
    "--warn-bright": warnBright,
    "--warn-bg": hexToRgbaString(warn, isDark ? 0.15 : 0.12),
    "--danger": danger,
    "--danger-bright": dangerBright,
    "--danger-bg": hexToRgbaString(danger, isDark ? 0.15 : 0.12),
    "--sev-high": sevHigh,
    "--purple": purple,
    "--purple-bg": hexToRgbaString(purple, isDark ? 0.15 : 0.12),
    "--cyan": cyan,
    "--cyan-bright": cyanBright,
    "--cyan-bg": hexToRgbaString(cyan, isDark ? 0.15 : 0.12),
  };

  if (seed.overrides) {
    for (const [key, value] of Object.entries(seed.overrides)) {
      if (typeof value === "string" && value.trim()) {
        tokens[key] = value.trim();
      }
    }
  }
  return tokens;
}

/**
 * Strictly parse a 1-line shareable custom theme JSON string (`{ mode, base, accent, contrast }`).
 */
export function parseCustomThemeSeedJson(raw: string): CustomThemeSeed | null {
  if (raw.length > 2048) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const mode = parsed.mode === "light" ? "light" : parsed.mode === "dark" ? "dark" : null;
    const base = typeof parsed.base === "string" ? parsed.base.trim().toLowerCase() : "";
    const accent = typeof parsed.accent === "string" ? parsed.accent.trim().toLowerCase() : "";
    if (
      typeof parsed.contrast !== "number" ||
      !Number.isFinite(parsed.contrast) ||
      parsed.contrast < 0 ||
      parsed.contrast > 100
    ) {
      return null;
    }
    const contrast = Math.round(parsed.contrast);
    if (!mode || !isStrictHex6(base) || !isStrictHex6(accent)) {
      return null;
    }
    return { mode, base, accent, contrast };
  } catch {
    return null;
  }
}
