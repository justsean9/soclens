import {
  DEFAULT_CUSTOM_SEED,
  deriveTokensFromSeed,
  type CustomThemeSeed,
  type ThemeCategory,
  type ThemeMode,
} from "./oklchEngine";
import { THEME_PRESETS } from "./presets";

export const CUSTOM_THEME_ID = "custom";

export interface ThemeDef {
  id: string;
  name: string;
  category: ThemeCategory;
  mode: ThemeMode;
  description: string;
  vars: Record<string, string> | null;
}

export interface ThemeDefinition {
  id: string;
  name: string;
  category: ThemeCategory | "custom";
  mode: ThemeMode;
  description: string;
  tokens: Record<string, string>;
}

export const DEFAULT_DARK_BASE_TOKENS: Record<string, string> = {
  "--bg-canvas": "#090d14",
  "--bg-deep": "#06090f",
  "--bg-header": "#0f1523",
  "--bg-bar": "#121a2b",
  "--bg-surface": "#151e31",
  "--bg-panel": "#19243a",
  "--bg-hover": "#1f2d48",
  "--bg-active": "#1c3159",
  "--bg-btn": "#202e49",
  "--border": "#273655",
  "--border-strong": "#5772a3",
  "--accent": "#549cff",
  "--accent-bright": "#6eb0ff",
  "--accent-soft": "#8ac4ff",
  "--btn-primary-bg": "#1f6feb",
  "--btn-primary-hover": "#185ecc",
  "--btn-primary-fg": "#ffffff",
  "--btn-primary-border": "#58a6ff",
  "--text": "#e6edf7",
  "--text-muted": "#9fb2d6",
  "--text-dim": "#8296ba",
  "--text-bright": "#ffffff",
  "--ok": "#3fb950",
  "--ok-bright": "#56d364",
  "--ok-bg": "rgba(63, 185, 80, 0.14)",
  "--warn": "#d29922",
  "--warn-bright": "#f0b72f",
  "--warn-bg": "rgba(210, 153, 34, 0.15)",
  "--danger": "#ff7068",
  "--danger-bright": "#ff918a",
  "--danger-bg": "rgba(255, 112, 104, 0.15)",
  "--sev-high": "#ff7b3a",
  "--purple": "#b589ff",
  "--purple-bg": "rgba(181, 137, 255, 0.15)",
  "--cyan": "#39c5cf",
  "--cyan-bright": "#7ee7ef",
  "--cyan-bg": "rgba(57, 197, 207, 0.15)",
};

export const ALLOWED_THEME_TOKEN_KEYS = new Set<string>([
  ...Object.keys(DEFAULT_DARK_BASE_TOKENS),
  "--sev-critical",
  "--sev-medium",
  "--sev-low",
  "--sev-info",
  "--json-key",
  "--json-string",
  "--json-number",
  "--json-boolean",
  "--json-null",
  "--json-punct",
]);

const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const RGB_COLOR_RE =
  /^rgba?\(\s*(?:\d{1,3}%?\s*[,\s]\s*){2}\d{1,3}%?(?:\s*[,/]\s*(?:0?\.\d+|1(?:\.0+)?|0|\d{1,3}%))?\s*\)$/;
const HSL_COLOR_RE =
  /^hsla?\(\s*\d{1,3}(?:deg|rad|grad|turn)?\s*[,\s]\s*\d{1,3}%\s*[,\s]\s*\d{1,3}%(?:\s*[,/]\s*(?:0?\.\d+|1(?:\.0+)?|0|\d{1,3}%))?\s*\)$/;

/** Allowlist-only CSS color check to prevent CSS injection via theme tokens. */
export function isSafeCssColorValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64) return false;
  if (/[;{}()\\<>'"`]|url\s*\(|expression|var\s*\(/i.test(trimmed)) {
    if (!RGB_COLOR_RE.test(trimmed) && !HSL_COLOR_RE.test(trimmed)) {
      return false;
    }
  }
  return HEX_COLOR_RE.test(trimmed) || RGB_COLOR_RE.test(trimmed) || HSL_COLOR_RE.test(trimmed);
}

const PRESET_DEFINITIONS: ThemeDefinition[] = THEME_PRESETS.map((preset) => ({
  id: preset.id,
  name: preset.name,
  category: preset.category,
  mode: preset.mode,
  description: preset.description,
  tokens:
    preset.id === "default"
      ? { ...DEFAULT_DARK_BASE_TOKENS }
      : deriveTokensFromSeed(preset),
}));

export const BUILTIN_THEMES: ThemeDef[] = PRESET_DEFINITIONS.map((def) => ({
  id: def.id,
  name: def.name,
  category: def.category as ThemeCategory,
  mode: def.mode,
  description: def.description,
  vars: def.id === "default" ? null : def.tokens,
}));

export const BUILTIN_THEME_ID_SET = new Set<string>(BUILTIN_THEMES.map((t) => t.id));

const PRESET_BY_ID = new Map<string, ThemeDefinition>(
  PRESET_DEFINITIONS.map((t) => [t.id, t]),
);

const DEFAULT_THEME_DEF = PRESET_BY_ID.get("default") ?? PRESET_DEFINITIONS[0];

let activeCustomSeed: CustomThemeSeed = { ...DEFAULT_CUSTOM_SEED };

export function getCustomThemeSeed(): CustomThemeSeed {
  return activeCustomSeed;
}

export function buildCustomThemeDefinition(seed: CustomThemeSeed = activeCustomSeed): ThemeDefinition {
  return {
    id: CUSTOM_THEME_ID,
    name: "Custom",
    category: "custom",
    mode: seed.mode,
    description: `Custom OKLCH theme (${seed.base} / ${seed.accent}, contrast ${seed.contrast})`,
    tokens: deriveTokensFromSeed(seed),
  };
}

export function setCustomThemeSeed(seed: CustomThemeSeed): ThemeDefinition {
  activeCustomSeed = { ...seed };
  return buildCustomThemeDefinition(activeCustomSeed);
}

export function getAllThemeDefinitions(): ThemeDefinition[] {
  return PRESET_DEFINITIONS;
}

export function getThemeDefinitionById(themeId: string): ThemeDefinition {
  if (themeId === CUSTOM_THEME_ID) {
    return buildCustomThemeDefinition(activeCustomSeed);
  }
  return PRESET_BY_ID.get(themeId) ?? DEFAULT_THEME_DEF;
}

export function applyThemeDefinition(theme: ThemeDefinition): void {
  const root = document.documentElement;
  for (const k of ALLOWED_THEME_TOKEN_KEYS) {
    root.style.removeProperty(k);
  }

  if (theme.id !== "default") {
    for (const [k, v] of Object.entries(theme.tokens)) {
      if (ALLOWED_THEME_TOKEN_KEYS.has(k) && typeof v === "string" && isSafeCssColorValue(v)) {
        root.style.setProperty(k, v.trim());
      }
    }
  }

  if (theme.id && theme.id !== "default") {
    root.setAttribute("data-theme", theme.id);
  } else {
    root.removeAttribute("data-theme");
  }
  root.setAttribute("data-theme-mode", theme.mode);

  if (theme.id === "high-contrast") {
    root.setAttribute("data-theme-hc", "true");
  } else {
    root.removeAttribute("data-theme-hc");
  }
}
