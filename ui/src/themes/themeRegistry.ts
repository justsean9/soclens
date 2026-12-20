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
  "--bg-shell": "#050507",
  "--bg-deep": "#050507",
  "--bg-header": "#050507",
  "--bg-bar": "#050507",
  "--bg-input": "#08080b",
  "--bg-canvas": "#0e0e12",
  "--bg-surface": "#16161d",
  "--bg-panel": "#15151b",
  "--bg-hover": "rgba(192, 132, 252, 0.08)",
  "--bg-active": "#1e1229",
  "--bg-btn": "#1b1b23",
  "--border": "#262630",
  "--border-strong": "#8b64bd",
  "--accent": "#ff5ec4",
  "--accent-bright": "#ff8ad4",
  "--accent-soft": "#ffb8e4",
  "--accent-secondary": "#c084fc",
  "--btn-primary-bg": "#c91878",
  "--btn-primary-hover": "#b01469",
  "--btn-primary-fg": "#ffffff",
  "--btn-primary-border": "#ff5ec4",
  "--text": "#eceef2",
  "--text-muted": "#a8acb8",
  "--text-dim": "#9196a6",
  "--text-bright": "#ffffff",
  "--ok": "#34f5a5",
  "--ok-bright": "#6ef7be",
  "--ok-bg": "rgba(52, 245, 165, 0.13)",
  "--warn": "#fbbf24",
  "--warn-bright": "#fcd34d",
  "--warn-bg": "rgba(251, 191, 36, 0.14)",
  "--danger": "#ff4d79",
  "--danger-bright": "#ff809f",
  "--danger-bg": "rgba(255, 77, 121, 0.15)",
  "--sev-high": "#ff8659",
  "--sev-high-bright": "#ffb091",
  "--purple": "#c084fc",
  "--purple-bg": "rgba(192, 132, 252, 0.14)",
  "--cyan": "#c084fc",
  "--cyan-bright": "#d8b4fe",
  "--cyan-bg": "rgba(192, 132, 252, 0.14)",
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
  if (/[;{}()\\<>'"`]|url\s*\(|color-mix\s*\(|expression|var\s*\(/i.test(trimmed)) {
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
