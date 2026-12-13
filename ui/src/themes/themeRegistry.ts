import {
  ALLOWED_THEME_TOKEN_KEYS,
  DEFAULT_THEME_STRUCTURE,
  ELEVATION_SHADOW_VARS,
  FONT_PRESET_STACKS,
  isSafeCssColorValue,
  RADIUS_SCALE_VARS,
  type ThemeCategory,
  type ThemeDefinition,
} from "./themeSchema";
import { THEMES_PART_1 } from "./themes_data_1";
import { THEMES_PART_2 } from "./themes_data_2";
import { THEMES_PART_3 } from "./themes_data_3";
import { THEMES_PART_4 } from "./themes_data_4";
import { THEMES_PART_5 } from "./themes_data_5";
import { THEMES_PART_6 } from "./themes_data_6";
import { THEMES_PART_7 } from "./themes_data_7";
import { THEMES_PART_8 } from "./themes_data_8";
import { THEMES_PART_9 } from "./themes_data_9";

export interface BuiltinThemeDef {
  id: string;
  name: string;
  mode: "dark" | "light";
  category?: ThemeCategory;
  description: string;
  vars: Record<string, string> | null;
}

export const BUILTIN_THEMES: BuiltinThemeDef[] = [
  ...THEMES_PART_1,
  ...THEMES_PART_2,
  ...THEMES_PART_3,
  ...THEMES_PART_4,
  ...THEMES_PART_5,
  ...THEMES_PART_6,
  ...THEMES_PART_7,
  ...THEMES_PART_8,
  ...THEMES_PART_9,
];

export const BUILTIN_THEME_ID_SET = new Set<string>(BUILTIN_THEMES.map((t) => t.id));

const DEFAULT_DARK_BASE_TOKENS: Record<string, string> = {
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

function inferBuiltinCategory(b: BuiltinThemeDef): ThemeCategory {
  if (b.category) return b.category;
  if (b.id.startsWith("retro-")) return "retro";
  return "editor";
}

export function builtinToThemeDefinition(b: BuiltinThemeDef): ThemeDefinition {
  return {
    version: 1,
    id: b.id,
    name: b.name,
    mode: b.mode,
    scope: "builtin",
    category: inferBuiltinCategory(b),
    description: b.description,
    tokens: b.vars ? { ...b.vars } : { ...DEFAULT_DARK_BASE_TOKENS },
    structure: {
      ...DEFAULT_THEME_STRUCTURE,
      radius_scale: [
        "retro-win98",
        "retro-dos-blue",
        "retro-green-crt",
        "retro-amber-crt",
        "gameboy-dmg",
      ].includes(b.id)
        ? "sharp"
        : "default",
      high_contrast_borders: b.id === "high-contrast",
      crt_scanlines: ["retro-green-crt", "retro-amber-crt", "matrix"].includes(b.id),
    },
  };
}

let customPersonalThemes: ThemeDefinition[] = [];
let customOrgThemes: ThemeDefinition[] = [];

const ALL_MANAGED_KEYS = Array.from(
  new Set([
    ...Array.from(ALLOWED_THEME_TOKEN_KEYS),
    ...BUILTIN_THEMES.flatMap((t) => (t.vars ? Object.keys(t.vars) : [])),
  ]),
);

export function setCustomThemesInRegistry(
  personal: ThemeDefinition[],
  org: ThemeDefinition[],
): void {
  customPersonalThemes = personal.map((t) => ({ ...t, scope: "personal" }));
  customOrgThemes = org.map((t) => ({ ...t, scope: "org" }));
}

export function getAllThemeDefinitions(): ThemeDefinition[] {
  return [
    ...BUILTIN_THEMES.map(builtinToThemeDefinition),
    ...customOrgThemes,
    ...customPersonalThemes,
  ];
}

export function getThemeDefinitionById(themeId: string): ThemeDefinition {
  const all = getAllThemeDefinitions();
  return all.find((t) => t.id === themeId) ?? all[0];
}

export function applyThemeDefinition(theme: ThemeDefinition): void {
  const root = document.documentElement;
  for (const k of ALL_MANAGED_KEYS) {
    root.style.removeProperty(k);
  }
  root.style.removeProperty("--radius");
  root.style.removeProperty("--radius-sm");
  root.style.removeProperty("--sl-card-shadow");
  root.style.removeProperty("--font-ui");
  root.style.removeProperty("--font-mono");

  if (theme.scope !== "builtin" || theme.id !== "default") {
    for (const [k, v] of Object.entries(theme.tokens)) {
      if (ALLOWED_THEME_TOKEN_KEYS.has(k) && typeof v === "string" && isSafeCssColorValue(v)) {
        root.style.setProperty(k, v.trim());
      }
    }
  }

  if (theme.scope !== "builtin") {
    const r = RADIUS_SCALE_VARS[theme.structure.radius_scale] ?? RADIUS_SCALE_VARS.default;
    root.style.setProperty("--radius", r.radius);
    root.style.setProperty("--radius-sm", r.radiusSm);
    root.style.setProperty(
      "--sl-card-shadow",
      ELEVATION_SHADOW_VARS[theme.structure.elevation] ?? ELEVATION_SHADOW_VARS.subtle,
    );
    const font = FONT_PRESET_STACKS[theme.structure.font_preset] ?? FONT_PRESET_STACKS.system;
    root.style.setProperty("--font-ui", font.ui);
    root.style.setProperty("--font-mono", font.mono);
  }

  if (theme.id && theme.id !== "default") {
    root.setAttribute("data-theme", theme.id);
  } else {
    root.removeAttribute("data-theme");
  }
  root.setAttribute("data-theme-mode", theme.mode);

  if (theme.structure.high_contrast_borders) {
    root.setAttribute("data-theme-hc", "true");
  } else {
    root.removeAttribute("data-theme-hc");
  }

  if (theme.structure.crt_scanlines) {
    root.setAttribute("data-theme-effect", "crt");
  } else {
    root.removeAttribute("data-theme-effect");
  }
}
