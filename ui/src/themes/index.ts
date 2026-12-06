import { THEMES_PART_1 } from "./themes_data_1";
import { THEMES_PART_2 } from "./themes_data_2";
import { THEMES_PART_3 } from "./themes_data_3";
import { THEMES_PART_4 } from "./themes_data_4";

export interface ThemeDef {
  id: string;
  name: string;
  mode: "dark" | "light";
  description: string;
  vars: Record<string, string> | null;
}

export const SOCLENS_THEMES: ThemeDef[] = [
  ...THEMES_PART_1,
  ...THEMES_PART_2,
  ...THEMES_PART_3,
  ...THEMES_PART_4,
];

const ALL_THEME_KEYS = Array.from(
  new Set(SOCLENS_THEMES.flatMap((t) => (t.vars ? Object.keys(t.vars) : []))),
);

export function getThemeById(themeId: string): ThemeDef {
  return SOCLENS_THEMES.find((t) => t.id === themeId) ?? SOCLENS_THEMES[0];
}

export function applyTheme(themeId: string): void {
  const root = document.documentElement;
  const chosen = getThemeById(themeId);
  for (const k of ALL_THEME_KEYS) {
    root.style.removeProperty(k);
  }
  if (chosen.vars) {
    for (const [k, v] of Object.entries(chosen.vars)) {
      root.style.setProperty(k, v);
    }
  }
  if (chosen.id && chosen.id !== "default") {
    root.setAttribute("data-theme", chosen.id);
  } else {
    root.removeAttribute("data-theme");
  }
  root.setAttribute("data-theme-mode", chosen.mode);
}
