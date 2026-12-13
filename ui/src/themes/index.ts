import {
  applyThemeDefinition,
  BUILTIN_THEMES,
  ensureThemeLoaded,
  getAllThemeDefinitions,
  getThemeDefinitionById,
  loadAllBuiltinThemes,
  setCustomThemesInRegistry,
  type BuiltinThemeDef,
} from "./themeRegistry";
import type { ThemeDefinition } from "./themeSchema";

export type ThemeDef = BuiltinThemeDef;
export const SOCLENS_THEMES: ThemeDef[] = BUILTIN_THEMES;

export {
  applyThemeDefinition,
  BUILTIN_THEMES,
  ensureThemeLoaded,
  getAllThemeDefinitions,
  getThemeDefinitionById,
  loadAllBuiltinThemes,
  setCustomThemesInRegistry,
};
export type { ThemeDefinition };

export function getThemeById(themeId: string): ThemeDef {
  const found = getThemeDefinitionById(themeId);
  return {
    id: found.id,
    name: found.name,
    mode: found.mode,
    description: found.description,
    vars: found.id === "default" ? null : found.tokens,
  };
}

export function applyTheme(themeId: string): void {
  const def = getThemeDefinitionById(themeId);
  applyThemeDefinition(def);
}
