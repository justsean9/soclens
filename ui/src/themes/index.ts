import {
  ALLOWED_THEME_TOKEN_KEYS,
  applyThemeDefinition,
  BUILTIN_THEMES,
  BUILTIN_THEME_ID_SET,
  getAllThemeDefinitions,
  getThemeDefinitionById,
  isSafeCssColorValue,
  type ThemeDef,
  type ThemeDefinition,
} from "./themeRegistry";

export const SOCLENS_THEMES: ThemeDef[] = BUILTIN_THEMES;

export {
  ALLOWED_THEME_TOKEN_KEYS,
  applyThemeDefinition,
  BUILTIN_THEMES,
  BUILTIN_THEME_ID_SET,
  getAllThemeDefinitions,
  getThemeDefinitionById,
  isSafeCssColorValue,
};
export type { ThemeDef, ThemeDefinition };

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
  applyThemeDefinition(getThemeDefinitionById(themeId));
}
