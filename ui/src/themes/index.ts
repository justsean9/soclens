import {
  DEFAULT_CUSTOM_SEED,
  deriveTokensFromSeed,
  isStrictHex6,
  parseCustomThemeSeedJson,
  type CustomThemeSeed,
  type ThemeCategory,
  type ThemeMode,
  type ThemePresetSeed,
} from "./oklchEngine";
import { THEME_PRESETS } from "./presets";
import {
  ALLOWED_THEME_TOKEN_KEYS,
  applyThemeDefinition,
  buildCustomThemeDefinition,
  BUILTIN_THEMES,
  BUILTIN_THEME_ID_SET,
  CUSTOM_THEME_ID,
  getAllThemeDefinitions,
  getCustomThemeSeed,
  getThemeDefinitionById,
  isSafeCssColorValue,
  setCustomThemeSeed,
  type ThemeDef,
  type ThemeDefinition,
} from "./themeRegistry";

export const SOCLENS_THEMES: ThemeDef[] = BUILTIN_THEMES;

export {
  ALLOWED_THEME_TOKEN_KEYS,
  applyThemeDefinition,
  buildCustomThemeDefinition,
  BUILTIN_THEMES,
  BUILTIN_THEME_ID_SET,
  CUSTOM_THEME_ID,
  DEFAULT_CUSTOM_SEED,
  deriveTokensFromSeed,
  getAllThemeDefinitions,
  getCustomThemeSeed,
  getThemeDefinitionById,
  isSafeCssColorValue,
  isStrictHex6,
  parseCustomThemeSeedJson,
  setCustomThemeSeed,
  THEME_PRESETS,
};
export type { CustomThemeSeed, ThemeCategory, ThemeDef, ThemeDefinition, ThemeMode, ThemePresetSeed };

export function getThemeById(themeId: string): ThemeDef {
  const found = getThemeDefinitionById(themeId);
  return {
    id: found.id,
    name: found.name,
    category: found.category === "custom" ? "cyberpunk" : found.category,
    mode: found.mode,
    description: found.description,
    vars: found.id === "default" ? null : found.tokens,
  };
}

export function applyTheme(themeId: string): void {
  applyThemeDefinition(getThemeDefinitionById(themeId));
}
