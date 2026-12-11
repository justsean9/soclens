import type { ThemeDefinition } from "../themes/themeSchema";
import { ipcInvoke } from "./client";

export interface CustomThemesListResponse {
  personal: ThemeDefinition[];
  org_themes: ThemeDefinition[];
}

function hasTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const previewStore: CustomThemesListResponse = {
  personal: [],
  org_themes: [],
};

export const themesApi = {
  listCustomThemes: async (): Promise<CustomThemesListResponse> => {
    if (!hasTauri()) {
      return {
        personal: [...previewStore.personal],
        org_themes: [...previewStore.org_themes],
      };
    }
    return ipcInvoke<CustomThemesListResponse>("list_custom_themes");
  },

  saveCustomTheme: async (theme: ThemeDefinition): Promise<CustomThemesListResponse> => {
    if (!hasTauri()) {
      const clean: ThemeDefinition = { ...theme, scope: "personal" };
      const idx = previewStore.personal.findIndex((t) => t.id === clean.id);
      if (idx >= 0) previewStore.personal[idx] = clean;
      else previewStore.personal.push(clean);
      return {
        personal: [...previewStore.personal],
        org_themes: [...previewStore.org_themes],
      };
    }
    return ipcInvoke<CustomThemesListResponse>("save_custom_theme", { theme });
  },

  deleteCustomTheme: async (themeId: string): Promise<CustomThemesListResponse> => {
    if (!hasTauri()) {
      previewStore.personal = previewStore.personal.filter((t) => t.id !== themeId);
      return {
        personal: [...previewStore.personal],
        org_themes: [...previewStore.org_themes],
      };
    }
    return ipcInvoke<CustomThemesListResponse>("delete_custom_theme", { themeId });
  },

  saveOrgCustomTheme: async (theme: ThemeDefinition): Promise<CustomThemesListResponse> => {
    if (!hasTauri()) {
      const clean: ThemeDefinition = { ...theme, scope: "org" };
      const idx = previewStore.org_themes.findIndex((t) => t.id === clean.id);
      if (idx >= 0) previewStore.org_themes[idx] = clean;
      else previewStore.org_themes.push(clean);
      return {
        personal: [...previewStore.personal],
        org_themes: [...previewStore.org_themes],
      };
    }
    return ipcInvoke<CustomThemesListResponse>("save_org_custom_theme", { theme });
  },

  deleteOrgCustomTheme: async (themeId: string): Promise<CustomThemesListResponse> => {
    if (!hasTauri()) {
      previewStore.org_themes = previewStore.org_themes.filter((t) => t.id !== themeId);
      return {
        personal: [...previewStore.personal],
        org_themes: [...previewStore.org_themes],
      };
    }
    return ipcInvoke<CustomThemesListResponse>("delete_org_custom_theme", { themeId });
  },
};
