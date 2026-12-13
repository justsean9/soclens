import { describe, expect, it } from "vitest";
import {
  BUILTIN_THEMES,
  ensureThemeLoaded,
  getThemeDefinitionById,
  loadAllBuiltinThemes,
} from "../themes/themeRegistry";

describe("themeRegistry lazy loading & Map cache", () => {
  it("loads all builtin theme parts lazily and resolves themes in O(1) via Map", async () => {
    const loaded = await loadAllBuiltinThemes();
    expect(loaded.length).toBeGreaterThanOrEqual(83);
    expect(BUILTIN_THEMES.length).toBeGreaterThanOrEqual(83);

    const ghLight = await ensureThemeLoaded("github-light");
    expect(ghLight.id).toBe("github-light");
    expect(getThemeDefinitionById("github-light").id).toBe("github-light");

    // Unknown ID falls back to default
    expect(getThemeDefinitionById("non-existent-theme-xyz").id).toBe("default");
  });
});
