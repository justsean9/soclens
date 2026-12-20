import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  BUILTIN_THEMES,
  CUSTOM_THEME_ID,
  DEFAULT_CUSTOM_SEED,
  deriveTokensFromSeed,
  getAllThemeDefinitions,
  getThemeById,
  getThemeDefinitionById,
  parseCustomThemeSeedJson,
  type CustomThemeSeed,
} from "../themes";
import { evaluateThemeContrast } from "../themes/contrast";
import { AppearanceSection } from "../views/settings/AppearanceSection";

describe("OKLCH Theme Engine, 19 Presets, Security Validation & Postman/Langdock AppearanceSection", () => {
  afterEach(() => {
    cleanup();
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.removeAttribute("data-theme-mode");
    document.documentElement.removeAttribute("data-theme-hc");
  });

  it("exposes 19 curated presets synchronously and falls back safely for unknown IDs", () => {
    expect(BUILTIN_THEMES).toHaveLength(19);
    expect(getThemeById("default").name).toBe("Cyberpunk Pulse");
    expect(getThemeById("soclens-navy").category).toBe("ide");
    expect(getThemeById("aura-dark").category).toBe("cyberpunk");
    expect(getThemeById("github-light").mode).toBe("light");
    expect(getThemeById("does-not-exist").id).toBe("default");
    expect(getThemeDefinitionById("unknown-id").id).toBe("default");
  });

  it("evaluates WCAG AA contrast checks for all 19 curated presets and edge-case custom OKLCH seeds", () => {
    for (const def of getAllThemeDefinitions()) {
      const summary = evaluateThemeContrast(def.tokens);
      expect(summary.checks.length).toBe(6);
      expect(summary.allPassed, `Contrast failed for preset ${def.id}`).toBe(true);
    }

    const edgeSeeds: CustomThemeSeed[] = [
      { mode: "dark", base: "#000000", accent: "#ff2e97", contrast: 0 },
      { mode: "dark", base: "#15141b", accent: "#a277ff", contrast: 55 },
      { mode: "dark", base: "#1f1235", accent: "#ff79c6", contrast: 100 },
      { mode: "light", base: "#ffffff", accent: "#ff2e97", contrast: 0 },
      { mode: "light", base: "#f4f6f9", accent: "#7c3aed", contrast: 50 },
      { mode: "light", base: "#faf4ed", accent: "#0000ff", contrast: 100 },
    ];
    for (const seed of edgeSeeds) {
      const tokens = deriveTokensFromSeed(seed);
      const summary = evaluateThemeContrast(tokens);
      expect(
        summary.allPassed,
        `Contrast failed for custom seed ${JSON.stringify(seed)}`,
      ).toBe(true);
    }
  });

  it("strictly validates CustomThemeSeed JSON and rejects CSS injection or malformed inputs", () => {
    const valid = parseCustomThemeSeedJson(
      '{"mode":"dark","base":"#15141B","accent":"#A277FF","contrast":65}',
    );
    expect(valid).toEqual({
      mode: "dark",
      base: "#15141b",
      accent: "#a277ff",
      contrast: 65,
    });

    const maliciousInputs = [
      "",
      "not-json",
      "[]",
      '{"mode":"dark","base":"url(https://evil.example)","accent":"#a277ff","contrast":50}',
      '{"mode":"dark","base":"#15141b; background:red","accent":"#a277ff","contrast":50}',
      '{"mode":"neon","base":"#15141b","accent":"#a277ff","contrast":50}',
      '{"mode":"dark","base":"#123","accent":"#a277ff","contrast":50}',
      '{"mode":"dark","base":"#15141b","accent":"#a277ff","contrast":101}',
      '{"mode":"dark","base":"#15141b","accent":"#a277ff","contrast":-1}',
      '{"mode":"dark","base":"#15141b","accent":"#a277ff","contrast":"50"}',
    ];
    for (const bad of maliciousInputs) {
      expect(parseCustomThemeSeedJson(bad), `Should reject ${bad}`).toBeNull();
    }
  });

  it("renders Postman/Langdock AppearanceSection with OS sync, category filters, and inline Custom OKLCH panel", async () => {
    const user = userEvent.setup();
    const onSelectTheme = vi.fn();
    const onUpdateOsSync = vi.fn().mockResolvedValue(undefined);
    const onUpdateCustomSeed = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <AppearanceSection
        activeThemeId="default"
        onSelectTheme={onSelectTheme}
        themeControls={{
          allThemes: getAllThemeDefinitions(),
          followOsAppearance: false,
          preferredDarkTheme: "default",
          preferredLightTheme: "github-light",
          customSeed: DEFAULT_CUSTOM_SEED,
          onUpdateOsSync,
          onUpdateCustomSeed,
        }}
      />,
    );

    expect(screen.getByText("Themes (19 Presets + Custom)")).toBeInTheDocument();
    expect(screen.getByTestId("os-appearance-sync-card")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-aura-dark")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-custom")).toBeInTheDocument();

    // Filter to Cyberpunk & Neon
    await user.click(screen.getByRole("button", { name: "Cyberpunk & Neon (7)" }));
    expect(screen.getByTestId("theme-card-aura-dark")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-synthwave-84")).toBeInTheDocument();
    expect(screen.queryByTestId("theme-card-github-light")).not.toBeInTheDocument();

    // Select Aura Dark
    await user.click(screen.getByTestId("theme-card-aura-dark"));
    expect(onSelectTheme).toHaveBeenCalledWith("aura-dark");

    // Toggle Sync with system
    await user.click(screen.getByTestId("follow-os-appearance-switch"));
    expect(onUpdateOsSync).toHaveBeenCalledWith(true, "default", "github-light");

    // Re-render with Custom theme active -> reveals inline 3-seed OKLCH panel
    rerender(
      <AppearanceSection
        activeThemeId={CUSTOM_THEME_ID}
        onSelectTheme={onSelectTheme}
        themeControls={{
          allThemes: getAllThemeDefinitions(),
          followOsAppearance: false,
          preferredDarkTheme: "default",
          preferredLightTheme: "github-light",
          customSeed: DEFAULT_CUSTOM_SEED,
          onUpdateOsSync,
          onUpdateCustomSeed,
        }}
      />,
    );
    expect(screen.getByTestId("custom-oklch-panel")).toBeInTheDocument();
    expect(screen.getByRole("slider", { name: "Custom theme contrast" })).toBeInTheDocument();
  });
});
