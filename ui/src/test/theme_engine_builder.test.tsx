import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  BUILTIN_THEMES,
  getAllThemeDefinitions,
  getThemeById,
  getThemeDefinitionById,
} from "../themes";
import { evaluateThemeContrast } from "../themes/contrast";
import { AppearanceSection } from "../views/settings/AppearanceSection";

describe("Debloated Theme Registry, Contrast & AppearanceSection", () => {
  afterEach(() => {
    cleanup();
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.removeAttribute("data-theme-mode");
    document.documentElement.removeAttribute("data-theme-hc");
  });

  it("exposes 9 curated themes synchronously and falls back safely for unknown IDs", () => {
    expect(BUILTIN_THEMES).toHaveLength(9);
    expect(getThemeById("github-light").mode).toBe("light");
    expect(getThemeById("does-not-exist").id).toBe("default");
    expect(getThemeDefinitionById("unknown-id").id).toBe("default");
  });

  it("evaluates WCAG AA contrast checks for all curated themes", () => {
    for (const def of getAllThemeDefinitions()) {
      const summary = evaluateThemeContrast(def.tokens);
      expect(summary.checks.length).toBe(6);
      expect(summary.allPassed, `Contrast failed for ${def.id}`).toBe(true);
    }
  });

  it("renders mode filters, theme cards, and OS appearance sync controls", async () => {
    const user = userEvent.setup();
    const onSelectTheme = vi.fn();
    const onUpdateOsSync = vi.fn().mockResolvedValue(undefined);

    render(
      <AppearanceSection
        activeThemeId="default"
        onSelectTheme={onSelectTheme}
        themeControls={{
          allThemes: getAllThemeDefinitions(),
          followOsAppearance: false,
          preferredDarkTheme: "default",
          preferredLightTheme: "github-light",
          onUpdateOsSync,
        }}
      />,
    );

    expect(screen.getByText("UI Color Theme (9 Themes)")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-dracula")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-github-light")).toBeInTheDocument();
    expect(screen.getByTestId("os-appearance-sync-card")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Light (2)" }));
    expect(screen.getByTestId("theme-card-github-light")).toBeInTheDocument();
    expect(screen.queryByTestId("theme-card-dracula")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("theme-card-github-light"));
    expect(onSelectTheme).toHaveBeenCalledWith("github-light");
  });
});
