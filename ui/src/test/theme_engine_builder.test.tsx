import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  applyThemeDefinition,
  getAllThemeDefinitions,
  loadAllBuiltinThemes,
  setCustomThemesInRegistry,
} from "../themes";
import { evaluateThemeContrast } from "../themes/contrast";
import { BUILTIN_THEME_ID_SET } from "../themes/themeRegistry";
import { importThemeFromJson, type ThemeDefinition } from "../themes/themeSchema";
import { AppearanceSection } from "../views/settings/AppearanceSection";
import { CustomThemeBuilder } from "../views/settings/CustomThemeBuilder";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => ({ personal: [], org_themes: [] })),
}));

describe("Custom Theme Engine & Builder (#48)", () => {
  beforeAll(async () => {
    await loadAllBuiltinThemes();
  });

  beforeEach(() => {
    setCustomThemesInRegistry([], []);
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.removeAttribute("data-theme-hc");
    document.documentElement.removeAttribute("data-theme-effect");
  });

  it("merges built-in, org, and personal themes in the dynamic registry and applies structural modifiers", () => {
    const orgTheme: ThemeDefinition = {
      version: 1,
      id: "acme-soc-org",
      name: "ACME SOC Org",
      mode: "dark",
      scope: "org",
      description: "Org theme",
      tokens: {
        "--bg-canvas": "#0b1120",
        "--bg-surface": "#111827",
        "--bg-panel": "#1f2937",
        "--text": "#f3f4f6",
        "--text-muted": "#9ca3af",
        "--text-bright": "#ffffff",
        "--border-strong": "#4b5563",
        "--btn-primary-bg": "#2563eb",
        "--btn-primary-fg": "#ffffff",
        "--danger": "#ef4444",
      },
      structure: {
        radius_scale: "rounded",
        elevation: "elevated",
        font_preset: "jetbrains-mono",
        high_contrast_borders: true,
        crt_scanlines: false,
      },
    };
    setCustomThemesInRegistry([], [orgTheme]);

    const all = getAllThemeDefinitions();
    expect(all.some((t) => t.id === "acme-soc-org" && t.scope === "org")).toBe(true);

    applyThemeDefinition(orgTheme);
    expect(document.documentElement.getAttribute("data-theme")).toBe("acme-soc-org");
    expect(document.documentElement.getAttribute("data-theme-hc")).toBe("true");
    expect(document.documentElement.style.getPropertyValue("--radius")).toBe("10px");
  });

  it("rejects CSS injection, disallowed vars, and oversized payloads on JSON import", () => {
    const evilUrl = JSON.stringify({
      id: "evil-1",
      name: "Evil",
      mode: "dark",
      tokens: { "--bg-canvas": "url(https://attacker.example/x.png)" },
    });
    expect(importThemeFromJson(evilUrl, BUILTIN_THEME_ID_SET).ok).toBe(false);

    const evilRule = JSON.stringify({
      id: "evil-2",
      name: "Evil 2",
      mode: "dark",
      tokens: { "--text": "#ffffff; } body { display: none" },
    });
    expect(importThemeFromJson(evilRule, BUILTIN_THEME_ID_SET).ok).toBe(false);

    const evilKey = JSON.stringify({
      id: "evil-3",
      name: "Evil 3",
      mode: "dark",
      tokens: { "--unknown-css-prop": "#ffffff" },
    });
    expect(importThemeFromJson(evilKey, BUILTIN_THEME_ID_SET).ok).toBe(false);

    const collide = JSON.stringify({
      id: "dracula",
      name: "Fake Dracula",
      mode: "dark",
      tokens: { "--bg-canvas": "#000000" },
    });
    expect(importThemeFromJson(collide, BUILTIN_THEME_ID_SET).ok).toBe(false);
  });

  it("evaluates WCAG AA contrast pairs accurately", () => {
    const lowContrast = evaluateThemeContrast({
      "--bg-surface": "#111111",
      "--text": "#222222",
      "--text-muted": "#252525",
      "--bg-panel": "#111111",
      "--text-bright": "#ffffff",
      "--btn-primary-bg": "#1f6feb",
      "--btn-primary-fg": "#ffffff",
      "--border-strong": "#5772a3",
      "--danger": "#ff7068",
    });
    expect(lowContrast.allPassed).toBe(false);
    expect(lowContrast.failingCount).toBeGreaterThanOrEqual(2);
  });

  it("supports live preview, revert, personal save, and admin-only Org Theme publish button", async () => {
    const onSavePersonal = vi.fn(async () => {});
    const onSaveOrg = vi.fn(async () => {});
    const onPreview = vi.fn();
    const onRevertPreview = vi.fn();

    const { rerender } = render(
      <CustomThemeBuilder
        allThemes={getAllThemeDefinitions()}
        activeThemeId="default"
        isAdmin={false}
        onSavePersonal={onSavePersonal}
        onDeletePersonal={async () => {}}
        onPreview={onPreview}
        onRevertPreview={onRevertPreview}
      />,
    );

    expect(screen.queryByTestId("theme-publish-org-button")).toBeNull();

    fireEvent.click(screen.getByTestId("theme-live-preview-toggle"));
    expect(onPreview).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByTestId("theme-revert-preview"));
    expect(onRevertPreview).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByTestId("theme-save-personal-button"));
    await waitFor(() => expect(onSavePersonal).toHaveBeenCalledTimes(1));

    rerender(
      <CustomThemeBuilder
        allThemes={getAllThemeDefinitions()}
        activeThemeId="default"
        isAdmin={true}
        onSavePersonal={onSavePersonal}
        onDeletePersonal={async () => {}}
        onSaveOrg={onSaveOrg}
        onPreview={onPreview}
        onRevertPreview={onRevertPreview}
      />,
    );
    const orgBtn = screen.getByTestId("theme-publish-org-button");
    fireEvent.click(orgBtn);
    await waitFor(() => expect(onSaveOrg).toHaveBeenCalledTimes(1));
  });

  it("supports searching, mode filtering, and category filtering across all 83 themes in AppearanceSection", () => {
    const onSelectTheme = vi.fn();
    render(
      <AppearanceSection
        activeThemeId="default"
        onSelectTheme={onSelectTheme}
      />,
    );

    expect(screen.getByText(/UI Color Theme \(83 Themes\)/i)).toBeInTheDocument();

    // Filter by Gaming category
    fireEvent.click(screen.getByRole("button", { name: "Gaming" }));
    expect(screen.getByTestId("theme-card-cyberpunk-2077")).toBeInTheDocument();
    expect(screen.getByTestId("theme-card-aperture-science")).toBeInTheDocument();
    expect(screen.queryByTestId("theme-card-dracula")).toBeNull();

    // Filter by Light mode within Gaming
    fireEvent.click(screen.getByRole("button", { name: /^Light \(/i }));
    expect(screen.getByTestId("theme-card-aperture-science")).toBeInTheDocument();
    expect(screen.queryByTestId("theme-card-cyberpunk-2077")).toBeNull();

    // Reset to All modes & All Styles, then search for an Original theme
    fireEvent.click(screen.getByRole("button", { name: /^All \(/i }));
    fireEvent.click(screen.getByRole("button", { name: "All Styles" }));
    const search = screen.getByRole("searchbox", { name: "Search themes" });
    fireEvent.change(search, { target: { value: "Aurora Borealis" } });
    const auroraBtn = screen.getByTestId("theme-card-soc-aurora-borealis");
    expect(auroraBtn).toBeInTheDocument();
    fireEvent.click(auroraBtn);
    expect(onSelectTheme).toHaveBeenCalledWith("soc-aurora-borealis");
  });
});
