import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Button } from "../components/ui/button";
import { Checkbox } from "../components/ui/checkbox";
import { Input } from "../components/ui/input";
import { Switch } from "../components/ui/switch";
import { Tabs, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Textarea } from "../components/ui/textarea";
import { DEFAULT_BUILT_IN_PROVIDERS, DEFAULT_VISIBLE_QUEUE_COLS } from "../lib/alertProviders";
import { buildInitialSettingsDraft, computeDirtySettingUpdates } from "../lib/settingsUtils";
import {
  applyTheme,
  getThemeById,
  getThemeDefinitionById,
  isSafeCssColorValue,
  SOCLENS_THEMES,
} from "../themes";
import { composite, contrastRatio, parseColor } from "../themes/contrast";
import type { AlertQueueItem, SanitizedSettingItem, StructuredSettingsPayload } from "../types";
import { AiTriageCloseoutCard } from "../views/queue/AiTriageCloseoutCard";
import { QueueTable } from "../views/queue/QueueTable";
import { SettingsCategoryPanel } from "../views/settings/SettingsCategoryPanel";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => null),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

function readUiSrcFile(relFromSrc: string): string {
  const proc = (
    globalThis as {
      process?: {
        cwd: () => string;
        getBuiltinModule?: (id: string) => Record<string, (...args: unknown[]) => unknown>;
      };
    }
  ).process;
  const fsMod = proc?.getBuiltinModule?.("node:fs") as
    | { existsSync: (p: string) => boolean; readFileSync: (p: string, enc: string) => string }
    | undefined;
  const pathMod = proc?.getBuiltinModule?.("node:path") as
    | { join: (...parts: string[]) => string }
    | undefined;
  if (!fsMod || !pathMod || !proc) throw new Error("node:fs/node:path unavailable");
  const base = proc.cwd();
  const direct = pathMod.join(base, "src", relFromSrc);
  const target = fsMod.existsSync(direct) ? direct : pathMod.join(base, "ui", "src", relFromSrc);
  return fsMod.readFileSync(target, "utf8");
}

function loadRootVars(): Record<string, string> {
  const indexCssRaw = readUiSrcFile("index.css");
  const rootMatch = indexCssRaw.match(/:root\s*\{([\s\S]*?)\}/);
  const vars: Record<string, string> = {};
  if (!rootMatch) return vars;
  for (const m of rootMatch[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) vars[m[1]] = m[2].trim();
  return vars;
}

function resolveCssVar(vars: Record<string, string>, key: string, depth = 0): string {
  if (depth > 4) return "";
  const val = vars[key] ?? "";
  const m = val.match(/^var\((--[a-z0-9-]+)\)$/);
  if (m) return resolveCssVar(vars, m[1], depth + 1);
  return val;
}

function makeQueueItem(id: string, externalId: string, title: string): AlertQueueItem {
  const now = "2026-12-07T02:00:00.000Z";
  return {
    id, workspace_id: "ws_default", source: "splunk_es", external_id: externalId, title,
    severity: "high", status: "new", disposition: "undetermined", assignee: "alice",
    tenant_id: "contoso-prod", entities: ["ws-fin-042.contoso.example"], summary: "Test finding summary",
    raw_json: {}, occurred_at: now, updated_at: now, unread: true, ai_triage: null, notes: [],
  };
}

describe("Theme WCAG AA Contrast, Light Modern Elevation, Checkboxes & Security Invariants", () => {
  it("enforces WCAG AA text (>=4.5:1) and UI control (>=3.0:1) contrast across all themes", () => {
    const rootVars = loadRootVars();
    expect(SOCLENS_THEMES.length).toBe(19);

    const seenIds = new Set<string>();
    for (const theme of SOCLENS_THEMES) {
      expect(theme.id).toMatch(/^[a-z0-9][a-z0-9_-]{1,47}$/);
      expect(seenIds.has(theme.id), `Duplicate theme id ${theme.id}`).toBe(false);
      seenIds.add(theme.id);
    }

    for (const theme of SOCLENS_THEMES) {
      const merged = { ...rootVars, ...(theme.vars ?? {}) };
      const getColor = (k: string) => {
        const parsed = parseColor(resolveCssVar(merged, k));
        expect(parsed, `Missing color ${k} on theme ${theme.id}`).not.toBeNull();
        return parsed!;
      };

      const bgCanvas = getColor("--bg-canvas");
      const bgSurface = getColor("--bg-surface");
      const bgBar = getColor("--bg-bar");
      const bgDeep = getColor("--bg-deep");
      const bgPanel = getColor("--bg-panel");
      const bgTable = getColor("--bg-table");
      const bgActive = getColor("--bg-active");

      const fgText = getColor("--text");
      const fgBright = getColor("--text-bright");
      const fgMuted = getColor("--text-muted");
      const fgDim = getColor("--text-dim");

      for (const [bgName, bg] of [
        ["canvas", bgCanvas],
        ["surface", bgSurface],
        ["bar", bgBar],
        ["deep", bgDeep],
        ["panel", bgPanel],
        ["table", bgTable],
      ] as const) {
        expect(
          contrastRatio(fgText, bg),
          `${theme.id} --text on ${bgName}`,
        ).toBeGreaterThanOrEqual(4.5);
        expect(
          contrastRatio(fgMuted, bg),
          `${theme.id} --text-muted on ${bgName}`,
        ).toBeGreaterThanOrEqual(4.5);
        expect(
          contrastRatio(fgDim, bg),
          `${theme.id} --text-dim on ${bgName}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
      expect(
        contrastRatio(fgBright, bgActive),
        `${theme.id} --text-bright on active`,
      ).toBeGreaterThanOrEqual(4.5);

      const primaryBg = getColor("--btn-primary-bg");
      const primaryFg = getColor("--btn-primary-fg");
      expect(
        contrastRatio(primaryFg, primaryBg),
        `${theme.id} primary button fg/bg`,
      ).toBeGreaterThanOrEqual(4.5);

      const accent = getColor("--accent");
      const borderStrong = getColor("--border-strong");
      expect(
        contrastRatio(borderStrong, bgSurface),
        `${theme.id} --border-strong on surface`,
      ).toBeGreaterThanOrEqual(3.0);
      expect(
        contrastRatio(borderStrong, bgDeep),
        `${theme.id} --border-strong on deep`,
      ).toBeGreaterThanOrEqual(3.0);
      for (const [bgName, bg] of [
        ["canvas", bgCanvas],
        ["surface", bgSurface],
        ["bar", bgBar],
        ["deep", bgDeep],
      ] as const) {
        expect(
          contrastRatio(accent, bg),
          `${theme.id} --accent on ${bgName}`,
        ).toBeGreaterThanOrEqual(3.0);
      }

      for (const [fgKey, bgKey] of [
        ["--ok-bright", "--ok-bg"],
        ["--warn-bright", "--warn-bg"],
        ["--danger-bright", "--danger-bg"],
        ["--cyan-bright", "--cyan-bg"],
        ["--purple", "--purple-bg"],
      ] as const) {
        const badgeFg = getColor(fgKey);
        const badgeBg = composite(getColor(bgKey), bgSurface);
        expect(
          contrastRatio(badgeFg, badgeBg),
          `${theme.id} ${fgKey} on ${bgKey}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("promotes Cyberpunk Pulse as default, preserves classic navy as soclens-navy, and keeps isSafeCssColorValue strict", () => {
    const cyberpunk = getThemeById("default");
    const cyberpunkDef = getThemeDefinitionById("default");
    expect(cyberpunk.name).toBe("Cyberpunk Pulse");
    expect(cyberpunk.category).toBe("cyberpunk");
    expect(cyberpunk.mode).toBe("dark");
    expect(cyberpunkDef.tokens["--bg-deep"]).toBe("#050507");
    expect(cyberpunkDef.tokens["--bg-canvas"]).toBe("#0e0e12");
    expect(cyberpunkDef.tokens["--bg-surface"]).toBe("#16161d");
    expect(cyberpunkDef.tokens["--bg-panel"]).toBe("#15151b");
    expect(cyberpunkDef.tokens["--text-bright"]).toBe("#ffffff");
    expect(cyberpunkDef.tokens["--text"]).toBe("#eceef2");
    expect(cyberpunkDef.tokens["--text-muted"]).toBe("#a8acb8");
    expect(cyberpunkDef.tokens["--text-dim"]).toBe("#9196a6");
    expect(cyberpunkDef.tokens["--accent"]).toBe("#ff5ec4");
    expect(cyberpunkDef.tokens["--accent-secondary"]).toBe("#c084fc");
    expect(cyberpunkDef.tokens["--btn-primary-bg"]).toBe("#c91878");
    expect(cyberpunkDef.tokens["--btn-primary-fg"]).toBe("#ffffff");
    expect(cyberpunkDef.tokens["--bg-active"]).toBe("#1e1229");
    expect(cyberpunkDef.tokens["--border-strong"]).toBe("#8b64bd");

    const rootVars = loadRootVars();
    expect(rootVars["--bg-deep"]).toBe("#050507");
    expect(rootVars["--bg-canvas"]).toBe("#0e0e12");
    expect(rootVars["--bg-surface"]).toBe("#16161d");
    expect(rootVars["--bg-panel"]).toBe("#15151b");
    expect(rootVars["--accent"]).toBe("#ff5ec4");
    expect(rootVars["--accent-secondary"]).toBe("#c084fc");
    expect(rootVars["--btn-primary-bg"]).toBe("#c91878");
    expect(rootVars["--bg-active"]).toBe("#1e1229");

    const navy = getThemeById("soclens-navy");
    expect(navy.id).toBe("soclens-navy");
    expect(navy.mode).toBe("dark");
    expect(navy.vars?.["--bg-deep"]).toBe("#090d14");
    expect(navy.vars?.["--bg-canvas"]).toBe("#121a2a");
    expect(navy.vars?.["--bg-surface"]).toBe("#172136");
    expect(navy.vars?.["--accent"]).toBe("#549cff");

    expect(isSafeCssColorValue("#c084fc")).toBe(true);
    expect(isSafeCssColorValue("rgba(192, 132, 252, 0.15)")).toBe(true);
    expect(isSafeCssColorValue("hsl(270 80% 70% / 0.5)")).toBe(true);
    expect(isSafeCssColorValue("var(--bg-canvas)")).toBe(false);
    expect(isSafeCssColorValue("url(evil.png)")).toBe(false);
    expect(isSafeCssColorValue("color-mix(in oklab, white 10%, transparent)")).toBe(false);
    expect(isSafeCssColorValue("#050507; color: red")).toBe(false);
  });

  it("verifies Adaline 3-elevation CSS tokens, oklab hairline borders, and forced-colors fallbacks", () => {
    const indexCss = readUiSrcFile("index.css");
    expect(indexCss).toContain("--elev-shell:");
    expect(indexCss).toContain("--elev-sheet:");
    expect(indexCss).toContain("--elev-drawer:");
    expect(indexCss).toContain("--border-hairline:");
    expect(indexCss).toContain("color-mix(in oklab,");
    expect(indexCss).toContain("border-color: var(--border-hairline, currentColor);");
    expect(indexCss).toContain("@media (forced-colors: active)");
    expect(indexCss).toContain("--dock-offset-bottom: 80px;");
    expect(indexCss).toContain(".sl-toast-stack");
  });

  it("verifies Light Modern elevation, High Contrast AAA, and Aura Dark theme signatures", () => {
    const lightModern = getThemeById("github-light");
    expect(lightModern.mode).toBe("light");
    expect(lightModern.vars?.["--bg-deep"]).toBe("#edf1f5");
    expect(lightModern.vars?.["--bg-canvas"]).toBe("#ffffff");
    expect(lightModern.vars?.["--bg-surface"]).not.toBe(lightModern.vars?.["--bg-canvas"]);
    expect(lightModern.vars?.["--bg-hover"]).not.toBe(lightModern.vars?.["--bg-surface"]);

    const auraDark = getThemeById("aura-dark");
    expect(auraDark.id).toBe("aura-dark");
    expect(auraDark.mode).toBe("dark");
    expect(auraDark.category).toBe("cyberpunk");

    const highContrast = getThemeById("high-contrast");
    expect(highContrast.id).toBe("high-contrast");
    expect(highContrast.mode).toBe("dark");
    const hcRatio = contrastRatio(
      parseColor(highContrast.vars!["--text"])!,
      parseColor(highContrast.vars!["--bg-canvas"])!,
    );
    expect(hcRatio).toBeGreaterThanOrEqual(7.0);

    applyTheme("high-contrast");
    expect(document.documentElement.getAttribute("data-theme")).toBe("high-contrast");
    expect(document.documentElement.getAttribute("data-theme-mode")).toBe("dark");

    applyTheme("github-light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("github-light");
    expect(document.documentElement.getAttribute("data-theme-mode")).toBe("light");

    applyTheme("default");
    expect(document.documentElement.getAttribute("data-theme")).toBeNull();
    expect(document.documentElement.getAttribute("data-theme-mode")).toBe("dark");
  });

  it("renders dark-styled Checkbox with indeterminate sync and QueueTable elevation surface", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <Checkbox aria-label="Row select" checked={false} indeterminate={false} onChange={onChange} />,
    );
    const box = screen.getByRole("checkbox", { name: "Row select" }) as HTMLInputElement;
    expect(box.className).toContain("sl-checkbox");
    expect(box.className).toContain("bg-deep");
    expect(box.className).toContain("border-border-strong");
    expect(box.className).toContain("checked:bg-primary");
    expect(box.className).toContain("focus-visible:ring-2");
    expect(box.className).not.toContain("bg-white");
    expect(box.indeterminate).toBe(false);

    rerender(<Checkbox aria-label="Row select" checked={false} indeterminate onChange={onChange} />);
    expect(box.indeterminate).toBe(true);
    fireEvent.click(box);
    expect(onChange).toHaveBeenCalledTimes(1);

    const items = [
      makeQueueItem("a1", "ES-101", "Encoded PowerShell"),
      makeQueueItem("a2", "ES-102", "LSASS Handle Open"),
    ];
    const { container } = render(
      <QueueTable
        items={items} totalItemCount={2} selectedAlert={null}
        checkedIds={new Set(["a1"])} checkedAlerts={[items[0]]}
        providers={DEFAULT_BUILT_IN_PROVIDERS} visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable" sortKey="time" sortDir="desc" syncing={false}
        onSelectAlert={vi.fn()} onToggleChecked={vi.fn()} onToggleAllVisible={vi.fn()}
        onClearChecked={vi.fn()} onSort={vi.fn()} onCorrelateSelected={vi.fn()}
        onOpenBulkCloseout={vi.fn()} onBulkAssignToSelf={async () => {}}
        onRefreshQueue={vi.fn()} onOpenView={vi.fn()}
      />,
    );

    const scrollWrap = container.firstElementChild as HTMLElement;
    expect(scrollWrap.className).toContain("bg-transparent");
    expect(scrollWrap.className).not.toContain("bg-deep");
    const surface = container.querySelector(".sl-table-surface");
    expect(surface).not.toBeNull();
    expect(surface?.className).toContain("bg-transparent");

    const selectAll = screen.getByRole("checkbox", {
      name: "Select all visible alerts",
    }) as HTMLInputElement;
    expect(selectAll.indeterminate).toBe(true);
    expect(selectAll.checked).toBe(false);
  });

  it("verifies UI focus-visible rings and CSS rules", () => {
    render(
      <div>
        <Button>Action</Button>
        <Input aria-label="Text input" />
        <Textarea aria-label="Notes input" />
        <Switch aria-label="Toggle switch" />
        <Tabs defaultValue="a">
          <TabsList>
            <TabsTrigger value="a">Tab A</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>,
    );

    expect(screen.getByRole("button", { name: "Action" }).className).toContain("focus-visible:ring-2");
    expect(screen.getByRole("textbox", { name: "Text input" }).className).toContain("focus-visible:ring-2");
    expect(screen.getByRole("textbox", { name: "Notes input" }).className).toContain("focus-visible:ring-2");
    expect(screen.getByRole("switch", { name: "Toggle switch" }).className).toContain("focus-visible:ring-2");
    expect(screen.getByRole("tab", { name: "Tab A" }).className).toContain("focus-visible:ring-2");

    const { container: triageContainer } = render(
      <AiTriageCloseoutCard
        alert={makeQueueItem("a3", "ES-103", "Lateral Movement")}
        similarAlerts={[]}
        triaging={false}
        onRunAiTriage={async () => {}}
      />,
    );
    const notesBox = triageContainer.querySelector('[data-testid="synced-notes-section"]');
    expect(notesBox?.className).toContain("bg-surface/85");
    expect(notesBox?.className).not.toContain("border-border");

    const indexCssRaw = readUiSrcFile("index.css");
    const themeOverridesCssRaw = readUiSrcFile("themes/theme_overrides.css");
    const selectTsxRaw = readUiSrcFile("components/ui/select.tsx");
    expect(indexCssRaw).toContain('input[type="checkbox"]');
    expect(indexCssRaw).toContain("background-color: var(--bg-deep)");
    expect(indexCssRaw).toContain("color-scheme: dark;");
    expect(indexCssRaw).toContain("color-scheme: light;");
    expect(indexCssRaw).toContain("select option");
    expect(selectTsxRaw).toContain("sl-select-content");
    expect(selectTsxRaw).toContain("SelectScrollUpButton");
    expect(selectTsxRaw).toContain("SelectScrollDownButton");
    expect(selectTsxRaw).toContain("data-[highlighted]:bg-accent-active");
    expect(themeOverridesCssRaw).toContain('[data-theme="high-contrast"]');
    expect(themeOverridesCssRaw).toContain('[data-theme-mode="light"] .sl-table-surface');
  });

  it("enforces Personal vs Admin RBAC lock boundaries, zero masked secret clobbering, and safe DOM/URL hygiene", () => {
    const items: SanitizedSettingItem[] = [
      {
        key: "splunk_token",
        category: "splunk",
        label: "Splunk Token",
        secret: true,
        value_type: "string",
        value: "********",
        configured: true,
        source: "db_admin",
        description: "Locked admin token",
        choices: [],
        locked: true,
        locked_for_analysts: true,
        db_controlled: true,
      },
      {
        key: "rf_api_token",
        category: "splunk",
        label: "Personal Token",
        secret: true,
        value_type: "string",
        value: "********",
        configured: true,
        source: "local_vault",
        description: "Editable personal secret",
        choices: [],
        locked: false,
      },
    ];

    const initial = buildInitialSettingsDraft(items);
    expect(initial.splunk_token).toBe("");
    expect(initial.rf_api_token).toBe("");

    const personalAttempt = computeDirtySettingUpdates(
      items,
      { splunk_token: "attacker_override", rf_api_token: "********" },
      initial,
      ["splunk_token"],
      { allowLocked: false },
    );
    expect(personalAttempt.updates).toEqual({});
    expect(personalAttempt.effectiveClearKeys).toEqual([]);
    expect(personalAttempt.dirtyCount).toBe(0);

    const payload: StructuredSettingsPayload = {
      categories: [{ id: "splunk", label: "Splunk Core/ES" }],
      settings: items,
      active_profile: "default",
      target_profile: "default",
      profiles: ["default"],
      settings_path: "local-vault://default",
      encryption_summary: "Argon2id",
    };

    render(
      <SettingsCategoryPanel
        data={payload}
        selectedCat="splunk"
        searchQuery=""
        draft={initial}
        clearKeys={[]}
        showSecrets={false}
        saving={false}
        allowLocked={false}
        activeThemeId="default"
        preferences={{
          minimize_to_tray: true, quit_on_close: false, desktop_notifications: true,
          timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true,
        }}
        policy={{
          kill_switch_engaged: false, max_tool_steps: 10, learning_mode: "manual",
          env_tenant_fields: ["tenant"],
        }}
        branding={{
          app_title: "SOCLens", subtitle: "Native", logo_text: "SL",
          accent_color: "#549cff", banner_text: "", banner_tone: "info",
        }}
        settings={{
          splunk_base_url: "", splunk_verify_ssl: true, splunk_ca_bundle: "",
          s1_base_url: "", s1_verify_ssl: true, rf_base_url: "", llm_provider: "ollama",
          llm_base_url: "", llm_model: "", copilot_transport: "graph",
          copilot_tenant_id: "", copilot_client_id: "", pam_provider: "none",
          pam_url: "", pam_mount: "secret", custom_fields: {},
        }}
        onChangeDraft={vi.fn()}
        onClearKey={vi.fn()}
        onSaveStructured={async () => {}}
        onResetCategory={async () => {}}
        onAppliedBootstrap={async () => {}}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={async () => {}}
        onSettingsUpdated={async () => {}}
        onStatus={vi.fn()}
      />,
    );

    const inputs = screen.getAllByPlaceholderText(/Configured/i) as HTMLInputElement[];
    expect(inputs[0].disabled).toBe(true);
    expect(inputs[1].disabled).toBe(false);

    const { container: cbHost } = render(
      <Checkbox aria-label="Force type guard" {...({ type: "text" } as Record<string, unknown>)} />,
    );
    expect((cbHost.querySelector("input") as HTMLInputElement).type).toBe("checkbox");
    const indexCss = readUiSrcFile("index.css");
    expect(indexCss).toContain('@import "tailwindcss";');
    expect(indexCss).toContain("@theme inline");
    expect(indexCss).toContain("@custom-variant dark");
    expect(indexCss).toContain("color-mix(in srgb,");

    const forbidden = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "eval(", "new Function(", "http://", "https://"];
    const sourceModules = [
      "index.css",
      "main.tsx",
      "components/ui/checkbox.tsx",
      "themes/theme_overrides.css",
      "themes/oklchEngine.ts",
      "themes/presets.ts",
      "themes/themeRegistry.ts",
      "components/redesign/keybindingsStore.ts",
      "components/redesign/toastStore.ts",
      "components/redesign/ToastStackOverlay.tsx",
      "components/ui/select.tsx",
      "views/settings/AppearanceSection.tsx",
      "views/settings/ThemePreviewCard.tsx",
      "views/SettingsView.tsx",
      "views/settings/SettingsSectionRouter.tsx",
      "views/admin/AiPolicyPanel.tsx",
      "views/queue/AiTriageCloseoutCard.tsx",
      "views/settings/SettingsCategoryPanel.tsx",
      "views/settings/UserProfileSection.tsx",
      "views/settings/DatabaseSettingsSection.tsx",
    ];
    for (const rel of sourceModules) {
      const content = readUiSrcFile(rel);
      expect(content.length, `Empty source read for ${rel}`).toBeGreaterThan(100);
      for (const pat of forbidden) {
        expect(content, `Forbidden '${pat}' in ${rel}`).not.toContain(pat);
      }
    }
  });
});
