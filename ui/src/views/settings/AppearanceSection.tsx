import { useState } from "react";
import { Check, Copy, ClipboardPaste, Minus, Plus, RotateCcw, Sparkles } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import {
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
  formatZoomPercent,
  stepUiZoom,
  TEXT_SCALE_PRESETS,
  UI_ZOOM_STEPS,
} from "../../lib/uiZoom";
import { cn } from "../../lib/utils";
import {
  buildCustomThemeDefinition,
  CUSTOM_THEME_ID,
  DEFAULT_CUSTOM_SEED,
  getAllThemeDefinitions,
  getThemeDefinitionById,
  isStrictHex6,
  parseCustomThemeSeedJson,
  type CustomThemeSeed,
  type ThemeCategory,
} from "../../themes";
import { evaluateThemeContrast } from "../../themes/contrast";
import type { AppPreferences, ThemeAppearanceControls } from "../../types";
import { SettingsGroup, SettingsSectionHeader } from "./SettingsLayoutPrimitives";
import { ThemePreviewCard } from "./ThemePreviewCard";

type CategoryFilter = "all" | ThemeCategory;

const CATEGORY_TABS: ReadonlyArray<{ id: CategoryFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "cyberpunk", label: "Cyberpunk & Neon" },
  { id: "ide", label: "IDE & SOC" },
  { id: "light", label: "Light" },
  { id: "stylized", label: "Stylized" },
];

interface AppearanceSectionProps {
  activeThemeId: string;
  isAdmin?: boolean;
  themeControls?: ThemeAppearanceControls;
  preferences?: AppPreferences;
  uiZoom?: number;
  textScale?: number;
  onSelectTheme: (id: string) => void;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSaveDesktopPrefs?: (prefs: AppPreferences) => Promise<boolean | void>;
}

export function AppearanceSection({
  activeThemeId,
  themeControls,
  uiZoom = DEFAULT_UI_ZOOM,
  textScale = DEFAULT_TEXT_SCALE,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
}: AppearanceSectionProps) {
  const [category, setCategory] = useState<CategoryFilter>("all");
  const [copied, setCopied] = useState(false);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteDraft, setPasteDraft] = useState("");
  const [pasteError, setPasteError] = useState("");

  const themes = themeControls?.allThemes ?? getAllThemeDefinitions();
  const darkThemes = themes.filter((t) => t.mode === "dark");
  const lightThemes = themes.filter((t) => t.mode === "light");
  const customSeed: CustomThemeSeed = themeControls?.customSeed ?? DEFAULT_CUSTOM_SEED;
  const customDef = buildCustomThemeDefinition(customSeed);
  const activeDef =
    activeThemeId === CUSTOM_THEME_ID ? customDef : getThemeDefinitionById(activeThemeId);

  const visibleThemes =
    category === "all" ? themes : themes.filter((t) => t.category === category);
  const followOs = Boolean(themeControls?.followOsAppearance);
  const contrastSummary = evaluateThemeContrast(customDef.tokens);

  const updateSeed = (patch: Partial<CustomThemeSeed>) => {
    const rawContrast = patch.contrast ?? customSeed.contrast;
    const next: CustomThemeSeed = {
      ...customSeed,
      ...patch,
      contrast: Number.isFinite(rawContrast) ? Math.max(0, Math.min(100, Math.round(rawContrast))) : customSeed.contrast,
    };
    if (!isStrictHex6(next.base) || !isStrictHex6(next.accent)) return;
    if (themeControls?.onUpdateCustomSeed) {
      void themeControls.onUpdateCustomSeed(next, true);
    } else {
      onSelectTheme(CUSTOM_THEME_ID);
    }
  };

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard?.writeText(JSON.stringify(customSeed));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* ignore clipboard errors in headless environments */
    }
  };

  const handleApplyPastedJson = () => {
    const parsed = parseCustomThemeSeedJson(pasteDraft);
    if (!parsed) {
      setPasteError('Expected JSON like {"mode":"dark","base":"#15141b","accent":"#a277ff","contrast":55}');
      return;
    }
    setPasteError("");
    setPasteOpen(false);
    setPasteDraft("");
    updateSeed(parsed);
  };

  return (
    <div className="space-y-4">
      <SettingsSectionHeader
        title="Appearance"
        description="Personalize SOCLens with curated OKLCH themes or build your own live palette."
        badge={
          <Badge variant="cyan">
            {activeDef.mode.toUpperCase()} · {activeDef.name}
          </Badge>
        }
      />

      <SettingsGroup
        title={`Themes (${themes.length} Presets + Custom)`}
        description="Select a theme manually or sync automatically with your operating system appearance."
        actions={
          themeControls && (
            <div
              className="flex items-center gap-1 rounded-md border border-border bg-deep p-0.5 text-[11px]"
              role="radiogroup"
              aria-label="Theme selection mode"
              data-testid="os-appearance-sync-card"
            >
              <button
                type="button"
                role="radio"
                aria-checked={!followOs}
                onClick={() =>
                  void themeControls.onUpdateOsSync(
                    false,
                    themeControls.preferredDarkTheme,
                    themeControls.preferredLightTheme,
                  )
                }
                className={cn(
                  "rounded px-2.5 py-1 font-medium transition-colors",
                  !followOs
                    ? "bg-accent-active text-bright"
                    : "text-muted-foreground hover:text-bright",
                )}
              >
                Manual
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={followOs}
                data-testid="follow-os-appearance-switch"
                onClick={() =>
                  void themeControls.onUpdateOsSync(
                    true,
                    themeControls.preferredDarkTheme,
                    themeControls.preferredLightTheme,
                  )
                }
                className={cn(
                  "rounded px-2.5 py-1 font-medium transition-colors",
                  followOs
                    ? "bg-accent-active text-bright"
                    : "text-muted-foreground hover:text-bright",
                )}
              >
                Sync with system
              </button>
            </div>
          )
        }
      >
        {themeControls && followOs && (
          <div className="grid grid-cols-1 gap-3 border-b border-border/60 bg-deep/40 px-4 py-3 sm:grid-cols-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted-foreground">Preferred Dark Theme</span>
              <Select
                value={themeControls.preferredDarkTheme}
                onValueChange={(v) =>
                  void themeControls.onUpdateOsSync(true, v, themeControls.preferredLightTheme)
                }
              >
                <SelectTrigger className="text-xs" aria-label="Preferred Dark Theme">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {darkThemes.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted-foreground">Preferred Light Theme</span>
              <Select
                value={themeControls.preferredLightTheme}
                onValueChange={(v) =>
                  void themeControls.onUpdateOsSync(true, themeControls.preferredDarkTheme, v)
                }
              >
                <SelectTrigger className="text-xs" aria-label="Preferred Light Theme">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {lightThemes.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
          </div>
        )}

        <div className="space-y-3 p-4">
          {/* Category filter pills */}
          <div
            className="flex flex-wrap items-center gap-1.5"
            role="group"
            aria-label="Filter themes by category"
          >
            {CATEGORY_TABS.map((tab) => {
              const count =
                tab.id === "all"
                  ? themes.length
                  : themes.filter((t) => t.category === tab.id).length;
              const active = category === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setCategory(tab.id)}
                  className={cn(
                    "rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors",
                    active
                      ? "border-accent-brand bg-accent-active text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {tab.label} ({count})
                </button>
              );
            })}
          </div>

          {/* Postman + Langdock 3-column miniature window grid */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {visibleThemes.map((t) => (
              <ThemePreviewCard
                key={t.id}
                theme={t}
                selected={activeThemeId === t.id}
                onSelect={onSelectTheme}
              />
            ))}
            {category === "all" && (
              <ThemePreviewCard
                theme={customDef}
                selected={activeThemeId === CUSTOM_THEME_ID}
                isCustom
                onSelect={onSelectTheme}
              />
            )}
          </div>

          {/* Inline 3-seed OKLCH Custom Theme studio (shown when Custom is active) */}
          {activeThemeId === CUSTOM_THEME_ID && (
            <div
              className="space-y-3 rounded-lg border border-accent-brand/50 bg-deep/60 p-3.5"
              data-testid="custom-oklch-panel"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
                  <span className="text-xs font-semibold text-bright">
                    Custom OKLCH Theme
                  </span>
                  <Badge variant={contrastSummary.allPassed ? "ok" : "warn"}>
                    {contrastSummary.allPassed
                      ? "WCAG AA Verified"
                      : `${contrastSummary.passingCount}/${contrastSummary.checks.length} Contrast`}
                  </Badge>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button type="button" size="xs" variant="outline" onClick={() => void handleCopyJson()}>
                    {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copied ? "Copied" : "Copy JSON"}
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => {
                      setPasteOpen((v) => !v);
                      setPasteError("");
                    }}
                  >
                    <ClipboardPaste className="h-3 w-3" />
                    Paste JSON
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                <div className="space-y-1">
                  <span className="block text-[11px] font-medium text-muted-foreground">Mode</span>
                  <div className="flex gap-1">
                    {(["dark", "light"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        aria-pressed={customSeed.mode === m}
                        onClick={() => updateSeed({ mode: m })}
                        className={cn(
                          "flex-1 rounded border px-2 py-1 text-xs capitalize transition-colors",
                          customSeed.mode === m
                            ? "border-accent-brand bg-accent-active font-semibold text-bright"
                            : "border-border bg-surface text-muted-foreground hover:text-bright",
                        )}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                </div>

                <label className="space-y-1">
                  <span className="block text-[11px] font-medium text-muted-foreground">
                    Base Surface
                  </span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="color"
                      aria-label="Custom base color"
                      value={customSeed.base}
                      onChange={(e) => updateSeed({ base: e.target.value })}
                      className="h-7 w-8 cursor-pointer rounded border border-border bg-transparent p-0.5"
                    />
                    <Input
                      value={customSeed.base}
                      aria-label="Custom base hex"
                      onChange={(e) => {
                        if (isStrictHex6(e.target.value)) updateSeed({ base: e.target.value });
                      }}
                      className="h-7 font-mono text-xs"
                    />
                  </div>
                </label>

                <label className="space-y-1">
                  <span className="block text-[11px] font-medium text-muted-foreground">
                    Accent Color
                  </span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="color"
                      aria-label="Custom accent color"
                      value={customSeed.accent}
                      onChange={(e) => updateSeed({ accent: e.target.value })}
                      className="h-7 w-8 cursor-pointer rounded border border-border bg-transparent p-0.5"
                    />
                    <Input
                      value={customSeed.accent}
                      aria-label="Custom accent hex"
                      onChange={(e) => {
                        if (isStrictHex6(e.target.value)) updateSeed({ accent: e.target.value });
                      }}
                      className="h-7 font-mono text-xs"
                    />
                  </div>
                </label>

                <label className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-medium text-muted-foreground">Contrast</span>
                    <span className="font-mono text-bright">{customSeed.contrast}</span>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={100}
                    step={5}
                    aria-label="Custom theme contrast"
                    value={customSeed.contrast}
                    onChange={(e) => updateSeed({ contrast: Number(e.target.value) })}
                    className="mt-1.5 w-full accent-accent-brand"
                  />
                </label>
              </div>

              {pasteOpen && (
                <div className="space-y-1.5 border-t border-border/60 pt-2.5">
                  <div className="flex items-center gap-2">
                    <Input
                      value={pasteDraft}
                      onChange={(e) => setPasteDraft(e.target.value)}
                      placeholder='{"mode":"dark","base":"#15141b","accent":"#a277ff","contrast":55}'
                      aria-label="Paste custom theme JSON"
                      className="h-7 font-mono text-xs"
                    />
                    <Button type="button" size="xs" onClick={handleApplyPastedJson}>
                      Apply
                    </Button>
                  </div>
                  {pasteError && <p className="text-[11px] text-danger-bright">{pasteError}</p>}
                </div>
              )}
            </div>
          )}
        </div>
      </SettingsGroup>

      {/* Display Zoom & Text Size */}
      <SettingsGroup
        title="Display Zoom & Text Size"
        description="Scale the desktop interface or text independently. Shortcuts: Ctrl/Cmd +/-/0."
        actions={
          <div className="flex items-center gap-1.5">
            <Badge variant="cyan">
              Zoom {formatZoomPercent(uiZoom)} · Text {formatZoomPercent(textScale)}
            </Badge>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={uiZoom === DEFAULT_UI_ZOOM && textScale === DEFAULT_TEXT_SCALE}
              onClick={() => onResetDisplayScale?.()}
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </Button>
          </div>
        }
      >
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-foreground">Interface Zoom</span>
            <div className="flex flex-wrap items-center gap-1">
              <Button
                type="button"
                size="xs"
                variant="outline"
                aria-label="Zoom out"
                disabled={uiZoom <= UI_ZOOM_STEPS[0]}
                onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, -1))}
              >
                <Minus className="h-3 w-3" />
              </Button>
              {UI_ZOOM_STEPS.map((step) => (
                <button
                  key={step}
                  type="button"
                  aria-pressed={Math.abs(uiZoom - step) < 0.005}
                  onClick={() => onChangeUiZoom?.(step)}
                  className={cn(
                    "rounded border px-2 py-0.5 font-mono text-[11px] transition-colors",
                    Math.abs(uiZoom - step) < 0.005
                      ? "border-accent-brand bg-accent-active font-semibold text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {formatZoomPercent(step)}
                </button>
              ))}
              <Button
                type="button"
                size="xs"
                variant="outline"
                aria-label="Zoom in"
                disabled={uiZoom >= UI_ZOOM_STEPS[UI_ZOOM_STEPS.length - 1]}
                onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, 1))}
              >
                <Plus className="h-3 w-3" />
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/50 pt-3">
            <span className="text-xs font-medium text-foreground">Text Size</span>
            <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Text size presets">
              {TEXT_SCALE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  aria-pressed={Math.abs(textScale - preset.scale) < 0.005}
                  onClick={() => onChangeTextScale?.(preset.scale)}
                  className={cn(
                    "rounded border px-2.5 py-0.5 text-[11px] transition-colors",
                    Math.abs(textScale - preset.scale) < 0.005
                      ? "border-accent-brand bg-accent-active font-semibold text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      </SettingsGroup>
    </div>
  );
}
