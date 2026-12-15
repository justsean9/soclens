import { useState } from "react";
import { Minus, Plus, RotateCcw, Search, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import {
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
  formatZoomPercent,
  stepUiZoom,
  TEXT_SCALE_PRESETS,
  UI_ZOOM_STEPS,
} from "../../lib/uiZoom";
import { cn } from "../../lib/utils";
import { getAllThemeDefinitions, getThemeById } from "../../themes";
import type { ThemeCategory } from "../../themes/themeSchema";
import type { AppPreferences, CustomThemeControls } from "../../types";
import { CustomThemeBuilder } from "./CustomThemeBuilder";

type StyleFilter = "all" | ThemeCategory | "custom";

const STYLE_FILTERS: ReadonlyArray<{ id: StyleFilter; label: string }> = [
  { id: "all", label: "All Styles" },
  { id: "editor", label: "Editor & IDE" },
  { id: "gaming", label: "Gaming" },
  { id: "scifi", label: "Sci-Fi & Pop" },
  { id: "retro", label: "Retro & CRT" },
  { id: "creative", label: "Originals" },
];

interface AppearanceSectionProps {
  activeThemeId: string;
  isAdmin?: boolean;
  themeControls?: CustomThemeControls;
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
  isAdmin = false,
  themeControls,
  uiZoom = DEFAULT_UI_ZOOM,
  textScale = DEFAULT_TEXT_SCALE,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
}: AppearanceSectionProps) {
  const [themeFilter, setThemeFilter] = useState<"all" | "dark" | "light">("all");
  const [styleFilter, setStyleFilter] = useState<StyleFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [previewEnv, setPreviewEnv] = useState("splunk_es");

  const activeTheme = getThemeById(activeThemeId);
  const themes = themeControls?.allThemes ?? getAllThemeDefinitions();
  const darkThemes = themes.filter((t) => t.mode === "dark");
  const lightThemes = themes.filter((t) => t.mode === "light");
  const hasCustomThemes = themes.some((t) => t.scope !== "builtin");
  const q = searchQuery.trim().toLowerCase();

  const filteredThemes = themes.filter((t) => {
    if (themeFilter !== "all" && t.mode !== themeFilter) return false;
    if (styleFilter === "custom") {
      if (t.scope === "builtin") return false;
    } else if (styleFilter !== "all") {
      if ((t.category ?? "editor") !== styleFilter) return false;
    }
    if (q) {
      const hay = `${t.name} ${t.id} ${t.description} ${t.category ?? ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const visibleStyleFilters = hasCustomThemes
    ? [...STYLE_FILTERS, { id: "custom" as const, label: "Custom" }]
    : STYLE_FILTERS;

  return (
    <div className="space-y-3">
      <Card className="sl-card space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-xs text-bright">
              UI Color Theme ({themes.length} Themes)
            </strong>
            <div className="text-[0.6875rem] text-muted-foreground">
              Editor, Gaming, Sci-Fi, Retro, Light, High-Contrast, and Original SOCLens themes apply live across all views.
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="flex items-center gap-1" role="group" aria-label="Filter themes by mode">
              {(
                [
                  ["all", `All (${themes.length})`],
                  ["dark", `Dark (${darkThemes.length})`],
                  ["light", `Light (${lightThemes.length})`],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={themeFilter === id}
                  onClick={() => setThemeFilter(id)}
                  className={cn(
                    "rounded border px-2 py-0.5 text-[0.65625rem] font-medium transition-colors",
                    themeFilter === id
                      ? "border-accent-brand bg-accent-active text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
            <Badge variant="cyan">{activeTheme.mode.toUpperCase()} • {activeTheme.name}</Badge>
          </div>
        </div>

        {/* Search + Style Category Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-dim" />
            <Input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search themes"
              placeholder="Search themes by name, game, or style..."
              className="h-7 pl-7 pr-7 text-[0.6875rem] [&::-webkit-search-cancel-button]:hidden"
            />
            {searchQuery && (
              <button
                type="button"
                aria-label="Clear theme search"
                onClick={() => setSearchQuery("")}
                className="absolute right-1 top-1/2 inline-flex h-5 w-5 -translate-y-1/2 items-center justify-center rounded text-dim hover:bg-hover hover:text-bright"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter themes by style">
            {visibleStyleFilters.map((f) => (
              <button
                key={f.id}
                type="button"
                aria-pressed={styleFilter === f.id}
                onClick={() => setStyleFilter(f.id)}
                className={cn(
                  "rounded border px-2 py-0.5 text-[0.65625rem] font-medium transition-colors",
                  styleFilter === f.id
                    ? "border-accent-brand bg-accent-active text-bright"
                    : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {filteredThemes.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed border-border bg-deep/60 py-6 text-center">
            <span className="text-xs text-muted-foreground">
              No themes match your current search or filter.
            </span>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                setThemeFilter("all");
                setStyleFilter("all");
                setSearchQuery("");
              }}
            >
              Reset filters
            </Button>
          </div>
        ) : (
          <div className="sl-scroll-thin grid max-h-80 grid-cols-1 gap-1.5 overflow-y-auto pt-1 sm:grid-cols-2 lg:grid-cols-3">
            {filteredThemes.map((t) => {
              const selected = t.id === activeThemeId;
              const swatchSurface = t.tokens["--bg-surface"] ?? "#151e31";
              const swatchAccent = t.tokens["--accent"] ?? "#549cff";
              const swatchOk = t.tokens["--ok"] ?? "#3fb950";
              return (
                <button
                  key={t.id}
                  type="button"
                  title={t.description}
                  data-testid={`theme-card-${t.id}`}
                  onClick={() => onSelectTheme(t.id)}
                  className={cn(
                    "flex items-center justify-between gap-1.5 rounded border px-2 py-1.5 text-left text-[0.6875rem] transition-colors",
                    selected
                      ? "border-accent-brand bg-accent-active font-semibold text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    <span className="flex shrink-0 items-center -space-x-1" aria-hidden="true">
                      <span
                        className="h-2.5 w-2.5 rounded-full border border-border/70"
                        style={{ backgroundColor: swatchSurface }}
                      />
                      <span
                        className="h-2.5 w-2.5 rounded-full border border-border/70"
                        style={{ backgroundColor: swatchAccent }}
                      />
                      <span
                        className="h-2.5 w-2.5 rounded-full border border-border/70"
                        style={{ backgroundColor: swatchOk }}
                      />
                    </span>
                    <span className="truncate">{t.name}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[0.5625rem] uppercase opacity-75">
                    {t.scope === "builtin" ? t.mode : t.scope}
                  </span>
                </button>
              );
            })}
          </div>
        )}

        {/* Live Theme Preview Card using index.css .theme-preview-* classes */}
        <div className="theme-preview-grid">
          <div className="theme-preview-frame">
            <div className="theme-preview-head">
              <span>Live Theme Preview: {activeTheme.name}</span>
              <span className="theme-preview-pill">{activeTheme.id}</span>
            </div>
            <div className="theme-preview-body">
              <div className="theme-preview-sidebar">
                <div className="theme-preview-item active"># general-hunt</div>
                <div className="theme-preview-item"># es-notables</div>
                <div className="theme-preview-item"># s1-edr-triage</div>
              </div>
              <div className="theme-preview-main">
                <div className="space-y-1.5">
                  <div className="theme-preview-bubble user">
                    Investigate encoded PowerShell on win-wks-042.contoso.example
                  </div>
                  <div className="theme-preview-bubble">
                    Correlated 3 Splunk ES notables + SentinelOne process tree.
                    <div className="theme-preview-pill-row mt-1 justify-between">
                      <div className="flex items-center gap-1">
                        <span className="theme-preview-pill bg-ok-bg text-ok-bright">splunk_es</span>
                        <span className="theme-preview-pill bg-cyan-bg text-cyan-bright">s1_dv</span>
                      </div>
                      <Select value={previewEnv} onValueChange={setPreviewEnv}>
                        <SelectTrigger
                          aria-label="Theme preview dropdown"
                          className="h-6 w-auto min-w-[140px] px-2 text-[0.625rem]"
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="splunk_es">Source: Splunk ES</SelectItem>
                          <SelectItem value="sentinel_one">Source: SentinelOne</SelectItem>
                          <SelectItem value="defender_xdr">Source: Defender XDR</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                </div>
                <div className="theme-preview-composer">
                  <span>Ask AI Threat Hunt...</span>
                  <span className="theme-preview-btn">Send</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </Card>

      <Card className="sl-card space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-xs text-bright">Display Zoom &amp; Text Size</strong>
            <div className="text-[0.6875rem] text-muted-foreground">
              Scale the entire SOCLens interface (<kbd className="font-mono">Ctrl/Cmd + +/-/0</kbd>) or adjust base text size independently.
            </div>
          </div>
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={() => {
              if (onResetDisplayScale) {
                onResetDisplayScale();
              } else {
                onChangeUiZoom?.(DEFAULT_UI_ZOOM);
                onChangeTextScale?.(DEFAULT_TEXT_SCALE);
              }
            }}
            disabled={
              Math.abs(uiZoom - DEFAULT_UI_ZOOM) < 0.001 &&
              Math.abs(textScale - DEFAULT_TEXT_SCALE) < 0.001
            }
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </Button>
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[0.6875rem] font-semibold text-muted-foreground">UI Zoom</span>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, -1))}
                disabled={uiZoom <= UI_ZOOM_STEPS[0]}
                aria-label="Zoom out"
              >
                <Minus className="h-3 w-3" />
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                className="min-w-[54px] font-mono"
                onClick={() => onChangeUiZoom?.(DEFAULT_UI_ZOOM)}
                title="Reset zoom to 100%"
              >
                {formatZoomPercent(uiZoom)}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, 1))}
                disabled={uiZoom >= UI_ZOOM_STEPS[UI_ZOOM_STEPS.length - 1]}
                aria-label="Zoom in"
              >
                <Plus className="h-3 w-3" />
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {UI_ZOOM_STEPS.map((step) => {
              const active = Math.abs(uiZoom - step) < 0.001;
              return (
                <button
                  key={step}
                  type="button"
                  onClick={() => onChangeUiZoom?.(step)}
                  className={cn(
                    "rounded border px-2 py-1 font-mono text-[0.6875rem] transition-colors",
                    active
                      ? "border-accent-brand bg-accent-active font-semibold text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {Math.round(step * 100)}%
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-1.5 pt-1">
          <div className="flex items-center justify-between">
            <span className="text-[0.6875rem] font-semibold text-muted-foreground">Text Size</span>
            <span className="font-mono text-[0.6875rem] text-muted-foreground">
              {Math.round(textScale * 100)}%
            </span>
          </div>
          <div className="grid grid-cols-5 gap-1.5">
            {TEXT_SCALE_PRESETS.map((preset) => {
              const active = Math.abs(textScale - preset.scale) < 0.001;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => onChangeTextScale?.(preset.scale)}
                  className={cn(
                    "rounded border px-2 py-1.5 text-center text-[0.6875rem] transition-colors",
                    active
                      ? "border-accent-brand bg-accent-active font-semibold text-bright"
                      : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>
        </div>
      </Card>

      {themeControls && (
        <>
          <Card className="sl-card space-y-3 p-4" data-testid="os-appearance-sync-card">
            <div className="flex items-center justify-between gap-2">
              <div>
                <strong className="text-xs text-bright">Follow OS Appearance</strong>
                <div className="text-[0.6875rem] text-muted-foreground">
                  Automatically switch between your preferred Dark and Light themes when OS mode
                  changes.
                </div>
              </div>
              <Switch
                checked={themeControls.followOsAppearance}
                onCheckedChange={(checked) =>
                  void themeControls.onUpdateOsSync(
                    checked,
                    themeControls.preferredDarkTheme,
                    themeControls.preferredLightTheme,
                  )
                }
                aria-label="Follow OS Appearance"
                data-testid="follow-os-appearance-switch"
              />
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="space-y-1 text-xs">
                <span className="text-muted-foreground">Preferred Dark Theme</span>
                <Select
                  value={themeControls.preferredDarkTheme}
                  onValueChange={(v) =>
                    void themeControls.onUpdateOsSync(
                      themeControls.followOsAppearance,
                      v,
                      themeControls.preferredLightTheme,
                    )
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
                    void themeControls.onUpdateOsSync(
                      themeControls.followOsAppearance,
                      themeControls.preferredDarkTheme,
                      v,
                    )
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
          </Card>

          <CustomThemeBuilder
            allThemes={themes}
            activeThemeId={activeThemeId}
            isAdmin={isAdmin}
            collapsible
            defaultExpanded={false}
            onSavePersonal={themeControls.onSavePersonal}
            onDeletePersonal={themeControls.onDeletePersonal}
            onSaveOrg={themeControls.onSaveOrg}
            onDeleteOrg={themeControls.onDeleteOrg}
            onPreview={themeControls.onPreview}
            onRevertPreview={themeControls.onRevertPreview}
          />
        </>
      )}
    </div>
  );
}
