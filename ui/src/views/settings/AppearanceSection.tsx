import { Minus, Plus, RotateCcw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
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
import { getThemeById, SOCLENS_THEMES } from "../../themes";
import type { AppPreferences } from "../../types";

interface AppearanceSectionProps {
  activeThemeId: string;
  preferences: AppPreferences;
  uiZoom?: number;
  textScale?: number;
  onSelectTheme: (id: string) => void;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<void>;
}

export function AppearanceSection({
  activeThemeId,
  preferences,
  uiZoom = DEFAULT_UI_ZOOM,
  textScale = DEFAULT_TEXT_SCALE,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSaveDesktopPrefs,
}: AppearanceSectionProps) {
  const activeTheme = getThemeById(activeThemeId);

  return (
    <div className="space-y-3">
      <Card className="sl-card space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-xs text-bright">
              UI Color Theme ({SOCLENS_THEMES.length} Built-in Themes)
            </strong>
            <div className="text-[11px] text-muted-foreground">
              Dark, High-Contrast, Light, CRT, Pip-Boy, and Windows 98 Classic themes apply live across all 6 views.
            </div>
          </div>
          <Badge variant="cyan">{activeTheme.mode.toUpperCase()} • {activeTheme.name}</Badge>
        </div>

        <Select value={activeThemeId} onValueChange={onSelectTheme}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {SOCLENS_THEMES.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.name} ({t.mode}) — {t.description}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <div className="grid max-h-48 grid-cols-2 gap-1.5 overflow-y-auto pt-1 sm:grid-cols-3 lg:grid-cols-4">
          {SOCLENS_THEMES.map((t) => {
            const selected = t.id === activeThemeId;
            return (
              <button
                key={t.id}
                type="button"
                data-testid={`theme-card-${t.id}`}
                onClick={() => onSelectTheme(t.id)}
                className={cn(
                  "flex items-center justify-between gap-1.5 rounded border px-2 py-1.5 text-left text-[11px] transition-colors",
                  selected
                    ? "border-accent-brand bg-accent-active font-semibold text-bright"
                    : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                )}
              >
                <span className="truncate">{t.name}</span>
                <span className="shrink-0 font-mono text-[9.5px] uppercase opacity-75">
                  {t.mode}
                </span>
              </button>
            );
          })}
        </div>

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
                    <div className="theme-preview-pill-row mt-1">
                      <span className="theme-preview-pill bg-ok-bg text-ok-bright">splunk_es</span>
                      <span className="theme-preview-pill bg-cyan-bg text-cyan-bright">s1_dv</span>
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
            <div className="text-[11px] text-muted-foreground">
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
            <span className="text-[11px] font-semibold text-muted-foreground">UI Zoom</span>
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
                    "rounded border px-2 py-1 font-mono text-[11px] transition-colors",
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
            <span className="text-[11px] font-semibold text-muted-foreground">Text Size</span>
            <span className="font-mono text-[11px] text-muted-foreground">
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
                    "rounded border px-2 py-1.5 text-center text-[11px] transition-colors",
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

      <Card className="sl-card space-y-2.5 p-4">
        <strong className="text-xs text-bright">Desktop Tray, Notifications &amp; Chat Defaults</strong>

        <label className="flex cursor-pointer items-center justify-between text-xs">
          <span>Minimize to System Tray when closing window (native desktop mode)</span>
          <Switch
            checked={preferences.minimize_to_tray && !preferences.quit_on_close}
            onCheckedChange={(checked) =>
              void onSaveDesktopPrefs({
                ...preferences,
                minimize_to_tray: checked,
                quit_on_close: !checked,
              })
            }
          />
        </label>

        <label className="flex cursor-pointer items-center justify-between text-xs">
          <span>Show native OS notifications on Queue Sync</span>
          <Switch
            checked={preferences.desktop_notifications}
            onCheckedChange={(checked) =>
              void onSaveDesktopPrefs({
                ...preferences,
                desktop_notifications: checked,
              })
            }
          />
        </label>

        <label className="flex cursor-pointer items-center justify-between text-xs">
          <span>Show AI Thinking Steps by default</span>
          <Switch
            checked={preferences.show_thinking}
            onCheckedChange={(checked) =>
              void onSaveDesktopPrefs({ ...preferences, show_thinking: checked })
            }
          />
        </label>

        <label className="flex cursor-pointer items-center justify-between text-xs">
          <span>Show AI Tool Traces by default</span>
          <Switch
            checked={preferences.show_tools}
            onCheckedChange={(checked) =>
              void onSaveDesktopPrefs({ ...preferences, show_tools: checked })
            }
          />
        </label>

        <label className="flex cursor-pointer items-center justify-between text-xs">
          <span>Show Matched Findings badges by default</span>
          <Switch
            checked={preferences.show_matched_findings}
            onCheckedChange={(checked) =>
              void onSaveDesktopPrefs({ ...preferences, show_matched_findings: checked })
            }
          />
        </label>
      </Card>
    </div>
  );
}
