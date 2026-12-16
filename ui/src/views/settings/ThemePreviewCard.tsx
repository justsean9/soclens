import { Sparkles } from "lucide-react";
import { cn } from "../../lib/utils";
import type { ThemeDefinition } from "../../themes";

interface ThemePreviewCardProps {
  theme: ThemeDefinition;
  selected: boolean;
  isCustom?: boolean;
  onSelect: (id: string) => void;
}

/**
 * Postman + Langdock blended miniature SOCLens window preview card.
 * Renders directly from the theme's derived OKLCH tokens so the thumbnail never drifts.
 */
export function ThemePreviewCard({
  theme,
  selected,
  isCustom = false,
  onSelect,
}: ThemePreviewCardProps) {
  const t = theme.tokens;
  const bgCanvas = t["--bg-canvas"] ?? "#090d14";
  const bgDeep = t["--bg-deep"] ?? "#06090f";
  const bgHeader = t["--bg-header"] ?? "#0f1523";
  const bgSurface = t["--bg-surface"] ?? "#151e31";
  const bgActive = t["--bg-active"] ?? "#1c3159";
  const border = t["--border"] ?? "#273655";
  const accent = t["--accent"] ?? "#549cff";
  const btnBg = t["--btn-primary-bg"] ?? accent;
  const text = t["--text"] ?? "#e6edf7";
  const textMuted = t["--text-muted"] ?? "#9fb2d6";
  const ok = t["--ok"] ?? "#3fb950";
  const cyan = t["--cyan"] ?? "#39c5cf";

  return (
    <button
      type="button"
      title={theme.description}
      aria-pressed={selected}
      data-testid={`theme-card-${theme.id}`}
      onClick={() => onSelect(theme.id)}
      className={cn(
        "group flex flex-col gap-2 rounded-lg p-1.5 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-brand",
        selected ? "bg-surface/80" : "hover:bg-hover/40",
      )}
    >
      {/* Miniature SOCLens desktop wireframe */}
      <div
        className={cn(
          "relative aspect-[16/10] w-full overflow-hidden rounded-md border transition-all",
          selected
            ? "border-accent-brand ring-2 ring-accent-brand/40"
            : "border-border/80 group-hover:border-border-strong",
        )}
        style={{ backgroundColor: bgCanvas }}
        aria-hidden="true"
      >
        {/* Mini topbar */}
        <div
          className="flex h-3.5 items-center justify-between px-2"
          style={{ backgroundColor: bgHeader, borderBottom: `1px solid ${border}` }}
        >
          <div className="flex items-center gap-1">
            <span className="h-1.5 w-1.5 rounded-full opacity-80" style={{ backgroundColor: accent }} />
            <span className="h-1.5 w-1.5 rounded-full opacity-70" style={{ backgroundColor: cyan }} />
            <span className="h-1.5 w-1.5 rounded-full opacity-70" style={{ backgroundColor: ok }} />
          </div>
          <span className="h-1.5 w-8 rounded-full opacity-35" style={{ backgroundColor: textMuted }} />
        </div>

        {/* Mini body: Langdock left sidebar + Queue/Hunt canvas */}
        <div className="grid h-[calc(100%-0.875rem)] grid-cols-[28%_1fr]">
          <div
            className="flex flex-col gap-1 p-1.5"
            style={{ backgroundColor: bgDeep, borderRight: `1px solid ${border}` }}
          >
            <div
              className="h-2 w-full rounded-sm"
              style={{ backgroundColor: bgActive, borderLeft: `2px solid ${accent}` }}
            />
            <div className="h-1.5 w-4/5 rounded-sm opacity-45" style={{ backgroundColor: textMuted }} />
            <div className="h-1.5 w-3/5 rounded-sm opacity-35" style={{ backgroundColor: textMuted }} />
            <div className="mt-auto flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: ok }} />
              <span className="h-1 w-6 rounded-sm opacity-40" style={{ backgroundColor: textMuted }} />
            </div>
          </div>

          <div className="flex flex-col justify-between p-1.5">
            <div className="space-y-1">
              <div
                className="flex items-center justify-between rounded-sm px-1.5 py-1"
                style={{ backgroundColor: bgSurface, border: `1px solid ${border}` }}
              >
                <div className="space-y-0.5">
                  <div className="h-1.5 w-14 rounded-sm opacity-85" style={{ backgroundColor: text }} />
                  <div className="h-1 w-9 rounded-sm opacity-45" style={{ backgroundColor: textMuted }} />
                </div>
                <span className="h-2.5 w-5 rounded-sm" style={{ backgroundColor: btnBg }} />
              </div>
              <div
                className="flex items-center gap-1.5 rounded-sm px-1.5 py-1"
                style={{ backgroundColor: bgSurface, border: `1px solid ${border}` }}
              >
                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: cyan }} />
                <div className="h-1.5 w-12 rounded-sm opacity-70" style={{ backgroundColor: text }} />
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
              <div className="flex items-center gap-1">
                <span className="h-1.5 w-6 rounded-full opacity-80" style={{ backgroundColor: accent }} />
                <span className="h-1.5 w-4 rounded-full opacity-70" style={{ backgroundColor: cyan }} />
              </div>
              {isCustom && <Sparkles className="h-2.5 w-2.5" style={{ color: accent }} />}
            </div>
          </div>
        </div>
      </div>

      {/* Postman-style radio indicator + label */}
      <div className="flex items-center justify-between gap-1.5 px-0.5">
        <span className="flex min-w-0 items-center gap-1.5">
          <span
            className={cn(
              "inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border transition-colors",
              selected ? "border-accent-brand bg-accent-brand" : "border-border-strong bg-deep",
            )}
            aria-hidden="true"
          >
            {selected && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
          </span>
          <span
            className={cn(
              "truncate text-xs",
              selected ? "font-semibold text-bright" : "text-foreground group-hover:text-bright",
            )}
          >
            {theme.name}
          </span>
        </span>
        <span className="shrink-0 font-mono text-[10px] uppercase text-dim">{theme.mode}</span>
      </div>
    </button>
  );
}
