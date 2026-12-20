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
 * Compact Adaline mockup theme swatch card (`11-settings-floating-overlay.png`):
 * - 3 circular color swatch dots derived directly from the preset's OKLCH tokens
 * - Theme title + subtle `(Default)` indicator for Cyberpunk Pulse
 * - Mode label + crisp neon accent border when selected
 */
export function ThemePreviewCard({
  theme,
  selected,
  isCustom = false,
  onSelect,
}: ThemePreviewCardProps) {
  const t = theme.tokens;
  const bgShell = t["--bg-deep"] ?? "#050507";
  const bgCanvas = t["--bg-canvas"] ?? "#0e0e12";
  const accent = t["--accent"] ?? "#ff5ec4";
  const secondary = t["--accent-secondary"] ?? t["--cyan"] ?? "#c084fc";

  return (
    <button
      type="button"
      title={theme.description}
      aria-pressed={selected}
      data-testid={`theme-card-${theme.id}`}
      onClick={() => onSelect(theme.id)}
      className={cn(
        "group flex flex-col gap-2 rounded-xl border p-3 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-brand",
        selected
          ? "border-accent-brand bg-accent-active/65 shadow-sm"
          : "border-border-hairline bg-surface/55 hover:border-border-rim hover:bg-hover",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5" aria-hidden="true">
          <span
            className="h-3.5 w-3.5 rounded-full ring-1 ring-white/20"
            style={{ backgroundColor: bgShell }}
          />
          <span
            className="h-3.5 w-3.5 rounded-full ring-1 ring-white/20"
            style={{ backgroundColor: accent }}
          />
          <span
            className="h-3.5 w-3.5 rounded-full ring-1 ring-white/20"
            style={{ backgroundColor: secondary }}
          />
        </div>
        {isCustom ? (
          <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
        ) : (
          <span className="font-mono text-[0.59375rem] uppercase text-dim">{theme.mode}</span>
        )}
      </div>

      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={cn("truncate text-xs", selected ? "font-semibold text-bright" : "font-medium text-foreground group-hover:text-bright")}>
            {theme.name}
          </span>
          {theme.id === "default" && (
            <span className="shrink-0 font-mono text-[0.5625rem] text-accent-bright">(Default)</span>
          )}
        </div>
        <div className="mt-1 flex items-center gap-1.5" aria-hidden="true">
          <span className="h-1 flex-1 rounded-full" style={{ backgroundColor: bgCanvas }} />
          <span className="h-1 w-6 rounded-full" style={{ backgroundColor: accent }} />
        </div>
      </div>
    </button>
  );
}
