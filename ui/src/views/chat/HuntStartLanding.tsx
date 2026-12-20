import type { ReactNode } from "react";
import type { SavedCommandItem } from "../../lib/savedCommandVars";

export interface HuntStartLandingProps {
  inlineError?: string | null;
  composer: ReactNode;
  starterChips: ReadonlyArray<{ label: string; prompt: string }>;
  onSelectStarter: (prompt: string) => void;
  onOpenAllCommands?: () => void;
  savedCommands?: SavedCommandItem[];
}

/**
 * Clean centered Hunt landing state matching the Adaline mockup (`01-hunt-landing.png`):
 * - Transparent canvas (inherits Elevation 1 floating workspace sheet)
 * - Bold 28px "Start a threat hunt" headline
 * - Single-row pill composer directly below
 * - 4 rounded starter chips + "All commands ..." trigger
 */
export function HuntStartLanding({
  inlineError,
  composer,
  starterChips,
  onSelectStarter,
  onOpenAllCommands,
}: HuntStartLandingProps) {
  return (
    <div
      data-testid="tile-timeline"
      className="flex min-h-0 flex-1 flex-col items-center justify-center overflow-y-auto px-6 py-10"
    >
      <div
        data-testid="hunt-empty-landing"
        className="flex w-full max-w-[660px] flex-col items-center gap-5 text-center"
      >
        <h1
          data-testid="hunt-view-title"
          className="text-[28px] font-bold leading-tight tracking-tight text-bright"
        >
          Start a threat hunt
        </h1>

        {inlineError && (
          <div
            role="alert"
            className="w-full rounded-xl border border-destructive/45 bg-destructive-bg p-3 text-left text-xs text-destructive-bright"
          >
            {inlineError}
          </div>
        )}

        <div className="w-full text-left">{composer}</div>

        <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
          {starterChips.map((chip) => (
            <button
              key={chip.label}
              type="button"
              onClick={() => onSelectStarter(chip.prompt)}
              className="sl-starter-chip rounded-full px-3 py-1.5 text-xs font-medium"
            >
              {chip.label}
            </button>
          ))}
          {onOpenAllCommands && (
            <button
              type="button"
              data-testid="hunt-all-commands-chip"
              onClick={onOpenAllCommands}
              className="sl-starter-chip rounded-full px-3 py-1.5 text-xs font-medium text-dim"
            >
              All commands ...
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
