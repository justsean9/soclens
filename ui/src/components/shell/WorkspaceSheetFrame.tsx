import type { ReactNode } from "react";
import { cn } from "../../lib/utils";

export interface WorkspaceSheetFrameProps {
  dualSheets?: boolean;
  children: ReactNode;
  className?: string;
}

/**
 * Adaline Elevation 1 floating workspace sheet resting over the Elevation 0 outer L-shell.
 * Sets `data-dual-sheets="true"` on Swarm so two independent rounded sheets sit directly
 * on the outer shell with zero double frame.
 */
export function WorkspaceSheetFrame({
  dualSheets = false,
  children,
  className,
}: WorkspaceSheetFrameProps) {
  return (
    <main
      data-testid="app-main"
      data-elevation="1"
      data-dual-sheets={dualSheets ? "true" : undefined}
      className={cn(
        "sl-floating-workspace relative flex min-h-0 flex-1 flex-col overflow-hidden",
        className,
      )}
    >
      {children}
    </main>
  );
}
