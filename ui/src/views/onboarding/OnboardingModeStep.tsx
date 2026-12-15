import { Check, Database, Laptop, ShieldCheck, UserCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { cn } from "../../lib/utils";
import type { AuthStatusPayload } from "../../types";

export type SetupMode = "team_join" | "team_admin" | "local_sqlite";

interface ModeOption {
  id: SetupMode;
  title: string;
  subtitle: string;
  description: string;
  badge: string;
  icon: typeof Database;
}

const MODE_OPTIONS: ModeOption[] = [
  {
    id: "team_join",
    title: "Join Existing Team PostgreSQL",
    subtitle: "Analyst Workstation",
    description:
      "Connect to an already-deployed team PostgreSQL workspace managed by your SOC Admin.",
    badge: "Team",
    icon: UserCheck,
  },
  {
    id: "team_admin",
    title: "Initialize New Team PostgreSQL (Admin)",
    subtitle: "Team Lead / Admin",
    description:
      "Set up a fresh shared team PostgreSQL database and configure initial Tier 2 & Admin role passphrases.",
    badge: "Admin",
    icon: ShieldCheck,
  },
  {
    id: "local_sqlite",
    title: "Standalone Local Workstation (SQLite)",
    subtitle: "Solo Mode",
    description:
      "Encrypted local SQLite workstation. Zero extra passwords needed beyond initial OS unlock.",
    badge: "Solo",
    icon: Laptop,
  },
];

export interface OnboardingModeStepProps {
  authStatus: AuthStatusPayload;
  setupMode: SetupMode;
  onSelectMode: (mode: SetupMode) => void;
}

export function OnboardingModeStep({
  authStatus,
  setupMode,
  onSelectMode,
}: OnboardingModeStepProps) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <UserCheck className="h-4 w-4 text-accent" aria-hidden="true" />
          <span>Detected OS / AD Identity:</span>
          <strong className="font-mono text-bright">
            {authStatus.os_identity || "local-analyst"}
          </strong>
        </div>
        <Badge variant="meta">Native Identity</Badge>
      </div>

      <fieldset className="space-y-2.5">
        <legend className="text-xs font-semibold text-bright">
          Deployment Mode
        </legend>
        <div
          role="radiogroup"
          aria-label="Choose SOCLens deployment mode"
          className="grid gap-3"
        >
          {MODE_OPTIONS.map((option) => {
            const Icon = option.icon;
            const selected = setupMode === option.id;
            return (
              <button
                key={option.id}
                type="button"
                role="radio"
                aria-checked={selected}
                onClick={() => onSelectMode(option.id)}
                className={cn(
                  "flex min-h-[24px] w-full items-start gap-3 rounded-lg border p-3.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
                  selected
                    ? "border-2 border-primary-border bg-active/50 shadow-sm"
                    : "border-border bg-card hover:bg-hover/60",
                )}
              >
                <div
                  className={cn(
                    "mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border",
                    selected
                      ? "border-primary-border bg-primary/20 text-accent-bright"
                      : "border-border bg-deep text-muted-foreground",
                  )}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                </div>

                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-bright">
                      {option.title}
                    </span>
                    <Badge variant={selected ? "default" : "secondary"}>
                      {option.badge}
                    </Badge>
                    {selected && (
                      <span className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-ok-bright">
                        <Check className="h-3.5 w-3.5" aria-hidden="true" />
                        Selected
                      </span>
                    )}
                  </div>
                  <p className="text-[0.71875rem] font-medium text-accent-soft">
                    {option.subtitle}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {option.description}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </fieldset>
    </div>
  );
}
