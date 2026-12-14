import { Cpu, Play, ShieldOff, Square } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Input } from "../ui/input";
import { cn } from "../../lib/utils";

export const SWARM_PRESET_TEMPLATES = [
  {
    id: "infra-sweep",
    label: "Infrastructure-Wide AI Attack Sweep",
    objective:
      "Execute an Infrastructure-Wide AI Attack Sweep across SIEM, EDR, and passive OSINT feeds for encoded PowerShell, C2 beacons, and lateral movement.",
  },
  {
    id: "okta-pivot",
    label: "Identity & Okta MFA Fatigue Pivot",
    objective:
      "Correlate anomalous Okta MFA push rejections, impossible-travel ASN logins, and downstream SaaS session tokens.",
  },
  {
    id: "sigma-hunt",
    label: "LOLBin & Sigma Regression Hunt",
    objective:
      "Hunt living-off-the-land binaries (certutil, mshta, rundll32) and draft validated Sigma detection rules.",
  },
] as const;

const KNOWN_PLUGINS = [
  { id: "splunk_es", label: "Splunk ES" },
  { id: "sentinel_one", label: "SentinelOne" },
  { id: "recorded_future", label: "Recorded Future" },
  { id: "okta", label: "Okta" },
  { id: "ti_osint", label: "OSINT Feeds" },
];

const LOCAL_H100_SLOTS = [
  { gpu: "GPU0", role: "Coordinator", model: "inkling2-mini" },
  { gpu: "GPU1", role: "SIEM/OSINT", model: "gemma-4-26B" },
  { gpu: "GPU2", role: "EDR/Sigma", model: "gemma-4-31B-w4a16" },
  { gpu: "GPU3", role: "Skeptic", model: "muse-glimmer-30b" },
];

export interface SwarmLaunchBarProps {
  objective: string;
  onChangeObjective: (val: string) => void;
  canLaunch: boolean;
  isRunning: boolean;
  killSwitchEngaged: boolean;
  enabledIntegrations: string[];
  onLaunch: () => void;
  onStop: () => void;
}

export function SwarmLaunchBar({
  objective,
  onChangeObjective,
  canLaunch,
  isRunning,
  killSwitchEngaged,
  enabledIntegrations,
  onLaunch,
  onStop,
}: SwarmLaunchBarProps) {
  const enabledSet = new Set(enabledIntegrations);

  return (
    <Card className="space-y-3 border-border/70 bg-card p-4" data-testid="swarm-launch-bar">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            Presets:
          </span>
          {SWARM_PRESET_TEMPLATES.map((preset) => (
            <Button
              key={preset.id}
              type="button"
              variant="secondary"
              size="xs"
              disabled={!canLaunch}
              onClick={() => onChangeObjective(preset.objective)}
            >
              {preset.label}
            </Button>
          ))}
        </div>

        <Badge
          variant={killSwitchEngaged ? "destructive" : "ok"}
          data-testid="swarm-killswitch-status"
          className="gap-1"
        >
          {killSwitchEngaged && <ShieldOff className="h-3 w-3" aria-hidden="true" />}
          {killSwitchEngaged ? "Global AI Kill Switch ENGAGED" : "Kill Switch Ready (Disengaged)"}
        </Badge>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <label className="min-w-[260px] flex-1">
          <span className="sr-only">Swarm Mission Objective</span>
          <Input
            value={objective}
            onChange={(e) => onChangeObjective(e.target.value)}
            placeholder="Enter Swarm hunt objective (e.g. Infrastructure-Wide AI Attack Sweep)..."
            disabled={!canLaunch}
            className="h-9 text-xs"
            data-testid="swarm-objective-input"
          />
        </label>

        {isRunning ? (
          <Button
            type="button"
            variant="destructive"
            size="sm"
            disabled={!canLaunch}
            onClick={onStop}
            data-testid="swarm-stop-btn"
            className="gap-1.5"
          >
            <Square className="h-3.5 w-3.5" aria-hidden="true" />
            Stop Swarm
          </Button>
        ) : (
          <Button
            type="button"
            variant="default"
            size="sm"
            disabled={!canLaunch || killSwitchEngaged || !objective.trim()}
            onClick={onLaunch}
            data-testid="swarm-launch-btn"
            className="gap-1.5"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Launch 4x H100 Swarm
          </Button>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/50 pt-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-medium text-muted-foreground">Plugins:</span>
          {KNOWN_PLUGINS.map((plug) => {
            const active = enabledSet.has(plug.id) || plug.id === "ti_osint";
            return (
              <Badge
                key={plug.id}
                variant={active ? "cyan" : "secondary"}
                aria-disabled={!active}
                className={cn(!active && "opacity-45 line-through")}
                title={active ? `${plug.label} enabled` : `${plug.label} disabled (excluded)`}
              >
                {plug.label}
              </Badge>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Cpu className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          {LOCAL_H100_SLOTS.map((slot) => (
            <Badge key={slot.gpu} variant="default" className="font-mono text-[10px]">
              {slot.gpu}: {slot.model}
            </Badge>
          ))}
        </div>
      </div>
    </Card>
  );
}
