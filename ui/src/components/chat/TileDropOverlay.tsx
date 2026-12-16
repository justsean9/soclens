import { ArrowDownToLine, Columns2, PanelLeft, PanelRight, Rows2 } from "lucide-react";
import { cn } from "../../lib/utils";

export type TileDropZone = "left" | "right" | "bottom" | "replace";

export function computeTileDropZone(
  rect: DOMRect,
  clientX: number,
  clientY: number,
): TileDropZone {
  const rx = rect.width > 0 ? (clientX - rect.left) / rect.width : 0.5;
  const ry = rect.height > 0 ? (clientY - rect.top) / rect.height : 0.5;

  if (rx < 0.25) return "left";
  if (rx > 0.75) return "right";
  if (ry > 0.72) return "bottom";
  return "replace";
}

interface TileDropOverlayProps {
  visible: boolean;
  activeZone: TileDropZone | null;
}

const ZONE_META: Record<
  TileDropZone,
  { label: string; icon: React.ReactNode; boxClass: string }
> = {
  left: {
    label: "Split Left",
    icon: <PanelLeft className="h-4 w-4" />,
    boxClass: "left-2 top-2 bottom-2 w-[38%]",
  },
  right: {
    label: "Split Right",
    icon: <PanelRight className="h-4 w-4" />,
    boxClass: "right-2 top-2 bottom-2 w-[38%]",
  },
  bottom: {
    label: "Split Bottom",
    icon: <Rows2 className="h-4 w-4" />,
    boxClass: "left-2 right-2 bottom-2 h-[36%]",
  },
  replace: {
    label: "Open Here",
    icon: <ArrowDownToLine className="h-4 w-4" />,
    boxClass: "inset-4",
  },
};

export function TileDropOverlay({ visible, activeZone }: TileDropOverlayProps) {
  if (!visible) return null;

  const zone = activeZone ?? "replace";
  const meta = ZONE_META[zone];

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 z-30 bg-deep/45 backdrop-blur-[1px] transition-opacity"
    >
      <div
        className={cn(
          "absolute flex flex-col items-center justify-center gap-1.5 rounded-xl border-2 border-dashed border-accent-brand bg-accent-brand/15 text-bright shadow-lg transition-all duration-100",
          meta.boxClass,
        )}
      >
        <div className="flex items-center gap-1.5 rounded-full border border-accent-brand/50 bg-card/90 px-3 py-1 text-xs font-semibold text-accent-bright shadow">
          {meta.icon}
          <span>{meta.label}</span>
        </div>
        <span className="flex items-center gap-1 text-[0.625rem] text-muted-foreground">
          <Columns2 className="h-3 w-3" />
          Drop chat to tile
        </span>
      </div>
    </div>
  );
}
