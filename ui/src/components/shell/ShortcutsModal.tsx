import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";

interface Props {
  open: boolean;
  onClose: () => void;
}

const GROUPS = [
  {
    title: "Global Navigation",
    items: [
      ["Command Palette", "Ctrl/Cmd+K"],
      ["AI Threat Hunt", "Alt+1"],
      ["Queue & Closeout", "Alt+2"],
      ["User Settings", "Alt+3"],
      ["Administration (Admin)", "Alt+4"],
      ["Expanded Logs", "Alt+5"],
      ["SOC Knowledge", "Alt+6"],
      ["Analyst Tools (Sigma & OSINT)", "Alt+7"],
      ["Close Drawer / Modal", "Esc"],
      ["Keyboard Shortcuts", "?"],
      ["Zoom In / Zoom Out", "Ctrl/Cmd + / -"],
      ["Reset Zoom (100%)", "Ctrl/Cmd + 0"],
    ],
  },
  {
    title: "Dual-Chat, Skills & Tiling",
    items: [
      ["Send Prompt", "Enter"],
      ["New Line in Composer", "Shift+Enter"],
      ["Mention Persona", "@persona"],
      ["Run Skill / Command", "/skill"],
      ["Inline Sigma Compile", "/sigma <yaml>"],
      ["Inline OSINT Lookup", "/lookup <ioc>"],
      ["Inline SPL Dry-Run", "/spl <query>"],
      ["Tile Chat", "Drag to canvas"],
      ["Chat Actions Menu", "Right-click row"],
    ],
  },
  {
    title: "Queue & AI Copilot Velocity",
    items: [
      ["Next / Previous Alert", "j / k"],
      ["Toggle Row Selection", "x"],
      ["Assign Focused Alert", "a"],
      ["Run AI Triage", "r"],
      ["Focus Closeout Note", "e"],
      ["Select Action Pill 1–4", "1–4"],
      ["Approve & Close Alert", "Ctrl/Cmd+Enter"],
      ["Toggle AI Copilot", "i"],
      ["Float ↔ Dock Copilot", "Ctrl/Cmd+Shift+D"],
      ["Focus Queue Search", "/"],
    ],
  },
];

export function ShortcutsModal({ open, onClose }: Props) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>Keyboard Shortcuts</DialogTitle>
          <DialogDescription>
            Quick navigation, Queue triage keys, and Dual-Chat slash commands across SOCLens v4.0.
          </DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {GROUPS.map((g) => (
            <div key={g.title} className="space-y-2 rounded-md border border-border bg-deep p-3">
              <div className="text-xs font-semibold text-bright">{g.title}</div>
              <div className="space-y-1.5">
                {g.items.map(([label, key]) => (
                  <div key={label} className="flex items-center justify-between gap-2 text-xs">
                    <span className="text-muted-foreground">{label}</span>
                    <kbd className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10.5px] text-bright">
                      {key}
                    </kbd>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
