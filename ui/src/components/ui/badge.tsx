import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-full border px-2 py-0.5 text-[0.65625rem] font-semibold transition-colors",
  {
    variants: {
      variant: {
        default: "border-primary-border/60 bg-primary/20 text-accent-soft",
        secondary: "border-border bg-bar text-muted-foreground",
        outline: "border-border text-foreground",
        meta: "sl-badge-meta rounded-md border-[var(--badge-meta-border)] bg-[var(--badge-meta-bg)] text-[var(--badge-meta-text)] font-medium",
        subtle: "sl-badge-meta border-transparent bg-[var(--badge-meta-bg)] text-[var(--badge-meta-text)] font-medium",
        destructive: "border-destructive bg-destructive-bg text-destructive-bright",
        sevHigh: "border-sev-high-border bg-sev-high-bg text-sev-high-bright",
        ok: "border-ok bg-ok-bg text-ok-bright",
        warn: "border-warn bg-warn-bg text-warn-bright",
        benign: "border-benign-border bg-benign-bg text-benign-bright",
        cyan: "border-cyan/60 bg-cyan-bg text-cyan-bright",
        purple: "border-purple/60 bg-purple-bg text-purple",
      },
    },
    defaultVariants: {
      variant: "secondary",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
