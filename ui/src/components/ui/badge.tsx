import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-full border px-2 py-0.5 text-[10.5px] font-semibold transition-colors",
  {
    variants: {
      variant: {
        default: "border-primary-border/60 bg-primary/20 text-accent-soft",
        secondary: "border-border bg-bar text-muted-foreground",
        outline: "border-border-strong text-foreground",
        destructive: "border-destructive/60 bg-destructive-bg text-destructive-bright",
        ok: "border-ok/60 bg-ok-bg text-ok-bright",
        warn: "border-warn/60 bg-warn-bg text-warn-bright",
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
