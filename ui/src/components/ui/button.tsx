import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-foreground border border-primary-border hover:bg-primary-hover shadow-sm",
        secondary:
          "bg-secondary text-secondary-foreground border border-border hover:bg-accent hover:text-bright",
        outline:
          "border border-border-strong bg-deep text-foreground hover:bg-accent hover:text-bright",
        ghost:
          "border border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
        destructive:
          "border border-destructive/60 bg-destructive-bg text-destructive-bright hover:bg-destructive/25",
        ok: "border border-ok/60 bg-ok-bg text-ok-bright hover:bg-ok/25",
        cyan: "border border-cyan/60 bg-cyan-bg text-cyan-bright hover:bg-cyan/25",
      },
      size: {
        default: "h-8 px-3 py-1.5",
        sm: "h-7 px-2.5 text-[0.71875rem]",
        xs: "h-6 min-h-[24px] px-2 text-[0.6875rem]",
        icon: "h-7 w-7 min-h-[24px] min-w-[24px]",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ComponentPropsWithRef<"button">,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export function Button({
  className,
  variant,
  size,
  asChild = false,
  type,
  ref,
  ...props
}: ButtonProps) {
  const Comp = asChild ? Slot : "button";
  return (
    <Comp
      className={cn(buttonVariants({ variant, size, className }))}
      ref={ref}
      type={asChild ? type : (type ?? "button")}
      {...props}
    />
  );
}
Button.displayName = "Button";

export { buttonVariants };
