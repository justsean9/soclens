import * as React from "react";
import { cn } from "../../lib/utils";

export function Input({
  className,
  type,
  ref,
  ...props
}: React.ComponentPropsWithRef<"input">) {
  return (
    <input
      type={type}
      className={cn(
        "flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm transition-colors placeholder:text-dim focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      ref={ref}
      {...props}
    />
  );
}
Input.displayName = "Input";
