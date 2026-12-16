import * as React from "react";
import { cn } from "../../lib/utils";

export function Card({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"div">) {
  return (
    <div
      ref={ref}
      className={cn("rounded-lg border border-border/65 bg-card text-card-foreground shadow-sm", className)}
      {...props}
    />
  );
}
Card.displayName = "Card";

export function CardHeader({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"div">) {
  return <div ref={ref} className={cn("flex flex-col space-y-1 p-4", className)} {...props} />;
}
CardHeader.displayName = "CardHeader";

export function CardTitle({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"h3">) {
  return (
    <h3
      ref={ref}
      className={cn("text-sm font-semibold leading-none tracking-tight text-bright", className)}
      {...props}
    />
  );
}
CardTitle.displayName = "CardTitle";

export function CardDescription({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"p">) {
  return <p ref={ref} className={cn("text-xs text-muted-foreground", className)} {...props} />;
}
CardDescription.displayName = "CardDescription";

export function CardContent({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"div">) {
  return <div ref={ref} className={cn("p-4 pt-0", className)} {...props} />;
}
CardContent.displayName = "CardContent";

export function CardFooter({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"div">) {
  return <div ref={ref} className={cn("flex items-center p-4 pt-0", className)} {...props} />;
}
CardFooter.displayName = "CardFooter";
