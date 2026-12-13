import * as React from "react";
import { cn } from "../../lib/utils";

export function Table({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"table">) {
  return (
    <div tabIndex={0} className="relative w-full overflow-auto focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
      <table ref={ref} className={cn("w-full caption-bottom text-xs", className)} {...props} />
    </div>
  );
}
Table.displayName = "Table";

export function TableHeader({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"thead">) {
  return (
    <thead
      ref={ref}
      className={cn("bg-table-head [&_tr]:border-b [&_tr]:border-border/70 [&_tr]:hover:bg-transparent", className)}
      {...props}
    />
  );
}
TableHeader.displayName = "TableHeader";

export function TableBody({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"tbody">) {
  return <tbody ref={ref} className={cn("bg-table [&_tr:last-child]:border-0", className)} {...props} />;
}
TableBody.displayName = "TableBody";

export function TableRow({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"tr">) {
  return (
    <tr
      ref={ref}
      className={cn(
        "border-b border-border/65 transition-colors hover:bg-hover/75 data-[state=selected]:bg-accent-active",
        className,
      )}
      {...props}
    />
  );
}
TableRow.displayName = "TableRow";

export function TableHead({
  className,
  scope = "col",
  ref,
  ...props
}: React.ComponentPropsWithRef<"th">) {
  return (
    <th
      ref={ref}
      scope={scope}
      className={cn("h-8 px-2.5 text-left align-middle text-[0.6875rem] font-semibold text-muted-foreground", className)}
      {...props}
    />
  );
}
TableHead.displayName = "TableHead";

export function TableCell({
  className,
  ref,
  ...props
}: React.ComponentPropsWithRef<"td">) {
  return <td ref={ref} className={cn("px-2.5 py-2 align-middle", className)} {...props} />;
}
TableCell.displayName = "TableCell";
