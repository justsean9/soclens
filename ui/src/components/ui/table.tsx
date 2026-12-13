import * as React from "react";
import { cn } from "../../lib/utils";

export function Table({ className, ref, ...props }: React.ComponentProps<"table">) {
  return (
    <div className="relative w-full overflow-auto">
      <table ref={ref} className={cn("w-full caption-bottom text-xs", className)} {...props} />
    </div>
  );
}
Table.displayName = "Table";

export function TableHeader({ className, ref, ...props }: React.ComponentProps<"thead">) {
  return (
    <thead
      ref={ref}
      className={cn("bg-table-head [&_tr]:border-b [&_tr]:border-border/70 [&_tr]:hover:bg-transparent", className)}
      {...props}
    />
  );
}
TableHeader.displayName = "TableHeader";

export function TableBody({ className, ref, ...props }: React.ComponentProps<"tbody">) {
  return <tbody ref={ref} className={cn("bg-table [&_tr:last-child]:border-0", className)} {...props} />;
}
TableBody.displayName = "TableBody";

export function TableRow({ className, ref, ...props }: React.ComponentProps<"tr">) {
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

export function TableHead({ className, ref, ...props }: React.ComponentProps<"th">) {
  return (
    <th
      ref={ref}
      className={cn("h-8 px-2.5 text-left align-middle text-[11px] font-semibold text-muted-foreground", className)}
      {...props}
    />
  );
}
TableHead.displayName = "TableHead";

export function TableCell({ className, ref, ...props }: React.ComponentProps<"td">) {
  return <td ref={ref} className={cn("px-2.5 py-2 align-middle", className)} {...props} />;
}
TableCell.displayName = "TableCell";
