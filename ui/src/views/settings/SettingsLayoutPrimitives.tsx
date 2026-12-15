import * as React from "react";
import { cn } from "../../lib/utils";
import { Badge } from "../../components/ui/badge";

export interface SettingsSectionHeaderProps {
  title: string;
  description?: string;
  badge?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}

export function SettingsSectionHeader({
  title,
  description,
  badge,
  actions,
  className,
}: SettingsSectionHeaderProps) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 pb-3", className)}>
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold tracking-tight text-bright">{title}</h2>
          {badge}
        </div>
        {description && (
          <p className="text-xs leading-relaxed text-dim">{description}</p>
        )}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export interface SettingsGroupProps {
  title?: string;
  description?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function SettingsGroup({
  title,
  description,
  actions,
  children,
  className,
}: SettingsGroupProps) {
  return (
    <section className={cn("space-y-2", className)}>
      {(title || description || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            {title && (
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {title}
              </h3>
            )}
            {description && <p className="mt-0.5 text-[0.71875rem] text-dim">{description}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className="divide-y divide-border/40 rounded-lg border border-border/50 bg-deep/40">
        {children}
      </div>
    </section>
  );
}

export interface SettingsRowProps {
  label: string;
  htmlFor?: string;
  description?: string;
  badge?: React.ReactNode;
  technicalKey?: string;
  children: React.ReactNode;
  className?: string;
  controlClassName?: string;
}

export function SettingsRow({
  label,
  htmlFor,
  description,
  badge,
  technicalKey,
  children,
  className,
  controlClassName,
}: SettingsRowProps) {
  const labelNode = htmlFor ? (
    <label htmlFor={htmlFor} className="text-xs font-medium text-bright">
      {label}
    </label>
  ) : (
    <span className="text-xs font-medium text-bright">{label}</span>
  );

  return (
    <div
      className={cn(
        "flex flex-col gap-2.5 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6",
        className,
      )}
    >
      <div className="min-w-0 flex-1 space-y-0.5">
        <div className="flex flex-wrap items-center gap-2">
          {labelNode}
          {typeof badge === "string" ? (
            <Badge variant="meta" className="px-1.5 py-0 text-[0.625rem]">
              {badge}
            </Badge>
          ) : (
            badge
          )}
          {technicalKey && (
            <code className="rounded bg-popover px-1.5 py-0.5 font-mono text-[0.625rem] text-dim">
              {technicalKey}
            </code>
          )}
        </div>
        {description && (
          <p className="truncate text-[0.71875rem] text-dim" title={description}>
            {description}
          </p>
        )}
      </div>

      <div
        className={cn(
          "flex w-full shrink-0 items-center justify-end sm:w-auto sm:min-w-[14rem] sm:max-w-[22rem]",
          controlClassName,
        )}
      >
        {children}
      </div>
    </div>
  );
}

export interface SettingsProviderRowProps {
  label: string;
  description?: string;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
  technicalKey?: string;
  actions?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
}

export function SettingsProviderRow({
  label,
  description,
  icon,
  badge,
  technicalKey,
  actions,
  children,
  className,
}: SettingsProviderRowProps) {
  return (
    <div
      className={cn(
        "flex flex-col gap-2.5 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6",
        className,
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-3">
        {icon && (
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border/60 bg-popover text-muted-foreground">
            {icon}
          </div>
        )}
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold text-bright">{label}</span>
            {typeof badge === "string" ? (
              <Badge variant="meta" className="px-1.5 py-0 text-[0.625rem]">
                {badge}
              </Badge>
            ) : (
              badge
            )}
            {technicalKey && (
              <code className="rounded bg-popover px-1.5 py-0.5 font-mono text-[0.625rem] text-dim">
                {technicalKey}
              </code>
            )}
          </div>
          {description && (
            <p className="truncate text-[0.71875rem] text-dim" title={description}>
              {description}
            </p>
          )}
        </div>
      </div>

      {(actions || children) && (
        <div className="flex shrink-0 items-center justify-end gap-2">
          {actions ?? children}
        </div>
      )}
    </div>
  );
}
