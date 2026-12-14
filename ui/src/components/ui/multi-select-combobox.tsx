import * as React from "react";
import { Check, Loader2, Plus, X } from "lucide-react";
import { cn } from "../../lib/utils";
import { Badge } from "./badge";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "./command";
import type { ComboboxOption } from "./searchable-combobox";

export interface MultiSelectComboboxProps {
  id?: string;
  values: readonly string[];
  options: readonly ComboboxOption[];
  onValuesChange: (values: string[]) => void;
  placeholder?: string;
  searchPlaceholder?: string;
  emptyMessage?: string;
  disabled?: boolean;
  loading?: boolean;
  allowCustomTags?: boolean;
  ariaLabel: string;
  className?: string;
  testId?: string;
}

interface GroupedOptions {
  group?: string;
  items: ComboboxOption[];
}

function groupOptions(options: readonly ComboboxOption[]): GroupedOptions[] {
  const groups: GroupedOptions[] = [];
  const indexByGroup = new Map<string, number>();

  for (const option of options) {
    const key = option.group ?? "";
    const existingIdx = indexByGroup.get(key);
    if (existingIdx !== undefined) {
      groups[existingIdx].items.push(option);
    } else {
      indexByGroup.set(key, groups.length);
      groups.push({ group: option.group, items: [option] });
    }
  }
  return groups;
}

export function MultiSelectCombobox({
  id,
  values,
  options,
  onValuesChange,
  placeholder = "+ Select...",
  searchPlaceholder = "Search...",
  emptyMessage = "No matching options.",
  disabled = false,
  loading = false,
  allowCustomTags = false,
  ariaLabel,
  className,
  testId,
}: MultiSelectComboboxProps) {
  const [open, setOpen] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const containerRef = React.useRef<HTMLDivElement>(null);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const listboxId = React.useId();

  const optionByValue = React.useMemo(() => {
    const map = new Map<string, ComboboxOption>();
    for (const opt of options) {
      map.set(opt.value, opt);
    }
    return map;
  }, [options]);

  const selectedSet = React.useMemo(() => new Set(values), [values]);
  const grouped = React.useMemo(() => groupOptions(options), [options]);

  const closeAndFocusTrigger = React.useCallback(() => {
    setOpen(false);
    setSearch("");
    triggerRef.current?.focus();
  }, []);

  React.useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
        setSearch("");
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        closeAndFocusTrigger();
      }
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open, closeAndFocusTrigger]);

  const toggleValue = (val: string) => {
    if (disabled) return;
    if (selectedSet.has(val)) {
      onValuesChange(values.filter((v) => v !== val));
    } else {
      onValuesChange([...values, val]);
    }
  };

  const trimmedSearch = search.trim();
  const canAddCustomTag =
    allowCustomTags &&
    trimmedSearch.length > 0 &&
    !selectedSet.has(trimmedSearch) &&
    !options.some((o) => o.value.toLowerCase() === trimmedSearch.toLowerCase());

  return (
    <div ref={containerRef} data-testid={testId} className={cn("relative w-full", className)}>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-input bg-deep px-2 py-1.5">
        {values.map((val) => {
          const label = optionByValue.get(val)?.label ?? val;
          return (
            <span
              key={val}
              className="inline-flex items-center gap-1 rounded border border-border-strong bg-popover px-1.5 py-0.5 text-[0.6875rem] text-bright"
            >
              <span className="max-w-[14rem] truncate">{label}</span>
              <button
                type="button"
                aria-label={`Remove ${label}`}
                disabled={disabled}
                onClick={() => onValuesChange(values.filter((v) => v !== val))}
                className="inline-flex h-3.5 w-3.5 items-center justify-center rounded-sm text-dim transition-colors hover:bg-hover hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
              >
                <X className="h-2.5 w-2.5" aria-hidden="true" />
              </button>
            </span>
          );
        })}

        <button
          ref={triggerRef}
          id={id}
          type="button"
          role="combobox"
          aria-expanded={open}
          aria-controls={open ? listboxId : undefined}
          aria-label={ariaLabel}
          disabled={disabled}
          onClick={() => {
            if (disabled) return;
            setOpen((prev) => !prev);
            if (open) setSearch("");
          }}
          className="inline-flex h-6 items-center gap-1 rounded border border-dashed border-border-strong px-2 text-xs text-dim transition-colors hover:border-border-strong hover:bg-hover/60 hover:text-bright focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? (
            <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
          ) : (
            <Plus className="h-3 w-3" aria-hidden="true" />
          )}
          <span>{placeholder}</span>
        </button>
      </div>

      {open && !disabled && (
        <div
          id={listboxId}
          className="sl-popover absolute left-0 top-full z-50 mt-1 w-full min-w-[14rem] overflow-hidden rounded-md border border-border-strong bg-popover text-popover-foreground shadow-2xl"
        >
          <Command loop>
            <CommandInput
              value={search}
              onValueChange={setSearch}
              placeholder={searchPlaceholder}
              autoFocus
            />
            <CommandList className="max-h-64">
              <CommandEmpty>{emptyMessage}</CommandEmpty>
              {grouped.map((grp, idx) => (
                <CommandGroup key={grp.group ?? `__ungrouped_${idx}`} heading={grp.group}>
                  {grp.items.map((opt) => {
                    const isSelected = selectedSet.has(opt.value);
                    const keywords = [
                      opt.label,
                      ...(opt.description ? [opt.description] : []),
                      ...(opt.badge ? [opt.badge] : []),
                      ...(opt.keywords ?? []),
                    ];
                    return (
                      <CommandItem
                        key={opt.value}
                        value={opt.value}
                        keywords={keywords}
                        disabled={opt.disabled}
                        onSelect={() => toggleValue(opt.value)}
                        className="items-start gap-2 py-1.5"
                      >
                        <div className="flex min-w-0 flex-1 items-start gap-2">
                          <Check
                            className={cn(
                              "mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-bright",
                              isSelected ? "opacity-100" : "opacity-0",
                            )}
                            aria-hidden="true"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className={cn("truncate", isSelected && "font-semibold text-bright")}>
                                {opt.label}
                              </span>
                              {opt.badge && (
                                <Badge variant="meta" className="shrink-0 px-1.5 py-0 text-[0.625rem]">
                                  {opt.badge}
                                </Badge>
                              )}
                            </div>
                            {opt.description && (
                              <div className="truncate text-[0.6875rem] text-dim">{opt.description}</div>
                            )}
                          </div>
                        </div>
                      </CommandItem>
                    );
                  })}
                </CommandGroup>
              ))}
              {canAddCustomTag && (
                <CommandGroup heading="Custom">
                  <CommandItem
                    value={`__custom__:${trimmedSearch}`}
                    keywords={[trimmedSearch]}
                    onSelect={() => {
                      onValuesChange([...values, trimmedSearch]);
                      setSearch("");
                    }}
                    className="gap-2 py-1.5"
                  >
                    <Plus className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
                    <span>Add &ldquo;{trimmedSearch}&rdquo;</span>
                  </CommandItem>
                </CommandGroup>
              )}
            </CommandList>
          </Command>
        </div>
      )}
    </div>
  );
}
