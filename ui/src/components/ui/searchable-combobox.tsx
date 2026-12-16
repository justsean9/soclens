import * as React from "react";
import { Check, ChevronDown, Loader2, X } from "lucide-react";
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

export interface ComboboxOption {
  value: string;
  label: string;
  description?: string;
  group?: string;
  badge?: string;
  keywords?: string[];
  disabled?: boolean;
}

export interface SearchableComboboxProps {
  id?: string;
  value: string;
  options: readonly ComboboxOption[];
  onValueChange: (value: string) => void;
  placeholder?: string;
  searchPlaceholder?: string;
  emptyMessage?: string;
  disabled?: boolean;
  loading?: boolean;
  clearable?: boolean;
  ariaLabel: string;
  className?: string;
  triggerTestId?: string;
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

export function SearchableCombobox({
  id,
  value,
  options,
  onValueChange,
  placeholder = "Select...",
  searchPlaceholder = "Search...",
  emptyMessage = "No results found.",
  disabled = false,
  loading = false,
  clearable = false,
  ariaLabel,
  className,
  triggerTestId,
}: SearchableComboboxProps) {
  const [open, setOpen] = React.useState(false);
  const containerRef = React.useRef<HTMLDivElement>(null);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const listboxId = React.useId();

  const selectedOption = React.useMemo(
    () => options.find((opt) => opt.value === value),
    [options, value],
  );
  const grouped = React.useMemo(() => groupOptions(options), [options]);

  const closeAndFocusTrigger = React.useCallback(() => {
    setOpen(false);
    triggerRef.current?.focus();
  }, []);

  React.useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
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

  const handleSelect = (nextValue: string) => {
    onValueChange(nextValue);
    closeAndFocusTrigger();
  };

  const displayLabel = selectedOption?.label ?? (value || placeholder);
  const isPlaceholder = !selectedOption && !value;

  return (
    <div ref={containerRef} className={cn("relative w-full", className)}>
      <div className="flex items-center gap-1">
        <button
          ref={triggerRef}
          id={id}
          type="button"
          role="combobox"
          aria-expanded={open}
          aria-controls={open ? listboxId : undefined}
          aria-label={ariaLabel}
          data-testid={triggerTestId}
          disabled={disabled}
          onClick={() => {
            if (disabled) return;
            setOpen((prev) => !prev);
          }}
          className={cn(
            "sl-select-trigger flex h-8 w-full items-center justify-between gap-2 rounded-md border border-input bg-deep px-2.5 py-1 text-left text-xs text-foreground shadow-sm transition-colors hover:border-border-strong hover:bg-hover/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50",
            isPlaceholder && "text-dim",
          )}
        >
          <span className="flex min-w-0 flex-1 items-center gap-1.5 truncate">
            <span className="truncate">{displayLabel}</span>
            {selectedOption?.badge && (
              <Badge variant="meta" className="shrink-0 px-1.5 py-0 text-[0.625rem]">
                {selectedOption.badge}
              </Badge>
            )}
          </span>
          {loading ? (
            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin opacity-70" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 opacity-70" aria-hidden="true" />
          )}
        </button>

        {clearable && value && !disabled && (
          <button
            type="button"
            aria-label={`Clear ${ariaLabel}`}
            onClick={() => {
              onValueChange("");
              triggerRef.current?.focus();
            }}
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-input bg-deep text-dim transition-colors hover:border-border-strong hover:bg-hover/60 hover:text-bright focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </div>

      {open && !disabled && (
        <div
          id={listboxId}
          className="sl-popover absolute left-0 top-full z-50 mt-1 w-full min-w-[14rem] overflow-hidden rounded-md border border-border-strong bg-popover text-popover-foreground shadow-2xl"
        >
          <Command loop>
            <CommandInput
              placeholder={searchPlaceholder}
              autoFocus
            />
            <CommandList className="max-h-64">
              <CommandEmpty>{emptyMessage}</CommandEmpty>
              {grouped.map((grp, idx) => (
                <CommandGroup key={grp.group ?? `__ungrouped_${idx}`} heading={grp.group}>
                  {grp.items.map((opt) => {
                    const isSelected = opt.value === value;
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
                        onSelect={() => handleSelect(opt.value)}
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
            </CommandList>
          </Command>
        </div>
      )}
    </div>
  );
}
