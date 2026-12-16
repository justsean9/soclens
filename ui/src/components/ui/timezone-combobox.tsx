import * as React from "react";
import { SearchableCombobox, type ComboboxOption } from "./searchable-combobox";

const FALLBACK_TIMEZONES: readonly string[] = [
  "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
  "America/Anchorage", "America/Phoenix", "America/Toronto", "America/Vancouver",
  "America/Mexico_City", "America/Sao_Paulo", "America/Argentina/Buenos_Aires", "America/Bogota",
  "Europe/London", "Europe/Dublin", "Europe/Paris", "Europe/Berlin",
  "Europe/Madrid", "Europe/Rome", "Europe/Amsterdam", "Europe/Zurich",
  "Europe/Stockholm", "Europe/Warsaw", "Europe/Athens", "Europe/Istanbul",
  "Asia/Dubai", "Asia/Kolkata", "Asia/Bangkok", "Asia/Singapore",
  "Asia/Hong_Kong", "Asia/Shanghai", "Asia/Tokyo", "Asia/Seoul",
  "Asia/Manila", "Asia/Jakarta", "Australia/Sydney", "Australia/Melbourne",
  "Australia/Perth", "Pacific/Auckland", "Pacific/Honolulu", "Africa/Cairo",
  "Africa/Johannesburg", "Africa/Lagos", "Atlantic/Reykjavik", "Indian/Mauritius",
];

const KNOWN_REGIONS = new Set([
  "America", "Europe", "Asia", "Pacific", "Africa", "Atlantic", "Australia", "Indian",
]);

function getUtcOffsetLabel(timeZone: string, now: Date): string {
  try {
    const resolvedZone =
      timeZone === "local"
        ? Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"
        : timeZone;
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone: resolvedZone,
      timeZoneName: "shortOffset",
    }).formatToParts(now);
    const tzPart = parts.find((p) => p.type === "timeZoneName")?.value ?? "";
    if (!tzPart) return "UTC";
    return tzPart.replace("GMT", "UTC");
  } catch {
    return "";
  }
}

function getRegionGroup(tz: string): string {
  if (tz === "UTC" || tz === "local") return "UTC / System";
  const prefix = tz.split("/")[0] ?? "";
  return KNOWN_REGIONS.has(prefix) ? prefix : "Other";
}

function getSupportedTimezones(): string[] {
  const supportedValuesOf = (
    Intl as unknown as { supportedValuesOf?: (key: string) => string[] }
  ).supportedValuesOf;
  if (typeof supportedValuesOf === "function") {
    try {
      const list = supportedValuesOf("timeZone");
      if (Array.isArray(list) && list.length > 0) {
        return list.filter((tz) => tz !== "UTC" && tz !== "Etc/UTC");
      }
    } catch {
      // Fall back to curated list
    }
  }
  return [...FALLBACK_TIMEZONES];
}

export interface TimezoneComboboxProps {
  id?: string;
  value: string;
  disabled?: boolean;
  ariaLabel?: string;
  onChange: (tz: string) => void;
  className?: string;
}

export function TimezoneCombobox({
  id,
  value,
  disabled = false,
  ariaLabel = "Timezone",
  onChange,
  className,
}: TimezoneComboboxProps) {
  const options = React.useMemo<ComboboxOption[]>(() => {
    const now = new Date();
    const zones = getSupportedTimezones();
    const result: ComboboxOption[] = [
      {
        value: "UTC",
        label: "UTC (Coordinated Universal Time)",
        group: "UTC / System",
        badge: "UTC+0",
        keywords: ["utc", "gmt", "zulu"],
      },
      {
        value: "local",
        label: "System Local Time",
        group: "UTC / System",
        badge: getUtcOffsetLabel("local", now) || "Local",
        keywords: ["local", "system", "host"],
      },
    ];

    const seen = new Set<string>(["UTC", "local"]);
    for (const tz of zones) {
      if (seen.has(tz)) continue;
      seen.add(tz);
      const offset = getUtcOffsetLabel(tz, now);
      result.push({
        value: tz,
        label: tz.replace(/_/g, " "),
        group: getRegionGroup(tz),
        badge: offset || undefined,
        keywords: [tz, tz.replace(/_/g, " "), offset],
      });
    }

    const trimmedValue = value.trim();
    if (trimmedValue && !seen.has(trimmedValue)) {
      const offset = getUtcOffsetLabel(trimmedValue, now);
      result.unshift({
        value: trimmedValue,
        label: trimmedValue,
        group: "UTC / System",
        badge: offset || "Saved",
        keywords: [trimmedValue, "saved", "custom"],
      });
    }

    return result;
  }, [value]);

  return (
    <SearchableCombobox
      id={id}
      value={value}
      options={options}
      onValueChange={onChange}
      placeholder="Select timezone..."
      searchPlaceholder="Search IANA timezone or UTC offset..."
      emptyMessage="No matching timezone."
      disabled={disabled}
      ariaLabel={ariaLabel}
      className={className}
    />
  );
}
