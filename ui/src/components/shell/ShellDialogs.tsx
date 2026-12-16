import { useEffect, useState } from "react";
import type { AnalystIdentity } from "../../types";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";

export interface ShellDialogsProps {
  analystOpen: boolean;
  onAnalystOpenChange: (open: boolean) => void;
  identity: AnalystIdentity;
  manualAnalystId?: string | null;
  displayName?: string;
  onSaveAnalystIdentity: (
    analystId: string,
    displayName: string,
  ) => void | boolean | Promise<boolean | void>;
  timezoneOpen: boolean;
  onTimezoneOpenChange: (open: boolean) => void;
  timezone: string;
  onSaveTimezone: (tz: string) => void | Promise<boolean | void>;
}

const COMMON_TIMEZONES = [
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "UTC",
  "Europe/London",
  "Europe/Berlin",
  "Asia/Tokyo",
  "local",
];

function isValidTimezone(tz: string): boolean {
  if (!tz || tz === "local") return true;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

export function ShellDialogs({
  analystOpen,
  onAnalystOpenChange,
  identity,
  manualAnalystId,
  displayName = "",
  onSaveAnalystIdentity,
  timezoneOpen,
  onTimezoneOpenChange,
  timezone,
  onSaveTimezone,
}: ShellDialogsProps) {
  const [analystInput, setAnalystInput] = useState(manualAnalystId || identity.analyst_id);
  const [displayNameInput, setDisplayNameInput] = useState(displayName);
  const [tzInput, setTzInput] = useState(timezone);
  const [tzError, setTzError] = useState("");
  const [savingAnalyst, setSavingAnalyst] = useState(false);
  const [savingTz, setSavingTz] = useState(false);

  useEffect(() => {
    setAnalystInput(manualAnalystId || identity.analyst_id);
    setDisplayNameInput(displayName);
  }, [displayName, identity.analyst_id, manualAnalystId, analystOpen]);

  useEffect(() => {
    setTzInput(timezone);
    setTzError("");
  }, [timezone, timezoneOpen]);

  async function commitAnalyst(nextId: string, nextDisplayName: string) {
    setSavingAnalyst(true);
    try {
      const res = await onSaveAnalystIdentity(nextId, nextDisplayName);
      if (res !== false) onAnalystOpenChange(false);
    } finally {
      setSavingAnalyst(false);
    }
  }

  async function commitTimezone(nextTz: string) {
    const trimmed = nextTz.trim() || "America/New_York";
    if (!isValidTimezone(trimmed)) {
      setTzError(`Invalid IANA timezone "${trimmed}". Use e.g. America/New_York, UTC, or local.`);
      return;
    }
    setTzError("");
    setSavingTz(true);
    try {
      const res = await onSaveTimezone(trimmed);
      if (res !== false) onTimezoneOpenChange(false);
    } finally {
      setSavingTz(false);
    }
  }

  return (
    <>
      <Dialog open={analystOpen} onOpenChange={onAnalystOpenChange}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Analyst Identity</DialogTitle>
            <DialogDescription>Source: {identity.source}</DialogDescription>
          </DialogHeader>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void commitAnalyst(analystInput.trim(), displayNameInput.trim());
            }}
          >
            <div className="space-y-1">
              <label htmlFor="shell-analyst-id" className="text-[0.6875rem] font-semibold text-bright">
                Analyst ID
              </label>
              <Input
                id="shell-analyst-id"
                value={analystInput}
                onChange={(e) => setAnalystInput(e.target.value)}
                placeholder="Analyst ID..."
                disabled={savingAnalyst}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="shell-display-name" className="text-[0.6875rem] font-semibold text-bright">
                Display Name
              </label>
              <Input
                id="shell-display-name"
                value={displayNameInput}
                onChange={(e) => setDisplayNameInput(e.target.value)}
                placeholder="Display name in topbar & chats..."
                disabled={savingAnalyst}
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={savingAnalyst}
                onClick={() => void commitAnalyst("", "")}
              >
                Reset Auto
              </Button>
              <Button type="submit" size="sm" className="sl-btn-primary" disabled={savingAnalyst}>
                {savingAnalyst ? "Saving..." : "Save ID"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={timezoneOpen} onOpenChange={onTimezoneOpenChange}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Display Timezone</DialogTitle>
            <DialogDescription>Current: {timezone}</DialogDescription>
          </DialogHeader>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void commitTimezone(tzInput);
            }}
          >
            <div className="space-y-1">
              <label htmlFor="shell-display-tz" className="text-[0.6875rem] font-semibold text-bright">
                IANA Timezone
              </label>
              <Input
                id="shell-display-tz"
                list="shell-tz-options"
                value={tzInput}
                onChange={(e) => {
                  setTzInput(e.target.value);
                  if (tzError) setTzError("");
                }}
                aria-invalid={Boolean(tzError)}
                aria-describedby={tzError ? "shell-tz-error" : undefined}
                placeholder="America/New_York, UTC, local"
                disabled={savingTz}
              />
              <datalist id="shell-tz-options">
                {COMMON_TIMEZONES.map((zone) => (
                  <option key={zone} value={zone} />
                ))}
              </datalist>
              {tzError && (
                <p id="shell-tz-error" role="alert" className="text-[0.6875rem] text-destructive-bright">
                  {tzError}
                </p>
              )}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={savingTz}
                onClick={() => void commitTimezone("America/New_York")}
              >
                US Eastern
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={savingTz}
                onClick={() => void commitTimezone("UTC")}
              >
                UTC
              </Button>
              <Button type="submit" size="sm" className="sl-btn-primary" disabled={savingTz}>
                {savingTz ? "Applying..." : "Apply"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
