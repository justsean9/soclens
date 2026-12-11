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
  onSaveAnalystId: (analystId: string) => void;
  timezoneOpen: boolean;
  onTimezoneOpenChange: (open: boolean) => void;
  timezone: string;
  onSaveTimezone: (tz: string) => void;
}

export function ShellDialogs({
  analystOpen,
  onAnalystOpenChange,
  identity,
  onSaveAnalystId,
  timezoneOpen,
  onTimezoneOpenChange,
  timezone,
  onSaveTimezone,
}: ShellDialogsProps) {
  const [analystInput, setAnalystInput] = useState(identity.analyst_id);
  const [tzInput, setTzInput] = useState(timezone);

  useEffect(() => {
    setAnalystInput(identity.analyst_id);
  }, [identity.analyst_id, analystOpen]);

  useEffect(() => {
    setTzInput(timezone);
  }, [timezone, timezoneOpen]);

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
              onSaveAnalystId(analystInput.trim());
              onAnalystOpenChange(false);
            }}
          >
            <Input
              aria-label="Analyst ID"
              value={analystInput}
              onChange={(e) => setAnalystInput(e.target.value)}
              placeholder="Analyst ID..."
            />
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  onSaveAnalystId("");
                  onAnalystOpenChange(false);
                }}
              >
                Reset Auto
              </Button>
              <Button type="submit" size="sm" className="sl-btn-primary">
                Save ID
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
              onSaveTimezone(tzInput.trim() || "America/New_York");
              onTimezoneOpenChange(false);
            }}
          >
            <Input
              aria-label="Display Timezone"
              value={tzInput}
              onChange={(e) => setTzInput(e.target.value)}
              placeholder="America/New_York, UTC, local"
            />
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  onSaveTimezone("America/New_York");
                  onTimezoneOpenChange(false);
                }}
              >
                US Eastern
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  onSaveTimezone("UTC");
                  onTimezoneOpenChange(false);
                }}
              >
                UTC
              </Button>
              <Button type="submit" size="sm" className="sl-btn-primary">
                Apply
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
