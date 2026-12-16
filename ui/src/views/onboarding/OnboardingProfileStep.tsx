import { useState } from "react";
import { Eye, EyeOff, Globe, KeyRound, User } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import type { SetupMode } from "./OnboardingModeStep";
import type { OnboardingPersonalOverridesDraft } from "./onboardingState";

const COMMON_TIMEZONES = [
  "UTC",
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Berlin",
  "Europe/Paris",
  "Asia/Tokyo",
  "Asia/Singapore",
  "Australia/Sydney",
];

export interface OnboardingProfileStepProps {
  setupMode: SetupMode;
  displayName: string;
  timezone: string;
  personalOverrides: OnboardingPersonalOverridesDraft;
  onChangeDisplayName: (value: string) => void;
  onChangeTimezone: (value: string) => void;
  onChangePersonalOverrides: (patch: Partial<OnboardingPersonalOverridesDraft>) => void;
}

export function OnboardingProfileStep({
  setupMode,
  displayName,
  timezone,
  personalOverrides,
  onChangeDisplayName,
  onChangeTimezone,
  onChangePersonalOverrides,
}: OnboardingProfileStepProps) {
  const [showSplunk, setShowSplunk] = useState(false);
  const [showS1, setShowS1] = useState(false);
  const [showRf, setShowRf] = useState(false);

  const timezoneOptions = COMMON_TIMEZONES.includes(timezone)
    ? COMMON_TIMEZONES
    : [timezone, ...COMMON_TIMEZONES];

  return (
    <div className="space-y-4">
      <fieldset className="space-y-3 rounded-lg border border-border bg-card p-4">
        <legend className="flex items-center gap-1.5 px-1 text-xs font-semibold text-bright">
          <User className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
          <span>Analyst Identity</span>
        </legend>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label
              htmlFor="analyst-display-name"
              className="block text-xs font-semibold text-bright"
            >
              Analyst Display Name
            </label>
            <Input
              id="analyst-display-name"
              name="displayName"
              type="text"
              autoComplete="name"
              placeholder="Alex Mercer"
              value={displayName}
              onChange={(e) => onChangeDisplayName(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <label
              htmlFor="analyst-timezone"
              className="block text-xs font-semibold text-bright"
            >
              <span className="inline-flex items-center gap-1">
                <Globe className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                IANA Timezone
              </span>
            </label>
            <select
              id="analyst-timezone"
              name="timezone"
              value={timezone}
              onChange={(e) => onChangeTimezone(e.target.value)}
              className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
            >
              {timezoneOptions.map((tz) => (
                <option key={tz} value={tz}>
                  {tz}
                </option>
              ))}
            </select>
          </div>
        </div>
      </fieldset>

      {setupMode === "team_join" && (
        <fieldset className="space-y-3 rounded-lg border border-border bg-card p-4">
          <legend className="flex items-center gap-1.5 px-1 text-xs font-semibold text-bright">
            <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
            <span>Personal Primary Token Overrides (Optional)</span>
          </legend>
          <p className="text-[0.6875rem] text-muted-foreground">
            Override shared team primary connector tokens with your personal analyst credentials
            for attribution. Additional per-instance overrides can be managed in Settings after unlock.
          </p>

          <div className="space-y-1">
            <label
              htmlFor="personal-splunk-token"
              className="block text-xs font-semibold text-bright"
            >
              Personal Splunk Token (Optional)
            </label>
            <div className="flex items-center gap-1.5">
              <Input
                id="personal-splunk-token"
                name="personalSplunkToken"
                type={showSplunk ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={personalOverrides.splunkToken}
                onChange={(e) => onChangePersonalOverrides({ splunkToken: e.target.value })}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showSplunk}
                aria-label={showSplunk ? "Hide personal Splunk token" : "Show personal Splunk token"}
                onClick={() => setShowSplunk((v) => !v)}
              >
                {showSplunk ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </Button>
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="personal-s1-token"
              className="block text-xs font-semibold text-bright"
            >
              Personal SentinelOne API Token (Optional)
            </label>
            <div className="flex items-center gap-1.5">
              <Input
                id="personal-s1-token"
                name="personalS1Token"
                type={showS1 ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={personalOverrides.s1ApiToken}
                onChange={(e) => onChangePersonalOverrides({ s1ApiToken: e.target.value })}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showS1}
                aria-label={showS1 ? "Hide personal SentinelOne token" : "Show personal SentinelOne token"}
                onClick={() => setShowS1((v) => !v)}
              >
                {showS1 ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </Button>
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="personal-rf-token"
              className="block text-xs font-semibold text-bright"
            >
              Personal Recorded Future API Token (Optional)
            </label>
            <div className="flex items-center gap-1.5">
              <Input
                id="personal-rf-token"
                name="personalRfToken"
                type={showRf ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={personalOverrides.rfApiToken}
                onChange={(e) => onChangePersonalOverrides({ rfApiToken: e.target.value })}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showRf}
                aria-label={showRf ? "Hide personal Recorded Future token" : "Show personal Recorded Future token"}
                onClick={() => setShowRf((v) => !v)}
              >
                {showRf ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </Button>
            </div>
          </div>
        </fieldset>
      )}
    </div>
  );
}
