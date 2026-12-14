import { useState } from "react";
import { Eye, EyeOff, Globe, Sparkles, User } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import type { SetupMode } from "./OnboardingModeStep";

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

export type StarterAiProvider = "openai" | "anthropic" | "gemini" | "ollama";

export interface OnboardingProfileStepProps {
  setupMode: SetupMode;
  displayName: string;
  timezone: string;
  personalSplunkToken: string;
  personalS1Token: string;
  starterAiProvider: StarterAiProvider;
  starterAiKey: string;
  onChangeDisplayName: (value: string) => void;
  onChangeTimezone: (value: string) => void;
  onChangePersonalSplunkToken: (value: string) => void;
  onChangePersonalS1Token: (value: string) => void;
  onChangeStarterAiProvider: (value: StarterAiProvider) => void;
  onChangeStarterAiKey: (value: string) => void;
}

export function OnboardingProfileStep({
  setupMode,
  displayName,
  timezone,
  personalSplunkToken,
  personalS1Token,
  starterAiProvider,
  starterAiKey,
  onChangeDisplayName,
  onChangeTimezone,
  onChangePersonalSplunkToken,
  onChangePersonalS1Token,
  onChangeStarterAiProvider,
  onChangeStarterAiKey,
}: OnboardingProfileStepProps) {
  const [showSplunk, setShowSplunk] = useState(false);
  const [showS1, setShowS1] = useState(false);
  const [showAiKey, setShowAiKey] = useState(false);

  const timezoneOptions = COMMON_TIMEZONES.includes(timezone)
    ? COMMON_TIMEZONES
    : [timezone, ...COMMON_TIMEZONES];

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-card p-3.5 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-bright">
          <User className="h-4 w-4 text-accent" aria-hidden="true" />
          <span>Analyst Identity</span>
        </div>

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
      </div>

      {setupMode === "team_join" && (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-3">
          <div className="space-y-0.5">
            <h2 className="text-xs font-semibold text-bright">
              Personal API Token Overrides (Optional)
            </h2>
            <p className="text-[0.6875rem] text-muted-foreground">
              Override shared team connector tokens with your personal analyst
              credentials for attribution in Splunk or SentinelOne.
            </p>
          </div>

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
                value={personalSplunkToken}
                onChange={(e) => onChangePersonalSplunkToken(e.target.value)}
                className="font-mono"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showSplunk}
                aria-label={
                  showSplunk
                    ? "Hide personal Splunk token"
                    : "Show personal Splunk token"
                }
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
                value={personalS1Token}
                onChange={(e) => onChangePersonalS1Token(e.target.value)}
                className="font-mono"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showS1}
                aria-label={
                  showS1
                    ? "Hide personal SentinelOne token"
                    : "Show personal SentinelOne token"
                }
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
        </div>
      )}

      {setupMode === "local_sqlite" && (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-bright">
            <Sparkles className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>Starter AI Provider Key (Optional)</span>
          </div>
          <p className="text-[0.6875rem] text-muted-foreground">
            Optionally configure an AI provider key now for Hunt & Triage
            copilots, or set it up later in Settings.
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <label
                htmlFor="starter-ai-provider"
                className="block text-xs font-semibold text-bright"
              >
                Provider
              </label>
              <select
                id="starter-ai-provider"
                name="starterAiProvider"
                value={starterAiProvider}
                onChange={(e) =>
                  onChangeStarterAiProvider(e.target.value as StarterAiProvider)
                }
                className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
              >
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="gemini">Google Gemini</option>
                <option value="ollama">Ollama (Local)</option>
              </select>
            </div>

            <div className="sm:col-span-2 space-y-1">
              <label
                htmlFor="starter-ai-key"
                className="block text-xs font-semibold text-bright"
              >
                API Key (Optional)
              </label>
              <div className="flex items-center gap-1.5">
                <Input
                  id="starter-ai-key"
                  name="starterAiKey"
                  type={showAiKey ? "text" : "password"}
                  autoComplete="new-password"
                  placeholder={
                    starterAiProvider === "ollama"
                      ? "Not required for local Ollama"
                      : "Paste provider API key"
                  }
                  value={starterAiKey}
                  onChange={(e) => onChangeStarterAiKey(e.target.value)}
                  className="font-mono"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-pressed={showAiKey}
                  aria-label={
                    showAiKey ? "Hide starter AI key" : "Show starter AI key"
                  }
                  onClick={() => setShowAiKey((v) => !v)}
                >
                  {showAiKey ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
