import { useEffect, useState } from "react";
import { Keyboard, RotateCcw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Switch } from "../../components/ui/switch";
import {
  formatKeybinding,
  KEYBINDING_ACTIONS,
  normalizeKeyboardEvent,
  resetAllKeybindings,
  resetKeybinding,
  setKeybinding,
  setShowShortcutHints,
  useKeybindings,
  type KeybindingActionId,
  type KeybindingCategory,
} from "../../components/redesign/keybindingsStore";
import { SettingsGroup, SettingsRow } from "./SettingsLayoutPrimitives";

const CATEGORY_LABELS: Record<KeybindingCategory, string> = {
  navigation: "Navigation (5 Views)",
  actions: "Actions & Command Bar",
  system: "System & Overlay",
};

const CATEGORY_ORDER: readonly KeybindingCategory[] = ["navigation", "actions", "system"];

/**
 * Interactive keybinding customization section backed by `keybindingsStore`.
 * Captures chords using physical `e.code`, rejects IME/modifier-only/conflicting inputs,
 * and allows resetting individual bindings or all bindings to defaults.
 */
export function KeybindingsSettingsSection() {
  const { bindings, showShortcutHints } = useKeybindings();
  const [recordingId, setRecordingId] = useState<KeybindingActionId | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!recordingId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === "Escape" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
        setRecordingId(null);
        setErrorMsg(null);
        return;
      }
      const normalized = normalizeKeyboardEvent(e);
      if (!normalized.ok) {
        setErrorMsg(normalized.message);
        if (normalized.reason !== "modifier-only") {
          setRecordingId(null);
        }
        return;
      }
      const saved = setKeybinding(recordingId, normalized.chord);
      if (!saved.ok) {
        setErrorMsg(saved.message);
        setRecordingId(null);
        return;
      }
      setErrorMsg(null);
      setRecordingId(null);
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [recordingId]);

  return (
    <div className="space-y-4" data-testid="settings-keybindings">
      <SettingsGroup
        title="Shortcut Hints &amp; Defaults"
        actions={
          <Button
            type="button"
            variant="outline"
            size="xs"
            data-testid="keybind-reset-all-btn"
            onClick={() => {
              resetAllKeybindings();
              setRecordingId(null);
              setErrorMsg(null);
            }}
            className="gap-1"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            Reset All
          </Button>
        }
      >
        <SettingsRow
          label="Show Shortcut Hints Across Views"
          description="Show keyboard badges on navigation and tool buttons. The bottom bar Commands key is always shown."
        >
          <Switch
            aria-label="Show shortcut hints"
            checked={showShortcutHints}
            onCheckedChange={(checked) => setShowShortcutHints(Boolean(checked))}
          />
        </SettingsRow>
      </SettingsGroup>

      {errorMsg && (
        <div
          role="alert"
          data-testid="keybind-error-alert"
          className="rounded-md border border-destructive/60 bg-destructive-bg/40 px-3 py-2 text-xs text-destructive-bright"
        >
          {errorMsg}
        </div>
      )}

      {CATEGORY_ORDER.map((category) => {
        const actions = KEYBINDING_ACTIONS.filter((a) => a.category === category);
        return (
          <SettingsGroup key={category} title={CATEGORY_LABELS[category]}>
            {actions.map((action) => {
              const isRecording = recordingId === action.id;
              const currentChord = bindings[action.id];
              const isModified = currentChord !== action.defaultChord;
              const display = currentChord ? formatKeybinding(currentChord) : "Unassigned";
              return (
                <SettingsRow
                  key={action.id}
                  label={action.label}
                  description={action.description}
                >
                  <div className="flex items-center gap-1.5">
                    {action.alwaysShowHint && (
                      <Badge variant="cyan" className="text-[0.59375rem]">
                        Always shown
                      </Badge>
                    )}
                    <Button
                      type="button"
                      variant={isRecording ? "cyan" : "outline"}
                      size="xs"
                      data-testid={`keybind-record-${action.id}`}
                      aria-pressed={isRecording}
                      aria-label={`Record shortcut for ${action.label}`}
                      onClick={() => {
                        setErrorMsg(null);
                        setRecordingId((prev) => (prev === action.id ? null : action.id));
                      }}
                      className="min-w-[92px] gap-1 font-mono"
                    >
                      <Keyboard className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span>{isRecording ? "Press keys..." : display}</span>
                    </Button>
                    {isModified && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        aria-label={`Reset ${action.label} shortcut`}
                        onClick={() => {
                          resetKeybinding(action.id);
                          setErrorMsg(null);
                        }}
                      >
                        <RotateCcw className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    )}
                  </div>
                </SettingsRow>
              );
            })}
          </SettingsGroup>
        );
      })}
    </div>
  );
}
