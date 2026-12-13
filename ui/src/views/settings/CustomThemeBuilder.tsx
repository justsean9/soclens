import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  Paintbrush,
  RotateCcw,
  Save,
  Trash2,
  Upload,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { evaluateThemeContrast } from "../../themes/contrast";
import { BUILTIN_THEME_ID_SET } from "../../themes/themeRegistry";
import {
  exportThemeToJson,
  FONT_PRESET_STACKS,
  importThemeFromJson,
  isSafeCssColorValue,
  slugifyThemeId,
  THEME_TOKEN_GROUPS,
  type ElevationScale,
  type FontPreset,
  type RadiusScale,
  type ThemeDefinition,
} from "../../themes/themeSchema";

export interface CustomThemeBuilderProps {
  allThemes: ThemeDefinition[];
  activeThemeId: string;
  isAdmin: boolean;
  collapsible?: boolean;
  defaultExpanded?: boolean;
  onSavePersonal: (theme: ThemeDefinition, applyImmediately?: boolean) => Promise<void>;
  onDeletePersonal: (themeId: string) => Promise<void>;
  onSaveOrg?: (theme: ThemeDefinition, applyImmediately?: boolean) => Promise<void>;
  onDeleteOrg?: (themeId: string) => Promise<void>;
  onPreview: (theme: ThemeDefinition) => void;
  onRevertPreview: () => void;
}

function cloneToDraft(source: ThemeDefinition, existingIds: Set<string>): ThemeDefinition {
  let candidateId = slugifyThemeId(`${source.id}-custom`);
  let suffix = 2;
  while (existingIds.has(candidateId) || BUILTIN_THEME_ID_SET.has(candidateId)) {
    candidateId = slugifyThemeId(`${source.id}-custom-${suffix}`);
    suffix += 1;
  }
  return {
    ...source,
    version: 1,
    id: candidateId,
    name: `${source.name} (Custom)`,
    scope: "personal",
    base_theme_id: source.id,
    tokens: { ...source.tokens },
    structure: { ...source.structure },
    wcag_override: false,
  };
}

export function CustomThemeBuilder({
  allThemes,
  activeThemeId,
  isAdmin,
  collapsible = false,
  defaultExpanded = true,
  onSavePersonal,
  onDeletePersonal,
  onSaveOrg,
  onDeleteOrg,
  onPreview,
  onRevertPreview,
}: CustomThemeBuilderProps) {
  const [expanded, setExpanded] = useState(collapsible ? defaultExpanded : true);
  const existingIds = useMemo(() => new Set(allThemes.map((t) => t.id)), [allThemes]);
  const [draft, setDraft] = useState<ThemeDefinition>(() => {
    const active = allThemes.find((t) => t.id === activeThemeId) ?? allThemes[0];
    return active.scope === "builtin" ? cloneToDraft(active, existingIds) : { ...active };
  });
  const [isPreviewing, setIsPreviewing] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [conflictTheme, setConflictTheme] = useState<ThemeDefinition | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const contrast = useMemo(() => evaluateThemeContrast(draft.tokens), [draft.tokens]);
  const isPreviewingRef = useRef(isPreviewing);
  const onRevertPreviewRef = useRef(onRevertPreview);
  useEffect(() => {
    isPreviewingRef.current = isPreviewing;
    onRevertPreviewRef.current = onRevertPreview;
  }, [isPreviewing, onRevertPreview]);
  useEffect(() => {
    if (isPreviewing) onPreview(draft);
  }, [isPreviewing, draft, onPreview]);
  useEffect(() => {
    return () => {
      if (isPreviewingRef.current) onRevertPreviewRef.current();
    };
  }, []);

  function updateDraft(updater: (prev: ThemeDefinition) => ThemeDefinition) {
    setDraft(updater);
  }

  function handleStartClone(sourceId: string) {
    const src = allThemes.find((t) => t.id === sourceId);
    if (!src) return;
    const cloned = cloneToDraft(src, existingIds);
    setDraft(cloned);
    setErr(null);
    setMsg(`Cloned "${src.name}" into draft.`);
  }

  function handleDuplicateDraft() {
    const cloned = cloneToDraft(draft, existingIds);
    setDraft(cloned);
    setErr(null);
    setMsg(`Duplicated "${draft.name}" into draft.`);
  }

  function handleEditExisting(themeId: string) {
    const hit = allThemes.find((t) => t.id === themeId);
    if (!hit) return;
    const copy: ThemeDefinition = {
      ...hit,
      tokens: { ...hit.tokens },
      structure: { ...hit.structure },
    };
    setDraft(copy);
    setErr(null);
    setMsg(`Loaded "${hit.name}" for editing.`);
  }

  function handleTogglePreview() {
    if (isPreviewing) {
      setIsPreviewing(false);
      onRevertPreview();
    } else {
      setIsPreviewing(true);
    }
  }

  async function handleSave(asOrg: boolean) {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const cleanId = BUILTIN_THEME_ID_SET.has(draft.id)
        ? slugifyThemeId(`${draft.id}-custom`)
        : draft.id;
      const toSave: ThemeDefinition = {
        ...draft,
        id: cleanId,
        scope: asOrg ? "org" : "personal",
        wcag_override: !contrast.allPassed ? Boolean(draft.wcag_override) : false,
      };
      if (asOrg) {
        if (!onSaveOrg) throw new Error("Admin permission required to publish Org Themes.");
        await onSaveOrg(toSave, true);
        setMsg(`Published Org Theme "${toSave.name}".`);
      } else {
        await onSavePersonal(toSave, true);
        setMsg(`Saved Personal Theme "${toSave.name}".`);
      }
      setDraft(toSave);
      setIsPreviewing(false);
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteCurrent() {
    setBusy(true);
    setErr(null);
    try {
      if (draft.scope === "org" && onDeleteOrg) {
        await onDeleteOrg(draft.id);
      } else {
        await onDeletePersonal(draft.id);
      }
      setIsPreviewing(false);
      const fallback = allThemes[0];
      if (fallback) setDraft(cloneToDraft(fallback, existingIds));
      setMsg(`Deleted custom theme "${draft.name}".`);
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  function handleExportJson() {
    const json = exportThemeToJson(draft);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${draft.id}.soclens-theme.json`;
    a.click();
    URL.revokeObjectURL(url);
    setMsg(`Exported ${draft.id}.soclens-theme.json`);
  }

  function handleImportParse() {
    setErr(null);
    const parsed = importThemeFromJson(importText, BUILTIN_THEME_ID_SET);
    if (!parsed.ok) {
      setErr(parsed.error);
      return;
    }
    if (existingIds.has(parsed.theme.id)) {
      setConflictTheme(parsed.theme);
      return;
    }
    setDraft({ ...parsed.theme, scope: "personal" });
    setImportOpen(false);
    setImportText("");
    setMsg(`Imported "${parsed.theme.name}" into draft.`);
  }

  const customThemes = allThemes.filter((t) => t.scope !== "builtin");

  return (
    <Card className="space-y-4 p-4" data-testid="custom-theme-builder">
      <div className={expanded ? "flex flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-3" : "flex flex-wrap items-center justify-between gap-2"}>
        <div className="flex items-center gap-2">
          <Paintbrush className="h-4 w-4 text-accent-bright" />
          <div>
            <h4 className="text-xs font-semibold text-bright">Custom Theme Builder</h4>
            <p className="text-[0.6875rem] text-muted-foreground">
              Clone, customize tokens &amp; radii, validate WCAG AA contrast, and import/export JSON.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {collapsible && (
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-expanded={expanded}
              onClick={() => setExpanded((v) => !v)}
              data-testid="custom-theme-builder-toggle"
            >
              {expanded ? <ChevronDown className="mr-1 h-3 w-3" /> : <ChevronRight className="mr-1 h-3 w-3" />}
              {expanded ? "Hide Builder" : "Customize Theme"}
            </Button>
          )}
          {expanded && (
            <>
              <Select value="__clone__" onValueChange={handleStartClone}>
                <SelectTrigger className="h-7 w-44 text-xs" aria-label="Clone Theme">
                  <SelectValue placeholder="Clone from theme..." />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__clone__" disabled>
                    Clone from theme...
                  </SelectItem>
                  {allThemes.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              {customThemes.length > 0 && (
                <Select value="__edit__" onValueChange={handleEditExisting}>
                  <SelectTrigger className="h-7 w-40 text-xs" aria-label="Edit Custom Theme">
                    <SelectValue placeholder="Edit saved..." />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__edit__" disabled>
                      Edit saved...
                    </SelectItem>
                    {customThemes.map((t) => (
                      <SelectItem key={t.id} value={t.id}>
                        [{t.scope === "org" ? "Org" : "Mine"}] {t.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}

              <Button
                type="button"
                size="xs"
                variant={isPreviewing ? "cyan" : "outline"}
                onClick={handleTogglePreview}
                data-testid="theme-live-preview-toggle"
              >
                <Eye className="mr-1 h-3 w-3" />
                {isPreviewing ? "Previewing Live" : "Live Preview"}
              </Button>
              {isPreviewing && (
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={() => {
                    setIsPreviewing(false);
                    onRevertPreview();
                  }}
                  data-testid="theme-revert-preview"
                >
                  <RotateCcw className="mr-1 h-3 w-3" />
                  Revert
                </Button>
              )}
            </>
          )}
        </div>
      </div>

      {!expanded ? null : (
        <>

      {/* Metadata + Structural Controls */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
        <Input
          value={draft.name}
          onChange={(e) => updateDraft((p) => ({ ...p, name: e.target.value }))}
          placeholder="Theme Name"
          aria-label="Custom Theme Name"
          className="text-xs"
        />
        <Input
          value={draft.id}
          onChange={(e) => updateDraft((p) => ({ ...p, id: slugifyThemeId(e.target.value) }))}
          placeholder="theme-slug-id"
          aria-label="Custom Theme Slug"
          className="font-mono text-xs"
        />
        <Select
          value={draft.mode}
          onValueChange={(v) =>
            updateDraft((p) => ({ ...p, mode: v === "light" ? "light" : "dark" }))
          }
        >
          <SelectTrigger className="text-xs" aria-label="Theme Mode">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="dark">Dark Mode</SelectItem>
            <SelectItem value="light">Light Mode</SelectItem>
          </SelectContent>
        </Select>
        <Select
          value={draft.structure.radius_scale}
          onValueChange={(v) =>
            updateDraft((p) => ({
              ...p,
              structure: { ...p.structure, radius_scale: v as RadiusScale },
            }))
          }
        >
          <SelectTrigger className="text-xs" aria-label="Radius Scale">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="sharp">Radius: Sharp (0px)</SelectItem>
            <SelectItem value="default">Radius: Default (6px)</SelectItem>
            <SelectItem value="rounded">Radius: Rounded (10px)</SelectItem>
            <SelectItem value="pill">Radius: Pill (14px)</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
        <Select
          value={draft.structure.elevation}
          onValueChange={(v) =>
            updateDraft((p) => ({
              ...p,
              structure: { ...p.structure, elevation: v as ElevationScale },
            }))
          }
        >
          <SelectTrigger className="text-xs" aria-label="Elevation Scale">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="flat">Elevation: Flat</SelectItem>
            <SelectItem value="subtle">Elevation: Subtle</SelectItem>
            <SelectItem value="elevated">Elevation: Elevated</SelectItem>
            <SelectItem value="crisp">Elevation: Crisp Border</SelectItem>
          </SelectContent>
        </Select>

        <Select
          value={draft.structure.font_preset}
          onValueChange={(v) =>
            updateDraft((p) => ({
              ...p,
              structure: { ...p.structure, font_preset: v as FontPreset },
            }))
          }
        >
          <SelectTrigger className="text-xs" aria-label="Font Preset">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(Object.keys(FONT_PRESET_STACKS) as FontPreset[]).map((k) => (
              <SelectItem key={k} value={k}>
                Font: {FONT_PRESET_STACKS[k].label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <label className="flex items-center gap-2 rounded border border-border/50 px-2.5 py-1.5 text-xs">
          <Switch
            checked={draft.structure.high_contrast_borders}
            onCheckedChange={(v) =>
              updateDraft((p) => ({
                ...p,
                structure: { ...p.structure, high_contrast_borders: v },
              }))
            }
          />
          <span>High-Contrast Borders</span>
        </label>

        <label className="flex items-center gap-2 rounded border border-border/50 px-2.5 py-1.5 text-xs">
          <Switch
            checked={draft.structure.crt_scanlines}
            onCheckedChange={(v) =>
              updateDraft((p) => ({
                ...p,
                structure: { ...p.structure, crt_scanlines: v },
              }))
            }
          />
          <span>CRT Scanlines</span>
        </label>
      </div>

      {/* Grouped Token Pickers */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {THEME_TOKEN_GROUPS.map((group) => (
          <div key={group.id} className="space-y-1.5 rounded-lg border border-border/50 bg-surface p-2.5">
            <div className="text-[0.6875rem] font-semibold uppercase tracking-wider text-dim">
              {group.label}
            </div>
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {group.tokens.map((tok) => {
                const val = draft.tokens[tok.key] ?? "";
                const hexVal = /^#[0-9a-f]{6}$/i.test(val) ? val : "#151e31";
                const valid = !val || isSafeCssColorValue(val);
                return (
                  <div key={tok.key} className="flex items-center gap-1.5 text-[0.6875rem]">
                    <input
                      type="color"
                      value={hexVal}
                      aria-label={`${tok.label} color picker`}
                      onChange={(e) =>
                        updateDraft((p) => ({
                          ...p,
                          tokens: { ...p.tokens, [tok.key]: e.target.value },
                        }))
                      }
                      className="h-7 w-7 shrink-0 cursor-pointer rounded border border-border bg-deep p-0 [&::-webkit-color-swatch-wrapper]:p-0.5 [&::-webkit-color-swatch]:rounded-sm [&::-webkit-color-swatch]:border-0"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[0.625rem] text-muted-foreground">{tok.label}</div>
                      <Input
                        aria-label={`${tok.label} color value`}
                        aria-invalid={!valid}
                        value={val}
                        onChange={(e) =>
                          updateDraft((p) => ({
                            ...p,
                            tokens: { ...p.tokens, [tok.key]: e.target.value },
                          }))
                        }
                        className={`h-6 font-mono text-[0.65625rem] ${!valid ? "border-destructive" : ""}`}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {/* Live WCAG AA Contrast Scorecard */}
      <div
        className="space-y-2 rounded-lg border border-border/60 bg-deep p-3"
        data-testid="wcag-contrast-scorecard"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold">
            {contrast.allPassed ? (
              <CheckCircle2 className="h-4 w-4 text-ok-bright" />
            ) : (
              <AlertTriangle className="h-4 w-4 text-warn-bright" />
            )}
            <span>
              WCAG AA Contrast Scorecard ({contrast.passingCount}/{contrast.checks.length} passing)
            </span>
          </div>
          {!contrast.allPassed && (
            <label className="flex items-center gap-1.5 text-[0.6875rem] text-warn-bright">
              <Checkbox
                checked={Boolean(draft.wcag_override)}
                onChange={(e) =>
                  updateDraft((p) => ({ ...p, wcag_override: e.target.checked }))
                }
                data-testid="wcag-override-checkbox"
              />
              <span>Acknowledge low-contrast override</span>
            </label>
          )}
        </div>
        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
          {contrast.checks.map((c) => (
            <div
              key={c.id}
              className="flex items-center justify-between rounded border border-border/40 bg-surface px-2 py-1 text-[0.65625rem]"
            >
              <span className="truncate text-muted-foreground">{c.label}</span>
              <Badge variant={c.passed ? "ok" : "warn"} className="ml-1 font-mono text-[0.59375rem]">
                {c.ratio !== null ? `${c.ratio}:1` : "n/a"}
              </Badge>
            </div>
          ))}
        </div>
      </div>

      {/* Import JSON Drawer */}
      {importOpen && (
        <div className="space-y-2 rounded-lg border border-border/60 bg-surface p-3">
          <Textarea
            rows={4}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder="Paste .soclens-theme.json contents..."
            className="font-mono text-[0.6875rem]"
            data-testid="theme-import-textarea"
          />
          <div className="flex items-center gap-2">
            <Button type="button" size="xs" onClick={handleImportParse} data-testid="theme-import-apply">
              Validate &amp; Load Draft
            </Button>
            <Button type="button" size="xs" variant="ghost" onClick={() => setImportOpen(false)}>
              Cancel
            </Button>
          </div>
          {conflictTheme && (
            <div className="flex flex-wrap items-center gap-2 rounded border border-warn/50 bg-warn/10 p-2 text-xs">
              <span>Theme ID &ldquo;{conflictTheme.id}&rdquo; already exists.</span>
              <Button
                type="button"
                size="xs"
                onClick={() => {
                  setDraft({ ...conflictTheme, scope: "personal" });
                  setConflictTheme(null);
                  setImportOpen(false);
                }}
              >
                Overwrite Draft
              </Button>
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  const renamed = cloneToDraft(conflictTheme, existingIds);
                  setDraft(renamed);
                  setConflictTheme(null);
                  setImportOpen(false);
                }}
              >
                Import as Copy
              </Button>
            </div>
          )}
        </div>
      )}

      {err && (
        <div className="rounded border border-destructive/40 bg-destructive/10 px-3 py-1.5 text-xs text-destructive">
          {err}
        </div>
      )}
      {msg && (
        <div className="rounded border border-ok/40 bg-ok/10 px-3 py-1.5 text-xs text-ok-bright">
          {msg}
        </div>
      )}

      {/* Action Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={handleDuplicateDraft}
          >
            <Copy className="mr-1 h-3 w-3" />
            Duplicate
          </Button>
          <Button type="button" size="xs" variant="outline" onClick={handleExportJson}>
            <Download className="mr-1 h-3 w-3" />
            Export JSON
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => setImportOpen((v) => !v)}
            data-testid="theme-import-toggle"
          >
            <Upload className="mr-1 h-3 w-3" />
            Import JSON
          </Button>
          {existingIds.has(draft.id) && !BUILTIN_THEME_ID_SET.has(draft.id) && (
            <Button
              type="button"
              size="xs"
              variant="destructive"
              disabled={busy}
              onClick={() => void handleDeleteCurrent()}
              data-testid="theme-delete-button"
            >
              <Trash2 className="mr-1 h-3 w-3" />
              Delete
            </Button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {isAdmin && onSaveOrg && (
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => void handleSave(true)}
              data-testid="theme-publish-org-button"
            >
              <Building2 className="mr-1 h-3 w-3 text-cyan-bright" />
              Publish Org Theme
            </Button>
          )}
          <Button
            type="button"
            size="xs"
            disabled={busy}
            onClick={() => void handleSave(false)}
            data-testid="theme-save-personal-button"
          >
            <Save className="mr-1 h-3 w-3" />
            Save Personal Theme
          </Button>
        </div>
      </div>
        </>
      )}
    </Card>
  );
}
