import { useEffect, useMemo, useState } from "react";
import { Bookmark, Copy, Lock, Pencil, Play, Plus, Search, Trash2 } from "lucide-react";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS, extractTemplateVariables, SAVED_COMMAND_CATEGORIES,
  SAVED_COMMAND_LOOKBACKS, type SavedCommandCategory, type SavedCommandItem,
  type SavedCommandScope, type SaveSavedCommandPayload,
} from "../../lib/savedCommandVars";
import type { Persona } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "../ui/dialog";
import { Input } from "../ui/input";
import { Textarea } from "../ui/textarea";

export interface SavedCommandsModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  commands?: SavedCommandItem[];
  currentAnalystId?: string;
  isAdmin?: boolean;
  personas?: Persona[];
  initialEditCommand?: SavedCommandItem | null;
  initialCreateMode?: boolean;
  onSaveCommand?: (payload: SaveSavedCommandPayload) => Promise<SavedCommandItem | void> | SavedCommandItem | void;
  onDeleteCommand?: (commandId: string) => Promise<void> | void;
  onUseCommand?: (command: SavedCommandItem) => void;
}

interface EditorDraft {
  id: string | null;
  title: string;
  description: string;
  prompt_template: string;
  category: SavedCommandCategory | string;
  scope: SavedCommandScope;
  default_persona_id: string;
  default_lookback: string;
}

const EMPTY_DRAFT: EditorDraft = {
  id: null, title: "", description: "", prompt_template: "",
  category: "hunt", scope: "personal", default_persona_id: "", default_lookback: "",
};

function canMutateCommand(cmd: SavedCommandItem, analystId: string, isAdmin: boolean): boolean {
  if (cmd.scope === "shared" || cmd.is_builtin) return isAdmin;
  if (!analystId.trim()) return true;
  return cmd.owner.trim().toLowerCase() === analystId.trim().toLowerCase();
}

export function SavedCommandsModal({
  open, onOpenChange, commands = DEFAULT_BUILTIN_SAVED_COMMANDS,
  currentAnalystId = "", isAdmin = false, personas = [],
  initialEditCommand = null, initialCreateMode = false,
  onSaveCommand, onDeleteCommand, onUseCommand,
}: SavedCommandsModalProps) {
  const [tab, setTab] = useState<"all" | "shared" | "personal">("all");
  const [search, setSearch] = useState("");
  const [mode, setMode] = useState<"list" | "edit">("list");
  const [draft, setDraft] = useState<EditorDraft>(EMPTY_DRAFT);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    setSearch("");
    if (initialEditCommand) {
      setDraft({
        id: initialEditCommand.id, title: initialEditCommand.title,
        description: initialEditCommand.description, prompt_template: initialEditCommand.prompt_template,
        category: initialEditCommand.category || "hunt", scope: initialEditCommand.scope,
        default_persona_id: initialEditCommand.default_persona_id ?? "",
        default_lookback: initialEditCommand.default_lookback ?? "",
      });
      setMode("edit");
    } else if (initialCreateMode) {
      setDraft(EMPTY_DRAFT);
      setMode("edit");
    } else {
      setMode("list");
    }
  }, [open, initialEditCommand, initialCreateMode]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return commands.filter((c) => {
      if (tab === "shared" && c.scope !== "shared") return false;
      if (tab === "personal" && c.scope !== "personal") return false;
      return !q || c.title.toLowerCase().includes(q) || c.description.toLowerCase().includes(q)
        || c.category.toLowerCase().includes(q) || c.prompt_template.toLowerCase().includes(q);
    });
  }, [commands, tab, search]);

  const detectedVars = useMemo(() => extractTemplateVariables(draft.prompt_template), [draft.prompt_template]);

  function openEditor(next: EditorDraft) {
    setError(""); setDraft(next); setMode("edit");
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    const title = draft.title.trim();
    const prompt_template = draft.prompt_template.trim();
    if (!title) { setError("Command title is required."); return; }
    if (!prompt_template) { setError("Prompt template is required."); return; }
    if (draft.scope === "shared" && !isAdmin) { setError("Admin privileges are required to save Shared (Team) commands."); return; }
    setSaving(true); setError("");
    try {
      await onSaveCommand?.({
        id: draft.id, title, description: draft.description.trim(), prompt_template,
        category: draft.category, scope: draft.scope,
        default_persona_id: draft.default_persona_id || null,
        default_lookback: draft.default_lookback || null,
      });
      setMode("list");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[86vh] max-w-3xl flex-col gap-3" data-testid="saved-commands-modal">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bookmark className="h-4 w-4 text-accent-bright" aria-hidden="true" />
            <span>{mode === "edit" ? (draft.id ? "Edit Saved Command" : "New Saved Command") : "Saved Commands"}</span>
            <Badge variant="secondary" className="font-mono text-[0.625rem]">{commands.length}</Badge>
          </DialogTitle>
          <DialogDescription>
            Reusable SOC hunt playbooks with optional {"{{variable}}"} placeholders. Secrets are automatically redacted before persistence.
          </DialogDescription>
        </DialogHeader>

        {error && (
          <div role="alert" className="rounded-md border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright">
            {error}
          </div>
        )}

        {mode === "list" ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <div role="tablist" aria-label="Saved Commands Scope" className="inline-flex rounded-lg border border-border bg-deep p-0.5">
                {([{ id: "all", label: "All" }, { id: "shared", label: "Team" }, { id: "personal", label: "Personal" }] as const).map((item) => (
                  <button
                    key={item.id} type="button" role="tab" aria-selected={tab === item.id} onClick={() => setTab(item.id)}
                    className={tab === item.id ? "rounded-md bg-primary px-2.5 py-1 text-[0.6875rem] font-semibold text-primary-foreground" : "rounded-md px-2.5 py-1 text-[0.6875rem] font-medium text-muted-foreground hover:text-bright"}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              <div className="relative min-w-[180px] flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" aria-hidden="true" />
                <Input type="search" aria-label="Search saved commands" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search commands..." className="h-7 pl-8 text-xs" />
              </div>
              <Button type="button" size="xs" variant="default" onClick={() => openEditor(EMPTY_DRAFT)}>
                <Plus className="h-3 w-3" aria-hidden="true" /><span>New Command</span>
              </Button>
            </div>

            <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-1">
              {filtered.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">No saved commands match this filter.</div>
              ) : (
                filtered.map((cmd) => {
                  const editable = canMutateCommand(cmd, currentAnalystId, isAdmin);
                  const vars = extractTemplateVariables(cmd.prompt_template);
                  return (
                    <div key={cmd.id} data-testid={`saved-command-row-${cmd.id}`} className="flex flex-col gap-2 rounded-lg border border-border bg-deep/75 p-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-semibold text-bright">{cmd.title}</span>
                          <Badge variant={cmd.scope === "shared" ? "cyan" : "secondary"} className="text-[0.59375rem]">{cmd.scope === "shared" ? "Team" : "Personal"}</Badge>
                          <Badge variant="outline" className="font-mono text-[0.5625rem] uppercase">{cmd.category}</Badge>
                          {cmd.is_builtin && <Badge variant="purple" className="text-[0.5625rem]">Built-in</Badge>}
                        </div>
                        {cmd.description && <p className="text-[0.6875rem] text-muted-foreground">{cmd.description}</p>}
                        {vars.length > 0 && (
                          <div className="flex flex-wrap gap-1 pt-0.5">
                            {vars.map((v) => <span key={v} className="rounded bg-card px-1.5 py-0.5 font-mono text-[0.59375rem] text-cyan-bright">{`{{${v}}}`}</span>)}
                          </div>
                        )}
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-1">
                        {onUseCommand && (
                          <Button type="button" size="xs" variant="cyan" onClick={() => { onUseCommand(cmd); onOpenChange(false); }}>
                            <Play className="h-3 w-3" aria-hidden="true" /><span>Use</span>
                          </Button>
                        )}
                        {(cmd.is_builtin || cmd.scope === "shared") && (
                          <Button
                            type="button" size="xs" variant="outline" aria-label={`Duplicate ${cmd.title} to personal`}
                            onClick={() => openEditor({
                              id: null, title: `${cmd.title} (Copy)`.slice(0, 80), description: cmd.description,
                              prompt_template: cmd.prompt_template, category: cmd.category || "hunt", scope: "personal",
                              default_persona_id: cmd.default_persona_id ?? "", default_lookback: cmd.default_lookback ?? "",
                            })}
                          >
                            <Copy className="h-3 w-3" aria-hidden="true" /><span>Duplicate</span>
                          </Button>
                        )}
                        {editable && (
                          <>
                            <Button
                              type="button" size="xs" variant="ghost" aria-label={`Edit ${cmd.title}`}
                              onClick={() => openEditor({
                                id: cmd.id, title: cmd.title, description: cmd.description,
                                prompt_template: cmd.prompt_template, category: cmd.category || "hunt", scope: cmd.scope,
                                default_persona_id: cmd.default_persona_id ?? "", default_lookback: cmd.default_lookback ?? "",
                              })}
                            >
                              <Pencil className="h-3 w-3" aria-hidden="true" />
                            </Button>
                            <Button
                              type="button" size="xs" variant="ghost" aria-label={`Delete ${cmd.title}`}
                              onClick={() => { setError(""); void Promise.resolve(onDeleteCommand?.(cmd.id)).catch((err) => setError(err instanceof Error ? err.message : String(err))); }}
                              className="text-destructive-bright hover:bg-destructive/15"
                            >
                              <Trash2 className="h-3 w-3" aria-hidden="true" />
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </>
        ) : (
          <form onSubmit={(e) => void handleSave(e)} className="space-y-3 overflow-y-auto pr-1">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="sc-title" className="text-xs font-medium text-bright">Title</label>
                <Input id="sc-title" maxLength={80} value={draft.title} onChange={(e) => setDraft((p) => ({ ...p, title: e.target.value }))} placeholder="e.g. Hunt Kerberoasting Spikes" className="h-8 text-xs" />
              </div>
              <div className="space-y-1">
                <label htmlFor="sc-category" className="text-xs font-medium text-bright">Category</label>
                <select id="sc-category" value={draft.category} onChange={(e) => setDraft((p) => ({ ...p, category: e.target.value }))} className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground">
                  {SAVED_COMMAND_CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
                </select>
              </div>
            </div>
            <div className="space-y-1">
              <label htmlFor="sc-description" className="text-xs font-medium text-bright">Description</label>
              <Input id="sc-description" maxLength={280} value={draft.description} onChange={(e) => setDraft((p) => ({ ...p, description: e.target.value }))} placeholder="Short summary shown on command cards..." className="h-8 text-xs" />
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="sc-scope" className="flex items-center gap-1 text-xs font-medium text-bright">
                  <span>Scope</span>{!isAdmin && <Lock className="h-3 w-3 text-dim" aria-hidden="true" />}
                </label>
                <select id="sc-scope" value={draft.scope} onChange={(e) => setDraft((p) => ({ ...p, scope: e.target.value as SavedCommandScope }))} className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground">
                  <option value="personal">Personal</option>
                  <option value="shared" disabled={!isAdmin}>{isAdmin ? "Shared (Team)" : "Shared (Admin only)"}</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="sc-lookback" className="text-xs font-medium text-bright">Default Lookback</label>
                <select id="sc-lookback" value={draft.default_lookback} onChange={(e) => setDraft((p) => ({ ...p, default_lookback: e.target.value }))} className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground">
                  <option value="">Keep current</option>
                  {SAVED_COMMAND_LOOKBACKS.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="sc-persona" className="text-xs font-medium text-bright">Default Persona</label>
                <select id="sc-persona" value={draft.default_persona_id} onChange={(e) => setDraft((p) => ({ ...p, default_persona_id: e.target.value }))} className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground">
                  <option value="">None</option>
                  {personas.map((p) => <option key={p.id} value={p.id}>@{p.handle} — {p.name}</option>)}
                </select>
              </div>
            </div>
            <div className="space-y-1">
              <label htmlFor="sc-prompt" className="text-xs font-medium text-bright">Prompt Template</label>
              <Textarea id="sc-prompt" rows={5} maxLength={8192} value={draft.prompt_template} onChange={(e) => setDraft((p) => ({ ...p, prompt_template: e.target.value }))} placeholder="Write a prompt template. Use {{variable_name}} for analyst-filled placeholders..." className="font-mono text-xs" />
              {detectedVars.length > 0 && (
                <div className="flex flex-wrap items-center gap-1 pt-1 text-[0.65625rem] text-muted-foreground">
                  <span>Detected variables:</span>
                  {detectedVars.map((v) => <Badge key={v} variant="cyan" className="font-mono text-[0.59375rem]">{`{{${v}}}`}</Badge>)}
                </div>
              )}
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" size="sm" onClick={() => setMode("list")}>Back to List</Button>
              <Button type="submit" size="sm" variant="default" disabled={saving}>{saving ? "Saving..." : draft.id ? "Save Changes" : "Create Command"}</Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
