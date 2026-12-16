import { useEffect, useRef, useState } from "react";
import { RotateCcw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import type { Persona } from "../../types";
import type { SectionSaveActions } from "../settings/PersonalIdentityVault";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";

interface PersonasPanelProps {
  personas: Persona[];
  onRefreshPersonas: () => Promise<void>;
  onDirtyStateChange?: (dirty: boolean, actions: SectionSaveActions) => void;
  onStatus: (msg: string) => void;
}

const EMPTY_PERSONA: Persona = {
  id: "",
  name: "",
  handle: "",
  role_title: "SOC Analyst",
  system_prompt: "",
  avatar_badge: "SOC",
};

export function PersonasPanel({
  personas,
  onRefreshPersonas,
  onDirtyStateChange,
  onStatus,
}: PersonasPanelProps) {
  const [selectedId, setSelectedId] = useState<string>(personas[0]?.id ?? "__new__");
  const [form, setForm] = useState<Persona>(personas[0] ?? EMPTY_PERSONA);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [nameInvalid, setNameInvalid] = useState(false);

  const baseline: Persona =
    selectedId === "__new__"
      ? EMPTY_PERSONA
      : personas.find((p) => p.id === selectedId) ?? EMPTY_PERSONA;

  useEffect(() => {
    if (selectedId === "__new__") return;
    const match = personas.find((p) => p.id === selectedId);
    if (match) {
      setForm(match);
    } else if (personas.length > 0) {
      setSelectedId(personas[0].id);
      setForm(personas[0]);
    }
  }, [personas, selectedId]);

  const isDirty =
    form.id !== baseline.id ||
    form.name !== baseline.name ||
    form.handle !== baseline.handle ||
    form.role_title !== baseline.role_title ||
    form.avatar_badge !== baseline.avatar_badge ||
    form.system_prompt !== baseline.system_prompt;

  function handleDiscard() {
    setForm(baseline);
    setErrorMsg(null);
    setSuccessMsg(null);
    setNameInvalid(false);
  }

  async function handleSave(): Promise<boolean> {
    if (!form.name.trim()) {
      const msg = "Persona Display Name is required.";
      setNameInvalid(true);
      setErrorMsg(msg);
      setSuccessMsg(null);
      onStatus(msg);
      return false;
    }
    setNameInvalid(false);
    setErrorMsg(null);
    setSuccessMsg(null);
    setSaving(true);
    try {
      const saved = await soclensApi.upsertPersona({
        ...form,
        id: selectedId === "__new__" ? form.id.trim() : selectedId,
        name: form.name.trim(),
        handle: form.handle.trim() || form.name.trim().toLowerCase().replace(/\s+/g, "-"),
        role_title: form.role_title.trim() || "SOC Analyst",
        avatar_badge: form.avatar_badge.trim() || "SOC",
      });
      await onRefreshPersonas();
      setSelectedId(saved.id);
      setForm(saved);
      const okMsg = `Saved SOC persona '${saved.name}'.`;
      setSuccessMsg(okMsg);
      onStatus(okMsg);
      return true;
    } catch (err) {
      const msg = `Persona save failed: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
      return false;
    } finally {
      setSaving(false);
    }
  }

  const actionsRef = useRef<SectionSaveActions>({ save: handleSave, discard: handleDiscard });
  actionsRef.current = { save: handleSave, discard: handleDiscard };

  useEffect(() => {
    onDirtyStateChange?.(isDirty, {
      save: () => actionsRef.current.save(),
      discard: () => actionsRef.current.discard(),
    });
  }, [isDirty, onDirtyStateChange]);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[270px_1fr]">
      <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
        <div className="flex items-center justify-between">
          <strong className="text-xs text-bright">SOC Personas ({personas.length})</strong>
          <Button
            type="button"
            variant="default"
            size="xs"
            onClick={() => {
              setSelectedId("__new__");
              setForm(EMPTY_PERSONA);
              setErrorMsg(null);
              setSuccessMsg(null);
              setNameInvalid(false);
            }}
          >
            + New
          </Button>
        </div>

        <div className="space-y-1">
          {personas.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                setSelectedId(p.id);
                setForm(p);
                setErrorMsg(null);
                setSuccessMsg(null);
                setNameInvalid(false);
              }}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors",
                selectedId === p.id
                  ? "bg-accent-active text-bright ring-1 ring-accent-brand/60"
                  : "bg-surface/65 text-muted-foreground hover:bg-hover hover:text-bright",
              )}
            >
              <div className="min-w-0">
                <div className="truncate font-semibold">{p.name}</div>
                <div className="truncate font-mono text-[0.625rem] text-dim">@{p.handle}</div>
              </div>
              <Badge variant="cyan">{p.avatar_badge || "SOC"}</Badge>
            </button>
          ))}
          {personas.length === 0 && (
            <div className="py-3 text-xs text-muted-foreground">
              No personas loaded. Click &ldquo;+ New&rdquo; to create one.
            </div>
          )}
        </div>
      </Card>

      <Card className="sl-card space-y-3 border-border/60 bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-2">
          <div className="flex items-center gap-2">
            <strong className="text-xs text-bright">
              {selectedId === "__new__" ? "Create New AI Persona" : `Edit Persona: ${form.name || "Untitled"}`}
            </strong>
            {isDirty && (
              <Badge variant="warn" className="text-[0.625rem]">
                Unsaved changes
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            {isDirty && (
              <Button type="button" variant="ghost" size="xs" disabled={saving} onClick={handleDiscard}>
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                Discard
              </Button>
            )}
            <Button
              type="button"
              variant="ok"
              size="sm"
              disabled={saving}
              onClick={() => void handleSave()}
            >
              {saving ? "Saving..." : "Save Persona"}
            </Button>
          </div>
        </div>

        <SettingsFeedbackBanner
          error={errorMsg}
          success={successMsg}
          onDismissError={() => setErrorMsg(null)}
          onDismissSuccess={() => setSuccessMsg(null)}
        />

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Persona ID (slug)</label>
            <Input
              className="font-mono"
              value={form.id}
              disabled={selectedId !== "__new__"}
              onChange={(e) => setForm((p) => ({ ...p, id: e.target.value }))}
              placeholder="Auto-generated if blank"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Display Name *</label>
            <Input
              aria-invalid={nameInvalid}
              className={cn(nameInvalid && "border-destructive")}
              value={form.name}
              onChange={(e) => {
                setForm((p) => ({ ...p, name: e.target.value }));
                setNameInvalid(false);
                setErrorMsg(null);
                setSuccessMsg(null);
              }}
              placeholder="e.g. Threat Hunter"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Handle</label>
            <Input
              className="font-mono"
              value={form.handle}
              onChange={(e) => setForm((p) => ({ ...p, handle: e.target.value }))}
              placeholder="threat-hunter"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Role Title</label>
            <Input
              value={form.role_title}
              onChange={(e) => setForm((p) => ({ ...p, role_title: e.target.value }))}
              placeholder="Senior Tier-3 SOC Analyst"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Avatar Badge</label>
            <Input
              className="font-mono"
              value={form.avatar_badge}
              onChange={(e) => setForm((p) => ({ ...p, avatar_badge: e.target.value }))}
              placeholder="TH"
            />
          </div>
        </div>

        <div className="space-y-1">
          <label className="text-[0.6875rem] font-semibold text-bright">
            System Prompt / Investigation Persona Instructions
          </label>
          <Textarea
            rows={8}
            className="font-mono text-[0.71875rem]"
            value={form.system_prompt}
            onChange={(e) => setForm((p) => ({ ...p, system_prompt: e.target.value }))}
            placeholder="Describe this persona's investigation methodology, tool preferences, and reporting style..."
          />
        </div>
      </Card>
    </div>
  );
}
