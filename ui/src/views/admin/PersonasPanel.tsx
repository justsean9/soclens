import { useEffect, useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import type { Persona } from "../../types";

interface PersonasPanelProps {
  personas: Persona[];
  onRefreshPersonas: () => Promise<void>;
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
  onStatus,
}: PersonasPanelProps) {
  const [selectedId, setSelectedId] = useState<string>(personas[0]?.id ?? "__new__");
  const [form, setForm] = useState<Persona>(personas[0] ?? EMPTY_PERSONA);
  const [saving, setSaving] = useState(false);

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

  async function handleSave() {
    if (!form.name.trim()) {
      onStatus("Persona Display Name is required.");
      return;
    }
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
      onStatus(`Saved SOC persona '${saved.name}'.`);
    } catch (err) {
      onStatus(`Persona save failed: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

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
                <div className="truncate font-mono text-[10px] text-dim">@{p.handle}</div>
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
        <div className="flex items-center justify-between border-b border-border/45 pb-2">
          <strong className="text-xs text-bright">
            {selectedId === "__new__" ? "Create New AI Persona" : `Edit Persona: ${form.name}`}
          </strong>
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

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Persona ID (slug)</label>
            <Input
              className="font-mono"
              value={form.id}
              disabled={selectedId !== "__new__"}
              onChange={(e) => setForm((p) => ({ ...p, id: e.target.value }))}
              placeholder="Auto-generated if blank"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Display Name</label>
            <Input
              value={form.name}
              onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
              placeholder="e.g. Threat Hunter"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Handle</label>
            <Input
              className="font-mono"
              value={form.handle}
              onChange={(e) => setForm((p) => ({ ...p, handle: e.target.value }))}
              placeholder="threat-hunter"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Role Title</label>
            <Input
              value={form.role_title}
              onChange={(e) => setForm((p) => ({ ...p, role_title: e.target.value }))}
              placeholder="Senior Tier-3 SOC Analyst"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Avatar Badge</label>
            <Input
              className="font-mono"
              value={form.avatar_badge}
              onChange={(e) => setForm((p) => ({ ...p, avatar_badge: e.target.value }))}
              placeholder="TH"
            />
          </div>
        </div>

        <div className="space-y-1">
          <label className="text-[11px] font-semibold text-bright">
            System Prompt / Investigation Persona Instructions
          </label>
          <Textarea
            rows={8}
            className="font-mono text-[11.5px]"
            value={form.system_prompt}
            onChange={(e) => setForm((p) => ({ ...p, system_prompt: e.target.value }))}
            placeholder="Describe this persona's investigation methodology, tool preferences, and reporting style..."
          />
        </div>
      </Card>
    </div>
  );
}
