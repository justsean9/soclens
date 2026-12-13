import { useEffect, useState } from "react";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import type { DiscoveredTenant, SocLearningEntry } from "../../types";
import { KNOWLEDGE_CATEGORIES, evaluateLessonGuard, formatCategoryLabel } from "./knowledgeUtils";

interface TeachLessonModalProps {
  open: boolean;
  defaultTenantFields: string[];
  discoveredTenants?: DiscoveredTenant[];
  isAdmin?: boolean;
  initialTenant?: string;
  initialCategory?: string;
  initialTitle?: string;
  initialLesson?: string;
  onOpenChange: (open: boolean) => void;
  onCreated: (entry: SocLearningEntry) => Promise<void>;
  onError: (msg: string) => void;
}

export function TeachLessonModal({
  open,
  defaultTenantFields,
  discoveredTenants = [],
  isAdmin = true,
  initialTenant,
  initialCategory,
  initialTitle,
  initialLesson,
  onOpenChange,
  onCreated,
  onError,
}: TeachLessonModalProps) {
  const [scope, setScope] = useState<"tenant" | "global">("tenant");
  const [tenantId, setTenantId] = useState("");
  const [tenantField, setTenantField] = useState(defaultTenantFields[0] || "tenant");
  const [category, setCategory] = useState("environment_fact");
  const [status, setStatus] = useState<"pending" | "approved">("pending");
  const [title, setTitle] = useState("");
  const [tagsRaw, setTagsRaw] = useState("");
  const [lesson, setLesson] = useState("");
  const [saving, setSaving] = useState(false);
  const guard = evaluateLessonGuard(title, lesson);

  useEffect(() => {
    if (!open) return;
    if (initialTenant) {
      if (initialTenant === "global") {
        setScope("global");
        setTenantId("");
      } else {
        setScope("tenant");
        setTenantId(initialTenant);
      }
    }
    if (initialCategory) setCategory(initialCategory);
    if (initialTitle) setTitle(initialTitle);
    if (initialLesson) setLesson(initialLesson);
    if (!isAdmin) setStatus("pending");
  }, [open, initialTenant, initialCategory, initialTitle, initialLesson, isAdmin]);

  async function handleSubmit() {
    if (!title.trim() || !lesson.trim()) {
      onError("Lesson title and factual lesson content are required.");
      return;
    }
    if (guard.hasSecret) {
      onError("Redact potential secret or token strings before saving a lesson.");
      return;
    }
    const resolvedTenant = scope === "global" ? "global" : tenantId.trim() || "global";
    const tags = tagsRaw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    setSaving(true);
    try {
      const created = await soclensApi.addKnowledgeEntry({
        tenantId: resolvedTenant,
        tenantField: tenantField.trim() || "tenant",
        category,
        title: title.trim(),
        lesson: lesson.trim(),
        tags,
        status,
      });
      setTitle("");
      setTagsRaw("");
      setLesson("");
      setTenantId("");
      onOpenChange(false);
      await onCreated(created);
    } catch (err) {
      onError(`Failed to teach lesson: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Teach SOC Institutional Knowledge</DialogTitle>
          <DialogDescription>
            Record a factual, tenant-isolated environment rule, benign baseline, or triage playbook.
          </DialogDescription>
        </DialogHeader>

        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void handleSubmit();
          }}
        >
          <div className="space-y-2.5 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label htmlFor="teach-lesson-scope" className="font-semibold text-muted-foreground">
                  Tenant Scope
                </label>
                <select
                  id="teach-lesson-scope"
                  aria-label="Lesson Tenant Scope"
                  value={scope}
                  onChange={(e) => setScope(e.target.value as "tenant" | "global")}
                  className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground"
                >
                  <option value="tenant">Specific Tenant / Customer</option>
                  <option value="global">Global / Cross-Tenant Shared</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="teach-lesson-tenant-id" className="font-semibold text-muted-foreground">
                  {scope === "global" ? "Scope Binding" : "Tenant / Site ID"}
                </label>
                <Input
                  id="teach-lesson-tenant-id"
                  list="kb-discovered-tenants"
                  disabled={scope === "global"}
                  value={scope === "global" ? "global" : tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  placeholder="e.g. ACME-CORP, purple-team-lab"
                />
                <datalist id="kb-discovered-tenants">
                  {discoveredTenants.map((dt) => (
                    <option key={dt.tenant_id} value={dt.tenant_id} />
                  ))}
                </datalist>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label htmlFor="teach-lesson-tenant-field" className="font-semibold text-muted-foreground">
                  Tenant Field
                </label>
                <Input
                  id="teach-lesson-tenant-field"
                  value={tenantField}
                  onChange={(e) => setTenantField(e.target.value)}
                  placeholder="tenant"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="teach-lesson-category" className="font-semibold text-muted-foreground">
                  Category
                </label>
                <select
                  id="teach-lesson-category"
                  aria-label="Lesson Category"
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground"
                >
                  {KNOWLEDGE_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {formatCategoryLabel(c)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="teach-lesson-status" className="font-semibold text-muted-foreground">
                Initial Status
              </label>
              <select
                id="teach-lesson-status"
                aria-label="Lesson Initial Status"
                value={isAdmin ? status : "pending"}
                disabled={!isAdmin}
                onChange={(e) => setStatus(e.target.value as "pending" | "approved")}
                className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground disabled:opacity-70"
              >
                <option value="pending">Pending Admin Review</option>
                {isAdmin && <option value="approved">Approved (Active)</option>}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="teach-lesson-title" className="font-semibold text-muted-foreground">
                Lesson Title <span className="text-destructive-bright" aria-hidden="true">*</span>
              </label>
              <Input
                id="teach-lesson-title"
                aria-required="true"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Approved Qualys Scanner Baseline 10.10.0.50"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="teach-lesson-tags" className="font-semibold text-muted-foreground">
                Tags (comma-separated)
              </label>
              <Input
                id="teach-lesson-tags"
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
                placeholder="splunk_es, false-positive, scanner"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="teach-lesson-body" className="font-semibold text-muted-foreground">
                Factual Lesson <span className="text-destructive-bright" aria-hidden="true">*</span>
              </label>
              <Textarea
                id="teach-lesson-body"
                aria-required="true"
                rows={4}
                value={lesson}
                onChange={(e) => setLesson(e.target.value)}
                placeholder="Describe exact host/IP/account/index behavior without speculative recommendations..."
              />
            </div>
            {guard.hasSecret && (
              <div
                role="alert"
                className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[11px] text-destructive-bright"
              >
                Potential secret/token detected — redact sensitive credentials before saving.
              </div>
            )}
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="default"
              size="sm"
              disabled={saving || guard.hasSecret}
            >
              {saving ? "Saving..." : "Save Knowledge Lesson"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
