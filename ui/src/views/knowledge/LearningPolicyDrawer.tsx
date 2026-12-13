import { useEffect, useState } from "react";
import { Lock, SlidersHorizontal } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "../../components/ui/sheet";
import type { AIPolicyConfig } from "../../types";

interface LearningPolicyDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  policy: AIPolicyConfig;
  prefixChars: number;
  isAdmin: boolean;
  onUpdatePolicy: (next: AIPolicyConfig) => Promise<void>;
  onStatus: (msg: string) => void;
}

const MAX_PREFIX_CHARS = 2500;

export function LearningPolicyDrawer({
  open,
  onOpenChange,
  policy,
  prefixChars,
  isAdmin,
  onUpdatePolicy,
  onStatus,
}: LearningPolicyDrawerProps) {
  const [tenantFieldsDraft, setTenantFieldsDraft] = useState(policy.env_tenant_fields.join(", "));

  useEffect(() => {
    setTenantFieldsDraft(policy.env_tenant_fields.join(", "));
  }, [policy.env_tenant_fields]);

  const prefixPct = Math.min(100, Math.round((prefixChars / MAX_PREFIX_CHARS) * 100));
  const fieldsUnchanged =
    tenantFieldsDraft
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .join(",") === policy.env_tenant_fields.join(",");

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex flex-col p-0 sm:max-w-md">
        <SheetHeader>
          <div className="flex items-center gap-2 pr-6">
            <SlidersHorizontal className="h-4 w-4 text-cyan-bright" />
            <SheetTitle>Knowledge &amp; Learning Policy</SheetTitle>
            <Badge variant={isAdmin ? "ok" : "secondary"} className="ml-auto text-[0.625rem]">
              {isAdmin ? "Admin" : "Read-only"}
            </Badge>
          </div>
          <SheetDescription>
            Manual-only learning governance, prompt prefix budget, and tenant field isolation.
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 space-y-5 overflow-y-auto p-4 text-xs">
          {!isAdmin && (
            <div
              role="status"
              className="flex items-start gap-2 rounded border border-border bg-card px-3 py-2 text-[0.6875rem] text-muted-foreground"
            >
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-dim" />
              <span>
                Read-only view. Administrator privileges are required to modify tenant field extraction.
              </span>
            </div>
          )}

          <section className="space-y-2 rounded border border-border bg-card p-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-bright">Frozen Prefix Budget</span>
              <span className="font-mono text-[0.6875rem] text-bright">
                {prefixChars.toLocaleString()} / {MAX_PREFIX_CHARS.toLocaleString()} chars ({prefixPct}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full border border-border bg-deep">
              <div
                className={prefixPct >= 90 ? "h-full bg-warn" : "h-full bg-ok"}
                style={{ width: `${prefixPct}%` }}
              />
            </div>
            <p className="text-[0.6875rem] text-muted-foreground">
              Approved lessons are compacted into the prompt prefix up to 2,500 characters per tenant scope.
            </p>
          </section>

          <section className="space-y-1.5 rounded border border-ok/30 bg-ok-bg/40 p-3">
            <div className="font-semibold text-bright">Manual-Only Learning Active</div>
            <p className="text-[0.6875rem] text-muted-foreground leading-relaxed">
              Auto-learning from chats, alert closures, and background platform scans is disabled.
              SOCLens AI reads directly from <strong>Static Reference Context</strong> (Splunk ES A&amp;I,
              authorized tools, runbooks) and <strong>Manually Taught Lessons</strong> (via{" "}
              <code>/learn</code>, <strong>+ Teach Lesson</strong>, or opt-in closeout). Semi-auto
              entity extraction surfaces drift suggestions in Entity Map for analyst review.
            </p>
          </section>

          <section className="space-y-1.5">
            <label
              htmlFor="kb-tenant-fields"
              className="block font-semibold text-bright"
            >
              Tenant Fields (comma-separated)
            </label>
            <Input
              id="kb-tenant-fields"
              aria-label="Tenant Fields"
              disabled={!isAdmin}
              value={tenantFieldsDraft}
              onChange={(e) => setTenantFieldsDraft(e.target.value)}
              placeholder="tenant, customer_code, site_name"
              className="w-full font-mono text-xs"
            />
            <div className="flex items-center justify-between gap-2 pt-1">
              <span className="text-[0.6875rem] text-muted-foreground">
                Ordered field names used to isolate customer telemetry.
              </span>
              <Button
                size="xs"
                variant="outline"
                disabled={!isAdmin || fieldsUnchanged}
                onClick={() => {
                  const parsed = tenantFieldsDraft
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean);
                  if (parsed.length > 0) {
                    void onUpdatePolicy({ ...policy, env_tenant_fields: parsed });
                    onStatus(`Saved tenant fields: ${parsed.join(", ")}`);
                  }
                }}
              >
                Save Fields
              </Button>
            </div>
          </section>
        </div>
      </SheetContent>
    </Sheet>
  );
}
