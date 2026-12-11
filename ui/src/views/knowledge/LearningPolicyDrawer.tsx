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
            <SheetTitle>Self-Learning Policy &amp; Prefix Budget</SheetTitle>
            <Badge variant={isAdmin ? "ok" : "secondary"} className="ml-auto text-[10px]">
              {isAdmin ? "Admin" : "Read-only"}
            </Badge>
          </div>
          <SheetDescription>
            Governance controls for automated knowledge staging, connector discovery, and tenant field extraction.
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 space-y-5 overflow-y-auto p-4 text-xs">
          {!isAdmin && (
            <div
              role="status"
              className="flex items-start gap-2 rounded border border-border bg-card px-3 py-2 text-[11px] text-muted-foreground"
            >
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-dim" />
              <span>
                Read-only view. Administrator privileges are required to modify self-learning mode, auto-learn connectors, or tenant fields.
              </span>
            </div>
          )}

          <section className="space-y-2 rounded border border-border bg-card p-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-bright">Frozen Prefix Budget</span>
              <span className="font-mono text-[11px] text-bright">
                {prefixChars.toLocaleString()} / {MAX_PREFIX_CHARS.toLocaleString()} chars ({prefixPct}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full border border-border bg-deep">
              <div
                className={prefixPct >= 90 ? "h-full bg-warn" : "h-full bg-ok"}
                style={{ width: `${prefixPct}%` }}
              />
            </div>
            <p className="text-[11px] text-muted-foreground">
              Approved lessons are compacted into the prompt prefix up to 2,500 characters per tenant scope.
            </p>
          </section>

          <section className="space-y-1.5">
            <label
              htmlFor="kb-self-learning-mode"
              className="block font-semibold text-bright"
            >
              Self-Learning Mode
            </label>
            <select
              id="kb-self-learning-mode"
              aria-label="Self-Learning Mode"
              disabled={!isAdmin}
              value={policy.learning_mode || "manual"}
              onChange={(e) =>
                void onUpdatePolicy({ ...policy, learning_mode: e.target.value })
              }
              className="h-8 w-full rounded border border-input bg-deep px-2.5 text-xs text-foreground disabled:cursor-not-allowed disabled:opacity-60"
            >
              <option value="manual">manual (Stage Pending Review)</option>
              <option value="auto">auto (Auto-Approve High-Confidence)</option>
            </select>
          </section>

          <section className="space-y-2">
            <div className="font-semibold text-bright">Auto-Learn Platform Connectors</div>
            <div className="grid grid-cols-2 gap-2 rounded border border-border bg-card p-3">
              <label className="flex cursor-pointer items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={policy.auto_splunk_learning_enabled}
                  onChange={(e) =>
                    void onUpdatePolicy({
                      ...policy,
                      auto_splunk_learning_enabled: e.target.checked,
                    })
                  }
                />
                <span>Auto-Learn Splunk</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={policy.auto_s1_learning_enabled}
                  onChange={(e) =>
                    void onUpdatePolicy({
                      ...policy,
                      auto_s1_learning_enabled: e.target.checked,
                    })
                  }
                />
                <span>Auto-Learn S1</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={policy.auto_rf_learning_enabled}
                  onChange={(e) =>
                    void onUpdatePolicy({
                      ...policy,
                      auto_rf_learning_enabled: e.target.checked,
                    })
                  }
                />
                <span>Auto-Learn RF</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={Boolean(policy.auto_grafana_learning_enabled)}
                  onChange={(e) =>
                    void onUpdatePolicy({
                      ...policy,
                      auto_grafana_learning_enabled: e.target.checked,
                    })
                  }
                />
                <span>Auto-Learn Grafana</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={Boolean(policy.auto_salesforce_learning_enabled)}
                  onChange={(e) =>
                    void onUpdatePolicy({
                      ...policy,
                      auto_salesforce_learning_enabled: e.target.checked,
                    })
                  }
                />
                <span>Auto-Learn Salesforce</span>
              </label>
            </div>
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
              <span className="text-[11px] text-muted-foreground">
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
