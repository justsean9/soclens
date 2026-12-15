import { useEffect, useMemo, useRef, useState } from "react";
import { Layers } from "lucide-react";
import {
  IntegrationInstancesEditor,
  type InstanceTestState,
} from "../../components/integrations/IntegrationInstancesEditor";
import { Card } from "../../components/ui/card";
import {
  fieldsFromSanitizedSettings,
  getIntegrationFieldSpecs,
  instanceSecretKey,
  instancesJsonKey,
  parseInstancesMeta,
  serializeInstancesMeta,
  type EditableIntegrationInstance,
} from "../../lib/integrationFields";
import type {
  BootstrapState,
  ConnectorHealthCard,
  OnboardingNetworkConfig,
  StructuredSettingsPayload,
} from "../../types";
import { matchIntegrationHealthCards } from "./integrationCatalog";

export interface SettingsMultiInstanceCardProps {
  integrationId: string;
  integrationLabel: string;
  enabledKey: string;
  data: StructuredSettingsPayload;
  bootstrap?: BootstrapState;
  draft: Record<string, string>;
  healthCards: ConnectorHealthCard[];
  saving: boolean;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
}

export function SettingsMultiInstanceCard({
  integrationId,
  integrationLabel,
  enabledKey,
  data,
  bootstrap,
  draft,
  healthCards,
  saving,
  onChangeDraft,
  onClearKey,
}: SettingsMultiInstanceCardProps) {
  const jsonKey = instancesJsonKey(integrationId);
  const rawJson = draft[jsonKey] ?? "";

  const fieldSpecs = useMemo(() => {
    const fromBackend = fieldsFromSanitizedSettings(integrationId, data.settings, enabledKey);
    const staticSpecs = getIntegrationFieldSpecs(integrationId);
    if (fromBackend.length === 0) return staticSpecs;
    const seen = new Set(fromBackend.map((s) => s.key));
    const merged = [...fromBackend];
    for (const s of staticSpecs) {
      if (!seen.has(s.key)) merged.push(s);
    }
    return merged;
  }, [data.settings, enabledKey, integrationId]);

  const secretSpecs = useMemo(
    () => fieldSpecs.filter((s) => s.secret || s.kind === "secret"),
    [fieldSpecs],
  );

  const configuredSecretSet = useMemo(() => {
    const out = new Set<string>();
    for (const s of data.settings) {
      if (s.secret && s.configured) out.add(s.key.toLowerCase());
    }
    for (const k of bootstrap?.configured_secrets ?? []) {
      out.add(k.toLowerCase());
    }
    return out;
  }, [bootstrap?.configured_secrets, data.settings]);

  const buildAdditionalFromJson = (jsonStr: string): EditableIntegrationInstance[] => {
    const parsed = parseInstancesMeta(jsonStr, fieldSpecs);
    return parsed.map((meta, idx) => {
      const secrets: Record<string, string> = {};
      const configuredSecrets: Record<string, boolean> = {};
      for (const spec of secretSpecs) {
        const dynKey = instanceSecretKey(integrationId, meta.id, spec.key);
        if (draft[dynKey]) secrets[spec.key] = draft[dynKey];
        if (configuredSecretSet.has(dynKey.toLowerCase())) {
          configuredSecrets[spec.key] = true;
        }
      }
      return {
        rowKey: `${integrationId}_saved_${meta.id}_${idx}`,
        id: meta.id,
        name: meta.name,
        enabled: meta.enabled,
        isPrimary: false,
        settings: { ...meta.settings },
        secrets,
        configuredSecrets,
      };
    });
  };

  const [additionalInstances, setAdditionalInstances] = useState<EditableIntegrationInstance[]>(
    () => buildAdditionalFromJson(rawJson),
  );
  const lastEmittedJsonRef = useRef<string>(rawJson);
  const prevSlugsByRowKeyRef = useRef<Map<string, string>>(
    new Map(additionalInstances.map((inst) => [inst.rowKey, inst.id])),
  );

  // Re-sync local rows when switching integration/profile or when Discard resets draft[jsonKey]
  useEffect(() => {
    if (rawJson === lastEmittedJsonRef.current) return;
    lastEmittedJsonRef.current = rawJson;
    const rebuilt = buildAdditionalFromJson(rawJson);
    setAdditionalInstances(rebuilt);
    prevSlugsByRowKeyRef.current = new Map(rebuilt.map((inst) => [inst.rowKey, inst.id]));
  }, [integrationId, data.target_profile, rawJson]);

  const primaryInstance: EditableIntegrationInstance = useMemo(() => {
    const settings: Record<string, string> = {};
    const secrets: Record<string, string> = {};
    const configuredSecrets: Record<string, boolean> = {};
    for (const spec of fieldSpecs) {
      if (spec.kind === "verify_ssl") continue;
      const val = draft[spec.key] ?? "";
      if (spec.secret || spec.kind === "secret") {
        if (val) secrets[spec.key] = val;
        if (configuredSecretSet.has(spec.key.toLowerCase())) {
          configuredSecrets[spec.key] = true;
        }
      } else if (val) {
        settings[spec.key] = val;
      }
    }
    return {
      rowKey: `${integrationId}_primary`,
      id: "default",
      name: "Primary",
      enabled: true,
      isPrimary: true,
      settings,
      secrets,
      configuredSecrets,
    };
  }, [configuredSecretSet, draft, fieldSpecs, integrationId]);

  const allInstances = useMemo(
    () => [primaryInstance, ...additionalInstances],
    [primaryInstance, additionalInstances],
  );

  const networkConfig: OnboardingNetworkConfig | null = useMemo(() => {
    const caBundle = draft.ca_bundle?.trim() || "";
    const httpsProxy = draft.https_proxy?.trim() || "";
    if (!caBundle && !httpsProxy) return null;
    return { caBundle: caBundle || null, httpsProxy: httpsProxy || null, verifySsl: true };
  }, [draft.ca_bundle, draft.https_proxy]);

  // Pre-seed initial test badges from live ConnectorHealthCard matches when untested
  const [testStates, setTestStates] = useState<Record<string, InstanceTestState>>({});
  const matchedCards = useMemo(
    () => matchIntegrationHealthCards(integrationId, healthCards),
    [healthCards, integrationId],
  );

  const mergedTestStates = useMemo(() => {
    const out: Record<string, InstanceTestState> = { ...testStates };
    for (const inst of allInstances) {
      if (out[inst.rowKey]) continue;
      const card = matchedCards.find((c) =>
        inst.isPrimary
          ? !c.id.includes(":")
          : c.id.toLowerCase() === `${integrationId}:${inst.id}`.toLowerCase(),
      );
      if (card) {
        out[inst.rowKey] = {
          status: card.ok ? "ok" : card.error ? "error" : "untested",
          latencyMs: card.latency_ms,
          detail: card.detail,
          error: card.error,
        };
      }
    }
    return out;
  }, [allInstances, integrationId, matchedCards, testStates]);

  function handleInstancesChange(nextAll: EditableIntegrationInstance[]) {
    const nextAdditional = nextAll.filter((inst) => !inst.isPrimary);
    setAdditionalInstances(nextAdditional);

    // Handle slug renames cleanly so typed secret drafts follow the new slug
    const nextSlugMap = new Map<string, string>();
    for (const inst of nextAdditional) {
      const prevSlug = prevSlugsByRowKeyRef.current.get(inst.rowKey);
      nextSlugMap.set(inst.rowKey, inst.id);
      if (prevSlug && prevSlug !== inst.id) {
        for (const spec of secretSpecs) {
          const oldKey = instanceSecretKey(integrationId, prevSlug, spec.key);
          const newKey = instanceSecretKey(integrationId, inst.id, spec.key);
          const val = inst.secrets[spec.key] ?? "";
          if (val) {
            onChangeDraft(oldKey, "");
            onChangeDraft(newKey, val);
          }
        }
      }
    }
    prevSlugsByRowKeyRef.current = nextSlugMap;

    const serialized = serializeInstancesMeta(nextAll, fieldSpecs);
    lastEmittedJsonRef.current = serialized;
    onChangeDraft(jsonKey, serialized);
  }

  function handleSecretChange(instanceId: string, canonicalKey: string, value: string) {
    const key = instanceSecretKey(integrationId, instanceId, canonicalKey);
    onChangeDraft(key, value);
  }

  function handleInstanceRemoved(removed: EditableIntegrationInstance) {
    if (removed.isPrimary || removed.id === "default") return;
    for (const spec of secretSpecs) {
      const key = instanceSecretKey(integrationId, removed.id, spec.key);
      if (configuredSecretSet.has(key.toLowerCase())) {
        onClearKey(key);
      } else {
        onChangeDraft(key, "");
      }
    }
  }

  return (
    <Card
      data-testid={`settings-multi-instance-${integrationId}`}
      className="sl-card space-y-3 border-border/60 bg-card p-5"
    >
      <div className="space-y-0.5 border-b border-border/45 pb-2.5">
        <div className="flex items-center gap-2">
          <Layers className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          <h4 className="text-xs font-semibold text-bright">
            Multi-Instance Management ({integrationLabel})
          </h4>
        </div>
        <p className="text-[0.6875rem] text-muted-foreground">
          Primary uses the fields above. Add additional named instances below to poll and write back
          to separate consoles/tenants with isolated vault credentials.
        </p>
      </div>

      <IntegrationInstancesEditor
        integrationId={integrationId}
        integrationLabel={integrationLabel}
        fieldSpecs={fieldSpecs}
        instances={allInstances}
        allowMultiple
        mode="settings"
        testStates={mergedTestStates}
        onTestStateChange={(rowKey, state) =>
          setTestStates((prev) => ({ ...prev, [rowKey]: state }))
        }
        onChange={handleInstancesChange}
        onSecretChange={handleSecretChange}
        onInstanceRemoved={handleInstanceRemoved}
        networkConfig={networkConfig}
        disabled={saving}
      />
    </Card>
  );
}
