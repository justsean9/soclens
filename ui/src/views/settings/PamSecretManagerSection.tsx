import { KeyRound, Lock } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { describeSettingSource } from "../../lib/settingsUtils";
import type { SanitizedSettingItem } from "../../types";
import { VaultSecretMapTable } from "./VaultSecretMapTable";

const PROVIDER_KEYS: Record<string, readonly string[]> = {
  hashicorp_vault: ["vault_url", "vault_token", "vault_mount"],
  onepassword_connect: ["onepassword_url", "onepassword_token"],
  bitwarden: ["bitwarden_url", "bitwarden_token"],
  secret_server: ["tss_url", "tss_access_token"],
  akeyless: ["akeyless_url", "akeyless_token"],
};

const ALL_PROVIDER_SPECIFIC_KEYS = new Set<string>(Object.values(PROVIDER_KEYS).flat());

const PROVIDER_LABELS: Record<string, string> = {
  none: "None (Local Encrypted Vault Only)",
  hashicorp_vault: "HashiCorp Vault",
  onepassword_connect: "1Password Connect",
  bitwarden: "Bitwarden Serve",
  secret_server: "Delinea Secret Server",
  akeyless: "Akeyless Gateway",
};

interface PamSecretManagerSectionProps {
  allSettings: SanitizedSettingItem[];
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys?: boolean;
  allowLocked?: boolean;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onOpenPamModal: () => void;
}

export function PamSecretManagerSection({
  allSettings,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys = false,
  allowLocked = false,
  onChangeDraft,
  onClearKey,
  onOpenPamModal,
}: PamSecretManagerSectionProps) {
  const items = allSettings.filter((s) => s.category === "secret_manager");
  const itemByKey = new Map(items.map((it) => [it.key, it]));
  const providerItem = itemByKey.get("secret_provider");
  const mapItem = itemByKey.get("vault_secret_map");

  const activeProvider = (
    draft.secret_provider ??
    providerItem?.value ??
    "none"
  )
    .trim()
    .toLowerCase() || "none";

  const providerChoices =
    providerItem?.choices && providerItem.choices.length > 0
      ? providerItem.choices
      : Object.keys(PROVIDER_LABELS);

  const visibleProviderKeys = new Set(PROVIDER_KEYS[activeProvider] ?? []);
  const activeProviderFields = items.filter((item) => {
    if (item.key === "secret_provider" || item.key === "vault_secret_map") return false;
    if (ALL_PROVIDER_SPECIFIC_KEYS.has(item.key)) {
      return visibleProviderKeys.has(item.key);
    }
    return true;
  });

  const secretKeyMetadata = allSettings
    .filter((s) => s.secret)
    .map((s) => ({ key: s.key, label: s.label, category: s.category }));
  const providerMeta = providerItem ? describeSettingSource(providerItem) : null;
  const providerLocked = Boolean(providerMeta?.isLocked && !allowLocked);
  const mapMeta = mapItem ? describeSettingSource(mapItem) : null;
  const mapLocked = Boolean(mapMeta?.isLocked && !allowLocked);

  return (
    <div className="space-y-4">
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/45 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-bright">Secret Manager (PAM / Vault)</h3>
            <p className="text-xs text-muted-foreground">
              Hydrate connector credentials in memory from your enterprise secret manager. Saved
              values for inactive providers are preserved safely.
            </p>
          </div>
          <Button type="button" variant="cyan" size="xs" onClick={onOpenPamModal}>
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            Hydrate PAM / Vault
          </Button>
        </div>

        {/* Active provider selector */}
        <div className="grid grid-cols-1 items-center gap-3 md:grid-cols-[1fr_280px]">
          <div className="space-y-0.5">
            <label
              htmlFor="soclens-secret-provider"
              className="flex items-center gap-1.5 text-xs font-semibold text-bright"
            >
              {providerLocked && <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />}
              <span>Active Secret Provider</span>
              {showTechnicalKeys && (
                <span className="font-mono text-[0.65625rem] font-normal text-dim">
                  (secret_provider)
                </span>
              )}
            </label>
            <p className="text-[0.6875rem] text-muted-foreground">
              Choose which enterprise PAM / Vault backend supplies runtime secrets.
            </p>
          </div>

          <Select
            value={activeProvider}
            disabled={providerLocked}
            onValueChange={(next) => onChangeDraft("secret_provider", next)}
          >
            <SelectTrigger id="soclens-secret-provider" aria-label="Active Secret Provider">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {providerChoices.map((choice) => (
                <SelectItem key={choice} value={choice}>
                  {PROVIDER_LABELS[choice] ?? choice}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {/* Conditional provider-specific fields */}
        {activeProvider === "none" ? (
          <div className="rounded-md border border-border/50 bg-surface/60 px-3.5 py-2.5 text-xs text-muted-foreground">
            External PAM hydration is disabled. SOCLens will use your local encrypted vault and
            configured database policies.
          </div>
        ) : (
          <div className="space-y-3 border-t border-border/40 pt-3">
            <div className="flex items-center justify-between">
              <span className="text-[0.6875rem] font-semibold uppercase tracking-wide text-muted-foreground">
                {PROVIDER_LABELS[activeProvider] ?? activeProvider} Connection
              </span>
              <Badge variant="cyan" className="text-[0.625rem]">
                {activeProviderFields.length} field{activeProviderFields.length === 1 ? "" : "s"}
              </Badge>
            </div>

            {activeProviderFields.map((item) => {
              const val = draft[item.key] ?? "";
              const meta = describeSettingSource(item);
              const isCleared = clearKeys.includes(item.key);
              const isReadOnly = meta.isLocked && !allowLocked;

              return (
                <div key={item.key} className="space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor={`pam-field-${item.key}`}
                      className="flex items-center gap-1.5 text-xs font-semibold text-bright"
                      title={item.key}
                    >
                      {isReadOnly && (
                        <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />
                      )}
                      <span>{item.label}</span>
                      {showTechnicalKeys && (
                        <span className="font-mono text-[0.65625rem] font-normal text-dim">
                          ({item.key})
                        </span>
                      )}
                    </label>
                    <div className="flex items-center gap-1.5">
                      {isCleared ? (
                        <Badge variant="destructive">WILL CLEAR</Badge>
                      ) : (
                        <Badge variant={meta.variant}>{meta.label}</Badge>
                      )}
                      {!isReadOnly && (item.configured || val !== "") && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => onClearKey(item.key)}
                        >
                          Clear
                        </Button>
                      )}
                    </div>
                  </div>

                  <Input
                    id={`pam-field-${item.key}`}
                    type={item.secret && !showSecrets ? "password" : "text"}
                    className="font-mono text-xs"
                    disabled={isReadOnly}
                    value={val}
                    onChange={(e) => onChangeDraft(item.key, e.target.value)}
                    placeholder={
                      item.secret && item.configured && !isCleared
                        ? `Configured (${meta.label}) — leave blank to keep existing token`
                        : item.description
                    }
                  />
                  <p className="text-[0.6875rem] text-dim">{item.description}</p>
                </div>
              );
            })}
          </div>
        )}

        {/* Structured vault_secret_map table */}
        <div className="border-t border-border/40 pt-3">
          <VaultSecretMapTable
            value={draft.vault_secret_map ?? mapItem?.value ?? ""}
            disabled={mapLocked}
            secretKeyMetadata={secretKeyMetadata}
            onChange={(nextSerialized) => onChangeDraft("vault_secret_map", nextSerialized)}
          />
        </div>
      </Card>
    </div>
  );
}
