import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";

const DEFAULT_VAULT_SECRET_PATH = "secret/data/soclens";
const DEFAULT_AKEYLESS_SECRET_PATH = "/soclens/secrets";

export interface PamProviderUrls {
  hashicorp_vault?: string;
  onepassword_connect?: string;
  bitwarden?: string;
  secret_server?: string;
  akeyless?: string;
}

const PROVIDER_ALIASES: Record<string, string> = {
  hashicorp_vault: "hashicorp_vault",
  onepassword_connect: "onepassword_connect",
  one_password_connect: "onepassword_connect",
  bitwarden: "bitwarden",
  secret_server: "secret_server",
  delinea_secret_server: "secret_server",
  akeyless: "akeyless",
};

function normalizePamProvider(raw: string | undefined): string {
  return PROVIDER_ALIASES[(raw ?? "").trim().toLowerCase()] ?? "";
}

export function resolvePamProviderBaseUrl(
  provider: string | undefined,
  urls: PamProviderUrls,
  fallbackUrl?: string,
  fallbackProvider?: string,
): string {
  const norm = normalizePamProvider(provider);
  const byProvider: Record<string, string | undefined> = {
    akeyless: urls.akeyless,
    hashicorp_vault: urls.hashicorp_vault,
    onepassword_connect: urls.onepassword_connect,
    bitwarden: urls.bitwarden,
    secret_server: urls.secret_server,
  };
  if (norm && byProvider[norm]) return byProvider[norm] ?? "";
  if (norm && fallbackUrl && normalizePamProvider(fallbackProvider) === norm) {
    return fallbackUrl;
  }
  return "";
}

interface PamHydrationModalProps {
  open: boolean;
  onClose: () => void;
  defaultProvider?: string;
  defaultBaseUrl?: string;
  providerUrls?: PamProviderUrls;
  onHydrated: (count: number) => void;
  onError: (msg: string) => void;
}

const PAM_PROVIDERS = [
  { value: "hashicorp_vault", label: "HashiCorp Vault / OpenBao" },
  { value: "onepassword_connect", label: "1Password Connect" },
  { value: "bitwarden", label: "Bitwarden (bw serve)" },
  { value: "secret_server", label: "Delinea Secret Server" },
  { value: "akeyless", label: "Akeyless Vault" },
];

export function PamHydrationModal({
  open,
  onClose,
  defaultProvider,
  defaultBaseUrl,
  providerUrls,
  onHydrated,
  onError,
}: PamHydrationModalProps) {
  const initialProv =
    PAM_PROVIDERS.find((p) => p.value === normalizePamProvider(defaultProvider))?.value ??
    "hashicorp_vault";
  const [provider, setProvider] = useState(initialProv);
  const [baseUrl, setBaseUrl] = useState(
    defaultBaseUrl ?? (providerUrls ? resolvePamProviderBaseUrl(initialProv, providerUrls) : ""),
  );
  const [authToken, setAuthToken] = useState("");
  const [secretPath, setSecretPath] = useState(
    initialProv === "akeyless" ? DEFAULT_AKEYLESS_SECRET_PATH : DEFAULT_VAULT_SECRET_PATH,
  );
  const [verifySsl, setVerifySsl] = useState(true);
  const [busy, setBusy] = useState(false);
  const prevOpenRef = useRef(open);

  useEffect(() => {
    const wasOpen = prevOpenRef.current;
    prevOpenRef.current = open;
    if (!open) {
      setAuthToken("");
      return;
    }
    if (wasOpen) return;
    const matched = PAM_PROVIDERS.find((p) => p.value === normalizePamProvider(defaultProvider))?.value;
    const nextProv = matched ?? "hashicorp_vault";
    setProvider(nextProv);
    const nextUrl =
      defaultBaseUrl ?? (providerUrls ? resolvePamProviderBaseUrl(nextProv, providerUrls) : "");
    setBaseUrl(nextUrl);
    setSecretPath((cur) => {
      if (nextProv === "akeyless") {
        return !cur.trim() || cur === DEFAULT_VAULT_SECRET_PATH ? DEFAULT_AKEYLESS_SECRET_PATH : cur;
      }
      return cur === DEFAULT_AKEYLESS_SECRET_PATH ? DEFAULT_VAULT_SECRET_PATH : cur;
    });
  }, [open, defaultProvider, defaultBaseUrl, providerUrls]);

  function handleProviderChange(next: string) {
    setProvider(next);
    if (next === "akeyless") {
      setSecretPath((cur) =>
        !cur.trim() || cur === DEFAULT_VAULT_SECRET_PATH ? DEFAULT_AKEYLESS_SECRET_PATH : cur,
      );
    } else {
      setSecretPath((cur) =>
        cur === DEFAULT_AKEYLESS_SECRET_PATH ? DEFAULT_VAULT_SECRET_PATH : cur,
      );
    }
    if (providerUrls || defaultBaseUrl) {
      const knownUrls = [...Object.values(providerUrls ?? {}), defaultBaseUrl]
        .map((u) => (u ?? "").trim())
        .filter(Boolean);
      const nextUrl = providerUrls ? resolvePamProviderBaseUrl(next, providerUrls) : "";
      setBaseUrl((cur) => (!cur.trim() || knownUrls.includes(cur.trim()) ? nextUrl : cur));
    }
  }

  async function handleHydrate() {
    if (!baseUrl.trim() || !secretPath.trim()) {
      onError("PAM Base URL and Secret Path are required.");
      return;
    }
    setBusy(true);
    try {
      const count = await soclensApi.hydratePamSecrets(
        provider,
        baseUrl.trim(),
        authToken.trim(),
        secretPath.trim(),
        verifySsl,
      );
      setAuthToken("");
      onHydrated(count);
      onClose();
    } catch (err) {
      onError(`PAM hydration failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  const isAkeyless = provider === "akeyless";

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent aria-label="Hydrate PAM / Vault Secrets">
        <DialogHeader>
          <DialogTitle>Hydrate Secrets from Enterprise PAM / Vault</DialogTitle>
          <DialogDescription>
            Fetch credentials into process memory only for this session. Hydrated PAM secrets are never written to disk and are cleared on lock or exit.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 text-xs">
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">PAM / Vault Provider</label>
            <Select value={provider} onValueChange={handleProviderChange}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PAM_PROVIDERS.map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Gateway / Server Base URL</label>
            <Input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder={isAkeyless ? "api.akeyless.io" : "vault.example.com:8200"}
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Auth / Bearer Token</label>
            <Input
              type="password"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              placeholder={
                isAkeyless
                  ? "p-<access-id>:<access-key> or t-... (blank = use saved token)"
                  : "Enter PAM token (blank = use saved token)"
              }
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Secret Path / Item ID</label>
            <Input
              value={secretPath}
              onChange={(e) => setSecretPath(e.target.value)}
              placeholder={isAkeyless ? DEFAULT_AKEYLESS_SECRET_PATH : DEFAULT_VAULT_SECRET_PATH}
              className="font-mono"
            />
          </div>

          <label className="flex cursor-pointer items-center justify-between pt-1">
            <span className="text-xs text-muted-foreground">Verify TLS Certificates</span>
            <Switch checked={verifySsl} onCheckedChange={setVerifySsl} />
          </label>
        </div>

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button type="button" variant="default" size="sm" disabled={busy} onClick={() => void handleHydrate()}>
            {busy ? "Hydrating..." : "Hydrate into Memory"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
