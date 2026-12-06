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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";

interface PamHydrationModalProps {
  open: boolean;
  onClose: () => void;
  defaultProvider?: string;
  defaultBaseUrl?: string;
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
  onHydrated,
  onError,
}: PamHydrationModalProps) {
  const initialProv =
    PAM_PROVIDERS.find((p) => p.value === defaultProvider)?.value ?? "hashicorp_vault";
  const [provider, setProvider] = useState(initialProv);
  const [baseUrl, setBaseUrl] = useState(defaultBaseUrl ?? "");
  const [authToken, setAuthToken] = useState("");
  const [secretPath, setSecretPath] = useState("secret/data/soclens");
  const [verifySsl, setVerifySsl] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) {
      setAuthToken("");
      return;
    }
    const matched = PAM_PROVIDERS.find((p) => p.value === defaultProvider)?.value;
    if (matched) setProvider(matched);
    if (defaultBaseUrl) setBaseUrl(defaultBaseUrl);
  }, [open, defaultProvider, defaultBaseUrl]);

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
      onHydrated(count);
      onClose();
    } catch (err) {
      onError(`PAM hydration failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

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
            <Select value={provider} onValueChange={setProvider}>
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
              placeholder="vault.example.com:8200"
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Auth / Bearer Token</label>
            <Input
              type="password"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              placeholder="Enter PAM token (stored in memory only)"
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Secret Path / Item ID</label>
            <Input
              value={secretPath}
              onChange={(e) => setSecretPath(e.target.value)}
              placeholder="secret/data/soclens"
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
          <Button
            type="button"
            variant="default"
            size="sm"
            disabled={busy}
            onClick={() => void handleHydrate()}
          >
            {busy ? "Hydrating..." : "Hydrate into Memory"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
