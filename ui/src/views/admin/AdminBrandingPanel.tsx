import { useEffect, useRef, useState } from "react";
import { RotateCcw } from "lucide-react";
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
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import { getAllThemeDefinitions } from "../../themes";
import type { BootstrapState } from "../../types";
import type { SectionSaveActions } from "../settings/PersonalIdentityVault";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";

interface AdminBrandingPanelProps {
  bootstrap: BootstrapState;
  activeThemeId: string;
  onSelectTheme: (id: string) => void;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onDirtyStateChange?: (dirty: boolean, actions: SectionSaveActions) => void;
  onStatus: (msg: string) => void;
}

const HEX_COLOR_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;

export function AdminBrandingPanel({
  bootstrap,
  activeThemeId,
  onSelectTheme,
  onBootstrapUpdated,
  onDirtyStateChange,
  onStatus,
}: AdminBrandingPanelProps) {
  const [appTitle, setAppTitle] = useState(bootstrap.branding.app_title);
  const [subtitle, setSubtitle] = useState(bootstrap.branding.subtitle);
  const [logoText, setLogoText] = useState(bootstrap.branding.logo_text);
  const [accentColor, setAccentColor] = useState(bootstrap.branding.accent_color);
  const [bannerText, setBannerText] = useState(bootstrap.branding.banner_text);
  const [bannerTone, setBannerTone] = useState(bootstrap.branding.banner_tone || "info");
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    setAppTitle(bootstrap.branding.app_title);
    setSubtitle(bootstrap.branding.subtitle);
    setLogoText(bootstrap.branding.logo_text);
    setAccentColor(bootstrap.branding.accent_color);
    setBannerText(bootstrap.branding.banner_text);
    setBannerTone(bootstrap.branding.banner_tone || "info");
  }, [bootstrap.branding]);

  const isDirty =
    appTitle !== bootstrap.branding.app_title ||
    subtitle !== bootstrap.branding.subtitle ||
    logoText !== bootstrap.branding.logo_text ||
    accentColor !== bootstrap.branding.accent_color ||
    bannerText !== bootstrap.branding.banner_text ||
    bannerTone !== (bootstrap.branding.banner_tone || "info");

  function handleDiscard() {
    setAppTitle(bootstrap.branding.app_title);
    setSubtitle(bootstrap.branding.subtitle);
    setLogoText(bootstrap.branding.logo_text);
    setAccentColor(bootstrap.branding.accent_color);
    setBannerText(bootstrap.branding.banner_text);
    setBannerTone(bootstrap.branding.banner_tone || "info");
    setErrorMsg(null);
    setSuccessMsg(null);
  }

  async function handleSaveBranding(): Promise<boolean> {
    const cleanHex = accentColor.trim();
    if (cleanHex && !HEX_COLOR_RE.test(cleanHex)) {
      const msg = `Accent color "${cleanHex}" must be a valid hex color (e.g. #38bdf8).`;
      setErrorMsg(msg);
      setSuccessMsg(null);
      onStatus(msg);
      return false;
    }

    setSaving(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: bootstrap.policy,
        preferences: bootstrap.preferences,
        branding: {
          ...bootstrap.branding,
          app_title: appTitle,
          subtitle,
          logo_text: logoText,
          accent_color: cleanHex,
          banner_text: bannerText,
          banner_tone: bannerTone,
        },
      });
      onBootstrapUpdated(next);
      setSuccessMsg("Interface branding updated.");
      onStatus("Interface branding updated.");
      return true;
    } catch (err) {
      const msg = `Failed to save branding: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
      return false;
    } finally {
      setSaving(false);
    }
  }

  const actionsRef = useRef<SectionSaveActions>({
    save: handleSaveBranding,
    discard: handleDiscard,
  });
  actionsRef.current = { save: handleSaveBranding, discard: handleDiscard };

  useEffect(() => {
    onDirtyStateChange?.(isDirty, {
      save: () => actionsRef.current.save(),
      discard: () => actionsRef.current.discard(),
    });
  }, [isDirty, onDirtyStateChange]);

  const hexValid = !accentColor.trim() || HEX_COLOR_RE.test(accentColor.trim());

  return (
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="admin-branding-panel">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border/45 pb-3">
        <div>
          <h3 className="text-sm font-semibold text-bright">Interface Branding</h3>
          <p className="text-xs text-muted-foreground">
            Customize workspace title, logo monogram, environment banner, and accent color.
          </p>
        </div>
        {isDirty && (
          <Badge variant="warn" className="text-[0.625rem]">
            Unsaved changes
          </Badge>
        )}
      </div>

      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">App Title</label>
          <Input
            value={appTitle}
            onChange={(e) => {
              setAppTitle(e.target.value);
              setSuccessMsg(null);
            }}
          />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Subtitle / Org Name</label>
          <Input
            value={subtitle}
            onChange={(e) => {
              setSubtitle(e.target.value);
              setSuccessMsg(null);
            }}
          />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Logo Monogram</label>
          <Input
            value={logoText}
            onChange={(e) => {
              setLogoText(e.target.value);
              setSuccessMsg(null);
            }}
          />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Accent Color (#hex)</label>
          <div className="flex items-center gap-2">
            <span
              className="h-7 w-7 shrink-0 rounded border border-border"
              style={{ backgroundColor: hexValid && accentColor.trim() ? accentColor.trim() : "transparent" }}
              aria-hidden="true"
            />
            <Input
              className={cn("font-mono", !hexValid && "border-destructive")}
              value={accentColor}
              onChange={(e) => {
                setAccentColor(e.target.value);
                setErrorMsg(null);
                setSuccessMsg(null);
              }}
              placeholder="#38bdf8"
            />
          </div>
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Banner Text</label>
          <Input
            value={bannerText}
            onChange={(e) => {
              setBannerText(e.target.value);
              setSuccessMsg(null);
            }}
          />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Banner Tone</label>
          <Select
            value={bannerTone}
            onValueChange={(v) => {
              setBannerTone(v);
              setSuccessMsg(null);
            }}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="info">info</SelectItem>
              <SelectItem value="warn">warn</SelectItem>
              <SelectItem value="ok">ok</SelectItem>
              <SelectItem value="danger">danger</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className="space-y-1 border-t border-border/40 pt-3">
        <label className="text-xs font-semibold text-bright">
          Local UI Theme Preview <span className="font-normal text-dim">(applies immediately)</span>
        </label>
        <Select value={activeThemeId} onValueChange={onSelectTheme}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {getAllThemeDefinitions().map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.name} ({t.mode})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="flex items-center justify-end gap-2 border-t border-border/40 pt-3">
        {isDirty && (
          <Button type="button" variant="ghost" size="xs" disabled={saving} onClick={handleDiscard}>
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            Discard
          </Button>
        )}
        <Button type="button" size="xs" disabled={saving} onClick={() => void handleSaveBranding()}>
          {saving ? "Saving..." : "Save Branding"}
        </Button>
      </div>
    </Card>
  );
}
