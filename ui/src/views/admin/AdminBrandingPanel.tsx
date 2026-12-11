import { useEffect, useState } from "react";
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
import { getAllThemeDefinitions } from "../../themes";
import type { BootstrapState } from "../../types";

interface AdminBrandingPanelProps {
  bootstrap: BootstrapState;
  activeThemeId: string;
  onSelectTheme: (id: string) => void;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onStatus: (msg: string) => void;
}

export function AdminBrandingPanel({
  bootstrap,
  activeThemeId,
  onSelectTheme,
  onBootstrapUpdated,
  onStatus,
}: AdminBrandingPanelProps) {
  const [appTitle, setAppTitle] = useState(bootstrap.branding.app_title);
  const [subtitle, setSubtitle] = useState(bootstrap.branding.subtitle);
  const [logoText, setLogoText] = useState(bootstrap.branding.logo_text);
  const [accentColor, setAccentColor] = useState(bootstrap.branding.accent_color);
  const [bannerText, setBannerText] = useState(bootstrap.branding.banner_text);
  const [bannerTone, setBannerTone] = useState(bootstrap.branding.banner_tone || "info");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setAppTitle(bootstrap.branding.app_title);
    setSubtitle(bootstrap.branding.subtitle);
    setLogoText(bootstrap.branding.logo_text);
    setAccentColor(bootstrap.branding.accent_color);
    setBannerText(bootstrap.branding.banner_text);
    setBannerTone(bootstrap.branding.banner_tone || "info");
  }, [bootstrap.branding]);

  async function handleSaveBranding() {
    setSaving(true);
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
          accent_color: accentColor,
          banner_text: bannerText,
          banner_tone: bannerTone,
        },
      });
      onBootstrapUpdated(next);
      onStatus("Interface branding updated.");
    } catch (err) {
      onStatus(`Failed to save branding: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="admin-branding-panel">
      <div className="border-b border-border/45 pb-3">
        <h3 className="text-sm font-semibold text-bright">Interface Branding</h3>
        <p className="text-xs text-muted-foreground">
          Customize workspace title, logo monogram, environment banner, and default theme.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">App Title</label>
          <Input value={appTitle} onChange={(e) => setAppTitle(e.target.value)} />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Subtitle / Org Name</label>
          <Input value={subtitle} onChange={(e) => setSubtitle(e.target.value)} />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Logo Monogram</label>
          <Input value={logoText} onChange={(e) => setLogoText(e.target.value)} />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Accent Color (#hex)</label>
          <Input
            className="font-mono"
            value={accentColor}
            onChange={(e) => setAccentColor(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Banner Text</label>
          <Input value={bannerText} onChange={(e) => setBannerText(e.target.value)} />
        </div>
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Banner Tone</label>
          <Select value={bannerTone} onValueChange={setBannerTone}>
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

      <div className="space-y-1">
        <label className="text-xs font-semibold text-bright">Default UI Theme</label>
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

      <div className="flex justify-end border-t border-border/40 pt-3">
        <Button type="button" size="xs" disabled={saving} onClick={() => void handleSaveBranding()}>
          {saving ? "Saving..." : "Save Branding"}
        </Button>
      </div>
    </Card>
  );
}
