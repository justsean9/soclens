import { useCallback, useEffect, useRef, useState } from "react";
import { soclensApi } from "../ipc/client";
import {
  applyUiZoomAndTextScale,
  clampTextScale,
  clampUiZoom,
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
} from "../lib/uiZoom";
import { applyTheme, SOCLENS_THEMES } from "../themes";
import type { QueueUiPrefs } from "../types";

const DEFAULT_THEME_ID = SOCLENS_THEMES[0]?.id ?? "default";

function readValidThemeQueryOverride(): string | null {
  try {
    const raw = new URLSearchParams(window.location.search).get("theme")?.trim();
    if (raw && SOCLENS_THEMES.some((t) => t.id === raw)) {
      return raw;
    }
  } catch {
    /* ignore */
  }
  return null;
}

export function useDisplayPrefs() {
  const initialQueryTheme = readValidThemeQueryOverride();
  const [navLayout, setNavLayout] = useState<"horizontal" | "vertical">("horizontal");
  const [verticalNavOpen, setVerticalNavOpen] = useState(false);
  const [activeThemeId, setActiveThemeId] = useState<string>(initialQueryTheme ?? DEFAULT_THEME_ID);
  const [uiZoom, setUiZoom] = useState<number>(DEFAULT_UI_ZOOM);
  const [textScale, setTextScale] = useState<number>(DEFAULT_TEXT_SCALE);
  const [initialQueuePrefs, setInitialQueuePrefs] = useState<Partial<QueueUiPrefs> | null>(null);

  const activeThemeRef = useRef(activeThemeId);
  activeThemeRef.current = activeThemeId;
  const navLayoutRef = useRef(navLayout);
  navLayoutRef.current = navLayout;
  const uiZoomRef = useRef(uiZoom);
  uiZoomRef.current = uiZoom;
  const textScaleRef = useRef(textScale);
  textScaleRef.current = textScale;

  useEffect(() => {
    const queryTheme = readValidThemeQueryOverride();
    if (queryTheme) {
      setActiveThemeId(queryTheme);
      applyTheme(queryTheme);
    }
    void soclensApi
      .getUiPrefs()
      .then((prefs) => {
        const effectiveTheme = queryTheme ?? (prefs?.analyst_theme || DEFAULT_THEME_ID);
        const zoom = clampUiZoom(prefs?.ui_zoom);
        const scale = clampTextScale(prefs?.text_scale);
        setActiveThemeId(effectiveTheme);
        setNavLayout(prefs?.nav_layout === "vertical" ? "vertical" : "horizontal");
        setUiZoom(zoom);
        setTextScale(scale);
        if (prefs?.queue_prefs) setInitialQueuePrefs(prefs.queue_prefs);
        applyTheme(effectiveTheme);
        applyUiZoomAndTextScale(zoom, scale);
      })
      .catch(() => {
        applyTheme(queryTheme ?? DEFAULT_THEME_ID);
        applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
      });
  }, []);

  const handleSelectTheme = useCallback(async (themeId: string) => {
    setActiveThemeId(themeId);
    applyTheme(themeId);
    try {
      await soclensApi.saveUiPrefs(themeId, navLayoutRef.current, uiZoomRef.current, textScaleRef.current);
    } catch { /* non-fatal */ }
  }, []);

  const handleToggleNavOrientation = useCallback(async () => {
    const next = navLayoutRef.current === "horizontal" ? "vertical" : "horizontal";
    setNavLayout(next);
    setVerticalNavOpen(false);
    try {
      await soclensApi.saveUiPrefs(activeThemeRef.current, next, uiZoomRef.current, textScaleRef.current);
    } catch { /* non-fatal */ }
  }, []);

  const handleChangeUiZoom = useCallback(async (nextZoom: number) => {
    const z = clampUiZoom(nextZoom);
    setUiZoom(z);
    applyUiZoomAndTextScale(z, textScaleRef.current);
    try {
      await soclensApi.saveUiPrefs(activeThemeRef.current, navLayoutRef.current, z, textScaleRef.current);
    } catch { /* non-fatal */ }
  }, []);

  const handleChangeTextScale = useCallback(async (nextScale: number) => {
    const t = clampTextScale(nextScale);
    setTextScale(t);
    applyUiZoomAndTextScale(uiZoomRef.current, t);
    try {
      await soclensApi.saveUiPrefs(activeThemeRef.current, navLayoutRef.current, uiZoomRef.current, t);
    } catch { /* non-fatal */ }
  }, []);

  const handleResetDisplayScale = useCallback(async () => {
    setUiZoom(DEFAULT_UI_ZOOM);
    setTextScale(DEFAULT_TEXT_SCALE);
    applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
    try {
      await soclensApi.saveUiPrefs(
        activeThemeRef.current,
        navLayoutRef.current,
        DEFAULT_UI_ZOOM,
        DEFAULT_TEXT_SCALE,
      );
    } catch { /* non-fatal */ }
  }, []);

  return {
    navLayout,
    verticalNavOpen,
    setVerticalNavOpen,
    activeThemeId,
    uiZoom,
    uiZoomRef,
    textScale,
    initialQueuePrefs,
    handleSelectTheme,
    handleToggleNavOrientation,
    handleChangeUiZoom,
    handleChangeTextScale,
    handleResetDisplayScale,
  };
}
