import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { soclensApi } from "../ipc/client";
import { hydrateWorkspaceUiStateFromBackend } from "../lib/workspaceUiState";
import {
  applyUiZoomAndTextScale,
  clampTextScale,
  clampUiZoom,
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
} from "../lib/uiZoom";
import {
  applyTheme,
  CUSTOM_THEME_ID,
  DEFAULT_CUSTOM_SEED,
  getAllThemeDefinitions,
  isStrictHex6,
  setCustomThemeSeed,
  type CustomThemeSeed,
} from "../themes";
import type { QueueUiPrefs } from "../types";

const DEFAULT_THEME_ID = "default";
const DEFAULT_LIGHT_THEME_ID = "github-light";

function readValidThemeQueryOverride(): string | null {
  try {
    const raw = new URLSearchParams(window.location.search).get("theme")?.trim();
    if (
      raw &&
      (raw === CUSTOM_THEME_ID || getAllThemeDefinitions().some((t) => t.id === raw))
    ) {
      return raw;
    }
  } catch {
    /* ignore */
  }
  return null;
}

function normalizeCustomSeed(raw: unknown): CustomThemeSeed | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const mode = obj.mode === "light" ? "light" : obj.mode === "dark" ? "dark" : null;
  const base = typeof obj.base === "string" ? obj.base.trim().toLowerCase() : "";
  const accent = typeof obj.accent === "string" ? obj.accent.trim().toLowerCase() : "";
  const contrast =
    typeof obj.contrast === "number" && Number.isFinite(obj.contrast)
      ? Math.max(0, Math.min(100, Math.round(obj.contrast)))
      : -1;
  if (!mode || !isStrictHex6(base) || !isStrictHex6(accent) || contrast < 0) return null;
  return { mode, base, accent, contrast };
}

function osPrefersDark(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return true;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function useDisplayPrefs() {
  const initialQueryTheme = readValidThemeQueryOverride();
  const [activeThemeId, setActiveThemeId] = useState<string>(initialQueryTheme ?? DEFAULT_THEME_ID);
  const [uiZoom, setUiZoom] = useState<number>(DEFAULT_UI_ZOOM);
  const [textScale, setTextScale] = useState<number>(DEFAULT_TEXT_SCALE);
  const [initialQueuePrefs, setInitialQueuePrefs] = useState<Partial<QueueUiPrefs> | null>(null);

  const allThemes = getAllThemeDefinitions();
  const [followOsAppearance, setFollowOsAppearance] = useState<boolean>(false);
  const [preferredDarkTheme, setPreferredDarkTheme] = useState<string>(DEFAULT_THEME_ID);
  const [preferredLightTheme, setPreferredLightTheme] = useState<string>(DEFAULT_LIGHT_THEME_ID);
  const [customSeed, setCustomSeedState] = useState<CustomThemeSeed>(() => ({
    ...DEFAULT_CUSTOM_SEED,
  }));

  const activeThemeRef = useRef(activeThemeId);
  const uiZoomRef = useRef(uiZoom);
  const textScaleRef = useRef(textScale);
  const followOsRef = useRef(followOsAppearance);
  const darkPrefRef = useRef(preferredDarkTheme);
  const lightPrefRef = useRef(preferredLightTheme);
  const customSeedRef = useRef(customSeed);

  useLayoutEffect(() => {
    activeThemeRef.current = activeThemeId;
    uiZoomRef.current = uiZoom;
    textScaleRef.current = textScale;
    followOsRef.current = followOsAppearance;
    darkPrefRef.current = preferredDarkTheme;
    lightPrefRef.current = preferredLightTheme;
    customSeedRef.current = customSeed;
  });

  useEffect(() => {
    const queryTheme = readValidThemeQueryOverride();
    if (queryTheme) {
      setActiveThemeId(queryTheme);
      applyTheme(queryTheme);
    }

    void soclensApi
      .getUiPrefs()
      .then((prefs) => {
        const savedSeed = normalizeCustomSeed(prefs?.custom_theme_seed);
        if (savedSeed) {
          setCustomThemeSeed(savedSeed);
          setCustomSeedState(savedSeed);
        }
        const followOs = Boolean(prefs?.follow_os_appearance);
        const darkId = prefs?.preferred_dark_theme || DEFAULT_THEME_ID;
        const lightId = prefs?.preferred_light_theme || DEFAULT_LIGHT_THEME_ID;
        setFollowOsAppearance(followOs);
        setPreferredDarkTheme(darkId);
        setPreferredLightTheme(lightId);

        const osTarget = followOs ? (osPrefersDark() ? darkId : lightId) : null;
        const effectiveTheme = queryTheme ?? osTarget ?? (prefs?.analyst_theme || DEFAULT_THEME_ID);
        const zoom = clampUiZoom(prefs?.ui_zoom);
        const scale = clampTextScale(prefs?.text_scale);
        setActiveThemeId(effectiveTheme);
        setUiZoom(zoom);
        setTextScale(scale);
        if (prefs?.queue_prefs) setInitialQueuePrefs(prefs.queue_prefs);
        if (prefs?.workspace_ui_state) hydrateWorkspaceUiStateFromBackend(prefs.workspace_ui_state);
        applyTheme(effectiveTheme);
        applyUiZoomAndTextScale(zoom, scale);
      })
      .catch(() => {
        applyTheme(queryTheme ?? DEFAULT_THEME_ID);
        applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
      });
  }, []);

  useEffect(() => {
    if (!followOsAppearance || readValidThemeQueryOverride()) return;
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const applyOs = (isDark: boolean) => {
      const target = isDark ? darkPrefRef.current : lightPrefRef.current;
      setActiveThemeId(target);
      applyTheme(target);
    };
    applyOs(mq.matches);
    const onChange = (e: MediaQueryListEvent) => applyOs(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [followOsAppearance, preferredDarkTheme, preferredLightTheme]);

  const persistPrefs = useCallback(
    async (
      themeId = activeThemeRef.current,
      zoom = uiZoomRef.current,
      scale = textScaleRef.current,
      followOs = followOsRef.current,
      darkId = darkPrefRef.current,
      lightId = lightPrefRef.current,
      seed?: CustomThemeSeed,
    ) => {
      try {
        await soclensApi.saveUiPrefs(themeId, zoom, scale, followOs, darkId, lightId, seed);
      } catch {
        /* non-fatal */
      }
    },
    [],
  );

  const handleSelectTheme = useCallback(
    async (themeId: string) => {
      setActiveThemeId(themeId);
      applyTheme(themeId);
      await persistPrefs(themeId);
    },
    [persistPrefs],
  );

  const handleUpdateOsSync = useCallback(
    async (follow: boolean, darkId: string, lightId: string) => {
      setFollowOsAppearance(follow);
      setPreferredDarkTheme(darkId);
      setPreferredLightTheme(lightId);
      const nextActive =
        follow && !readValidThemeQueryOverride()
          ? osPrefersDark()
            ? darkId
            : lightId
          : activeThemeRef.current;
      if (follow && !readValidThemeQueryOverride()) {
        setActiveThemeId(nextActive);
        applyTheme(nextActive);
      }
      await persistPrefs(nextActive, uiZoomRef.current, textScaleRef.current, follow, darkId, lightId);
    },
    [persistPrefs],
  );

  const handleUpdateCustomSeed = useCallback(
    async (seed: CustomThemeSeed, activate = true) => {
      setCustomThemeSeed(seed);
      setCustomSeedState(seed);
      const nextThemeId = activate ? CUSTOM_THEME_ID : activeThemeRef.current;
      if (activate) {
        setActiveThemeId(CUSTOM_THEME_ID);
        applyTheme(CUSTOM_THEME_ID);
      }
      await persistPrefs(
        nextThemeId,
        uiZoomRef.current,
        textScaleRef.current,
        followOsRef.current,
        darkPrefRef.current,
        lightPrefRef.current,
        seed,
      );
    },
    [persistPrefs],
  );

  const handleChangeUiZoom = useCallback(
    async (nextZoom: number) => {
      const z = clampUiZoom(nextZoom);
      setUiZoom(z);
      applyUiZoomAndTextScale(z, textScaleRef.current);
      await persistPrefs(activeThemeRef.current, z, textScaleRef.current);
    },
    [persistPrefs],
  );

  const handleChangeTextScale = useCallback(
    async (nextScale: number) => {
      const t = clampTextScale(nextScale);
      setTextScale(t);
      applyUiZoomAndTextScale(uiZoomRef.current, t);
      await persistPrefs(activeThemeRef.current, uiZoomRef.current, t);
    },
    [persistPrefs],
  );

  const handleResetDisplayScale = useCallback(async () => {
    setUiZoom(DEFAULT_UI_ZOOM);
    setTextScale(DEFAULT_TEXT_SCALE);
    applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
    await persistPrefs(activeThemeRef.current, DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
  }, [persistPrefs]);

  return {
    activeThemeId,
    allThemes,
    followOsAppearance,
    preferredDarkTheme,
    preferredLightTheme,
    customSeed,
    uiZoom,
    uiZoomRef,
    textScale,
    initialQueuePrefs,
    handleSelectTheme,
    handleUpdateOsSync,
    handleUpdateCustomSeed,
    handleChangeUiZoom,
    handleChangeTextScale,
    handleResetDisplayScale,
    themeControls: {
      allThemes,
      followOsAppearance,
      preferredDarkTheme,
      preferredLightTheme,
      customSeed,
      onUpdateOsSync: handleUpdateOsSync,
      onUpdateCustomSeed: handleUpdateCustomSeed,
    },
  };
}
