import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { soclensApi } from "../ipc/client";
import { themesApi } from "../ipc/themesApi";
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
  applyThemeDefinition,
  ensureThemeLoaded,
  getAllThemeDefinitions,
  loadAllBuiltinThemes,
  setCustomThemesInRegistry,
  SOCLENS_THEMES,
  type ThemeDefinition,
} from "../themes";
import type { QueueUiPrefs } from "../types";

const DEFAULT_THEME_ID = SOCLENS_THEMES[0]?.id ?? "default";
const DEFAULT_LIGHT_THEME_ID = "github-light";

function readValidThemeQueryOverride(): string | null {
  try {
    const raw = new URLSearchParams(window.location.search).get("theme")?.trim();
    if (raw && getAllThemeDefinitions().some((t) => t.id === raw)) {
      return raw;
    }
  } catch {
    /* ignore */
  }
  return null;
}

function osPrefersDark(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return true;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function useDisplayPrefs() {
  const initialQueryTheme = readValidThemeQueryOverride();
  const [navLayout, setNavLayout] = useState<"horizontal" | "vertical">("horizontal");
  const [verticalNavOpen, setVerticalNavOpen] = useState(false);
  const [activeThemeId, setActiveThemeId] = useState<string>(initialQueryTheme ?? DEFAULT_THEME_ID);
  const [uiZoom, setUiZoom] = useState<number>(DEFAULT_UI_ZOOM);
  const [textScale, setTextScale] = useState<number>(DEFAULT_TEXT_SCALE);
  const [initialQueuePrefs, setInitialQueuePrefs] = useState<Partial<QueueUiPrefs> | null>(null);

  const [personalThemes, setPersonalThemes] = useState<ThemeDefinition[]>([]);
  const [orgThemes, setOrgThemes] = useState<ThemeDefinition[]>([]);
  const [allThemes, setAllThemes] = useState<ThemeDefinition[]>(() => getAllThemeDefinitions());
  const [followOsAppearance, setFollowOsAppearance] = useState<boolean>(false);
  const [preferredDarkTheme, setPreferredDarkTheme] = useState<string>(DEFAULT_THEME_ID);
  const [preferredLightTheme, setPreferredLightTheme] = useState<string>(DEFAULT_LIGHT_THEME_ID);

  const activeThemeRef = useRef(activeThemeId);
  const navLayoutRef = useRef(navLayout);
  const uiZoomRef = useRef(uiZoom);
  const textScaleRef = useRef(textScale);
  const followOsRef = useRef(followOsAppearance);
  const darkPrefRef = useRef(preferredDarkTheme);
  const lightPrefRef = useRef(preferredLightTheme);

  useLayoutEffect(() => {
    activeThemeRef.current = activeThemeId;
    navLayoutRef.current = navLayout;
    uiZoomRef.current = uiZoom;
    textScaleRef.current = textScale;
    followOsRef.current = followOsAppearance;
    darkPrefRef.current = preferredDarkTheme;
    lightPrefRef.current = preferredLightTheme;
  });

  const syncRegistry = useCallback(
    (personal: ThemeDefinition[], org: ThemeDefinition[]) => {
      setCustomThemesInRegistry(personal, org);
      setPersonalThemes(personal);
      setOrgThemes(org);
      setAllThemes(getAllThemeDefinitions());
    },
    [],
  );

  useEffect(() => {
    const queryTheme = readValidThemeQueryOverride();
    if (queryTheme) {
      setActiveThemeId(queryTheme);
      applyTheme(queryTheme);
    }

    void Promise.allSettled([
      themesApi.listCustomThemes(),
      soclensApi.getUiPrefs(),
      loadAllBuiltinThemes(),
    ])
      .then(([themesRes, prefsRes]) => {
        if (themesRes.status === "fulfilled") {
          syncRegistry(themesRes.value.personal ?? [], themesRes.value.org_themes ?? []);
        } else {
          setAllThemes(getAllThemeDefinitions());
        }
        const prefs = prefsRes.status === "fulfilled" ? prefsRes.value : null;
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
        setNavLayout(prefs?.nav_layout === "vertical" ? "vertical" : "horizontal");
        setUiZoom(zoom);
        setTextScale(scale);
        if (prefs?.queue_prefs) setInitialQueuePrefs(prefs.queue_prefs);
        if (prefs?.workspace_ui_state) hydrateWorkspaceUiStateFromBackend(prefs.workspace_ui_state);
        void ensureThemeLoaded(effectiveTheme).then(() => applyTheme(effectiveTheme));
        applyUiZoomAndTextScale(zoom, scale);
      })
      .catch(() => {
        applyTheme(queryTheme ?? DEFAULT_THEME_ID);
        applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
      });
  }, [syncRegistry]);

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
      nav = navLayoutRef.current,
      zoom = uiZoomRef.current,
      scale = textScaleRef.current,
      followOs = followOsRef.current,
      darkId = darkPrefRef.current,
      lightId = lightPrefRef.current,
    ) => {
      try {
        await soclensApi.saveUiPrefs(themeId, nav, zoom, scale, followOs, darkId, lightId);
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
      await persistPrefs(nextActive, navLayoutRef.current, uiZoomRef.current, textScaleRef.current, follow, darkId, lightId);
    },
    [persistPrefs],
  );

  const handleSaveCustomTheme = useCallback(
    async (theme: ThemeDefinition, applyImmediately = true) => {
      const res = await themesApi.saveCustomTheme(theme);
      syncRegistry(res.personal ?? [], res.org_themes ?? []);
      if (applyImmediately) {
        setActiveThemeId(theme.id);
        applyTheme(theme.id);
        await persistPrefs(theme.id);
      }
    },
    [syncRegistry, persistPrefs],
  );

  const handleDeleteCustomTheme = useCallback(
    async (themeId: string) => {
      const res = await themesApi.deleteCustomTheme(themeId);
      syncRegistry(res.personal ?? [], res.org_themes ?? []);
      if (activeThemeRef.current === themeId) {
        setActiveThemeId(DEFAULT_THEME_ID);
        applyTheme(DEFAULT_THEME_ID);
        await persistPrefs(DEFAULT_THEME_ID);
      }
    },
    [syncRegistry, persistPrefs],
  );

  const handleSaveOrgTheme = useCallback(
    async (theme: ThemeDefinition, applyImmediately = false) => {
      const res = await themesApi.saveOrgCustomTheme(theme);
      syncRegistry(res.personal ?? [], res.org_themes ?? []);
      if (applyImmediately) {
        setActiveThemeId(theme.id);
        applyTheme(theme.id);
        await persistPrefs(theme.id);
      }
    },
    [syncRegistry, persistPrefs],
  );

  const handleDeleteOrgTheme = useCallback(
    async (themeId: string) => {
      const res = await themesApi.deleteOrgCustomTheme(themeId);
      syncRegistry(res.personal ?? [], res.org_themes ?? []);
      if (activeThemeRef.current === themeId) {
        setActiveThemeId(DEFAULT_THEME_ID);
        applyTheme(DEFAULT_THEME_ID);
        await persistPrefs(DEFAULT_THEME_ID);
      }
    },
    [syncRegistry, persistPrefs],
  );

  const previewThemeDefinition = useCallback((def: ThemeDefinition) => {
    applyThemeDefinition(def);
  }, []);

  const revertThemePreview = useCallback(() => {
    applyTheme(activeThemeRef.current);
  }, []);

  const handleToggleNavOrientation = useCallback(async () => {
    const next = navLayoutRef.current === "horizontal" ? "vertical" : "horizontal";
    setNavLayout(next);
    setVerticalNavOpen(false);
    await persistPrefs(activeThemeRef.current, next);
  }, [persistPrefs]);

  const handleChangeUiZoom = useCallback(
    async (nextZoom: number) => {
      const z = clampUiZoom(nextZoom);
      setUiZoom(z);
      applyUiZoomAndTextScale(z, textScaleRef.current);
      await persistPrefs(activeThemeRef.current, navLayoutRef.current, z, textScaleRef.current);
    },
    [persistPrefs],
  );

  const handleChangeTextScale = useCallback(
    async (nextScale: number) => {
      const t = clampTextScale(nextScale);
      setTextScale(t);
      applyUiZoomAndTextScale(uiZoomRef.current, t);
      await persistPrefs(activeThemeRef.current, navLayoutRef.current, uiZoomRef.current, t);
    },
    [persistPrefs],
  );

  const handleResetDisplayScale = useCallback(async () => {
    setUiZoom(DEFAULT_UI_ZOOM);
    setTextScale(DEFAULT_TEXT_SCALE);
    applyUiZoomAndTextScale(DEFAULT_UI_ZOOM, DEFAULT_TEXT_SCALE);
    await persistPrefs(
      activeThemeRef.current,
      navLayoutRef.current,
      DEFAULT_UI_ZOOM,
      DEFAULT_TEXT_SCALE,
    );
  }, [persistPrefs]);

  return {
    navLayout,
    verticalNavOpen,
    setVerticalNavOpen,
    activeThemeId,
    allThemes,
    personalThemes,
    orgThemes,
    followOsAppearance,
    preferredDarkTheme,
    preferredLightTheme,
    uiZoom,
    uiZoomRef,
    textScale,
    initialQueuePrefs,
    handleSelectTheme,
    handleUpdateOsSync,
    handleSaveCustomTheme,
    handleDeleteCustomTheme,
    handleSaveOrgTheme,
    handleDeleteOrgTheme,
    previewThemeDefinition,
    revertThemePreview,
    handleToggleNavOrientation,
    handleChangeUiZoom,
    handleChangeTextScale,
    handleResetDisplayScale,
    themeControls: {
      allThemes,
      followOsAppearance,
      preferredDarkTheme,
      preferredLightTheme,
      onUpdateOsSync: handleUpdateOsSync,
      onSavePersonal: handleSaveCustomTheme,
      onDeletePersonal: handleDeleteCustomTheme,
      onSaveOrg: handleSaveOrgTheme,
      onDeleteOrg: handleDeleteOrgTheme,
      onPreview: previewThemeDefinition,
      onRevertPreview: revertThemePreview,
    },
  };
}
