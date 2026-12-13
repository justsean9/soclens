export type ThemeMode = "dark" | "light";
export type ThemeScope = "builtin" | "personal" | "org";
export type ThemeCategory = "editor" | "gaming" | "scifi" | "retro" | "creative";
export type RadiusScale = "sharp" | "default" | "rounded" | "pill";
export type ElevationScale = "flat" | "subtle" | "elevated" | "crisp";
export type FontPreset = "system" | "inter" | "ibm-plex" | "jetbrains-mono" | "retro-pixel";

export interface ThemeStructure {
  radius_scale: RadiusScale;
  elevation: ElevationScale;
  font_preset: FontPreset;
  high_contrast_borders: boolean;
  crt_scanlines: boolean;
}

export interface ThemeDefinition {
  version: 1;
  id: string;
  name: string;
  mode: ThemeMode;
  scope: ThemeScope;
  category?: ThemeCategory;
  description: string;
  author?: string;
  base_theme_id?: string | null;
  tokens: Record<string, string>;
  structure: ThemeStructure;
  wcag_override?: boolean;
  updated_at?: string;
}

export const DEFAULT_THEME_STRUCTURE: ThemeStructure = {
  radius_scale: "default",
  elevation: "subtle",
  font_preset: "system",
  high_contrast_borders: false,
  crt_scanlines: false,
};

export const FONT_PRESET_STACKS: Record<FontPreset, { label: string; ui: string; mono: string }> = {
  system: {
    label: "System Sans",
    ui: '-apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif',
    mono: '"JetBrains Mono", "SF Mono", "Cascadia Code", Menlo, Consolas, monospace',
  },
  inter: {
    label: "Inter / Clean UI",
    ui: '"Inter", "Segoe UI", system-ui, sans-serif',
    mono: '"JetBrains Mono", Menlo, Consolas, monospace',
  },
  "ibm-plex": {
    label: "IBM Plex / Enterprise",
    ui: '"IBM Plex Sans", "Segoe UI", system-ui, sans-serif',
    mono: '"IBM Plex Mono", "JetBrains Mono", Consolas, monospace',
  },
  "jetbrains-mono": {
    label: "JetBrains Mono (Analyst Terminal)",
    ui: '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
    mono: '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
  },
  "retro-pixel": {
    label: "Classic Console",
    ui: '"IBM Plex Mono", "Courier New", monospace',
    mono: '"Courier New", monospace',
  },
};

export const RADIUS_SCALE_VARS: Record<RadiusScale, { radius: string; radiusSm: string }> = {
  sharp: { radius: "0px", radiusSm: "0px" },
  default: { radius: "6px", radiusSm: "4px" },
  rounded: { radius: "10px", radiusSm: "7px" },
  pill: { radius: "14px", radiusSm: "10px" },
};

export const ELEVATION_SHADOW_VARS: Record<ElevationScale, string> = {
  flat: "none",
  subtle: "0 2px 8px rgba(0, 0, 0, 0.18)",
  elevated: "0 8px 24px rgba(0, 0, 0, 0.32)",
  crisp: "0 0 0 1px rgba(255, 255, 255, 0.08), 0 4px 12px rgba(0, 0, 0, 0.28)",
};

export interface TokenGroupDef {
  id: string;
  label: string;
  tokens: Array<{ key: string; label: string }>;
}

export const THEME_TOKEN_GROUPS: TokenGroupDef[] = [
  {
    id: "surfaces",
    label: "Surfaces",
    tokens: [
      { key: "--bg-canvas", label: "Canvas" },
      { key: "--bg-deep", label: "Deep" },
      { key: "--bg-header", label: "Header" },
      { key: "--bg-bar", label: "Bar" },
      { key: "--bg-surface", label: "Surface" },
      { key: "--bg-panel", label: "Panel" },
      { key: "--bg-hover", label: "Hover" },
      { key: "--bg-active", label: "Active" },
      { key: "--bg-btn", label: "Button" },
    ],
  },
  {
    id: "text",
    label: "Text",
    tokens: [
      { key: "--text", label: "Primary Text" },
      { key: "--text-bright", label: "Bright Text" },
      { key: "--text-muted", label: "Muted Text" },
      { key: "--text-dim", label: "Dim Text" },
    ],
  },
  {
    id: "borders",
    label: "Borders & Primary Button",
    tokens: [
      { key: "--border", label: "Border" },
      { key: "--border-strong", label: "Strong Border" },
      { key: "--accent", label: "Accent" },
      { key: "--accent-bright", label: "Accent Bright" },
      { key: "--accent-soft", label: "Accent Soft" },
      { key: "--btn-primary-bg", label: "Primary Button Bg" },
      { key: "--btn-primary-fg", label: "Primary Button Text" },
    ],
  },
  {
    id: "severity",
    label: "Severity & Status",
    tokens: [
      { key: "--danger", label: "Critical / Danger" },
      { key: "--sev-high", label: "High Severity" },
      { key: "--warn", label: "Warning / Medium" },
      { key: "--ok", label: "Success / Low" },
      { key: "--cyan", label: "Info / Cyan" },
      { key: "--purple", label: "Purple / Accent 2" },
    ],
  },
];

export const ALLOWED_THEME_TOKEN_KEYS = new Set<string>([
  "--bg-canvas",
  "--bg-deep",
  "--bg-header",
  "--bg-bar",
  "--bg-surface",
  "--bg-panel",
  "--bg-hover",
  "--bg-active",
  "--bg-btn",
  "--bg-table",
  "--bg-table-head",
  "--bg-table-head-hover",
  "--border",
  "--border-strong",
  "--accent",
  "--accent-bright",
  "--accent-soft",
  "--btn-primary-bg",
  "--btn-primary-hover",
  "--btn-primary-fg",
  "--btn-primary-border",
  "--text",
  "--text-muted",
  "--text-dim",
  "--text-bright",
  "--ok",
  "--ok-bright",
  "--ok-bg",
  "--warn",
  "--warn-bright",
  "--warn-bg",
  "--danger",
  "--danger-bright",
  "--danger-bg",
  "--sev-high",
  "--sev-high-bright",
  "--sev-high-bg",
  "--cyan",
  "--cyan-bright",
  "--cyan-bg",
  "--purple",
  "--purple-bg",
  "--json-key",
  "--json-string",
  "--json-number",
  "--json-boolean",
  "--json-null",
  "--json-punct",
]);

const BANNED_CSS_SUBSTRINGS = [
  ";",
  "{",
  "}",
  "url(",
  "expression(",
  "@import",
  "javascript:",
  "\\",
  "<",
  ">",
  "/*",
  "*/",
];

export function isSafeCssColorValue(raw: string): boolean {
  const v = raw.trim();
  if (!v || v.length > 64) return false;
  const lower = v.toLowerCase();
  if (BANNED_CSS_SUBSTRINGS.some((b) => lower.includes(b))) return false;
  if (/^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i.test(v)) return true;
  if (/^(rgb|rgba|hsl|hsla|oklch)\(\s*[0-9.,%\s/+-]+\)$/i.test(v)) return true;
  return false;
}

export function slugifyThemeId(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 48);
  return cleaned.length >= 2 ? cleaned : `custom-${Date.now().toString(36).slice(-5)}`;
}

export function sanitizeThemeDefinition(
  raw: unknown,
  builtinIds: Set<string>,
): { ok: true; theme: ThemeDefinition } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object") {
    return { ok: false, error: "Theme JSON must be an object." };
  }
  const obj = raw as Record<string, unknown>;
  const name = typeof obj.name === "string" ? obj.name.trim() : "";
  if (!name || name.length > 64) {
    return { ok: false, error: "Theme name must be 1..=64 characters." };
  }
  const rawId = typeof obj.id === "string" ? obj.id.trim() : slugifyThemeId(name);
  if (!/^[a-z0-9][a-z0-9_-]{1,47}$/.test(rawId)) {
    return { ok: false, error: "Theme id must match ^[a-z0-9][a-z0-9_-]{1,47}$." };
  }
  if (builtinIds.has(rawId)) {
    return { ok: false, error: `Theme id "${rawId}" collides with a built-in theme.` };
  }
  const mode: ThemeMode = obj.mode === "light" ? "light" : "dark";
  const tokensRaw = obj.tokens;
  if (!tokensRaw || typeof tokensRaw !== "object" || Array.isArray(tokensRaw)) {
    return { ok: false, error: "Theme must include a tokens object." };
  }
  const tokens: Record<string, string> = {};
  for (const [k, v] of Object.entries(tokensRaw as Record<string, unknown>)) {
    if (!ALLOWED_THEME_TOKEN_KEYS.has(k)) {
      return { ok: false, error: `Disallowed CSS token key: ${k}` };
    }
    if (typeof v !== "string" || !isSafeCssColorValue(v)) {
      return { ok: false, error: `Invalid or unsafe color value for ${k}` };
    }
    tokens[k] = v.trim();
  }
  if (Object.keys(tokens).length === 0) {
    return { ok: false, error: "Theme must define at least one valid color token." };
  }

  const stRaw = (obj.structure && typeof obj.structure === "object" ? obj.structure : {}) as Record<
    string,
    unknown
  >;
  const radius_scale: RadiusScale =
    stRaw.radius_scale === "sharp" ||
    stRaw.radius_scale === "rounded" ||
    stRaw.radius_scale === "pill"
      ? stRaw.radius_scale
      : "default";
  const elevation: ElevationScale =
    stRaw.elevation === "flat" || stRaw.elevation === "elevated" || stRaw.elevation === "crisp"
      ? stRaw.elevation
      : "subtle";
  const font_preset: FontPreset =
    stRaw.font_preset === "inter" ||
    stRaw.font_preset === "ibm-plex" ||
    stRaw.font_preset === "jetbrains-mono" ||
    stRaw.font_preset === "retro-pixel"
      ? stRaw.font_preset
      : "system";

  return {
    ok: true,
    theme: {
      version: 1,
      id: rawId,
      name,
      mode,
      scope: obj.scope === "org" ? "org" : "personal",
      description:
        typeof obj.description === "string" ? obj.description.trim().slice(0, 240) : "",
      author: typeof obj.author === "string" ? obj.author.trim().slice(0, 64) : undefined,
      base_theme_id:
        typeof obj.base_theme_id === "string" ? obj.base_theme_id.trim().slice(0, 64) : null,
      tokens,
      structure: {
        radius_scale,
        elevation,
        font_preset,
        high_contrast_borders: Boolean(stRaw.high_contrast_borders),
        crt_scanlines: Boolean(stRaw.crt_scanlines),
      },
      wcag_override: Boolean(obj.wcag_override),
    },
  };
}

export function exportThemeToJson(theme: ThemeDefinition): string {
  return JSON.stringify(
    {
      version: 1,
      id: theme.id,
      name: theme.name,
      mode: theme.mode,
      description: theme.description,
      author: theme.author ?? "",
      base_theme_id: theme.base_theme_id ?? null,
      tokens: theme.tokens,
      structure: theme.structure,
      wcag_override: Boolean(theme.wcag_override),
    },
    null,
    2,
  );
}

export function importThemeFromJson(
  rawJson: string,
  builtinIds: Set<string>,
): { ok: true; theme: ThemeDefinition } | { ok: false; error: string } {
  if (rawJson.length > 32 * 1024) {
    return { ok: false, error: "Imported theme JSON exceeds 32 KiB size limit." };
  }
  try {
    const parsed = JSON.parse(rawJson);
    return sanitizeThemeDefinition(parsed, builtinIds);
  } catch (err) {
    return { ok: false, error: `Invalid JSON: ${String(err)}` };
  }
}
