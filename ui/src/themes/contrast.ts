export type Rgba = [number, number, number, number];

export interface ContrastCheckResult {
  id: string;
  label: string;
  fgToken: string;
  bgToken: string;
  minRatio: number;
  ratio: number | null;
  passed: boolean;
}

export interface ThemeContrastSummary {
  checks: ContrastCheckResult[];
  passingCount: number;
  failingCount: number;
  allPassed: boolean;
}

export function parseColor(raw: string): Rgba | null {
  const s = raw.trim();
  if (s.startsWith("#")) {
    const h = s.slice(1);
    if (h.length === 3 && /^[0-9a-f]{3}$/i.test(h)) {
      return [
        parseInt(h[0] + h[0], 16),
        parseInt(h[1] + h[1], 16),
        parseInt(h[2] + h[2], 16),
        1,
      ];
    }
    if ((h.length === 6 || h.length === 8) && /^[0-9a-f]+$/i.test(h)) {
      const a = h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1;
      return [
        parseInt(h.slice(0, 2), 16),
        parseInt(h.slice(2, 4), 16),
        parseInt(h.slice(4, 6), 16),
        a,
      ];
    }
  }
  const m = s.match(
    /rgba?\(\s*([\d.]+)\s*[,\s]\s*([\d.]+)\s*[,\s]\s*([\d.]+)(?:\s*[,/]\s*([\d.]+))?\s*\)/i,
  );
  if (m) {
    return [
      Number(m[1]),
      Number(m[2]),
      Number(m[3]),
      m[4] !== undefined ? Number(m[4]) : 1,
    ];
  }
  return null;
}

export function composite(fg: Rgba, bg: Rgba): Rgba {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
    1,
  ];
}

export function relativeLuminance([r, g, b]: Rgba): number {
  const [rs, gs, bs] = [r, g, b].map((v) => {
    const n = v / 255;
    return n <= 0.03928 ? n / 12.92 : Math.pow((n + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}

export function contrastRatio(fg: Rgba, bg: Rgba): number {
  const [l1, l2] = [relativeLuminance(fg), relativeLuminance(bg)];
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const CONTRAST_PAIRS: Array<{
  id: string;
  label: string;
  fgToken: string;
  bgToken: string;
  minRatio: number;
}> = [
  { id: "text-surface", label: "Body Text / Surface", fgToken: "--text", bgToken: "--bg-surface", minRatio: 4.5 },
  { id: "muted-surface", label: "Muted Text / Surface", fgToken: "--text-muted", bgToken: "--bg-surface", minRatio: 4.5 },
  { id: "bright-panel", label: "Bright Text / Panel", fgToken: "--text-bright", bgToken: "--bg-panel", minRatio: 4.5 },
  { id: "btn-primary", label: "Primary Button Text / Bg", fgToken: "--btn-primary-fg", bgToken: "--btn-primary-bg", minRatio: 4.5 },
  { id: "border-surface", label: "Strong Border / Surface", fgToken: "--border-strong", bgToken: "--bg-surface", minRatio: 3.0 },
  { id: "danger-surface", label: "Critical Alert / Surface", fgToken: "--danger", bgToken: "--bg-surface", minRatio: 3.0 },
];

export function evaluateThemeContrast(tokens: Record<string, string>): ThemeContrastSummary {
  const checks: ContrastCheckResult[] = CONTRAST_PAIRS.map((pair) => {
    const bgRaw = tokens[pair.bgToken];
    const fgRaw = tokens[pair.fgToken];
    const bgParsed = bgRaw ? parseColor(bgRaw) : null;
    const fgParsed = fgRaw ? parseColor(fgRaw) : null;
    if (!bgParsed || !fgParsed) {
      return { ...pair, ratio: null, passed: true };
    }
    const effectiveFg = fgParsed[3] < 1 ? composite(fgParsed, bgParsed) : fgParsed;
    const ratio = Number(contrastRatio(effectiveFg, bgParsed).toFixed(2));
    return { ...pair, ratio, passed: ratio >= pair.minRatio };
  });

  const failingCount = checks.filter((c) => c.ratio !== null && !c.passed).length;
  const passingCount = checks.length - failingCount;
  return {
    checks,
    passingCount,
    failingCount,
    allPassed: failingCount === 0,
  };
}
