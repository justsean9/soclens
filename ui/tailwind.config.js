import tailwindcssAnimate from "tailwindcss-animate";

function withCssAlpha(varName) {
  return ({ opacityValue }) => {
    if (opacityValue === undefined) {
      return `var(${varName})`;
    }
    const numeric = Number(opacityValue);
    if (Number.isFinite(numeric)) {
      const pct = Number((numeric * 100).toFixed(2));
      return `color-mix(in srgb, var(${varName}) ${pct}%, transparent)`;
    }
    return `color-mix(in srgb, var(${varName}) calc(${opacityValue} * 100%), transparent)`;
  };
}

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["selector", '[data-theme-mode="dark"]'],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      screens: {
        wide: "1720px",
        "3xl": "2048px",
        "4xl": "3000px",
      },
      maxWidth: {
        "prose-soc": "74ch",
      },
      colors: {
        background: withCssAlpha("--bg-canvas"),
        deep: withCssAlpha("--bg-deep"),
        header: withCssAlpha("--bg-header"),
        bar: withCssAlpha("--bg-bar"),
        surface: withCssAlpha("--bg-surface-subtle"),
        panel: withCssAlpha("--bg-panel"),
        hover: withCssAlpha("--bg-hover"),
        table: {
          DEFAULT: withCssAlpha("--bg-table"),
          head: withCssAlpha("--bg-table-head"),
          "head-hover": withCssAlpha("--bg-table-head-hover"),
        },
        foreground: withCssAlpha("--text"),
        bright: withCssAlpha("--text-bright"),
        dim: withCssAlpha("--text-dim"),
        card: {
          DEFAULT: withCssAlpha("--bg-surface"),
          foreground: withCssAlpha("--text"),
        },
        popover: {
          DEFAULT: withCssAlpha("--bg-panel"),
          foreground: withCssAlpha("--text"),
        },
        primary: {
          DEFAULT: withCssAlpha("--btn-primary-bg"),
          hover: withCssAlpha("--btn-primary-hover"),
          border: withCssAlpha("--btn-primary-border"),
          foreground: withCssAlpha("--btn-primary-fg"),
        },
        secondary: {
          DEFAULT: withCssAlpha("--bg-btn"),
          foreground: withCssAlpha("--text"),
        },
        muted: {
          DEFAULT: withCssAlpha("--bg-bar"),
          foreground: withCssAlpha("--text-muted"),
        },
        accent: {
          DEFAULT: withCssAlpha("--bg-hover"),
          active: withCssAlpha("--bg-active"),
          brand: withCssAlpha("--accent"),
          bright: withCssAlpha("--accent-bright"),
          soft: withCssAlpha("--accent-soft"),
          foreground: withCssAlpha("--text-bright"),
        },
        destructive: {
          DEFAULT: withCssAlpha("--danger"),
          bright: withCssAlpha("--danger-bright"),
          bg: withCssAlpha("--danger-bg"),
          foreground: withCssAlpha("--text-bright"),
        },
        ok: {
          DEFAULT: withCssAlpha("--ok"),
          bright: withCssAlpha("--ok-bright"),
          bg: withCssAlpha("--ok-bg"),
        },
        warn: {
          DEFAULT: withCssAlpha("--warn"),
          bright: withCssAlpha("--warn-bright"),
          bg: withCssAlpha("--warn-bg"),
        },
        benign: {
          DEFAULT: "var(--benign)",
          bright: "var(--benign-bright)",
          bg: "var(--benign-bg)",
          border: "var(--benign-border)",
        },
        "sev-high": {
          DEFAULT: "var(--sev-high)",
          bright: "var(--sev-high-bright)",
          bg: "var(--sev-high-bg)",
          border: "var(--sev-high-border)",
        },
        cyan: {
          DEFAULT: withCssAlpha("--cyan"),
          bright: withCssAlpha("--cyan-bright"),
          bg: withCssAlpha("--cyan-bg"),
        },
        purple: {
          DEFAULT: withCssAlpha("--purple"),
          bg: withCssAlpha("--purple-bg"),
        },
        border: withCssAlpha("--border"),
        "border-strong": withCssAlpha("--border-strong"),
        input: withCssAlpha("--border"),
        ring: withCssAlpha("--accent"),
      },
      fontFamily: {
        sans: ["var(--font-ui)"],
        mono: ["var(--font-mono)"],
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 1px)",
        sm: "var(--radius-sm)",
      },
    },
  },
  plugins: [tailwindcssAnimate],
};
