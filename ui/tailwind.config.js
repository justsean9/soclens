import tailwindcssAnimate from "tailwindcss-animate";

/** @type {import('tailwindcss').Config} */
export default {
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
        background: "var(--bg-canvas)",
        deep: "var(--bg-deep)",
        header: "var(--bg-header)",
        bar: "var(--bg-bar)",
        hover: "var(--bg-hover)",
        foreground: "var(--text)",
        bright: "var(--text-bright)",
        dim: "var(--text-dim)",
        card: {
          DEFAULT: "var(--bg-surface)",
          foreground: "var(--text)",
        },
        popover: {
          DEFAULT: "var(--bg-panel)",
          foreground: "var(--text)",
        },
        primary: {
          DEFAULT: "var(--btn-primary-bg)",
          hover: "var(--btn-primary-hover)",
          border: "var(--btn-primary-border)",
          foreground: "var(--btn-primary-fg)",
        },
        secondary: {
          DEFAULT: "var(--bg-btn)",
          foreground: "var(--text)",
        },
        muted: {
          DEFAULT: "var(--bg-bar)",
          foreground: "var(--text-muted)",
        },
        accent: {
          DEFAULT: "var(--bg-hover)",
          active: "var(--bg-active)",
          brand: "var(--accent)",
          bright: "var(--accent-bright)",
          soft: "var(--accent-soft)",
          foreground: "var(--text-bright)",
        },
        destructive: {
          DEFAULT: "var(--danger)",
          bright: "var(--danger-bright)",
          bg: "var(--danger-bg)",
          foreground: "var(--text-bright)",
        },
        ok: {
          DEFAULT: "var(--ok)",
          bright: "var(--ok-bright)",
          bg: "var(--ok-bg)",
        },
        warn: {
          DEFAULT: "var(--warn)",
          bright: "var(--warn-bright)",
          bg: "var(--warn-bg)",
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
          DEFAULT: "var(--cyan)",
          bright: "var(--cyan-bright)",
          bg: "var(--cyan-bg)",
        },
        purple: {
          DEFAULT: "var(--purple)",
          bg: "var(--purple-bg)",
        },
        border: "var(--border)",
        "border-strong": "var(--border-strong)",
        input: "var(--border)",
        ring: "var(--accent)",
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
