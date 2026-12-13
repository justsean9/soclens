import type { Page } from "@playwright/test";

export interface ShotDefinition {
  id: string;
  filename: string;
  description: string;
  view: "free-chat" | "queue-chat" | "tools" | "settings" | "admin" | "logs" | "knowledge";
  theme?: string;
  colorScheme?: "dark" | "light";
  prepare?: (page: Page) => Promise<void>;
}

export const SHOT_LIST: readonly ShotDefinition[] = [
  {
    id: "queue_closeout_dark",
    filename: "01_queue_closeout_dark.png",
    description: "Unified Security Queue & Closeout with Alert Inspector drawer",
    view: "queue-chat",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
      const firstRow = page.locator("[data-testid^='queue-row-']").first();
      if (await firstRow.count()) {
        await firstRow.click();
        await page.getByTestId("queue-inspector-drawer").waitFor({ state: "visible" });
      }
    },
  },
  {
    id: "ai_threat_hunt_dark",
    filename: "02_ai_threat_hunt_dark.png",
    description: "AI Threat Hunt collaborative workspace",
    view: "free-chat",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("free-chat-view").waitFor({ state: "visible" });
    },
  },
  {
    id: "knowledge_base_dark",
    filename: "03_knowledge_base_dark.png",
    description: "Per-Tenant SOC Institutional Knowledge Base",
    view: "knowledge",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("knowledge-view").waitFor({ state: "visible" });
    },
  },
  {
    id: "sigma_studio_dark",
    filename: "04_sigma_studio_dark.png",
    description: "Native Rust Sigma Studio in Tools Hub",
    view: "tools",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("tools-view").waitFor({ state: "visible" });
      await page.getByTestId("sigma-studio-workbench").waitFor({ state: "visible" });
    },
  },
  {
    id: "admin_workbench_dark",
    filename: "05_admin_workbench_dark.png",
    description: "Settings Administration AI Policy, Allowlisted Tool Accordions & Kill Switch",
    view: "settings",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-ai_policy").click();
    },
  },
  {
    id: "settings_connectors_pam_dark",
    filename: "06_settings_connectors_pam_dark.png",
    description: "Integrations Hub with domain pills and status cards",
    view: "settings",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-integrations").click();
    },
  },
  {
    id: "forensic_logs_dark",
    filename: "07_forensic_logs_dark.png",
    description: "Expanded Forensic Logs & OCSF v1.3.0 Inspector",
    view: "logs",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("forensic-logs-view").waitFor({ state: "visible" });
    },
  },
  {
    id: "theme_light_modern",
    filename: "08_theme_light_modern.png",
    description: "GitHub Light Modern Theme on Unified Queue",
    view: "queue-chat",
    theme: "github-light",
    colorScheme: "light",
    prepare: async (page) => {
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
      const firstRow = page.locator("[data-testid^='queue-row-']").first();
      if (await firstRow.count()) {
        await firstRow.click();
        await page.getByTestId("queue-inspector-drawer").waitFor({ state: "visible" });
      }
    },
  },
  {
    id: "retro_win98",
    filename: "09_retro_win98.png",
    description: "Windows 98 Classic Retro Theme on Unified Queue",
    view: "queue-chat",
    theme: "retro-win98",
    colorScheme: "light",
    prepare: async (page) => {
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
    },
  },
  {
    id: "retro_pipboy",
    filename: "10_retro_pipboy.png",
    description: "Pip-Boy 3000 Retro Theme on Knowledge Base",
    view: "knowledge",
    theme: "retro-pipboy",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("knowledge-view").waitFor({ state: "visible" });
    },
  },
];
