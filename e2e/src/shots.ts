import { expect, type Page } from "@playwright/test";

export interface ShotDefinition {
  id: string;
  filename: string;
  description: string;
  view?: "free-chat" | "queue-chat" | "swarm" | "tools" | "settings" | "knowledge";
  authPhase?: "onboarding";
  rootTestId?: string;
  theme?: string;
  colorScheme?: "dark" | "light";
  prepare?: (page: Page) => Promise<void>;
}

export const SHOT_LIST: readonly ShotDefinition[] = [
  {
    id: "queue_closeout_dark",
    filename: "01_queue_closeout_dark.png",
    description: "Unified Security Queue & Closeout with Alert Inspector drawer (Dark)",
    view: "queue-chat",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
      const firstRow = page.locator("[data-testid^='queue-row-']").first();
      await expect(firstRow).toBeVisible();
      await firstRow.click();
      await page.getByTestId("queue-inspector-drawer").waitFor({ state: "visible" });
    },
  },
  {
    id: "queue_closeout_light",
    filename: "01_queue_closeout_light.png",
    description: "Unified Security Queue & Closeout with Alert Inspector drawer (GitHub Light)",
    view: "queue-chat",
    theme: "github-light",
    colorScheme: "light",
    prepare: async (page) => {
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
      const firstRow = page.locator("[data-testid^='queue-row-']").first();
      await expect(firstRow).toBeVisible();
      await firstRow.click();
      await page.getByTestId("queue-inspector-drawer").waitFor({ state: "visible" });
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
    id: "swarm_board_dark",
    filename: "03_swarm_board_dark.png",
    description: "Investigation Swarm mission rail and live agent board",
    view: "swarm",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("swarm-view").waitFor({ state: "visible" });
      await expect(page.getByTestId("dev-preview-rbac-switcher")).toHaveCount(0);
    },
  },
  {
    id: "knowledge_base_dark",
    filename: "04_knowledge_base_dark.png",
    description: "Per-Tenant SOC Institutional Knowledge Base",
    view: "knowledge",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("knowledge-view").waitFor({ state: "visible" });
    },
  },
  {
    id: "sigma_studio_dark",
    filename: "05_sigma_studio_dark.png",
    description: "Native Rust Sigma Studio in Tools Hub",
    view: "tools",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("tools-view").waitFor({ state: "visible" });
      await page.getByTestId("sigma-studio-workbench").waitFor({ state: "visible" });
    },
  },
  {
    id: "osint_workbench_dark",
    filename: "06_osint_workbench_dark.png",
    description: "16-Feed Passive OSINT Lookup Workbench in Tools Hub",
    view: "tools",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("tools-view").waitFor({ state: "visible" });
      await page.getByTestId("tools-tab-osint").click();
      await page.getByTestId("osint-lookup-panel").waitFor({ state: "visible" });
      await page.getByTestId("osint-sample-1.1.1.1").click();
      await page.getByTestId("osint-results-section").waitFor({ state: "visible" });
      const dismissBtn = page.getByRole("button", { name: "Dismiss" });
      if (await dismissBtn.isVisible()) {
        await dismissBtn.click();
        await expect(dismissBtn).toBeHidden();
      }
    },
  },
  {
    id: "onboarding_wizard_dark",
    filename: "07_onboarding_wizard_dark.png",
    description: "First-Run Guided Onboarding Wizard",
    authPhase: "onboarding",
    rootTestId: "onboarding-shell",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("onboarding-shell").waitFor({ state: "visible" });
      await page.getByTestId("onboarding-checklist-rail").waitFor({ state: "visible" });
    },
  },
  {
    id: "settings_integrations_dark",
    filename: "08_settings_integrations_dark.png",
    description: "Unified Settings Integrations Hub with domain filters and status cards",
    view: "settings",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-integrations").click();
      await page.getByTestId("integrations-hub").waitFor({ state: "visible" });
    },
  },
  {
    id: "settings_ai_policy_dark",
    filename: "09_settings_ai_policy_dark.png",
    description: "Unified Settings AI Models, 90-Tool Policy & Global AI Kill Switch",
    view: "settings",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-ai_policy").click();
      await page.getByTestId("ai-task-routing-panel").waitFor({ state: "visible" });
    },
  },
  {
    id: "settings_appearance_themes_dark",
    filename: "10_settings_appearance_themes_dark.png",
    description: "Unified Settings Appearance & 18-Preset OKLCH Theme Studio",
    view: "settings",
    theme: "tokyo-night",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-appearance").click();
      await page.getByTestId("theme-card-tokyo-night").waitFor({ state: "visible" });
    },
  },
  {
    id: "settings_forensic_logs_dark",
    filename: "11_settings_forensic_logs_dark.png",
    description: "Unified Settings Forensic Logs & OCSF v1.3.0 Inspector",
    view: "settings",
    colorScheme: "dark",
    prepare: async (page) => {
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-forensic_logs").click();
      await page.getByTestId("forensic-logs-view").waitFor({ state: "visible" });
    },
  },
];
