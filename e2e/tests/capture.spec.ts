import path from "node:path";
import { test, expect, type Page } from "@playwright/test";
import {
  buildCaptureUrl,
  ensureDir,
  resolveCaptureEnv,
  waitForDeterministicRender,
} from "../src/helpers";
import { SHOT_LIST } from "../src/shots";

const envCfg = resolveCaptureEnv();

function attachErrorCollectors(page: Page) {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  return () => {
    expect(pageErrors, `Uncaught pageerror(s): ${pageErrors.join("; ")}`).toEqual([]);
    expect(consoleErrors, `Console error(s): ${consoleErrors.join("; ")}`).toEqual([]);
  };
}

test.describe("SOCLens Deterministic Screenshot Suite @screenshots", () => {
  test.beforeAll(async () => {
    await ensureDir(envCfg.screenshotDir);
  });

  for (const shot of SHOT_LIST) {
    test(`capture ${shot.id} (${shot.filename})`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport: envCfg.viewport,
        deviceScaleFactor: 1,
        reducedMotion: "reduce",
        timezoneId: "UTC",
        locale: "en-US",
        colorScheme: shot.colorScheme ?? "dark",
      });
      const page = await context.newPage();
      const assertNoErrors = attachErrorCollectors(page);
      await page.clock.install({ time: new Date("2026-12-06T14:15:00Z") });

      try {
        const targetUrl = buildCaptureUrl(envCfg.baseUrl, {
          view: shot.view,
          theme: shot.theme,
          authPhase: shot.authPhase,
        });
        const rootTestId = shot.rootTestId ?? "app-shell";
        await page.goto(targetUrl, { waitUntil: "domcontentloaded" });
        await waitForDeterministicRender(page, rootTestId);

        if (shot.prepare) {
          await shot.prepare(page);
          await waitForDeterministicRender(page, rootTestId);
        }

        const outPath = path.join(envCfg.screenshotDir, shot.filename);
        await page.screenshot({
          path: outPath,
          fullPage: false,
          animations: "disabled",
        });
        await expect(page.getByTestId(rootTestId)).toBeVisible();
        assertNoErrors();
      } finally {
        await context.close();
      }
    });
  }
});

test.describe("SOCLens Interactive Walkthrough @walkthrough", () => {
  test("end-to-end analyst triage & governance walkthrough", async ({ browser }) => {
    await ensureDir(envCfg.walkthroughDir);

    const context = await browser.newContext({
      viewport: envCfg.viewport,
      deviceScaleFactor: 1,
      reducedMotion: "reduce",
      timezoneId: "UTC",
      locale: "en-US",
      colorScheme: "dark",
      recordVideo: {
        dir: envCfg.walkthroughDir,
        size: envCfg.viewport,
      },
    });
    const page = await context.newPage();
    const assertNoErrors = attachErrorCollectors(page);
    await page.clock.install({ time: new Date("2026-12-06T14:15:00Z") });

    try {
      await page.goto(buildCaptureUrl(envCfg.baseUrl, { view: "free-chat" }), {
        waitUntil: "domcontentloaded",
      });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("free-chat-view")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_01_ai_threat_hunt.png"),
        animations: "disabled",
      });

      await page.getByTestId("nav-tab-queue-chat").click();
      await page.getByTestId("queue-view").waitFor({ state: "visible" });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("queue-view")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_02_queue_overview.png"),
        animations: "disabled",
      });

      const firstRow = page.locator("[data-testid^='queue-row-']").first();
      await expect(firstRow).toBeVisible();
      await firstRow.click();
      await page.getByTestId("queue-inspector-drawer").waitFor({ state: "visible" });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("queue-inspector-drawer")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_03_queue_inspector_details.png"),
        animations: "disabled",
      });

      await page.getByTestId("inspector-tab-evidence").click();
      await waitForDeterministicRender(page);
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_04_queue_inspector_evidence.png"),
        animations: "disabled",
      });

      await page.getByTestId("nav-tab-knowledge").click();
      await page.getByTestId("knowledge-view").waitFor({ state: "visible" });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("knowledge-view")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_05_knowledge_base.png"),
        animations: "disabled",
      });

      await page.getByTestId("nav-tab-tools").click();
      await page.getByTestId("tools-view").waitFor({ state: "visible" });
      await page.getByTestId("sigma-studio-workbench").waitFor({ state: "visible" });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("sigma-studio-workbench")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_05b_tools_sigma_studio.png"),
        animations: "disabled",
      });

      await page.getByTestId("nav-tab-settings").click();
      await page.getByTestId("settings-view").waitFor({ state: "visible" });
      await page.getByTestId("settings-nav-ai_policy").click();
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("settings-view")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_06_admin_rbac_policy.png"),
        animations: "disabled",
      });

      await page.getByTestId("settings-nav-integrations").click();
      await waitForDeterministicRender(page);
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_07_user_settings.png"),
        animations: "disabled",
      });

      await page.getByTestId("settings-nav-forensic_logs").click();
      await page.getByTestId("forensic-logs-view").waitFor({ state: "visible" });
      await waitForDeterministicRender(page);
      await expect(page.getByTestId("forensic-logs-view")).toBeVisible();
      await page.screenshot({
        path: path.join(envCfg.walkthroughDir, "step_08_forensic_logs.png"),
        animations: "disabled",
      });
      assertNoErrors();
    } finally {
      await context.close();
    }
  });
});

test.describe("SOCLens Theme Query Override @themes", () => {
  for (const theme of ["github-light", "high-contrast", "tokyo-night"] as const) {
    test(`preserves ?theme=${theme} after getUiPrefs() resolves`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport: envCfg.viewport,
        deviceScaleFactor: 1,
        reducedMotion: "reduce",
        timezoneId: "UTC",
        locale: "en-US",
      });
      const page = await context.newPage();
      const assertNoErrors = attachErrorCollectors(page);

      try {
        const targetUrl = buildCaptureUrl(envCfg.baseUrl, {
          view: "queue-chat",
          theme,
        });
        await page.goto(targetUrl, { waitUntil: "domcontentloaded" });
        await waitForDeterministicRender(page);
        // Wait for async getUiPrefs() microtasks/promises and network to settle, then verify ?theme= is preserved
        await page.waitForLoadState("networkidle");
        await expect(page.getByTestId("queue-view")).toBeVisible();
        await expect(page.getByTestId("app-shell")).toHaveAttribute("data-active-theme", theme);
        assertNoErrors();
      } finally {
        await context.close();
      }
    });
  }
});
