import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Page } from "@playwright/test";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../..");
export const DEFAULT_SCREENSHOT_DIR = path.join(REPO_ROOT, "docs/screenshots");
export const DEFAULT_WALKTHROUGH_DIR = path.join(DEFAULT_SCREENSHOT_DIR, "walkthrough");

export interface CaptureEnvConfig {
  baseUrl: string;
  username: string;
  password: string;
  screenshotDir: string;
  walkthroughDir: string;
  viewport: { width: number; height: number };
}

export function resolveCaptureEnv(): CaptureEnvConfig {
  return {
    baseUrl: process.env.E2E_BASE_URL || "http://127.0.0.1:1420/?preview=1",
    username: process.env.E2E_USERNAME || "carol_admin",
    password: process.env.E2E_PASSWORD || "demo-pass",
    screenshotDir: process.env.E2E_OUT_DIR
      ? path.resolve(process.env.E2E_OUT_DIR)
      : DEFAULT_SCREENSHOT_DIR,
    walkthroughDir: process.env.E2E_WALKTHROUGH_DIR
      ? path.resolve(process.env.E2E_WALKTHROUGH_DIR)
      : DEFAULT_WALKTHROUGH_DIR,
    viewport: {
      width: Number(process.env.E2E_VIEWPORT_WIDTH || 1440),
      height: Number(process.env.E2E_VIEWPORT_HEIGHT || 900),
    },
  };
}

export function buildCaptureUrl(
  baseUrl: string,
  opts?: { view?: string; theme?: string; authPhase?: string },
): string {
  const url = new URL(baseUrl);
  url.searchParams.set("e2e", "1");
  if (opts?.view) url.searchParams.set("view", opts.view);
  if (opts?.theme) url.searchParams.set("theme", opts.theme);
  if (opts?.authPhase) url.searchParams.set("auth_phase", opts.authPhase);
  return url.toString();
}

export async function ensureDir(dirPath: string): Promise<void> {
  await fs.mkdir(dirPath, { recursive: true });
}

export async function waitForDeterministicRender(
  page: Page,
  rootTestId = "app-shell",
): Promise<void> {
  await page.waitForLoadState("domcontentloaded");
  await page.waitForLoadState("networkidle").catch(() => undefined);
  await page.getByTestId(rootTestId).waitFor({ state: "visible" });
  await page.evaluate(async () => {
    document.documentElement.dataset.e2eCapture = "true";
    if (document.fonts?.ready) {
      await document.fonts.ready;
    }
    await new Promise<void>((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    });
  });
}
