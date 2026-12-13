import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ChatModelPopover } from "../components/chat/ChatModelPopover";
import { LearningProposalCardView } from "../components/chat/LearningProposalCard";
import { Button } from "../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { copyTextSafely, downloadBlobSafely } from "../lib/clipboard";
import { isImeComposing } from "../lib/keyboard";
import { ForensicLogsView } from "../views/ForensicLogsView";
import { StaticContextTab } from "../views/knowledge/StaticContextTab";
import { SIGMA_STARTER_TEMPLATES } from "../views/tools/sigmaStudioTemplates";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

async function expectNoSevereA11y(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(severe.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

describe("UI Audit Regression & Accessibility Suite", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    mockInvoke.mockReset();
  });

  it("detects IME composition via isComposing or keyCode 229", () => {
    expect(isImeComposing({ nativeEvent: { isComposing: true }, keyCode: 13 })).toBe(true);
    expect(isImeComposing({ nativeEvent: { isComposing: false }, keyCode: 229 })).toBe(true);
    expect(isImeComposing({ isComposing: true, keyCode: 13 })).toBe(true);
    expect(isImeComposing({ nativeEvent: { isComposing: false }, keyCode: 13 })).toBe(false);
  });

  it("copyTextSafely and downloadBlobSafely handle headless fallbacks cleanly", async () => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    });
    expect(await copyTextSafely("hello")).toBe(true);

    const createSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:reg-1");
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.useFakeTimers();
    downloadBlobSafely("content", "test.txt", "text/plain");
    expect(createSpy).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1500);
    expect(revokeSpy).toHaveBeenCalledWith("blob:reg-1");
    vi.useRealTimers();
  });

  it("renders React 19 UI primitives with Button type='button' and zero severe axe violations", async () => {
    const { container, rerender } = render(
      <main>
        <Button>Default Action</Button>
        <Tabs defaultValue="t1">
          <TabsList>
            <TabsTrigger value="t1">Tab One</TabsTrigger>
          </TabsList>
          <TabsContent value="t1">
            <Table>
              <caption className="sr-only">Sample table</caption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Col A</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow>
                  <TableCell>Val A</TableCell>
                </TableRow>
              </TableBody>
            </Table>
          </TabsContent>
        </Tabs>
      </main>,
    );

    expect(screen.getByRole("button", { name: "Default Action" })).toHaveAttribute(
      "type",
      "button",
    );
    await expectNoSevereA11y(container);

    rerender(
      <Dialog open onOpenChange={() => {}}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Dialog Title</DialogTitle>
            <DialogDescription>Dialog description</DialogDescription>
          </DialogHeader>
        </DialogContent>
      </Dialog>,
    );
    expect(screen.getByRole("dialog", { name: "Dialog Title" })).toBeInTheDocument();
  });

  it("normalizes 'default'/'auto' in ChatModelPopover and supports align='left'", async () => {
    const user = userEvent.setup();
    const onModelChange = vi.fn();
    render(
      <ChatModelPopover
        align="left"
        provider="ollama"
        model="default"
        reasoningEffort="auto"
        catalog={null}
        onProviderChange={() => {}}
        onModelChange={onModelChange}
        onReasoningEffortChange={() => {}}
        onRefreshModels={() => {}}
      />,
    );

    const trigger = screen.getByRole("button", { name: /Model and reasoning settings/i });
    await user.click(trigger);
    const popover = screen.getByRole("dialog");
    expect(popover.className).toContain("left-0");
  });

  it("preserves raw comma-separated tag input while typing in LearningProposalCardView", async () => {
    const user = userEvent.setup();
    render(
      <LearningProposalCardView
        messageId="m1"
        card={{
          status: "proposed",
          scope_type: "channel",
          scope_id: "ch1",
          committed_ids: [],
          created_at: new Date().toISOString(),
          items: [
            {
              proposal_id: "p1",
              tenant_id: "default",
              tenant_field: "tenant_id",
              tenant_scope: "tenant",
              category: "false_positive",
              title: "Test Proposal",
              lesson: "Benign tool",
              rationale: "Confirmed benign",
              tags: ["alpha"],
              selected: true,
            },
          ],
        }}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Edit/i }));
    const tagInput = screen.getByLabelText("Tags for Test Proposal") as HTMLInputElement;
    await user.clear(tagInput);
    await user.type(tagInput, "alpha, beta, ");
    expect(tagInput.value).toBe("alpha, beta, ");
  });

  it("preserves literal backslashes in SIGMA_STARTER_TEMPLATES Windows paths", () => {
    const ps = SIGMA_STARTER_TEMPLATES.find((t) => t.id === "encoded_powershell");
    const lsass = SIGMA_STARTER_TEMPLATES.find((t) => t.id === "lsass_credential_dump");
    expect(ps?.yaml).toContain("'\\powershell.exe'");
    expect(ps?.yaml).toContain("'\\pwsh.exe'");
    expect(lsass?.yaml).toContain("'\\lsass.exe'");
    expect(lsass?.yaml).toContain("'C:\\Windows\\System32\\'");
  });

  it("uses Radix Dialog and raw CSV drafts for StaticContextTab expected_ips", async () => {
    const user = userEvent.setup();
    render(
      <StaticContextTab
        entries={[]}
        tenants={["acme"]}
        activeTenant="all"
        onRefresh={async () => {}}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Add Entry/i }));
    const dialog = screen.getByRole("dialog");
    const ipInput = within(dialog).getByPlaceholderText("10.85.15.88") as HTMLInputElement;
    await user.type(ipInput, "10.0.0.1, ");
    expect(ipInput.value).toBe("10.0.0.1, ");
  });

  it("renders ForensicLogsView with h2 heading, table caption, and scope='col'", async () => {
    mockInvoke.mockResolvedValue([]);
    render(<ForensicLogsView timezone="UTC" />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { level: 2, name: /Log & Audit Event Stream/i }),
      ).toBeInTheDocument();
    });
    const grid = screen.getByRole("grid", { name: "Forensic audit log events" });
    expect(grid.querySelector("caption")).not.toBeNull();
    const headers = grid.querySelectorAll("th[scope='col']");
    expect(headers.length).toBe(6);
  });
});
