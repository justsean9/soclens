import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AiModelsCatalog } from "../../types";
import { ChatModelPopover } from "./ChatModelPopover";

const SAMPLE_CATALOG: AiModelsCatalog = {
  default_provider: "ollama",
  default_model: "llama3.1:8b",
  provider_defaults: {
    ollama: "llama3.1:8b",
    openai: "gpt-4.1",
    anthropic: "claude-sonnet-4-20250514",
    gemini: "gemini-2.5-flash",
  },
  providers: [
    {
      provider: "ollama",
      ok: true,
      models: ["llama3.1:8b"],
      base_url: "http://192.0.2.50:11434",
      detected_dialect: "ollama",
      error: null,
    },
    {
      provider: "openai",
      ok: true,
      models: ["gpt-4.1"],
      base_url: "https://api.openai.com/v1",
      error: null,
    },
    {
      provider: "anthropic",
      ok: true,
      models: ["claude-sonnet-4-20250514"],
      base_url: "https://api.anthropic.com",
      error: null,
    },
    {
      provider: "gemini",
      ok: true,
      models: ["gemini-2.5-flash"],
      base_url: "https://generativelanguage.googleapis.com",
      error: null,
    },
  ],
};

function renderPopover(overrides: Partial<Parameters<typeof ChatModelPopover>[0]> = {}) {
  return render(
    <ChatModelPopover
      provider="ollama"
      model="llama3.1:8b"
      reasoningEffort="auto"
      catalog={SAMPLE_CATALOG}
      onProviderChange={vi.fn()}
      onModelChange={vi.fn()}
      onReasoningEffortChange={vi.fn()}
      onRefreshModels={vi.fn()}
      {...overrides}
    />,
  );
}

describe("ChatModelPopover", () => {
  afterEach(() => {
    cleanup();
  });

  it("displays 'Local LLM' (not raw 'ollama') on the collapsed trigger pill for ollama and local aliases", () => {
    const { rerender } = renderPopover({ provider: "ollama", model: "llama3.1:8b" });

    const trigger = screen.getByRole("button", { name: "Model and reasoning settings" });
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(trigger).toHaveTextContent("Local LLM · llama3.1:8b");
    expect(trigger.textContent).not.toMatch(/ollama/i);

    rerender(
      <ChatModelPopover
        provider="ollama"
        model=""
        reasoningEffort="default"
        catalog={SAMPLE_CATALOG}
        onProviderChange={vi.fn()}
        onModelChange={vi.fn()}
        onReasoningEffortChange={vi.fn()}
        onRefreshModels={vi.fn()}
      />,
    );
    expect(trigger).toHaveTextContent("Local LLM · default");
    expect(trigger.textContent).not.toMatch(/ollama/i);

    for (const alias of ["local", "local_llm"]) {
      rerender(
        <ChatModelPopover
          provider={alias}
          model="__auto__"
          reasoningEffort="auto"
          catalog={SAMPLE_CATALOG}
          onProviderChange={vi.fn()}
          onModelChange={vi.fn()}
          onReasoningEffortChange={vi.fn()}
          onRefreshModels={vi.fn()}
        />,
      );
      expect(trigger).toHaveTextContent("Local LLM · default");
    }
  });

  it("renders short display labels for cloud providers, empty fallback, and reasoning effort badge", () => {
    const { rerender } = renderPopover({ provider: "openai", model: "gpt-4.1", reasoningEffort: "high" });
    const trigger = screen.getByRole("button", { name: "Model and reasoning settings" });
    expect(trigger).toHaveTextContent("OpenAI · gpt-4.1");
    expect(trigger).toHaveTextContent("high");

    rerender(
      <ChatModelPopover
        provider="anthropic"
        model="claude-sonnet-4-20250514"
        reasoningEffort="auto"
        catalog={SAMPLE_CATALOG}
        onProviderChange={vi.fn()}
        onModelChange={vi.fn()}
        onReasoningEffortChange={vi.fn()}
        onRefreshModels={vi.fn()}
      />,
    );
    expect(trigger).toHaveTextContent("Anthropic · claude-sonnet-4-20250514");

    rerender(
      <ChatModelPopover
        provider="gemini"
        model=""
        reasoningEffort="default"
        catalog={SAMPLE_CATALOG}
        onProviderChange={vi.fn()}
        onModelChange={vi.fn()}
        onReasoningEffortChange={vi.fn()}
        onRefreshModels={vi.fn()}
      />,
    );
    expect(trigger).toHaveTextContent("Gemini · default");

    rerender(
      <ChatModelPopover
        provider=""
        model=""
        reasoningEffort="default"
        catalog={null}
        onProviderChange={vi.fn()}
        onModelChange={vi.fn()}
        onReasoningEffortChange={vi.fn()}
        onRefreshModels={vi.fn()}
      />,
    );
    expect(trigger).toHaveTextContent("OpenAI · default");
  });

  it("preserves canonical 'ollama' wire value in the expanded Provider selector", async () => {
    const user = userEvent.setup();
    const onProviderChange = vi.fn();
    renderPopover({ provider: "openai", model: "gpt-4.1", onProviderChange });

    await user.click(screen.getByRole("button", { name: "Model and reasoning settings" }));
    const dialog = screen.getByRole("dialog", { name: "Model Configuration" });
    const providerSelect = within(dialog).getByLabelText("Provider") as HTMLSelectElement;
    expect(within(providerSelect).getByRole("option", { name: "Local LLM (ollama)" })).toHaveValue("ollama");

    await user.selectOptions(providerSelect, "ollama");
    expect(onProviderChange).toHaveBeenCalledWith("ollama");
  });
});
