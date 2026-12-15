import { useState } from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import {
  SearchableCombobox,
  type ComboboxOption,
} from "../components/ui/searchable-combobox";
import { MultiSelectCombobox } from "../components/ui/multi-select-combobox";
import { TimezoneCombobox } from "../components/ui/timezone-combobox";
import {
  SettingsGroup,
  SettingsProviderRow,
  SettingsRow,
  SettingsSectionHeader,
} from "../views/settings/SettingsLayoutPrimitives";
import {
  HydratedUserPicker,
  type IntegrationUsersResponse,
} from "../views/settings/HydratedUserPicker";

async function expectNoCriticalOrSeriousA11yViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: {
      "color-contrast": { enabled: false },
    },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(
    severe.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`),
  ).toEqual([]);
}

const SAMPLE_OPTIONS: ComboboxOption[] = [
  {
    value: "opt-alpha",
    label: "Alpha Channel",
    description: "Primary triage feed",
    group: "Channels",
    badge: "Default",
    keywords: ["primary"],
  },
  {
    value: "opt-beta",
    label: "Beta Channel",
    description: "Secondary feed",
    group: "Channels",
  },
  {
    value: "opt-gamma",
    label: "Gamma Queue",
    group: "Queues",
    badge: "SOC",
  },
];

describe("SearchableCombobox", () => {
  it("opens, groups, filters, selects, clears, and restores focus on Escape", async () => {
    const user = userEvent.setup();
    const onValueChange = vi.fn();

    function Harness() {
      const [val, setVal] = useState("");
      return (
        <SearchableCombobox
          value={val}
          options={SAMPLE_OPTIONS}
          onValueChange={(next) => {
            setVal(next);
            onValueChange(next);
          }}
          ariaLabel="Target channel"
          clearable
          triggerTestId="channel-trigger"
        />
      );
    }

    const { container } = render(<Harness />);
    const trigger = screen.getByTestId("channel-trigger");
    expect(trigger).toHaveAttribute("role", "combobox");
    expect(trigger).toHaveAttribute("aria-expanded", "false");

    await expectNoCriticalOrSeriousA11yViolations(container);

    await user.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Channels")).toBeInTheDocument();
    expect(screen.getByText("Queues")).toBeInTheDocument();
    expect(screen.getByText("Primary triage feed")).toBeInTheDocument();

    await expectNoCriticalOrSeriousA11yViolations(container);

    const searchInput = screen.getByPlaceholderText("Search...");
    await user.type(searchInput, "Gamma Queue");
    expect(searchInput).toHaveValue("Gamma Queue");
    await waitFor(() => {
      expect(screen.getByText("Gamma Queue")).toBeInTheDocument();
      expect(screen.queryByText("Alpha Channel")).not.toBeInTheDocument();
    });

    await user.click(screen.getByText("Gamma Queue"));
    expect(onValueChange).toHaveBeenCalledWith("opt-gamma");
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(trigger).toHaveFocus();

    const clearBtn = screen.getByRole("button", { name: "Clear Target channel" });
    await user.click(clearBtn);
    expect(onValueChange).toHaveBeenLastCalledWith("");

    await user.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    await user.keyboard("{Escape}");
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(trigger).toHaveFocus();
  });
});

describe("MultiSelectCombobox", () => {
  it("renders chips, removes chips, toggles options, and rejects custom text when allowCustomTags is false", async () => {
    const user = userEvent.setup();
    const onValuesChange = vi.fn();

    function Harness() {
      const [vals, setVals] = useState<string[]>(["opt-alpha"]);
      return (
        <MultiSelectCombobox
          values={vals}
          options={SAMPLE_OPTIONS}
          onValuesChange={(next) => {
            setVals(next);
            onValuesChange(next);
          }}
          ariaLabel="Escalation targets"
        />
      );
    }

    const { container } = render(<Harness />);
    expect(screen.getByText("Alpha Channel")).toBeInTheDocument();

    const trigger = screen.getByRole("combobox", { name: "Escalation targets" });
    await user.click(trigger);

    const searchInput = screen.getByPlaceholderText("Search...");
    await user.type(searchInput, "arbitrary-unlisted-tag{Enter}");

    expect(screen.getByText("No matching options.")).toBeInTheDocument();
    expect(onValuesChange).not.toHaveBeenCalled();

    await user.clear(searchInput);
    await user.click(screen.getByText("Beta Channel"));
    expect(onValuesChange).toHaveBeenLastCalledWith(["opt-alpha", "opt-beta"]);

    await expectNoCriticalOrSeriousA11yViolations(container);

    await user.click(screen.getByRole("button", { name: "Remove Alpha Channel" }));
    expect(onValuesChange).toHaveBeenLastCalledWith(["opt-beta"]);
  });

  it("allows custom tags when allowCustomTags is true", async () => {
    const user = userEvent.setup();
    const onValuesChange = vi.fn();

    render(
      <MultiSelectCombobox
        values={[]}
        options={SAMPLE_OPTIONS}
        onValuesChange={onValuesChange}
        allowCustomTags
        ariaLabel="Custom tags"
      />,
    );

    await user.click(screen.getByRole("combobox", { name: "Custom tags" }));
    await user.type(screen.getByPlaceholderText("Search..."), "custom-tag");
    await user.click(screen.getByText(/Add “custom-tag”/));
    expect(onValuesChange).toHaveBeenCalledWith(["custom-tag"]);
  });
});

describe("TimezoneCombobox", () => {
  it("prepends UTC and local, groups by region, preserves saved custom value, and passes axe", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    const { container } = render(
      <TimezoneCombobox
        value="Custom/Saved_Zone"
        onChange={onChange}
        ariaLabel="Workspace Timezone"
      />,
    );

    const trigger = screen.getByRole("combobox", { name: "Workspace Timezone" });
    expect(trigger).toHaveTextContent("Custom/Saved_Zone");

    await user.click(trigger);
    expect(screen.getByText("UTC / System")).toBeInTheDocument();
    expect(screen.getByText("UTC (Coordinated Universal Time)")).toBeInTheDocument();
    expect(screen.getByText("System Local Time")).toBeInTheDocument();

    await expectNoCriticalOrSeriousA11yViolations(container);

    await user.click(screen.getByText("UTC (Coordinated Universal Time)"));
    expect(onChange).toHaveBeenCalledWith("UTC");
  });
});

describe("SettingsLayoutPrimitives", () => {
  it("renders Langdock layout grammar primitives and passes axe", async () => {
    const { container } = render(
      <div>
        <SettingsSectionHeader
          title="General Preferences"
          description="Configure workspace defaults."
          badge="v4"
        />
        <SettingsGroup title="Display">
          <SettingsRow
            label="Timezone"
            description="Used for timeline rendering."
            badge="Required"
            technicalKey="ui.timezone"
          >
            <span>UTC</span>
          </SettingsRow>
          <SettingsProviderRow
            label="Splunk ES"
            description="SIEM alert ingestion and notable event closeout."
            badge="Connected"
            technicalKey="splunk_es"
            actions={<button type="button">Configure</button>}
          />
        </SettingsGroup>
      </div>,
    );

    expect(screen.getByText("General Preferences")).toBeInTheDocument();
    expect(screen.getByText("ui.timezone")).toBeInTheDocument();
    expect(screen.getByText("Splunk ES")).toBeInTheDocument();
    await expectNoCriticalOrSeriousA11yViolations(container);
  });
});

describe("HydratedUserPicker", () => {
  it("auto-hydrates on mount, never renders a free-text input on empty/error, and refreshes with refresh=true", async () => {
    const user = userEvent.setup();
    const fetcher = vi
      .fn<(id: string, refresh: boolean) => Promise<IntegrationUsersResponse>>()
      .mockResolvedValueOnce({ users: [] })
      .mockResolvedValueOnce({
        users: [
          { value: "jdoe", label: "Jane Doe", email: "jdoe@example.com", role: "analyst" },
        ],
      });

    const onChange = vi.fn();
    const { container } = render(
      <HydratedUserPicker
        integrationId="splunk_es"
        integrationLabel="Splunk ES"
        value=""
        onChange={onChange}
        fetcher={fetcher}
      />,
    );

    await waitFor(() => {
      expect(fetcher).toHaveBeenCalledWith("splunk_es", false);
    });

    const trigger = screen.getByRole("combobox", { name: "Splunk ES User" });
    expect(trigger).toBeDisabled();
    expect(trigger).toHaveTextContent("Connect & configure Splunk ES to hydrate users");
    expect(container.querySelector("input[type='text']")).toBeNull();
    expect(screen.queryByRole("button", { name: /manual/i })).toBeNull();

    await expectNoCriticalOrSeriousA11yViolations(container);

    const refreshBtn = screen.getByRole("button", { name: "Refresh Splunk ES users" });
    await user.click(refreshBtn);

    await waitFor(() => {
      expect(fetcher).toHaveBeenCalledWith("splunk_es", true);
      expect(trigger).not.toBeDisabled();
    });

    await user.click(trigger);
    await user.click(screen.getByText("Jane Doe"));
    expect(onChange).toHaveBeenCalledWith("jdoe");
  });

  it("never renders free-text fallback on error and preserves saved value not in directory", async () => {
    const fetcher = vi.fn().mockRejectedValue(new Error("401 Unauthorized"));

    const { container } = render(
      <HydratedUserPicker
        integrationId="jira"
        integrationLabel="Jira"
        value="archived-user"
        onChange={vi.fn()}
        fetcher={fetcher}
      />,
    );

    await waitFor(() => {
      expect(fetcher).toHaveBeenCalledWith("jira", false);
    });

    expect(container.querySelector("input[type='text']")).toBeNull();
    const trigger = screen.getByRole("combobox", { name: "Jira User" });
    expect(trigger).toHaveTextContent("archived-user (saved — not in current directory)");
    expect(trigger).not.toBeDisabled();
    expect(screen.getByText("401 Unauthorized")).toBeInTheDocument();
  });
});
