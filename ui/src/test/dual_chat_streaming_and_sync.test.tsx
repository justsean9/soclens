import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup, act, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";
import { getToastSnapshot, isToastStoreLocked, pushToast } from "../components/redesign/toastStore";
import { maskOptimisticPrompt } from "../hooks/useChatMessaging";
import { createMinimalBootstrap, createMockTauriController } from "./helpers/mockTauri";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const tauriCtrl = createMockTauriController();

interface MockChannelInstance<T = unknown> {
  send: (evt: T) => void;
}

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => tauriCtrl.invoke(cmd, args),
  Channel: class <T> {
    readonly handler: (evt: T) => void;
    constructor(handler: (evt: T) => void) {
      this.handler = handler;
    }
    send(evt: T) {
      this.handler(evt);
    }
  },
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (evt: string, handler: (e: { event: string; payload: unknown }) => void) =>
    tauriCtrl.listen(evt, handler),
}));

describe("Dual-Chat streaming/sync parity & App bootstrap failure recovery", () => {
  beforeEach(() => {
    tauriCtrl.clearListeners();
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it("recovers cleanly when get_bootstrap_state initially rejects and user clicks Retry", async () => {
    let calls = 0;
    const boot = createMinimalBootstrap();
    tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") {
        calls += 1;
        if (calls === 1) {
          throw new Error("IPC bootstrap transport timeout");
        }
        return boot;
      }
      if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
      if (cmd === "list_available_tools") return [];
      if (cmd === "list_chat_skills") return [];
      if (cmd === "list_chat_groups") return [];
      if (cmd === "list_known_analysts") return ["alice.analyst"];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") return [];
      if (cmd === "list_knowledge") return [];
      return null;
    });

    render(<App />);
    await screen.findByText(/IPC bootstrap transport timeout/i);

    const retryBtn = screen.getByRole("button", { name: /retry/i });
    fireEvent.click(retryBtn);

    await screen.findAllByText(/general-hunt/i);
    expect(calls).toBe(2);
  });

  it("handles workspace:sync_event live streaming updates across channel and queue scopes", async () => {
    const boot = createMinimalBootstrap();
    const channelLiveStates: unknown[] = [];
    const queueLiveStates: unknown[] = [];

    tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
      const args = rawArgs as Record<string, unknown> | undefined;
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") return boot;
      if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
      if (cmd === "list_available_tools") return [];
      if (cmd === "list_chat_skills") return [];
      if (cmd === "list_chat_groups") return [];
      if (cmd === "list_known_analysts") return ["alice.analyst"];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "list_knowledge") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") {
        if (args?.scopeType === "channel") return channelLiveStates;
        if (args?.scopeType === "queue") return queueLiveStates;
        return [];
      }
      if (cmd === "get_alert_threads") {
        return [
          {
            id: "th_demo_1",
            alert_id: "alert_demo_1",
            title: "Triage Thread",
            created_by: "alice.analyst",
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
        ];
      }
      return null;
    });

    render(<App />);
    await screen.findAllByText(/general-hunt/i);

    // Emit live stream event for channel scope
    channelLiveStates.push({
      scope_type: "channel",
      scope_id: "ch_general_hunt",
      sub_id: "default",
      kind: "stream",
      status: "streaming",
      analyst: "alice.analyst",
      question: "Investigate",
      thinking: ["Checking Splunk"],
      content: "Streaming channel verdict...",
      tool_events: [],
      run_id: "run_ch_1",
      updated_at: "2026-01-01T00:00:01Z",
    });

    await act(async () => {
      tauriCtrl.emit("workspace:sync_event", {
        event_type: "live_chat_updated",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
      });
    });

    await waitFor(() => {
      expect(tauriCtrl.invoke).toHaveBeenCalledWith(
        "get_live_chat_states",
        expect.objectContaining({ scopeType: "channel", scopeId: "ch_general_hunt" }),
      );
    });

    // Switch to Queue view and verify queue scope sync_event parity
    const queueTab = screen.getByTestId("nav-tab-queue-chat");
    fireEvent.click(queueTab);
    const rows = await screen.findAllByText(/Encoded PowerShell Staging/i);
    fireEvent.click(rows[0]);

    queueLiveStates.push({
      scope_type: "queue",
      scope_id: "alert_demo_1",
      sub_id: "th_demo_1",
      kind: "stream",
      status: "streaming",
      analyst: "alice.analyst",
      question: "Triage",
      thinking: ["Correlating alert"],
      content: "Streaming queue verdict...",
      tool_events: [],
      run_id: "run_q_1",
      updated_at: "2026-01-01T00:00:02Z",
    });

    await act(async () => {
      tauriCtrl.emit("workspace:sync_event", {
        event_type: "live_chat_updated",
        scope_type: "queue",
        scope_id: "alert_demo_1",
        sub_id: "th_demo_1",
      });
    });

    await waitFor(() => {
      expect(tauriCtrl.invoke).toHaveBeenCalledWith(
        "get_live_chat_states",
        expect.objectContaining({ scopeType: "queue", scopeId: "alert_demo_1" }),
      );
    });
  });

  it("displays all multi-turn user and assistant chats in Hunt and Queue AI Chat even without workspace:sync_event", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};

    try {
      const boot = createMinimalBootstrap();
      const storedByScope = new Map<string, Array<Record<string, unknown>>>();
      let msgCounter = 0;

      tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
        const args = rawArgs as Record<string, unknown> | undefined;
        if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "list_available_tools") return [];
        if (cmd === "list_chat_skills") return [];
        if (cmd === "list_chat_groups") return [];
        if (cmd === "list_known_analysts") return ["alice.analyst"];
        if (cmd === "list_alert_providers") return [];
        if (cmd === "list_knowledge") return [];
        if (cmd === "list_active_runs") return [];
        if (cmd === "get_live_chat_states") return [];
        if (cmd === "get_chat_messages") {
          const key = `${String(args?.scopeType)}:${String(args?.scopeId)}:${String(args?.subId)}`;
          return [...(storedByScope.get(key) ?? [])];
        }
        if (cmd === "get_alert_threads") {
          return [
            {
              id: "th_demo_1",
              alert_id: "alert_demo_1",
              title: "Primary Triage",
              created_by: "alice.analyst",
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
            },
          ];
        }
        if (cmd === "send_chat_message") {
          const scopeType = String(args?.scopeType ?? "channel");
          const scopeId = String(args?.scopeId ?? "");
          const subId = String(args?.subId ?? "default");
          const prompt = String(args?.prompt ?? "");
          const key = `${scopeType}:${scopeId}:${subId}`;
          const list = storedByScope.get(key) ?? [];
          const userMsg = {
            id: `msg_user_${++msgCounter}`,
            scope_type: scopeType,
            scope_id: scopeId,
            sub_id: subId,
            role: "user",
            author: "alice.analyst",
            content: prompt,
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            sigma_card: null,
            learning_proposal: null,
            created_at: new Date(Date.now() + msgCounter * 10).toISOString(),
          };
          const assistantMsg = {
            id: `msg_asst_${++msgCounter}`,
            scope_type: scopeType,
            scope_id: scopeId,
            sub_id: subId,
            role: "assistant",
            author: "SOCLens AI",
            content: `Reply to: ${prompt}`,
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            sigma_card: null,
            learning_proposal: null,
            created_at: new Date(Date.now() + msgCounter * 10).toISOString(),
          };
          list.push(userMsg, assistantMsg);
          storedByScope.set(key, list);

          // Simulate Tauri Channel streaming + Done(assistantMsg) WITHOUT workspace:sync_event!
          const onEvent = args?.onEvent as MockChannelInstance | undefined;
          onEvent?.send({ type: "token", data: assistantMsg.content });
          onEvent?.send({ type: "done", data: assistantMsg });
          return assistantMsg;
        }
        return null;
      });

      const user = userEvent.setup();
      render(<App />);
      await screen.findAllByText(/general-hunt/i);

      // Navigate to Free Chat (AI Threat Hunt)
      await user.click(screen.getByTestId("nav-tab-free-chat"));
      const composer = await screen.findByLabelText(/Message composer/i);

      // Send Turn 1
      fireEvent.change(composer, { target: { value: "First user chat prompt" } });
      fireEvent.keyDown(composer, { key: "Enter" });

      await screen.findByText(/^Reply to: First user chat prompt$/i);
      expect(screen.getByText(/^First user chat prompt$/i)).toBeInTheDocument();

      // Send Turn 2 (where SQLite users previously saw NO more of their own messages!)
      const composerAfterTurn1 = screen.getByLabelText(/Message composer/i);
      fireEvent.change(composerAfterTurn1, { target: { value: "Second user chat follow-up" } });
      fireEvent.keyDown(composerAfterTurn1, { key: "Enter" });

      await screen.findByText(/^Reply to: Second user chat follow-up$/i);
      expect(screen.getByText(/^First user chat prompt$/i)).toBeInTheDocument();
      expect(screen.getByText(/^Second user chat follow-up$/i)).toBeInTheDocument();

      // Switch to Queue AI Chat tab and send 2 turns there as well
      await user.click(screen.getByTestId("nav-tab-queue-chat"));
      const alertRows = await screen.findAllByText(/Encoded PowerShell Staging/i);
      await user.click(alertRows[0]);
      const aiChatTab = await screen.findByTestId("inspector-tab-chat");
      await user.click(aiChatTab);

      const queueComposer = await screen.findByPlaceholderText(/Ask about focused queue finding/i);
      fireEvent.change(queueComposer, { target: { value: "Queue turn one question" } });
      fireEvent.keyDown(queueComposer, { key: "Enter" });
      await screen.findByText(/^Reply to: Queue turn one question$/i);
      expect(screen.getByText(/^Queue turn one question$/i)).toBeInTheDocument();

      fireEvent.change(queueComposer, { target: { value: "Queue turn two question" } });
      fireEvent.keyDown(queueComposer, { key: "Enter" });
      await screen.findByText(/^Reply to: Queue turn two question$/i);
      expect(screen.getByText(/^Queue turn one question$/i)).toBeInTheDocument();
      expect(screen.getByText(/^Queue turn two question$/i)).toBeInTheDocument();
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("prevents duplicate user bubbles on sync_event, masks optimistic secrets, evicts on getChatMessages failure, and blocks cross-scope bleed", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};

    try {
      const boot = createMinimalBootstrap();
      boot.channels.push({
        ...boot.channels[0],
        id: "ch_second_hunt",
        slug: "second-hunt",
        name: "second-hunt",
      });
      boot.queue_items.push({
        ...boot.queue_items[0],
        id: "alert_demo_2",
        external_id: "ES-202",
        title: "Second Tenant Alert",
        tenant_id: "tenant-bravo",
      });

      const storedByScope = new Map<string, Array<Record<string, unknown>>>();
      let resolveChannelASend: (() => void) | null = null;
      let failGetMessagesForSecond = false;
      let emptyGetMessagesForSecond = false;
      const rawCanary = `sk-${"live1234567890abcdef1234567890"}`;

      tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
        const args = rawArgs as Record<string, unknown> | undefined;
        if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "list_available_tools") return [];
        if (cmd === "list_chat_skills") return [];
        if (cmd === "list_chat_groups") return [];
        if (cmd === "list_known_analysts") return ["alice.analyst"];
        if (cmd === "list_alert_providers") return [];
        if (cmd === "list_knowledge") return [];
        if (cmd === "list_active_runs") return [];
        if (cmd === "get_live_chat_states") return [];
        if (cmd === "get_chat_messages") {
          const scopeId = String(args?.scopeId ?? "");
          if (scopeId === "ch_second_hunt" && failGetMessagesForSecond) {
            throw new Error("Storage read error");
          }
          if (scopeId === "ch_second_hunt" && emptyGetMessagesForSecond) {
            return [];
          }
          const key = `${String(args?.scopeType)}:${scopeId}:${String(args?.subId)}`;
          return [...(storedByScope.get(key) ?? [])];
        }
        if (cmd === "get_alert_threads") {
          const aid = String(args?.alertId ?? "");
          return [
            {
              id: `th_${aid}_primary`,
              alert_id: aid,
              title: "Primary Triage",
              created_by: "alice.analyst",
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
            },
          ];
        }
        if (cmd === "send_chat_message") {
          const scopeType = String(args?.scopeType ?? "channel");
          const scopeId = String(args?.scopeId ?? "");
          const subId = String(args?.subId ?? "default");
          const prompt = String(args?.prompt ?? "");
          const key = `${scopeType}:${scopeId}:${subId}`;
          const redacted = prompt.replace(/sk-[A-Za-z0-9]{20,}/g, "[REDACTED_API_KEY]");
          const userMsg = {
            id: `msg_u_${scopeId}`,
            scope_type: scopeType,
            scope_id: scopeId,
            sub_id: subId,
            role: "user",
            author: "alice.analyst",
            content: redacted,
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            sigma_card: null,
            learning_proposal: null,
            created_at: new Date().toISOString(),
          };
          const list = storedByScope.get(key) ?? [];
          list.push(userMsg);
          storedByScope.set(key, list);

          if (scopeId === "ch_general_hunt") {
            await new Promise<void>((res) => {
              resolveChannelASend = res;
            });
          }

          const asstMsg = {
            id: `msg_a_${scopeId}`,
            scope_type: scopeType,
            scope_id: scopeId,
            sub_id: subId,
            role: "assistant",
            author: "SOCLens AI",
            content: `Ack ${scopeId}`,
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            sigma_card: null,
            learning_proposal: null,
            created_at: new Date().toISOString(),
          };
          list.push(asstMsg);
          const onEvent = args?.onEvent as MockChannelInstance | undefined;
          onEvent?.send({ type: "done", data: asstMsg });
          return asstMsg;
        }
        return null;
      });

      const user = userEvent.setup();
      render(<App />);
      await screen.findAllByText(/general-hunt/i);
      await user.click(screen.getByTestId("nav-tab-free-chat"));

      const composer = await screen.findByLabelText(/Message composer/i);
      fireEvent.change(composer, { target: { value: `Check token ${rawCanary}` } });
      fireEvent.keyDown(composer, { key: "Enter" });

      // 1. Raw canary secret must NEVER appear unmasked in optimistic UI state
      await waitFor(() => {
        expect(tauriCtrl.invoke).toHaveBeenCalledWith(
          "send_chat_message",
          expect.objectContaining({ scopeId: "ch_general_hunt" }),
        );
      });
      expect(document.body.textContent ?? "").not.toContain(rawCanary);

      // 2. Mid-flight workspace:sync_event (chat_message_created) must replace optimistic bubble, NOT duplicate it
      await act(async () => {
        tauriCtrl.emit("workspace:sync_event", {
          event_type: "chat_message_created",
          scope_type: "channel",
          scope_id: "ch_general_hunt",
          sub_id: "default",
        });
      });
      const userMatches = await screen.findAllByText(/Check token/i);
      expect(userMatches).toHaveLength(1);

      // 3. Switching to ch_second_hunt while ch_general_hunt is still in-flight must NOT bleed ch_general_hunt messages
      const secondChanBtn = screen.getAllByText(/second-hunt/i)[0];
      await user.click(secondChanBtn);
      await waitFor(() => {
        expect(screen.queryByText(/Check token/i)).toBeNull();
      });

      // 4. If getChatMessages fails OR returns empty [] after send on ch_second_hunt, optimistic user bubble is evicted
      failGetMessagesForSecond = true;
      const composer2 = await screen.findByLabelText(/Message composer/i);
      fireEvent.change(composer2, { target: { value: "Transient second prompt" } });
      fireEvent.keyDown(composer2, { key: "Enter" });
      await screen.findByText(/^Ack ch_second_hunt$/i);
      await waitFor(() => {
        expect(screen.queryByText(/Transient second prompt/i)).toBeNull();
      });

      failGetMessagesForSecond = false;
      emptyGetMessagesForSecond = true;
      fireEvent.change(composer2, { target: { value: "Empty persisted prompt" } });
      fireEvent.keyDown(composer2, { key: "Enter" });
      await waitFor(() => {
        expect(screen.queryByText(/Empty persisted prompt/i)).toBeNull();
      });

      // Finish Channel A send cleanly while viewing ch_second_hunt (still no bleed!)
      await act(async () => {
        resolveChannelASend?.();
      });
      expect(screen.queryByText(/Ack ch_general_hunt/i)).toBeNull();

      // 5. Queue alert-to-alert switch clears previous alert messages and targets new alert's thread
      await user.click(screen.getByTestId("nav-tab-queue-chat"));
      await user.click((await screen.findAllByText(/Encoded PowerShell Staging/i))[0]);
      await user.click(await screen.findByTestId("inspector-tab-chat"));
      const qComp1 = await screen.findByPlaceholderText(/Ask about focused queue finding/i);
      fireEvent.change(qComp1, { target: { value: "Tenant alpha secret note" } });
      fireEvent.keyDown(qComp1, { key: "Enter" });
      await screen.findByText(/^Ack alert_demo_1$/i);

      // Directly switch to alert_demo_2 (tenant-bravo) without closing the inspector sheet
      await user.click((await screen.findAllByText(/Second Tenant Alert/i))[0]);
      await waitFor(() => {
        expect(screen.queryByText(/Tenant alpha secret note/i)).toBeNull();
        expect(screen.queryByText(/Ack alert_demo_1/i)).toBeNull();
      });
      const qComp2 = await screen.findByPlaceholderText(/Ask about focused queue finding/i);
      fireEvent.change(qComp2, { target: { value: "Tenant bravo triage question" } });
      fireEvent.keyDown(qComp2, { key: "Enter" });
      await screen.findByText(/^Ack alert_demo_2$/i);
      expect(tauriCtrl.invoke).toHaveBeenCalledWith(
        "send_chat_message",
        expect.objectContaining({
          scopeType: "queue",
          scopeId: "alert_demo_2",
          subId: "th_alert_demo_2_primary",
        }),
      );
      expect(tauriCtrl.invoke).not.toHaveBeenCalledWith(
        "get_chat_messages",
        expect.objectContaining({
          scopeType: "queue",
          scopeId: "alert_demo_2",
          subId: "th_alert_demo_1_primary",
        }),
      );
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("masks quoted passwords (with spaces), URI userinfo, Vault hvs/hvb tokens, ASIA keys, Splunk/RF headers, webhooks, and query tokens", () => {
    const quotedPw = "SuperSecretQuoted99!";
    const spacedPw = "my spaced passphrase 987!";
    const uriPw = "UriHunterPass88!";
    const vaultTok = `hvs.${"CAESIJ1234567890abcdefXYZ"}`;
    const vaultBatch = `hvb.${"BatchToken9876543210abcdef"}`;
    const asiaKey = `ASIA${"1234567890ABCDEF"}`;
    const headerKey = "xApiHeaderSecretValue12345";
    const splunkTok = "SplunkAuthSecretToken987654";
    const rfTok = "RfHeaderTokenValue123456789";
    const querySig = "SasSignatureSecret123456789";
    const refreshTok = "RefreshQueryTokenValue987654";
    const basicCred = "BasicBase64EncodedSecret9876";
    const awsSecret = "AwsSecretAccessKeyCanary987654";
    const geminiAq = `AQ.${"GeminiSessionTokenCanary123456"}`;
    const jsonApiKey = "JsonQuotedApiKeyCanary987654";
    const tokenOnlyUri = "TokenOnlyUriSecret987654";
    const schemelessPw = "SchemelessProxyPass987654!";
    const privKeyVal = "InlinePrivateKeySecret987654";
    const secretKeyVal = "InlineSecretKeyCanary987654";
    const accessKeyVal = "InlineAccessKeyCanary987654";
    const kvRefreshVal = "KvRefreshTokenSecret987654";
    const kvBearerVal = "KvBearerTokenSecret987654";
    const kvVaultVal = "KvVaultTokenSecret987654";
    const noHyphenHdrVal = ["NoHyphenHeader", "Canary987654"].join("");
    const httpHookSecret = "HttpPlainHookSecret987654";
    const workflowSecret = "WorkflowGovHookSecret987654";
    const slackHook = [
      "https://hooks.",
      "slack",
      ".com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    ].join("");
    const httpSlackHook = [
      "http://hooks.",
      "slack",
      `.com/services/T00000000/B00000000/${httpHookSecret}`,
    ].join("");
    const slackGovWorkflow = [
      "https://hooks.",
      "slack-gov",
      `.com/workflows/T00000000/A00000000/${workflowSecret}`,
    ].join("");
    const sample = [
      `password="${quotedPw}"`,
      `passwd="${spacedPw}"`,
      `api_key='${quotedPw}'`,
      `{"api_key": "${jsonApiKey}"}`,
      `private_key="${privKeyVal}"`,
      `secret_key=${secretKeyVal}`,
      `access_key="${accessKeyVal}"`,
      `refresh_token="${kvRefreshVal}"`,
      `bearer_token=${kvBearerVal}`,
      `vault_token="${kvVaultVal}"`,
      `x-apikey: ${noHyphenHdrVal}`,
      `proxyuser:${schemelessPw}@proxy.example.test:8443/p`,
      `https://${tokenOnlyUri}@api.example.test/v1`,
      `https://analyst:${uriPw}@api.example.test/v1/events?sig=${querySig}&refresh_token=${refreshTok}`,
      `vault=${vaultTok}`,
      `batch=${vaultBatch}`,
      `aws=${asiaKey}`,
      `aws_secret_access_key=${awsSecret}`,
      `gem=${geminiAq}`,
      `x-api-key: ${headerKey}`,
      `Authorization: Splunk ${splunkTok}`,
      `Authorization: Basic ${basicCred}`,
      `x-rftoken: ${rfTok}`,
      slackHook,
      httpSlackHook,
      slackGovWorkflow,
    ].join(" ");
    const masked = maskOptimisticPrompt(sample);
    for (const secret of [
      quotedPw,
      spacedPw,
      uriPw,
      jsonApiKey,
      tokenOnlyUri,
      schemelessPw,
      privKeyVal,
      secretKeyVal,
      accessKeyVal,
      kvRefreshVal,
      kvBearerVal,
      kvVaultVal,
      noHyphenHdrVal,
      httpHookSecret,
      workflowSecret,
      vaultTok,
      vaultBatch,
      asiaKey,
      awsSecret,
      geminiAq,
      headerKey,
      splunkTok,
      basicCred,
      rfTok,
      querySig,
      refreshTok,
      "XXXXXXXXXXXXXXXXXXXXXXXX",
    ]) {
      expect(masked).not.toContain(secret);
    }

    // v4.2.0 parity edge cases: Salesforce session, short/malformed/protocol-relative/empty-user/percent-encoded URIs,
    // 10-char Slack token, 8-char JWT segments, '!' in auth token, security_token/auth-key, and Unicode evasion.
    const sfTok = ["00D", "000000000123", "!", "AQcAQAbCdEfGhIjKl"].join("");
    const slackShort = ["xox", "b-", "1234567890"].join("");
    const jwtShort = ["eyJ", "hbGciOiJ", ".", "eyJzdWIi", ".", "c2lnbmF0"].join("");
    const bangTok = ["tok", "en!", "abcDEF123456"].join("");
    const secTokVal = "sfSecTokValue999";
    const authKeyVal = "hdrAuthKeyVal999";
    const edgeSample = [
      sfTok,
      "https:/u:ab@api.example.test/x",
      "https:///tokSecret@api.example.test/x",
      "https://u:p@ttern99@api.example.test/x",
      "//u:cd@api.example.test/y",
      ":ef@proxy.example.test:8080",
      "https%3A%2F%2Fu%3Apw99%40api.example.test%3Fpassword%3Dxy%26other%3D1",
      "https%3A%2F%2Fu%3Apw%40inner%40api.example.test%2Fx",
      "url=https://u:pwPref@api.example.test/v1",
      `"url":"https://u:pwJson@api.example.test/v1"`,
      "https://safe.example.test/?next=https://u:pwNest@evil.example.test/x",
      "https://safe.example.test/?next=https%3A%2F%2Fu%3ApwPctNest%40evil.example.test%2Fx",
      "https://a.example.test/?next=https://b.example.test/?password=pw12&token=tok9",
      "https://a.example.test/?foo=1;password=pwSemi",
      "https%3A%2F%2Fa.example.test%2F%3Fnext%3Dhttps%3A%2F%2Fb.example.test%2F%3Fpassword%3DPctSuper123",
      "creds=api_key=nestedKv123",
      "user:password=nestedColon123",
      `password="my\uFF02FwQuote123"`,
      ["https://u:p@hooks.", "slack", ".com/services/T00000000/B00000000/HookTokWithUser123"].join(""),
      ["-----BEGIN ", "PRIVATE KEY----- unclosed -----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA999888\n-----END ", "RSA PRIVATE KEY-----"].join(""),
      slackShort,
      jwtShort,
      `Authorization: Bearer ${bangTok}`,
      `{"security_token": "${secTokVal}"}`,
      `auth-key: ${authKeyVal}`,
      ["sk", "\u200B", "-proj-abcdefghijklmno123"].join(""),
      `https://u\uFF1AfullwPw123\uFF20api.example.test/z`,
    ].join(" ");
    const maskedEdge = maskOptimisticPrompt(edgeSample);
    for (const secret of [
      sfTok,
      "u:ab@",
      "tokSecret",
      "ttern99",
      "u:cd@",
      ":ef@",
      "pw99",
      "pw%40inner",
      "pwPref",
      "pwJson",
      "pwNest",
      "pwPctNest",
      "pw12",
      "tok9",
      "pwSemi",
      "PctSuper123",
      "nestedKv123",
      "nestedColon123",
      "FwQuote123",
      "HookTokWithUser123",
      "MIIEowIBAAKCAQEA999888",
      "password%3Dxy",
      slackShort,
      jwtShort,
      bangTok,
      secTokVal,
      authKeyVal,
      "abcdefghijklmno123",
      "fullwPw123",
    ]) {
      expect(maskedEdge).not.toContain(secret);
    }
    expect(maskedEdge).toContain("%26other%3D1");

    // Invalid PEM label must never silently truncate surrounding text.
    const invalidPem = ["prefix -----BEGIN ", "bad PRIVATE KEY----- suffix"].join("");
    expect(maskOptimisticPrompt(invalidPem)).toBe(invalidPem);

    // Final UI delta security regressions: URI userinfo soft-delimiters (without eating trailing emails),
    // invisible-char split tokens, nested/bogus BEGIN inside PEM, %XX-preceded schemes, nested webhooks,
    // mixed raw/pct encodings, IPv6/single-label pct hosts, localhost+&, and escaped-quote JSON KVs.
    const splitSk = ["sk", "-proj-abcdef", "ghijklmnop", "\u200B", "SecretTail999"].join("");
    const splitGhp = ["ghp", "_12345678901234567890", "\u200B", "GhTail999"].join("");
    const splitJwt = ["eyJ", "hbGciOiJ", ".", "eyJzdWIi", ".", "c2lnbmF0", "\u200B", "SigTail999"].join("");
    const splitBearer = ["Authorization: Bearer abcdefghijkl", "\u200B", "BearerTail999"].join("");
    const pemBogusInner = [
      "-----BEGIN ", "RSA PRIVATE KEY-----\n",
      "-----BEGIN ", "bogus\nMIIEowIBAAKCAQEABogus777\n",
      "-----END ", "RSA PRIVATE KEY-----",
    ].join("");
    const pemCertInner = [
      "-----BEGIN ", "PRIVATE KEY-----\n",
      "PEM_CERT_BODY_SECRET_12345\n",
      "-----BEGIN ", "CERTIFICATE-----\n",
      "-----END ", "PRIVATE KEY-----",
    ].join("");
    const nestedWebhook = [
      "https://safe.example.test/?next=https://hooks.", "slack",
      ".com/services/T00000000/B00000000/HookNestLeak123",
    ].join("");
    const deltaSample = [
      "https://alice:my;SecretSemi123@api.example.test/v1",
      "https://alice:my&SecretAmp123@api.example.test/v1",
      "https://alice:my,SecretComma123@api.example.test/v1",
      "https://alice:my)SecretParen123@api.example.test/v1",
      "https://alice:my]SecretBrack123@api.example.test/v1",
      "https://alice:my}SecretBrace123@api.example.test/v1",
      "https://tok;SecretTokSemi123@api.example.test/x",
      "https://tok&SecretTokAmp123@api.example.test/x",
      "https%3A%2F%2Fu%3Amy,SecretPctComma123%40api.example.test%2Fx",
      "https%3A%2F%2Fu%3Amy)SecretPctParen123%40api.example.test%2Fx",
      "https://safe.example.test/?next%3Dhttps%3A%2F%2Fu%3ApwPctEq%40inner%40evil.example.test%2Fx",
      "https://safe.example.test/?next%3Dhttps://tokPctEq123@evil.example.test/x",
      "%22https://tokPctQuote123@evil.example.test%22",
      "https://u:pwMixed123%40api.example.test/x",
      "https%3A%2F%2Fu%3ApwMixed456@api.example.test%2Fx",
      "u%3ApwDblPct%40inner%40api.example.test",
      "https://safe.example.test/?next=u:pwLocalAmp123@localhost&a=1",
      "https%3A%2F%2Fu%3ApwIpv6Pct%40%5B%3A%3A1%5D%2Fx",
      "http%3A%2F%2Fu%3ApwRedisPct%40redis%3A6379",
      `{"msg": "password=\\"myEscSecret123\\""}`,
      `"{\\"api_key\\":\\"EscJsonSecret123\\"}"`,
      splitSk,
      splitGhp,
      splitJwt,
      splitBearer,
      pemBogusInner,
      pemCertInner,
      nestedWebhook,
      `password="my\uFF02FwQuoteCombo123"`,
      ["https://foo:", "barOuter123", "@1&next=https://u:", "pwNestedAfter123", "@evil.example.test/x"].join(""),
    ].join(" ");
    const maskedDelta = maskOptimisticPrompt(deltaSample);
    for (const secret of [
      "SecretSemi123",
      "SecretAmp123",
      "SecretComma123",
      "SecretParen123",
      "SecretBrack123",
      "SecretBrace123",
      "SecretTokSemi123",
      "SecretTokAmp123",
      "SecretPctComma123",
      "SecretPctParen123",
      "pwPctEq",
      "tokPctEq123",
      "tokPctQuote123",
      "pwMixed123",
      "pwMixed456",
      "pwDblPct",
      "pwLocalAmp123",
      "pwIpv6Pct",
      "pwRedisPct",
      "myEscSecret123",
      "EscJsonSecret123",
      "SecretTail999",
      "GhTail999",
      "SigTail999",
      "BearerTail999",
      "MIIEowIBAAKCAQEABogus777",
      "PEM_CERT_BODY_SECRET_12345",
      "HookNestLeak123",
      "FwQuoteCombo123",
      "barOuter123",
      "pwNestedAfter123",
    ]) {
      expect(maskedDelta).not.toContain(secret);
    }
    // Benign emails after complete hosts must be preserved.
    expect(
      maskOptimisticPrompt("https://safe.example.test/?next=https://evil.example.test&contact=ops@example.com"),
    ).toContain("ops@example.com");
    expect(maskOptimisticPrompt("(https://evil.example.test),ops@example.com")).toContain("ops@example.com");

    // Dotted/IP/localhost bare tokens before soft delimiters, schemeless soft-delim passwords,
    // underscore-prefixed hosts, and safe numeric timestamp query param preservation.
    const paritySample = [
      ["https://tok.example;", "SecretDotSemi123", "@evil.example/login"].join(""),
      `{"url":"${["https://tok.example;", "SecretJsonDotSemi123", "@evil.example"].join("")}"}`,
      ["https://tok.example,", "SecretDotComma123", "@evil.example/login"].join(""),
      ["https://tok.example&", "SecretDotAmp123", "@evil.example/login"].join(""),
      ["https://tok.example)", "SecretDotParen123", "@evil.example/login"].join(""),
      ["https://tok.example]", "SecretDotBrack123", "@evil.example/login"].join(""),
      ["https://tok.example}", "SecretDotBrace123", "@evil.example/login"].join(""),
      ["https://localhost;", "SecretLocalSemi123", "@evil.example/login"].join(""),
      ["https://192.0.2.1;", "SecretIpSemi123", "@evil.example/login"].join(""),
      ["//tok.example;", "SecretProtoRelDot999", "@evil.example/login"].join(""),
      ["https:/tok.example;", "SecretSingleSlashDot999", "@evil.example/login"].join(""),
      ["https%3A%2F%2Fa.example%3B", "SecretPctDotSemi123", "%40evil.example%2Flogin"].join(""),
      ["https://ok.example/?next=https://a.example&", "a=1", "@evil.example/login"].join(""),
      ["(https://tok.example)", "SecretParenPath999", "@evil.example/login)"].join(""),
      ["alice:", "Pass;SecretSchemelessSemi123", "@example.com"].join(""),
      ["alice:", "Pass,SecretSchemelessComma123", "@example.com"].join(""),
      ["alice:", "Pass)SecretSchemelessParen123", "@example.com"].join(""),
      ["alice:", "Pass]SecretSchemelessBrack123", "@example.com"].join(""),
      ["alice:", "Pass}SecretSchemelessBrace123", "@example.com"].join(""),
      ["alice:", "Pass=SecretSchemelessEq123", "@example.com"].join(""),
      ["alice:", "Pass&SecretSchemelessAmp123", "@example.com"].join(""),
      ["https://ok.example/?u=alice:", "Pass;SecretQuerySemi999", "@evil.example&contact=ops@example.com"].join(""),
      ["https://", "tokUnderscoreHost999", "@_svc.example"].join(""),
    ].join(" ");
    const maskedParity = maskOptimisticPrompt(paritySample);
    for (const secret of [
      "SecretDotSemi123",
      "SecretJsonDotSemi123",
      "SecretDotComma123",
      "SecretDotAmp123",
      "SecretDotParen123",
      "SecretDotBrack123",
      "SecretDotBrace123",
      "SecretLocalSemi123",
      "SecretIpSemi123",
      "SecretProtoRelDot999",
      "SecretSingleSlashDot999",
      "SecretPctDotSemi123",
      "a.example&a=1",
      "SecretParenPath999",
      "SecretSchemelessSemi123",
      "SecretSchemelessComma123",
      "SecretSchemelessParen123",
      "SecretSchemelessBrack123",
      "SecretSchemelessBrace123",
      "SecretSchemelessEq123",
      "SecretSchemelessAmp123",
      "SecretQuerySemi999",
      "tokUnderscoreHost999",
    ]) {
      expect(maskedParity).not.toContain(secret);
    }
    expect(maskedParity).toContain("contact=ops@example.com");
    expect(maskOptimisticPrompt("https://ok.example/?time=12:30&contact=ops@example.com")).toBe(
      "https://ok.example/?time=12:30&contact=ops@example.com",
    );
    expect(maskOptimisticPrompt("https://ok.example/?time=12:30&a=1&contact=ops@example.com")).toBe(
      "https://ok.example/?time=12:30&a=1&contact=ops@example.com",
    );
    expect(maskOptimisticPrompt("(https://evil.example.test) ops@example.com")).toBe(
      "(https://evil.example.test) ops@example.com",
    );
    expect(maskOptimisticPrompt("https://u:pw@evil.example,ops@example.com")).toBe(
      "https://u:[REDACTED]@evil.example,ops@example.com",
    );
    expect(
      maskOptimisticPrompt("https://safe.example.test/?next=https://evil.example.test&a=1&contact=ops@example.com"),
    ).toBe("https://safe.example.test/?next=https://evil.example.test&a=1&contact=ops@example.com");

    // F-1/F-2/F-3 fail-closed boundary regressions: unseparated closing brackets, soft-delimited
    // `@host/path`, `?time=12:30` followed by `&u=alice:Pass@...`, multi-`&` chains, and non-query `&`.
    const boundarySample = [
      ["(https://tok.example)", "SecretGlueParen99", "@evil.example)"].join(""),
      ["[https://tok.example]", "SecretGlueBrack99", "@evil.example]"].join(""),
      ["{https://tok.example}", "SecretGlueBrace99", "@evil.example}"].join(""),
      ["%28https%3A%2F%2Ftok.example%29", "SecretGluePctParen99", "%40evil.example%29"].join(""),
      ["(https://tok.example)", "SecretParenSemi99", ";foo@evil.example/login"].join(""),
      ["(https://tok.example)", "SecretParenComma99", ",foo@evil.example/login"].join(""),
      ["(https://tok.example)", "SecretParenAmp99", "&foo@evil.example/login"].join(""),
      ["(https://tok.example)", "SecretParenClose99", ")foo@evil.example/login"].join(""),
      ["(https://tok.example)&a=1", "SecretParenEq99", "@evil.example/login"].join(""),
      ["(https://tok.example)", "SecretParenPctAt99", "%40evil.example/login)"].join(""),
      ["(https://tok.example)", "SecretParenPctSlash99", "%40evil.example%2Flogin)"].join(""),
      ["https://alice:", "PassOuter99", "@evil.example;", "SecretAfterSemi99", ",foo@attacker.example/login"].join(""),
      ["https://alice:", "PassOuterSemi2", "@evil.example;", "SecretSemiNoPath99", "@attacker.example"].join(""),
      ["https://tok.example&a=1&b=2", "SecretNonQueryChain99", "@evil.example/login"].join(""),
      ["https://ok.example/?next=https://a.example&a=1&b=2", "SecretQueryChain99", "@evil.example/login"].join(""),
      ["https://ok.example/?next=https://a.example&a=1", "SecretChainPctAt99", "%40evil.example/login"].join(""),
      ["https://ok.example/?next=https://a.example&a=1", "SecretChainPctSlash99", "@evil.example%2Flogin"].join(""),
      ["https://tok.example&a=1", "SecretNonQueryPctSlash99", "@evil.example%2Flogin"].join(""),
      ["https://ok.example/?time=12:30&u=alice:", "TsPassBasic99", "@evil.example"].join(""),
      ["https://ok.example/?time=12:30&u=alice:", "TsPassSemi99", ";x@evil.example"].join(""),
      ["https://ok.example/?time=12:30&u=:", "TsPassEmptyUser99", "@evil.example"].join(""),
      ["https://ok.example/?time=12:30&a=1&u=alice:", "TsPassMidParam99", "@evil.example"].join(""),
      ["https://ok.example/?time=12:30&u=alice:", "TsPassAmpTail99", "&a=1@evil.example"].join(""),
      ["https://ok.example/?time=12:30&u=alice:", "TsPassPctAt99", "%40evil.example"].join(""),
      ["https://ok.example/?time=12:30&contact=alice:", "TsPassContact99", "@example.com"].join(""),
      ["https://ok.example/?next=https://a.example&a=", "PctAtPath99", "%@evil.example/login"].join(""),
      ["https://ok.example/?next=https://a.example&a=", "PctAtBare99", "%@evil.example"].join(""),
      ["https%3A%2F%2Fok.example%2F%3Fnext%3Dhttps%3A%2F%2Fa.example%26a%3D", "DblPctPath99", "%%40evil.example%2Flogin"].join(""),
      ["https%3A%2F%2Fok.example%2F%3Fnext%3Dhttps://tok.example&a=", "DblPctMixed99", "%%40evil.example"].join(""),
      ["https://ok.example/?q=100% https://tok.example&a=", "PctSpaceTok99", "@evil.example"].join(""),
      ["https://ok.example/?q=1%\"//tok.example&a=", "PctQuoteTok99", "@evil.example"].join(""),
      ["https://ok.example/?q=100%\nhttps://tok.example&a=", "PctNlTok99", "@evil.example"].join(""),
      ["(https://tok.example),)", "CommaParenTok99", "@evil.example"].join(""),
    ].join(" ");
    const maskedBoundary = maskOptimisticPrompt(boundarySample);
    for (const secret of [
      "SecretGlueParen99",
      "SecretGlueBrack99",
      "SecretGlueBrace99",
      "SecretGluePctParen99",
      "SecretParenSemi99",
      "SecretParenComma99",
      "SecretParenAmp99",
      "SecretParenClose99",
      "SecretParenEq99",
      "SecretParenPctAt99",
      "SecretParenPctSlash99",
      "PassOuter99",
      "SecretAfterSemi99",
      "PassOuterSemi2",
      "SecretSemiNoPath99",
      "SecretNonQueryChain99",
      "SecretQueryChain99",
      "SecretChainPctAt99",
      "SecretChainPctSlash99",
      "SecretNonQueryPctSlash99",
      "TsPassBasic99",
      "TsPassSemi99",
      "TsPassEmptyUser99",
      "TsPassMidParam99",
      "TsPassAmpTail99",
      "TsPassPctAt99",
      "TsPassContact99",
      "PctAtPath99",
      "PctAtBare99",
      "DblPctPath99",
      "DblPctMixed99",
      "PctSpaceTok99",
      "PctQuoteTok99",
      "PctNlTok99",
      "CommaParenTok99",
    ]) {
      expect(maskedBoundary).not.toContain(secret);
    }

    // ReDoS regression: adversarial 40 KB+ inputs must stay strictly linear (< 500ms even under CI load;
    // prior quadratic regexes exceeded 7,000ms).
    const tStart = performance.now();
    maskOptimisticPrompt("\u200B" + "a_".repeat(20000) + ":x");
    maskOptimisticPrompt("https://" + "a.".repeat(20000) + "@x");
    maskOptimisticPrompt("https%3A%2F%2F" + "a.".repeat(10000) + "%40x");
    maskOptimisticPrompt(")".repeat(40000) + "a@b.c");
    maskOptimisticPrompt("x@" + ")".repeat(40000) + "x");
    const pemBegin = ["-----BEGIN ", "PRIVATE KEY----- "].join("");
    const pemEnd = ["-----END ", "X PRIVATE KEY-----"].join("");
    maskOptimisticPrompt(pemBegin.repeat(2000) + pemEnd);
    maskOptimisticPrompt(
      Array.from({ length: 1000 }, (_, i) => ["-----BEGIN ", `K${i} PRIVATE KEY----- `].join("")).join("") + pemEnd,
    );
    maskOptimisticPrompt("@".repeat(40000));
    maskOptimisticPrompt("%40a.b".repeat(10000));
    maskOptimisticPrompt("https://a.example.test/?" + "k=v&".repeat(10000) + "x=1");
    maskOptimisticPrompt("https://" + "a,".repeat(20000) + "@x");
    maskOptimisticPrompt("https://" + "a,b@".repeat(10000));
    maskOptimisticPrompt("a.b@".repeat(10000) + "c.d");
    maskOptimisticPrompt("https://a.example.test/?u=".repeat(2000));
    maskOptimisticPrompt(["https://a.logic.", "azure", ".com/x"].join("").repeat(1500));
    maskOptimisticPrompt(`password=\\"`.repeat(4000));
    maskOptimisticPrompt("https://ok.example/?" + "time=12:30&".repeat(4000) + "u=a:p@evil.example");
    maskOptimisticPrompt("https://ok.example/?" + "time=12:30&".repeat(4000) + "contact=ops@example.com");
    maskOptimisticPrompt("https://ok.example/?" + "time=12%3A30&".repeat(4000) + "u=a:p@evil.example");
    expect(performance.now() - tStart).toBeLessThan(500);
  });

  it("scrubs active optimistic and streaming chat state immediately when auth:state_changed locks mid-stream", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};

    try {
      const boot = createMinimalBootstrap();
      let locked = false;
      let capturedStream: MockChannelInstance | undefined;
      let finishSend: (() => void) | null = null;
      let releaseLockedAuthStatus: (() => void) | null = null;

      tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
        const args = rawArgs as Record<string, unknown> | undefined;
        if (cmd === "get_auth_status") {
          if (locked) {
            await new Promise<void>((res) => {
              releaseLockedAuthStatus = res;
            });
            return { ...makeUnlockedAuthStatus(), phase: "locked" };
          }
          return makeUnlockedAuthStatus();
        }
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "get_chat_messages" || cmd === "get_live_chat_states") return [];
        if (cmd === "send_chat_message") {
          capturedStream = args?.onEvent as MockChannelInstance | undefined;
          capturedStream?.send({ type: "token", data: "SensitiveMidStreamChunk" });
          await new Promise<void>((res) => {
            finishSend = res;
          });
          capturedStream?.send({ type: "token", data: "LatePostLockLeakChunk" });
          return null;
        }
        if (
          cmd === "list_available_tools" ||
          cmd === "list_chat_skills" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs"
        ) {
          return [];
        }
        return null;
      });

      const user = userEvent.setup();
      render(<App />);
      await screen.findAllByText(/general-hunt/i);
      await user.click(screen.getByTestId("nav-tab-free-chat"));

      const composer = await screen.findByLabelText(/Message composer/i);
      fireEvent.change(composer, { target: { value: "ConfidentialUnlockedPrompt" } });
      fireEvent.keyDown(composer, { key: "Enter" });
      await screen.findByText(/ConfidentialUnlockedPrompt/i);

      // Lock workspace mid-stream via auth:state_changed carrying phase: "locked"
      // while get_auth_status IPC is still pending: UI MUST scrub immediately without waiting for get_auth_status!
      locked = true;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "locked" });
      });
      expect(document.body.textContent ?? "").not.toContain("ConfidentialUnlockedPrompt");
      expect(document.body.textContent ?? "").not.toContain("SensitiveMidStreamChunk");

      await act(async () => {
        releaseLockedAuthStatus?.();
      });

      // Late stream completion after lock must be dropped by messagingEpochRef check
      await act(async () => {
        finishSend?.();
      });
      expect(document.body.textContent ?? "").not.toContain("LatePostLockLeakChunk");
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("masks /swarm kickoff secrets and scrubs swarmKickoffContext & statusBanner on lock", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};
    const canary = ["sk-", "proj-", "swarmSecretCanary999"].join("");

    try {
      const boot = createMinimalBootstrap();
      let locked = false;
      const planCalls: unknown[] = [];
      let rbacCalls = 0;

      tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
        if (cmd === "get_auth_status") {
          return locked ? { ...makeUnlockedAuthStatus(), phase: "locked" } : makeUnlockedAuthStatus();
        }
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "get_caller_rbac_role") {
          rbacCalls += 1;
          return {
            role: "admin",
            analystId: rbacCalls === 1 ? "admin1" : "admin2",
            canLaunchSwarm: true,
            canManageStandingCron: true,
            canManageAdminPolicy: true,
          };
        }
        if (cmd === "list_chat_skills") return [];
        if (cmd === "plan_swarm_mission") {
          planCalls.push(rawArgs);
          return {
            draft_id: "d1",
            title: "Swarm Plan",
            objective: "Masked objective",
            summary: "Ready",
            coordinator_provider: "openai",
            coordinator_model: "gpt-4o",
            worker_assignments: [],
            ready_to_launch: false,
          };
        }
        if (
          cmd === "get_chat_messages" ||
          cmd === "get_live_chat_states" ||
          cmd === "list_available_tools" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs" ||
          cmd === "list_swarm_missions" ||
          cmd === "list_swarm_schedules"
        ) {
          return [];
        }
        return null;
      });

      const user = userEvent.setup();
      render(<App />);
      await screen.findAllByText(/general-hunt/i);
      await user.click(screen.getByTestId("nav-tab-free-chat"));

      const composer = await screen.findByLabelText(/Message composer/i);
      fireEvent.change(composer, { target: { value: `/swarm investigate ${canary} marker-v420` } });
      fireEvent.keyDown(composer, { key: "Enter" });

      await waitFor(() => {
        expect(planCalls.length).toBeGreaterThanOrEqual(1);
      });
      expect(JSON.stringify(planCalls)).not.toContain(canary);
      expect(document.body.textContent ?? "").not.toContain(canary);

      // Seed a sensitive toast before lock and verify workspace lock clears both active toasts and bell history
      act(() => {
        pushToast({ tone: "error", title: `Leak check ${canary}`, source: "shell" });
      });
      expect(getToastSnapshot().toasts.length).toBeGreaterThanOrEqual(1);
      expect(getToastSnapshot().history.length).toBeGreaterThanOrEqual(1);

      // Lock workspace and re-unlock: previous kickoff context & toasts must be scrubbed and not re-plan.
      const beforeLockPlans = planCalls.length;
      locked = true;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "locked" });
      });
      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
      expect(document.body.textContent ?? "").not.toContain("marker-v420");

      locked = false;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "unlocked" });
      });
      await screen.findByTestId("sidebar-new-hunt");
      await waitFor(() => expect(rbacCalls).toBeGreaterThanOrEqual(2));
      expect(document.body.textContent ?? "").not.toContain("marker-v420");
      expect(document.body.textContent ?? "").not.toContain(canary);
      expect(planCalls.length).toBe(beforeLockPlans);
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("ignores in-flight async sync notifications that settle after workspace lock", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};
    const tenantMarker = "tenant-secret-post-lock-7788";

    try {
      const boot = createMinimalBootstrap();
      let locked = false;
      let rejectDeferred: ((err: Error) => void) | null = null;
      const deferredSync = new Promise<never>((_res, rej) => {
        rejectDeferred = rej;
      });

      tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
        if (cmd === "get_auth_status") {
          return locked ? { ...makeUnlockedAuthStatus(), phase: "locked" } : makeUnlockedAuthStatus();
        }
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "sync_connectors_detailed" || cmd === "sync_connectors_now") {
          return deferredSync;
        }
        if (
          cmd === "get_chat_messages" ||
          cmd === "get_live_chat_states" ||
          cmd === "list_available_tools" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs" ||
          cmd === "list_swarm_missions" ||
          cmd === "list_swarm_schedules" ||
          cmd === "list_chat_skills"
        ) {
          return [];
        }
        return null;
      });

      const user = userEvent.setup();
      render(<App />);
      await screen.findByTestId("statusbar-sync-btn");
      await user.click(screen.getByTestId("statusbar-sync-btn"));

      // Lock workspace BEFORE the deferred connector sync rejects
      locked = true;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "locked" });
      });

      await act(async () => {
        rejectDeferred?.(new Error(`Sync failed for ${tenantMarker}`));
        await deferredSync.catch(() => {});
      });

      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
      expect(document.body.textContent ?? "").not.toContain(tenantMarker);

      // Unlock as another session — post-lock error must never surface
      locked = false;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "unlocked" });
      });
      await screen.findByTestId("sidebar-new-hunt");
      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
      expect(document.body.textContent ?? "").not.toContain(tenantMarker);
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("ignores stale auth:state_changed unlocked getAuthStatus resolution arriving after lock", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};
    const staleMarker = "stale-unlock-race-canary-5511";

    try {
      const boot = createMinimalBootstrap();
      let resolveStaleUnlock: ((val: ReturnType<typeof makeUnlockedAuthStatus>) => void) | null = null;
      const staleUnlockPromise = new Promise<ReturnType<typeof makeUnlockedAuthStatus>>((res) => {
        resolveStaleUnlock = res;
      });
      let authCalls = 0;

      tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
        if (cmd === "get_auth_status") {
          authCalls += 1;
          if (authCalls === 1) return makeUnlockedAuthStatus(); // initial boot
          if (authCalls === 2) return staleUnlockPromise; // stale unlocked event
          return { ...makeUnlockedAuthStatus(), phase: "locked" }; // subsequent lock event
        }
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (cmd === "sync_connectors_detailed" || cmd === "sync_connectors_now") {
          throw new Error(staleMarker);
        }
        if (
          cmd === "get_chat_messages" ||
          cmd === "get_live_chat_states" ||
          cmd === "list_available_tools" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs" ||
          cmd === "list_swarm_missions" ||
          cmd === "list_swarm_schedules" ||
          cmd === "list_chat_skills"
        ) {
          return [];
        }
        return null;
      });

      render(<App />);
      await screen.findByTestId("sidebar-new-hunt");

      // Fire unlocked event whose getAuthStatus hangs, then fire lock event that settles locked
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "unlocked" });
      });
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "locked" });
      });
      expect(isToastStoreLocked()).toBe(true);

      // Now resolve the stale unlocked getAuthStatus response
      await act(async () => {
        resolveStaleUnlock?.(makeUnlockedAuthStatus());
        await staleUnlockPromise;
      });

      expect(isToastStoreLocked()).toBe(true);
      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
      expect(document.body.textContent ?? "").not.toContain(staleMarker);
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("keeps toastStore locked when getBootstrapState rejects as locked after unlocked auth event", async () => {
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};

    try {
      const boot = createMinimalBootstrap();
      let locked = false;
      let rejectBoot = false;
      let personasCalls = 0;

      tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
        if (cmd === "get_auth_status") {
          return locked ? { ...makeUnlockedAuthStatus(), phase: "locked" } : makeUnlockedAuthStatus();
        }
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") {
          if (rejectBoot) throw new Error("Permission denied: workspace is locked");
          return boot;
        }
        if (cmd === "list_personas") {
          personasCalls += 1;
          throw new Error("Personas error should never surface when bootstrap rejected");
        }
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (
          cmd === "get_chat_messages" ||
          cmd === "get_live_chat_states" ||
          cmd === "list_available_tools" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs" ||
          cmd === "list_swarm_missions" ||
          cmd === "list_swarm_schedules" ||
          cmd === "list_chat_skills"
        ) {
          return [];
        }
        return null;
      });

      render(<App />);
      await screen.findByTestId("sidebar-new-hunt");

      // Lock first so toastStore starts locked, then emit unlocked event where getBootstrapState rejects
      locked = true;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "locked" });
      });
      expect(isToastStoreLocked()).toBe(true);

      const personasBefore = personasCalls;
      locked = false;
      rejectBoot = true;
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "unlocked" });
      });
      await waitFor(() => {
        expect(isToastStoreLocked()).toBe(true);
      });
      expect(personasCalls).toBe(personasBefore);
      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
    } finally {
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });

  it("prevents stale unlocked getAuthStatus from reopening workspace after idle auto-lock fires", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const win = window as unknown as Record<string, unknown>;
    const hadTauriInternals = "__TAURI_INTERNALS__" in win;
    const prevTauriInternals = win.__TAURI_INTERNALS__;
    win.__TAURI_INTERNALS__ = {};

    try {
      const boot = createMinimalBootstrap();
      let resolveStaleUnlock: ((val: ReturnType<typeof makeUnlockedAuthStatus>) => void) | null = null;
      const staleUnlockPromise = new Promise<ReturnType<typeof makeUnlockedAuthStatus>>((res) => {
        resolveStaleUnlock = res;
      });
      let authCalls = 0;

      tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
        if (cmd === "get_auth_status") {
          authCalls += 1;
          if (authCalls === 1) {
            return { ...makeUnlockedAuthStatus(), idle_auto_lock_minutes: 1 };
          }
          return staleUnlockPromise;
        }
        if (cmd === "lock_workspace") return null;
        if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
        if (cmd === "get_bootstrap_state") return boot;
        if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
        if (
          cmd === "get_chat_messages" ||
          cmd === "get_live_chat_states" ||
          cmd === "list_available_tools" ||
          cmd === "list_chat_groups" ||
          cmd === "list_known_analysts" ||
          cmd === "list_alert_providers" ||
          cmd === "list_knowledge" ||
          cmd === "list_active_runs" ||
          cmd === "list_swarm_missions" ||
          cmd === "list_swarm_schedules" ||
          cmd === "list_chat_skills"
        ) {
          return [];
        }
        return null;
      });

      render(<App />);
      await screen.findByTestId("sidebar-new-hunt");

      // Fire an unlocked event whose getAuthStatus hangs
      await act(async () => {
        tauriCtrl.emit("auth:state_changed", { phase: "unlocked" });
      });

      // Idle auto-lock timer fires and completes BEFORE any locked auth:state_changed event arrives
      await act(async () => {
        await vi.advanceTimersByTimeAsync(60_500);
      });
      expect(isToastStoreLocked()).toBe(true);
      expect(screen.queryByTestId("sidebar-new-hunt")).toBeNull();

      // Now resolve the stale unlocked getAuthStatus response
      await act(async () => {
        resolveStaleUnlock?.({ ...makeUnlockedAuthStatus(), idle_auto_lock_minutes: 1 });
        await staleUnlockPromise;
      });

      expect(isToastStoreLocked()).toBe(true);
      expect(screen.queryByTestId("sidebar-new-hunt")).toBeNull();
      expect(getToastSnapshot().toasts).toHaveLength(0);
      expect(getToastSnapshot().history).toHaveLength(0);
    } finally {
      vi.useRealTimers();
      if (hadTauriInternals) {
        win.__TAURI_INTERNALS__ = prevTauriInternals;
      } else {
        delete win.__TAURI_INTERNALS__;
      }
    }
  });
});
