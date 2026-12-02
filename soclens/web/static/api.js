(function () {
  "use strict";

  let csrfToken = "";
  let authReady = false;
  let eventSource = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  let hasConnectedOnce = false;
  let lastEventSeq = "";
  const eventListeners = new Map();
  let syncChannel = null;

  try {
    if (typeof BroadcastChannel === "function") {
      syncChannel = new BroadcastChannel("soclens-workspace-sync");
    }
  } catch (_err) {
    syncChannel = null;
  }

  function extractBootstrapTokenFromHash() {
    const rawHash = String(window.location.hash || "");
    if (!rawHash) return "";
    const cleaned = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
    if (!cleaned.includes("token=")) return "";
    const params = new URLSearchParams(cleaned);
    const token = params.get("token") || "";
    if (token && window.history && typeof window.history.replaceState === "function") {
      params.delete("token");
      const rest = params.toString();
      const cleanUrl = window.location.pathname + window.location.search + (rest ? ("#" + rest) : "");
      window.history.replaceState(null, "", cleanUrl);
    }
    return token;
  }

  async function initAuth() {
    const fragmentToken = extractBootstrapTokenFromHash();
    if (fragmentToken) {
      const res = await fetch("/api/auth/exchange", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: fragmentToken }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        throw new Error(data.error || "Bootstrap token exchange failed.");
      }
      csrfToken = String(data.csrf_token || "");
      authReady = true;
      return data;
    }

    const res = await fetch("/api/auth/session", {
      method: "GET",
      credentials: "same-origin",
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || "Session authentication required.");
    }
    csrfToken = String(data.csrf_token || "");
    authReady = true;
    return data;
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ method: "GET", credentials: "same-origin" }, options || {});
    const method = String(opts.method || "GET").toUpperCase();
    const headers = Object.assign({}, opts.headers || {});
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      if (csrfToken) {
        headers["X-SOCLens-Token"] = csrfToken;
      }
      if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(opts.body);
      }
    }
    opts.headers = headers;
    const res = await fetch(path, opts);
    const contentType = String(res.headers.get("content-type") || "");
    if (contentType.includes("application/json")) {
      const json = await res.json();
      if (!res.ok) {
        const err = new Error(json.error || ("HTTP " + res.status));
        err.status = res.status;
        err.payload = json;
        throw err;
      }
      return json;
    }
    if (!res.ok) {
      const err = new Error("HTTP " + res.status);
      err.status = res.status;
      throw err;
    }
    return await res.text();
  }

  function _toCamelHandlerName(evName) {
    const parts = String(evName || "").split("_").filter(Boolean);
    if (!parts.length) return "";
    return "on" + parts.map(function (p) {
      return p.charAt(0).toUpperCase() + p.slice(1);
    }).join("");
  }

  async function streamSSEPost(path, body, handlers) {
    const cb = handlers || {};
    const headers = { "Content-Type": "application/json" };
    if (csrfToken) {
      headers["X-SOCLens-Token"] = csrfToken;
    }
    const fetchOpts = {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(body || {}),
    };
    if (cb.signal) {
      fetchOpts.signal = cb.signal;
    }
    const res = await fetch(path, fetchOpts);
    if (!res.ok) {
      let msg = "HTTP " + res.status;
      let errPayload = null;
      try {
        errPayload = await res.json();
        msg = (errPayload && errPayload.error) || msg;
      } catch (_ignored) {}
      const err = new Error(msg);
      err.status = res.status;
      err.payload = errPayload;
      throw err;
    }
    if (!res.body) {
      throw new Error("Streaming response body unavailable.");
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    function dispatchBlock(block) {
      if (!block.trim()) return;
      let evName = "message";
      const dataLines = [];
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith(":")) continue;
        if (line.startsWith("event:")) {
          evName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
      if (!dataLines.length) return;
      const rawData = dataLines.join("\n");
      let parsed = rawData;
      try {
        parsed = JSON.parse(rawData);
      } catch (_ignored) {}
      if (typeof cb.onEvent === "function") {
        cb.onEvent(evName, parsed);
      }
      const specific = cb["on_" + evName];
      if (typeof specific === "function") {
        specific(parsed);
      } else {
        const camelKey = _toCamelHandlerName(evName);
        if (camelKey && typeof cb[camelKey] === "function") {
          cb[camelKey](parsed);
        }
      }
    }

    const frameDelimiterRe = /\r?\n\r?\n/;
    function drainCompleteBlocks() {
      let match = frameDelimiterRe.exec(buffer);
      while (match) {
        const block = buffer.slice(0, match.index);
        buffer = buffer.slice(match.index + match[0].length);
        dispatchBlock(block);
        match = frameDelimiterRe.exec(buffer);
      }
    }

    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });
      drainCompleteBlocks();
    }
    buffer += decoder.decode();
    drainCompleteBlocks();
    if (buffer.trim()) {
      dispatchBlock(buffer);
    }
  }

  function emitBusEvent(eventName, detail) {
    const handlers = eventListeners.get(eventName);
    if (!handlers) return;
    for (const fn of handlers) {
      try {
        fn(detail);
      } catch (_err) {}
    }
  }

  function onStreamEvent(eventName, callback) {
    if (!eventListeners.has(eventName)) {
      eventListeners.set(eventName, new Set());
    }
    eventListeners.get(eventName).add(callback);
    return function () {
      const set = eventListeners.get(eventName);
      if (set) set.delete(callback);
    };
  }

  function computeJitteredBackoffMs(attempt) {
    const exp = Math.min(30000, 1000 * Math.pow(2, Math.min(5, Math.max(0, attempt))));
    let jitter = 250;
    try {
      if (
        typeof globalThis !== "undefined" &&
        globalThis.crypto &&
        typeof globalThis.crypto.getRandomValues === "function"
      ) {
        const arr = new Uint32Array(1);
        globalThis.crypto.getRandomValues(arr);
        jitter = Math.floor((arr[0] / 4294967296) * 750);
      }
    } catch (_err) {}
    return exp + jitter;
  }

  async function resyncAfterReconnect() {
    try {
      const st = await apiFetch("/api/status");
      if (st && typeof st === "object") {
        emitBusEvent("status", st);
      }
    } catch (_err) {}
    try {
      const runs = await apiFetch("/api/ai/runs");
      if (runs && typeof runs === "object") {
        emitBusEvent("sse_resynced", { runs: runs, last_event_id: lastEventSeq });
      }
    } catch (_err) {}
  }

  function connectEventStream() {
    if (!authReady) return;
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    const es = new EventSource("/api/events/stream");
    eventSource = es;

    const types = [
      "status",
      "kill_switch",
      "settings_updated",
      "log",
      "triage_update",
      "cache_updated",
      "sync_status",
      "ai_token",
      "tool_event",
      "ai_policy_updated",
      "brand_sync_progress",
      "freeform_thread_updated",
      "queue_chat_updated",
      "chat_live_state",
      "ai_run_updated",
      "shutdown",
    ];
    es.onopen = function () {
      const wasReconnect = hasConnectedOnce;
      hasConnectedOnce = true;
      reconnectAttempts = 0;
      emitBusEvent("sse_state", { state: "connected", reconnected: wasReconnect });
      if (wasReconnect) {
        resyncAfterReconnect();
      }
    };
    for (const t of types) {
      es.addEventListener(t, function (ev) {
        if (ev && ev.lastEventId) {
          lastEventSeq = String(ev.lastEventId);
        }
        let parsed = ev.data;
        try {
          parsed = JSON.parse(ev.data);
        } catch (_ignored) {}
        emitBusEvent(t, parsed);
        if (t === "shutdown") {
          es.close();
          emitBusEvent("sse_state", { state: "shutdown" });
        }
      });
    }
    es.onerror = function () {
      emitBusEvent("sse_state", { state: "error", attempt: reconnectAttempts });
      if (es.readyState === EventSource.CLOSED && !reconnectTimer) {
        const delayMs = computeJitteredBackoffMs(reconnectAttempts);
        reconnectAttempts += 1;
        reconnectTimer = setTimeout(connectEventStream, delayMs);
      }
    };
  }

  function broadcastSync(type, payload) {
    if (!syncChannel) return;
    try {
      syncChannel.postMessage({ type: type, payload: payload, ts: Date.now() });
    } catch (_err) {}
  }

  function onBroadcastSync(handler) {
    if (!syncChannel) return function () {};
    const listener = function (ev) {
      if (ev && ev.data) handler(ev.data);
    };
    syncChannel.addEventListener("message", listener);
    return function () {
      syncChannel.removeEventListener("message", listener);
    };
  }

  let fallbackIdSeq = 0;

  function generateId(prefix) {
    const cleanPrefix = String(prefix || "id").trim() || "id";
    try {
      if (
        typeof globalThis !== "undefined" &&
        globalThis.crypto &&
        typeof globalThis.crypto.getRandomValues === "function"
      ) {
        const buf = new Uint32Array(2);
        globalThis.crypto.getRandomValues(buf);
        return cleanPrefix + "-" + buf[0].toString(36) + buf[1].toString(36);
      }
    } catch (_err) {}
    fallbackIdSeq += 1;
    return cleanPrefix + "-" + Date.now().toString(36) + "-" + fallbackIdSeq.toString(36);
  }

  const MICROSOFT_PROVIDERS = new Set([
    "copilot_studio",
    "copilot_directline",
    "m365_copilot",
    "security_copilot",
  ]);

  const PROVIDER_DISPLAY_LABELS = {
    ollama: "Ollama",
    openai: "OpenAI-Compatible",
    gemini: "Google Gemini",
    copilot_studio: "Copilot Studio Direct (D2E)",
    copilot_directline: "Copilot Studio (Direct Line)",
    m365_copilot: "M365 Copilot (Graph)",
    security_copilot: "Security Copilot",
  };

  function isMicrosoftProvider(provider) {
    return MICROSOFT_PROVIDERS.has(String(provider || "").trim().toLowerCase());
  }

  function formatProviderLabel(provider) {
    const key = String(provider || "").trim().toLowerCase();
    return PROVIDER_DISPLAY_LABELS[key] || String(provider || "");
  }

  function isAuthRequiredMessage(msg) {
    const text = String(msg || "");
    const low = text.toLowerCase();
    return (
      text.includes("[MICROSOFT_AUTH_REQUIRED]") ||
      low.includes("sign in with microsoft") ||
      low.includes("no microsoft bearer token") ||
      low.includes("no entra id") ||
      low.includes("requested microsoft user authentication")
    );
  }

  function fetchMicrosoftAuthStatus(provider, account) {
    const params = [];
    if (provider) params.push("provider=" + encodeURIComponent(String(provider)));
    if (account) params.push("account=" + encodeURIComponent(String(account)));
    const q = params.length ? ("?" + params.join("&")) : "";
    return apiFetch("/api/ai/microsoft-auth/status" + q);
  }

  function acquireMicrosoftAuthToken(provider, overrides) {
    const body = Object.assign({ provider: provider || "copilot_studio" }, overrides || {});
    return apiFetch("/api/ai/microsoft-auth/acquire", { method: "POST", body: body });
  }

  function logoutMicrosoftAuth(provider, account) {
    const body = {};
    if (provider) body.provider = provider;
    if (account) body.account = account;
    return apiFetch("/api/ai/microsoft-auth/logout", {
      method: "POST",
      body: body,
    });
  }

  function formatExpiresSummary(status) {
    if (!status || !status.signed_in) return "Not signed in";
    const who = status.upn || status.display_name || status.auth_mode || "Signed in";
    const secs = Number(status.expires_in_seconds || 0);
    if (secs > 0) {
      const mins = Math.max(1, Math.round(secs / 60));
      return who + " (~" + mins + "m left)";
    }
    return String(who);
  }

  function _msEl(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      for (const k of Object.keys(attrs)) {
        if (k === "style" && attrs.style && typeof attrs.style === "object") {
          Object.assign(node.style, attrs.style);
        } else if (k === "className") {
          node.className = attrs[k];
        } else if (k in node && k !== "list") {
          node[k] = attrs[k];
        } else {
          node.setAttribute(k, String(attrs[k]));
        }
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function openMicrosoftAuthModal(opts) {
    const o = opts || {};
    const provider = String(o.provider || "copilot_studio").trim().toLowerCase() || "copilot_studio";
    const overrides = o.overrides && typeof o.overrides === "object" ? Object.assign({}, o.overrides) : {};
    const shell = o.shell || (typeof window !== "undefined" ? window.SOCLensShell : null);
    const onAuthenticated = typeof o.onAuthenticated === "function" ? o.onAuthenticated : null;

    let backdrop = document.getElementById("msAuthModalBackdrop");
    if (backdrop) backdrop.remove();

    let closed = false;
    let pollTimer = null;

    function stopPolling() {
      if (pollTimer) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    }

    function closeModal() {
      closed = true;
      stopPolling();
      if (backdrop && backdrop.parentNode) backdrop.remove();
      document.removeEventListener("keydown", onKeyDown);
    }

    function onKeyDown(ev) {
      if (ev.key === "Escape") closeModal();
    }
    document.addEventListener("keydown", onKeyDown);

    backdrop = _msEl("div", {
      id: "msAuthModalBackdrop",
      className: "modal-backdrop open",
      style: { zIndex: "1720" },
      role: "dialog",
      "aria-modal": "true",
      "aria-label": "Microsoft Entra ID Authentication",
    });

    const modal = _msEl("div", { className: "user-unlock-modal", style: { width: "min(620px, 95vw)", borderColor: "var(--accent-bright)" } });
    const hdr = _msEl("div", {
      style: {
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "12px 16px",
        borderBottom: "1px solid var(--border-subtle)",
      },
    });
    hdr.appendChild(_msEl("strong", { style: { color: "var(--text-bright)", fontSize: "13.5px" } }, o.title || ("Microsoft Auth — " + formatProviderLabel(provider))));
    const closeBtn = _msEl("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Close");
    closeBtn.addEventListener("click", closeModal);
    hdr.appendChild(closeBtn);
    modal.appendChild(hdr);

    const body = _msEl("div", { style: { padding: "14px 16px", overflowY: "auto", display: "flex", flexDirection: "column", gap: "10px", fontSize: "12px" } });
    const statusBox = _msEl("div", { style: { padding: "8px 10px", borderRadius: "6px", border: "1px solid var(--border-subtle)", background: "var(--bg-panel)" } }, "Checking Microsoft auth status...");
    const flowBox = _msEl("div", { style: { display: "none", padding: "10px 12px", borderRadius: "6px", border: "1px solid var(--accent-soft)", background: "var(--bg-panel)", flexDirection: "column", gap: "8px" } });
    const errBox = _msEl("div", { className: "guardrail-s1-banner sl-hidden", style: { color: "var(--danger-bright)", padding: "8px 10px" } });

    const btnRow = _msEl("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap" } });
    const pkceBtn = _msEl("button", { type: "button", className: "btn btn-sm btn-primary" }, "Sign in with Browser (PKCE)");
    const dcBtn = _msEl("button", { type: "button", className: "btn btn-sm btn-cyan" }, "Sign in with Device Code");
    const acqBtn = _msEl("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Acquire / Verify Token");
    const outBtn = _msEl("button", { type: "button", className: "btn btn-sm btn-danger" }, "Sign Out");
    btnRow.appendChild(pkceBtn);
    btnRow.appendChild(dcBtn);
    btnRow.appendChild(acqBtn);
    btnRow.appendChild(outBtn);

    body.appendChild(statusBox);
    body.appendChild(btnRow);
    body.appendChild(errBox);
    body.appendChild(flowBox);
    modal.appendChild(body);
    backdrop.appendChild(modal);
    backdrop.addEventListener("click", function (ev) {
      if (ev.target === backdrop) closeModal();
    });
    document.body.appendChild(backdrop);

    function showError(msg) {
      if (!msg) {
        errBox.textContent = "";
        errBox.classList.add("sl-hidden");
        return;
      }
      errBox.textContent = String(msg);
      errBox.classList.remove("sl-hidden");
    }

    function renderStatus(st) {
      statusBox.innerHTML = "";
      if (!st) {
        statusBox.textContent = "Unable to inspect status.";
        return;
      }
      const line1 = _msEl("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } });
      const pill = _msEl("span", { className: st.signed_in ? "readonly-badge" : "sev-pill sev-Medium" }, st.signed_in ? ("SIGNED IN: " + formatExpiresSummary(st)) : "NOT SIGNED IN");
      line1.appendChild(pill);
      line1.appendChild(_msEl("span", { className: "kbd" }, "Mode: " + (st.auth_mode || "token")));
      if (st.auth_library) {
        line1.appendChild(_msEl("span", { className: "kbd" },
          "MSAL" + (st.msal_version ? (" " + st.msal_version) : "") + (st.persistent_cache ? " · Encrypted Cache" : "")));
      }
      if (st.has_client_cert) line1.appendChild(_msEl("span", { className: "admin-pill-badge" }, "X.509 Cert"));
      if (st.cli_tools) {
        if (st.cli_tools.pac) line1.appendChild(_msEl("span", { className: "admin-pill-badge" }, "pac CLI detected"));
        if (st.cli_tools.az) line1.appendChild(_msEl("span", { className: "admin-pill-badge" }, "az CLI detected"));
      }
      statusBox.appendChild(line1);
      const line2 = _msEl("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "5px", fontFamily: "var(--font-mono)" } },
        "Resource: " + (st.resource || "-") + " | Tenant: " + (st.tenant_id || "(organizations)") + " | Client ID: " + (st.client_id || "(unset)"));
      statusBox.appendChild(line2);

      if (Array.isArray(st.accounts) && st.accounts.length > 0) {
        const acctRow = _msEl("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginTop: "6px" } });
        acctRow.appendChild(_msEl("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Cached Entra accounts:"));
        st.accounts.forEach(function (acct) {
          const uname = String((acct && acct.username) || "").trim();
          if (!uname) return;
          const isCurrent = st.upn && uname.toLowerCase() === String(st.upn).toLowerCase();
          const useBtn = _msEl("button", {
            type: "button",
            className: isCurrent ? "btn btn-xs btn-ok" : "btn btn-xs btn-ghost",
            title: "Use cached Entra account " + uname,
          }, uname);
          useBtn.addEventListener("click", async function () {
            overrides.account = uname;
            showError("");
            try {
              const res = await acquireMicrosoftAuthToken(provider, Object.assign({}, overrides, { account: uname }));
              notifyComplete(res);
            } catch (err) {
              await fetchMicrosoftAuthStatus(provider, uname).then(renderStatus).catch(function () {});
              showError(err ? err.message : "Failed to switch account.");
            }
          });
          const delBtn = _msEl("button", {
            type: "button",
            className: "btn btn-xs btn-ghost",
            title: "Sign out " + uname,
          }, "×");
          delBtn.addEventListener("click", async function () {
            showError("");
            try {
              await logoutMicrosoftAuth(provider, uname);
              await refreshStatus();
            } catch (err) {
              showError(err ? err.message : "Failed to remove account.");
            }
          });
          const pair = _msEl("span", { style: { display: "inline-flex", gap: "2px", alignItems: "center" } });
          pair.appendChild(useBtn);
          pair.appendChild(delBtn);
          acctRow.appendChild(pair);
        });
        statusBox.appendChild(acctRow);
      }

      if (st.entra_setup && Array.isArray(st.entra_setup.required_scopes) && st.entra_setup.required_scopes.length > 0) {
        const det = _msEl("details", { style: { marginTop: "6px", fontSize: "11px", color: "var(--text-muted)" } });
        det.appendChild(_msEl("summary", { style: { cursor: "pointer", fontWeight: "600" } },
          "Entra App Permissions & Redirect Setup (" + st.entra_setup.required_scopes.length + " scopes)"));
        det.appendChild(_msEl("div", { style: { marginTop: "4px" } },
          "Platform: " + (st.entra_setup.platform_type || "Public client") + " · Redirect URI: " + (st.entra_setup.redirect_uri || "localhost") + " · No Windows Hello/WAM broker"));
        const scWrap = _msEl("div", { style: { display: "flex", gap: "4px", flexWrap: "wrap", marginTop: "4px" } });
        st.entra_setup.required_scopes.forEach(function (sc) {
          scWrap.appendChild(_msEl("code", { className: "kbd", style: { fontSize: "10px" } }, sc));
        });
        det.appendChild(scWrap);
        statusBox.appendChild(det);
      }
    }

    async function refreshStatus() {
      try {
        const st = await fetchMicrosoftAuthStatus(provider, overrides.account || overrides.ms_copilot_account || "");
        if (!closed) renderStatus(st);
        return st;
      } catch (err) {
        if (!closed) showError(err ? err.message : "Failed to load status");
        return null;
      }
    }

    function notifyComplete(res) {
      stopPolling();
      try {
        emitBusEvent("microsoft_auth_updated", { provider: provider, status: res });
      } catch (_ignored) {}
      if (shell && typeof shell.showToast === "function") {
        shell.showToast("Microsoft auth ready: " + ((res && (res.upn || res.auth_mode)) || "signed in"));
      }
      if (onAuthenticated) {
        try { onAuthenticated(res); } catch (_cbErr) {}
      }
      refreshStatus();
      closeModal();
    }

    pkceBtn.addEventListener("click", async function () {
      stopPolling();
      showError("");
      flowBox.style.display = "flex";
      flowBox.innerHTML = "Starting Microsoft Interactive PKCE sign-in...";
      try {
        const started = await apiFetch("/api/ai/microsoft-auth/interactive/start", {
          method: "POST",
          body: Object.assign({ provider: provider }, overrides),
        });
        if (closed) return;
        const authUrl = started.auth_url || "";
        const flowId = started.flow_id || "";
        flowBox.innerHTML = "";
        flowBox.appendChild(_msEl("strong", null, "Step 1: Complete sign-in in the Microsoft Entra browser window"));
        const linkRow = _msEl("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } });
        const openLink = _msEl("a", { href: authUrl, target: "_blank", rel: "noopener noreferrer", className: "btn btn-xs btn-cyan" }, "Open Microsoft Sign-In Window ↗");
        const copyBtn = _msEl("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Copy URL");
        copyBtn.addEventListener("click", function () {
          if (navigator.clipboard) navigator.clipboard.writeText(authUrl).catch(function () {});
        });
        linkRow.appendChild(openLink);
        linkRow.appendChild(copyBtn);
        flowBox.appendChild(linkRow);
        flowBox.appendChild(_msEl("div", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Redirect URI: " + (started.redirect_uri || "localhost loopback")));
        const waitLbl = _msEl("div", { style: { fontSize: "11px", color: "var(--cyan)" } }, "Waiting for localhost callback completion...");
        flowBox.appendChild(waitLbl);

        const det = _msEl("details", { style: { marginTop: "4px" } });
        det.appendChild(_msEl("summary", { style: { cursor: "pointer", fontSize: "11px", color: "var(--text-muted)" } }, "Running SOCLens on a remote host? Paste redirected localhost callback URL or code"));
        const pasteRow = _msEl("div", { style: { display: "flex", gap: "6px", marginTop: "6px" } });
        const pasteInp = _msEl("input", { type: "text", className: "input", placeholder: "Paste callback URL (?code=...) or authorization code", style: { flex: "1" } });
        const subPasteBtn = _msEl("button", { type: "button", className: "btn btn-xs btn-ok" }, "Complete");
        subPasteBtn.addEventListener("click", async function () {
          const val = String(pasteInp.value || "").trim();
          if (!val) return;
          showError("");
          try {
            const payload = val.startsWith("http")
              ? Object.assign({ flow_id: flowId, redirect_url: val, provider: provider }, overrides)
              : Object.assign({ flow_id: flowId, code: val, provider: provider }, overrides);
            const done = await apiFetch("/api/ai/microsoft-auth/interactive/complete", { method: "POST", body: payload });
            notifyComplete(done);
          } catch (cErr) {
            showError(cErr ? cErr.message : "Failed to complete sign-in.");
          }
        });
        pasteRow.appendChild(pasteInp);
        pasteRow.appendChild(subPasteBtn);
        det.appendChild(pasteRow);
        flowBox.appendChild(det);

        try {
          window.open(authUrl, "_blank", "noopener,noreferrer");
        } catch (_popErr) {}

        async function pollPkce() {
          if (closed) return;
          try {
            const p = await apiFetch("/api/ai/microsoft-auth/interactive/poll?flow_id=" + encodeURIComponent(flowId));
            if (closed) return;
            if (p.status === "authenticated") {
              notifyComplete(p);
              return;
            }
            if (p.status === "error" || p.status === "expired" || p.status === "not_found") {
              showError(p.error || ("Sign-in " + p.status));
              return;
            }
            pollTimer = setTimeout(pollPkce, 1200);
          } catch (_err) {
            if (!closed) pollTimer = setTimeout(pollPkce, 1800);
          }
        }
        pollTimer = setTimeout(pollPkce, 1200);
      } catch (err) {
        flowBox.style.display = "none";
        showError(err ? err.message : "Failed to start PKCE flow.");
      }
    });

    dcBtn.addEventListener("click", async function () {
      stopPolling();
      showError("");
      flowBox.style.display = "flex";
      flowBox.innerHTML = "Requesting Microsoft Entra ID device code...";
      try {
        const started = await apiFetch("/api/ai/microsoft-auth/device-code/start", {
          method: "POST",
          body: Object.assign({ provider: provider }, overrides),
        });
        if (closed) return;
        const flowId = started.flow_id || "";
        const verifyUrl = started.verification_uri_complete || started.verification_uri || "";
        const codeTxt = started.user_code || "";
        flowBox.innerHTML = "";
        flowBox.appendChild(_msEl("strong", null, "Step 1: Open Microsoft Device Login and enter this code"));
        const codeRow = _msEl("div", { style: { display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" } });
        codeRow.appendChild(_msEl("code", { style: { fontSize: "16px", fontWeight: "700", letterSpacing: "1.5px", padding: "4px 10px", borderRadius: "5px", background: "var(--bg-surface)", border: "1px solid var(--cyan)" } }, codeTxt));
        const cpBtn = _msEl("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Copy Code");
        cpBtn.addEventListener("click", function () {
          if (navigator.clipboard) navigator.clipboard.writeText(codeTxt).catch(function () {});
        });
        codeRow.appendChild(cpBtn);
        if (verifyUrl) {
          const goLink = _msEl("a", { href: verifyUrl, target: "_blank", rel: "noopener noreferrer", className: "btn btn-xs btn-cyan" }, "Open Device Login Page ↗");
          codeRow.appendChild(goLink);
        }
        flowBox.appendChild(codeRow);
        if (started.message) {
          flowBox.appendChild(_msEl("div", { style: { fontSize: "11px", color: "var(--text-muted)" } }, started.message));
        }
        const pollStatusLbl = _msEl("div", { style: { fontSize: "11px", color: "var(--cyan)" } }, "Polling Entra ID for device authorization...");
        flowBox.appendChild(pollStatusLbl);

        let intervalMs = Math.max(2000, Number(started.interval || 5) * 1000);
        async function pollDc() {
          if (closed) return;
          try {
            const p = await apiFetch("/api/ai/microsoft-auth/device-code/poll", {
              method: "POST",
              body: { flow_id: flowId },
            });
            if (closed) return;
            if (p.status === "authenticated") {
              notifyComplete(p);
              return;
            }
            if (p.status === "error" || p.status === "expired" || p.status === "not_found") {
              showError(p.error || ("Device code " + p.status));
              return;
            }
            if (p.interval) intervalMs = Math.max(2000, Number(p.interval) * 1000);
            pollTimer = setTimeout(pollDc, intervalMs);
          } catch (_err) {
            if (!closed) pollTimer = setTimeout(pollDc, intervalMs);
          }
        }
        pollTimer = setTimeout(pollDc, intervalMs);
      } catch (err) {
        flowBox.style.display = "none";
        showError(err ? err.message : "Failed to start device code flow.");
      }
    });

    acqBtn.addEventListener("click", async function () {
      stopPolling();
      showError("");
      flowBox.style.display = "none";
      try {
        const res = await acquireMicrosoftAuthToken(provider, overrides);
        notifyComplete(res);
      } catch (err) {
        showError(err ? err.message : "Token acquisition failed.");
      }
    });

    outBtn.addEventListener("click", async function () {
      stopPolling();
      showError("");
      flowBox.style.display = "none";
      try {
        await logoutMicrosoftAuth(provider);
        try {
          emitBusEvent("microsoft_auth_updated", { provider: provider, status: { signed_in: false } });
        } catch (_ignored) {}
        if (shell && typeof shell.showToast === "function") {
          shell.showToast("Cleared cached Microsoft Entra ID tokens.");
        }
        await refreshStatus();
      } catch (err) {
        showError(err ? err.message : "Logout failed.");
      }
    });

    refreshStatus();
  }

  function buildAuthActionBanner(errMsg, opts) {
    const o = opts || {};
    const wrap = _msEl("div", {
      className: "guardrail-s1-banner",
      style: {
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "10px",
        flexWrap: "wrap",
        borderColor: "var(--warn)",
        marginTop: "6px",
        marginBottom: "6px",
      },
    });
    const txt = _msEl("div", { style: { flex: "1 1 240px", fontSize: "12px", color: "var(--warn-bright)" } },
      "Microsoft Sign-In Required: " + String(errMsg || "").replace("[MICROSOFT_AUTH_REQUIRED]", "").trim());
    const btn = _msEl("button", { type: "button", className: "btn btn-xs btn-warn" }, "Sign in with Microsoft");
    btn.addEventListener("click", function () {
      openMicrosoftAuthModal({
        provider: o.provider || "copilot_studio",
        shell: o.shell || (typeof window !== "undefined" ? window.SOCLensShell : null),
        onAuthenticated: o.onAuthenticated,
      });
    });
    wrap.appendChild(txt);
    wrap.appendChild(btn);
    return wrap;
  }

  const microsoftAuthHelper = {
    MICROSOFT_PROVIDERS: MICROSOFT_PROVIDERS,
    isMicrosoftProvider: isMicrosoftProvider,
    formatProviderLabel: formatProviderLabel,
    isAuthRequiredMessage: isAuthRequiredMessage,
    fetchStatus: fetchMicrosoftAuthStatus,
    acquireToken: acquireMicrosoftAuthToken,
    logout: logoutMicrosoftAuth,
    openSignInModal: openMicrosoftAuthModal,
    buildAuthActionBanner: buildAuthActionBanner,
    formatExpiresSummary: formatExpiresSummary,
  };

  window.SOCLensMicrosoftAuth = microsoftAuthHelper;

  window.SOCLensAPI = {
    initAuth: initAuth,
    apiFetch: apiFetch,
    streamSSEPost: streamSSEPost,
    connectEventStream: connectEventStream,
    computeJitteredBackoffMs: computeJitteredBackoffMs,
    onStreamEvent: onStreamEvent,
    broadcastSync: broadcastSync,
    onBroadcastSync: onBroadcastSync,
    generateId: generateId,
    microsoftAuth: microsoftAuthHelper,
    isAuthenticated: function () {
      return authReady;
    },
  };
})();
