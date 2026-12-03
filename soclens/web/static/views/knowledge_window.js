(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

  const CATEGORIES = [
    "environment_fact",
    "playbook",
    "escalation_rule",
    "benign_tool",
    "watchlist",
    "takeaway",
  ];

  const SOURCES = [
    "base_seed",
    "manual_learn",
    "passive_discovery",
    "ai_takeaway",
  ];

  const STATUS_CHIPS = [
    { id: "all", label: "All" },
    { id: "pending", label: "Pending" },
    { id: "active", label: "Active" },
    { id: "pinned", label: "Pinned" },
    { id: "base_seed", label: "Base Seed" },
    { id: "rolled_back", label: "Rolled Back" },
    { id: "blocked", label: "Blocked" },
  ];

  let shell = null;
  let initialized = false;
  let loading = false;
  let reloadQueued = false;

  let learningMode = "manual";
  let entries = [];
  let snapshotData = { chars_used: 0, max_chars: 2500, snapshot_text: "", included_ids: [] };
  const revisionsById = new Map();
  let lastSimResult = null;
  let lastSimQuery = "";
  let lastGuardScan = null;
  let lastEditorGuardScan = null;

  let statusChip = "all";
  let catFilter = "ALL";
  let srcFilter = "ALL";
  let tenantFilter = "ALL";
  let sortMode = "priority";
  let searchQuery = "";

  let selectedId = "";
  let activeInspTab = "editor";
  let snapshotDrawerOpen = false;
  let teachDrawerOpen = false;
  let pendingScrollToSelected = false;
  let overviewCollapsed = false;
  let reconcileBusy = false;
  let simTenantId = "";
  let tenantOverview = null;
  let lastStrictAdmin = false;

  let autoEnvDiscoveryEnabled = false;
  let autoSplunkLearningEnabled = false;
  let autoS1LearningEnabled = false;
  let envTenantFields = ["tenant", "customer", "client", "fi", "org", "bunit"];
  let envMapData = { indexes: [], report: null, env_scan_running: false };
  let envScanBusy = false;
  let teachAiBusy = false;
  let teachDisposition = "good";
  let teachLastDraft = null;

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
        else if (k === "disabled" || k === "checked" || k === "selected") node[k] = Boolean(v);
        else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function isAdminMode() {
    if (!shell) return false;
    const st = shell.getState();
    return Boolean(st.adminEnabled || st.tier2Enabled);
  }

  function isStrictAdminMode() {
    if (!shell) return false;
    const st = shell.getState();
    return Boolean(st.adminEnabled);
  }

  function formatEpochUtc(val) {
    if (val === undefined || val === null || val === "") return "\u2014";
    if (shell && typeof shell.formatTimestamp === "function") {
      return shell.formatTimestamp(val, { includeSeconds: true });
    }
    if (typeof val === "number" && isFinite(val)) {
      const ms = val > 1e12 ? val : val * 1000;
      return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + "Z";
    }
    const num = Number(val);
    if (!Number.isNaN(num) && num > 0) {
      const ms = num > 1e12 ? num : num * 1000;
      return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + "Z";
    }
    return String(val);
  }

  function broadcastKnowledgeUpdate() {
    API.broadcastSync("view_sync", { kind: "knowledge_updated" });
  }

  async function refreshShellStatus() {
    try {
      const st = await API.apiFetch("/api/status");
      if (shell && st) shell.applyStatusPayload(st);
    } catch (_err) {}
  }

  async function loadKnowledgeData() {
    if (loading) {
      reloadQueued = true;
      return;
    }
    loading = true;
    reloadQueued = false;
    try {
      const [listRes, snapRes, envRes, statusRes, tenRes] = await Promise.allSettled([
        API.apiFetch("/api/knowledge?limit=500"),
        API.apiFetch("/api/knowledge/snapshot-preview?max_chars=2500"),
        API.apiFetch("/api/knowledge/env-map"),
        API.apiFetch("/api/status"),
        API.apiFetch("/api/knowledge/tenants/overview"),
      ]);
      if (listRes.status === "fulfilled" && listRes.value) {
        entries = Array.isArray(listRes.value.entries) ? listRes.value.entries : [];
        if (listRes.value.learning_mode) {
          learningMode = String(listRes.value.learning_mode);
        }
      }
      if (snapRes.status === "fulfilled" && snapRes.value) {
        snapshotData = snapRes.value;
      }
      if (envRes.status === "fulfilled" && envRes.value) {
        envMapData = envRes.value;
        envScanBusy = Boolean(envRes.value.env_scan_running);
      }
      if (tenRes.status === "fulfilled" && tenRes.value && tenRes.value.ok) {
        tenantOverview = tenRes.value;
      }
      if (statusRes.status === "fulfilled" && statusRes.value) {
        autoEnvDiscoveryEnabled = Boolean(statusRes.value.auto_env_discovery_enabled);
        autoSplunkLearningEnabled = Boolean(statusRes.value.auto_splunk_learning_enabled);
        autoS1LearningEnabled = Boolean(statusRes.value.auto_s1_learning_enabled);
        if (Array.isArray(statusRes.value.env_tenant_fields) && statusRes.value.env_tenant_fields.length) {
          envTenantFields = statusRes.value.env_tenant_fields.slice();
        }
        if (statusRes.value.env_scan_running != null) {
          envScanBusy = Boolean(statusRes.value.env_scan_running);
        }
      }
      if (!selectedId && entries.length) {
        selectedId = String(entries[0].id || "");
      } else if (selectedId && !entries.some(function (e) { return String(e.id) === selectedId; })) {
        selectedId = entries.length ? String(entries[0].id || "") : "";
      }
      if (selectedId) {
        fetchRevisions(selectedId);
      }
      const pendingCnt = entries.filter(function (e) { return e.status === "pending"; }).length;
      if (shell) {
        shell.updateNavBadges({ knowledgePending: pendingCnt });
      }
    } catch (err) {
      if (shell) shell.showToast("Failed to load SOC Knowledge: " + err.message);
    } finally {
      loading = false;
      renderAll();
      if (reloadQueued) {
        reloadQueued = false;
        await loadKnowledgeData();
      }
    }
  }

  async function fetchRevisions(entryId) {
    if (!entryId) return;
    try {
      const res = await API.apiFetch("/api/knowledge/" + encodeURIComponent(entryId) + "/revisions");
      revisionsById.set(String(entryId), Array.isArray(res.revisions) ? res.revisions : []);
      if (selectedId === String(entryId) && activeInspTab === "revisions") {
        renderInspector();
      }
    } catch (_err) {}
  }

  async function rebuildSnapshot() {
    try {
      const res = await API.apiFetch("/api/knowledge/snapshot-preview", {
        method: "POST",
        body: { max_chars: 2500 },
      });
      snapshotData = res;
      renderControlsBar();
      renderSnapshotDrawer();
      renderTable();
      if (shell) shell.showToast("Rebuilt Tier 1 Frozen Snapshot (" + (res.chars_used || 0) + " chars).");
    } catch (err) {
      if (shell) shell.showToast("Snapshot rebuild failed: " + err.message);
    }
  }

  async function setLearningMode(mode) {
    const clean = mode === "auto" ? "auto" : "manual";
    try {
      const res = await API.apiFetch("/api/ai/policy", {
        method: "POST",
        body: { learning_mode: clean },
      });
      if (res && res.policy && res.policy.learning_mode) {
        learningMode = res.policy.learning_mode;
      } else {
        learningMode = clean;
      }
      await loadKnowledgeData();
      if (shell) shell.showToast("Self-Learning Mode set to '" + learningMode + "'.");
    } catch (err) {
      if (shell) shell.showToast("Failed to set learning mode: " + err.message);
    }
  }

  async function runGuardScan(text, forEditor) {
    try {
      const res = await API.apiFetch("/api/knowledge/scan", {
        method: "POST",
        body: { text: text || "" },
      });
      const guard = res.guard || {};
      if (forEditor) {
        lastEditorGuardScan = guard;
        renderInspector();
      } else {
        lastGuardScan = guard;
        renderTeachDrawerStatus();
      }
      if (shell) {
        shell.showToast(guard.allowed
          ? "Guard Scan PASS — safe to commit."
          : ("Guard Scan BLOCKED: " + ((guard.blocked_reasons || []).join(", ") || "policy violation")));
      }
      return guard;
    } catch (err) {
      if (shell) shell.showToast("Guard scan error: " + err.message);
      return null;
    }
  }

  async function updateLearningPolicy(patch, toastMsg) {
    try {
      const res = await API.apiFetch("/api/ai/policy", {
        method: "POST",
        body: patch,
      });
      const pol = (res && res.policy) || {};
      if (pol.auto_env_discovery_enabled != null) {
        autoEnvDiscoveryEnabled = Boolean(pol.auto_env_discovery_enabled);
      }
      if (pol.auto_splunk_learning_enabled != null) {
        autoSplunkLearningEnabled = Boolean(pol.auto_splunk_learning_enabled);
      }
      if (pol.auto_s1_learning_enabled != null) {
        autoS1LearningEnabled = Boolean(pol.auto_s1_learning_enabled);
      }
      if (Array.isArray(pol.env_tenant_fields) && pol.env_tenant_fields.length) {
        envTenantFields = pol.env_tenant_fields.slice();
      }
      if (res && res.env_scan_started) {
        envScanBusy = true;
      }
      renderControlsBar();
      await refreshShellStatus();
      if (shell && toastMsg) {
        shell.showToast(toastMsg);
      }
    } catch (err) {
      renderControlsBar();
      if (shell) shell.showToast("Failed to update background learning config: " + err.message);
    }
  }

  async function toggleAutoSplunkLearning(enabled) {
    const patch = { auto_splunk_learning_enabled: Boolean(enabled) };
    if (!enabled && autoEnvDiscoveryEnabled) {
      patch.auto_env_discovery_enabled = false;
    }
    await updateLearningPolicy(
      patch,
      enabled
        ? "Background Splunk Search Learning ENABLED — discovering concrete indexes, tenants, schedules & FP baselines."
        : "Background Splunk Search Learning paused (chat & passive extraction stay active)."
    );
  }

  async function toggleAutoS1Learning(enabled) {
    const patch = { auto_s1_learning_enabled: Boolean(enabled) };
    if (!enabled && autoEnvDiscoveryEnabled) {
      patch.auto_env_discovery_enabled = false;
    }
    await updateLearningPolicy(
      patch,
      enabled
        ? "Background SentinelOne API Learning ENABLED — reviewing agents, installed apps, exclusions & service users."
        : "Background SentinelOne API Learning paused."
    );
  }

  async function saveTenantFieldsConfig(rawText) {
    const parts = String(rawText || "")
      .split(",")
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
    if (!parts.length) {
      if (shell) shell.showToast("Keep at least one tenant/grouping field (e.g., tenant).");
      renderControlsBar();
      return;
    }
    await updateLearningPolicy(
      { env_tenant_fields: parts },
      "Saved tenant auto-detection fields: " + parts.join(", ")
    );
  }

  async function runEnvDiscoveryScan() {
    if (envScanBusy) return;
    envScanBusy = true;
    renderControlsBar();
    renderInspector();
    try {
      const res = await API.apiFetch("/api/knowledge/discover-env", {
        method: "POST",
        body: { earliest: "-7d", max_indexes: 25, sample_fields: true, background: false },
      });
      envMapData = {
        indexes: Array.isArray(res.indexes) ? res.indexes : [],
        report: res.report || null,
        env_scan_running: false,
      };
      activeInspTab = "envmap";
      broadcastKnowledgeUpdate();
      await loadKnowledgeData();
      const idxCnt = Array.isArray(envMapData.indexes) ? envMapData.indexes.length : 0;
      if (shell) {
        shell.showToast("Splunk Environment Scan complete (" + idxCnt + " index map(s) updated).");
      }
    } catch (err) {
      if (shell) shell.showToast("Environment scan failed: " + err.message);
    } finally {
      envScanBusy = false;
      renderControlsBar();
      renderInspector();
    }
  }

  async function cleanupLegacyStubs() {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Prune Legacy Unhelpful Stubs",
        "Remove legacy tool-execution stubs (e.g. 'Executive Summary [Corroborated via:...]') and wildcard 'index=* sourcetype=...' fragments?",
        "Prune Legacy Stubs"
      );
      if (!ok) return;
    }
    try {
      const res = await API.apiFetch("/api/knowledge/cleanup-legacy", { method: "POST", body: {} });
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) {
        shell.showToast(
          "Pruned " + (res.deleted || 0) + " legacy stub(s) / wildcard entry(ies)."
        );
      }
    } catch (err) {
      if (shell) shell.showToast("Legacy cleanup failed: " + err.message);
    }
  }

  async function resetAllKnowledge() {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Reset All SOC Knowledge & Discovered Tenants",
        "Permanently delete ALL knowledge entries, revisions, discovered tenants, and the cached environment scan report?",
        "Reset All Knowledge"
      );
      if (!ok) return;
    }
    try {
      const res = await API.apiFetch("/api/knowledge/reset", { method: "POST", body: {} });
      selectedId = "";
      tenantFilter = "ALL";
      revisionsById.clear();
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) {
        const cl = (res && res.cleared) || {};
        shell.showToast(
          "Reset complete (" + (cl.soc_learnings || 0) + " entries, " + (cl.discovered_tenants || 0) + " tenants cleared)."
        );
      }
    } catch (err) {
      if (shell) shell.showToast("Reset failed: " + err.message);
    }
  }

  async function generateTeachDraftWithAi(isRefine) {
    if (teachAiBusy) return null;
    const noteEl = document.getElementById("teachNoteInp");
    const ctxEl = document.getElementById("teachContextInp");
    const refEl = document.getElementById("teachRefineInp");
    const titleEl = document.getElementById("teachTitleInp");
    const catEl = document.getElementById("teachCatSel");
    const tagsEl = document.getElementById("teachTagsInp");
    const contentEl = document.getElementById("teachContentInp");

    const noteText = (noteEl ? noteEl.value.trim() : "") || (contentEl ? contentEl.value.trim() : "");
    const refText = isRefine && refEl ? refEl.value.trim() : "";
    if (!noteText && !(isRefine && teachLastDraft)) {
      if (shell) shell.showToast("Tell AI what is good, bad, or important first.");
      return null;
    }

    teachAiBusy = true;
    renderTeachDrawerStatus();
    try {
      const prevDraft = isRefine
        ? {
            title: titleEl ? titleEl.value.trim() : (teachLastDraft ? teachLastDraft.title : ""),
            category: catEl ? catEl.value : (teachLastDraft ? teachLastDraft.category : ""),
            tags: (tagsEl ? tagsEl.value : "").split(",").map(function (t) { return t.trim(); }).filter(Boolean),
            content: contentEl ? contentEl.value.trim() : (teachLastDraft ? teachLastDraft.content : ""),
          }
        : null;
      const res = await API.apiFetch("/api/knowledge/draft", {
        method: "POST",
        body: {
          note: noteText,
          disposition: teachDisposition,
          context: ctxEl ? ctxEl.value.trim() : "",
          category_hint: (isRefine && catEl) ? catEl.value : "",
          refinement: refText,
          previous_draft: prevDraft,
        },
      });
      const draft = (res && res.draft) ? res.draft : {};
      teachLastDraft = draft;
      if (titleEl && draft.title) titleEl.value = String(draft.title);
      if (catEl && draft.category && CATEGORIES.includes(draft.category)) catEl.value = draft.category;
      if (tagsEl && Array.isArray(draft.tags)) tagsEl.value = draft.tags.join(", ");
      if (contentEl && draft.content) contentEl.value = String(draft.content);
      const tScopeEl = document.getElementById("teachTenantScopeSel");
      const tIdEl = document.getElementById("teachTenantIdInp");
      if (tScopeEl && tIdEl) {
        if (draft.tenant_id) {
          tScopeEl.value = "tenant";
          tIdEl.value = String(draft.tenant_id);
        } else if (draft.tenant_scope === "global") {
          tScopeEl.value = "global";
          tIdEl.value = "";
        }
      }
      if (isRefine && refEl) refEl.value = "";
      if (res && res.guard) lastGuardScan = res.guard;
      if (shell) {
        shell.showToast(
          draft.ai_generated
            ? "AI generated Title, Category, Tags & Lesson — review or save."
            : "Draft synthesized — review Title, Tags & Lesson before saving."
        );
      }
      return draft;
    } catch (err) {
      if (shell) shell.showToast("AI draft failed: " + err.message);
      return null;
    } finally {
      teachAiBusy = false;
      renderTeachDrawerStatus();
    }
  }

  async function submitManualTeach() {
    const noteEl = document.getElementById("teachNoteInp");
    const ctxEl = document.getElementById("teachContextInp");
    const refEl = document.getElementById("teachRefineInp");
    const titleEl = document.getElementById("teachTitleInp");
    const catEl = document.getElementById("teachCatSel");
    const tagsEl = document.getElementById("teachTagsInp");
    const contentEl = document.getElementById("teachContentInp");

    const noteVal = noteEl ? noteEl.value.trim() : "";
    let content = contentEl ? contentEl.value.trim() : "";
    let title = titleEl ? titleEl.value.trim() : "";
    let tags = (tagsEl ? tagsEl.value : "").split(",").map(function (t) { return t.trim(); }).filter(Boolean);
    const category = catEl ? catEl.value : "environment_fact";
    const tScopeEl = document.getElementById("teachTenantScopeSel");
    const tIdEl = document.getElementById("teachTenantIdInp");
    const rawTScope = tScopeEl ? tScopeEl.value : "auto";
    const rawTid = tIdEl ? tIdEl.value.trim() : "";

    if (!content && !noteVal) {
      if (shell) shell.showToast("Tell the AI what is good or bad first.");
      return;
    }
    const needsAiEnrich = Boolean(!content || !title || !tags.length);

    try {
      const res = await API.apiFetch("/api/knowledge/learn", {
        method: "POST",
        body: {
          title: title,
          note: noteVal,
          content: content || noteVal,
          context: ctxEl ? ctxEl.value.trim() : "",
          disposition: teachDisposition,
          category: needsAiEnrich && !title ? "" : category,
          tags: tags,
          tenant_id: rawTScope === "tenant" ? rawTid : (rawTScope === "auto" && rawTid ? rawTid : ""),
          tenant_scope: rawTScope === "global" ? "global" : (rawTid ? "tenant" : ""),
          ai_enrich: needsAiEnrich,
          actor: "web-analyst",
        },
      });
      if (noteEl) noteEl.value = "";
      if (ctxEl) ctxEl.value = "";
      if (refEl) refEl.value = "";
      if (titleEl) titleEl.value = "";
      if (tagsEl) tagsEl.value = "";
      if (contentEl) contentEl.value = "";
      if (tScopeEl) tScopeEl.value = "auto";
      if (tIdEl) tIdEl.value = "";
      teachLastDraft = null;
      lastGuardScan = null;
      teachDrawerOpen = false;
      if (res && res.entry && res.entry.id) {
        selectedId = String(res.entry.id);
      }
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) shell.showToast("Saved active SOC Knowledge entry.");
    } catch (err) {
      if (shell) shell.showToast("Teach failed: " + err.message);
    }
  }

  async function approveEntry(entryId) {
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entryId) + "/approve", {
        method: "POST",
        body: { actor: "web-analyst" },
      });
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) shell.showToast("Approved entry -> active.");
    } catch (err) {
      if (shell) shell.showToast("Approve failed: " + err.message);
    }
  }

  async function approveAllPending() {
    const pending = entries.filter(function (e) { return e.status === "pending"; });
    if (!pending.length) {
      if (shell) shell.showToast("No pending knowledge entries to approve.");
      return;
    }
    if (shell) {
      const ok = await shell.confirmDouble(
        "Approve All Pending Lessons (" + pending.length + ")",
        "Promote all " + pending.length + " pending knowledge entry/entries to active status?",
        "Approve All (" + pending.length + ")"
      );
      if (!ok) return;
    }
    let okCnt = 0;
    for (const item of pending) {
      try {
        await API.apiFetch("/api/knowledge/" + encodeURIComponent(item.id) + "/approve", {
          method: "POST",
          body: { actor: "web-analyst" },
        });
        okCnt += 1;
      } catch (_err) {}
    }
    broadcastKnowledgeUpdate();
    await refreshShellStatus();
    await loadKnowledgeData();
    if (shell) shell.showToast("Approved " + okCnt + " pending knowledge entry/entries.");
  }

  async function togglePinEntry(entry) {
    try {
      const nextPinned = !Boolean(entry.pinned);
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entry.id) + "/pin", {
        method: "POST",
        body: { pinned: nextPinned, actor: "web-analyst" },
      });
      broadcastKnowledgeUpdate();
      await loadKnowledgeData();
      if (shell) shell.showToast(nextPinned ? "Pinned entry to Tier 1 priority." : "Unpinned entry.");
    } catch (err) {
      if (shell) shell.showToast("Pin toggle failed: " + err.message);
    }
  }

  async function saveEntryEdit(entryId) {
    const tEl = document.getElementById("keEditTitle");
    const cEl = document.getElementById("keEditCat");
    const gEl = document.getElementById("keEditTags");
    const bEl = document.getElementById("keEditContent");
    const tsEl = document.getElementById("keEditTenantScopeSel");
    const tiEl = document.getElementById("keEditTenantIdInp");
    if (!bEl) return;
    const tags = (gEl ? gEl.value : "").split(",").map(function (t) { return t.trim(); }).filter(Boolean);
    const bodyObj = {
      title: tEl ? tEl.value.trim() : undefined,
      category: cEl ? cEl.value : undefined,
      tags: tags,
      content: bEl.value.trim(),
      actor: "web-analyst",
    };
    if (tsEl) {
      const sc = tsEl.value;
      const tid = tiEl ? tiEl.value.trim() : "";
      if (sc === "global") {
        bodyObj.tenant_scope = "global";
        bodyObj.tenant_id = "";
      } else if (sc === "unmapped") {
        bodyObj.tenant_scope = "unmapped";
        bodyObj.tenant_id = "";
      } else {
        bodyObj.tenant_scope = tid ? "tenant" : "unmapped";
        bodyObj.tenant_id = tid;
      }
    }
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entryId) + "/edit", {
        method: "POST",
        body: bodyObj,
      });
      lastEditorGuardScan = null;
      broadcastKnowledgeUpdate();
      await loadKnowledgeData();
      await fetchRevisions(entryId);
      if (shell) shell.showToast("Saved edit & created new revision.");
    } catch (err) {
      if (shell) shell.showToast("Save edit failed: " + err.message);
    }
  }

  async function rollbackEntry(entry) {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Rollback Knowledge Entry (" + entry.id + ")",
        "Roll back '" + (entry.title || entry.id) + "' to its previous revision (status='rolled_back' if initial)?",
        "Rollback Revision"
      );
      if (!ok) return;
    }
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entry.id) + "/rollback", {
        method: "POST",
        body: { actor: "web-analyst" },
      });
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      await fetchRevisions(entry.id);
      if (shell) shell.showToast("Rolled back entry.");
    } catch (err) {
      if (shell) shell.showToast("Rollback failed: " + err.message);
    }
  }

  async function deleteEntry(entry) {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Delete Knowledge Entry (" + entry.id + ")",
        "Permanently delete '" + (entry.title || entry.id) + "' from SOC Knowledge?",
        "Delete Entry"
      );
      if (!ok) return;
    }
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entry.id), {
        method: "DELETE",
      });
      revisionsById.delete(String(entry.id));
      if (selectedId === String(entry.id)) selectedId = "";
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) shell.showToast("Deleted knowledge entry.");
    } catch (err) {
      if (shell) shell.showToast("Delete failed: " + err.message);
    }
  }

  async function reloadBaseFiles() {
    try {
      const res = await API.apiFetch("/api/knowledge/reload-base", { method: "POST", body: {} });
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell) shell.showToast("Reloaded " + (res.count || 0) + " base knowledge file(s).");
    } catch (err) {
      if (shell) shell.showToast("Reload base failed: " + err.message);
    }
  }

  async function reconcileTenantKnowledge() {
    if (reconcileBusy) return;
    reconcileBusy = true;
    renderTenantOverview();
    try {
      const res = await API.apiFetch("/api/knowledge/tenants/reconcile", {
        method: "POST",
        body: { force_recheck: false, strip_speculation: true, actor: "web-analyst" },
      });
      broadcastKnowledgeUpdate();
      await refreshShellStatus();
      await loadKnowledgeData();
      if (shell && res) {
        shell.showToast(
          "Mapped " + (res.mapped_to_tenant || 0) + " to tenants, " + (res.marked_global || 0) + " global (" + (res.updated || 0) + " updated)."
        );
      }
    } catch (err) {
      if (shell) shell.showToast("Tenant reconciliation failed: " + err.message);
    } finally {
      reconcileBusy = false;
      renderTenantOverview();
    }
  }

  async function runRetrievalSimulation(queryStr) {
    const q = String(queryStr || "").trim();
    if (!q) {
      if (shell) shell.showToast("Enter a query to simulate FTS5 retrieval.");
      return;
    }
    lastSimQuery = q;
    const simTenSel = document.getElementById("knowSimTenantSel");
    if (simTenSel) simTenantId = simTenSel.value;
    try {
      const res = await API.apiFetch("/api/knowledge/simulate-retrieval", {
        method: "POST",
        body: { query: q, max_chars: 2200, limit: 8, tenant_id: simTenantId || undefined },
      });
      lastSimResult = res;
      await loadKnowledgeData();
      activeInspTab = "simulator";
      renderInspector();
    } catch (err) {
      if (shell) shell.showToast("Simulation failed: " + err.message);
    }
  }

  function exportKnowledgeJson() {
    const blob = new Blob([JSON.stringify({ learning_mode: learningMode, entries: entries }, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "soclens-knowledge-export.json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    if (shell) shell.showToast("Exported SOC Knowledge JSON (" + entries.length + " entries).");
  }

  function getFilteredEntries() {
    const q = searchQuery.trim().toLowerCase();
    const list = entries.filter(function (e) {
      if (statusChip === "pending" && e.status !== "pending") return false;
      if (statusChip === "active" && e.status !== "active") return false;
      if (statusChip === "pinned" && !e.pinned) return false;
      if (statusChip === "base_seed" && e.source !== "base_seed") return false;
      if (statusChip === "rolled_back" && e.status !== "rolled_back") return false;
      if (statusChip === "blocked" && e.status !== "blocked") return false;
      if (catFilter !== "ALL" && e.category !== catFilter) return false;
      if (srcFilter !== "ALL" && e.source !== srcFilter) return false;
      if (tenantFilter !== "ALL") {
        if (tenantFilter === "__GLOBAL__") {
          if (e.tenant_scope !== "global") return false;
        } else if (tenantFilter === "__UNMAPPED__") {
          if (e.tenant_scope === "global" || (e.tenant_scope === "tenant" && e.tenant_id)) return false;
        } else if (String(e.tenant_id || "").toLowerCase() !== tenantFilter.toLowerCase()) {
          return false;
        }
      }
      if (q) {
        const hay = [
          e.id,
          e.title,
          e.content,
          e.category,
          e.source,
          e.tenant_id || "",
          e.tenant_scope || "",
          Array.isArray(e.tags) ? e.tags.join(" ") : "",
          e.created_by,
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort(function (a, b) {
      if (sortMode === "updated") return (Number(b.updated_at) || 0) - (Number(a.updated_at) || 0);
      if (sortMode === "used") return (Number(b.use_count) || 0) - (Number(a.use_count) || 0);
      if (sortMode === "seen") return (Number(b.seen_count) || 0) - (Number(a.seen_count) || 0);
      // priority: base_seed -> pinned -> -confidence -> id
      const aBase = a.source === "base_seed" ? 0 : 1;
      const bBase = b.source === "base_seed" ? 0 : 1;
      if (aBase !== bBase) return aBase - bBase;
      const aPin = a.pinned ? 0 : 1;
      const bPin = b.pinned ? 0 : 1;
      if (aPin !== bPin) return aPin - bPin;
      const confDiff = (Number(b.confidence) || 0) - (Number(a.confidence) || 0);
      if (confDiff !== 0) return confDiff;
      return String(a.id || "").localeCompare(String(b.id || ""));
    });
    return list;
  }

  function getSelectedEntry() {
    return entries.find(function (e) { return String(e.id) === String(selectedId); }) || null;
  }

  function buildRowMenu(entry) {
    const canApprove = entry.status === "pending" || entry.status === "rolled_back";
    return {
      title: "Knowledge: " + (entry.title || entry.id),
      items: [
        {
          label: "Inspect & Edit (Tab 1)",
          leftParity: true,
          onClick: function () {
            selectedId = String(entry.id);
            activeInspTab = "editor";
            fetchRevisions(entry.id);
            renderTable();
            renderInspector();
          },
        },
        {
          label: "Approve -> Active",
          disabled: !canApprove,
          onClick: function () { approveEntry(entry.id); },
        },
        {
          label: entry.pinned ? "Unpin Entry" : "Pin to Tier 1 Snapshot",
          onClick: function () { togglePinEntry(entry); },
        },
        {
          label: "View Revisions & Rollback (Tab 2)",
          onClick: function () {
            selectedId = String(entry.id);
            activeInspTab = "revisions";
            fetchRevisions(entry.id);
            renderTable();
            renderInspector();
          },
        },
        {
          label: "Simulate Retrieval Match (Tab 3)",
          onClick: function () {
            selectedId = String(entry.id);
            activeInspTab = "simulator";
            lastSimQuery = entry.title || entry.content.slice(0, 60);
            runRetrievalSimulation(lastSimQuery);
          },
        },
        { separator: true },
        {
          label: "Stage in AI Threat Hunt (Alt+1)",
          onClick: function () {
            if (shell) {
              shell.switchView("free-chat", {
                prompt: "Apply this SOC institutional rule and check recent telemetry:\n[" + entry.category + "] " + entry.title + "\n" + entry.content,
              });
            }
          },
        },
        {
          label: "Copy Lesson Body",
          onClick: function () { if (shell) shell.copyText(entry.content || ""); },
        },
        { separator: true },
        {
          label: "Rollback Revision",
          onClick: function () { rollbackEntry(entry); },
        },
        {
          label: "Delete Knowledge Entry",
          danger: true,
          onClick: function () { deleteEntry(entry); },
        },
      ],
    };
  }

  function renderControlsBar() {
    const activeCnt = entries.filter(function (e) { return e.status === "active"; }).length;
    const pendingCnt = entries.filter(function (e) { return e.status === "pending"; }).length;
    const activeBadge = document.getElementById("knowActiveCountBadge");
    if (activeBadge) activeBadge.textContent = activeCnt + " Active";

    const strictAdmin = isStrictAdminMode();
    lastStrictAdmin = strictAdmin;
    const lockTitle = "Admin mode is required to modify self-learning, auto-learn, or scan settings.";

    const modeSel = document.getElementById("knowLearningModeSel");
    if (modeSel) {
      modeSel.value = learningMode;
      modeSel.disabled = !strictAdmin;
      modeSel.title = strictAdmin ? "Select self-learning mode" : lockTitle;
    }

    const lockBadge = document.getElementById("knowAdminLockBadge");
    if (lockBadge) lockBadge.classList.toggle("sl-hidden", strictAdmin);

    const used = Number(snapshotData.chars_used || 0);
    const maxC = Number(snapshotData.max_chars || 2500);
    const pct = Math.min(100, Math.round((used / Math.max(1, maxC)) * 100));
    const bar = document.getElementById("knowFrozenBar");
    if (bar) bar.style.width = pct + "%";
    const lbl = document.getElementById("knowFrozenCharsLbl");
    if (lbl) lbl.textContent = used.toLocaleString() + " / " + maxC.toLocaleString() + " chars";

    const appBtn = document.getElementById("btnApproveAllPending");
    if (appBtn) {
      appBtn.textContent = "Approve Pending (" + pendingCnt + ")";
      appBtn.disabled = pendingCnt === 0;
    }

    const autoSpChk = document.getElementById("chkAutoSplunkLearning");
    if (autoSpChk) {
      autoSpChk.checked = Boolean(autoSplunkLearningEnabled || autoEnvDiscoveryEnabled);
      autoSpChk.disabled = !strictAdmin;
      autoSpChk.title = strictAdmin ? "" : lockTitle;
    }
    const autoS1Chk = document.getElementById("chkAutoS1Learning");
    if (autoS1Chk) {
      autoS1Chk.checked = Boolean(autoS1LearningEnabled || autoEnvDiscoveryEnabled);
      autoS1Chk.disabled = !strictAdmin;
      autoS1Chk.title = strictAdmin ? "" : lockTitle;
    }
    const tenInp = document.getElementById("inpEnvTenantFields");
    if (tenInp) {
      tenInp.disabled = !strictAdmin;
      tenInp.title = strictAdmin ? "" : lockTitle;
    }
    const tenSaveBtn = document.getElementById("btnSaveEnvTenantFields");
    if (tenSaveBtn) {
      tenSaveBtn.disabled = !strictAdmin;
      tenSaveBtn.title = strictAdmin ? "Save tenant fields" : lockTitle;
    }

    const scanBtn = document.getElementById("btnScanSplunkEnv");
    if (scanBtn) {
      scanBtn.disabled = !strictAdmin || envScanBusy;
      scanBtn.title = strictAdmin ? "Run environment discovery scan across Splunk and SentinelOne" : lockTitle;
      scanBtn.textContent = envScanBusy ? "Scanning Env (Splunk + S1)..." : "Scan Env (Splunk + S1)";
    }
  }

  function renderTenantOverview() {
    const panel = document.getElementById("knowTenantOverview");
    if (!panel) return;
    panel.innerHTML = "";

    const ov = tenantOverview && tenantOverview.ok ? tenantOverview : null;
    const sum = (ov && ov.summary) || {
      total_entries: entries.length,
      active_entries: entries.filter(function (e) { return e.status === "active"; }).length,
      pending_entries: entries.filter(function (e) { return e.status === "pending"; }).length,
      tenant_mapped_entries: entries.filter(function (e) { return e.tenant_scope === "tenant" && e.tenant_id; }).length,
      global_entries: entries.filter(function (e) { return e.tenant_scope === "global"; }).length,
      unmapped_entries: entries.filter(function (e) { return e.tenant_scope !== "global" && !(e.tenant_scope === "tenant" && e.tenant_id); }).length,
      mapped_pct: 100,
      stale_entries: 0,
      discovered_tenants_count: 0,
    };
    const tenants = (ov && Array.isArray(ov.tenants)) ? ov.tenants : [];

    const head = el("div", { className: "know-overview-head" });
    const hLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    hLeft.appendChild(el("strong", { style: { fontSize: "12.5px", color: "var(--text-bright)" } }, "Per-Tenant Knowledge Overview"));
    const kpiStrip = el("div", { className: "know-kpi-strip" });
    for (const [lbl, val, cls] of [
      ["Tenants", sum.discovered_tenants_count || tenants.length, "cyan"],
      ["Total", sum.total_entries || 0, ""],
      ["Mapped", (sum.mapped_pct != null ? sum.mapped_pct : 0) + "%", (sum.unmapped_entries > 0 ? "warn" : "ok")],
      ["Global", sum.global_entries || 0, ""],
      ["Unmapped", sum.unmapped_entries || 0, (sum.unmapped_entries > 0 ? "warn" : "ok")],
      ["Pending", sum.pending_entries || 0, (sum.pending_entries > 0 ? "warn" : "")],
      ["Stale >90d", sum.stale_entries || 0, (sum.stale_entries > 0 ? "warn" : "")],
    ]) {
      const kpi = el("span", { className: "know-kpi-pill" + (cls ? " kpi-" + cls : "") }, lbl + ": " + val);
      kpiStrip.appendChild(kpi);
    }
    hLeft.appendChild(kpiStrip);

    const hRight = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
    const strictAdmin = isStrictAdminMode();
    const recBtn = el("button", {
      id: "btnReconcileTenants",
      type: "button",
      className: "btn btn-xs btn-cyan",
      disabled: !strictAdmin || reconcileBusy,
      title: strictAdmin
        ? "Map all unmapped knowledge entries to discovered tenants (or global playbooks) and clean legacy speculation"
        : "Admin mode is required to map/reconcile tenant knowledge.",
    }, reconcileBusy ? "Mapping All..." : "Map All to Tenants");
    recBtn.addEventListener("click", reconcileTenantKnowledge);
    const togBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, overviewCollapsed ? "Expand" : "Collapse");
    togBtn.addEventListener("click", function () {
      overviewCollapsed = !overviewCollapsed;
      renderTenantOverview();
    });
    hRight.appendChild(recBtn);
    hRight.appendChild(togBtn);
    head.appendChild(hLeft);
    head.appendChild(hRight);
    panel.appendChild(head);

    if (overviewCollapsed) return;

    const grid = el("div", { className: "know-tenant-grid" });

    function addCard(idKey, title, sub, activeC, pendC, extraCls, extraMeta) {
      const isAct = tenantFilter === idKey;
      const card = el("button", {
        type: "button",
        className: "know-tenant-card" + (isAct ? " active" : "") + (extraCls ? " " + extraCls : ""),
      });
      const top = el("div", { className: "know-tenant-card-top" });
      top.appendChild(el("strong", null, title));
      top.appendChild(el("span", { className: "know-tenant-counts" }, activeC + " act" + (pendC > 0 ? " • " + pendC + " pend" : "")));
      card.appendChild(top);
      card.appendChild(el("div", { className: "know-tenant-card-sub" }, sub));
      if (extraMeta) {
        card.appendChild(el("div", { className: "know-tenant-card-meta" }, extraMeta));
      }
      card.addEventListener("click", function () {
        tenantFilter = isAct ? "ALL" : idKey;
        const tfSel = document.getElementById("knowTenantFilter");
        if (tfSel) tfSel.value = tenantFilter;
        renderTenantOverview();
        renderTable();
      });
      grid.appendChild(card);
    }

    addCard("ALL", "All Knowledge", "All tenants + global + unmapped", sum.active_entries || 0, sum.pending_entries || 0, "", "");
    const glStats = (ov && ov.global_knowledge) || {};
    addCard("__GLOBAL__", "Global / Shared", "Base seeds & cross-tenant playbooks", glStats.active || 0, glStats.pending || 0, "scope-global", "");
    const unStats = (ov && ov.unmapped_knowledge) || {};
    addCard("__UNMAPPED__", "Unmapped", "Awaiting tenant binding", unStats.active || 0, unStats.pending || 0, (unStats.total || 0) > 0 ? "scope-unmapped" : "", "");

    for (const t of tenants.slice(0, 18)) {
      const tid = String(t.tenant_id || "");
      if (!tid) continue;
      const kn = t.knowledge || {};
      const idxCnt = Array.isArray(t.indexes) ? t.indexes.length : 0;
      const s1Cnt = Array.isArray(t.s1_sites) ? t.s1_sites.length : 0;
      const metaBits = [];
      if (idxCnt) metaBits.push(idxCnt + " idx");
      if (s1Cnt) metaBits.push(s1Cnt + " S1 site");
      if (Array.isArray(t.hosts) && t.hosts.length) metaBits.push(t.hosts.length + " host");
      addCard(
        tid,
        tid,
        (t.tenant_field || "tenant") + " • " + (kn.total || 0) + " entries",
        kn.active || 0,
        kn.pending || 0,
        "",
        metaBits.join(" • ")
      );
    }
    panel.appendChild(grid);
  }

  function renderTenantFilterOptions() {
    const tfSel = document.getElementById("knowTenantFilter");
    if (!tfSel) return;
    const prev = tenantFilter || "ALL";
    tfSel.innerHTML = "";
    tfSel.appendChild(el("option", { value: "ALL" }, "Tenant: All"));
    tfSel.appendChild(el("option", { value: "__GLOBAL__" }, "Global / Shared"));
    tfSel.appendChild(el("option", { value: "__UNMAPPED__" }, "Unmapped Only"));
    const seen = new Set();
    const ovTenants = (tenantOverview && Array.isArray(tenantOverview.tenants)) ? tenantOverview.tenants : [];
    for (const t of ovTenants) {
      const tid = String(t.tenant_id || "").trim();
      if (!tid || seen.has(tid.toLowerCase())) continue;
      seen.add(tid.toLowerCase());
      const cnt = (t.knowledge && t.knowledge.total != null) ? t.knowledge.total : 0;
      tfSel.appendChild(el("option", { value: tid }, tid + " (" + cnt + ")"));
    }
    for (const e of entries) {
      const tid = String(e.tenant_id || "").trim();
      if (!tid || seen.has(tid.toLowerCase())) continue;
      seen.add(tid.toLowerCase());
      tfSel.appendChild(el("option", { value: tid }, tid));
    }
    tfSel.value = prev;
    if (tfSel.value !== prev) {
      tfSel.value = "ALL";
      tenantFilter = "ALL";
    }
  }

  function renderSnapshotDrawer() {
    const drawer = document.getElementById("knowSnapshotDrawer");
    if (!drawer) return;
    drawer.classList.toggle("open", snapshotDrawerOpen);
    const pre = document.getElementById("knowSnapshotPre");
    if (pre) {
      pre.textContent = snapshotData.snapshot_text || "(No active knowledge entries in Tier 1 frozen snapshot yet.)";
    }
  }

  function renderTeachDrawerStatus() {
    const drawer = document.getElementById("knowTeachDrawer");
    if (drawer) drawer.classList.toggle("open", teachDrawerOpen);

    const dispBtns = document.querySelectorAll("[data-teach-disp]");
    for (const btn of dispBtns) {
      btn.classList.toggle("active", btn.getAttribute("data-teach-disp") === teachDisposition);
    }

    const genBtn = document.getElementById("btnTeachAiGenerate");
    if (genBtn) {
      genBtn.disabled = teachAiBusy;
      genBtn.textContent = teachAiBusy ? "AI Drafting…" : "Generate Title, Tags & Lesson with AI";
    }
    const refBtn = document.getElementById("btnTeachAiRefine");
    if (refBtn) {
      refBtn.disabled = teachAiBusy;
      refBtn.textContent = teachAiBusy ? "Refining…" : "Refine Draft with AI";
    }

    const badge = document.getElementById("teachScanVerdictBadge");
    const detailTxt = document.getElementById("teachScanDetailTxt");
    if (!badge || !detailTxt) return;

    if (teachAiBusy) {
      badge.className = "readonly-badge";
      badge.textContent = "AI Drafting…";
      detailTxt.textContent = "Generating clean Title, Category, Tags, and SOC Lesson while redacting sensitive secrets…";
      return;
    }

    if (!lastGuardScan) {
      badge.className = "readonly-badge";
      badge.textContent = teachLastDraft ? "AI Draft Ready" : "AI-First Ready";
      detailTxt.textContent = "Tell the AI what is good/bad above and click Generate — or adjust the AI-drafted Title, Tags, and Body before saving.";
      return;
    }
    if (lastGuardScan.allowed) {
      badge.className = "readonly-badge";
      badge.textContent = "Guard PASS";
      const fCnt = Array.isArray(lastGuardScan.findings) ? lastGuardScan.findings.length : 0;
      detailTxt.textContent = fCnt > 0
        ? ("Allowed with " + fCnt + " secret redaction(s) applied automatically.")
        : "Guard scan passed with 0 policy blocks.";
    } else {
      badge.className = "sev-pill sev-Critical";
      badge.textContent = "Guard BLOCKED";
      detailTxt.textContent = "Blocked reasons: " + ((lastGuardScan.blocked_reasons || []).join("; ") || "unsafe content");
    }
  }

  function renderFilterChips() {
    const wrap = document.getElementById("knowStatusChips");
    if (!wrap) return;
    wrap.innerHTML = "";

    const counts = {
      all: entries.length,
      pending: entries.filter(function (e) { return e.status === "pending"; }).length,
      active: entries.filter(function (e) { return e.status === "active"; }).length,
      pinned: entries.filter(function (e) { return Boolean(e.pinned); }).length,
      base_seed: entries.filter(function (e) { return e.source === "base_seed"; }).length,
      rolled_back: entries.filter(function (e) { return e.status === "rolled_back"; }).length,
      blocked: entries.filter(function (e) { return e.status === "blocked"; }).length,
    };

    for (const c of STATUS_CHIPS) {
      const btn = el("button", {
        type: "button",
        className: "preset-chip" + (statusChip === c.id ? " active" : ""),
      }, c.label + " (" + (counts[c.id] || 0) + ")");
      btn.addEventListener("click", function () {
        statusChip = c.id;
        renderFilterChips();
        renderTable();
      });
      wrap.appendChild(btn);
    }
  }

  function renderTable() {
    const tbody = document.getElementById("knowTableBody");
    const visBadge = document.getElementById("knowVisibleBadge");
    if (!tbody) return;

    const tableWrap = tbody.closest("div");
    const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;
    const list = getFilteredEntries();
    if (visBadge) visBadge.textContent = list.length + " Visible";
    if (window.SOCLensDataGrid && typeof window.SOCLensDataGrid.loadColumnLayouts === "function") {
      window.SOCLensDataGrid.loadColumnLayouts();
    }
    const includedSet = new Set(Array.isArray(snapshotData.included_ids) ? snapshotData.included_ids.map(String) : []);

    tbody.innerHTML = "";
    if (!list.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colSpan: "7", style: { textAlign: "center", padding: "22px", color: "var(--text-muted)" } },
        "No SOC Knowledge entries match the active filters."));
      tbody.appendChild(tr);
      return;
    }

    let focusedRowEl = null;
    for (const entry of list) {
      const eid = String(entry.id || "");
      const isSelected = eid === String(selectedId);
      const tr = el("tr", { className: isSelected ? "focused" : "", "data-know-id": eid });
      if (isSelected) focusedRowEl = tr;

      tr.addEventListener("click", function () {
        selectedId = eid;
        lastEditorGuardScan = null;
        const rows = tbody.querySelectorAll("tr[data-know-id]");
        for (const r of rows) {
          r.classList.toggle("focused", r.getAttribute("data-know-id") === eid);
        }
        fetchRevisions(eid);
        renderInspector();
      });
      if (Ctx) {
        Ctx.attachContextTrigger(tr, function () { return buildRowMenu(entry); });
      }

      // Col 1: Pin button
      const tdPin = el("td");
      const pinBtn = el("button", {
        type: "button",
        className: "know-pin-btn" + (entry.pinned ? " pinned" : ""),
        title: entry.pinned ? "Unpin entry" : "Pin entry to Tier 1 snapshot",
      }, entry.pinned ? "\uD83D\uDCCC" : "\u2606");
      pinBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        togglePinEntry(entry);
      });
      tdPin.appendChild(pinBtn);
      tr.appendChild(tdPin);

      // Col 2: ID / Category + T1 badge
      const tdCat = el("td");
      const idRow = el("div", { style: { display: "flex", alignItems: "center", gap: "4px", flexWrap: "wrap" } });
      idRow.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", fontSize: "10.2px", color: "var(--text-muted)" } }, eid.slice(0, 12)));
      if (includedSet.has(eid)) {
        idRow.appendChild(el("span", { className: "stage-tag", title: "Included in Tier 1 Frozen Snapshot" }, "T1"));
      }
      tdCat.appendChild(idRow);
      tdCat.appendChild(el("span", { className: "know-cat-pill kcat-" + (entry.category || "environment_fact") },
        entry.category || "environment_fact"));
      const tScope = String(entry.tenant_scope || "unmapped").toLowerCase();
      const tId = String(entry.tenant_id || "").trim();
      if (tScope === "tenant" && tId) {
        tdCat.appendChild(el("div", { style: { marginTop: "3px" } }, null));
        tdCat.lastChild.appendChild(el("span", { className: "know-tenant-pill", title: "Bound to tenant " + tId },
          (entry.tenant_field || "tenant") + ": " + tId));
      } else if (tScope === "global") {
        tdCat.appendChild(el("div", { style: { marginTop: "3px" } }, null));
        tdCat.lastChild.appendChild(el("span", { className: "know-tenant-pill global", title: "Global / shared across tenants" }, "GLOBAL"));
      } else {
        tdCat.appendChild(el("div", { style: { marginTop: "3px" } }, null));
        tdCat.lastChild.appendChild(el("span", { className: "know-tenant-pill unmapped", title: "Not yet mapped to a tenant" }, "UNMAPPED"));
      }
      tr.appendChild(tdCat);

      // Col 3: Title, Tags & Summary
      const tdMain = el("td");
      tdMain.appendChild(el("div", { style: { fontWeight: "700", color: "var(--text-bright)" } }, entry.title || "Untitled"));
      const snippet = String(entry.content || "").slice(0, 140) + (String(entry.content || "").length > 140 ? "..." : "");
      tdMain.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" } }, snippet));
      if (Array.isArray(entry.tags) && entry.tags.length) {
        const tagWrap = el("div", { style: { marginTop: "3px" } });
        for (const t of entry.tags.slice(0, 6)) {
          tagWrap.appendChild(el("span", { className: "wl-ctx-kv" }, String(t)));
        }
        tdMain.appendChild(tagWrap);
      }
      tr.appendChild(tdMain);

      // Col 4: Source
      const tdSrc = el("td");
      tdSrc.appendChild(el("span", { className: "ksrc-pill" }, entry.source || "manual_learn"));
      tdSrc.appendChild(el("div", { style: { fontSize: "9.8px", color: "var(--text-dim)", marginTop: "2px" } }, entry.created_by || "\u2014"));
      tr.appendChild(tdSrc);

      // Col 5: Status
      const tdSt = el("td");
      tdSt.appendChild(el("span", { className: "know-cat-pill kst-" + (entry.status || "pending") }, entry.status || "pending"));
      tr.appendChild(tdSt);

      // Col 6: Conf • S / U
      const tdStats = el("td", { style: { fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--text-muted)" } });
      const confPct = Math.round((Number(entry.confidence) || 0) * 100);
      tdStats.textContent = confPct + "% \u2022 S:" + (entry.seen_count != null ? entry.seen_count : 0) + " / U:" + (entry.use_count != null ? entry.use_count : 0);
      tr.appendChild(tdStats);

      // Col 7: Actions + parity
      const tdAct = el("td");
      const actWrap = el("div", { style: { display: "flex", gap: "4px", alignItems: "center", flexWrap: "wrap" } });
      if (isAdminMode()) {
        if (entry.status === "pending" || entry.status === "rolled_back") {
          const appBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Approve");
          appBtn.addEventListener("click", function (ev) {
            ev.stopPropagation();
            approveEntry(entry.id);
          });
          actWrap.appendChild(appBtn);
        }
        const delBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", title: "Delete entry" }, "Del");
        delBtn.addEventListener("click", function (ev) {
          ev.stopPropagation();
          deleteEntry(entry);
        });
        actWrap.appendChild(delBtn);
      } else {
        actWrap.appendChild(el("span", { className: "kbd" }, "READ-ONLY"));
      }
      if (Ctx && isAdminMode()) {
        actWrap.appendChild(Ctx.createParityButton(function () { return buildRowMenu(entry); }));
      }
      tdAct.appendChild(actWrap);
      tr.appendChild(tdAct);

      tbody.appendChild(tr);
    }

    if (pendingScrollToSelected && focusedRowEl) {
      pendingScrollToSelected = false;
      focusedRowEl.scrollIntoView({ block: "nearest" });
    } else if (tableWrap) {
      tableWrap.scrollTop = savedScrollTop;
    }
  }

  function renderInspector() {
    const titleEl = document.getElementById("knowInspectorTitle");
    const body = document.getElementById("knowInspectorBody");
    if (!body) return;

    const tabs = document.querySelectorAll("#knowInspectorTabs .insp-tab");
    for (const tb of tabs) {
      tb.classList.toggle("active", tb.getAttribute("data-knowtab") === activeInspTab);
    }

    const entry = getSelectedEntry();
    if (titleEl) {
      titleEl.textContent = entry
        ? ("Knowledge Inspector — " + (entry.title || entry.id))
        : "Knowledge Entry Inspector";
    }

    body.innerHTML = "";

    if (activeInspTab === "simulator") {
      const simCard = el("div", { className: "es-context-card" });
      simCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
        "Tier 2 FTS5 Retrieval Simulator (POST /api/knowledge/simulate-retrieval)"));
      simCard.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "Simulates SOCLearningManager.match_relevant_entries(query, max_chars=2200, limit=8). Note: matching increments use_count in SQLite."));
      const simRow = el("div", { style: { display: "flex", gap: "6px", marginTop: "6px", flexWrap: "wrap" } });
      const simInp = el("input", {
        id: "knowSimInp",
        type: "text",
        className: "input",
        style: { flex: "1 1 200px" },
        value: lastSimQuery,
        placeholder: "Enter triage query, host, tool name, or IOC...",
      });
      const simTenSel = el("select", { id: "knowSimTenantSel", className: "select", style: { width: "160px" } });
      simTenSel.appendChild(el("option", { value: "" }, "Tenant: All / Global"));
      const ovT = (tenantOverview && Array.isArray(tenantOverview.tenants)) ? tenantOverview.tenants : [];
      for (const t of ovT) {
        const tid = String(t.tenant_id || "").trim();
        if (tid) simTenSel.appendChild(el("option", { value: tid, selected: simTenantId === tid }, "Tenant: " + tid));
      }
      simTenSel.addEventListener("change", function () { simTenantId = simTenSel.value; });
      const simBtn = el("button", { type: "button", className: "btn btn-sm btn-cyan" }, "Simulate Match");
      simBtn.addEventListener("click", function () { runRetrievalSimulation(simInp.value); });
      simInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") runRetrievalSimulation(simInp.value);
      });
      simRow.appendChild(simInp);
      simRow.appendChild(simTenSel);
      simRow.appendChild(simBtn);
      simCard.appendChild(simRow);
      body.appendChild(simCard);

      if (lastSimResult) {
        const includedSet = new Set(Array.isArray(snapshotData.included_ids) ? snapshotData.included_ids.map(String) : []);
        const summary = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } });
        summary.appendChild(el("span", { className: "readonly-badge" },
          "Matched " + (lastSimResult.count || 0) + " entries (" + (lastSimResult.total_chars || 0) + " / " + (lastSimResult.max_chars || 2200) + " chars)"));
        body.appendChild(summary);

        const matched = Array.isArray(lastSimResult.entries) ? lastSimResult.entries : [];
        if (!matched.length) {
          body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
            "No active knowledge entries matched query \"" + lastSimResult.query + "\"."));
        } else {
          for (const m of matched) {
            const card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr auto" } });
            const left = el("div");
            const top = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" } });
            top.appendChild(el("span", { className: "stage-tag" },
              includedSet.has(String(m.id)) ? "Tier 1 + Tier 2" : "Tier 2 Dynamic"));
            top.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, m.title || m.id));
            left.appendChild(top);
            left.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "3px" } }, m.content || ""));
            const right = el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--cyan)" } },
              "use_count: " + (m.use_count != null ? m.use_count : 0));
            card.appendChild(left);
            card.appendChild(right);
            body.appendChild(card);
          }
        }
      }
      return;
    }

    if (activeInspTab === "seed") {
      const topCard = el("div", { className: "es-context-card", style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" } });
      const info = el("div");
      info.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
        "Workspace Base Seed Files (BASE_ENVIRONMENT.md & playbooks/*.md)"));
      info.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "Derived live from entries with source=\"base_seed\" in SQLite."));
      const relBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Reload Base Files Now");
      relBtn.addEventListener("click", reloadBaseFiles);
      topCard.appendChild(info);
      topCard.appendChild(relBtn);
      body.appendChild(topCard);

      const seeds = entries.filter(function (e) { return e.source === "base_seed"; });
      if (!seeds.length) {
        body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
          "No base_seed entries loaded yet. Click 'Reload Base Files Now' to seed from .soclens_cache/knowledge/."));
      } else {
        for (const s of seeds) {
          const seedPath = (Array.isArray(s.tags) ? s.tags.find(function (t) { return t !== "base_seed"; }) : null) || s.title;
          const card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
          const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" } });
          head.appendChild(el("strong", { style: { color: "var(--text-bright)", fontFamily: "var(--font-mono)" } }, seedPath || s.title));
          head.appendChild(el("span", { className: "know-cat-pill kcat-" + (s.category || "playbook") }, s.category || "playbook"));
          card.appendChild(head);
          card.appendChild(el("div", { style: { fontSize: "10px", color: "var(--text-dim)" } }, "Updated: " + formatEpochUtc(s.updated_at)));
          card.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "140px" } }, s.content || ""));
          body.appendChild(card);
        }
      }
      return;
    }

    if (activeInspTab === "envmap") {
      const report = (envMapData && envMapData.report) || null;
      const indexes = (envMapData && Array.isArray(envMapData.indexes)) ? envMapData.indexes : [];

      const topCard = el("div", {
        className: "es-context-card",
        style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" },
      });
      const info = el("div");
      info.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
        "Environment Map (Splunk Indexes, Tenants, SentinelOne Fleet & FP Baselines)"));
      const statsParts = [];
      statsParts.push(indexes.length + " Concrete Index(es)");
      if (report) {
        const stTotal = report.sourcetypes_mapped != null ? report.sourcetypes_mapped : (report.sourcetype_count || 0);
        statsParts.push(stTotal + " Sourcetype(s)");
        const tsScan = report.last_scan_at || report.scanned_at;
        if (tsScan) statsParts.push("Last Scan: " + formatEpochUtc(tsScan));
        const discTenants = Array.isArray(report.discovered_tenants) ? report.discovered_tenants : [];
        if (discTenants.length > 0) statsParts.push(discTenants.length + " Tenant(s)");
        const discEnts = Array.isArray(report.discovered_entities) ? report.discovered_entities : [];
        if (discEnts.length > 0) statsParts.push(discEnts.length + " Entity Profile(s)");
        const s1Sum = report.s1_summary || null;
        if (s1Sum && (s1Sum.agents_count || s1Sum.applications_count || s1Sum.sites_count)) {
          statsParts.push("S1: " + (s1Sum.agents_count || 0) + " agent(s), " + (s1Sum.applications_count || 0) + " app(s)");
        }
      }
      info.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        statsParts.join(" \u2022 ") + " \u2022 Tenant Fields: " + envTenantFields.join(", ")));
      const envScanBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-cyan",
        disabled: !isStrictAdminMode() || envScanBusy,
        title: isStrictAdminMode() ? "Run environment discovery scan" : "Admin mode is required to run environment discovery scans.",
      }, envScanBusy ? "Scanning Env (Splunk + S1)..." : "Scan Env Now (Splunk + S1)");
      envScanBtn.addEventListener("click", runEnvDiscoveryScan);
      topCard.appendChild(info);
      topCard.appendChild(envScanBtn);
      body.appendChild(topCard);

      const ovTenantsList = (tenantOverview && Array.isArray(tenantOverview.tenants)) ? tenantOverview.tenants : [];
      if (ovTenantsList.length > 0) {
        const filteredTenants = (tenantFilter !== "ALL" && tenantFilter !== "__GLOBAL__" && tenantFilter !== "__UNMAPPED__")
          ? ovTenantsList.filter(function (t) { return String(t.tenant_id || "").toLowerCase() === tenantFilter.toLowerCase(); })
          : ovTenantsList;
        const tenCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        tenCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
          "Per-Tenant Knowledge & Environment Map (" + filteredTenants.length + ")"));
        for (const ten of filteredTenants.slice(0, 25)) {
          if (!ten) continue;
          const tid = String(ten.tenant_id || "");
          const kn = ten.knowledge || {};
          const tBox = el("div", { style: { marginTop: "8px", paddingTop: "7px", borderTop: "1px solid var(--border)" } });
          const tHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
          tHead.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "11.8px" } },
            (ten.tenant_field || "tenant") + "=" + tid + " (" + (kn.total || 0) + " knowledge entries)"));
          const tActs = el("div", { style: { display: "flex", gap: "5px" } });
          const fBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Filter Table");
          fBtn.addEventListener("click", function () {
            tenantFilter = tid;
            const tfSel = document.getElementById("knowTenantFilter");
            if (tfSel) tfSel.value = tid;
            renderTenantOverview();
            renderTable();
          });
          const hBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Hunt Tenant ->");
          hBtn.addEventListener("click", function () {
            if (shell) {
              shell.switchView("free-chat", {
                prompt: "Investigate recent telemetry and open findings for tenant " + (ten.tenant_field || "tenant") + "=" + tid + ".",
              });
            }
          });
          tActs.appendChild(fBtn);
          tActs.appendChild(hBtn);
          tHead.appendChild(tActs);
          tBox.appendChild(tHead);

          const bits = [];
          if (Array.isArray(ten.indexes) && ten.indexes.length) bits.push("indexes=" + ten.indexes.join(", "));
          if (Array.isArray(ten.s1_sites) && ten.s1_sites.length) bits.push("s1_sites=" + ten.s1_sites.join(", "));
          if (Array.isArray(ten.roles) && ten.roles.length) bits.push("roles=" + ten.roles.join(", "));
          if (Array.isArray(ten.hosts) && ten.hosts.length) bits.push("hosts=" + ten.hosts.slice(0, 6).join(", "));
          if (Array.isArray(ten.users) && ten.users.length) bits.push("accounts=" + ten.users.slice(0, 6).join(", "));
          if (bits.length) {
            tBox.appendChild(el("div", { style: { fontSize: "10.8px", color: "var(--text-muted)", marginTop: "3px" } }, bits.join(" | ")));
          }

          const tEntries = entries.filter(function (e) {
            return String(e.tenant_id || "").toLowerCase() === tid.toLowerCase();
          });
          if (tEntries.length) {
            const eWrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "3px", marginTop: "4px" } });
            for (const te of tEntries.slice(0, 8)) {
              const eBtn = el("button", {
                type: "button",
                className: "btn btn-xs btn-ghost",
                style: { textAlign: "left", justifyContent: "flex-start" },
              }, "[" + (te.status || "active") + " • " + (te.category || "fact") + "] " + (te.title || te.id));
              eBtn.addEventListener("click", function () {
                selectedId = String(te.id);
                activeInspTab = "editor";
                fetchRevisions(te.id);
                renderTable();
                renderInspector();
              });
              eWrap.appendChild(eBtn);
            }
            tBox.appendChild(eWrap);
          }
          tenCard.appendChild(tBox);
        }
        body.appendChild(tenCard);
      } else if (report && Array.isArray(report.discovered_tenants) && report.discovered_tenants.length > 0) {
        const tenCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        tenCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
          "Auto-Detected Tenant Environments (" + report.discovered_tenants.length + ")"));
        for (const ten of report.discovered_tenants.slice(0, 20)) {
          if (!ten) continue;
          const tLine = el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } });
          const labelTxt = (ten.field || "tenant") + "=" + (ten.value || "");
          tLine.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, labelTxt + ": "));
          const bits = [];
          if (Array.isArray(ten.indexes) && ten.indexes.length) bits.push("indexes=" + ten.indexes.join(", "));
          if (Array.isArray(ten.sources) && ten.sources.length) bits.push("sources=" + ten.sources.slice(0, 4).join(", "));
          if (Array.isArray(ten.roles) && ten.roles.length) bits.push("baselines=" + ten.roles.join(", "));
          if (Array.isArray(ten.hosts) && ten.hosts.length) bits.push("hosts=" + ten.hosts.slice(0, 5).join(", "));
          if (Array.isArray(ten.users) && ten.users.length) bits.push("accounts=" + ten.users.slice(0, 5).join(", "));
          tLine.appendChild(document.createTextNode(bits.join(" | ") || "Observed in telemetry"));
          tenCard.appendChild(tLine);
        }
        body.appendChild(tenCard);
      }

      if (report && report.s1_summary && (report.s1_summary.agents_count || report.s1_summary.applications_count || report.s1_summary.exclusions_count || report.s1_summary.sites_count)) {
        const s1 = report.s1_summary;
        const s1Card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        s1Card.appendChild(el("strong", { style: { color: "var(--cyan)" } },
          "SentinelOne API Deep Baseline"));
        s1Card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } },
          "Sites: " + (s1.sites_count || 0) + " \u2022 Agents: " + (s1.agents_count || 0)
          + " \u2022 Installed Apps: " + (s1.applications_count || 0)
          + " \u2022 Exclusions: " + (s1.exclusions_count || 0)
          + " \u2022 Benign Threats Reviewed: " + (s1.benign_threats_reviewed || 0)));
        body.appendChild(s1Card);
      }

      if (report && Array.isArray(report.unmapped_data) && report.unmapped_data.length > 0) {
        const unmCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        unmCard.appendChild(el("strong", { style: { color: "var(--warn)" } },
          "Unmapped Tenant / Grouping Fields Detected"));
        const chipWrap = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "5px", alignItems: "center" } });
        const seenUnmapped = new Set();
        for (const uItem of report.unmapped_data.slice(0, 15)) {
          const candList = (uItem && Array.isArray(uItem.unmapped_candidate_fields))
            ? uItem.unmapped_candidate_fields
            : (typeof uItem === "string" ? [uItem] : (uItem && uItem.field ? [String(uItem.field)] : []));
          const uSrc = uItem && (uItem.index || uItem.source) ? String(uItem.index || uItem.source) : "";
          for (const rawName of candList) {
            const fname = String(rawName || "").trim();
            if (!fname || seenUnmapped.has(fname.toLowerCase())) continue;
            seenUnmapped.add(fname.toLowerCase());
            const addBtn = el("button", {
              type: "button",
              className: "btn btn-xs btn-ghost",
              title: "Add " + fname + (uSrc ? " (from " + uSrc + ")" : "") + " to Tenant Auto-Detection Fields",
            }, "+ Map \"" + fname + "\"" + (uSrc ? " (" + uSrc + ")" : ""));
            addBtn.addEventListener("click", function () {
              if (!envTenantFields.some(function (f) { return f.toLowerCase() === fname.toLowerCase(); })) {
                saveTenantFieldsConfig(envTenantFields.concat([fname]).join(", "));
              }
            });
            chipWrap.appendChild(addBtn);
          }
        }
        unmCard.appendChild(chipWrap);
        body.appendChild(unmCard);
      }

      if (report && report.ticket_fp_summary && Array.isArray(report.ticket_fp_summary.top_noisy_rules) && report.ticket_fp_summary.top_noisy_rules.length > 0) {
        const fpCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        fpCard.appendChild(el("strong", { style: { color: "var(--ok)" } },
          "Historical Ticket False-Positive / Noise Rules (" + (report.ticket_fp_summary.alerts_reviewed || 0) + " reviewed)"));
        for (const r of report.ticket_fp_summary.top_noisy_rules.slice(0, 10)) {
          fpCard.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "3px" } },
            (r.rule || "Rule") + (r.tenant ? " (" + r.tenant + ")" : "") + " \u2014 " + (r.count || 0) + " occurrence(s)"));
        }
        body.appendChild(fpCard);
      }

      if (report && Array.isArray(report.discovered_entities) && report.discovered_entities.length > 0) {
        const profCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        profCard.appendChild(el("strong", { style: { color: "var(--cyan)" } },
          "Discovered SOC Operational Entities"));
        const byRole = new Map();
        for (const ent of report.discovered_entities) {
          if (!ent) continue;
          const lbl = String(ent.role_label || ent.role || "Entity");
          if (!byRole.has(lbl)) byRole.set(lbl, []);
          const schedVal = ent.schedule_hint || ent.schedule || "";
          const suffix = schedVal ? " (" + schedVal + ")" : "";
          byRole.get(lbl).push(String(ent.name || "") + suffix);
        }
        for (const [roleLbl, names] of byRole.entries()) {
          const row = el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } });
          row.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, roleLbl + ": "));
          row.appendChild(document.createTextNode(names.filter(Boolean).slice(0, 12).join(", ")));
          profCard.appendChild(row);
        }
        body.appendChild(profCard);
      }

      if (!indexes.length) {
        body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
          "No Splunk indexes mapped yet. Click 'Scan Env Now' or enable 'Auto-Learn Splunk' to discover concrete indexes first and sourcetypes beneath each index."));
      } else {
        for (const item of indexes) {
          const card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
          const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "6px" } });
          head.appendChild(el("strong", { style: { color: "var(--text-bright)", fontFamily: "var(--font-mono)" } },
            "index=" + (item.index || "unknown")));
          const sts = Array.isArray(item.sourcetypes) ? item.sourcetypes : [];
          head.appendChild(el("span", { className: "readonly-badge" },
            sts.length + " sourcetype(s) • " + (item.entry_status || "active")));
          card.appendChild(head);

          if (sts.length) {
            const stWrap = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", marginTop: "5px" } });
            for (const st of sts.slice(0, 20)) {
              stWrap.appendChild(el("span", { className: "stage-tag" },
                (typeof st === "string") ? st : (st.sourcetype || String(st))));
            }
            card.appendChild(stWrap);
          }
          if (item.content) {
            card.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "120px", marginTop: "6px" } }, item.content));
          }
          body.appendChild(card);
        }
      }
      return;
    }

    if (activeInspTab === "entity_graph") {
      if (window.SOCLensEntityGraphPanel) {
        window.SOCLensEntityGraphPanel.mount(body, { canMutate: isAdminMode() });
      }
      return;
    }

    if (activeInspTab === "query_opt") {
      if (window.SOCLensQueryOptimizationPanel) {
        window.SOCLensQueryOptimizationPanel.mount(body, { canMutate: isAdminMode() });
      }
      return;
    }

    if (!entry) {
      body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
        "Select a SOC Knowledge entry on the left to inspect, edit, guard-scan, or view revisions."));
      return;
    }

    if (activeInspTab === "revisions") {
      const revs = revisionsById.get(String(entry.id)) || [];
      const topBar = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
      topBar.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
        "Immutable Revision History (" + revs.length + " revisions)"));
      const rbBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Rollback Revision");
      rbBtn.addEventListener("click", function () { rollbackEntry(entry); });
      topBar.appendChild(rbBtn);
      body.appendChild(topBar);

      if (!revs.length) {
        body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
          "No revision rows recorded for this entry yet."));
      } else {
        for (const rev of revs) {
          const card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
          const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "6px" } });
          head.appendChild(el("strong", { style: { color: "var(--accent-soft)", fontFamily: "var(--font-mono)" } },
            "Rev #" + rev.revision_no + " • " + (rev.action || "edit")));
          head.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-dim)" } },
            (rev.actor || "system") + " • " + formatEpochUtc(rev.created_at)));
          card.appendChild(head);
          card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
            "Status transition: " + (rev.previous_status || "\u2014") + " -> " + (rev.new_status || "\u2014")));
          if (rev.previous_content) {
            card.appendChild(el("div", { style: { fontSize: "10px", color: "var(--text-dim)" } }, "Previous Content:"));
            card.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "90px" } }, rev.previous_content));
          }
          if (rev.new_content) {
            card.appendChild(el("div", { style: { fontSize: "10px", color: "var(--cyan)" } }, "New Content:"));
            card.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "110px" } }, rev.new_content));
          }
          body.appendChild(card);
        }
      }
      return;
    }

    // Tab 1: Editor & Guard
    const includedSet = new Set(Array.isArray(snapshotData.included_ids) ? snapshotData.included_ids.map(String) : []);
    let tierLabel = "Excluded (not active)";
    if (includedSet.has(String(entry.id))) {
      tierLabel = "Tier 1 Frozen + Tier 2 FTS5";
    } else if (entry.status === "active") {
      tierLabel = "Tier 2 FTS5 Dynamic";
    }

    const kvGrid = el("div", { className: "log-inline-grid" });
    function addKv(k, v) {
      const c = el("div", { className: "log-kv" });
      c.appendChild(el("div", { className: "log-kv-k" }, k));
      c.appendChild(el("div", { className: "log-kv-v" }, v || "\u2014"));
      kvGrid.appendChild(c);
    }
    addKv("ID", entry.id);
    addKv("Prompt Injection Tier", tierLabel);
    addKv("Source / Author", (entry.source || "") + " / " + (entry.created_by || ""));
    const knowTzLbl = (shell && typeof shell.getTimezoneLabel === "function") ? shell.getTimezoneLabel() : "EST";
    addKv("Updated (" + knowTzLbl + ")", formatEpochUtc(entry.updated_at));
    body.appendChild(kvGrid);

    const form = el("div", { className: "form-2col" });
    const titleFg = el("div", { className: "field-group" });
    titleFg.appendChild(el("label", { className: "field-label" }, "Lesson Title"));
    titleFg.appendChild(el("input", { id: "keEditTitle", type: "text", className: "input", value: entry.title || "" }));
    form.appendChild(titleFg);

    const catFg = el("div", { className: "field-group" });
    catFg.appendChild(el("label", { className: "field-label" }, "Category"));
    const catSel = el("select", { id: "keEditCat", className: "select" });
    for (const c of CATEGORIES) {
      catSel.appendChild(el("option", { value: c, selected: c === entry.category }, c));
    }
    catFg.appendChild(catSel);
    form.appendChild(catFg);
    body.appendChild(form);

    const tagsFg = el("div", { className: "field-group" });
    tagsFg.appendChild(el("label", { className: "field-label" }, "Tags (comma-separated)"));
    tagsFg.appendChild(el("input", {
      id: "keEditTags",
      type: "text",
      className: "input",
      value: Array.isArray(entry.tags) ? entry.tags.join(", ") : "",
    }));
    body.appendChild(tagsFg);

    const tenEditGrid = el("div", { className: "form-2col" });
    const tsFg = el("div", { className: "field-group" });
    tsFg.appendChild(el("label", { className: "field-label" }, "Tenant Scope"));
    const tsSel = el("select", { id: "keEditTenantScopeSel", className: "select" });
    const curScope = entry.tenant_id ? "tenant" : (entry.tenant_scope === "global" ? "global" : "unmapped");
    for (const [sv, sl] of [
      ["tenant", "Tenant-Scoped (Isolated)"],
      ["global", "Global / Shared (Cross-Tenant)"],
      ["unmapped", "Unmapped"],
    ]) {
      tsSel.appendChild(el("option", { value: sv, selected: curScope === sv }, sl));
    }
    tsFg.appendChild(tsSel);
    tenEditGrid.appendChild(tsFg);

    const tiFg = el("div", { className: "field-group" });
    tiFg.appendChild(el("label", { className: "field-label" }, "Bound Tenant ID"));
    tiFg.appendChild(el("input", {
      id: "keEditTenantIdInp",
      type: "text",
      className: "input",
      value: entry.tenant_id || "",
      placeholder: "e.g. 1042 or acme (blank if global)",
    }));
    tenEditGrid.appendChild(tiFg);
    body.appendChild(tenEditGrid);

    const contentFg = el("div", { className: "field-group" });
    contentFg.appendChild(el("label", { className: "field-label" }, "Knowledge Body"));
    const contentTa = el("textarea", {
      id: "keEditContent",
      className: "textarea",
      style: { height: "120px" },
    }, entry.content || "");
    contentFg.appendChild(contentTa);
    body.appendChild(contentFg);

    if (lastEditorGuardScan) {
      const gBanner = el("div", {
        id: "keGuardBanner",
        className: lastEditorGuardScan.allowed ? "es-context-card" : "guardrail-s1-banner",
      });
      gBanner.appendChild(el("strong", {
        style: { color: lastEditorGuardScan.allowed ? "var(--ok-bright)" : "var(--danger-bright)" },
      }, lastEditorGuardScan.allowed ? "Guard Scan: PASS" : "Guard Scan: BLOCKED"));
      if (Array.isArray(lastEditorGuardScan.blocked_reasons) && lastEditorGuardScan.blocked_reasons.length) {
        gBanner.appendChild(el("div", { style: { fontSize: "11px" } }, lastEditorGuardScan.blocked_reasons.join("; ")));
      }
      body.appendChild(gBanner);
    }

    const actionBar = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
    if (isAdminMode()) {
      const scanBtn = el("button", { type: "button", className: "btn btn-xs btn-accent-outline" }, "Scan Text");
      scanBtn.addEventListener("click", function () { runGuardScan(contentTa.value, true); });

      const saveBtn = el("button", { type: "button", className: "btn btn-sm btn-primary" }, "Save Edit & Revision");
      saveBtn.addEventListener("click", function () { saveEntryEdit(entry.id); });

      actionBar.appendChild(scanBtn);
      actionBar.appendChild(saveBtn);

      if (entry.status === "pending" || entry.status === "rolled_back") {
        const appBtn = el("button", { type: "button", className: "btn btn-sm btn-ok" }, "Approve -> Active");
        appBtn.addEventListener("click", function () { approveEntry(entry.id); });
        actionBar.appendChild(appBtn);
      }

      const pinBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, entry.pinned ? "Unpin" : "Pin to Tier 1");
      pinBtn.addEventListener("click", function () { togglePinEntry(entry); });
      actionBar.appendChild(pinBtn);
    } else {
      actionBar.appendChild(el("span", { className: "kbd" }, "Read-only for analysts — use '+ Teach / New Lesson' to submit new knowledge."));
    }

    const rbBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Rollback");
    rbBtn.addEventListener("click", function () { rollbackEntry(entry); });
    actionBar.appendChild(rbBtn);

    const delBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Delete");
    delBtn.addEventListener("click", function () { deleteEntry(entry); });
    actionBar.appendChild(delBtn);

    body.appendChild(actionBar);
  }

  function renderAll() {
    renderControlsBar();
    renderTenantOverview();
    renderSnapshotDrawer();
    renderTeachDrawerStatus();
    renderFilterChips();
    renderTenantFilterOptions();
    renderTable();
    renderInspector();
  }

  function buildShellDom() {
    const root = document.getElementById("view-knowledge");
    if (!root) return;
    root.innerHTML = "";

    const wrap = el("div", { className: "know-shell" });

    // Collapsible architecture explainer
    const details = el("details", { id: "knowArchDetails", className: "brand-arch-details" });
    const sum = el("summary");
    sum.appendChild(el("span", null, "Grounded SOC Knowledge & Self-Learning Engine (agent_learning.py + agent_guards.py + /api/knowledge/*)"));
    sum.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--text-muted)" } },
      "SQLite FTS5 + Revisions • Click to Expand/Collapse"));
    details.appendChild(sum);

    const archGrid = el("div", { className: "brand-arch-grid" });
    for (const [h, desc] of [
      ["1. 4 Sources & 6 Grounded Categories", "Sources: base_seed, passive_discovery, manual_learn, ai_takeaway. Categories: environment_fact, playbook, escalation_rule, benign_tool, watchlist, takeaway."],
      ["2. Governance Mode (manual vs auto)", "manual stages passive discoveries & takeaways as pending; auto promotes when confidence >= 0.80 or seen_count >= 2. Pinned entries lock against overwrites."],
      ["3. Guard Scan & Revision Rollback", "POST /api/knowledge/scan checks lessons before commit, redacts secrets, and writes immutable SOCLearningRevision history."],
      ["4. Two-Tier AI Context Injection", "Tier 1 Frozen Snapshot (2,500 chars) preserves prompt KV cache; Tier 2 FTS5 retrieval (2,200 chars) matches per-query context."],
    ]) {
      const step = el("div", { className: "brand-arch-step" });
      step.appendChild(el("strong", null, h));
      step.appendChild(el("span", null, desc));
      archGrid.appendChild(step);
    }
    details.appendChild(archGrid);
    wrap.appendChild(details);

    // Controls Bar
    const ctrlBar = el("div", { className: "know-ctrl-bar" });
    const cLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "9px", flexWrap: "wrap" } });
    cLeft.appendChild(el("strong", { style: { fontSize: "13.2px", color: "var(--text-bright)" } }, "SOC Institutional Knowledge & Self-Learning"));
    cLeft.appendChild(el("span", { id: "knowActiveCountBadge", className: "readonly-badge" }, "0 Active"));

    const modeBox = el("div", { style: { display: "inline-flex", alignItems: "center", gap: "6px", padding: "3px 8px", borderRadius: "5px", background: "var(--bg-surface)", border: "1px solid var(--border-strong)" } });
    modeBox.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)", fontWeight: "600" } }, "Self-Learning Mode:"));
    const modeSel = el("select", { id: "knowLearningModeSel", className: "select", style: { width: "240px", padding: "2.5px 7px" } });
    modeSel.appendChild(el("option", { value: "manual" }, "manual (Stage Passive & Takeaways as Pending)"));
    modeSel.appendChild(el("option", { value: "auto" }, "auto (Promote when conf >= 0.80 or seen >= 2)"));
    modeSel.addEventListener("change", function () { setLearningMode(modeSel.value); });
    modeBox.appendChild(modeSel);
    modeBox.appendChild(el("span", { id: "knowAdminLockBadge", className: "kbd" + (isStrictAdminMode() ? " sl-hidden" : "") }, "ADMIN LOCKED"));
    cLeft.appendChild(modeBox);

    const meterBox = el("div", { style: { display: "inline-flex", alignItems: "center", gap: "7px", padding: "3.5px 9px", borderRadius: "5px", background: "var(--bg-deep)", border: "1px solid var(--border)" } });
    meterBox.appendChild(el("span", { style: { fontSize: "10.8px", color: "var(--text-muted)" } }, "Frozen Prefix:"));
    const meter = el("div", { className: "know-budget-meter" });
    meter.appendChild(el("div", { id: "knowFrozenBar", className: "know-budget-fill", style: { width: "0%" } }));
    meterBox.appendChild(meter);
    meterBox.appendChild(el("span", { id: "knowFrozenCharsLbl", style: { fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--cyan)" } }, "0 / 2,500 chars"));
    const snapToggleBtn = el("button", { id: "btnToggleSnapshotDrawer", type: "button", className: "btn btn-xs btn-ghost" }, "Preview Snapshot");
    snapToggleBtn.addEventListener("click", function () {
      snapshotDrawerOpen = !snapshotDrawerOpen;
      renderSnapshotDrawer();
    });
    meterBox.appendChild(snapToggleBtn);
    cLeft.appendChild(meterBox);

    const cRight = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
    const autoSplunkLbl = el("label", {
      style: {
        display: "inline-flex",
        alignItems: "center",
        gap: "5px",
        padding: "3px 8px",
        borderRadius: "5px",
        background: "var(--bg-surface)",
        border: "1px solid var(--border-strong)",
        fontSize: "11px",
        color: "var(--text-muted)",
        cursor: "pointer",
      },
      title: "Run background Splunk searches to map indexes -> sourcetypes, tenants, schedules, scanners, RMM, backups, and admins.",
    });
    const autoSplunkChk = el("input", {
      id: "chkAutoSplunkLearning",
      type: "checkbox",
      checked: Boolean(autoSplunkLearningEnabled || autoEnvDiscoveryEnabled),
    });
    autoSplunkChk.addEventListener("change", function () { toggleAutoSplunkLearning(autoSplunkChk.checked); });
    autoSplunkLbl.appendChild(autoSplunkChk);
    autoSplunkLbl.appendChild(el("span", null, "Auto-Learn Splunk"));

    const autoS1Lbl = el("label", {
      style: {
        display: "inline-flex",
        alignItems: "center",
        gap: "5px",
        padding: "3px 8px",
        borderRadius: "5px",
        background: "var(--bg-surface)",
        border: "1px solid var(--border-strong)",
        fontSize: "11px",
        color: "var(--text-muted)",
        cursor: "pointer",
      },
      title: "Review SentinelOne API sites, agents, installed applications, exclusions, and service users in the background.",
    });
    const autoS1Chk = el("input", {
      id: "chkAutoS1Learning",
      type: "checkbox",
      checked: Boolean(autoS1LearningEnabled || autoEnvDiscoveryEnabled),
    });
    autoS1Chk.addEventListener("change", function () { toggleAutoS1Learning(autoS1Chk.checked); });
    autoS1Lbl.appendChild(autoS1Chk);
    autoS1Lbl.appendChild(el("span", null, "Auto-Learn S1"));

    const tenantWrap = el("div", {
      style: { display: "inline-flex", alignItems: "center", gap: "4px" },
      title: "Comma-separated tenant/grouping fields for auto-detection across Splunk, S1, tickets, and chat (e.g., tenant, customer, custom_fi).",
    });
    tenantWrap.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-dim)" } }, "Tenant Fields:"));
    const tenantInp = el("input", {
      id: "inpEnvTenantFields",
      type: "text",
      className: "input",
      style: { width: "165px", fontSize: "11px", padding: "3px 6px" },
      value: envTenantFields.join(", "),
      placeholder: "tenant, customer, client",
    });
    tenantInp.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        saveTenantFieldsConfig(tenantInp.value);
      }
    });
    const tenantSaveBtn = el("button", { id: "btnSaveEnvTenantFields", type: "button", className: "btn btn-xs btn-ghost" }, "Set");
    tenantSaveBtn.addEventListener("click", function () { saveTenantFieldsConfig(tenantInp.value); });
    tenantWrap.appendChild(tenantInp);
    tenantWrap.appendChild(tenantSaveBtn);

    const scanEnvBtn = el("button", { id: "btnScanSplunkEnv", type: "button", className: "btn btn-sm btn-cyan" }, "Scan Env (Splunk + S1)");
    scanEnvBtn.addEventListener("click", runEnvDiscoveryScan);

    const teachBtn = el("button", { id: "btnOpenTeachDrawer", type: "button", className: "btn btn-sm btn-primary" }, "+ Teach / New Lesson");
    teachBtn.addEventListener("click", function () {
      teachDrawerOpen = !teachDrawerOpen;
      renderTeachDrawerStatus();
    });
    const appAllBtn = el("button", { id: "btnApproveAllPending", type: "button", className: "btn btn-sm btn-ok" }, "Approve Pending (0)");
    appAllBtn.addEventListener("click", approveAllPending);
    const reloadBaseBtn = el("button", { id: "btnReloadBaseKnowledge", type: "button", className: "btn btn-sm btn-cyan" }, "Seed / Reload Base Files");
    reloadBaseBtn.addEventListener("click", reloadBaseFiles);
    const cleanLegacyBtn = el("button", { id: "btnCleanupLegacyStubs", type: "button", className: "btn btn-xs btn-warn" }, "Prune Legacy Stubs");
    cleanLegacyBtn.addEventListener("click", cleanupLegacyStubs);
    const resetAllKnowBtn = el("button", { id: "btnResetAllKnowledge", type: "button", className: "btn btn-xs btn-danger" }, "Reset All Knowledge");
    resetAllKnowBtn.addEventListener("click", resetAllKnowledge);
    const refreshBtn = el("button", { id: "btnKnowRefresh", type: "button", className: "btn btn-xs btn-ghost" }, "Refresh");
    refreshBtn.addEventListener("click", loadKnowledgeData);
    const expBtn = el("button", { id: "btnExportKnowledgeJson", type: "button", className: "btn btn-xs btn-ghost" }, "Export JSON");
    expBtn.addEventListener("click", exportKnowledgeJson);

    cRight.appendChild(autoSplunkLbl);
    cRight.appendChild(autoS1Lbl);
    cRight.appendChild(tenantWrap);
    cRight.appendChild(scanEnvBtn);
    cRight.appendChild(teachBtn);
    if (isAdminMode()) {
      cRight.appendChild(appAllBtn);
      cRight.appendChild(reloadBaseBtn);
      cRight.appendChild(cleanLegacyBtn);
      cRight.appendChild(resetAllKnowBtn);
    }
    cRight.appendChild(refreshBtn);
    cRight.appendChild(expBtn);

    ctrlBar.appendChild(cLeft);
    ctrlBar.appendChild(cRight);
    wrap.appendChild(ctrlBar);

    // Per-Tenant Knowledge Overview Panel
    wrap.appendChild(el("div", { id: "knowTenantOverview", className: "know-overview-panel" }));

    // Snapshot Preview Drawer
    const snapDrawer = el("div", { id: "knowSnapshotDrawer", className: "know-drawer" });
    const snapHead = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" } });
    snapHead.appendChild(el("strong", { style: { color: "var(--cyan)", fontSize: "12px" } },
      "Tier 1 Session-Frozen AI System Prefix — build_frozen_snapshot(max_chars=2500)"));
    const snapActs = el("div", { style: { display: "flex", gap: "5px" } });
    const copySnapBtn = el("button", { id: "btnCopySnapshotText", type: "button", className: "btn btn-xs btn-ghost" }, "Copy Prefix Block");
    copySnapBtn.addEventListener("click", function () {
      if (shell) shell.copyText(snapshotData.snapshot_text || "");
    });
    const rebuildSnapBtn = el("button", { id: "btnRebuildSnapshot", type: "button", className: "btn btn-xs btn-cyan" }, "Rebuild Snapshot");
    rebuildSnapBtn.addEventListener("click", rebuildSnapshot);
    const closeSnapBtn = el("button", { id: "btnCloseSnapshotDrawer", type: "button", className: "btn btn-xs btn-ghost" }, "Close \u2715");
    closeSnapBtn.addEventListener("click", function () {
      snapshotDrawerOpen = false;
      renderSnapshotDrawer();
    });
    snapActs.appendChild(copySnapBtn);
    snapActs.appendChild(rebuildSnapBtn);
    snapActs.appendChild(closeSnapBtn);
    snapHead.appendChild(snapActs);
    snapDrawer.appendChild(snapHead);
    snapDrawer.appendChild(el("pre", { id: "knowSnapshotPre", className: "code-block-forensic", style: { maxHeight: "145px" } }));
    wrap.appendChild(snapDrawer);

    // Teach / AI-First Manual Learn Drawer
    const teachDrawer = el("div", { id: "knowTeachDrawer", className: "know-drawer" });
    const tHead = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" } });
    const tLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    tLeft.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12.5px" } }, "AI-First Teach SOC Knowledge (/api/knowledge/draft -> /learn)"));
    tLeft.appendChild(el("span", { className: "readonly-badge" }, "Tell AI what is good or bad -> AI drafts Title, Category & Tags -> Confirm or Adjust"));
    const tCloseBtn = el("button", { id: "btnCloseTeachDrawer", type: "button", className: "btn btn-xs btn-ghost" }, "Close \u2715");
    tCloseBtn.addEventListener("click", function () {
      teachDrawerOpen = false;
      renderTeachDrawerStatus();
    });
    tHead.appendChild(tLeft);
    tHead.appendChild(tCloseBtn);
    teachDrawer.appendChild(tHead);

    // Step 1: Tell AI what is good / bad / important
    const dispRow = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap", marginTop: "6px" } });
    dispRow.appendChild(el("span", { style: { fontSize: "11px", fontWeight: "700", color: "var(--text-muted)" } }, "Verdict Signal:"));
    for (const [dKey, dLabel] of [
      ["good", "Good / Authorized Baseline"],
      ["bad", "Bad / Risky / Escalate"],
      ["fact", "Environment / Splunk Index Fact"],
      ["playbook", "Triage Playbook / Rule"],
    ]) {
      const db = el("button", {
        type: "button",
        className: "preset-chip" + (teachDisposition === dKey ? " active" : ""),
        "data-teach-disp": dKey,
      }, dLabel);
      db.addEventListener("click", function () {
        teachDisposition = dKey;
        renderTeachDrawerStatus();
      });
      dispRow.appendChild(db);
    }
    teachDrawer.appendChild(dispRow);

    const fgNote = el("div", { className: "field-group", style: { marginTop: "6px" } });
    fgNote.appendChild(el("label", { className: "field-label" },
      "1. Tell the AI what is good, bad, or important (plain language — AI writes Title, Tags & Knowledge):"));
    const noteRow = el("div", { style: { display: "grid", gridTemplateColumns: "1.6fr 1fr auto", gap: "8px", alignItems: "start" } });
    noteRow.appendChild(el("textarea", {
      id: "teachNoteInp",
      className: "textarea",
      style: { height: "54px" },
      placeholder: "e.g. Nessus scanner 10.20.30.5 runs nightly vulnerability scans from 01:00-04:00 UTC — good baseline, do not escalate unless targeting Tier-0 AD...",
    }));
    noteRow.appendChild(el("input", {
      id: "teachContextInp",
      type: "text",
      className: "input",
      placeholder: "Optional alert/host/index context...",
    }));
    const genAiBtn = el("button", {
      id: "btnTeachAiGenerate",
      type: "button",
      className: "btn btn-sm btn-cyan",
    }, "Generate Title, Tags & Lesson with AI");
    genAiBtn.addEventListener("click", function () { generateTeachDraftWithAi(false); });
    noteRow.appendChild(genAiBtn);
    fgNote.appendChild(noteRow);
    teachDrawer.appendChild(fgNote);

    // Step 2: AI-generated preview (editable before confirm)
    const tGrid = el("div", { style: { display: "grid", gridTemplateColumns: "1.4fr 0.9fr 1fr", gap: "8px", marginTop: "4px" } });
    const fgTitle = el("div", { className: "field-group" });
    fgTitle.appendChild(el("label", { className: "field-label" }, "2. AI-Generated Title (confirm or adjust)"));
    fgTitle.appendChild(el("input", { id: "teachTitleInp", type: "text", className: "input", placeholder: "Auto-generated by AI (or customize)..." }));
    const fgCat = el("div", { className: "field-group" });
    fgCat.appendChild(el("label", { className: "field-label" }, "AI Category"));
    const teachCatSel = el("select", { id: "teachCatSel", className: "select" });
    for (const c of CATEGORIES) {
      teachCatSel.appendChild(el("option", { value: c, selected: c === "benign_tool" }, c));
    }
    fgCat.appendChild(teachCatSel);
    const fgTags = el("div", { className: "field-group" });
    fgTags.appendChild(el("label", { className: "field-label" }, "AI-Generated Tags (comma-separated)"));
    fgTags.appendChild(el("input", { id: "teachTagsInp", type: "text", className: "input", placeholder: "Auto-generated by AI (e.g. scanner, tenant_a, benign)" }));
    tGrid.appendChild(fgTitle);
    tGrid.appendChild(fgCat);
    tGrid.appendChild(fgTags);
    teachDrawer.appendChild(tGrid);

    const tTenRow = el("div", { style: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", marginTop: "4px" } });
    const fgTScope = el("div", { className: "field-group" });
    fgTScope.appendChild(el("label", { className: "field-label" }, "Tenant Scope Binding"));
    const tScopeSel = el("select", { id: "teachTenantScopeSel", className: "select" });
    tScopeSel.appendChild(el("option", { value: "auto", selected: true }, "Auto-Detect from Note / Entities"));
    tScopeSel.appendChild(el("option", { value: "tenant" }, "Bind to Specific Tenant"));
    tScopeSel.appendChild(el("option", { value: "global" }, "Global / Shared Playbook"));
    fgTScope.appendChild(tScopeSel);
    const fgTId = el("div", { className: "field-group" });
    fgTId.appendChild(el("label", { className: "field-label" }, "Tenant ID (optional override)"));
    fgTId.appendChild(el("input", { id: "teachTenantIdInp", type: "text", className: "input", placeholder: "e.g. 1042 or acme..." }));
    tTenRow.appendChild(fgTScope);
    tTenRow.appendChild(fgTId);
    teachDrawer.appendChild(tTenRow);

    const fgBody = el("div", { className: "field-group" });
    const bodyLbl = el("label", { className: "field-label" });
    bodyLbl.appendChild(el("span", null, "AI-Generated Institutional Knowledge Body (confirm or adjust before saving)"));
    bodyLbl.appendChild(el("span", { id: "teachScanVerdictBadge", className: "readonly-badge" }, "AI-First Ready"));
    fgBody.appendChild(bodyLbl);
    const teachContentInp = el("textarea", {
      id: "teachContentInp",
      className: "textarea",
      style: { height: "64px" },
      placeholder: "AI-generated knowledge body appears here for review/adjustment (or paste directly)...",
    });
    fgBody.appendChild(teachContentInp);
    teachDrawer.appendChild(fgBody);

    const refRow = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", marginTop: "4px" } });
    refRow.appendChild(el("input", {
      id: "teachRefineInp",
      type: "text",
      className: "input",
      placeholder: "Want AI to adjust? e.g. 'Narrow scope to TENANT_A only' or 'Emphasize escalation on Tier-0 hosts'...",
    }));
    const refAiBtn = el("button", { id: "btnTeachAiRefine", type: "button", className: "btn btn-xs btn-accent-outline" }, "Refine Draft with AI");
    refAiBtn.addEventListener("click", function () { generateTeachDraftWithAi(true); });
    refRow.appendChild(refAiBtn);
    teachDrawer.appendChild(refRow);

    const tFoot = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap", marginTop: "6px" } });
    tFoot.appendChild(el("span", { id: "teachScanDetailTxt", style: { fontSize: "11px", color: "var(--text-muted)" } }));
    const tFootBtns = el("div", { style: { display: "flex", gap: "6px" } });
    const scanTeachBtn = el("button", { id: "btnTeachGuardScan", type: "button", className: "btn btn-xs btn-accent-outline" }, "Run Guard Scan (/api/knowledge/scan)");
    scanTeachBtn.addEventListener("click", function () { runGuardScan(teachContentInp.value, false); });
    const subTeachBtn = el("button", { id: "btnTeachSubmit", type: "button", className: "btn btn-sm btn-ok" }, "Confirm & Save Active Lesson (conf=1.0)");
    subTeachBtn.addEventListener("click", submitManualTeach);
    tFootBtns.appendChild(scanTeachBtn);
    tFootBtns.appendChild(subTeachBtn);
    tFoot.appendChild(tFootBtns);
    teachDrawer.appendChild(tFoot);
    wrap.appendChild(teachDrawer);

    // Filter Bar
    const filterBar = el("div", { className: "know-filter-bar" });
    filterBar.appendChild(el("div", { id: "knowStatusChips", style: { display: "flex", alignItems: "center", gap: "5px", flexWrap: "wrap" } }));

    const fRight = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap", flex: "1 1 520px", justifyContent: "flex-end" } });
    const sInp = el("input", {
      id: "knowSearchInp",
      type: "search",
      className: "input",
      style: { maxWidth: "240px" },
      placeholder: "FTS5 search title, body, tags, FI...",
      autocomplete: "off",
    });
    let knowSearchTimer = null;
    sInp.addEventListener("input", function () {
      clearTimeout(knowSearchTimer);
      knowSearchTimer = setTimeout(function () {
        searchQuery = sInp.value;
        renderTable();
      }, 140);
    });

    const catSel = el("select", { id: "knowCatFilter", className: "select", style: { width: "152px" } });
    catSel.appendChild(el("option", { value: "ALL" }, "Category: All (6)"));
    for (const c of CATEGORIES) catSel.appendChild(el("option", { value: c }, c));
    catSel.addEventListener("change", function () {
      catFilter = catSel.value;
      renderTable();
    });

    const srcSel = el("select", { id: "knowSrcFilter", className: "select", style: { width: "152px" } });
    srcSel.appendChild(el("option", { value: "ALL" }, "Source: All (4)"));
    for (const s of SOURCES) srcSel.appendChild(el("option", { value: s }, s));
    srcSel.addEventListener("change", function () {
      srcFilter = srcSel.value;
      renderTable();
    });

    const tenSel = el("select", { id: "knowTenantFilter", className: "select", style: { width: "160px" } });
    tenSel.appendChild(el("option", { value: "ALL" }, "Tenant: All"));
    tenSel.addEventListener("change", function () {
      tenantFilter = tenSel.value;
      renderTenantOverview();
      renderTable();
    });

    const sortSel = el("select", { id: "knowSortSel", className: "select", style: { width: "168px" } });
    for (const [sv, sl] of [
      ["priority", "Sort: Snapshot Priority"],
      ["updated", "Sort: Recently Updated"],
      ["used", "Sort: Most Used (AI Hits)"],
      ["seen", "Sort: Most Seen (Telemetry)"],
    ]) {
      sortSel.appendChild(el("option", { value: sv, selected: sortMode === sv }, sl));
    }
    sortSel.addEventListener("change", function () {
      sortMode = sortSel.value;
      renderTable();
    });

    const resetBtn = el("button", { id: "btnResetKnowFilters", type: "button", className: "btn btn-xs btn-ghost" }, "Reset");
    resetBtn.addEventListener("click", function () {
      statusChip = "all";
      catFilter = "ALL";
      srcFilter = "ALL";
      tenantFilter = "ALL";
      sortMode = "priority";
      searchQuery = "";
      sInp.value = "";
      catSel.value = "ALL";
      srcSel.value = "ALL";
      tenSel.value = "ALL";
      sortSel.value = "priority";
      renderTenantOverview();
      renderFilterChips();
      renderTable();
    });

    fRight.appendChild(sInp);
    fRight.appendChild(catSel);
    fRight.appendChild(srcSel);
    fRight.appendChild(tenSel);
    fRight.appendChild(sortSel);
    fRight.appendChild(resetBtn);
    filterBar.appendChild(fRight);
    wrap.appendChild(filterBar);

    // Split panes
    const split = el("div", { className: "know-split" });

    // Left table pane
    const leftPane = el("div", { className: "know-pane" });
    const lHead = el("div", { className: "pane-header" });
    const lTitle = el("div", { className: "pane-title" }, "Knowledge Entries (soc_learnings + FTS5) ");
    lTitle.appendChild(el("span", { id: "knowVisibleBadge", className: "count-badge" }, "0 Visible"));
    lHead.appendChild(lTitle);
    lHead.appendChild(el("span", { className: "ux-hint-pill" }, "Left-Click Inspect • Right-Click or \u22EF Menu"));
    leftPane.appendChild(lHead);

    const tWrap = el("div", { style: { flex: "1 1 auto", minHeight: "0", overflow: "auto", background: "var(--bg-table)" } });
    const tbl = el("table", { className: "q-table" });
    const thead = el("thead");
    const hTr = el("tr");
    for (const [w, lbl] of [
      ["32px", "Pin"],
      ["130px", "ID / Category"],
      ["", "Title, Tags & Knowledge Summary"],
      ["112px", "Source"],
      ["84px", "Status"],
      ["108px", "Conf • S / U"],
      ["132px", "Actions"],
    ]) {
      hTr.appendChild(el("th", w ? { style: { width: w } } : null, lbl));
    }
    thead.appendChild(hTr);
    tbl.appendChild(thead);
    tbl.appendChild(el("tbody", { id: "knowTableBody" }));
    tWrap.appendChild(tbl);
    leftPane.appendChild(tWrap);
    split.appendChild(leftPane);

    // Right 4-tab inspector pane
    const rightPane = el("div", { className: "know-pane" });
    const rHead = el("div", { className: "pane-header" });
    rHead.appendChild(el("div", { id: "knowInspectorTitle", className: "pane-title" }, "Knowledge Entry Inspector"));
    const rActs = el("div", { style: { display: "flex", gap: "5px" } });
    const useChatBtn = el("button", { id: "btnUseKnowInChat", type: "button", className: "btn btn-xs btn-cyan" }, "Use in AI Threat Hunt ->");
    useChatBtn.addEventListener("click", function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      if (shell) {
        shell.switchView("free-chat", {
          prompt: "Investigate using SOC Knowledge [" + entry.category + "] " + entry.title + ":\n" + entry.content,
        });
      }
    });
    const copyJsonBtn = el("button", { id: "btnCopyKnowJson", type: "button", className: "btn btn-xs btn-ghost" }, "Copy JSON");
    copyJsonBtn.addEventListener("click", function () {
      const entry = getSelectedEntry();
      if (!entry) return;
      if (shell) shell.copyText(JSON.stringify(entry, null, 2));
    });
    rActs.appendChild(useChatBtn);
    rActs.appendChild(copyJsonBtn);
    rHead.appendChild(rActs);
    rightPane.appendChild(rHead);

    const inspTabs = el("div", { id: "knowInspectorTabs", className: "inspector-tabs" });
    for (const [tid, tlbl] of [
      ["editor", "1. Lesson Editor & Guard"],
      ["revisions", "2. Revisions & Rollback"],
      ["simulator", "3. AI Retrieval Simulator"],
      ["seed", "4. Base Seed Files"],
      ["envmap", "5. Env Map (Splunk, S1 & Tenants)"],
      ["entity_graph", "6. Entity Graph (CIM/ES/S1)"],
      ["query_opt", "7. Query Optimization & Sandbox"],
    ]) {
      const tb = el("button", {
        type: "button",
        className: "insp-tab" + (activeInspTab === tid ? " active" : ""),
        "data-knowtab": tid,
      }, tlbl);
      tb.addEventListener("click", function () {
        activeInspTab = tid;
        if (tid === "revisions" && selectedId) fetchRevisions(selectedId);
        renderInspector();
      });
      inspTabs.appendChild(tb);
    }
    rightPane.appendChild(inspTabs);
    rightPane.appendChild(el("div", { id: "knowInspectorBody", className: "inspector-scroll" }));
    split.appendChild(rightPane);

    wrap.appendChild(split);
    root.appendChild(wrap);
  }

  Views.register("knowledge", {
    title: "SOC Knowledge",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      buildShellDom();
      loadKnowledgeData();
    },
    onShow: function (payload) {
      const pending = shell ? shell.consumePendingPivot("knowledge") : null;
      const pivot = payload || pending;
      if (pivot) {
        if (pivot.tenantId) {
          tenantFilter = String(pivot.tenantId);
          if (pivot.openEnvMap) activeInspTab = "envmap";
        }
        if (pivot.selectedId) {
          selectedId = String(pivot.selectedId);
          activeInspTab = "editor";
          pendingScrollToSelected = true;
        } else if (pivot.action === "stage_lesson") {
          teachDrawerOpen = true;
          if (pivot.disposition) teachDisposition = String(pivot.disposition);
          renderTeachDrawerStatus();
          const nEl = document.getElementById("teachNoteInp");
          const cxEl = document.getElementById("teachContextInp");
          const tEl = document.getElementById("teachTitleInp");
          const cEl = document.getElementById("teachCatSel");
          const gEl = document.getElementById("teachTagsInp");
          const bEl = document.getElementById("teachContentInp");
          if (nEl && (pivot.note || pivot.content)) nEl.value = String(pivot.note || pivot.content);
          if (cxEl && pivot.context) cxEl.value = String(pivot.context);
          if (tEl && pivot.title) tEl.value = String(pivot.title);
          if (cEl && pivot.category && CATEGORIES.includes(pivot.category)) cEl.value = pivot.category;
          if (gEl && Array.isArray(pivot.tags)) gEl.value = pivot.tags.join(", ");
          else if (gEl && typeof pivot.tags === "string") gEl.value = pivot.tags;
          if (bEl && pivot.content) bEl.value = String(pivot.content);
          if (pivot.autoDraft && nEl && nEl.value.trim()) {
            generateTeachDraftWithAi(false);
          } else if (nEl) {
            nEl.focus();
          } else if (tEl) {
            tEl.focus();
          }
        }
      }
      loadKnowledgeData();
    },
    onStatus: function (status) {
      if (!initialized) return;
      let changed = false;
      if (status && status.learning_mode && status.learning_mode !== learningMode) {
        learningMode = status.learning_mode;
        changed = true;
      }
      if (status && status.auto_env_discovery_enabled != null) {
        const nextAuto = Boolean(status.auto_env_discovery_enabled);
        if (nextAuto !== autoEnvDiscoveryEnabled) {
          autoEnvDiscoveryEnabled = nextAuto;
          changed = true;
        }
      }
      if (status && status.auto_splunk_learning_enabled != null) {
        const nextSp = Boolean(status.auto_splunk_learning_enabled);
        if (nextSp !== autoSplunkLearningEnabled) {
          autoSplunkLearningEnabled = nextSp;
          changed = true;
        }
      }
      if (status && status.auto_s1_learning_enabled != null) {
        const nextS1 = Boolean(status.auto_s1_learning_enabled);
        if (nextS1 !== autoS1LearningEnabled) {
          autoS1LearningEnabled = nextS1;
          changed = true;
        }
      }
      if (status && Array.isArray(status.env_tenant_fields) && status.env_tenant_fields.length) {
        const joinedNew = status.env_tenant_fields.join(",");
        if (joinedNew !== envTenantFields.join(",")) {
          envTenantFields = status.env_tenant_fields.slice();
          changed = true;
        }
      }
      if (status && status.env_scan_running != null) {
        const nextBusy = Boolean(status.env_scan_running);
        if (nextBusy !== envScanBusy) {
          envScanBusy = nextBusy;
          changed = true;
        }
      }
      const nextStrictAdmin = isStrictAdminMode();
      if (nextStrictAdmin !== lastStrictAdmin) {
        lastStrictAdmin = nextStrictAdmin;
        renderControlsBar();
        renderTenantOverview();
        renderInspector();
      } else if (changed) {
        renderControlsBar();
      }
    },
    onStreamEvent: function (eventType, data) {
      if (!initialized) return;
      if (eventType === "ai_policy_updated" && data) {
        if (data.learning_mode) learningMode = data.learning_mode;
        if (data.auto_env_discovery_enabled != null) {
          autoEnvDiscoveryEnabled = Boolean(data.auto_env_discovery_enabled);
        }
        if (data.auto_splunk_learning_enabled != null) {
          autoSplunkLearningEnabled = Boolean(data.auto_splunk_learning_enabled);
        }
        if (data.auto_s1_learning_enabled != null) {
          autoS1LearningEnabled = Boolean(data.auto_s1_learning_enabled);
        }
        if (Array.isArray(data.env_tenant_fields) && data.env_tenant_fields.length) {
          envTenantFields = data.env_tenant_fields.slice();
        }
        if (shell && shell.getState().activeView === "knowledge") {
          loadKnowledgeData();
        } else {
          renderControlsBar();
        }
      } else if (eventType === "env_discovery_updated") {
        envScanBusy = false;
        loadKnowledgeData();
      } else if (eventType === "broadcast" && data && data.kind === "knowledge_updated") {
        loadKnowledgeData();
      }
    },
    onTimezoneChange: function () {
      if (initialized) {
        renderTable();
        renderInspector();
      }
    },
    onCtrlEnter: function () {
      if (teachDrawerOpen) {
        submitManualTeach();
        return;
      }
      const simInp = document.getElementById("knowSimInp");
      if (simInp && document.activeElement === simInp) {
        runRetrievalSimulation(simInp.value);
        return;
      }
      if (activeInspTab === "editor" && selectedId) {
        saveEntryEdit(selectedId);
      }
    },
    onRefresh: async function () {
      await loadKnowledgeData();
    },
    onEscape: function () {
      if (teachDrawerOpen) {
        teachDrawerOpen = false;
        renderTeachDrawerStatus();
        return;
      }
      if (snapshotDrawerOpen) {
        snapshotDrawerOpen = false;
        renderSnapshotDrawer();
      }
    },
  });
})();
