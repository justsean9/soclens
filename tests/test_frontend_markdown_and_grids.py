"""Tests for Slice B vendored frontend Markdown/SPL, Idiomorph streaming, Tabulator grids, and Preact runtime."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

STATIC_DIR = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"


def _require_node() -> str:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js not available for frontend VM verification")
    return node_bin


def test_markdown_engine_spl_s1ql_gfm_and_strict_purify() -> None:
    node_bin = _require_node()
    script = r"""
const fs = require("fs");
const vm = require("vm");

const sandbox = {
  console,
  window: null,
  document: {
    addEventListener: () => {},
  },
  navigator: {},
};
sandbox.window = sandbox;

// Load real vendored marked + highlight.js
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[3], "utf8"), sandbox);

// Mock DOMPurify capture to verify strict config is passed
let capturedConfig = null;
sandbox.DOMPurify = {
  sanitize: (html, cfg) => {
    capturedConfig = cfg;
    return String(html).replace(/<script[\s\S]*?<\/script>/gi, "");
  },
};

vm.runInNewContext(fs.readFileSync(process.argv[4], "utf8"), sandbox);

const md = sandbox.SOCLensMarkdown;
if (!md) throw new Error("SOCLensMarkdown missing");

// 1. GFM table + safe links + blocked javascript: link
const tableInput = [
  "| Host | Verdict |",
  "| --- | --- |",
  "| wkstn-1 | [Report](https://example.org/r) [Bad](javascript:alert(1)) |",
].join("\n");
const tableHtml = md.renderSafeMarkdown(tableInput);
if (!tableHtml.includes("<table>") || !tableHtml.includes('target="_blank"') || !tableHtml.includes('rel="noopener noreferrer"')) {
  throw new Error("Expected GFM table and safe external link: " + tableHtml);
}
if (tableHtml.includes("javascript:")) {
  throw new Error("Blocked javascript: link leaked into HTML: " + tableHtml);
}

// 2. SPL & S1QL syntax highlighting + Copy / Copy Defanged buttons
const splInput = "```spl\nindex=main | stats count by host | where dst_ip=\"198.51.100.5\"\n```";
const splHtml = md.renderSafeMarkdown(splInput);
if (!splHtml.includes("language-spl") || !splHtml.includes("md-code-copy-btn") || !splHtml.includes("md-code-copy-defang-btn")) {
  throw new Error("Expected SPL highlighting and copy/defang buttons: " + splHtml);
}
if (!splHtml.includes("hljs-keyword")) {
  throw new Error("Expected hljs keyword span in SPL output: " + splHtml);
}

const s1qlHtml = md.renderSafeMarkdown("```s1ql\nSrcProcName CONTAINS \"powershell.exe\" AND DstIP = \"198.51.100.9\"\n```");
if (!s1qlHtml.includes("language-s1ql") || !s1qlHtml.includes("hljs-built_in")) {
  throw new Error("Expected S1QL highlighting: " + s1qlHtml);
}

// 3. Strict DOMPurify config invariants
if (!capturedConfig || capturedConfig.ALLOW_DATA_ATTR !== false) {
  throw new Error("DOMPurify ALLOW_DATA_ATTR must be false");
}
for (const attr of ["onerror", "onload", "onclick"]) {
  if (!capturedConfig.FORBID_ATTR.includes(attr)) {
    throw new Error("DOMPurify missing FORBID_ATTR " + attr);
  }
}
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            script,
            str(STATIC_DIR / "vendor/marked/marked.umd.js"),
            str(STATIC_DIR / "vendor/highlightjs/highlight.min.js"),
            str(STATIC_DIR / "vendor/highlightjs/languages/json.min.js"),
            str(STATIC_DIR / "views/chat/markdown_engine.js"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_stream_renderer_idiomorph_data_grid_and_preact_runtime() -> None:
    node_bin = _require_node()
    script = r"""
const fs = require("fs");
const vm = require("vm");

let morphCalls = [];
const sandbox = {
  console,
  window: null,
  document: {
    createElement: (tag) => ({
      tagName: String(tag).toUpperCase(),
      className: "",
      open: false,
      textContent: "",
      innerHTML: "",
      children: [],
      appendChild(c) { this.children.push(c); return c; },
      insertBefore(c) { this.children.unshift(c); return c; },
      querySelector(sel) {
        if (sel === ".msg-body") return this.children.find((c) => c.className === "msg-body") || null;
        if (sel === ".thinking-box") return this.children.find((c) => c.className === "thinking-box") || null;
        if (sel === ".thinking-steps-list li") return { textContent: "" };
        return null;
      },
    }),
  },
  Idiomorph: {
    morph: (el, html, opts) => {
      morphCalls.push({ el, html, opts });
      el.innerHTML = html;
    },
  },
};
sandbox.window = sandbox;

vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[3], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[4], "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync(process.argv[5], "utf8"), sandbox);

// 1. Stream renderer uses Idiomorph.morph
const bubble = sandbox.document.createElement("div");
sandbox.SOCLensChatStream.patchStreamingBubble(
  bubble,
  { thinking: "Checking logs...", content: "**Done**" },
  { showThinking: true, renderMarkdown: (t) => "<p>" + t + "</p>" }
);
if (morphCalls.length !== 1 || morphCalls[0].opts.morphStyle !== "innerHTML" || morphCalls[0].opts.restoreFocus !== true) {
  throw new Error("Expected Idiomorph.morph with innerHTML & restoreFocus=true");
}

// 2. Preact UI runtime exposes h, render, hooks, mountPanel
const ui = sandbox.SOCLensUI;
if (!ui || typeof ui.h !== "function" || typeof ui.useState !== "function" || typeof ui.mountPanel !== "function") {
  throw new Error("SOCLensUI missing Preact exports");
}
const vnode = ui.h("div", { className: "sl-test" }, "hello");
if (!vnode || vnode.type !== "div") {
  throw new Error("SOCLensUI.h failed to construct VNode");
}

// 3. DataGrid creates virtual Tabulator instance
let tabCtorArgs = null;
sandbox.Tabulator = function (container, opts) {
  tabCtorArgs = opts;
  this.on = () => {};
  this.getColumns = () => [];
  this.getRows = () => [];
  this.replaceData = async () => {};
  this.clearFilter = () => {};
  this.setFilter = () => {};
  this.getSelectedData = () => [];
  this.destroy = () => {};
};
const grid = sandbox.SOCLensDataGrid.createGrid({
  container: { setAttribute: () => {}, addEventListener: () => {} },
  tableId: "test_grid",
  rows: [{ id: 1, title: "Alert 1" }],
  columns: [{ title: "Title", field: "title" }],
  selectable: true,
});
if (!grid || !tabCtorArgs || tabCtorArgs.renderVertical !== "virtual") {
  throw new Error("Expected Tabulator with renderVertical: virtual");
}
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            script,
            str(STATIC_DIR / "vendor/preact/preact.umd.js"),
            str(STATIC_DIR / "vendor/preact/hooks.umd.js"),
            str(STATIC_DIR / "shell/ui_runtime.js"),
            str(STATIC_DIR / "shell/data_grid.js"),
            str(STATIC_DIR / "views/chat/stream_renderer.js"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_dual_chat_parity_uses_idiomorph_and_markdown_engine() -> None:
    free_chat = (STATIC_DIR / "views/free_chat.js").read_text(encoding="utf-8")
    queue_closeout = (STATIC_DIR / "views/queue_closeout.js").read_text(encoding="utf-8")
    assert "SOCLensChatStream.morphHtml" in free_chat
    assert "SOCLensChatStream.morphHtml" in queue_closeout
    assert "renderSafeMarkdown" in free_chat
    assert "renderSafeMarkdown" in queue_closeout
