(function () {
  "use strict";

  const API = window.SOCLensAPI;
  if (!API) return;

  let cyInstance = null;
  let lastGraphData = { elements: [], node_count: 0, edge_count: 0 };
  let lastDuplicates = [];

  const TYPE_COLORS = {
    cluster: "#30363d",
    host: "#2f81f7",
    network_device: "#58a6ff",
    ip: "#3fb950",
    mac: "#39c5cf",
    user: "#d29922",
    admin_account: "#f85149",
    service_account: "#a371f7",
    process_artifact: "#ff7b72",
    file_hash: "#f0883e",
    domain: "#79c0ff",
    url: "#a5d6ff",
    cve: "#ff7b72",
    splunk_index: "#8b949e",
    tenant: "#2ea043",
    s1_site: "#6e40c9",
  };

  function el(tag, attrs, text) {
    const n = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(function (kv) {
        if (kv[0] === "className") n.className = kv[1];
        else if (kv[0] === "style" && typeof kv[1] === "object") Object.assign(n.style, kv[1]);
        else if (kv[1] !== undefined && kv[1] !== null) n.setAttribute(kv[0], String(kv[1]));
      });
    }
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  async function loadGraph(opts) {
    const o = opts || {};
    const params = new URLSearchParams();
    if (o.query) params.set("q", o.query);
    if (o.tenantId) params.set("tenant_id", o.tenantId);
    if (o.maxHops) params.set("max_hops", String(o.maxHops));
    if (o.asOf) params.set("as_of", String(o.asOf));
    const [gRes, dRes] = await Promise.allSettled([
      API.apiFetch("/api/knowledge/entities/graph?" + params.toString()),
      API.apiFetch("/api/knowledge/entities/duplicates"),
    ]);
    if (gRes.status === "fulfilled" && gRes.value && gRes.value.ok) {
      lastGraphData = gRes.value;
    }
    if (dRes.status === "fulfilled" && dRes.value && dRes.value.ok) {
      lastDuplicates = dRes.value.candidates || [];
    }
  }

  function renderCytoscape(canvasEl, layoutName) {
    if (!canvasEl || typeof window.cytoscape !== "function") return;
    if (cyInstance) {
      try { cyInstance.destroy(); } catch (_err) {}
      cyInstance = null;
    }
    cyInstance = window.cytoscape({
      container: canvasEl,
      elements: lastGraphData.elements || [],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "font-size": "10px",
            color: "#e6edf3",
            "text-valign": "bottom",
            "text-margin-y": 4,
            "background-color": function (ele) {
              return TYPE_COLORS[ele.data("entity_type")] || "#58a6ff";
            },
            "border-width": function (ele) {
              return ele.data("watchlist") || ele.data("masqueraded") || ele.data("terminated") ? 3 : 1;
            },
            "border-color": function (ele) {
              if (ele.data("masqueraded") || ele.data("terminated")) return "#f85149";
              if (ele.data("watchlist") || ele.data("priority") === "critical") return "#d29922";
              return "#30363d";
            },
          },
        },
        {
          selector: 'node[entity_type = "cluster"]',
          style: {
            "background-opacity": 0.12,
            "background-color": "#1f6feb",
            "border-style": "dashed",
            "border-color": "#388bfd",
            "text-valign": "top",
            padding: "14px",
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#484f58",
            "target-arrow-color": "#484f58",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": "8px",
            color: "#8b949e",
          },
        },
        {
          selector: ".path-highlight",
          style: {
            "line-color": "#f85149",
            "target-arrow-color": "#f85149",
            "border-color": "#f85149",
            width: 3,
          },
        },
      ],
      layout: { name: layoutName || "cose", animate: false },
    });
  }

  function mount(container, opts) {
    if (!container) return;
    const o = opts || {};
    container.innerHTML = "";

    const controls = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginBottom: "10px" } });
    const qInp = el("input", { className: "input", type: "search", placeholder: "Spotlight entity (host, user, IP, hash)...", style: { minWidth: "220px" } });
    const srcInp = el("input", { className: "input", type: "text", placeholder: "Path src...", style: { width: "140px" } });
    const dstInp = el("input", { className: "input", type: "text", placeholder: "Path dst...", style: { width: "140px" } });
    const layoutSel = el("select", { className: "select", style: { width: "auto" } });
    ["cose", "fcose", "dagre", "breadthfirst"].forEach(function (ly) {
      const opt = el("option", { value: ly }, ly);
      layoutSel.appendChild(opt);
    });
    const loadBtn = el("button", { className: "btn btn-xs btn-primary", type: "button" }, "Refresh Graph");
    const pathBtn = el("button", { className: "btn btn-xs btn-cyan", type: "button" }, "Find Attack Path");
    const pngBtn = el("button", { className: "btn btn-xs btn-ghost", type: "button" }, "Export PNG");

    controls.appendChild(qInp);
    controls.appendChild(layoutSel);
    controls.appendChild(loadBtn);
    controls.appendChild(srcInp);
    controls.appendChild(dstInp);
    controls.appendChild(pathBtn);
    controls.appendChild(pngBtn);
    container.appendChild(controls);

    const statusEl = el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginBottom: "6px" } }, "Loading entity graph...");
    container.appendChild(statusEl);

    const canvas = el("div", { style: { width: "100%", height: "440px", border: "1px solid var(--border)", borderRadius: "6px", background: "var(--bg-elevated, #0d1117)" } });
    container.appendChild(canvas);

    const dupWrap = el("div", { style: { marginTop: "10px", display: "flex", flexDirection: "column", gap: "6px" } });
    container.appendChild(dupWrap);

    function renderDuplicates() {
      dupWrap.innerHTML = "";
      if (!lastDuplicates.length) return;
      dupWrap.appendChild(el("strong", { style: { fontSize: "12px" } }, "rapidfuzz Alias & Duplicate Candidates (" + lastDuplicates.length + ")"));
      lastDuplicates.slice(0, 6).forEach(function (c) {
        const row = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", fontSize: "11px" } });
        row.appendChild(el("span", null, c.src_name + " ⇄ " + c.dst_name + " (" + c.rel_type + ", conf=" + c.confidence + ")"));
        if (o.canMutate) {
          const mBtn = el("button", { className: "btn btn-xs btn-ghost", type: "button" }, "Merge");
          mBtn.addEventListener("click", async function () {
            await API.apiFetch("/api/knowledge/entities/merge", {
              method: "POST",
              body: { source_entity_id: c.src_entity_id, target_entity_id: c.dst_entity_id },
            });
            await refresh();
          });
          row.appendChild(mBtn);
        }
        dupWrap.appendChild(row);
      });
    }

    async function refresh() {
      await loadGraph({ query: qInp.value.trim(), maxHops: 2 });
      statusEl.textContent = "Nodes: " + (lastGraphData.node_count || 0) + " | Edges: " + (lastGraphData.edge_count || 0);
      renderCytoscape(canvas, layoutSel.value);
      renderDuplicates();
    }

    loadBtn.addEventListener("click", refresh);
    layoutSel.addEventListener("change", function () { renderCytoscape(canvas, layoutSel.value); });
    pathBtn.addEventListener("click", async function () {
      if (!srcInp.value.trim() || !dstInp.value.trim() || !cyInstance) return;
      const res = await API.apiFetch("/api/knowledge/entities/path?src=" + encodeURIComponent(srcInp.value.trim()) + "&dst=" + encodeURIComponent(dstInp.value.trim()));
      cyInstance.elements().removeClass("path-highlight");
      if (res && res.ok && Array.isArray(res.paths) && res.paths.length) {
        const pathIds = new Set(res.paths[0].map(function (n) { return n.entity_id; }));
        cyInstance.nodes().forEach(function (n) { if (pathIds.has(n.id())) n.addClass("path-highlight"); });
        cyInstance.edges().forEach(function (e) { if (pathIds.has(e.source().id()) && pathIds.has(e.target().id())) e.addClass("path-highlight"); });
        statusEl.textContent = "Highlighted attack path (" + res.paths[0].length + " hops)";
      } else {
        statusEl.textContent = "No connecting path found between " + srcInp.value.trim() + " and " + dstInp.value.trim();
      }
    });
    pngBtn.addEventListener("click", function () {
      if (!cyInstance || typeof cyInstance.png !== "function") return;
      const a = document.createElement("a");
      a.href = cyInstance.png({ bg: "#0d1117", full: true });
      a.download = "soclens-entity-graph.png";
      a.click();
    });

    refresh();
  }

  window.SOCLensEntityGraphPanel = {
    mount: mount,
    load: loadGraph,
  };
})();
