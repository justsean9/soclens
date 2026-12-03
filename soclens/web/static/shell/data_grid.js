(function () {
  "use strict";

  const _gridRegistry = new Map();
  let _cachedLayouts = null;

  async function loadColumnLayouts(api) {
    if (_cachedLayouts) return _cachedLayouts;
    const client = api || (typeof window !== "undefined" ? window.SOCLensAPI : null);
    if (!client || typeof client.apiFetch !== "function") {
      _cachedLayouts = {};
      return _cachedLayouts;
    }
    try {
      const res = await client.apiFetch("/api/ui-prefs");
      const prefs = (res && res.ui_prefs) || {};
      _cachedLayouts = prefs.grid_layouts && typeof prefs.grid_layouts === "object" ? prefs.grid_layouts : {};
    } catch (_err) {
      _cachedLayouts = {};
    }
    return _cachedLayouts;
  }

  async function saveColumnLayout(tableId, layoutSpec, api) {
    if (!tableId || !layoutSpec) return;
    _cachedLayouts = _cachedLayouts || {};
    _cachedLayouts[tableId] = layoutSpec;
    const client = api || (typeof window !== "undefined" ? window.SOCLensAPI : null);
    if (!client || typeof client.apiFetch !== "function") return;
    try {
      await client.apiFetch("/api/ui-prefs", {
        method: "POST",
        body: { grid_layouts: _cachedLayouts },
      });
    } catch (_err) {
      /* non-fatal preference persistence */
    }
  }

  function destroyGrid(tableIdOrEl) {
    const prev = _gridRegistry.get(tableIdOrEl);
    if (prev && typeof prev.destroy === "function") {
      try {
        prev.destroy();
      } catch (_err) {
        /* ignore */
      }
    }
    _gridRegistry.delete(tableIdOrEl);
  }

  function _applySavedColumns(columns, savedLayout) {
    if (!Array.isArray(columns) || !savedLayout || !Array.isArray(savedLayout.columns)) {
      return columns;
    }
    const byField = new Map();
    for (const c of savedLayout.columns) {
      if (c && c.field) byField.set(String(c.field), c);
    }
    const ordered = [];
    const seen = new Set();
    for (const saved of savedLayout.columns) {
      const match = columns.find(function (col) { return col && col.field === saved.field; });
      if (match) {
        const copy = Object.assign({}, match);
        if (typeof saved.width === "number" && saved.width > 30) copy.width = saved.width;
        if (typeof saved.frozen === "boolean") copy.frozen = saved.frozen;
        ordered.push(copy);
        seen.add(match.field);
      }
    }
    for (const col of columns) {
      if (col && !seen.has(col.field)) ordered.push(col);
    }
    return ordered;
  }

  function createGrid(opts) {
    const cfg = opts || {};
    const container = typeof cfg.container === "string"
      ? document.querySelector(cfg.container)
      : cfg.container;
    const tableId = String(cfg.tableId || "soclens_grid");
    const rows = Array.isArray(cfg.rows) ? cfg.rows : [];
    const rawColumns = Array.isArray(cfg.columns) ? cfg.columns : [];

    if (!container) return null;
    destroyGrid(tableId);

    const TabulatorCtor = typeof window !== "undefined" ? window.Tabulator : null;
    if (!TabulatorCtor) {
      return null;
    }

    const savedLayout = (_cachedLayouts && _cachedLayouts[tableId]) || null;
    const columns = _applySavedColumns(rawColumns, savedLayout);

    let focusedIdx = 0;
    const tabOpts = {
      data: rows,
      columns: columns,
      height: cfg.height || "100%",
      layout: cfg.layout || "fitDataStretch",
      renderVertical: "virtual",
      renderVerticalBuffer: 300,
      movableColumns: true,
      resizableColumns: true,
      selectableRows: cfg.selectable ? true : false,
      placeholder: cfg.placeholder || "No matching records.",
      columnDefaults: {
        headerSort: true,
        resizable: true,
      },
    };
    if (cfg.rowHeight) tabOpts.rowHeight = cfg.rowHeight;
    if (cfg.initialSort) tabOpts.initialSort = cfg.initialSort;

    const instance = new TabulatorCtor(container, tabOpts);
    _gridRegistry.set(tableId, instance);

    function persistCurrentColumns() {
      if (typeof instance.getColumns !== "function") return;
      const cols = instance.getColumns().map(function (c) {
        const def = typeof c.getDefinition === "function" ? c.getDefinition() : {};
        return {
          field: def.field || "",
          width: typeof c.getWidth === "function" ? c.getWidth() : def.width,
          frozen: Boolean(def.frozen),
        };
      });
      saveColumnLayout(tableId, { columns: cols });
    }

    if (typeof instance.on === "function") {
      instance.on("columnMoved", persistCurrentColumns);
      instance.on("columnResized", persistCurrentColumns);
      if (typeof cfg.onRowClick === "function") {
        instance.on("rowClick", function (ev, row) {
          cfg.onRowClick(row.getData(), row, ev);
        });
      }
      if (typeof cfg.onRowContext === "function" || (typeof window !== "undefined" && window.SOCLensCtxMenu)) {
        instance.on("rowContext", function (ev, row) {
          if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
          const data = row.getData();
          if (typeof cfg.onRowContext === "function") {
            cfg.onRowContext(data, ev, row);
          }
        });
      }
      if (typeof cfg.onSelectionChanged === "function") {
        instance.on("rowSelectionChanged", function (selectedData) {
          cfg.onSelectionChanged(selectedData);
        });
      }
    }

    if (cfg.enableKeyboardNav !== false && typeof container.addEventListener === "function") {
      if (typeof container.setAttribute === "function") {
        const curIdx = typeof container.getAttribute === "function" ? container.getAttribute("tabindex") : null;
        container.setAttribute("tabindex", curIdx || "0");
      }
      container.addEventListener("keydown", function (ev) {
        const key = ev && ev.key;
        if (key !== "j" && key !== "k" && key !== "ArrowDown" && key !== "ArrowUp") return;
        const activeRows = typeof instance.getRows === "function" ? instance.getRows("active") : [];
        if (!activeRows.length) return;
        ev.preventDefault();
        if (key === "j" || key === "ArrowDown") {
          focusedIdx = Math.min(activeRows.length - 1, focusedIdx + 1);
        } else {
          focusedIdx = Math.max(0, focusedIdx - 1);
        }
        const targetRow = activeRows[focusedIdx];
        if (targetRow && typeof targetRow.scrollTo === "function") {
          targetRow.scrollTo("nearest", true);
        }
        if (typeof cfg.onRowFocus === "function" && targetRow) {
          cfg.onRowFocus(targetRow.getData(), focusedIdx);
        }
      });
    }

    return {
      instance: instance,
      setData: function (nextRows) {
        return typeof instance.replaceData === "function"
          ? instance.replaceData(Array.isArray(nextRows) ? nextRows : [])
          : Promise.resolve();
      },
      setFilter: function (filterTerm, fields) {
        if (typeof instance.clearFilter !== "function") return;
        const q = String(filterTerm || "").trim();
        if (!q) {
          instance.clearFilter();
          return;
        }
        let re = null;
        try {
          re = new RegExp(q, "i");
        } catch (_err) {
          re = null;
        }
        const searchFields = Array.isArray(fields) && fields.length ? fields : null;
        instance.setFilter(function (rowData) {
          const vals = searchFields
            ? searchFields.map(function (f) { return rowData ? rowData[f] : ""; })
            : Object.values(rowData || {});
          const joined = vals.map(function (v) { return v == null ? "" : String(v); }).join(" ");
          return re ? re.test(joined) : joined.toLowerCase().includes(q.toLowerCase());
        });
      },
      getSelectedData: function () {
        return typeof instance.getSelectedData === "function" ? instance.getSelectedData() : [];
      },
      scrollToIndex: function (idx) {
        const activeRows = typeof instance.getRows === "function" ? instance.getRows("active") : [];
        if (activeRows[idx] && typeof activeRows[idx].scrollTo === "function") {
          activeRows[idx].scrollTo("nearest", true);
        }
      },
      destroy: function () {
        destroyGrid(tableId);
      },
    };
  }

  if (typeof window !== "undefined") {
    window.SOCLensDataGrid = {
      createGrid: createGrid,
      destroyGrid: destroyGrid,
      loadColumnLayouts: loadColumnLayouts,
      saveColumnLayout: saveColumnLayout,
    };
  }
})();
