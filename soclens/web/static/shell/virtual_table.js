(function () {
  "use strict";

  const activeInstances = new WeakMap();

  function renderVirtualTable(opts) {
    const container = opts.container;
    const tbody = opts.tbody;
    const rows = Array.isArray(opts.rows) ? opts.rows : [];
    const threshold = typeof opts.threshold === "number" ? opts.threshold : 120;
    const rowHeight = typeof opts.rowHeight === "number" ? opts.rowHeight : 38;
    const overscan = typeof opts.overscan === "number" ? opts.overscan : 12;
    const colSpan = typeof opts.colSpan === "number" ? opts.colSpan : 10;
    const renderRow = opts.renderRow;
    const getFocusedIndex = opts.getFocusedIndex;

    if (!tbody || typeof renderRow !== "function") return;

    function renderAllDirect() {
      const frag = document.createDocumentFragment();
      for (let i = 0; i < rows.length; i++) {
        const tr = renderRow(rows[i], i);
        if (tr) frag.appendChild(tr);
      }
      tbody.innerHTML = "";
      tbody.appendChild(frag);
    }

    if (!container || rows.length <= threshold) {
      renderAllDirect();
      return {
        scrollToIndex: function (idx) {
          const tr = tbody.children[idx];
          if (tr && typeof tr.scrollIntoView === "function") {
            tr.scrollIntoView({ block: "nearest" });
          }
        },
      };
    }

    let state = activeInstances.get(tbody);
    if (!state) {
      state = { rafId: 0, lastStart: -1, lastEnd: -1, onScroll: null };
      activeInstances.set(tbody, state);
    }

    function paintWindow(force) {
      const scrollTop = container.scrollTop || 0;
      const viewH = container.clientHeight || 600;
      const startIdx = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
      const visibleCount = Math.ceil(viewH / rowHeight) + overscan * 2;
      const endIdx = Math.min(rows.length, startIdx + visibleCount);

      if (!force && startIdx === state.lastStart && endIdx === state.lastEnd) {
        return;
      }
      state.lastStart = startIdx;
      state.lastEnd = endIdx;

      const topH = startIdx * rowHeight;
      const botH = Math.max(0, (rows.length - endIdx) * rowHeight);
      const frag = document.createDocumentFragment();

      if (topH > 0) {
        const topTr = document.createElement("tr");
        topTr.className = "virtual-spacer-row";
        const topTd = document.createElement("td");
        topTd.colSpan = colSpan;
        topTd.style.height = topH + "px";
        topTr.appendChild(topTd);
        frag.appendChild(topTr);
      }

      const focusedIdx = typeof getFocusedIndex === "function" ? getFocusedIndex() : -1;
      for (let i = startIdx; i < endIdx; i++) {
        const tr = renderRow(rows[i], i);
        if (tr) {
          tr.dataset.vIdx = String(i);
          frag.appendChild(tr);
        }
      }

      if (botH > 0) {
        const botTr = document.createElement("tr");
        botTr.className = "virtual-spacer-row";
        const botTd = document.createElement("td");
        botTd.colSpan = colSpan;
        botTd.style.height = botH + "px";
        botTr.appendChild(botTd);
        frag.appendChild(botTr);
      }

      tbody.innerHTML = "";
      tbody.appendChild(frag);

      if (focusedIdx >= startIdx && focusedIdx < endIdx) {
        const focusedRow = tbody.querySelector('tr[data-v-idx="' + focusedIdx + '"]');
        if (focusedRow && document.activeElement === tbody) {
          focusedRow.focus({ preventScroll: true });
        }
      }
    }

    if (state.onScroll) {
      container.removeEventListener("scroll", state.onScroll);
    }
    state.onScroll = function () {
      if (state.rafId) return;
      state.rafId = window.requestAnimationFrame(function () {
        state.rafId = 0;
        paintWindow(false);
      });
    };
    container.addEventListener("scroll", state.onScroll, { passive: true });
    state.lastStart = -1;
    state.lastEnd = -1;
    paintWindow(true);

    return {
      scrollToIndex: function (idx) {
        if (idx < 0 || idx >= rows.length) return;
        const targetTop = idx * rowHeight;
        const viewH = container.clientHeight || 600;
        if (targetTop < container.scrollTop) {
          container.scrollTop = targetTop;
        } else if (targetTop + rowHeight > container.scrollTop + viewH) {
          container.scrollTop = targetTop + rowHeight - viewH;
        }
        paintWindow(true);
      },
    };
  }

  window.SOCLensVirtualTable = {
    render: renderVirtualTable,
  };
})();
