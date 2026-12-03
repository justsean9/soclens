(function () {
  "use strict";

  const activeInstances = new WeakMap();

  function cleanupInstance(tbody) {
    const prev = activeInstances.get(tbody);
    if (!prev) return;
    if (prev.rafId && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(prev.rafId);
      prev.rafId = 0;
    }
    if (prev.onScroll && prev.container) {
      prev.container.removeEventListener("scroll", prev.onScroll);
    }
    prev.onScroll = null;
    prev.container = null;
  }

  function renderVirtualTable(opts) {
    const container = opts.container;
    const tbody = opts.tbody;
    const rows = Array.isArray(opts.rows) ? opts.rows : [];
    const threshold = typeof opts.threshold === "number" ? opts.threshold : 120;
    const chunkSize = typeof opts.chunkSize === "number" && opts.chunkSize > 0 ? opts.chunkSize : 100;
    const colSpan = typeof opts.colSpan === "number" ? opts.colSpan : 10;
    const renderRow = opts.renderRow;

    if (!tbody || typeof renderRow !== "function") return;

    cleanupInstance(tbody);

    function renderRange(startIdx, endIdx) {
      const frag = document.createDocumentFragment();
      for (let i = startIdx; i < endIdx; i++) {
        const tr = renderRow(rows[i], i);
        if (tr) {
          tr.dataset.vIdx = String(i);
          frag.appendChild(tr);
        }
      }
      return frag;
    }

    if (!container || rows.length <= threshold) {
      tbody.innerHTML = "";
      tbody.appendChild(renderRange(0, rows.length));
      return {
        scrollToIndex: function (idx) {
          const tr = tbody.children[idx];
          if (tr && typeof tr.scrollIntoView === "function") {
            tr.scrollIntoView({ block: "nearest" });
          }
        },
      };
    }

    let renderedCount = Math.min(rows.length, chunkSize);
    const loadMoreTr = document.createElement("tr");
    loadMoreTr.className = "virtual-load-more-row";
    const loadMoreTd = document.createElement("td");
    loadMoreTd.colSpan = colSpan;
    const loadMoreBtn = document.createElement("button");
    loadMoreBtn.type = "button";
    loadMoreBtn.className = "btn btn-xs btn-ghost virtual-load-more-btn";
    loadMoreTd.appendChild(loadMoreBtn);
    loadMoreTr.appendChild(loadMoreTd);

    function updateLoadMoreLabel() {
      const remaining = rows.length - renderedCount;
      if (remaining <= 0) {
        if (loadMoreTr.parentNode === tbody) loadMoreTr.remove();
        return;
      }
      loadMoreBtn.textContent =
        "Showing " +
        renderedCount +
        " of " +
        rows.length +
        " alerts — scroll or click to load " +
        Math.min(remaining, chunkSize) +
        " more";
    }

    function appendNextChunk(targetEnd) {
      if (renderedCount >= rows.length) return;
      const nextEnd = Math.min(
        rows.length,
        typeof targetEnd === "number" ? Math.max(targetEnd, renderedCount) : renderedCount + chunkSize
      );
      if (nextEnd <= renderedCount) return;
      const frag = renderRange(renderedCount, nextEnd);
      renderedCount = nextEnd;
      if (loadMoreTr.parentNode === tbody) {
        tbody.insertBefore(frag, loadMoreTr);
      } else {
        tbody.appendChild(frag);
      }
      updateLoadMoreLabel();
    }

    loadMoreBtn.addEventListener("click", function () {
      appendNextChunk();
    });

    tbody.innerHTML = "";
    tbody.appendChild(renderRange(0, renderedCount));
    if (renderedCount < rows.length) {
      updateLoadMoreLabel();
      tbody.appendChild(loadMoreTr);
    }

    const state = { rafId: 0, onScroll: null, container: container };
    state.onScroll = function () {
      if (renderedCount >= rows.length) {
        cleanupInstance(tbody);
        return;
      }
      if (state.rafId) return;
      state.rafId = window.requestAnimationFrame(function () {
        state.rafId = 0;
        const bottom = (container.scrollTop || 0) + (container.clientHeight || 600);
        const totalH = container.scrollHeight || 0;
        if (totalH > 0 && bottom >= totalH - 400) {
          appendNextChunk();
        }
      });
    };
    activeInstances.set(tbody, state);
    container.addEventListener("scroll", state.onScroll, { passive: true });

    return {
      scrollToIndex: function (idx) {
        if (idx < 0 || idx >= rows.length) return;
        if (idx >= renderedCount) {
          appendNextChunk(Math.min(rows.length, idx + 20));
        }
        const tr = tbody.querySelector('tr[data-v-idx="' + idx + '"]');
        if (tr && typeof tr.scrollIntoView === "function") {
          tr.scrollIntoView({ block: "nearest" });
        }
      },
    };
  }

  window.SOCLensVirtualTable = {
    render: renderVirtualTable,
    createDataGrid: function (opts) {
      if (window.SOCLensDataGrid && typeof window.SOCLensDataGrid.createGrid === "function") {
        return window.SOCLensDataGrid.createGrid(opts);
      }
      return null;
    },
  };
})();
