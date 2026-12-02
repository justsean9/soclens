(function () {
  "use strict";

  let lastAnchorIndex = -1;

  function updateBulkBar(selectedSet, handlers) {
    const bar = document.getElementById("qBulkActionBar");
    if (!bar) return;
    const count = selectedSet ? selectedSet.size : 0;
    bar.classList.toggle("sl-hidden", count === 0);
    const cntEl = document.getElementById("qBulkCountLabel");
    if (cntEl) cntEl.textContent = count + " selected";

    if (bar.dataset.bound !== "1" && handlers) {
      bar.dataset.bound = "1";
      const assignBtn = document.getElementById("qBulkAssignBtn");
      const triageBtn = document.getElementById("qBulkTriageBtn");
      const closeBtn = document.getElementById("qBulkCloseBarBtn");
      const clearBtn = document.getElementById("qBulkClearBtn");
      if (assignBtn && handlers.onAssign) assignBtn.addEventListener("click", handlers.onAssign);
      if (triageBtn && handlers.onTriage) triageBtn.addEventListener("click", handlers.onTriage);
      if (closeBtn && handlers.onClose) closeBtn.addEventListener("click", handlers.onClose);
      if (clearBtn && handlers.onClear) clearBtn.addEventListener("click", handlers.onClear);
    }
  }

  function handleRowCheckboxClick(ev, idx, visibleItems, selectedSet, tbodyEl) {
    const item = visibleItems[idx];
    if (!item) return;
    const key = item.event_key;
    const checked = Boolean(ev.target && ev.target.checked);

    if (ev.shiftKey && lastAnchorIndex >= 0 && lastAnchorIndex < visibleItems.length) {
      const start = Math.min(lastAnchorIndex, idx);
      const end = Math.max(lastAnchorIndex, idx);
      for (let i = start; i <= end; i++) {
        const it = visibleItems[i];
        if (!it) continue;
        if (checked) selectedSet.add(it.event_key);
        else selectedSet.delete(it.event_key);
        if (tbodyEl) {
          const rowEl = tbodyEl.querySelector('tr[data-event-key="' + CSS.escape(it.event_key) + '"]');
          if (rowEl) {
            rowEl.classList.toggle("selected-row", checked);
            const cb = rowEl.querySelector('input[type="checkbox"]');
            if (cb) cb.checked = checked;
          }
        }
      }
    } else {
      if (checked) selectedSet.add(key);
      else selectedSet.delete(key);
      if (tbodyEl) {
        const rowEl = tbodyEl.querySelector('tr[data-event-key="' + CSS.escape(key) + '"]');
        if (rowEl) rowEl.classList.toggle("selected-row", checked);
      }
    }
    lastAnchorIndex = idx;
  }

  function resetAnchor() {
    lastAnchorIndex = -1;
  }

  window.SOCLensQueueBulk = {
    updateBulkBar: updateBulkBar,
    handleRowCheckboxClick: handleRowCheckboxClick,
    resetAnchor: resetAnchor,
  };
})();
