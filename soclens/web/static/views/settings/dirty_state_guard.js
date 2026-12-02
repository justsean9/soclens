(function () {
  "use strict";

  let beforeUnloadBound = false;
  let currentDirtyCountFn = null;

  function ensureBeforeUnload(getDirtyCountFn) {
    currentDirtyCountFn = getDirtyCountFn;
    if (beforeUnloadBound) return;
    beforeUnloadBound = true;
    window.addEventListener("beforeunload", function (ev) {
      const cnt = typeof currentDirtyCountFn === "function" ? currentDirtyCountFn() : 0;
      if (cnt > 0) {
        ev.preventDefault();
        ev.returnValue = "";
      }
    });
  }

  function renderUnsavedBar(container, dirtyEdits, opts) {
    if (!container) return;
    const o = opts || {};
    const count = dirtyEdits ? dirtyEdits.size : 0;
    let bar = container.querySelector(".settings-unsaved-bar");
    if (count === 0) {
      if (bar) bar.remove();
      return;
    }
    if (!bar) {
      bar = document.createElement("div");
      bar.className = "settings-unsaved-bar";
      bar.setAttribute("role", "region");
      bar.setAttribute("aria-label", "Unsaved Settings Changes");
      container.appendChild(bar);
    }
    bar.innerHTML = "";

    const msg = document.createElement("span");
    msg.style.cssText = "font-size:12px;font-weight:700;color:var(--warn-bright);";
    msg.textContent = count + " unsaved setting change" + (count === 1 ? "" : "s");
    bar.appendChild(msg);

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;";

    const reviewBtn = document.createElement("button");
    reviewBtn.type = "button";
    reviewBtn.className = "btn btn-xs btn-ghost";
    reviewBtn.textContent = "Review Diff";
    reviewBtn.addEventListener("click", function () {
      const keys = Array.from(dirtyEdits.keys()).join(", ");
      if (typeof o.onReview === "function") o.onReview(keys);
    });

    const discardBtn = document.createElement("button");
    discardBtn.type = "button";
    discardBtn.className = "btn btn-xs btn-danger";
    discardBtn.textContent = "Discard";
    discardBtn.addEventListener("click", function () {
      if (typeof o.onDiscard === "function") o.onDiscard();
    });

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-xs btn-ok";
    saveBtn.textContent = "Save Settings";
    saveBtn.addEventListener("click", function () {
      if (typeof o.onSave === "function") o.onSave();
    });

    actions.appendChild(reviewBtn);
    actions.appendChild(discardBtn);
    actions.appendChild(saveBtn);
    bar.appendChild(actions);
  }

  window.SOCLensSettingsDirtyGuard = {
    ensureBeforeUnload: ensureBeforeUnload,
    renderUnsavedBar: renderUnsavedBar,
  };
})();
