(function () {
  "use strict";

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getMenuEl() {
    return document.getElementById("wlCtxMenu");
  }

  function close() {
    const menu = getMenuEl();
    if (!menu) return;
    menu.classList.remove("open");
    menu.innerHTML = "";
  }

  function detectContextIocCandidate(title, explicitIoc) {
    const ChatCommon = typeof window !== "undefined" ? window.SOCLensChatCommon : null;
    if (!ChatCommon || typeof ChatCommon.looksLikeIoc !== "function") return "";
    if (explicitIoc && ChatCommon.looksLikeIoc(explicitIoc)) {
      return String(explicitIoc).trim();
    }
    try {
      const sel = window.getSelection ? String(window.getSelection().toString() || "").trim() : "";
      if (sel && sel.length <= 512 && ChatCommon.looksLikeIoc(sel)) {
        return sel;
      }
    } catch (_err) {}
    const cleanTitle = String(title || "").trim();
    if (cleanTitle && cleanTitle.length <= 256 && ChatCommon.looksLikeIoc(cleanTitle)) {
      return cleanTitle;
    }
    return "";
  }

  function show(ev, title, items, anchorEl, extraOpts) {
    const menu = getMenuEl();
    if (!menu) return;
    if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
    if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();

    menu.innerHTML = "";

    const head = document.createElement("div");
    head.className = "ctx-menu-head";
    head.textContent = String(title || "Actions");
    menu.appendChild(head);

    const list = Array.isArray(items) ? items.slice() : [];
    const hasDefangEntry = list.some(function (it) {
      return it && typeof it.label === "string" && it.label.toLowerCase().includes("defang");
    });
    const iocCand = detectContextIocCandidate(title, extraOpts && extraOpts.iocValue);
    if (!hasDefangEntry && iocCand && typeof window !== "undefined" && window.SOCLensChatCommon) {
      if (list.length > 0) {
        list.push({ separator: true });
      }
      list.push({
        label: "Copy Defanged IOC",
        shortcut: "hxxp/[.]",
        onClick: function () {
          window.SOCLensChatCommon.copyDefanged(iocCand);
        },
      });
    }

    for (const item of list) {
      if (!item) continue;
      if (item.separator) {
        const sep = document.createElement("div");
        sep.className = "ctx-sep";
        menu.appendChild(sep);
        continue;
      }
      if (item.note) {
        const note = document.createElement("div");
        note.style.padding = "4px 9px";
        note.style.fontSize = "10px";
        note.style.color = "var(--text-dim)";
        note.textContent = String(item.note);
        menu.appendChild(note);
        continue;
      }

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "ctx-item";
      if (item.danger) btn.classList.add("danger");
      if (item.leftParity) btn.classList.add("has-left-parity");
      if (item.disabled) btn.disabled = true;

      const labelSpan = document.createElement("span");
      labelSpan.textContent = String(item.label || "");
      btn.appendChild(labelSpan);

      if (item.shortcut) {
        const scSpan = document.createElement("span");
        scSpan.className = "ctx-shortcut";
        scSpan.textContent = String(item.shortcut);
        btn.appendChild(scSpan);
      }

      btn.addEventListener("click", function (clickEv) {
        clickEv.stopPropagation();
        if (btn.disabled) return;
        close();
        if (typeof item.onClick === "function") {
          item.onClick();
        }
      });

      menu.appendChild(btn);
    }

    menu.classList.add("open");

    let clientX = 16;
    let clientY = 16;
    if (ev && typeof ev.clientX === "number" && (ev.clientX > 0 || ev.clientY > 0)) {
      clientX = ev.clientX;
      clientY = ev.clientY;
    } else if (anchorEl && typeof anchorEl.getBoundingClientRect === "function") {
      const aRect = anchorEl.getBoundingClientRect();
      clientX = aRect.left;
      clientY = aRect.bottom + 4;
    } else if (ev && ev.currentTarget && typeof ev.currentTarget.getBoundingClientRect === "function") {
      const tRect = ev.currentTarget.getBoundingClientRect();
      clientX = tRect.left;
      clientY = tRect.bottom + 4;
    }

    const rect = menu.getBoundingClientRect();
    const x = Math.max(8, Math.min(clientX, window.innerWidth - rect.width - 10));
    const y = Math.max(8, Math.min(clientY, window.innerHeight - rect.height - 10));
    menu.style.left = x + "px";
    menu.style.top = y + "px";
  }

  function open(ev, opts) {
    const cfg = opts || {};
    return show(ev, cfg.title || "Actions", cfg.items || [], cfg.anchorEl || null, cfg);
  }

  function attachContextTrigger(element, buildMenuFn) {
    if (!element || typeof buildMenuFn !== "function") return;
    element.addEventListener("contextmenu", function (ev) {
      const res = buildMenuFn(ev);
      if (!res) return;
      show(ev, res.title || "Actions", res.items || [], element, res);
    });
  }

  function createParityButton(buildMenuFn, label, titleText) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-xs btn-ghost";
    btn.textContent = label || "⋯";
    btn.title = titleText || "Open contextual actions menu";
    btn.setAttribute("aria-label", btn.title);
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      const res = typeof buildMenuFn === "function" ? buildMenuFn(ev) : null;
      if (!res) return;
      show(ev, res.title || "Actions", res.items || [], btn, res);
    });
    return btn;
  }

  document.addEventListener("click", function (ev) {
    const menu = getMenuEl();
    if (menu && menu.classList.contains("open") && !menu.contains(ev.target)) {
      close();
    }
  });
  window.addEventListener("blur", close);
  window.addEventListener("resize", close);

  window.SOCLensCtxMenu = {
    escapeHtml: escapeHtml,
    show: show,
    open: open,
    close: close,
    attachContextTrigger: attachContextTrigger,
    createParityButton: createParityButton,
    detectContextIocCandidate: detectContextIocCandidate,
  };
})();
