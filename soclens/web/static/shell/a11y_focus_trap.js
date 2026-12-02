(function () {
  "use strict";

  const FOCUSABLE_SELECTOR = [
    'a[href]',
    'button:not([disabled]):not(.sl-hidden)',
    'input:not([disabled]):not([type="hidden"]):not(.sl-hidden)',
    'select:not([disabled]):not(.sl-hidden)',
    'textarea:not([disabled]):not(.sl-hidden)',
    '[tabindex]:not([tabindex="-1"]):not([disabled])',
  ].join(",");

  function getFocusable(container) {
    if (!container || typeof container.querySelectorAll !== "function") return [];
    return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(function (el) {
      return el.offsetParent !== null || el === document.activeElement;
    });
  }

  function trapModalFocus(modalEl, onClose) {
    if (!modalEl) return function () {};
    const prevFocus = document.activeElement;
    const dialog = modalEl.matches && modalEl.matches('[role="dialog"]')
      ? modalEl
      : (modalEl.querySelector ? (modalEl.querySelector('[role="dialog"]') || modalEl) : modalEl);

    if (dialog && typeof dialog.setAttribute === "function") {
      if (!dialog.getAttribute("role")) dialog.setAttribute("role", "dialog");
      dialog.setAttribute("aria-modal", "true");
    }

    const initial = getFocusable(dialog);
    if (initial.length && typeof initial[0].focus === "function") {
      setTimeout(function () {
        try { initial[0].focus(); } catch (_e) {}
      }, 0);
    }

    function onKeyDown(ev) {
      if (ev.key === "Escape" && typeof onClose === "function") {
        ev.preventDefault();
        onClose();
        return;
      }
      if (ev.key !== "Tab") return;
      const list = getFocusable(dialog);
      if (!list.length) {
        ev.preventDefault();
        return;
      }
      const first = list[0];
      const last = list[list.length - 1];
      if (ev.shiftKey) {
        if (document.activeElement === first || !dialog.contains(document.activeElement)) {
          ev.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !dialog.contains(document.activeElement)) {
        ev.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", onKeyDown, true);
    return function release() {
      document.removeEventListener("keydown", onKeyDown, true);
      if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
        try { prevFocus.focus(); } catch (_e) {}
      }
    };
  }

  function bindTabActivation(el, onActivate) {
    if (!el || typeof el.addEventListener !== "function") return;
    if (!el.getAttribute("tabindex")) el.setAttribute("tabindex", "0");
    el.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        onActivate(ev);
      }
    });
  }

  window.SOCLensA11y = {
    trapModalFocus: trapModalFocus,
    bindTabActivation: bindTabActivation,
    getFocusable: getFocusable,
  };
})();
