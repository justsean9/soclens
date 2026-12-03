(function () {
  "use strict";

  function createRafPatcher(renderFn) {
    let rafId = 0;
    let dirty = false;

    function schedule() {
      dirty = true;
      if (rafId) return;
      rafId = window.requestAnimationFrame(function () {
        rafId = 0;
        if (!dirty) return;
        dirty = false;
        if (typeof renderFn === "function") renderFn();
      });
    }

    function flushNow() {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      dirty = false;
      if (typeof renderFn === "function") renderFn();
    }

    function cancel() {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      dirty = false;
    }

    return {
      schedule: schedule,
      flushNow: flushNow,
      cancel: cancel,
    };
  }

  function patchStreamingBubble(bubbleEl, state, opts) {
    if (!bubbleEl) return;
    const s = state || {};
    const o = opts || {};

    let thinkBox = bubbleEl.querySelector(".thinking-box");
    const thinkText = String(s.thinking || "").trim();
    if (o.showThinking && thinkText) {
      if (!thinkBox) {
        thinkBox = document.createElement("details");
        thinkBox.className = "thinking-box";
        thinkBox.open = true;
        const sum = document.createElement("summary");
        sum.textContent = "Live Reasoning (1)";
        const ol = document.createElement("ol");
        ol.className = "thinking-steps-list";
        const li = document.createElement("li");
        ol.appendChild(li);
        thinkBox.appendChild(sum);
        thinkBox.appendChild(ol);
        bubbleEl.insertBefore(thinkBox, bubbleEl.firstChild);
      }
      const li = thinkBox.querySelector(".thinking-steps-list li");
      if (li && li.textContent !== thinkText) {
        li.textContent = thinkText;
      }
    } else if (thinkBox && !o.showThinking) {
      thinkBox.remove();
    }

    let bodyEl = bubbleEl.querySelector(".msg-body");
    if (!bodyEl) {
      bodyEl = document.createElement("div");
      bodyEl.className = "msg-body";
      bubbleEl.appendChild(bodyEl);
    }
    const content = String(s.content || "");
    const renderFn =
      typeof o.renderMarkdown === "function"
        ? o.renderMarkdown
        : window.SOCLensMarkdown && typeof window.SOCLensMarkdown.renderSafeMarkdown === "function"
          ? window.SOCLensMarkdown.renderSafeMarkdown
          : null;

    if (renderFn) {
      const sanitizedHtml = String(renderFn(content) || "");
      if (window.Idiomorph && typeof window.Idiomorph.morph === "function") {
        window.Idiomorph.morph(bodyEl, sanitizedHtml, {
          morphStyle: "innerHTML",
          restoreFocus: true,
        });
      } else {
        bodyEl.innerHTML = sanitizedHtml;
      }
    } else {
      bodyEl.textContent = content;
    }
  }

  function morphHtml(targetEl, sanitizedHtml) {
    if (!targetEl) return;
    const html = String(sanitizedHtml || "");
    if (window.Idiomorph && typeof window.Idiomorph.morph === "function") {
      window.Idiomorph.morph(targetEl, html, {
        morphStyle: "innerHTML",
        restoreFocus: true,
      });
    } else {
      targetEl.innerHTML = html;
    }
  }

  window.SOCLensChatStream = {
    createRafPatcher: createRafPatcher,
    morphHtml: morphHtml,
    patchStreamingBubble: patchStreamingBubble,
  };
})();
