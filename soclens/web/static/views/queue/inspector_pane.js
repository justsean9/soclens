(function () {
  "use strict";

  function enhanceEntityChips(container, onChipActivate) {
    if (!container) return;
    container.querySelectorAll(".entity-chip, .ioc-chip").forEach(function (chip) {
      if (chip.dataset.a11yBound === "1") return;
      chip.dataset.a11yBound = "1";
      chip.setAttribute("tabindex", "0");
      if (!chip.getAttribute("role")) chip.setAttribute("role", "button");
      chip.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          if (typeof onChipActivate === "function") onChipActivate(chip, ev);
          else chip.click();
        }
      });
    });
  }

  window.SOCLensQueueInspector = {
    enhanceEntityChips: enhanceEntityChips,
  };
})();
