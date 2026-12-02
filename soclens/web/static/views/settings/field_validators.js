(function () {
  "use strict";

  function validateSettingInput(setting, rawValue) {
    const val = String(rawValue == null ? "" : rawValue).trim();
    if (!setting || typeof setting !== "object") return "";
    const key = String(setting.key || "").toLowerCase();
    const type = String(setting.type || "").toLowerCase();

    if (setting.required && !val) {
      return "This field is required.";
    }
    if (!val) return "";

    if (type === "int" || type === "integer" || type === "number") {
      if (!/^-?\d+(\.\d+)?$/.test(val)) {
        return "Must be a valid number.";
      }
      const num = Number(val);
      if (key.includes("port") && (num < 1 || num > 65535)) {
        return "Port must be between 1 and 65535.";
      }
    }
    if (key.includes("url") || key.includes("endpoint") || key.includes("host_url")) {
      if (!/^(\/|https?:\/\/|[a-z0-9.-]+(:\d+)?)/i.test(val)) {
        return "Enter a valid hostname or URL.";
      }
    }
    if (key.includes("email") && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
      return "Enter a valid email address.";
    }
    return "";
  }

  function applyInlineError(inputEl, errorMsg) {
    if (!inputEl) return;
    const parent = inputEl.parentElement;
    let errEl = parent ? parent.querySelector(".field-error-text") : null;
    if (errorMsg) {
      inputEl.setAttribute("aria-invalid", "true");
      if (parent) {
        if (!errEl) {
          errEl = document.createElement("div");
          errEl.className = "field-error-text";
          errEl.setAttribute("role", "alert");
          parent.appendChild(errEl);
        }
        errEl.textContent = errorMsg;
      }
    } else {
      inputEl.removeAttribute("aria-invalid");
      if (errEl) errEl.remove();
    }
  }

  window.SOCLensSettingsValidators = {
    validateSettingInput: validateSettingInput,
    applyInlineError: applyInlineError,
  };
})();
