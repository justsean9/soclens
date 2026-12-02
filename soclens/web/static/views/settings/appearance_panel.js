(function () {
  "use strict";

  const SEARCH_INDEX = [
    { catId: "appearance", catLabel: "Appearance & Theme", title: "UI Theme & Retro Modes", desc: "Switch between SOCLens Dark, High-Contrast, Matrix, CRT, and Retro workstation themes." },
    { catId: "appearance", catLabel: "Appearance & Theme", title: "Navigation Layout & Density", desc: "Choose Horizontal Top Bar vs Vertical Navigation Menu and queue table density." },
  ];

  window.SOCLensSettingsAppearance = {
    getSearchEntries: function () { return SEARCH_INDEX; },
  };
})();
