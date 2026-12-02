(function () {
  "use strict";

  const SEARCH_INDEX = [
    { catId: "recorded_future", catLabel: "Recorded Future", title: "RF Tenant & Instance Mappings", desc: "Auto-map or manually configure Recorded Future enterprise tenant/client mappings and multi-instance credentials." },
    { catId: "sentinelone", catLabel: "SentinelOne", title: "S1 Site & Account Mappings", desc: "Configure SentinelOne site/account tenant mappings and multi-console instances." },
    { catId: "workspace", catLabel: "Workspace & Timezone", title: "Display Timezone & Workspace Prefs", desc: "Set default IANA display timezone (ET, UTC, local) and workspace preferences." },
    { catId: "storage", catLabel: "Database & Storage", title: "SQLite / PostgreSQL Backend", desc: "Configure database backend, connection DSN, and test connectivity." },
  ];

  window.SOCLensSettingsMappings = {
    getSearchEntries: function () { return SEARCH_INDEX; },
  };
})();
