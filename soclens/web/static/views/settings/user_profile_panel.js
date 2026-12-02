(function () {
  "use strict";

  const SEARCH_INDEX = [
    { catId: "user_credentials", catLabel: "User Profile & Credentials", title: "Personal API Keys & User Password", desc: "Manage encrypted per-analyst Splunk, SentinelOne, and Recorded Future tokens and unlock password." },
    { catId: "user_credentials", catLabel: "User Profile & Credentials", title: "Analyst Identity & Expiration Alerts", desc: "Configure personal analyst ID, display name, and token expiration warning days." },
  ];

  window.SOCLensSettingsUserProfile = {
    getSearchEntries: function () { return SEARCH_INDEX; },
  };
})();
