(function () {
  "use strict";

  const API = window.SOCLensAPI;
  function showToast(msg, opts) {
    if (window.SOCLensShell && typeof window.SOCLensShell.showToast === "function") {
      window.SOCLensShell.showToast(msg, opts);
    }
  }

  async function checkAndLaunchOnboardingWizard() {
    let obStatus = null;
    try {
      obStatus = await API.apiFetch("/api/onboarding/status");
    } catch (_err) {
      return;
    }
    if (!obStatus || !obStatus.needs_onboarding) return;

    await new Promise(function (resolve) {
      const backdrop = document.createElement("div");
      backdrop.id = "soclensOnboardingBackdrop";
      backdrop.style.cssText = "position:fixed;inset:0;z-index:9999;background:rgba(10,14,22,0.86);display:flex;align-items:center;justify-content:center;padding:16px;";

      const card = document.createElement("div");
      card.className = "es-context-card";
      card.style.cssText = "width:100%;max-width:620px;max-height:90vh;overflow:auto;padding:18px;background:var(--bg-surface);border:1px solid var(--border);border-radius:10px;box-shadow:0 20px 60px rgba(0,0,0,0.55);";
      backdrop.appendChild(card);
      document.body.appendChild(backdrop);

      const state = {
        step: "choose_mode",
        mode: "local",
        backend: "postgresql",
        host: "",
        port: "5432",
        name: "soclens",
        user: "soclens",
        password: "",
        dsn: "",
        sslMode: "prefer",
        sqlitePath: "",
        dbPasswordConfigured: Boolean(obStatus.db_password_configured),
        isAdmin: false,
        adminPw: "",
        adminPwConfirm: "",
        userAnalystId: "",
        userDisplayName: "",
        userSplunkEs: "",
        userWarnDays: "14",
        userTimezone: "UTC",
        userProfile: obStatus.profile_name || "default",
        availableProfiles: Array.isArray(obStatus.profiles) ? obStatus.profiles : ["default"],
        userPw: "",
        userPwConfirm: "",
        userProfilePayload: null,
        credDrafts: {},
        pendingStatusPatch: null,
        error: "",
        info: "",
        busy: false,
      };

      function closeWizard(statusPatch) {
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        if (statusPatch) applyStatusPayload(statusPatch);
        resolve();
      }

      function renderWizard() {
        card.innerHTML = "";
        const h = document.createElement("div");
        h.style.cssText = "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;";
        const title = document.createElement("strong");
        title.style.cssText = "font-size:15px;color:var(--text-bright);";
        title.textContent = "SOCLens Initial Setup Wizard";
        const pill = document.createElement("span");
        pill.className = "sev-pill sev-Medium";
        pill.textContent = "0 SETTINGS ON DISK";
        h.appendChild(title);
        h.appendChild(pill);
        card.appendChild(h);

        if (state.error) {
          const errBox = document.createElement("div");
          errBox.style.cssText = "padding:8px 10px;margin-bottom:10px;border-radius:6px;background:rgba(248,81,73,0.14);border:1px solid rgba(248,81,73,0.5);color:var(--danger-bright);font-size:12px;";
          errBox.textContent = state.error;
          card.appendChild(errBox);
        }
        if (state.info) {
          const infoBox = document.createElement("div");
          infoBox.style.cssText = "padding:8px 10px;margin-bottom:10px;border-radius:6px;background:rgba(46,160,67,0.14);border:1px solid rgba(46,160,67,0.5);color:var(--ok-bright);font-size:12px;";
          infoBox.textContent = state.info;
          card.appendChild(infoBox);
        }

        function mkField(labelTxt, inputEl) {
          const fg = document.createElement("div");
          fg.className = "field-group";
          fg.style.marginBottom = "8px";
          const lbl = document.createElement("label");
          lbl.className = "field-label";
          lbl.textContent = labelTxt;
          fg.appendChild(lbl);
          fg.appendChild(inputEl);
          return fg;
        }

        if (state.step === "choose_mode") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:12px;";
          desc.textContent = "No local settings were found on disk. Choose whether to run with a Local embedded database (SQLite — single-user Admin) or connect to a Hosted team database (PostgreSQL / MySQL / Custom DSN).";
          card.appendChild(desc);

          const btnRow = document.createElement("div");
          btnRow.style.cssText = "display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;";

          const localBtn = document.createElement("button");
          localBtn.type = "button";
          localBtn.className = "btn btn-primary";
          localBtn.style.cssText = "padding:12px 14px;text-align:left;display:flex;flex-direction:column;align-items:flex-start;gap:4px;white-space:normal;line-height:1.35;min-width:0;height:auto;";
          localBtn.innerHTML = "<strong>Local DB (SQLite)</strong><span style='font-size:11px;font-weight:400;opacity:0.9;'>Single-machine embedded DB. Automatically grants Admin Mode.</span>";
          localBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/configure-db", {
                method: "POST",
                body: { mode: "local", db_backend: "sqlite" },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled), dialect: res.storage_dialect };
              state.step = "user_setup";
              state.info = "Local SQLite DB initialized. Now create your individual user profile & password.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });

          const hostedBtn = document.createElement("button");
          hostedBtn.type = "button";
          hostedBtn.className = "btn btn-cyan";
          hostedBtn.style.cssText = "padding:12px 14px;text-align:left;display:flex;flex-direction:column;align-items:flex-start;gap:4px;white-space:normal;line-height:1.35;min-width:0;height:auto;";
          hostedBtn.innerHTML = "<strong>Hosted DB (Team / Enterprise)</strong><span style='font-size:11px;font-weight:400;opacity:0.9;'>PostgreSQL, MySQL, or Custom DSN with Admin Password governance.</span>";
          hostedBtn.addEventListener("click", function () {
            state.mode = "hosted";
            state.step = "hosted_db";
            state.error = "";
            renderWizard();
          });

          btnRow.appendChild(localBtn);
          btnRow.appendChild(hostedBtn);
          card.appendChild(btnRow);
          return;
        }

        if (state.step === "hosted_db") {
          const sel = document.createElement("select");
          sel.className = "select";
          for (const [val, lbl] of [["postgresql", "PostgreSQL (pg8000)"], ["mysql", "MySQL / MariaDB (PyMySQL)"], ["custom", "Custom SQLAlchemy DSN"]]) {
            const opt = document.createElement("option");
            opt.value = val;
            opt.textContent = lbl;
            opt.selected = state.backend === val;
            sel.appendChild(opt);
          }
          sel.addEventListener("change", function () {
            state.backend = sel.value;
            if (state.backend === "postgresql" && state.port === "3306") state.port = "5432";
            if (state.backend === "mysql" && state.port === "5432") state.port = "3306";
            renderWizard();
          });
          card.appendChild(mkField("Hosted Database Type", sel));

          if (state.backend === "custom") {
            const dsnInp = document.createElement("input");
            dsnInp.type = "text";
            dsnInp.className = "input";
            dsnInp.placeholder = "postgresql+pg8000://user:pass@host:5432/soclens";
            dsnInp.value = state.dsn;
            dsnInp.addEventListener("input", function () { state.dsn = dsnInp.value; });
            card.appendChild(mkField("SQLAlchemy DSN", dsnInp));
          } else {
            const grid = document.createElement("div");
            grid.className = "form-2col";
            function addText(lbl, val, ph, onChg, isPw) {
              const inp = document.createElement("input");
              inp.type = isPw ? "password" : "text";
              inp.className = "input";
              inp.placeholder = ph;
              inp.value = val;
              inp.addEventListener("input", function () { onChg(inp.value); });
              grid.appendChild(mkField(lbl, inp));
            }
            addText("Host", state.host, "db.example.internal", function (v) { state.host = v; }, false);
            addText("Port", state.port, state.backend === "mysql" ? "3306" : "5432", function (v) { state.port = v; }, false);
            addText("Database Name", state.name, "soclens", function (v) { state.name = v; }, false);
            addText("Username", state.user, "soclens", function (v) { state.user = v; }, false);
            addText("Password", state.password, "Database password", function (v) { state.password = v; }, true);

            const sslSel = document.createElement("select");
            sslSel.className = "select";
            for (const m of ["disable", "prefer", "require", "verify-ca", "verify-full"]) {
              const o = document.createElement("option");
              o.value = m;
              o.textContent = m;
              o.selected = state.sslMode === m;
              sslSel.appendChild(o);
            }
            sslSel.addEventListener("change", function () { state.sslMode = sslSel.value; });
            grid.appendChild(mkField("SSL / TLS Mode", sslSel));
            card.appendChild(grid);
          }

          const acts = document.createElement("div");
          acts.style.cssText = "display:flex;justify-content:space-between;gap:8px;margin-top:12px;";
          const backBtn = document.createElement("button");
          backBtn.type = "button";
          backBtn.className = "btn btn-ghost";
          backBtn.textContent = "<- Back";
          backBtn.addEventListener("click", function () { state.step = "choose_mode"; state.error = ""; renderWizard(); });

          const rightBtns = document.createElement("div");
          rightBtns.style.cssText = "display:flex;gap:8px;";
          const testBtn = document.createElement("button");
          testBtn.type = "button";
          testBtn.className = "btn btn-cyan";
          testBtn.textContent = "Test Connection";
          testBtn.addEventListener("click", async function () {
            state.error = "";
            state.info = "";
            try {
              const res = await API.apiFetch("/api/settings/test-db", {
                method: "POST",
                body: {
                  db_backend: state.backend,
                  db_host: state.host,
                  db_port: state.port,
                  db_name: state.name,
                  db_user: state.user,
                  db_password: state.password,
                  db_dsn: state.dsn,
                  db_ssl_mode: state.sslMode,
                },
              });
              state.info = res.ok ? ("Connection succeeded (" + (res.dialect || state.backend) + ").") : (res.error || "Connection failed.");
              if (!res.ok) state.error = state.info;
            } catch (err) {
              state.error = err.message || String(err);
            }
            renderWizard();
          });

          const nextBtn = document.createElement("button");
          nextBtn.type = "button";
          nextBtn.className = "btn btn-ok";
          nextBtn.textContent = state.busy ? "Connecting..." : "Connect & Continue ->";
          nextBtn.disabled = state.busy;
          nextBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            state.info = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/configure-db", {
                method: "POST",
                body: {
                  mode: "hosted",
                  db_backend: state.backend,
                  db_host: state.host,
                  db_port: state.port,
                  db_name: state.name,
                  db_user: state.user,
                  db_password: state.password,
                  db_dsn: state.dsn,
                  db_ssl_mode: state.sslMode,
                },
              });
              state.busy = false;
              state.dbPasswordConfigured = Boolean(res.db_password_configured);
              state.step = state.dbPasswordConfigured ? "existing_db_role" : "admin_setup";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          rightBtns.appendChild(testBtn);
          rightBtns.appendChild(nextBtn);
          acts.appendChild(backBtn);
          acts.appendChild(rightBtns);
          card.appendChild(acts);
          return;
        }

        if (state.step === "admin_setup") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "This database is not set up yet. Configure the Admin Password (minimum 20 characters) to initialize Admin Mode.";
          card.appendChild(desc);

          const p1 = document.createElement("input");
          p1.type = "password";
          p1.className = "input";
          p1.placeholder = "Admin Password (minimum 20 characters)...";
          p1.value = state.adminPw;
          p1.addEventListener("input", function () { state.adminPw = p1.value; });

          const p2 = document.createElement("input");
          p2.type = "password";
          p2.className = "input";
          p2.placeholder = "Confirm Admin Password...";
          p2.value = state.adminPwConfirm;
          p2.addEventListener("input", function () { state.adminPwConfirm = p2.value; });

          card.appendChild(mkField("Admin Password (min 20 chars)", p1));
          card.appendChild(mkField("Confirm Admin Password", p2));

          const finishBtn = document.createElement("button");
          finishBtn.type = "button";
          finishBtn.className = "btn btn-ok";
          finishBtn.textContent = state.busy ? "Initializing..." : "Initialize Admin & Complete Setup";
          finishBtn.disabled = state.busy;
          finishBtn.addEventListener("click", async function () {
            if (state.adminPw.trim().length < 20) {
              state.error = "Admin password must be at least 20 characters.";
              renderWizard();
              return;
            }
            if (state.adminPw !== state.adminPwConfirm) {
              state.error = "Passwords do not match.";
              renderWizard();
              return;
            }
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/setup-admin", {
                method: "POST",
                body: { password: state.adminPw, confirm_password: state.adminPwConfirm },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled) };
              state.step = "user_setup";
              state.info = "Database Admin initialized. Now create your individual user profile & password.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(finishBtn);
          return;
        }

        if (state.step === "existing_db_role") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "This database is already configured. Are you an Admin with the Admin Password, or a standard Analyst?";
          card.appendChild(desc);

          const chkLbl = document.createElement("label");
          chkLbl.style.cssText = "display:flex;align-items:center;gap:8px;margin-bottom:10px;cursor:pointer;";
          const chk = document.createElement("input");
          chk.type = "checkbox";
          chk.checked = state.isAdmin;
          chk.addEventListener("change", function () { state.isAdmin = chk.checked; renderWizard(); });
          chkLbl.appendChild(chk);
          chkLbl.appendChild(document.createTextNode("I am an Admin and have the Admin Password"));
          card.appendChild(chkLbl);

          if (state.isAdmin) {
            const pInp = document.createElement("input");
            pInp.type = "password";
            pInp.className = "input";
            pInp.placeholder = "Enter DB Admin Password...";
            pInp.value = state.adminPw;
            pInp.addEventListener("input", function () { state.adminPw = pInp.value; });
            card.appendChild(mkField("Admin Password", pInp));
          }

          const goBtn = document.createElement("button");
          goBtn.type = "button";
          goBtn.className = "btn btn-primary";
          goBtn.textContent = state.busy ? "Rehydrating..." : "Rehydrate Settings & Continue";
          goBtn.disabled = state.busy;
          goBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/complete", {
                method: "POST",
                body: { is_admin: state.isAdmin, password: state.adminPw },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled) };
              state.step = "user_setup";
              state.info = "Rehydrated " + (res.rehydrated_count || 0) + " DB setting(s). Now create or unlock your user profile.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(goBtn);
          return;
        }

        if (state.step === "user_setup") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "Configure your individual user profile, preferences, and password (min 12 chars). Your password encrypts and stores your personal S1, Splunk, and RF API keys in the database. Existing users can enter their username & password to rehydrate.";
          card.appendChild(desc);

          const grid = document.createElement("div");
          grid.className = "form-2col";

          const uId = document.createElement("input");
          uId.type = "text";
          uId.className = "input";
          uId.placeholder = "Username / Analyst ID (e.g. jdoe)...";
          uId.value = state.userAnalystId;
          uId.addEventListener("input", function () { state.userAnalystId = uId.value; });

          const uDisp = document.createElement("input");
          uDisp.type = "text";
          uDisp.className = "input";
          uDisp.placeholder = "Display Name (optional)...";
          uDisp.value = state.userDisplayName;
          uDisp.addEventListener("input", function () { state.userDisplayName = uDisp.value; });

          const uEs = document.createElement("input");
          uEs.type = "text";
          uEs.className = "input";
          uEs.placeholder = "Splunk ES Username (for alert ownership)...";
          uEs.value = state.userSplunkEs;
          uEs.addEventListener("input", function () { state.userSplunkEs = uEs.value; });

          const uWarn = document.createElement("input");
          uWarn.type = "number";
          uWarn.min = "1";
          uWarn.max = "365";
          uWarn.className = "input";
          uWarn.value = state.userWarnDays;
          uWarn.addEventListener("input", function () { state.userWarnDays = uWarn.value; });

          const tzSel = document.createElement("select");
          tzSel.className = "select";
          for (const tz of ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Berlin", "Asia/Tokyo"]) {
            const o = document.createElement("option");
            o.value = tz;
            o.textContent = tz;
            o.selected = state.userTimezone === tz;
            tzSel.appendChild(o);
          }
          tzSel.addEventListener("change", function () { state.userTimezone = tzSel.value; });

          const profSel = document.createElement("select");
          profSel.className = "select";
          for (const p of (state.availableProfiles || ["default"])) {
            const o = document.createElement("option");
            o.value = p;
            o.textContent = p;
            o.selected = state.userProfile === p;
            profSel.appendChild(o);
          }
          profSel.addEventListener("change", function () { state.userProfile = profSel.value; });

          const uPw1 = document.createElement("input");
          uPw1.type = "password";
          uPw1.className = "input";
          uPw1.placeholder = "User Password (min 12 characters)...";
          uPw1.value = state.userPw;
          uPw1.addEventListener("input", function () { state.userPw = uPw1.value; });

          const uPw2 = document.createElement("input");
          uPw2.type = "password";
          uPw2.className = "input";
          uPw2.placeholder = "Confirm User Password (new profiles)...";
          uPw2.value = state.userPwConfirm;
          uPw2.addEventListener("input", function () { state.userPwConfirm = uPw2.value; });

          grid.appendChild(mkField("Username / Analyst ID", uId));
          grid.appendChild(mkField("Display Name", uDisp));
          grid.appendChild(mkField("Splunk ES User Profile", uEs));
          grid.appendChild(mkField("Token Expiry Warning (Days)", uWarn));
          grid.appendChild(mkField("Display Timezone", tzSel));
          grid.appendChild(mkField("Tenant Profile", profSel));
          grid.appendChild(mkField("User Password (min 12 chars)", uPw1));
          grid.appendChild(mkField("Confirm User Password", uPw2));
          card.appendChild(grid);

          const nextUserBtn = document.createElement("button");
          nextUserBtn.type = "button";
          nextUserBtn.className = "btn btn-ok";
          nextUserBtn.style.marginTop = "10px";
          nextUserBtn.textContent = state.busy ? "Saving..." : "Save Profile & Configure API Keys ->";
          nextUserBtn.disabled = state.busy;
          nextUserBtn.addEventListener("click", async function () {
            if (!state.userAnalystId.trim()) {
              state.error = "Username / Analyst ID is required.";
              renderWizard();
              return;
            }
            if (state.userPw.trim().length < 12) {
              state.error = "User password must be at least 12 characters.";
              renderWizard();
              return;
            }
            if (state.userPwConfirm && state.userPw !== state.userPwConfirm) {
              state.error = "User passwords do not match.";
              renderWizard();
              return;
            }
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/setup-user", {
                method: "POST",
                body: {
                  analyst_id: state.userAnalystId.trim(),
                  display_name: state.userDisplayName.trim(),
                  splunk_es_user: state.userSplunkEs.trim(),
                  token_expiry_warn_days: Number(state.userWarnDays || 14),
                  soclens_timezone: state.userTimezone,
                  active_profile: state.userProfile,
                  password: state.userPw,
                  confirm_password: state.userPwConfirm || state.userPw,
                },
              });
              state.pendingStatusPatch = Object.assign({}, state.pendingStatusPatch || {}, {
                admin_enabled: Boolean(res.admin_enabled),
                user_unlocked: Boolean(res.user_unlocked),
                user_analyst_id: res.analyst_id,
                runtime_user_unlocked: Boolean(res.user_unlocked),
                runtime_user_analyst_id: res.analyst_id,
              });
              try {
                state.userProfilePayload = await API.apiFetch("/api/user/profile");
              } catch (_e) {
                state.userProfilePayload = null;
              }
              state.busy = false;
              state.info = res.rehydrated_credentials
                ? ("Rehydrated " + res.rehydrated_credentials + " personal credential(s) for '" + res.analyst_id + "'.")
                : ("Profile ready for '" + res.analyst_id + "'. Enter your personal API tokens below or skip for now.");
              state.step = "user_credentials";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(nextUserBtn);
          return;
        }

        if (state.step === "user_credentials") {
          const slots = (state.userProfilePayload && state.userProfilePayload.slots) || {};
          const ssMeta = (state.userProfilePayload && state.userProfilePayload.secret_store) || {};
          const allGroups = [
            ["sentinelone", "SentinelOne Personal API Tokens", slots.sentinelone || []],
            ["splunk", "Splunk / Splunk ES Personal Credentials", slots.splunk || []],
            ["recorded_future", "Recorded Future Personal API Keys", slots.recorded_future || []],
          ];
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:8px;";
          desc.textContent = "Enter your personal API credentials for profile '" + state.userProfile + "' (optional — you can also add or update these anytime in User Settings -> 0. User Profile & API Keys).";
          card.appendChild(desc);

          if (ssMeta.enabled) {
            const pamGrp = document.createElement("div");
            pamGrp.style.cssText = "border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px;";
            const pamTitle = document.createElement("strong");
            pamTitle.style.cssText = "font-size:12px;color:var(--warn-bright);display:block;margin-bottom:4px;";
            pamTitle.textContent = "Secret Management (" + String(ssMeta.provider || "pam").toUpperCase() + " • " + String(ssMeta.auth_mode || "") + ")";
            pamGrp.appendChild(pamTitle);
            const pamGrid = document.createElement("div");
            pamGrid.className = "form-2col";
            const pamInputs = {};
            for (const rf of (ssMeta.required_fields || [])) {
              const pInp = document.createElement("input");
              pInp.type = rf.type === "password" ? "password" : "text";
              pInp.className = "input";
              pInp.placeholder = rf.placeholder || "";
              pamInputs[rf.key] = pInp;
              pamGrid.appendChild(mkField(rf.label || rf.key, pInp));
            }
            pamGrp.appendChild(pamGrid);
            const pamHydBtn = document.createElement("button");
            pamHydBtn.type = "button";
            pamHydBtn.className = "btn btn-xs btn-purple";
            pamHydBtn.style.marginTop = "6px";
            pamHydBtn.textContent = "Authenticate & Hydrate from PAM";
            pamHydBtn.addEventListener("click", async function () {
              const pBody = {};
              for (const k of Object.keys(pamInputs)) {
                if (pamInputs[k].value.trim()) pBody[k] = pamInputs[k].value.trim();
              }
              try {
                state.userProfilePayload = await API.apiFetch("/api/user/hydrate-secrets", { method: "POST", body: pBody });
                state.info = state.userProfilePayload.message || "Hydrated personal keys from PAM.";
                state.error = "";
                renderWizard();
              } catch (err) {
                state.error = err.message || String(err);
                renderWizard();
              }
            });
            pamGrp.appendChild(pamHydBtn);
            card.appendChild(pamGrp);
          }

          for (const [svcKey, svcTitle, svcSlots] of allGroups) {
            if (!svcSlots.length) continue;
            const grp = document.createElement("div");
            grp.style.cssText = "border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px;";
            const hLbl = document.createElement("strong");
            hLbl.style.cssText = "font-size:12px;color:var(--warn-bright);display:block;margin-bottom:4px;";
            hLbl.textContent = svcTitle;
            grp.appendChild(hLbl);
            for (const sl of svcSlots) {
              const isPam = Boolean(sl.pam_managed || (sl.credential && sl.credential.pam_managed));
              const draftKey = svcKey + "::" + sl.instance_id;
              if (!state.credDrafts[draftKey]) state.credDrafts[draftKey] = { service: svcKey, instance_id: sl.instance_id, pam_managed: isPam };
              const d = state.credDrafts[draftKey];
              const sub = document.createElement("div");
              sub.style.cssText = "font-size:11px;color:var(--text-bright);margin-top:4px;";
              sub.textContent = sl.label + (sl.url ? (" (" + sl.url + ")") : "") + (isPam ? " [MANAGED BY PAM]" : "") + (sl.credential && sl.credential.cred_configured ? " [SET]" : "");
              grp.appendChild(sub);
              if (isPam) continue;
              const row = document.createElement("div");
              row.className = "form-2col";
              row.style.marginTop = "4px";
              if (svcKey === "splunk") {
                const uI = document.createElement("input");
                uI.type = "text";
                uI.className = "input";
                uI.placeholder = "Username";
                uI.value = d.username || (sl.credential && sl.credential.username) || "";
                uI.addEventListener("input", function () { d.username = uI.value; });
                const tI = document.createElement("input");
                tI.type = "password";
                tI.className = "input";
                tI.placeholder = "Bearer Token (opt.)";
                tI.value = d.token || "";
                tI.addEventListener("input", function () { d.token = tI.value; });
                const pwI = document.createElement("input");
                pwI.type = "password";
                pwI.className = "input";
                pwI.placeholder = "Password (opt. if no token)";
                pwI.value = d.password || "";
                pwI.addEventListener("input", function () { d.password = pwI.value; });
                row.appendChild(uI);
                row.appendChild(tI);
                row.appendChild(pwI);
              } else {
                const tI = document.createElement("input");
                tI.type = "password";
                tI.className = "input";
                tI.placeholder = "Personal API Token";
                tI.addEventListener("input", function () { d.api_token = tI.value; });
                row.appendChild(tI);
              }
              const eI = document.createElement("input");
              eI.type = "date";
              eI.className = "input";
              eI.title = "Optional expiration date";
              eI.addEventListener("input", function () { d.expires_at = eI.value; });
              row.appendChild(eI);
              grp.appendChild(row);
            }
            card.appendChild(grp);
          }

          const btnRow = document.createElement("div");
          btnRow.style.cssText = "display:flex;justify-content:flex-end;gap:8px;margin-top:10px;";
          const skipBtn = document.createElement("button");
          skipBtn.type = "button";
          skipBtn.className = "btn btn-ghost";
          skipBtn.textContent = "Skip / Finish";
          skipBtn.addEventListener("click", function () {
            showToast("Setup complete for '" + state.userAnalystId.trim() + "'.");
            closeWizard(state.pendingStatusPatch);
          });
          const saveCredsBtn = document.createElement("button");
          saveCredsBtn.type = "button";
          saveCredsBtn.className = "btn btn-ok";
          saveCredsBtn.textContent = state.busy ? "Saving..." : "Save Credentials & Finish";
          saveCredsBtn.disabled = state.busy;
          saveCredsBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              let savedCnt = 0;
              for (const k of Object.keys(state.credDrafts)) {
                const d = state.credDrafts[k];
                const hasAny = Boolean(
                  (d.api_token && d.api_token.trim())
                  || (d.token && d.token.trim())
                  || (d.password && d.password.trim())
                  || (d.username && d.username.trim())
                );
                if (!hasAny) continue;
                const payload = { service: d.service, instance_id: d.instance_id };
                if (d.api_token && d.api_token.trim()) payload.api_token = d.api_token.trim();
                if (d.token && d.token.trim()) payload.token = d.token.trim();
                if (d.password && d.password.trim()) payload.password = d.password.trim();
                if (d.username && d.username.trim()) payload.username = d.username.trim();
                if (d.expires_at) payload.expires_at = d.expires_at;
                const credRes = await API.apiFetch("/api/user/credentials", { method: "POST", body: payload });
                if (credRes && credRes.personal_credentials_active) {
                  state.pendingStatusPatch = Object.assign({}, state.pendingStatusPatch || {}, {
                    personal_credentials_active: credRes.personal_credentials_active,
                  });
                }
                savedCnt += 1;
              }
              showToast("Setup complete! Saved " + savedCnt + " personal credential(s).");
              closeWizard(state.pendingStatusPatch);
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          btnRow.appendChild(skipBtn);
          btnRow.appendChild(saveCredsBtn);
          card.appendChild(btnRow);
        }
      }

      renderWizard();
    });
  }

  window.SOCLensOnboardingWizard = {
    checkAndLaunch: checkAndLaunchOnboardingWizard,
  };
})();
