(function () {
  "use strict";

  const API = window.SOCLensAPI;
  if (!API) return;

  let cachedPersonas = [];
  let cachedDefaultId = "balanced_investigator";
  let loadPromise = null;
  const instances = new Map();

  async function fetchPersonas(force) {
    if (loadPromise && !force) return loadPromise;
    loadPromise = API.apiFetch("/api/ai/personas?enabled_only=1")
      .then(function (res) {
        if (res && Array.isArray(res.personas)) {
          cachedPersonas = res.personas;
        }
        if (res && res.default_persona_id) {
          cachedDefaultId = String(res.default_persona_id);
        }
        renderAllInstances();
        return cachedPersonas;
      })
      .catch(function () {
        return cachedPersonas;
      })
      .finally(function () {
        loadPromise = null;
      });
    return loadPromise;
  }

  function findPersona(personaId) {
    const pid = String(personaId || "").trim();
    if (!pid) return cachedPersonas.find(function (p) { return p.id === cachedDefaultId; }) || cachedPersonas[0] || null;
    return cachedPersonas.find(function (p) { return p.id === pid; }) || cachedPersonas[0] || null;
  }

  function renderInstance(inst) {
    if (!inst || !inst.selectEl) return;
    const sel = inst.selectEl;
    const prev = String(inst.selectedId || sel.value || "").trim();
    sel.innerHTML = "";
    const list = cachedPersonas.length ? cachedPersonas : [
      { id: "balanced_investigator", display_name: "Default SOC Investigator", badge_text: "T2/T3", accent_color: "#2f81f7" },
    ];
    list.forEach(function (p) {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.display_name + (p.badge_text ? " [" + p.badge_text + "]" : "");
      sel.appendChild(opt);
    });
    const target = list.some(function (p) { return p.id === prev; })
      ? prev
      : (list.some(function (p) { return p.id === cachedDefaultId; }) ? cachedDefaultId : list[0].id);
    sel.value = target;
    inst.selectedId = target;
    updateBadge(inst);
  }

  function updateBadge(inst) {
    if (!inst || !inst.badgeEl) return;
    const p = findPersona(inst.selectedId);
    if (!p) {
      inst.badgeEl.classList.add("sl-hidden");
      return;
    }
    inst.badgeEl.classList.remove("sl-hidden");
    inst.badgeEl.textContent = String(p.badge_text || "SOC");
    inst.badgeEl.title = String(p.description || p.display_name || "");
    const color = String(p.accent_color || "#2f81f7");
    inst.badgeEl.style.borderColor = color;
    inst.badgeEl.style.color = color;
  }

  function renderAllInstances() {
    instances.forEach(function (inst) {
      renderInstance(inst);
    });
  }

  function mount(opts) {
    const o = opts && typeof opts === "object" ? opts : {};
    const selectEl = typeof o.selectId === "string" ? document.getElementById(o.selectId) : o.selectEl;
    const badgeEl = typeof o.badgeId === "string" ? document.getElementById(o.badgeId) : o.badgeEl;
    if (!selectEl) return null;
    const key = String(o.key || selectEl.id || "default");
    const inst = {
      key: key,
      selectEl: selectEl,
      badgeEl: badgeEl || null,
      selectedId: String(o.initialId || ""),
      onChange: typeof o.onChange === "function" ? o.onChange : null,
    };
    instances.set(key, inst);
    if (!selectEl.dataset.personaPickerBound) {
      selectEl.dataset.personaPickerBound = "1";
      selectEl.addEventListener("change", function () {
        inst.selectedId = String(selectEl.value || "");
        updateBadge(inst);
        if (inst.onChange) inst.onChange(inst.selectedId, findPersona(inst.selectedId));
      });
    }
    renderInstance(inst);
    fetchPersonas(false);
    return inst;
  }

  function setSelected(key, personaId) {
    const inst = instances.get(String(key));
    if (!inst) return;
    inst.selectedId = String(personaId || "").trim() || cachedDefaultId;
    renderInstance(inst);
  }

  function getSelected(key) {
    const inst = instances.get(String(key));
    if (inst && inst.selectEl && inst.selectEl.value) {
      return String(inst.selectEl.value).trim();
    }
    return cachedDefaultId;
  }

  if (typeof API.subscribeSSE === "function") {
    API.subscribeSSE("personas_updated", function () {
      fetchPersonas(true);
    });
  }

  window.SOCLensPersonaPicker = {
    mount: mount,
    setSelected: setSelected,
    getSelected: getSelected,
    refresh: function () { return fetchPersonas(true); },
    getPersonas: function () { return cachedPersonas.slice(); },
  };
})();
