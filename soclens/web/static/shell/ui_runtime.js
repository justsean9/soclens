(function () {
  "use strict";

  const preactLib = (typeof window !== "undefined" && window.preact) || {};
  const hooksLib = (typeof window !== "undefined" && window.preactHooks) || {};

  function fallbackH(type, props) {
    const children = [];
    for (let i = 2; i < arguments.length; i++) {
      children.push(arguments[i]);
    }
    return { type: type, props: props || {}, children: children };
  }

  const h = preactLib.h || preactLib.createElement || fallbackH;
  const render = preactLib.render || function () {};
  const Fragment = preactLib.Fragment || "div";
  const useState = hooksLib.useState || function (init) { return [typeof init === "function" ? init() : init, function () {}]; };
  const useEffect = hooksLib.useEffect || function () {};
  const useMemo = hooksLib.useMemo || function (fn) { return fn(); };
  const useRef = hooksLib.useRef || function (val) { return { current: val }; };
  const useCallback = hooksLib.useCallback || function (fn) { return fn; };

  function mountPanel(container, component, props) {
    if (!container || typeof component !== "function") return null;
    if (typeof preactLib.render === "function") {
      preactLib.render(h(component, props || {}), container);
      return function unmount() {
        preactLib.render(null, container);
      };
    }
    return null;
  }

  function unmountPanel(container) {
    if (container && typeof preactLib.render === "function") {
      preactLib.render(null, container);
    }
  }

  if (typeof window !== "undefined") {
    window.SOCLensUI = {
      h: h,
      render: render,
      Fragment: Fragment,
      useState: useState,
      useEffect: useEffect,
      useMemo: useMemo,
      useRef: useRef,
      useCallback: useCallback,
      mountPanel: mountPanel,
      unmountPanel: unmountPanel,
    };
  }
})();
