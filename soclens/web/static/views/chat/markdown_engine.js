(function () {
  "use strict";

  const STRICT_SOC_PURIFY_CONFIG = {
    USE_PROFILES: { html: true },
    FORBID_TAGS: [
      "script",
      "style",
      "iframe",
      "object",
      "embed",
      "form",
      "input",
      "textarea",
      "select",
      "meta",
      "link",
      "base",
    ],
    FORBID_ATTR: [
      "onerror",
      "onload",
      "onclick",
      "onmouseover",
      "onfocus",
      "onkeydown",
      "onchange",
      "oninput",
      "oncontextmenu",
      "style",
    ],
    ALLOW_DATA_ATTR: false,
    ADD_ATTR: ["target", "rel"],
  };

  const _IOC_DETECT_RE =
    /\b(?:\d{1,3}\.){3}\d{1,3}\b|https?:\/\/[^\s"'<>]+|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+\.[a-z]{2,}\b/i;

  let _langsRegistered = false;
  let _copyBound = false;

  function escapeHtml(raw) {
    return String(raw == null ? "" : raw)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isSafeHref(rawHref) {
    const href = String(rawHref || "").trim();
    if (!href) return false;
    if (href.startsWith("#view=")) return true;
    if (/^https?:\/\//i.test(href)) return true;
    return false;
  }

  function registerCustomLanguages(hljsInst) {
    const hljs = hljsInst || (typeof window !== "undefined" ? window.hljs : null);
    if (!hljs || typeof hljs.registerLanguage !== "function") return false;
    if (_langsRegistered && typeof hljs.getLanguage === "function" && hljs.getLanguage("spl")) {
      return true;
    }

    hljs.registerLanguage("spl", function (h) {
      return {
        name: "Splunk SPL",
        aliases: ["splunk", "splunk-spl"],
        case_insensitive: true,
        keywords: {
          keyword:
            "search tstats stats eventstats streamstats eval where rex lookup inputlookup outputlookup " +
            "datamodel table fields rename sort head tail dedup join append union transaction timechart " +
            "chart bin bucket makemy mvexpand spath mvzip fillnull filldown top rare replace regex " +
            "earliest latest by as over span AND OR NOT IN LIKE true false",
          built_in:
            "count dc distinct_count values list sum avg min max first last earliest latest " +
            "coalesce if case match like cidrmatch lower upper len substr split mvindex mvcount " +
            "tonumber tostring strftime strptime now relative_time md5 sha256 TERM",
          literal: "index sourcetype source host _time _raw",
        },
        contains: [
          h.QUOTE_STRING_MODE,
          h.APOS_STRING_MODE,
          h.NUMBER_MODE,
          { className: "comment", begin: /`comment\(/, end: /\)\`/ },
          { className: "symbol", begin: /`[A-Za-z0-9_.:-]+(?:\([^)]*\))?`/ },
          { className: "operator", begin: /\|/ },
        ],
      };
    });

    hljs.registerLanguage("s1ql", function (h) {
      return {
        name: "SentinelOne S1QL",
        aliases: ["deepvisibility", "dv", "sentinelone"],
        case_insensitive: true,
        keywords: {
          keyword: "AND OR NOT IN CONTAINS STARTSWITH ENDSWITH REGEXP ANYCASE CIS IS NULL TRUE FALSE",
          built_in:
            "SrcProcName TgtProcName SrcProcCmdLine TgtProcCmdLine SrcProcImagePath TgtProcImagePath " +
            "DstIP SrcIP DnsRequest Url EndpointName SiteName AccountName EventType FileFullName " +
            "TgtFileSha256 SrcProcSha256 UserName ParentProcName RegistryKeyPath RegistryValue",
        },
        contains: [h.QUOTE_STRING_MODE, h.APOS_STRING_MODE, h.NUMBER_MODE],
      };
    });

    _langsRegistered = true;
    return true;
  }

  function highlightCode(codeText, rawLang) {
    const text = String(codeText == null ? "" : codeText);
    const lang = String(rawLang || "").trim().toLowerCase();
    const hljs = typeof window !== "undefined" ? window.hljs : null;
    if (hljs && typeof hljs.highlight === "function") {
      registerCustomLanguages(hljs);
      if (lang && typeof hljs.getLanguage === "function" && hljs.getLanguage(lang)) {
        try {
          return {
            html: hljs.highlight(text, { language: lang, ignoreIllegals: true }).value,
            lang: lang,
          };
        } catch (_err) {
          /* fallback below */
        }
      }
      if (typeof hljs.highlightAuto === "function" && text.length <= 16000) {
        try {
          const auto = hljs.highlightAuto(text, [
            "spl",
            "s1ql",
            "json",
            "yaml",
            "sql",
            "bash",
            "powershell",
            "python",
            "http",
          ]);
          if (auto && auto.value) {
            return { html: auto.value, lang: lang || auto.language || "text" };
          }
        } catch (_err) {
          /* fallback below */
        }
      }
    }
    return { html: escapeHtml(text), lang: lang || "text" };
  }

  function _hasIocs(text) {
    if (!text) return false;
    if (typeof window !== "undefined" && window.SOCLensChatCommon) {
      if (typeof window.SOCLensChatCommon.hasDefangedIoc === "function" && window.SOCLensChatCommon.hasDefangedIoc(text)) {
        return true;
      }
    }
    return _IOC_DETECT_RE.test(text);
  }

  function bindCopyHandlers() {
    if (_copyBound || typeof document === "undefined" || typeof document.addEventListener !== "function") {
      return;
    }
    _copyBound = true;
    document.addEventListener("click", function (ev) {
      const target = ev && ev.target;
      if (!target || typeof target.closest !== "function") return;
      const copyBtn = target.closest(".md-code-copy-btn, .md-code-copy-defang-btn");
      if (!copyBtn) return;
      const wrap = copyBtn.closest(".md-code-wrap");
      const codeEl = wrap ? wrap.querySelector("code") : null;
      if (!codeEl) return;
      const rawCode = String(codeEl.textContent || "");
      const isDefang = copyBtn.classList.contains("md-code-copy-defang-btn");
      const shell = typeof window !== "undefined" ? window.SOCLensShell : null;
      const common = typeof window !== "undefined" ? window.SOCLensChatCommon : null;
      if (isDefang && common && typeof common.copyDefanged === "function") {
        common.copyDefanged(rawCode, shell);
        return;
      }
      const textToCopy = isDefang && common && typeof common.defangText === "function"
        ? common.defangText(rawCode)
        : rawCode;
      if (shell && typeof shell.copyText === "function") {
        shell.copyText(textToCopy, isDefang ? "Copied defanged code block" : "Copied code block");
      } else if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(textToCopy).catch(function () {});
      }
    });
  }

  function _fallbackMarkdown(rawText) {
    return "<p>" + escapeHtml(rawText || "").replace(/\r?\n/g, "<br>") + "</p>";
  }

  function renderSafeMarkdown(rawText) {
    bindCopyHandlers();
    const input = String(rawText == null ? "" : rawText);
    if (!input.trim()) return "";

    const markedApi = typeof window !== "undefined" ? window.marked : null;
    let rawHtml = "";

    if (markedApi && typeof markedApi.Marked === "function") {
      const renderer = new markedApi.Renderer();
      renderer.link = function (token) {
        const href = token && token.href != null ? String(token.href) : "";
        const title = token && token.title ? String(token.title) : "";
        const text =
          this && this.parser && token && Array.isArray(token.tokens)
            ? this.parser.parseInline(token.tokens)
            : escapeHtml(token && token.text != null ? token.text : href);
        if (!isSafeHref(href)) {
          return "<span>" + text + "</span>";
        }
        const titleAttr = title ? ' title="' + escapeHtml(title) + '"' : "";
        const isInternal = href.startsWith("#view=");
        const relAttr = isInternal ? "" : ' target="_blank" rel="noopener noreferrer"';
        return '<a href="' + escapeHtml(href) + '"' + titleAttr + relAttr + ">" + text + "</a>";
      };
      renderer.code = function (token) {
        const codeText = token && token.text != null ? String(token.text) : "";
        const lang = token && token.lang ? String(token.lang).split(/\s+/)[0] : "";
        const highlighted = highlightCode(codeText, lang);
        const defangBtn = _hasIocs(codeText)
          ? '<button type="button" class="btn btn-xs btn-ghost md-code-copy-defang-btn" title="Copy with defanged IOCs">Copy Defanged</button>'
          : "";
        return (
          '<div class="md-code-wrap">' +
          '<div class="md-code-header">' +
          '<span class="md-code-lang">' +
          escapeHtml(highlighted.lang) +
          "</span>" +
          '<div class="md-code-actions">' +
          '<button type="button" class="btn btn-xs btn-ghost md-code-copy-btn" title="Copy code block">Copy</button>' +
          defangBtn +
          "</div>" +
          "</div>" +
          '<pre class="md-code-block"><code class="hljs language-' +
          escapeHtml(highlighted.lang) +
          '">' +
          highlighted.html +
          "</code></pre>" +
          "</div>"
        );
      };
      const instance = new markedApi.Marked({
        gfm: true,
        breaks: true,
        renderer: renderer,
      });
      rawHtml = instance.parse(input);
    } else if (markedApi && typeof markedApi.parse === "function") {
      rawHtml = markedApi.parse(input, { gfm: true, breaks: true });
    } else {
      rawHtml = _fallbackMarkdown(input);
    }

    const purify = typeof window !== "undefined" ? window.DOMPurify : null;
    if (purify && typeof purify.sanitize === "function") {
      return purify.sanitize(String(rawHtml), STRICT_SOC_PURIFY_CONFIG);
    }
    return String(rawHtml).replace(/<script\b[\s\S]*?<\/script>/gi, "");
  }

  if (typeof window !== "undefined") {
    window.SOCLensMarkdown = {
      STRICT_SOC_PURIFY_CONFIG: STRICT_SOC_PURIFY_CONFIG,
      registerCustomLanguages: registerCustomLanguages,
      highlightCode: highlightCode,
      bindCopyHandlers: bindCopyHandlers,
      renderSafeMarkdown: renderSafeMarkdown,
      isSafeHref: isSafeHref,
    };
  }
})();
