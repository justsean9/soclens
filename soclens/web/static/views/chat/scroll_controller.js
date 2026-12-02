(function () {
  "use strict";

  function create(streamEl, composerEl) {
    let userScrolledUp = false;
    let pillWrap = null;
    let pillBtn = null;

    function ensurePill() {
      if (pillWrap && pillWrap.parentNode) return pillWrap;
      if (!composerEl || !composerEl.parentNode) return null;
      pillWrap = document.createElement("div");
      pillWrap.className = "chat-scroll-pill-wrap sl-hidden";
      pillBtn = document.createElement("button");
      pillBtn.type = "button";
      pillBtn.className = "chat-scroll-pill";
      pillBtn.textContent = "↓ Live stream active — Jump to bottom";
      pillBtn.addEventListener("click", function () {
        scrollToBottom(true);
      });
      pillWrap.appendChild(pillBtn);
      composerEl.parentNode.insertBefore(pillWrap, composerEl);
      return pillWrap;
    }

    function isNearBottom() {
      if (!streamEl) return true;
      return (streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight) <= 48;
    }

    function setPillVisible(visible) {
      const wrap = ensurePill();
      if (!wrap) return;
      wrap.classList.toggle("sl-hidden", !visible);
    }

    function scrollToBottom(force) {
      if (!streamEl) return;
      if (force) userScrolledUp = false;
      streamEl.scrollTop = streamEl.scrollHeight;
      setPillVisible(false);
    }

    function maybeAutoScroll(isStreaming) {
      if (!streamEl) return;
      if (!userScrolledUp || isNearBottom()) {
        userScrolledUp = false;
        streamEl.scrollTop = streamEl.scrollHeight;
        setPillVisible(false);
      } else if (isStreaming) {
        setPillVisible(true);
      } else {
        setPillVisible(false);
      }
    }

    if (streamEl) {
      streamEl.addEventListener("scroll", function () {
        const near = isNearBottom();
        userScrolledUp = !near;
        if (near) setPillVisible(false);
      }, { passive: true });
    }

    return {
      isAtBottom: isNearBottom,
      isUserScrolledUp: function () { return userScrolledUp; },
      maybeAutoScroll: maybeAutoScroll,
      scrollToBottom: scrollToBottom,
      setPillVisible: setPillVisible,
      reset: function () {
        userScrolledUp = false;
        setPillVisible(false);
      },
    };
  }

  window.SOCLensChatScroll = {
    create: create,
  };
})();
