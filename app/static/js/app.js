/* Atomic Mail Manager — single vanilla script, no dependencies. */
(function () {
  "use strict";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* ------------------------------------------------------------------ theme */
  function currentTheme() {
    var dt = document.documentElement.dataset.theme;
    if (dt === "light" || dt === "dark") return dt;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function syncThemeButton(btn) {
    if (!btn) return;
    var isDark = currentTheme() === "dark";
    btn.setAttribute("aria-pressed", isDark ? "true" : "false");
    btn.setAttribute("title", isDark ? "Switch to light theme" : "Switch to dark theme");
  }
  function initTheme() {
    var btn = $("#theme-toggle");
    if (!btn) return;
    syncThemeButton(btn);
    btn.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      document.cookie = "amm_theme=" + next + "; path=/; max-age=31536000; SameSite=Lax";
      syncThemeButton(btn);
    });
  }

  /* ------------------------------------------------------------------ toast */
  function initToast() {
    var toast = $("#toast");
    if (!toast) return;
    var timer = null;
    function dismiss() {
      if (timer) { clearTimeout(timer); timer = null; }
      if (toast.hidden) return;
      toast.classList.add("toast-leaving");
      var finish = function () { toast.hidden = true; };
      if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) finish();
      else setTimeout(finish, 170);
    }
    timer = setTimeout(dismiss, 6000);
    toast.addEventListener("click", function (e) {
      if (e.target.closest("[data-toast-close]")) dismiss();
    });
  }

  /* ------------------------------------------------------------------ mobile nav */
  function initNav() {
    var toggle = $("#nav-toggle");
    if (!toggle) return;
    function close() {
      document.body.classList.remove("nav-open");
      toggle.setAttribute("aria-expanded", "false");
    }
    toggle.addEventListener("click", function () {
      var open = document.body.classList.toggle("nav-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    $$(".nav-overlay").forEach(function (overlay) { overlay.addEventListener("click", close); });
    $$(".sidebar .nav-link").forEach(function (link) { link.addEventListener("click", close); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("nav-open")) close();
    });
  }

  /* ------------------------------------------------------------------ confirm on submit */
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
      e.preventDefault();
      return;
    }
    if (form.id === "bulk-form") {
      var action = $("#bulk-action");
      if (action && action.value === "delete") {
        var n = $$(".row-check").filter(function (c) { return c.checked; }).length;
        var ok = window.confirm(
          "Delete " + n + " selected account" + (n === 1 ? "" : "s") +
          "? Their browser profiles and stored credentials will also be removed."
        );
        if (!ok) { e.preventDefault(); return; }
      }
      if (action && action.value === "group") {
        var groupSel = $("#bulk-group-select");
        if (groupSel && !groupSel.value) {
          e.preventDefault();
          window.alert("Choose a group to move the selected accounts into.");
          if (groupSel.focus) groupSel.focus();
        }
      }
      if (action && action.value === "auto_login" && !e.defaultPrevented) {
        var applyBtn = $("#bulk-apply");
        if (applyBtn) {
          applyBtn.disabled = true;
          applyBtn.textContent = "Signing in…";
          applyBtn.setAttribute("aria-busy", "true");
        }
      }
    }
    // data-busy="…": show progress text on the submit button while the browser opens / signs in.
    if (form.dataset.busy) {
      var btn = form.querySelector('button[type="submit"], button:not([type])');
      if (btn) {
        btn.disabled = true;
        btn.textContent = form.dataset.busy;
        btn.setAttribute("aria-busy", "true");
      }
    }
  }, false);

  /* ------------------------------------------------------------------ bulk selection */
  function initBulk() {
    var bulkForm = $("#bulk-form");
    var action = $("#bulk-action");
    var groupSelect = $("#bulk-group-select");
    var applyBtn = $("#bulk-apply");
    var toolbar = $("#bulk-toolbar");
    var countEl = $("#bulk-count");
    if (!bulkForm && !toolbar) return;

    function checks() { return $$(".row-check"); }

    function sync() {
      var all = checks();
      var picked = all.filter(function (c) { return c.checked; });
      // The results region is replaced by live filtering, so look the select-all box up fresh every time.
      var selectAll = $("#bulk-select-all");
      if (countEl) countEl.textContent = picked.length + " selected";
      if (toolbar) toolbar.classList.toggle("has-selection", picked.length > 0);
      if (applyBtn) applyBtn.disabled = picked.length === 0;
      if (selectAll) {
        selectAll.checked = all.length > 0 && picked.length === all.length;
        selectAll.indeterminate = picked.length > 0 && picked.length < all.length;
      }
      all.forEach(function (c) {
        var box = c.closest(".account-card, .account-row");
        if (box) box.classList.toggle("is-selected", c.checked);
      });
      if (groupSelect) groupSelect.hidden = !(action && action.value === "group");
    }

    document.addEventListener("change", function (e) {
      var t = e.target;
      if (!(t instanceof Element)) return;
      if (t.classList.contains("row-check")) { sync(); return; }
      if (t.id === "bulk-select-all") {
        var on = t.checked;
        checks().forEach(function (c) { c.checked = on; });
        sync();
        return;
      }
      if (t === action) { sync(); return; }
    });
    document.addEventListener("amm:results-updated", sync);

    sync();
  }

  /* ------------------------------------------------------------------ password reveal */
  function initPasswordToggles() {
    document.addEventListener("click", function (e) {
      var btn = e.target.closest ? e.target.closest("[data-toggle-password]") : null;
      if (!btn) return;
      var input = null;
      var ref = btn.getAttribute("data-toggle-password");
      if (ref) {
        input = document.getElementById(ref);
        if (input && input.tagName !== "INPUT") input = null;
      }
      if (!input) {
        var wrap = btn.closest(".password-field");
        input = wrap ? wrap.querySelector("input") : null;
      }
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      btn.setAttribute("aria-pressed", show ? "true" : "false");
      btn.classList.toggle("is-shown", show);
      var label = btn.querySelector("[data-toggle-label]");
      if (label) label.textContent = show ? "Hide" : "Show";
    });
  }

  /* ------------------------------------------------------------------ menus */
  // The ⋯ panel is position: fixed in the viewport and placed next to its trigger, so it can never be
  // clipped or covered by a card, the grid, a table's overflow or a stacking context.
  function initMenus() {
    var active = null;

    function place(d) {
      var panel = d._panel || d.querySelector(".menu-panel");
      if (!panel) return;
      var r = d.getBoundingClientRect();
      var pw = panel.offsetWidth || 200;
      var ph = panel.offsetHeight || 200;
      var gap = 6;
      var left = Math.max(8, Math.min(r.right - pw, window.innerWidth - pw - 8));
      var top = r.bottom + gap;
      if (top + ph > window.innerHeight - 8 && r.top - gap - ph >= 8) top = r.top - gap - ph;
      top = Math.max(8, Math.min(top, window.innerHeight - ph - 8));
      panel.style.left = left + "px";
      panel.style.top = top + "px";
    }

    function closeAll() {
      $$("details.menu[open]").forEach(function (d) { d.open = false; });
    }

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeAll();
    });
    document.addEventListener("click", function (e) {
      $$("details.menu[open]").forEach(function (d) {
        var panel = d._panel;
        var inside = d.contains(e.target) || (panel && panel.contains(e.target));
        if (!inside) d.open = false;
      });
    });
    // Only one menu open at a time. While open, the panel is moved to <body> so no card's transform/overflow
    // or stacking context can reposition, clip or cover it; it is put back inside the <details> on close.
    document.addEventListener("toggle", function (e) {
      var d = e.target;
      if (!(d instanceof HTMLDetailsElement) || !d.classList.contains("menu")) return;
      var panel = d._panel || d.querySelector(".menu-panel");
      if (!d.open) {
        if (panel && d._panel === panel && panel.parentNode === document.body) d.appendChild(panel);
        if (active === d) active = null;
        return;
      }
      $$("details.menu[open]").forEach(function (other) { if (other !== d) other.open = false; });
      active = d;
      if (panel) {
        d._panel = panel;
        document.body.appendChild(panel);
        place(d);
      }
    }, true);

    function reposition() {
      if (active && active.open) place(active);
    }
    window.addEventListener("resize", closeAll);
    window.addEventListener("scroll", reposition, true);
    document.addEventListener("amm:results-updated", closeAll);
  }

  /* ------------------------------------------------------------------ status polling */
  function initStatusPoll() {
    var meta = $("#status-meta");
    if (!meta) return;
    var url = meta.getAttribute("data-poll-url");
    if (!url) return;

    function sameSet(a, b) {
      if (a.size !== b.size) return false;
      var same = true;
      a.forEach(function (v) { if (!b.has(v)) same = false; });
      return same;
    }

    function check() {
      if (document.hidden) return;
      fetch(url, {
        headers: { "Accept": "application/json" },
        credentials: "same-origin",
        cache: "no-store"
      }).then(function (resp) {
        if (resp.redirected || resp.status === 401) { window.location.reload(); return null; }
        if (resp.status !== 200) return null;
        var finalUrl = "";
        try { finalUrl = new URL(resp.url, window.location.href).pathname; } catch (_) { finalUrl = ""; }
        if (finalUrl === "/lock" || finalUrl.slice(-5) === "/lock") { window.location.reload(); return null; }
        return resp.json();
      }).then(function (data) {
        if (!data || typeof data !== "object") return;
        var statuses = data.statuses || {};
        var openIds = (data.open_ids || []).map(String);
        var els = $$("[data-account-id][data-status]");
        var openSet = new Set(openIds);
        var domOpen = new Set();
        var changed = false;
        els.forEach(function (el) {
          var id = el.getAttribute("data-account-id");
          var st = el.getAttribute("data-status");
          if (id == null) return;
          if (Object.prototype.hasOwnProperty.call(statuses, id) && String(statuses[id]) !== st) changed = true;
          if (el.getAttribute("data-open") === "1") domOpen.add(String(id));
        });
        if (!sameSet(domOpen, openSet)) changed = true;
        if (changed) window.location.reload();
      }).catch(function () { /* network hiccup: try again next tick */ });
    }

    setInterval(check, 12000);
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) check();
    });
  }

  /* ------------------------------------------------------------------ live account filters */
  // Search / status / group / sort fetch the #accounts-results region and swap it in place: no Apply click,
  // no full page reload. Without JS (or if a fetch fails) the form still submits normally.
  function initLiveFilters() {
    var form = $("#accounts-filters");
    var results = $("#accounts-results");
    if (!form || !results || !window.fetch || !window.URLSearchParams || !window.history.pushState) return;

    var timer = null;
    var controller = null;
    var seq = 0;

    function formUrl() {
      var params = new URLSearchParams();
      var data = new FormData(form);
      data.forEach(function (value, key) {
        value = String(value == null ? "" : value).trim();
        if (key === "page" || value === "") return;
        params.append(key, value);
      });
      var qs = params.toString();
      return new URL(form.action + (qs ? "?" + qs : ""), window.location.href);
    }

    function applyUrl(url) {
      var params = new URLSearchParams(url.search);
      ["q", "status", "group_id", "sort"].forEach(function (name) {
        var field = form.elements.namedItem(name);
        if (!field) return;
        var value = params.get(name);
        if (name === "sort") value = value || "recent";
        field.value = value == null ? "" : value;
      });
    }

    function setBusy(on) {
      form.classList.toggle("is-busy", on);
      results.classList.toggle("is-busy", on);
      results.setAttribute("aria-busy", on ? "true" : "false");
    }

    function swap(html, url) {
      var doc = new DOMParser().parseFromString(html, "text/html");
      var next = doc.getElementById("accounts-results");
      if (!next) return false;
      results.replaceWith(next);
      results = next;
      if (document.getElementById("accounts-count")) document.getElementById("accounts-count").textContent = next.dataset.countText || "";
      if (document.getElementById("accounts-title")) document.getElementById("accounts-title").textContent = next.dataset.title || "";
      if (next.dataset.pageTitle) document.title = next.dataset.pageTitle;
      if (url && url.toString() !== window.location.href) window.history.pushState({ live: true }, "", url);
      document.dispatchEvent(new CustomEvent("amm:results-updated"));
      return true;
    }

    function load(url) {
      if (controller) controller.abort();
      controller = typeof AbortController === "function" ? new AbortController() : null;
      var mySeq = ++seq;
      setBusy(true);
      fetch(url.toString(), {
        headers: { "X-Requested-With": "accounts-results", "Accept": "text/html" },
        credentials: "same-origin",
        cache: "no-store",
        signal: controller ? controller.signal : undefined
      }).then(function (resp) {
        if (mySeq !== seq) return null;
        if (!resp.ok || resp.redirected) {
          // Session locked/expired or server error: fall back to a normal navigation.
          window.location.href = url.toString();
          return null;
        }
        return resp.text();
      }).then(function (html) {
        if (html == null || mySeq !== seq) return;
        if (!swap(html, url)) window.location.href = url.toString();
      }).catch(function (err) {
        if (err && err.name === "AbortError") return;
        window.location.href = url.toString();
      }).then(function () {
        if (mySeq === seq) setBusy(false);
      });
    }

    function refresh() {
      if (timer) { clearTimeout(timer); timer = null; }
      load(formUrl());
    }

    function schedule() {
      if (timer) clearTimeout(timer);
      timer = setTimeout(refresh, 180);
    }

    // Typing in any text field waits for a short pause; changing a dropdown or date applies at once.
    form.addEventListener("input", function (e) {
      if (e.target && e.target.type === "search") schedule();
    });
    form.addEventListener("change", function (e) {
      if (e.target && e.target.type === "search") return;
      refresh();
    });
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      refresh();
    });
    form.addEventListener("click", function (e) {
      var clear = e.target.closest ? e.target.closest("[data-clear]") : null;
      if (!clear) return;
      e.preventDefault();
      ["q", "status", "group_id", "sort"].forEach(function (name) {
        var field = form.elements.namedItem(name);
        if (field) field.value = name === "sort" ? "recent" : "";
      });
      refresh();
      var q = form.elements.namedItem("q");
      if (q && q.focus) q.focus();
    });

    // Pagination inside the results region loads in place too; the empty-state Clear link uses data-clear.
    // Delegated on document: the results element is replaced on every swap.
    document.addEventListener("click", function (e) {
      var a = e.target.closest ? e.target.closest("a[href]") : null;
      if (!a || !a.closest("#accounts-results")) return;
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target === "_blank") return;
      if (a.hasAttribute("data-clear")) {
        e.preventDefault();
        ["q", "status", "group_id", "sort"].forEach(function (name) {
          var field = form.elements.namedItem(name);
          if (field) field.value = name === "sort" ? "recent" : "";
        });
        refresh();
        return;
      }
      if (!a.classList.contains("page-link")) return;
      var url = new URL(a.href, window.location.href);
      if (url.pathname !== window.location.pathname) return;
      e.preventDefault();
      load(url);
    });

    window.addEventListener("popstate", function () {
      var url = new URL(window.location.href);
      applyUrl(url);
      load(url);
    });
  }

  function init() {
    initToast();
    initTheme();
    initNav();
    initBulk();
    initPasswordToggles();
    initMenus();
    initLiveFilters();
    initStatusPoll();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
