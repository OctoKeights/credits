// xcr-credits.dev: copy buttons on code blocks, search over the prebuilt index, and small
// conveniences. The pages work without it; search and copy buttons only appear when it runs.
(function () {
  "use strict";
  var root = document.body.getAttribute("data-root") || "";

  // ---- Theme toggle: say which theme is on (shared theme.js handles the click).
  var toggles = document.querySelectorAll("[data-theme-toggle]");
  function syncToggle() {
    var set = document.documentElement.getAttribute("data-theme");
    var dark = set ? set === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    toggles.forEach(function (b) { b.setAttribute("aria-pressed", String(dark)); });
  }
  syncToggle();
  document.addEventListener("click", function (ev) {
    if (ev.target.closest && ev.target.closest("[data-theme-toggle]")) setTimeout(syncToggle, 0);
  });

  // ---- Docs contents: open on wide screens, folded on phones.
  var menu = document.querySelector(".docs-menu");
  if (menu && window.matchMedia("(max-width: 999px)").matches) menu.removeAttribute("open");

  // ---- Small-screen menu: close on Escape or a click elsewhere.
  var mnav = document.querySelector(".mobile-nav");
  if (mnav) {
    document.addEventListener("click", function (ev) {
      if (mnav.open && !mnav.contains(ev.target)) mnav.open = false;
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && mnav.open) {
        mnav.open = false;
        mnav.querySelector("summary").focus();
      }
    });
  }

  // ---- Copy buttons.
  var live = document.createElement("p");
  live.className = "visually-hidden";
  live.setAttribute("role", "status");
  live.setAttribute("aria-live", "polite");
  document.body.appendChild(live);

  function copyBySelection(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "visually-hidden";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  // The clipboard API where allowed, the older selection method where it isn't.
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(function () {
        if (!copyBySelection(text)) throw new Error("copy refused");
      });
    }
    return copyBySelection(text) ? Promise.resolve() : Promise.reject(new Error("copy refused"));
  }

  document.querySelectorAll(".code-block").forEach(function (block) {
    var pre = block.querySelector("pre");
    if (!pre) return;
    var title = block.querySelector(".code-title");
    if (!title) {
      // A slim bar to hold the button, so it never covers the code.
      var bar = document.createElement("span");
      bar.className = "code-title";
      block.insertBefore(bar, pre);
    }
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code" + (title ? " (" + title.textContent.trim() + ")" : ""));
    btn.addEventListener("click", function () {
      // Comments (shown in a muted colour) are copied too; they're valid in the shells shown.
      copyText(pre.innerText.replace(/\n+$/, "")).then(function () {
        btn.textContent = "Copied";
        live.textContent = "Copied to the clipboard";
        setTimeout(function () { btn.textContent = "Copy"; live.textContent = ""; }, 2000);
      }, function () {
        // Copying isn't allowed here: select the code so the reader can copy it themselves.
        var range = document.createRange();
        range.selectNodeContents(pre);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        btn.textContent = "Selected";
        live.textContent = "Couldn't copy. The code is selected: press Control C or Command C to copy it.";
        setTimeout(function () { btn.textContent = "Copy"; }, 3000);
      });
    });
    block.appendChild(btn);
  });

  // ---- Wide code and tables scroll sideways; let keyboard users reach them.
  document.querySelectorAll("pre, .table-scroll").forEach(function (el) {
    if (el.scrollWidth > el.clientWidth + 1 && !el.hasAttribute("tabindex")) {
      el.tabIndex = 0;
      if (el.classList.contains("table-scroll")) { el.setAttribute("role", "region"); el.setAttribute("aria-label", "Table, scrolls sideways"); }
    }
  });

  // ---- Search.
  var box = document.querySelector("[data-search]");
  if (!box || !window.fetch) return;
  box.hidden = false;
  var input = box.querySelector("input");
  var list = box.querySelector(".search-results");
  var status = box.querySelector(".search-status");
  var index = null;
  var loading = null;

  function load() {
    if (index || loading) return loading;
    loading = fetch(root + "assets/search-index.json", { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        index = data.map(function (e) {
          return { t: e[0], u: e[1], k: e[2], x: e[3], lt: e[0].toLowerCase(), all: (e[0] + " " + e[2] + " " + e[3]).toLowerCase() };
        });
      })
      .catch(function () { status.textContent = "Search couldn't load. Use the contents instead."; });
    return loading;
  }

  function score(e, words) {
    var s = 0;
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (e.all.indexOf(w) === -1) return -1;
      if (e.lt === w) s += 100;
      else if (e.lt.indexOf(w) === 0) s += 40;
      else if (e.lt.indexOf(w) !== -1) s += 20;
      else s += 2;
    }
    if (e.k === "Page") s += 10;
    return s - e.t.length / 100;
  }

  function render() {
    var q = input.value.trim().toLowerCase();
    list.textContent = "";
    if (!q) { status.textContent = ""; return; }
    if (!index) { status.textContent = "Loading…"; load().then(render); return; }
    var words = q.split(/\s+/);
    var hits = [];
    for (var i = 0; i < index.length; i++) {
      var s = score(index[i], words);
      if (s >= 0) hits.push([s, index[i]]);
    }
    hits.sort(function (a, b) { return b[0] - a[0]; });
    var shown = hits.slice(0, 12);
    status.textContent = hits.length === 0 ? "No results" : hits.length + (hits.length === 1 ? " result" : " results") + (hits.length > shown.length ? ", showing " + shown.length : "");
    shown.forEach(function (h) {
      var e = h[1];
      var li = document.createElement("li");
      var a = document.createElement("a");
      a.href = root + e.u;
      var t = document.createElement("span"); t.className = "r-title"; t.textContent = e.t;
      var k = document.createElement("span"); k.className = "r-kind"; k.textContent = e.k;
      a.appendChild(t); a.appendChild(k);
      if (e.x) { var x = document.createElement("span"); x.className = "r-text"; x.textContent = e.x; a.appendChild(x); }
      li.appendChild(a);
      list.appendChild(li);
    });
  }

  var timer = null;
  input.addEventListener("focus", load);
  input.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(render, 80); });
  input.addEventListener("keydown", function (ev) {
    if (ev.key === "ArrowDown") {
      var first = list.querySelector("a");
      if (first) { ev.preventDefault(); first.focus(); }
    } else if (ev.key === "Escape") {
      input.value = "";
      render();
    }
  });
  list.addEventListener("keydown", function (ev) {
    var links = Array.prototype.slice.call(list.querySelectorAll("a"));
    var i = links.indexOf(document.activeElement);
    if (ev.key === "ArrowDown" && i < links.length - 1) { ev.preventDefault(); links[i + 1].focus(); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); (i > 0 ? links[i - 1] : input).focus(); }
    else if (ev.key === "Escape") { input.focus(); }
  });
})();
