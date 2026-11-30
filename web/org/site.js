// xcr-credits.org: small progressive enhancements. Every page works without this file.
(function () {
  "use strict";

  // The docs contents list is collapsed on narrow screens and open beside the text on wide ones.
  var wide = window.matchMedia("(min-width: 1000px)");
  function syncToc() {
    var tocs = document.querySelectorAll("details[data-open-wide]");
    for (var i = 0; i < tocs.length; i++) tocs[i].open = wide.matches;
  }
  syncToc();
  if (wide.addEventListener) wide.addEventListener("change", syncToc);

  // Close the contents list after following a link in it on narrow screens.
  document.addEventListener("click", function (ev) {
    var link = ev.target.closest && ev.target.closest("details[data-open-wide] a");
    if (link && !wide.matches) link.closest("details").open = false;
  });

  // The theme toggle reports its state.
  var root = document.documentElement;
  function isDark() {
    var set = root.getAttribute("data-theme");
    if (set) return set === "dark";
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  var toggles = document.querySelectorAll("[data-theme-toggle]");
  for (var t = 0; t < toggles.length; t++) toggles[t].setAttribute("aria-pressed", String(isDark()));

  // The header menu closes with Escape and when clicking outside it.
  var menu = document.querySelector(".nav-menu");
  if (menu) {
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && menu.open) {
        menu.open = false;
        menu.querySelector("summary").focus();
      }
    });
    document.addEventListener("click", function (ev) {
      if (menu.open && !menu.contains(ev.target)) menu.open = false;
    });
  }
})();
