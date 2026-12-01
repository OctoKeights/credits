// xcr-credits.com: small progressive enhancements. Every page works without this file.
(function () {
  "use strict";
  var root = document.documentElement;

  // The theme button says whether dark is on (theme.js only updates it on click).
  var dark = root.getAttribute("data-theme")
    ? root.getAttribute("data-theme") === "dark"
    : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.querySelectorAll("[data-theme-toggle]").forEach(function (b) {
    b.setAttribute("aria-pressed", String(dark));
  });

  // The phone menu closes with Escape or a click elsewhere, and hands focus back to its button.
  var menu = document.querySelector("details.menu");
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

  // Download page: point the visitor at the build for the device they're on.
  var detect = document.getElementById("detect");
  if (!detect) return;
  var ua = navigator.userAgent || "";
  var hint = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  var touchMac = /Mac/.test(hint) && navigator.maxTouchPoints > 1; // iPadOS reports itself as a Mac
  var platform = null;
  if (/Android/i.test(ua)) platform = "android";
  else if (/iPhone|iPad|iPod/i.test(ua) || touchMac) platform = "iphone";
  else if (/Win/i.test(hint) || /Windows/i.test(ua)) platform = "windows";
  else if (/Mac/i.test(hint) || /Mac OS X/i.test(ua)) platform = "macos";
  else if (/Linux|X11|CrOS/i.test(hint + " " + ua)) platform = "linux";
  if (!platform) return;

  var card = document.getElementById(platform);
  if (!card) return;
  card.setAttribute("data-recommended", "true");
  var name = card.getAttribute("data-name");
  var title = detect.querySelector("[data-detect-title]");
  var text = detect.querySelector("[data-detect-text]");
  var link = detect.querySelector("[data-detect-link]");
  var primary = card.querySelector("[data-primary]");
  title.textContent = "Looks like you're on " + name;
  if (primary && primary.getAttribute("href")) {
    text.textContent = card.getAttribute("data-summary") || "";
    link.textContent = primary.getAttribute("data-label") || primary.textContent.trim();
    link.setAttribute("href", primary.getAttribute("href"));
  } else {
    text.textContent = card.getAttribute("data-summary") || "";
    link.textContent = "See the " + name + " options";
    link.setAttribute("href", "#" + platform);
  }
})();
