// xcr-credits.net: shared helpers for the live pages. Pages mark the places live data goes with
// data-live="<name>"; everything here fills those in, so the markup stays in the HTML.
import { snapshot, health, REFRESH_MS } from "./data.js";

const SPRITE = new URL("icons.svg", import.meta.url).pathname;
const SVG_NS = "http://www.w3.org/2000/svg";

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

/** An icon from assets/icons.svg, hidden from assistive technology (the words carry the meaning). */
export function icon(name, cls = "i") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", cls);
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `${SPRITE}#${name}`);
  svg.appendChild(use);
  return svg;
}

/** Builds an element: el("span", { class: "chip" }, "text", child, ...). */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : String(c));
  }
  return node;
}

export const fmtInt = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString("en-US"));

/** "375699.688684" -> { int: "375,699", frac: ".688684" }; at least two decimals, every digit kept. */
export function splitAmount(s) {
  const [i = "0", f = ""] = String(s).split(".");
  const int = i.replace(/^0+(?=\d)/, "").replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const trimmed = f.replace(/0+$/, "");
  return { int, frac: "." + trimmed.padEnd(2, "0") };
}
export const fmtAmount = (s) => { if (s === null) return "–"; const a = splitAmount(s); return `${a.int}${a.frac}`; };

export function ago(sec) {
  if (sec < 90) return "just now";
  const m = Math.round(sec / 60);
  if (m < 90) return `${m} minutes ago`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} hours ago` : `${Math.round(h / 24)} days ago`;
}
export const utc = (d) => d.toUTCString().replace("GMT", "UTC");
/** "1 January 2027 at 00:00 UTC" */
export const longDate = (d) => `${d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })} at ${d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" })} UTC`;

/** A long hex string in readable groups of eight. */
export function hashNode(hex, label) {
  const wrap = el("span", { class: "hash" });
  for (let i = 0; i < hex.length; i += 8) wrap.append(el("span", { class: "group" }, hex.slice(i, i + 8)));
  return wrap;
}

/** Fills every [data-live=name] with content (text or nodes) and clears its loading state. */
export function fill(name, ...content) {
  for (const node of $$(`[data-live="${name}"]`)) {
    node.classList.remove("skeleton");
    node.removeAttribute("aria-busy");
    node.replaceChildren(...content.map((c) => (c instanceof Node ? c.cloneNode(true) : String(c))));
  }
}

/** An XCR amount for a stat tile: big whole part, smaller decimals, unit. */
export function amountNodes(s) {
  if (s === null) return ["–"];
  const a = splitAmount(s);
  return [a.int, el("span", { class: "frac" }, a.frac), el("span", { class: "unit" }, "XCR")];
}

const HEALTH_ICON = { ok: "check-circle", warn: "warning", down: "x-circle" };
const HEALTH_TONE = { ok: "success", warn: "warning", down: "danger" };

export function statusChip(level, word) {
  return el("span", { class: `chip ${HEALTH_TONE[level]}` }, icon(HEALTH_ICON[level], "i i-sm"), word);
}
export const onlineChip = (online) => (online ? statusChip("ok", "Online") : statusChip("down", "Offline"));

/** Fills a [data-health] block: icon tile, title, detail, last-checked line. */
export function renderHealth(s) {
  const h = health(s);
  for (const box of $$("[data-health]")) {
    const tile = $(".icon-tile", box);
    if (tile) {
      tile.classList.remove("success", "warning", "danger");
      tile.classList.add(HEALTH_TONE[h.level]);
      tile.replaceChildren(icon(HEALTH_ICON[h.level], "i i-lg"));
    }
    box.removeAttribute("aria-busy");
  }
  fill("health-title", h.title);
  fill("health-detail", h.detail);
  fill("health-answer", h.answer);
  fill("epoch", fmtInt(s.epoch));
  fill("validators-online", `${s.validatorsOnline} of ${s.validatorsTotal}`);
  fill("validator-dots", ...validatorDots(s));
  fill("health-chip", statusChip(h.level, h.word));
  fill("checked", el("time", { datetime: s.generatedAt.toISOString(), title: utc(s.generatedAt) }, ago(s.ageSeconds)));
  return h;
}

/** The mainnet countdown in [data-countdown]; ticks every second. */
export function startCountdown(getGenesis) {
  const box = $("[data-countdown]");
  if (!box) return;
  const tick = () => {
    let s = Math.max(0, Math.floor((getGenesis().getTime() - Date.now()) / 1000));
    if (s === 0) { box.replaceChildren(el("p", {}, "Mainnet is live.")); return; }
    const d = Math.floor(s / 86400); s %= 86400;
    const h = Math.floor(s / 3600); s %= 3600;
    const m = Math.floor(s / 60);
    fill("cd-days", d);
    fill("cd-hours", String(h).padStart(2, "0"));
    fill("cd-minutes", String(m).padStart(2, "0"));
    fill("cd-seconds", String(s % 60).padStart(2, "0"));
  };
  tick();
  setInterval(tick, 1000);
}

/**
 * Loads the snapshot now and every minute. `render(snapshot)` draws the page; on failure the
 * [data-live-error] banner explains, and figures already shown stay up with that warning.
 */
export function startLive(render, onFirstError) {
  let last = null;
  let failed = false;
  const banner = $("[data-live-error]");
  async function load() {
    let s;
    try {
      s = await snapshot();
    } catch (e) {
      if (banner) {
        banner.hidden = false;
        fill("error-detail", last
          ? `Showing the snapshot from ${ago((Date.now() - last.generatedAt.getTime()) / 1000)}. This page tries again every minute.`
          : "Check your connection. This page tries again every minute.");
      }
      if (!last && !failed) {
        failed = true;
        for (const n of $$("[data-live].skeleton")) { n.classList.remove("skeleton"); n.textContent = "–"; }
        for (const n of $$("[data-health]")) n.removeAttribute("aria-busy");
        fill("health-title", "Status unknown");
        fill("health-detail", "The network snapshot didn't load.");
        fill("health-answer", "We can't tell right now: the network check didn't load.");
        for (const tb of $$("[data-validators]")) {
          const cols = tb.closest("table").querySelectorAll("thead th").length;
          tb.replaceChildren(el("tr", {}, el("td", { colspan: cols, class: "wrap" }, "Couldn't load the validators.")));
        }
        if (onFirstError) onFirstError(e);
      }
      return;
    }
    last = s;
    if (banner) banner.hidden = true;
    render(s);
  }
  load();
  setInterval(load, REFRESH_MS);
}


/** One dot per validator: filled for online, hollow for offline. The words beside them say the same. */
export function validatorDots(s) {
  return s.validators.map((v) => el("span", { class: `dot ${v.online ? "on" : "off"}`, title: `${v.region}: ${v.online ? "online" : "offline"}`, "aria-hidden": "true" }));
}

/** A "?" toggletip: a short plain-language explanation that opens in place. */
export function tip(label, text) {
  return el("details", { class: "tip" },
    el("summary", {}, icon("question", "i i-sm"), el("span", { class: "visually-hidden" }, label)),
    el("p", { class: "tip-body" }, text));
}

/** A row for a .kv-plain list: icon, plain label, optional toggletip, then the value. */
export function plainRow(iconName, label, value, help) {
  return el("div", {},
    el("dt", {}, icon(iconName, "i i-sm"), label, help ? tip(`About “${label}”`, help) : null),
    el("dd", {}, value));
}

/** A value the chain keeps private, said plainly so it reads as protection, not a gap. */
export function privateValue(text, why) {
  return el("span", {}, el("span", { class: "private-value" }, icon("lock", "i i-sm"), text), why ? el("span", { class: "why" }, why) : null);
}
