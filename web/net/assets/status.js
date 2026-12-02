// xcr-credits.net status: the health answer, each validator the network check reached, and what
// the snapshot says is wrong now. The list comes only from the snapshot: no server addresses or
// fixed locations are written into the page.
import { $, el, icon, fill, fmtInt, renderHealth, startLive, onlineChip, statusChip, utc } from "./ui.js";
import { health } from "./data.js";

function validatorRow(v, s) {
  const agrees = v.online && v.stateRoot && s.stateRoot && v.stateRoot === s.stateRoot;
  return el("li", { class: "list-row" },
    el("span", { class: "icon-tile" }, icon("hard-drives")),
    el("div", {},
      el("div", { class: "title" }, "Validator ", el("code", {}, v.address)),
      el("div", { class: "sub" }, v.online ? `Epoch ${fmtInt(v.epoch)} · ${fmtInt(v.peers)} peers online` : "Didn't answer the last check")),
    el("div", { class: "trail" },
      onlineChip(v.online),
      v.online && v.rttMs !== null ? el("span", { class: "caption" }, `${fmtInt(v.rttMs)} ms`) : null,
      v.online && s.stateRoot ? (agrees ? statusChip("ok", "In agreement") : statusChip("warn", "Disagrees")) : null));
}

function render(s) {
  renderHealth(s);
  fill("network", s.network || "unknown");
  const list = $("[data-seeds]");
  list.replaceChildren(...(s.validators.length
    ? s.validators.map((v) => validatorRow(v, s))
    : [el("li", { class: "list-row" }, "The network check reached no validators.")]));

  const h = health(s);
  const now = $("[data-incident-now]");
  if (h.level === "ok") {
    now.replaceChildren(el("p", { class: "row" }, icon("check-circle", "i"), `No problems in the snapshot from ${utc(s.generatedAt)}.`));
  } else {
    now.replaceChildren(el("div", { class: `banner ${h.level === "down" ? "danger" : "warning"}`, role: "note" },
      icon(h.level === "down" ? "x-circle" : "warning"),
      el("div", {}, el("strong", {}, `Now: ${h.title}`), el("p", {}, `${h.detail} Snapshot from ${utc(s.generatedAt)}.`))));
  }
}

startLive(render, () => {
  $("[data-seeds]").replaceChildren(el("li", { class: "list-row" }, "Couldn't load the validators."));
  $("[data-incident-now]").replaceChildren();
});
