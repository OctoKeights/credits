// xcr-credits.net status: health, seed node reachability and what the snapshot says is wrong now.
import { $, $$, el, icon, fill, fmtInt, renderHealth, startLive, onlineChip, statusChip, utc } from "./ui.js";
import { health } from "./data.js";

function seedRow(region) {
  const row = el("li", { class: "list-row", "data-region": region },
    el("span", { class: "icon-tile" }, icon("globe-hemisphere-west")),
    el("div", {}, el("div", { class: "title" }, region), el("div", { class: "sub", "data-seed-sub": true })),
    el("div", { class: "trail", "data-seed-trail": true }));
  $("[data-seeds]").append(row);
  return row;
}

function render(s) {
  renderHealth(s);
  fill("network", s.network || "unknown");

  const seen = new Set();
  for (const v of s.validators) {
    seen.add(v.region);
    const row = $$("[data-seeds] [data-region]").find((r) => r.dataset.region === v.region) || seedRow(v.region);
    const sub = $("[data-seed-sub]", row);
    const trail = $("[data-seed-trail]", row);
    if (v.online) {
      const agrees = v.stateRoot && s.stateRoot && v.stateRoot === s.stateRoot;
      sub.textContent = `Epoch ${fmtInt(v.epoch)} · ${fmtInt(v.peers)} peers online`;
      trail.replaceChildren(onlineChip(true), el("span", { class: "caption" }, v.rttMs !== null ? `${fmtInt(v.rttMs)} ms` : ""),
        s.stateRoot ? (agrees ? statusChip("ok", "In agreement") : statusChip("warn", "Disagrees")) : "");
    } else {
      sub.textContent = "Didn't answer the last check";
      trail.replaceChildren(onlineChip(false));
    }
  }
  // A seed in the software's list that the snapshot no longer reports.
  for (const row of $$("[data-seeds] [data-region]")) {
    if (seen.has(row.dataset.region)) continue;
    $("[data-seed-sub]", row).textContent = "Not in the latest snapshot";
    $("[data-seed-trail]", row).replaceChildren(statusChip("warn", "Unknown"));
  }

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
  for (const sub of $$("[data-seed-sub]")) sub.textContent = "Status unknown";
  for (const t of $$("[data-seed-trail]")) t.replaceChildren(statusChip("warn", "Unknown"));
  $("[data-incident-now]").replaceChildren();
});
