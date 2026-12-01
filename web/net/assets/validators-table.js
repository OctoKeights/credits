// The validators table, shared by the explorer and the validators page.
import { el, fmtInt, onlineChip, statusChip } from "./ui.js";

const COLUMNS = {
  region: { th: "Region", td: (v) => v.region },
  status: { th: "Status", td: (v) => onlineChip(v.online) },
  epoch: { th: "Epoch", num: true, td: (v) => (v.online ? fmtInt(v.epoch) : "–") },
  tx: { th: "Finalised transactions", num: true, td: (v) => (v.online ? fmtInt(v.finalizedTx) : "–") },
  peers: { th: "Peers online", num: true, td: (v) => (v.online ? fmtInt(v.peers) : "–") },
  seen: { th: "Peers seen in 24 h", num: true, td: (v) => (v.online ? fmtInt(v.peersSeen24h) : "–") },
  miners: { th: "Active miners", num: true, td: (v) => (v.online ? fmtInt(v.miners) : "–") },
  rtt: { th: "Response time", num: true, td: (v) => (v.online && v.rttMs !== null ? `${fmtInt(v.rttMs)} ms` : "–") },
  root: {
    th: "State",
    td: (v, s) => {
      if (!v.online || !v.stateRoot || !s.stateRoot) return "–";
      return v.stateRoot === s.stateRoot ? statusChip("ok", "Agrees") : statusChip("warn", "Differs");
    },
  },
  address: { th: "Validator", td: (v) => el("code", {}, v.address) },
};

/** Fills <tbody data-validators> with one row per validator, using the given column keys. */
export function renderValidators(tbody, s, keys) {
  if (!s.validators.length) {
    tbody.replaceChildren(el("tr", {}, el("td", { colspan: keys.length, class: "wrap" }, "The snapshot lists no validators.")));
    return;
  }
  tbody.replaceChildren(
    ...s.validators.map((v) =>
      el("tr", {}, ...keys.map((k, i) => {
        const c = COLUMNS[k];
        const cell = el(i === 0 ? "th" : "td", { class: c.num ? "num" : null, scope: i === 0 ? "row" : null }, c.td(v, s));
        return cell;
      })),
    ),
  );
}
