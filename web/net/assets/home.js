// xcr-credits.net home: "Is the network healthy?", the network in numbers, the latest epoch and
// the mainnet countdown.
import { fill, fmtInt, amountNodes, renderHealth, hashNode, startLive, startCountdown, statusChip, longDate, $$ } from "./ui.js";

let genesis = new Date("2027-01-01T00:00:00Z");

function render(s) {
  genesis = s.mainnetGenesis;
  renderHealth(s);
  fill("epoch", fmtInt(s.epoch));
  fill("epoch-status", s.epoch === null ? statusChip("down", "Unknown") : statusChip("ok", "Confirmed"));
  fill("nodes-online", fmtInt(s.nodesOnline));
  fill("nodes-seen", fmtInt(s.nodesSeen24h));
  fill("supply", ...amountNodes(s.supply));
  fill("tx-count", fmtInt(s.finalizedTx));
  fill("state-root", s.stateRoot ? hashNode(s.stateRoot) : "No validator answered");
  const all = s.validatorsOnline > 0 && s.agreeing === s.validatorsOnline;
  fill("agreeing", statusChip(all ? "ok" : "warn", `${s.agreeing} of ${s.validatorsOnline} online`));
  fill("genesis", longDate(s.mainnetGenesis));
  for (const a of $$('[data-live-href="epoch-link"]')) a.href = s.epoch === null ? "explorer/" : `explorer/?q=${s.epoch}`;
}

startLive(render);
startCountdown(() => genesis);
