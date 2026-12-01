// xcr-credits.net home: live tiles, health, latest epoch and the mainnet countdown.
import { fill, fmtInt, amountNodes, fmtAmount, renderHealth, hashNode, startLive, startCountdown, utc, $$ } from "./ui.js";

let genesis = new Date("2027-01-01T00:00:00Z");

function render(s) {
  genesis = s.mainnetGenesis;
  renderHealth(s);
  fill("epoch", fmtInt(s.epoch));
  fill("nodes-online", fmtInt(s.nodesOnline));
  fill("nodes-seen", fmtInt(s.nodesSeen24h));
  fill("supply", ...amountNodes(s.supply));
  fill("tx-count", fmtInt(s.finalizedTx));
  fill("burned", `${fmtAmount(s.burned)} XCR`);
  fill("state-root", s.stateRoot ? hashNode(s.stateRoot, "State root") : "No validator answered");
  fill("agreeing", `${s.agreeing} of ${s.validatorsOnline} online`);
  fill("validators-online", `${s.validatorsOnline} of ${s.validatorsTotal}`);
  fill("genesis", utc(s.mainnetGenesis));
  for (const a of $$('[data-live-href="epoch-link"]')) a.href = s.epoch === null ? "explorer/" : `explorer/?q=${s.epoch}`;
}

startLive(render);
startCountdown(() => genesis);
