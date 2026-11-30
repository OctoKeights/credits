// xcr-credits.net validators: summary tiles and the full validators table.
import { $, fill, fmtInt, renderHealth, startLive } from "./ui.js";
import { renderValidators } from "./validators-table.js";

startLive((s) => {
  renderHealth(s); // fills the "Updated … ago" line
  fill("validators-online", `${s.validatorsOnline} of ${s.validatorsTotal}`);
  fill("nodes-online", fmtInt(s.nodesOnline));
  fill("nodes-seen", fmtInt(s.nodesSeen24h));
  fill("miners", fmtInt(s.activeMiners));
  renderValidators($("[data-validators]"), s, ["region", "status", "epoch", "tx", "peers", "seen", "miners", "rtt", "root", "address"]);
});
