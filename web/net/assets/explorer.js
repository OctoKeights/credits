// xcr-credits.net explorer: search results and the live network overview.
//
// Results show only what the network publishes. Today that is the snapshot (latest epoch, totals,
// validators); address and transaction lookups go through data.js `inspect`, which says so while
// no public gateway exists.
import { classify, inspect, LOOKUPS_AVAILABLE } from "./data.js";
import { $, el, icon, fill, fmtInt, fmtAmount, amountNodes, renderHealth, hashNode, startLive, startCountdown, statusChip, utc, ago } from "./ui.js";
import { renderValidators } from "./validators-table.js";

const params = new URLSearchParams(location.search);
const query = classify(params.get("q"));
const result = $("#result");
let genesis = new Date("2027-01-01T00:00:00Z");
let lastSnapshot = null;

if (query.kind !== "empty") $("#q").value = params.get("q").trim();

// ---------- Building blocks ----------

function banner(tone, iconName, title, ...body) {
  return el("div", { class: `banner ${tone}`, role: tone === "danger" ? "alert" : "note" },
    icon(iconName), el("div", {}, el("strong", {}, title), ...body.map((b) => (typeof b === "string" ? el("p", {}, b) : b))));
}
function kv(rows) {
  return el("dl", { class: "kv" }, ...rows.filter(Boolean).map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))));
}
function resultCard(title, chip, ...body) {
  return el("article", { class: "card", "aria-labelledby": "result-title" },
    el("div", { class: "card-head" }, el("h2", { id: "result-title", class: "section-title mb-0" }, title), chip),
    ...body);
}
function show(...nodes) {
  result.hidden = false;
  result.removeAttribute("aria-busy");
  result.replaceChildren(...nodes);
}
const privacyNote = (text) => el("p", { class: "data-note mt-4" }, icon("eye-slash", "i i-sm"), " ", text);

// ---------- Results ----------

function renderEpoch(n, s) {
  document.title = `Epoch ${fmtInt(n)} · Credits Explorer`;
  if (s.epoch === null) {
    show(resultCard(`Epoch ${fmtInt(n)}`, statusChip("down", "Unknown"),
      el("p", {}, "No validator answered the last check, so the explorer can't tell which epoch the network has reached.")));
    return;
  }
  if (n > s.epoch) {
    show(resultCard(`Epoch ${fmtInt(n)}`, statusChip("warn", "Not reached yet"),
      el("p", {}, `The practice network is at epoch ${fmtInt(s.epoch)}, so epoch ${fmtInt(n)} hasn't happened yet.`),
      el("a", { href: `?q=${s.epoch}` }, `See the latest epoch, ${fmtInt(s.epoch)}`)));
    return;
  }
  if (n < s.epoch) {
    show(resultCard(`Epoch ${fmtInt(n)}`, statusChip("ok", "Before the latest"),
      kv([
        ["Epoch", fmtInt(n)],
        ["Latest epoch", el("a", { href: `?q=${s.epoch}` }, fmtInt(s.epoch))],
        ["Epochs since", fmtInt(s.epoch - n)],
      ]),
      banner("", "info", "Details for past epochs aren't published yet",
        "The network's public snapshot describes only the latest epoch. Each past epoch's state root and transactions will appear here once public lookups are online.")));
    return;
  }
  show(resultCard(`Epoch ${fmtInt(n)}`, statusChip("ok", "Latest"),
    kv([
      ["Epoch", fmtInt(n)],
      ["State root", s.stateRoot ? hashNode(s.stateRoot, "State root") : "No validator answered"],
      ["Validators agreeing", `${s.agreeing} of ${s.validatorsOnline} online`],
      ["Finalised transactions, all time", fmtInt(s.finalizedTx)],
      ["XCR in circulation", `${fmtAmount(s.supply)} XCR`],
      ["XCR burned in fees, all time", `${fmtAmount(s.burned)} XCR`],
      ["Snapshot taken", el("time", { datetime: s.generatedAt.toISOString() }, `${utc(s.generatedAt)} (${ago(s.ageSeconds)})`)],
    ]),
    privacyNote("The transactions finalised in this epoch aren't listed: the snapshot carries totals only.")));
}

function regionsList(d) {
  const regions = Array.isArray(d.regions) ? d.regions : [];
  return regions.length ? `${regions.join(", ")} (${regions.length})` : "None";
}

function renderAccount(d) {
  show(resultCard("Address", statusChip("ok", "Found"),
    kv([
      ["Address", el("span", { class: "address" }, String(d.target))],
      ["Public balance", `${fmtAmount(d.balance)} XCR`],
      ["Transactions sent", fmtInt(d.nonce)],
      ["As of epoch", el("a", { href: `?q=${d.epoch}` }, fmtInt(d.epoch))],
      ["Proof", d.merkle_verified
        ? el("span", {}, statusChip("ok", "Verified"), ` against the state root (${fmtInt(d.proof_bytes)} bytes)`)
        : el("span", {}, statusChip("warn", "Not verified"), " the proof didn't check out against the state root")],
      ["State root", hashNode(String(d.authenticated_root), "State root")],
      ["Confirmed by", regionsList(d)],
    ]),
    privacyNote("Private payments to or from this address don't appear here, and aren't counted in the public balance: the chain doesn't reveal them.")));
}

function renderTransaction(d) {
  show(resultCard("Transaction", statusChip("ok", "Finalised"),
    kv([
      ["Transaction", el("span", { class: "hash" }, String(d.target))],
      ["Finalised in epoch", el("a", { href: `?q=${d.epoch}` }, fmtInt(d.epoch))],
      ["State root", hashNode(String(d.state_root), "State root")],
      ["Confirmed by", regionsList(d)],
    ]),
    privacyNote("The chain shows that this transaction was finalised, and when. It doesn't show who paid whom or how much, so neither does the explorer.")));
}

async function renderLookup(kind, value) {
  const noun = kind === "address" ? "Address" : "Transaction";
  document.title = `${noun} ${value.slice(0, 16)}… · Credits Explorer`;
  if (!LOOKUPS_AVAILABLE) {
    show(resultCard(noun, statusChip("warn", "Lookup not available"),
      el("p", { class: "hash" }, value),
      banner("warning", "info", `${noun} lookups aren't online yet`,
        "They need a public gateway for the practice network, which doesn't exist yet. The snapshot this site reads has network totals, not individual addresses or transactions.",
        "To check a payment or a balance now, open it in the Credits app.")));
    return;
  }
  try {
    const d = await inspect(value);
    if (!d.found) {
      show(resultCard(noun, statusChip("warn", "Not found"),
        el("p", {}, `Nothing on the practice network matches ${value}.`),
        el("p", { class: "muted" }, "Check it was copied in full. A payment sent seconds ago may still be finalising; try again shortly.")));
    } else if (d.type === "account") {
      renderAccount(d);
    } else {
      renderTransaction(d);
    }
  } catch {
    show(banner("danger", "wifi-slash", "Couldn't reach the network", "The lookup didn't get an answer. Check your connection and search again."));
  }
}

function renderQuery(s) {
  switch (query.kind) {
    case "epoch":
      if (s) renderEpoch(query.value, s);
      break;
    case "address":
    case "transaction":
      if (!result.dataset.done) { result.dataset.done = "1"; renderLookup(query.kind, query.value); }
      break;
    case "handle":
      document.title = `${query.value} · Credits Explorer`;
      show(resultCard(query.value, statusChip("warn", "Lookup not available"),
        banner("warning", "info", "Handle lookups aren't online yet",
          "Handles are resolved by the network's nodes, and no public endpoint answers handle lookups yet. In the Credits app you can send to a handle directly."),
        privacyNote("When handle lookups arrive, they'll show only what the chain publishes for a handle, never the payments made to it.")));
      break;
    case "invalid":
      document.title = "No match · Credits Explorer";
      show(banner("danger", "warning", "That doesn't look like something the explorer can find",
        el("p", {}, "Try an epoch number (", el("span", { class: "mono" }, "3757"), "), an address starting ", el("span", { class: "mono" }, "xcr1_"), ", a transaction id in hexadecimal, or a handle starting ", el("span", { class: "mono" }, "@"), ".")));
      break;
    default:
      break;
  }
}

// A query shows a loading card at once; epochs fill in when the snapshot arrives.
if (query.kind !== "empty") {
  result.hidden = false;
  result.setAttribute("aria-busy", "true");
  result.replaceChildren(el("div", { class: "card" },
    el("span", { class: "skeleton skeleton-line w40" }), el("span", { class: "skeleton skeleton-line w80" }), el("span", { class: "skeleton skeleton-line w60" })));
  if (query.kind !== "epoch") renderQuery(null);
}

// ---------- Live overview ----------

function render(s) {
  lastSnapshot = s;
  genesis = s.mainnetGenesis;
  renderHealth(s);
  fill("epoch", fmtInt(s.epoch));
  fill("tx-count", fmtInt(s.finalizedTx));
  fill("supply", ...amountNodes(s.supply));
  const b = amountNodes(s.burned);
  fill("burned", ...b);
  fill("nodes-online", fmtInt(s.nodesOnline));
  fill("nodes-seen", fmtInt(s.nodesSeen24h));
  fill("genesis", utc(s.mainnetGenesis));
  renderValidators($("[data-validators]"), s, ["region", "status", "epoch", "tx", "peers", "seen", "address"]);
  if (query.kind === "epoch") renderQuery(s);
}

// If the snapshot can't be read at all, an epoch search can't be answered either; say so.
startLive(render, () => {
  if (query.kind === "epoch" && !lastSnapshot) {
    show(banner("danger", "wifi-slash", "Couldn't answer this search", "Epoch details come from the network snapshot, which didn't load. This page tries again every minute."));
  }
});
startCountdown(() => genesis);
