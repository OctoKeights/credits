// xcr-credits.net: the one place the site gets network data from.
//
// Today that is the snapshot `xcr-gateway --snapshot` writes every ~10 minutes
// (.github/workflows/explorer.yml, crates/xcr-gateway/src/explorer.rs) and publishes as
// explorer.json on the `explorer-data` branch. It carries network totals and one probe per seed
// validator; it has no transaction lists, no per-epoch history and no lookups.
//
// When a public gateway exists, set `GATEWAY` to its origin (and add that origin to each page's
// Content-Security-Policy `connect-src`). The gateway serves the same snapshot shape at
// /api/explorer, and address and transaction lookups at /api/inspect, so nothing else changes.

const GATEWAY = null; // e.g. "https://gateway.example" once one is public
const SNAPSHOT_URL = "https://raw.githubusercontent.com/xcr-org/xcr-credits/explorer-data/explorer.json";

/** Seconds after which a snapshot counts as out of date (the job runs every 10 minutes). */
export const STALE_AFTER_S = 30 * 60;
/** How often pages re-read the snapshot. */
export const REFRESH_MS = 60 * 1000;
export const RAW_SNAPSHOT_URL = SNAPSHOT_URL;
export const LOOKUPS_AVAILABLE = GATEWAY !== null;

// `?data=/path/to/fixture.json` points the site at a same-origin snapshot, for local testing.
function snapshotUrl() {
  const override = new URLSearchParams(location.search).get("data");
  if (override && override.startsWith("/") && !override.startsWith("//")) return override;
  if (GATEWAY) return `${GATEWAY}/api/explorer`;
  // A per-minute query string gets past CDN caching without hammering it.
  return `${SNAPSHOT_URL}?t=${Math.floor(Date.now() / 60000)}`;
}

// "∀ 375699.688684 XCR" -> "375699.688684" (kept as a string so no digit is lost).
function amount(s) {
  const m = /([0-9]+(?:\.[0-9]+)?)/.exec(String(s ?? ""));
  return m ? m[1] : "0";
}
const count = (n) => (typeof n === "number" ? n : null);
const isHex64 = (s) => typeof s === "string" && /^[0-9a-f]{64}$/i.test(s);

function normalise(d) {
  const validators = (Array.isArray(d.validators) ? d.validators : []).map((v) => ({
    region: String(v.region ?? "Unknown region"),
    online: v.online === true,
    rttMs: count(v.rtt_ms),
    address: String(v.validator ?? ""),
    epoch: count(v.epoch),
    supply: amount(v.circulating_supply),
    burned: amount(v.total_burned),
    finalizedTx: count(v.finalized_txs),
    peers: count(v.connected_peers),
    peersSeen24h: count(v.peers_seen_24h),
    miners: count(v.active_miners),
    stateRoot: isHex64(v.state_root) ? v.state_root.toLowerCase() : null,
  }));
  const online = validators.filter((v) => v.online);
  const stateRoot = isHex64(d.canonical_state_root) ? d.canonical_state_root.toLowerCase() : null;
  const generatedAt = new Date(Number(d.generated_unix) * 1000);
  const genesis = Date.parse(d.mainnet_genesis_utc);
  // With no validator online the gateway reports zeros; those aren't real figures, so they become null.
  const known = online.length > 0;
  const miners = online.map((v) => v.miners).filter((n) => n !== null);
  return {
    generatedAt,
    ageSeconds: Math.max(0, (Date.now() - generatedAt.getTime()) / 1000),
    network: String(d.network ?? ""),
    mainnetGenesis: Number.isNaN(genesis) ? new Date("2027-01-01T00:00:00Z") : new Date(genesis),
    validatorsOnline: count(d.online_validators) ?? online.length,
    validatorsTotal: count(d.total_validators) ?? validators.length,
    nodesOnline: count(d.nodes_online_now),
    nodesSeen24h: count(d.nodes_seen_24h),
    activeMiners: miners.length ? Math.max(...miners) : null,
    synced: d.consensus_synced === true,
    epoch: known ? count(d.epoch) : null,
    supply: known ? amount(d.circulating_supply) : null,
    burned: known ? amount(d.total_burned) : null,
    finalizedTx: known ? count(d.finalized_tx_count) : null,
    stateRoot,
    agreeing: stateRoot ? online.filter((v) => v.stateRoot === stateRoot).length : 0,
    validators,
  };
}

/**
 * The overall health, in words, from a normalised snapshot.
 * level: "ok" | "warn" | "down"
 */
export function health(s) {
  if (s.validatorsOnline === 0) {
    return { level: "down", word: "Offline", answer: "No. No validator answered the last check.", title: "The practice network is offline", detail: "No validator answered the last check." };
  }
  if (s.ageSeconds > STALE_AFTER_S) {
    return { level: "warn", word: "Out of date", answer: "We can't say for sure: the last check is over 30 minutes old.", title: "Status may be out of date", detail: "The last snapshot is older than 30 minutes." };
  }
  if (s.validatorsOnline === s.validatorsTotal && s.synced) {
    return { level: "ok", word: "Healthy", answer: `Yes. All ${s.validatorsOnline} validators are online and in sync.`, title: "All validators are online and in sync", detail: `${s.validatorsOnline} of ${s.validatorsTotal} validators answered and agree on the latest epoch.` };
  }
  return {
    level: "warn",
    word: "Degraded",
    answer: s.synced
      ? `Mostly. ${s.validatorsOnline} of ${s.validatorsTotal} validators are online.`
      : `Not fully. ${s.validatorsOnline} of ${s.validatorsTotal} validators are online and some are catching up.`,
    title: `${s.validatorsOnline} of ${s.validatorsTotal} validators online${s.synced ? "" : ", catching up"}`,
    detail: s.synced
      ? `${s.validatorsTotal - s.validatorsOnline} validator${s.validatorsTotal - s.validatorsOnline === 1 ? "" : "s"} didn't answer the last check.`
      : "The validators that answered are more than one epoch apart.",
  };
}

/** Reads the latest snapshot. Throws on network or format errors. */
export async function snapshot() {
  const r = await fetch(snapshotUrl(), { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const d = await r.json();
  if (!d || typeof d !== "object" || typeof d.generated_unix !== "number") throw new Error("Unexpected snapshot format");
  return normalise(d);
}

/**
 * What a search box query is. Handles are `@` plus letters, digits, `_`, `.` or `-`; addresses
 * start `xcr1_`; transaction ids are hex (the gateway accepts 6 to 140 characters); epochs are
 * whole numbers.
 */
export function classify(raw) {
  const q = String(raw ?? "").trim();
  if (!q) return { kind: "empty", value: "" };
  if (/^@[a-z0-9_.-]{1,64}$/i.test(q)) return { kind: "handle", value: q.toLowerCase() };
  if (/^xcr1_[0-9a-f]{6,134}$/i.test(q)) return { kind: "address", value: q.toLowerCase() };
  const epoch = /^(?:epoch\s*|#)?([0-9]{1,15})$/i.exec(q);
  if (epoch) return { kind: "epoch", value: Number(epoch[1]) };
  const hex = /^(?:0x)?([0-9a-f]{6,140})$/i.exec(q);
  if (hex) return { kind: "transaction", value: hex[1].toLowerCase() };
  return { kind: "invalid", value: q };
}

/**
 * Looks up an address or transaction through the gateway's /api/inspect.
 * Returns { available: false } while no public gateway exists.
 * Otherwise the gateway's own reply, one of:
 *   { found: false, error }
 *   { found: true, type: "account", target, balance, nonce, epoch, merkle_verified, proof_bytes, authenticated_root, confirmed_continents, regions }
 *   { found: true, type: "transaction", target, epoch, state_root, confirmed_continents, regions }
 */
export async function inspect(query) {
  if (!GATEWAY) return { available: false };
  const r = await fetch(`${GATEWAY}/api/inspect?q=${encodeURIComponent(query)}`, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const d = await r.json();
  if (d && d.found && d.type === "account") d.balance = amount(d.balance);
  return { available: true, ...d };
}
