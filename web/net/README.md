# xcr-credits.net

The network site: home, explorer, status, validators and releases. Static HTML on top of
`web/shared/credits.css`; see [`docs/WEBSITES.md`](../../docs/WEBSITES.md) and
[`docs/DESIGN.md`](../../docs/DESIGN.md).

## Where the data comes from

Everything live goes through [`assets/data.js`](assets/data.js). Today it reads `explorer.json`
from the `explorer-data` branch, which `.github/workflows/explorer.yml` writes about every
10 minutes with `xcr-gateway --snapshot`. That snapshot has network totals and one probe per seed
validator, nothing more.

To switch to a public gateway, set `GATEWAY` in `data.js` to its origin and add that origin to
`connect-src` in each page's Content-Security-Policy. The gateway serves the same shape at
`/api/explorer`, and the explorer's address and transaction lookups use its `/api/inspect`.

What the network doesn't publish yet, and the site says so where it would appear:

- individual transactions, and per-epoch history (only the latest epoch is in the snapshot);
- address, transaction and `@handle` lookups (need a public gateway; handles need an HTTP endpoint
  for the node's `ResolveHandle`);
- measured finality time;
- validator operators, software versions and uptime history;
- upgrade signalling progress (nothing counts signals until Phase B, see `docs/UPGRADES.md` §9);
- an incident log;
- signatures for release downloads (they have SHA-256 checksums only).

## Paths

Links inside the site are relative and the shared files are at `../shared/` (or `../../shared/`),
so the same files work on GitHub Pages (`/web/net/`, with `/web/shared/` next to it) and on
xcr-credits.net once `shared/` is copied next to the site. Pages other than the explorer work
without JavaScript; the live figures say so in a `<noscript>` note.

## Testing

Serve the repository root over HTTP and open `/web/net/`. Add `?data=/path/to/snapshot.json`
(same origin only) to any live page to try another snapshot, such as one where every validator is
offline.

The releases page is updated by hand with each release: copy the checksums from the release's
`.sha256` files.

Icons in `assets/icons.svg` are from [Phosphor](https://github.com/phosphor-icons/core) (MIT).
