# xcr-credits.com

The product site for everyday people (see [`docs/WEBSITES.md`](../../docs/WEBSITES.md)). Static
HTML on the shared look in [`../shared/`](../shared/); `site.css` adds only this site's layout, and
`site.js` is a small enhancement (theme button state, phone menu, platform detection on Download).
Every page works without JavaScript and loads nothing from other origins.

```
index.html                 Home
download/                  Download, checksum and signature notes
features/                  Overview, then one page per app home:
  pay/ trade/ grow/ together/ ownership/ family/ security/
help/                      Help centre and contact, then:
  getting-started/ backup/ fees/ scams/ troubleshooting/
safety/                    Safety Vault, review sheets, cancellable sends, spotting scams
licences/                  Font and icon licences
```

## Preview

Serve `web/` (not `web/com/`) so the shared files resolve, then open `/com/`:

```sh
cd web && python -m http.server 8000   # http://localhost:8000/com/
```

Shared files are linked relatively with one extra `../` (for example `../shared/credits.css` from
the home page). That works in this preview and when deployed with `shared/` copied to the site
root, because browsers stop `..` at `/`.

## Editing

Each page carries its own copy of the header and footer from `../shared/partials.html`, with the
section's link marked `aria-current`. Change them on every page together. Icons are inline
[Phosphor](https://phosphoricons.com/) "regular" SVGs; illustrations are drawn inline.

Features from open pull requests (cancellable sends, contacts and alerts, offline payments,
receipts and refunds, Family Pockets, the vault guardian key, the duress PIN, the security
checkup) carry a "Coming soon" chip. Change it to "In the app" when each one ships.

## Placeholders to fill

- **Download:** macOS, Linux, Google Play and App Store links (each card says "Not available yet"
  and has a placeholder line), and instructions for checking a release signature yourself once
  a stand-alone checker exists.
- **Windows build:** version 0.4.119 and its SHA-256 are written into `download/index.html`;
  update both with each release (the signed manifest always has the current values).
- **Desktop screenshots:** the site shows phone screens only. Credits Desktop renders its own
  snapshots (`crates/xcr-desktop/tests/snapshots/`); add a desktop picture once they are re-rendered
  in the current colours.
