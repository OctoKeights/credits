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

Edit the page sources in `src/`, never the generated `index.html` files, then rebuild and check:

```sh
perl web/com/tools/build.pl              # writes every page from src/
perl web/com/tools/check.pl web/com      # tags, ids, links, headings, CSP, no external files
```

Each source is a few `key: value` lines (`path`, `title`, `description`, `nav`), a `---` line and
the page body. `build.pl` adds the shared head, header and footer (as in
`../shared/partials.html`) and expands tokens such as `{{i:vault}}` (an inline Phosphor icon from
`src/icons/`) and `{{shot:home|alt text|device}}` (a light and a dark app screen from `img/`). The
comment at the top of `build.pl` lists them all. The deploy script leaves `src/` and `tools/` out.

Only claim what's on `main`: check the app code and `docs/` before naming a feature.

### App screens

`img/` holds real Credits Mobile screens, rendered from the demo wallet by the app's own test (no
real people or accounts), cropped to a phone screen and saved as 540 px wide WebP, one light and
one dark:

```sh
XCR_SCREENS_DIR=target/screens cargo test -p xcr-mobile --test screens render_all_screens -- --ignored
```

Then crop with ffmpeg: a full screen is the top 1504 rows plus the tab bar (the last 200 rows of the
3800-row render), scaled to 540 px wide with `-c:v libwebp -quality 82`. Render them again whenever
the app's look changes.

## Placeholders to fill

- **Download:** macOS, Linux, Google Play and App Store links (each card says "Not available yet"
  and has a placeholder line), and instructions for checking a release signature yourself once
  a stand-alone checker exists.
- **Windows build:** version 0.4.119 and its SHA-256 are written into `download/index.html`;
  update both with each release (the signed manifest always has the current values).
- **Desktop screenshots:** the site shows phone screens only. Credits Desktop renders its own
  snapshots (`crates/xcr-desktop/tests/snapshots/`); add a desktop picture once they are re-rendered
  in the current colours.
