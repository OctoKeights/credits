# Fonts embedded in the Credits apps

`xcr-ui` compiles these into Credits Mobile and Credits Desktop (see `src/fonts.rs`). Both are under the SIL Open Font License 1.1; the licence texts sit next to the fonts, and `xcr_ui::BUNDLED_ASSETS` puts them in the apps' open-source notices.

| File | What it is | Licence |
|---|---|---|
| `CreditsInter-Regular.ttf` | Credits Inter 400: body text and inputs | `Inter-OFL.txt` |
| `CreditsInter-Medium.ttf` | Credits Inter 500: captions and chips | `Inter-OFL.txt` |
| `CreditsInter-SemiBold.ttf` | Credits Inter 600: titles, headlines, buttons, the balance | `Inter-OFL.txt` |
| `JetBrainsMono-Regular.ttf` | JetBrains Mono 2.304, unmodified: addresses, keys and hashes | `JetBrainsMono-OFL.txt` |

## Credits Inter

**Credits Inter** is [Inter](https://github.com/rsms/inter) 4.1 with its tabular figures made the default. Amounts need digits of equal width so columns line up and balances don't jitter as they change (`docs/DESIGN.md` §3), but egui can't switch on OpenType features such as `tnum`, so the tabular digits are frozen into the font instead.

Only the digits `0`–`9` change. Inter's `tnum` feature also widens punctuation and maths signs (`, . : ( ) + −` …); those stay proportional, because column alignment needs only equal-width digits, and wide commas and full stops would space out every sentence in the app. Everything else, including every glyph outline, is Inter's.

The family is renamed from "Inter" to "Credits Inter" (and "CreditsInter-…" in the PostScript name), as the OFL asks of a modified version. Inter declares no Reserved Font Name. Inter's copyright, licence, version and vendor records are kept unchanged.

The weights the doc gives as 650 (Display, Title 1) use SemiBold (600), the nearest static weight: egui draws one weight per font file and doesn't read variable fonts' axes.

### How it was made

1. Download the Inter 4.1 release, `Inter-4.1.zip`, from <https://github.com/rsms/inter/releases/tag/v4.1> (SHA-256 `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e`).
2. From it take `extras/ttf/Inter-Regular.ttf`, `Inter-Medium.ttf`, `Inter-SemiBold.ttf` and `LICENSE.txt` (saved here as `Inter-OFL.txt`).
3. Run the freezer in `freeze-tnum/` (a small Rust tool built on Google's `read-fonts` and `write-fonts`; its own workspace, not part of the app build) on each weight:

   ```sh
   cd crates/xcr-ui/assets/fonts/freeze-tnum
   cargo run --release -- path/to/Inter-Regular.ttf  ../CreditsInter-Regular.ttf
   cargo run --release -- path/to/Inter-Medium.ttf   ../CreditsInter-Medium.ttf
   cargo run --release -- path/to/Inter-SemiBold.ttf ../CreditsInter-SemiBold.ttf
   ```

   For each font it reads every single substitution reachable from the `tnum` feature in `GSUB`, points the character map's entries for `0`–`9` at the substituted (tabular) glyphs, rebuilds `cmap`, renames the family in `name`, and copies every other table byte for byte. It stops with an error unless exactly the ten digits changed. This is the same operation as `pyftfeatfreeze -f tnum -R 'Inter/Credits Inter'` from [opentype-feature-freezer](https://github.com/twardoch/fonttools-opentype-feature-freezer), restricted to the digits.

The output is deterministic. The committed files have these SHA-256 hashes:

```text
73e1a86e4103ae1c98546b6117a55a97e5dd87d5ce11160bb334106b515a97be  CreditsInter-Regular.ttf
e6eaab0d952b76af6be7f81f3b33e5b961b3ed7ada1dd4cf1aa9bef0c0e6de32  CreditsInter-Medium.ttf
f6e12e0fa759cda2398d7ce81d7bc5179dfc05917574da07c462c7c3b5b09731  CreditsInter-SemiBold.ttf
```

`xcr-ui`'s tests check the result: every digit has the same advance in every weight, and the comma stays narrower than a digit.

## JetBrains Mono

[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) 2.304, `fonts/ttf/JetBrainsMono-Regular.ttf` from `JetBrainsMono-2.304.zip` on <https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304> (archive SHA-256 `6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf`), unmodified (SHA-256 `a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f`). `JetBrainsMono-OFL.txt` is the release's `OFL.txt`.

## Fallbacks

egui's own fonts (Ubuntu Light, Noto Emoji, the emoji icon font and Hack) stay behind these as fallbacks, so symbols Inter lacks still render. Their licences come in with the `epaint_default_fonts` crate.
