//! Builds "Credits Inter" from an Inter release font: the tabular glyphs Inter's `tnum`
//! feature substitutes for the digits 0-9 become the default digits, so egui (which can't
//! switch OpenType features) draws tabular figures. Inter's `tnum` also widens punctuation and
//! maths signs; those stay proportional, because alignment needs only equal-width digits and
//! wide commas would space out ordinary sentences. The family is renamed, because the SIL Open
//! Font Licence asks that a modified font not be presented under the original's name.
//!
//! This is `pyftfeatfreeze -f tnum -R 'Inter/Credits Inter'` limited to the digits, in Rust,
//! so the build needs no Python. See `../README.md` for the exact inputs.
//!
//! ```text
//! cargo run --release -- <Inter-Regular.ttf> <CreditsInter-Regular.ttf>
//! ```

use std::collections::BTreeMap;

use read_fonts::tables::gsub::{ExtensionSubtable, SingleSubst, SubstitutionLookup};
use read_fonts::types::{GlyphId, NameId, Tag};
use read_fonts::{FontRef, TableProvider};
use write_fonts::FontBuilder;
use write_fonts::tables::cmap::Cmap;
use write_fonts::tables::name::{Name, NameRecord};

const OLD_FAMILY: &str = "Inter";
const NEW_FAMILY: &str = "Credits Inter";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("usage: freeze-tnum <input.ttf> <output.ttf>".into());
    };
    let bytes = std::fs::read(input)?;
    let font = FontRef::new(&bytes)?;

    let subs = tnum_substitutions(&font)?;
    if subs.is_empty() {
        return Err("the font has no single-substitution `tnum` lookups".into());
    }

    let mut changed = Vec::new();
    let mappings: Vec<(char, GlyphId)> = cmap_mappings(&font)?
        .into_iter()
        .map(|(ch, gid)| match subs.get(&gid) {
            Some(&to) if ch.is_ascii_digit() => {
                changed.push(ch);
                (ch, to)
            }
            _ => (ch, gid),
        })
        .collect();
    let cmap = Cmap::from_mappings(mappings)?;
    let name = renamed(&font)?;

    let mut builder = FontBuilder::new();
    builder.add_table(&cmap)?;
    builder.add_table(&name)?;
    builder.copy_missing_tables(font);
    std::fs::write(output, builder.build())?;

    let shown: String = changed.iter().collect();
    if shown != "0123456789" {
        return Err(format!("expected to freeze the ten digits, froze {shown:?}").into());
    }
    eprintln!("{output}: digits {shown} now use their tabular glyphs");
    Ok(())
}

/// Every Unicode (codepoint, glyph) pair in the font's character map.
fn cmap_mappings(font: &FontRef) -> Result<Vec<(char, GlyphId)>> {
    let cmap = font.cmap()?;
    let mut out = BTreeMap::new();
    for record in cmap.encoding_records() {
        let unicode = matches!(
            (record.platform_id() as u16, record.encoding_id()),
            (0, _) | (3, 1) | (3, 10)
        );
        if !unicode {
            continue;
        }
        let sub = record.subtable(cmap.offset_data())?;
        for (cp, gid) in sub.iter() {
            if let Some(ch) = char::from_u32(cp) {
                out.entry(ch).or_insert(gid);
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Glyph → glyph for every single substitution reachable from a `tnum` feature, in any
/// script or language.
fn tnum_substitutions(font: &FontRef) -> Result<BTreeMap<GlyphId, GlyphId>> {
    let gsub = font.gsub()?;
    let features = gsub.feature_list()?;
    let lookups = gsub.lookup_list()?;
    let tnum = Tag::new(b"tnum");
    let mut out = BTreeMap::new();
    for record in features.feature_records() {
        if record.feature_tag() != tnum {
            continue;
        }
        let feature = record.feature(features.offset_data())?;
        for index in feature.lookup_list_indices() {
            let lookup = lookups.lookups().get(index.get() as usize)?;
            let singles: Vec<SingleSubst> = match lookup {
                SubstitutionLookup::Single(l) => l
                    .subtables()
                    .iter()
                    .collect::<std::result::Result<_, _>>()?,
                SubstitutionLookup::Extension(l) => {
                    let mut v = Vec::new();
                    for ext in l.subtables().iter() {
                        if let ExtensionSubtable::Single(e) = ext? {
                            v.push(e.extension()?);
                        }
                    }
                    v
                }
                _ => continue,
            };
            for single in singles {
                add_single(&single, &mut out)?;
            }
        }
    }
    Ok(out)
}

fn add_single(single: &SingleSubst, out: &mut BTreeMap<GlyphId, GlyphId>) -> Result<()> {
    match single {
        SingleSubst::Format1(s) => {
            let delta = i32::from(s.delta_glyph_id());
            for gid in s.coverage()?.iter() {
                let to = (gid.to_u32() as i32 + delta).rem_euclid(65_536) as u32;
                out.insert(gid, GlyphId::new(to));
            }
        }
        SingleSubst::Format2(s) => {
            for (gid, to) in s.coverage()?.iter().zip(s.substitute_glyph_ids()) {
                out.insert(gid, GlyphId::from(to.get()));
            }
        }
        _ => return Err("unsupported single substitution format".into()),
    }
    Ok(())
}

/// The name table with the family renamed: "Inter" becomes "Credits Inter" in the family,
/// full and unique names, and "CreditsInter" in the PostScript name. Copyright, licence and
/// version records are kept as they are.
fn renamed(font: &FontRef) -> Result<Name> {
    let name = font.name()?;
    let data = name.string_data();
    let mut records = Vec::new();
    for r in name.name_record() {
        let text = r.string(data)?.to_string();
        let id = r.name_id();
        let text = if id == NameId::POSTSCRIPT_NAME {
            text.replacen(OLD_FAMILY, &NEW_FAMILY.replace(' ', ""), 1)
        } else if [
            NameId::FAMILY_NAME,
            NameId::UNIQUE_ID,
            NameId::FULL_NAME,
            NameId::TYPOGRAPHIC_FAMILY_NAME,
            NameId::WWS_FAMILY_NAME,
        ]
        .contains(&id)
        {
            text.replacen(OLD_FAMILY, NEW_FAMILY, 1)
        } else if id == NameId::DESCRIPTION {
            format!(
                "{NEW_FAMILY}: {OLD_FAMILY} with tabular figures as the default, for Credits. {text}"
            )
        } else {
            text
        };
        records.push(NameRecord::new(
            r.platform_id(),
            r.encoding_id(),
            r.language_id(),
            id,
            text.into(),
        ));
    }
    records.sort_by_key(|r| (r.platform_id, r.encoding_id, r.language_id, r.name_id));
    Ok(Name::new(records))
}
