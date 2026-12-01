//! Backing up the recovery phrase, nudged from Home until it's done (`docs/DESIGN.md` §8).
//! Two steps: write the 24 words down, then check three of them by choosing each from four
//! words, so it never relies on memory alone (WCAG 3.3.8).

use std::hash::{BuildHasher, Hasher};

use egui::Ui;
use xcr_ui::{Banner, Button, Card, EmptyState, Icon, Step, Stepper};

use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Controller};

/// How many words the check asks for.
const QUESTIONS: usize = 3;

#[derive(Default)]
pub struct State {
    checking: bool,
    reveal: bool,
    words: Option<String>,
    /// For each question: the word's position (0-based) and four choices.
    quiz: Vec<(usize, Vec<String>)>,
    /// The choice picked for each question, if any.
    picked: Vec<Option<usize>>,
}

impl State {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Draws the backup. Returns true once the phrase is confirmed.
pub fn show(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) -> bool {
    let theme = widgets::th(ui, pal);
    // The words are only read from the wallet once the person asks to see them.
    if st.reveal && st.words.is_none() {
        st.words = ctrl.recovery_words();
    }
    let words = st.words.clone();
    let _ = Stepper::new(
        &[
            Step {
                title: "Write down your 24 words",
                detail: "On paper, in order.",
                actor: "You",
            },
            Step {
                title: "Check three of them",
                detail: "Choose each word from four.",
                actor: "You",
            },
        ],
        usize::from(st.checking),
    )
    .show(ui, &theme);

    match words {
        Some(w) if st.checking => check(ui, pal, ctrl, st, &w),
        w => {
            write_down(ui, pal, st, w.as_deref());
            false
        }
    }
}

fn write_down(ui: &mut Ui, pal: &Palette, st: &mut State, words: Option<&str>) {
    let theme = widgets::th(ui, pal);
    let _ = Banner::warning("Write them on paper, in order.")
        .message("Never type them into a website, and don't screenshot them. Anyone with these words can take your money.")
        .show(ui, &theme);
    if st.reveal {
        match words {
            Some(w) => word_grid(ui, pal, w),
            None => widgets::error(
                ui,
                pal,
                "The words can't be read. Lock and unlock, then try again.",
            ),
        }
    } else {
        let _ = Card::new().show(ui, &theme, |ui| {
            if EmptyState::new(
                Icon::Phrase,
                "Your words are hidden",
                "Make sure nobody can see your screen.",
            )
            .action("Show my 24 words")
            .show(ui, &theme)
            {
                st.reveal = true;
            }
        });
    }
    let reason = (!st.reveal || words.is_none()).then_some("Show your words first");
    if Button::primary("I've written them down")
        .blocked(reason)
        .full_width()
        .show(ui, &theme)
        .clicked()
        && let Some(words) = words
    {
        st.checking = true;
        st.quiz = quiz(words, seed());
        st.picked = vec![None; st.quiz.len()];
    }
}

fn check(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, words: &str) -> bool {
    let theme = widgets::th(ui, pal);
    let list: Vec<&str> = words.split_whitespace().collect();
    let mut all_right = true;
    for (q, (pos, choices)) in st.quiz.iter().enumerate() {
        let title = format!("Word number {}", pos + 1);
        let _ = Card::new().title(&title).show(ui, &theme, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, c) in choices.iter().enumerate() {
                    let on = st.picked[q] == Some(i);
                    if ui
                        .push_id((q, i), |ui| widgets::chip(ui, pal, c, on))
                        .inner
                        .clicked()
                    {
                        st.picked[q] = Some(i);
                    }
                }
            });
            match st.picked[q] {
                Some(i) if choices[i] == list[*pos] => widgets::ok_line(ui, pal, "That's right"),
                Some(_) => {
                    widgets::error(ui, pal, "That's not this word. Check your paper.");
                }
                None => {}
            }
        });
        all_right &= st.picked[q].is_some_and(|i| choices[i] == list[*pos]);
    }
    let reason = (!all_right).then_some("Choose the right word for each");
    let mut done = false;
    if Button::primary("Finish")
        .blocked(reason)
        .full_width()
        .show(ui, &theme)
        .clicked()
    {
        ctrl.send(Command::ConfirmBackup);
        st.reset();
        done = true;
    }
    if widgets::tertiary(ui, pal, "Show my words again").clicked() {
        st.checking = false;
        st.reveal = true;
    }
    done
}

fn seed() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(0x5eed);
    h.finish()
}

/// Picks [`QUESTIONS`] positions and, for each, four choices: the right word and three others
/// from the phrase, in shuffled order.
fn quiz(words: &str, mut seed: u64) -> Vec<(usize, Vec<String>)> {
    let list: Vec<&str> = words.split_whitespace().collect();
    let mut next = move || {
        // xorshift64*
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    if list.len() < 4 {
        return Vec::new();
    }
    let mut positions: Vec<usize> = Vec::new();
    while positions.len() < QUESTIONS.min(list.len()) {
        let p = (next() % list.len() as u64) as usize;
        if !positions.contains(&p) {
            positions.push(p);
        }
    }
    positions.sort_unstable();
    positions
        .into_iter()
        .map(|p| {
            let mut choices = vec![list[p].to_owned()];
            let mut guard = 0;
            while choices.len() < 4 && guard < 1000 {
                guard += 1;
                let w = list[(next() % list.len() as u64) as usize];
                if !choices.iter().any(|c| c == w) {
                    choices.push(w.to_owned());
                }
            }
            for i in (1..choices.len()).rev() {
                let j = (next() % (i as u64 + 1)) as usize;
                choices.swap(i, j);
            }
            (p, choices)
        })
        .collect()
}

/// The recovery words, numbered, in three columns.
pub fn word_grid(ui: &mut Ui, pal: &Palette, words: &str) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let col_w = (ui.available_width() - 16.0) / 3.0;
        egui::Grid::new("words")
            .num_columns(3)
            .min_col_width(col_w)
            .spacing([8.0, 10.0])
            .show(ui, |ui| {
                for (i, w) in words.split_whitespace().enumerate() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            egui::RichText::new(format!("{:>2}", i + 1))
                                .font(xcr_ui::mono(12.0))
                                .color(pal.text_faint),
                        );
                        ui.label(
                            egui::RichText::new(w)
                                .font(xcr_ui::mono(15.0))
                                .color(pal.text),
                        );
                    });
                    if i % 3 == 2 {
                        ui.end_row();
                    }
                }
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_asks_three_words_each_with_the_right_one_among_four() {
        let bytes: Vec<u8> = (0..32_u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let words = xcr_sdk::encode_mnemonic_24(bytes.as_slice().try_into().unwrap());
        let list: Vec<&str> = words.split_whitespace().collect();
        for seed in [1_u64, 42, 0xdead_beef] {
            let q = quiz(&words, seed);
            assert_eq!(q.len(), QUESTIONS);
            for (pos, choices) in &q {
                assert_eq!(choices.len(), 4);
                assert!(choices.iter().any(|c| c == list[*pos]));
                let mut d = choices.clone();
                d.sort();
                d.dedup();
                assert_eq!(d.len(), 4, "choices repeat");
            }
        }
    }
}
