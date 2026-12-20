//! Incremental Find bar for terminal scrollback and screen.

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_term::core::SharedTerm;
use vaultcrt_term::search::{SearchMatch, SearchOptions, scroll_to_grid_line, search};

#[derive(Default)]
pub struct FindBarState {
    pub open: bool,
    query: String,
    case_sensitive: bool,
    regex: bool,
    matches: Vec<SearchMatch>,
    active: Option<usize>,
    error: Option<String>,
    searched_tab: Option<Uuid>,
    focus_input: bool,
    dirty: bool,
}

pub enum FindNav {
    Next,
    Prev,
}

impl FindBarState {
    pub fn open_bar(&mut self) {
        self.open = true;
        self.focus_input = true;
        self.dirty = true;
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    /// Highlights for the given tab, or None when Find is closed or targets another tab.
    pub fn highlights_for(&self, tab: Uuid) -> Option<crate::terminal_widget::FindHighlights> {
        if !self.open || self.searched_tab != Some(tab) || self.matches.is_empty() {
            return None;
        }
        Some(crate::terminal_widget::FindHighlights {
            matches: self.matches.clone(),
            active: self.active,
        })
    }

    fn rerun(&mut self, tab: Uuid, shared: &SharedTerm) {
        self.searched_tab = Some(tab);
        self.dirty = false;
        match search(
            shared,
            &self.query,
            SearchOptions {
                case_sensitive: self.case_sensitive,
                regex: self.regex,
            },
        ) {
            Ok(m) => {
                self.error = None;
                // Keep the active match near the previous one when possible.
                self.active = if m.is_empty() {
                    None
                } else {
                    Some(m.len() - 1)
                };
                self.matches = m;
            }
            Err(e) => {
                self.error = Some(e);
                self.matches.clear();
                self.active = None;
            }
        }
        self.reveal(shared);
    }

    fn reveal(&self, shared: &SharedTerm) {
        if let Some(i) = self.active
            && let Some(m) = self.matches.get(i)
        {
            scroll_to_grid_line(shared, m.grid_line);
        }
    }

    pub fn navigate(&mut self, nav: FindNav, shared: &SharedTerm) {
        if self.matches.is_empty() {
            return;
        }
        let n = self.matches.len();
        let cur = self.active.unwrap_or(n - 1);
        self.active = Some(match nav {
            FindNav::Next => (cur + 1) % n,
            FindNav::Prev => (cur + n - 1) % n,
        });
        self.reveal(shared);
    }

    /// Draws the bar. Returns true if it was closed this frame.
    pub fn show(&mut self, ui: &mut egui::Ui, tab: Option<(Uuid, SharedTerm)>) -> bool {
        if !self.open {
            return false;
        }
        let mut close = false;
        let mut nav = None;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Find:").strong());
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Search scrollback")
                    .desired_width(240.0),
            );
            if self.focus_input {
                resp.request_focus();
                self.focus_input = false;
            }
            if resp.changed() {
                self.dirty = true;
            }
            if resp.has_focus() || resp.lost_focus() {
                let (enter, shift, esc) = ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::Enter),
                        i.modifiers.shift,
                        i.key_pressed(egui::Key::Escape),
                    )
                });
                if enter {
                    nav = Some(if shift { FindNav::Prev } else { FindNav::Next });
                    resp.request_focus();
                }
                if esc {
                    close = true;
                }
            }
            if ui
                .selectable_label(self.case_sensitive, "Aa")
                .on_hover_text("Match case")
                .clicked()
            {
                self.case_sensitive = !self.case_sensitive;
                self.dirty = true;
            }
            if ui
                .selectable_label(self.regex, ".*")
                .on_hover_text("Regular expression")
                .clicked()
            {
                self.regex = !self.regex;
                self.dirty = true;
            }

            if let Some((id, shared)) = &tab
                && (self.dirty || self.searched_tab != Some(*id))
            {
                self.rerun(*id, shared);
            }

            if let Some(err) = &self.error {
                ui.colored_label(Color32::from_rgb(230, 100, 90), err);
            } else if self.query.is_empty() {
                ui.label(RichText::new("").small());
            } else if self.matches.is_empty() {
                ui.label(RichText::new("0 matches").weak());
            } else {
                ui.label(format!(
                    "{} / {}",
                    self.active.map_or(0, |i| i + 1),
                    self.matches.len()
                ));
            }

            if ui.button("< Prev").on_hover_text("Shift+Enter").clicked() {
                nav = Some(FindNav::Prev);
            }
            if ui.button("Next >").on_hover_text("Enter").clicked() {
                nav = Some(FindNav::Next);
            }
            if ui.button("x").on_hover_text("Close (Escape)").clicked() {
                close = true;
            }
        });
        if let (Some(n), Some((_, shared))) = (nav, &tab) {
            self.navigate(n, shared);
        }
        if close {
            self.close();
        }
        close
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_bar_open_close_and_highlight_targeting() {
        let mut f = FindBarState::default();
        let a = Uuid::new_v4();
        assert!(f.highlights_for(a).is_none());
        f.open_bar();
        assert!(f.open);
        assert!(f.highlights_for(a).is_none(), "no search run yet");
        f.close();
        assert!(!f.open);
    }
}
