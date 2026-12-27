//! Keyword Highlighting editor (`Options -> Keyword Highlighting...`).
//!
//! Edits named highlight sets (lists of keyword rules) stored in `sessions.toml` and assigns
//! a set to the root `Default` session. Changes apply live to open terminal tabs while the
//! editor is open and are saved atomically when it closes.

use crate::layout::ColumnDividers;
use eframe::egui::{self, Color32, RichText};
use vaultcrt_core::color::{format_html_color, parse_html_color};
use vaultcrt_core::config::{
    HighlightRule, HighlightSet, SessionTree, delete_highlight_set, rename_highlight_set,
    unique_highlight_set_name,
};
use vaultcrt_term::keywords::validate_pattern;

const ERROR_COLOR: Color32 = Color32::from_rgb(220, 90, 90);

#[derive(Default)]
pub struct HighlightEditorState {
    pub open: bool,
    selected: usize,
    /// Set name being edited in the rename field.
    rename_buf: String,
    rename_for: Option<usize>,
    confirm_delete: Option<usize>,
    /// Snapshot taken when the editor opened, for Cancel.
    snapshot: Option<SessionTree>,
    dirty: bool,
}

pub enum HighlightEditorOutcome {
    None,
    /// Persist the tree (editor closed with Save / window close).
    Save,
    /// Tree was reverted to the snapshot (Cancel).
    Reverted,
}

impl HighlightEditorState {
    pub fn open_editor(&mut self, tree: &SessionTree) {
        self.open = true;
        self.snapshot = Some(tree.clone());
        self.dirty = false;
        self.confirm_delete = None;
        self.rename_for = None;
        if self.selected >= tree.highlight_sets.len() {
            self.selected = 0;
        }
    }
}

fn color_row(ui: &mut egui::Ui, label: &str, text: &mut String) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(label);
        if ui
            .add(
                egui::TextEdit::singleline(text)
                    .hint_text("(none)")
                    .desired_width(80.0),
            )
            .changed()
        {
            changed = true;
        }
        let parsed = parse_html_color(text.trim()).ok();
        let mut rgb = parsed.unwrap_or([0x80, 0x80, 0x80]);
        let before = rgb;
        if ui
            .color_edit_button_srgb(&mut rgb)
            .on_hover_text("Pick a color")
            .changed()
            && rgb != before
        {
            *text = format_html_color(rgb);
            changed = true;
        }
        if !text.trim().is_empty() && ui.small_button("Clear").clicked() {
            text.clear();
            changed = true;
        }
    });
    let t = text.trim();
    if !t.is_empty()
        && let Err(e) = parse_html_color(t)
    {
        ui.colored_label(ERROR_COLOR, e);
    }
    changed
}

/// Small preview chip showing a rule's colors.
fn rule_preview(ui: &mut egui::Ui, rule: &HighlightRule) {
    let fg = parse_html_color(rule.foreground.trim())
        .map(|[r, g, b]| Color32::from_rgb(r, g, b))
        .unwrap_or(ui.visuals().text_color());
    let bg = parse_html_color(rule.background.trim())
        .map(|[r, g, b]| Color32::from_rgb(r, g, b))
        .unwrap_or(Color32::TRANSPARENT);
    let text = if rule.pattern.is_empty() {
        "(empty)".to_string()
    } else {
        rule.pattern.clone()
    };
    let mut rt = RichText::new(text)
        .color(fg)
        .background_color(bg)
        .monospace();
    if rule.bold {
        rt = rt.strong();
    }
    ui.label(rt);
}

pub fn show_highlight_editor(
    ctx: &egui::Context,
    state: &mut HighlightEditorState,
    tree: &mut SessionTree,
) -> HighlightEditorOutcome {
    if !state.open {
        return HighlightEditorOutcome::None;
    }
    let mut outcome = HighlightEditorOutcome::None;
    let mut close_save = false;
    let mut cancel = false;
    let mut dirty = false;

    let resp = egui::Modal::new(egui::Id::NULL.with("keyword_highlight_editor")).show(ctx, |ui| {
        ui.set_width(720.0);
        ui.heading("Keyword Highlighting");
        ui.label(
            "Highlight sets color matching plain text in the terminal. Text already colored by \
             programs (for example ls --color) keeps its own colors.",
        );
        ui.separator();
        ColumnDividers::show(ui, |ui, cols| {
            // ----- sets list -------------------------------------------------------------
            ui.vertical(|ui| {
                ui.set_width(190.0);
                ui.label(RichText::new("Highlight Sets").strong());
                egui::ScrollArea::vertical()
                    .id_salt("hl_sets")
                    .max_height(360.0)
                    .show(ui, |ui| {
                        for (i, set) in tree.highlight_sets.iter().enumerate() {
                            let label = format!("{} ({})", set.name, set.rules.len());
                            if ui.selectable_label(state.selected == i, label).clicked() {
                                state.selected = i;
                                state.rename_for = None;
                                state.confirm_delete = None;
                            }
                        }
                    });
                ui.horizontal(|ui| {
                    if ui.button("New Set").clicked() {
                        let name = unique_highlight_set_name(&tree.highlight_sets, "Highlight Set");
                        tree.highlight_sets.push(HighlightSet {
                            name,
                            rules: vec![HighlightRule::default()],
                        });
                        state.selected = tree.highlight_sets.len() - 1;
                        dirty = true;
                    }
                    if ui
                        .add_enabled(!tree.highlight_sets.is_empty(), egui::Button::new("Duplicate"))
                        .clicked()
                        && let Some(src) = tree.highlight_sets.get(state.selected).cloned()
                    {
                        let name = unique_highlight_set_name(
                            &tree.highlight_sets,
                            &format!("{} copy", src.name),
                        );
                        tree.highlight_sets.push(HighlightSet {
                            name,
                            rules: src.rules,
                        });
                        state.selected = tree.highlight_sets.len() - 1;
                        dirty = true;
                    }
                });
                ui.separator();
                ui.label("Default session set:");
                let current = tree
                    .default_session
                    .highlight_set
                    .clone()
                    .unwrap_or_default();
                let mut chosen = current.clone();
                egui::ComboBox::from_id_salt("hl_default_set")
                    .selected_text(if current.is_empty() {
                        "(none)".to_string()
                    } else {
                        current.clone()
                    })
                    .width(170.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut chosen, String::new(), "(none)");
                        for set in &tree.highlight_sets {
                            ui.selectable_value(&mut chosen, set.name.clone(), &set.name);
                        }
                    });
                if chosen != current {
                    tree.default_session.highlight_set =
                        (!chosen.is_empty()).then(|| chosen.clone());
                    dirty = true;
                }
                ui.small("Sessions and folders inherit this unless they assign their own set in Session Properties.");
            });

            cols.divider(ui);

            // ----- selected set rules ----------------------------------------------------
            ui.vertical(|ui| {
                ui.set_min_width(500.0);
                if state.selected >= tree.highlight_sets.len() {
                    state.selected = tree.highlight_sets.len().saturating_sub(1);
                }
                let Some(set_name) = tree
                    .highlight_sets
                    .get(state.selected)
                    .map(|s| s.name.clone())
                else {
                    ui.label("No highlight sets yet. Click New Set to create one.");
                    return;
                };
                let idx = state.selected;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Set: {set_name}")).strong());
                    if state.rename_for != Some(idx) && ui.small_button("Rename").clicked() {
                        state.rename_for = Some(idx);
                        state.rename_buf = set_name.clone();
                    }
                    if ui.small_button("Delete Set").clicked() {
                        state.confirm_delete = Some(idx);
                    }
                });
                if state.rename_for == Some(idx) {
                    ui.horizontal(|ui| {
                        ui.label("New name:");
                        ui.add(egui::TextEdit::singleline(&mut state.rename_buf).desired_width(160.0));
                        if ui.button("Apply").clicked()
                            && rename_highlight_set(tree, &set_name, &state.rename_buf)
                        {
                            dirty = true;
                            state.rename_for = None;
                        }
                        if ui.button("Cancel").clicked() {
                            state.rename_for = None;
                        }
                    });
                    let new = state.rename_buf.trim();
                    if new.is_empty() {
                        ui.colored_label(ERROR_COLOR, "Name cannot be empty");
                    } else if new != set_name
                        && tree.highlight_sets.iter().any(|s| s.name == new)
                    {
                        ui.colored_label(ERROR_COLOR, "A set with this name already exists");
                    }
                }
                if state.confirm_delete == Some(idx) {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            ERROR_COLOR,
                            format!("Delete set \"{set_name}\"? Sessions using it fall back to inherited."),
                        );
                        if ui.button("Delete").clicked() {
                            delete_highlight_set(tree, &set_name);
                            state.confirm_delete = None;
                            state.selected = state.selected.saturating_sub(1);
                            dirty = true;
                        }
                        if ui.button("Keep").clicked() {
                            state.confirm_delete = None;
                        }
                    });
                }
                if state.selected != idx {
                    return;
                }

                let mut action: Option<(usize, i32)> = None; // (rule index, -1 up, 1 down, 2 dup, 3 delete)
                let rules = &mut tree.highlight_sets[idx].rules;
                egui::ScrollArea::vertical()
                    .id_salt("hl_rules")
                    .max_height(340.0)
                    .show(ui, |ui| {
                        for (ri, rule) in rules.iter_mut().enumerate() {
                            ui.push_id(("hl_rule", ri), |ui| {
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        if ui.checkbox(&mut rule.enabled, "On").changed() {
                                            dirty = true;
                                        }
                                        ui.label("Pattern:");
                                        if ui
                                            .add(
                                                egui::TextEdit::singleline(&mut rule.pattern)
                                                    .desired_width(200.0)
                                                    .font(egui::TextStyle::Monospace),
                                            )
                                            .changed()
                                        {
                                            dirty = true;
                                        }
                                        if ui.checkbox(&mut rule.is_regex, "Regex").changed() {
                                            dirty = true;
                                        }
                                        if ui
                                            .checkbox(&mut rule.case_sensitive, "Match case")
                                            .changed()
                                        {
                                            dirty = true;
                                        }
                                        if ui.checkbox(&mut rule.bold, "Bold").changed() {
                                            dirty = true;
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        if color_row(ui, "Foreground:", &mut rule.foreground) {
                                            dirty = true;
                                        }
                                        ui.separator();
                                        if color_row(ui, "Background:", &mut rule.background) {
                                            dirty = true;
                                        }
                                        ui.separator();
                                        rule_preview(ui, rule);
                                    });
                                    if let Err(e) = validate_pattern(
                                        &rule.pattern,
                                        rule.is_regex,
                                        rule.case_sensitive,
                                    ) {
                                        ui.colored_label(
                                            ERROR_COLOR,
                                            format!("Invalid regex (rule is skipped): {e}"),
                                        );
                                    }
                                    ui.horizontal(|ui| {
                                        if ui.add_enabled(ri > 0, egui::Button::new("Up").small()).clicked() {
                                            action = Some((ri, -1));
                                        }
                                        if ui.small_button("Down").clicked() {
                                            action = Some((ri, 1));
                                        }
                                        if ui.small_button("Duplicate").clicked() {
                                            action = Some((ri, 2));
                                        }
                                        if ui.small_button("Delete").clicked() {
                                            action = Some((ri, 3));
                                        }
                                    });
                                });
                            });
                        }
                    });
                if let Some((ri, op)) = action {
                    let rules = &mut tree.highlight_sets[idx].rules;
                    match op {
                        -1 if ri > 0 => rules.swap(ri, ri - 1),
                        1 if ri + 1 < rules.len() => rules.swap(ri, ri + 1),
                        2 if ri < rules.len() => {
                            let copy = rules[ri].clone();
                            rules.insert(ri + 1, copy);
                        }
                        3 if ri < rules.len() => {
                            rules.remove(ri);
                        }
                        _ => {}
                    }
                    dirty = true;
                }
                if ui.button("Add Rule").clicked() {
                    tree.highlight_sets[idx].rules.push(HighlightRule::default());
                    dirty = true;
                }
            });
        });
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Save").clicked() {
                close_save = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
            ui.small("Changes preview live in open terminals.");
        });
    });
    if resp.should_close() {
        close_save = true;
    }
    if dirty {
        state.dirty = true;
    }
    if cancel {
        if let Some(snap) = state.snapshot.take() {
            *tree = snap;
        }
        state.open = false;
        outcome = HighlightEditorOutcome::Reverted;
    } else if close_save {
        state.snapshot = None;
        state.open = false;
        outcome = if state.dirty {
            HighlightEditorOutcome::Save
        } else {
            HighlightEditorOutcome::None
        };
        state.dirty = false;
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_restores_snapshot() {
        let mut tree = SessionTree::default();
        let mut state = HighlightEditorState::default();
        state.open_editor(&tree);
        tree.highlight_sets.push(HighlightSet {
            name: "Ops".into(),
            rules: vec![HighlightRule::default()],
        });
        if let Some(snap) = state.snapshot.take() {
            tree = snap;
        }
        assert!(tree.highlight_sets.is_empty());

        state.open_editor(&tree);
        assert!(state.open);
        assert!(state.snapshot.is_some());
    }

    #[test]
    fn rename_and_delete_update_assignments() {
        let mut tree = SessionTree::default();
        tree.highlight_sets.push(HighlightSet {
            name: "Ops".into(),
            rules: vec![],
        });
        tree.default_session.highlight_set = Some("Ops".into());
        assert!(!rename_highlight_set(&mut tree, "Ops", "  "));
        assert!(rename_highlight_set(&mut tree, "Ops", "Production"));
        assert_eq!(
            tree.default_session.highlight_set.as_deref(),
            Some("Production")
        );
        assert!(delete_highlight_set(&mut tree, "Production"));
        assert_eq!(tree.default_session.highlight_set, None);
        assert!(!delete_highlight_set(&mut tree, "Production"));
    }
}
