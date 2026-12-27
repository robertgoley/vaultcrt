//! Button Bar editor: manage groups and buttons (label, action, escapes, color, tooltip).

use crate::layout::ColumnDividers;
use eframe::egui::{self, Color32, RichText};
use vaultcrt_core::buttons::{ButtonAction, ButtonBarConfig, CommandButton, parse_send_escapes};
use vaultcrt_core::color::{format_html_color, parse_html_color};

const ERROR_COLOR: Color32 = Color32::from_rgb(220, 90, 90);

#[derive(Default)]
pub struct ButtonBarEditorState {
    pub open: bool,
    group: String,
    selected: Option<usize>,
    rename_buf: String,
    renaming: bool,
    pending_add: bool,
    snapshot: Option<ButtonBarConfig>,
    dirty: bool,
}

pub enum ButtonEditorOutcome {
    None,
    Save,
    Reverted,
}

impl ButtonBarEditorState {
    /// Opens the editor on a group; a button index selects that button, and
    /// `Some(usize::MAX)` adds a new button.
    pub fn open_editor(&mut self, config: &ButtonBarConfig, group: &str, button: Option<usize>) {
        self.open = true;
        self.snapshot = Some(config.clone());
        self.dirty = false;
        self.renaming = false;
        self.group = if config.groups.contains_key(group) {
            group.to_string()
        } else {
            config.effective_active_group().unwrap_or_default()
        };
        self.selected = button.filter(|b| *b != usize::MAX);
        self.pending_add = button == Some(usize::MAX);
    }
}

fn action_label(action: ButtonAction) -> &'static str {
    match action {
        ButtonAction::SendString => "Send String",
        ButtonAction::LaunchSession => "Launch Session",
        ButtonAction::ToggleBroadcast => "Toggle Broadcast",
    }
}

/// Human-readable preview of decoded bytes.
pub fn bytes_preview(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\r' => out.push_str("<CR>"),
            b'\n' => out.push_str("<LF>"),
            b'\t' => out.push_str("<TAB>"),
            0x1b => out.push_str("<ESC>"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("<{b:02X}>")),
        }
    }
    out
}

pub fn show_button_bar_editor(
    ctx: &egui::Context,
    state: &mut ButtonBarEditorState,
    config: &mut ButtonBarConfig,
    sessions: &[(String, String)],
) -> ButtonEditorOutcome {
    if !state.open {
        return ButtonEditorOutcome::None;
    }
    let mut dirty = false;
    if state.pending_add {
        state.pending_add = false;
        let group = state.group.clone();
        if let Some(buttons) = config.groups.get_mut(&group) {
            buttons.push(CommandButton::default());
            state.selected = Some(buttons.len() - 1);
            dirty = true;
        }
    }
    let mut save = false;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::NULL.with("button_bar_editor")).show(ctx, |ui| {
        ui.set_width(700.0);
        ui.heading("Button Bar");
        ui.separator();
        ColumnDividers::show(ui, |ui, cols| {
            // Groups
            ui.vertical(|ui| {
                ui.set_width(170.0);
                ui.label(RichText::new("Groups").strong());
                for name in config.ordered_groups() {
                    if ui.selectable_label(state.group == name, &name).clicked() {
                        state.group = name;
                        state.selected = None;
                        state.renaming = false;
                    }
                }
                ui.horizontal(|ui| {
                    if ui.small_button("New").clicked() {
                        state.group = config.add_group("New Group");
                        state.selected = None;
                        dirty = true;
                    }
                    if ui.small_button("Rename").clicked() {
                        state.renaming = true;
                        state.rename_buf = state.group.clone();
                    }
                });
                ui.horizontal(|ui| {
                    if ui.small_button("Left").clicked() && config.move_group(&state.group, -1) {
                        dirty = true;
                    }
                    if ui.small_button("Right").clicked() && config.move_group(&state.group, 1) {
                        dirty = true;
                    }
                    if ui
                        .add_enabled(config.groups.len() > 1, egui::Button::new("Delete").small())
                        .clicked()
                        && config.delete_group(&state.group)
                    {
                        state.group = config.effective_active_group().unwrap_or_default();
                        state.selected = None;
                        dirty = true;
                    }
                });
                if state.renaming {
                    ui.add(egui::TextEdit::singleline(&mut state.rename_buf).desired_width(150.0));
                    ui.horizontal(|ui| {
                        if ui.small_button("Apply").clicked() {
                            let new = state.rename_buf.clone();
                            if config.rename_group(&state.group, &new) {
                                state.group = new.trim().to_string();
                                state.renaming = false;
                                dirty = true;
                            }
                        }
                        if ui.small_button("Cancel").clicked() {
                            state.renaming = false;
                        }
                    });
                }
            });
            cols.divider(ui);
            // Buttons in group
            ui.vertical(|ui| {
                ui.set_width(200.0);
                ui.label(RichText::new(format!("Buttons in {}", state.group)).strong());
                let buttons = config.groups.get(&state.group).cloned().unwrap_or_default();
                egui::ScrollArea::vertical()
                    .id_salt("bbe_buttons")
                    .max_height(300.0)
                    .show(ui, |ui| {
                        for (i, b) in buttons.iter().enumerate() {
                            let label = if b.label.is_empty() {
                                "(unnamed)"
                            } else {
                                &b.label
                            };
                            if ui
                                .selectable_label(state.selected == Some(i), label)
                                .clicked()
                            {
                                state.selected = Some(i);
                            }
                        }
                    });
                ui.horizontal(|ui| {
                    if ui.small_button("Add").clicked()
                        && let Some(list) = config.groups.get_mut(&state.group)
                    {
                        list.push(CommandButton::default());
                        state.selected = Some(list.len() - 1);
                        dirty = true;
                    }
                    let sel = state.selected;
                    if ui.small_button("Duplicate").clicked()
                        && let Some(i) = sel
                        && let Some(n) = config.duplicate_button(&state.group, i)
                    {
                        state.selected = Some(n);
                        dirty = true;
                    }
                    if ui.small_button("Delete").clicked()
                        && let Some(i) = sel
                        && config.delete_button(&state.group, i)
                    {
                        let len = config.groups.get(&state.group).map_or(0, Vec::len);
                        state.selected = (len > 0).then(|| i.min(len - 1));
                        dirty = true;
                    }
                });
                ui.horizontal(|ui| {
                    let sel = state.selected;
                    if ui.small_button("Up").clicked()
                        && let Some(i) = sel
                        && config.move_button(&state.group, i, -1)
                    {
                        state.selected = Some(i - 1);
                        dirty = true;
                    }
                    if ui.small_button("Down").clicked()
                        && let Some(i) = sel
                        && config.move_button(&state.group, i, 1)
                    {
                        state.selected = Some(i + 1);
                        dirty = true;
                    }
                });
            });
            cols.divider(ui);
            // Button details
            ui.vertical(|ui| {
                ui.set_min_width(280.0);
                let group = state.group.clone();
                let Some(i) = state.selected else {
                    ui.label("Select a button to edit it, or click Add.");
                    return;
                };
                let Some(btn) = config.groups.get_mut(&group).and_then(|l| l.get_mut(i)) else {
                    state.selected = None;
                    return;
                };
                egui::Grid::new("bbe_details")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Label:");
                        if ui.text_edit_singleline(&mut btn.label).changed() {
                            dirty = true;
                        }
                        ui.end_row();
                        ui.label("Action:");
                        egui::ComboBox::from_id_salt("bbe_action")
                            .selected_text(action_label(btn.action))
                            .show_ui(ui, |ui| {
                                for a in [
                                    ButtonAction::SendString,
                                    ButtonAction::LaunchSession,
                                    ButtonAction::ToggleBroadcast,
                                ] {
                                    if ui
                                        .selectable_value(&mut btn.action, a, action_label(a))
                                        .changed()
                                    {
                                        dirty = true;
                                    }
                                }
                            });
                        ui.end_row();
                        match btn.action {
                            ButtonAction::SendString => {
                                ui.label("Send string:");
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut btn.command)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(220.0),
                                    )
                                    .changed()
                                {
                                    dirty = true;
                                }
                                ui.end_row();
                                ui.label("");
                                if ui.checkbox(&mut btn.send_cr, "Append CR (Enter)").changed() {
                                    dirty = true;
                                }
                                ui.end_row();
                                ui.label("Sends:");
                                ui.label(
                                    RichText::new(bytes_preview(&btn.send_bytes())).monospace(),
                                );
                                ui.end_row();
                                ui.label("");
                                ui.small(
                                    "Escapes: \\r \\n \\t \\e \\xHH (e.g. \\x03 = Ctrl+C) \\\\",
                                );
                                ui.end_row();
                                let _ = parse_send_escapes(&btn.command);
                            }
                            ButtonAction::LaunchSession => {
                                ui.label("Session:");
                                egui::ComboBox::from_id_salt("bbe_session")
                                    .selected_text(if btn.session.is_empty() {
                                        "(choose session)".to_string()
                                    } else {
                                        btn.session.clone()
                                    })
                                    .show_ui(ui, |ui| {
                                        for (_name, path) in sessions {
                                            if ui
                                                .selectable_value(
                                                    &mut btn.session,
                                                    path.clone(),
                                                    path,
                                                )
                                                .changed()
                                            {
                                                dirty = true;
                                            }
                                        }
                                    });
                                ui.end_row();
                            }
                            ButtonAction::ToggleBroadcast => {}
                        }
                        ui.label("Tooltip:");
                        if ui.text_edit_singleline(&mut btn.tooltip).changed() {
                            dirty = true;
                        }
                        ui.end_row();
                        ui.label("Color:");
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut btn.color)
                                        .hint_text("(default)")
                                        .desired_width(90.0),
                                )
                                .changed()
                            {
                                dirty = true;
                            }
                            let mut rgb =
                                parse_html_color(btn.color.trim()).unwrap_or([0x80, 0x80, 0x80]);
                            let before = rgb;
                            if ui.color_edit_button_srgb(&mut rgb).changed() && rgb != before {
                                btn.color = format_html_color(rgb);
                                dirty = true;
                            }
                            if !btn.color.is_empty() && ui.small_button("Clear").clicked() {
                                btn.color.clear();
                                dirty = true;
                            }
                        });
                        ui.end_row();
                    });
                let t = btn.color.trim();
                if !t.is_empty()
                    && let Err(e) = parse_html_color(t)
                {
                    ui.colored_label(ERROR_COLOR, e);
                }
            });
        });
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Save").clicked() {
                save = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if resp.should_close() {
        save = true;
    }
    if dirty {
        state.dirty = true;
    }
    if cancel {
        if let Some(s) = state.snapshot.take() {
            *config = s;
        }
        state.open = false;
        ButtonEditorOutcome::Reverted
    } else if save {
        state.snapshot = None;
        state.open = false;
        let out = if state.dirty {
            ButtonEditorOutcome::Save
        } else {
            ButtonEditorOutcome::None
        };
        state.dirty = false;
        out
    } else {
        ButtonEditorOutcome::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_shows_control_bytes() {
        assert_eq!(
            bytes_preview(b"ls\r\n\t\x03\x1b"),
            "ls<CR><LF><TAB><03><ESC>"
        );
    }

    #[test]
    fn open_with_add_flag_is_recorded() {
        let cfg = ButtonBarConfig::default();
        let mut st = ButtonBarEditorState::default();
        st.open_editor(&cfg, "Default", Some(usize::MAX));
        assert!(st.open && st.pending_add);
        st.open_editor(&cfg, "Missing", Some(1));
        assert_eq!(st.group, "Default");
        assert_eq!(st.selected, Some(1));
    }
}
