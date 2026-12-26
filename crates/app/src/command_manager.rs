//! Command Manager: saved commands organized in folders, with search and send actions.

use eframe::egui::{self, RichText, Ui};
use vaultcrt_core::buttons::{CommandGroup, CommandManagerConfig, SavedCommand};

use crate::button_editor::bytes_preview;

/// Action requested by the Command Manager panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandManagerAction {
    SendActive(Vec<u8>),
    SendAll(Vec<u8>),
    /// Saved commands changed and must be persisted.
    Changed,
}

#[derive(Default)]
pub struct CommandManagerState {
    pub filter: String,
    selected: Option<(usize, usize)>,
    editing: bool,
    new_folder_name: String,
}

impl CommandManagerState {
    pub fn show(
        &mut self,
        ui: &mut Ui,
        groups: &mut Vec<CommandGroup>,
    ) -> Option<CommandManagerAction> {
        let mut action = None;
        let mut cfg = CommandManagerConfig {
            groups: std::mem::take(groups),
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Command Manager").strong());
            ui.separator();
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("label or command")
                    .desired_width(140.0),
            );
            if ui.small_button("New Folder").clicked() {
                let base = if self.new_folder_name.trim().is_empty() {
                    "New Folder"
                } else {
                    self.new_folder_name.trim()
                };
                let idx = cfg.add_group(base);
                self.selected = None;
                self.editing = false;
                let _ = idx;
                action = Some(CommandManagerAction::Changed);
            }
        });

        let filter = self.filter.clone();
        let mut to_send: Option<(Vec<u8>, bool)> = None;
        let mut changed = false;
        let mut select: Option<(usize, usize)> = None;
        egui::ScrollArea::vertical()
            .id_salt("command_manager_list")
            .max_height(220.0)
            .show(ui, |ui| {
                if cfg.groups.is_empty() {
                    ui.small("No saved commands yet. Click New Folder, then Add Command.");
                }
                for (gi, group) in cfg.groups.iter_mut().enumerate() {
                    let visible: Vec<usize> = group
                        .commands
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| {
                            c.matches_filter(&filter)
                                || group
                                    .name
                                    .to_lowercase()
                                    .contains(&filter.trim().to_lowercase())
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if !filter.trim().is_empty() && visible.is_empty() {
                        continue;
                    }
                    ui.push_id(("cm_group", gi), |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&group.name).strong());
                            if ui.small_button("Add Command").clicked() {
                                group.commands.push(SavedCommand {
                                    label: "New Command".into(),
                                    ..Default::default()
                                });
                                select = Some((gi, group.commands.len() - 1));
                                changed = true;
                            }
                            if ui.small_button("Up").clicked() {
                                select = Some((gi, usize::MAX - 1));
                            }
                            if ui.small_button("Down").clicked() {
                                select = Some((gi, usize::MAX));
                            }
                            if ui.small_button("Delete Folder").clicked() {
                                select = Some((gi, usize::MAX - 2));
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Rename:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut group.name)
                                        .desired_width(120.0),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        });
                        for ci in visible {
                            let cmd = &group.commands[ci];
                            let label = if cmd.label.is_empty() {
                                cmd.command.clone()
                            } else {
                                cmd.label.clone()
                            };
                            ui.horizontal(|ui| {
                                ui.add_space(12.0);
                                let is_sel = self.selected == Some((gi, ci));
                                let resp = ui.selectable_label(is_sel, label);
                                if resp.clicked() {
                                    self.selected = Some((gi, ci));
                                    self.editing = true;
                                }
                                let resp = resp.on_hover_text(bytes_preview(&cmd.send_bytes()));
                                if resp.double_clicked() {
                                    to_send = Some((cmd.send_bytes(), false));
                                }
                                if ui
                                    .small_button("Send")
                                    .on_hover_text("Send to Active Tab")
                                    .clicked()
                                {
                                    to_send = Some((cmd.send_bytes(), false));
                                }
                                if ui
                                    .small_button("Send All")
                                    .on_hover_text("Send to All Connected Tabs")
                                    .clicked()
                                {
                                    to_send = Some((cmd.send_bytes(), true));
                                }
                                resp.context_menu(|ui| {
                                    if ui.button("Send to Active Tab").clicked() {
                                        to_send = Some((cmd.send_bytes(), false));
                                        ui.close();
                                    }
                                    if ui.button("Send to All Connected Tabs").clicked() {
                                        to_send = Some((cmd.send_bytes(), true));
                                        ui.close();
                                    }
                                    if ui.button("Edit").clicked() {
                                        ui.close();
                                    }
                                });
                            });
                        }
                    });
                }
            });

        // Deferred folder operations encoded in select sentinels.
        if let Some((gi, code)) = select {
            if code == usize::MAX - 1 {
                changed |= cfg.move_group(gi, -1);
            } else if code == usize::MAX {
                changed |= cfg.move_group(gi, 1);
            } else if code == usize::MAX - 2 {
                if gi < cfg.groups.len() {
                    cfg.groups.remove(gi);
                    self.selected = None;
                    changed = true;
                }
            } else {
                self.selected = Some((gi, code));
                self.editing = true;
            }
        }

        let mut edit_op: Option<i32> = None; // -1 up, 1 down, 2 delete
        if self.editing
            && let Some((gi, ci)) = self.selected
            && let Some(cmd) = cfg.groups.get_mut(gi).and_then(|g| g.commands.get_mut(ci))
        {
            ui.separator();
            egui::Grid::new("cm_edit").num_columns(2).show(ui, |ui| {
                ui.label("Label:");
                if ui.text_edit_singleline(&mut cmd.label).changed() {
                    changed = true;
                }
                ui.end_row();
                ui.label("Command:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut cmd.command)
                            .font(egui::TextStyle::Monospace),
                    )
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();
                ui.label("");
                if ui.checkbox(&mut cmd.send_cr, "Append CR (Enter)").changed() {
                    changed = true;
                }
                ui.end_row();
                ui.label("Sends:");
                ui.label(RichText::new(bytes_preview(&cmd.send_bytes())).monospace());
                ui.end_row();
            });
            let cmd_bytes = cmd.send_bytes();
            ui.horizontal(|ui| {
                if ui.button("Send to Active Tab").clicked() {
                    to_send = Some((cmd_bytes.clone(), false));
                }
                if ui.button("Send to All Connected Tabs").clicked() {
                    to_send = Some((cmd_bytes.clone(), true));
                }
                if ui.small_button("Move Up").clicked() {
                    edit_op = Some(-1);
                }
                if ui.small_button("Move Down").clicked() {
                    edit_op = Some(1);
                }
                if ui.small_button("Delete Command").clicked() {
                    edit_op = Some(2);
                }
                if ui.small_button("Done").clicked() {
                    self.editing = false;
                }
            });
        }

        if let (Some((gi, ci)), Some(op)) = (self.selected, edit_op) {
            match op {
                -1 if cfg.move_command(gi, ci, -1) => {
                    self.selected = Some((gi, ci - 1));
                    changed = true;
                }
                1 if cfg.move_command(gi, ci, 1) => {
                    self.selected = Some((gi, ci + 1));
                    changed = true;
                }
                2 => {
                    if let Some(g) = cfg.groups.get_mut(gi)
                        && ci < g.commands.len()
                    {
                        g.commands.remove(ci);
                        self.selected = None;
                        self.editing = false;
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        *groups = cfg.groups;
        if let Some((bytes, all)) = to_send {
            action = Some(if all {
                CommandManagerAction::SendAll(bytes)
            } else {
                CommandManagerAction::SendActive(bytes)
            });
        } else if changed {
            action = Some(CommandManagerAction::Changed);
        }
        action
    }
}
