//! SecureCRT-style Button Bar: clickable quick commands organized into named groups.

use eframe::egui::{self, Color32, Ui};
use vaultcrt_core::buttons::{ButtonAction, ButtonBarConfig};
use vaultcrt_core::color::parse_html_color;

/// Action emitted by the Button Bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ButtonBarEvent {
    /// Send bytes to the active tab (or all tabs when Broadcast is active).
    Send(Vec<u8>),
    /// Connect the saved session with this name.
    LaunchSession(String),
    /// Toggle Broadcast to All Tabs.
    ToggleBroadcast,
    /// Open the Button Bar editor (optionally focused on one button).
    OpenEditor {
        group: String,
        button: Option<usize>,
    },
    /// The configuration changed (group switched, button deleted/duplicated) and must be saved.
    Changed,
}

fn contrast_text(rgb: [u8; 3]) -> Color32 {
    let lum = 0.299 * rgb[0] as f32 + 0.587 * rgb[1] as f32 + 0.114 * rgb[2] as f32;
    if lum > 150.0 {
        Color32::BLACK
    } else {
        Color32::WHITE
    }
}

pub fn show_button_bar(ui: &mut Ui, config: &mut ButtonBarConfig) -> Option<ButtonBarEvent> {
    let mut event = None;
    let groups = config.ordered_groups();
    let active = config.effective_active_group().unwrap_or_default();
    if config.active_group != active && !active.is_empty() {
        config.active_group = active.clone();
    }
    let mut pending_delete: Option<usize> = None;
    let mut pending_duplicate: Option<usize> = None;

    let bar = ui.horizontal_wrapped(|ui| {
        let mut selected = active.clone();
        egui::ComboBox::from_id_salt("button_bar_group")
            .selected_text(&active)
            .width(100.0)
            .show_ui(ui, |ui| {
                for name in &groups {
                    ui.selectable_value(&mut selected, name.clone(), name);
                }
            });
        if selected != active {
            config.active_group = selected;
            event = Some(ButtonBarEvent::Changed);
        }

        ui.separator();

        let buttons = config.groups.get(&active).cloned().unwrap_or_default();
        for (index, btn) in buttons.iter().enumerate() {
            let label_text = if btn.label.is_empty() {
                "(unnamed)"
            } else {
                btn.label.as_str()
            };
            let mut button = egui::Button::new(label_text);
            if let Ok(rgb) = parse_html_color(btn.color.trim())
                && !btn.color.trim().is_empty()
            {
                button =
                    egui::Button::new(egui::RichText::new(label_text).color(contrast_text(rgb)))
                        .fill(Color32::from_rgb(rgb[0], rgb[1], rgb[2]));
            }
            let mut resp = ui.add(button);
            let tip = if !btn.tooltip.is_empty() {
                btn.tooltip.clone()
            } else {
                match btn.action {
                    ButtonAction::SendString => btn.command.clone(),
                    ButtonAction::LaunchSession => format!("Connect session {}", btn.session),
                    ButtonAction::ToggleBroadcast => "Toggle Broadcast to All Tabs".to_string(),
                }
            };
            if !tip.is_empty() {
                resp = resp.on_hover_text(tip);
            }
            if resp.clicked() {
                event = Some(match btn.action {
                    ButtonAction::SendString => ButtonBarEvent::Send(btn.send_bytes()),
                    ButtonAction::LaunchSession => {
                        ButtonBarEvent::LaunchSession(btn.session.clone())
                    }
                    ButtonAction::ToggleBroadcast => ButtonBarEvent::ToggleBroadcast,
                });
            }
            resp.context_menu(|ui| {
                if ui.button("Edit Button...").clicked() {
                    event = Some(ButtonBarEvent::OpenEditor {
                        group: active.clone(),
                        button: Some(index),
                    });
                    ui.close();
                }
                if ui.button("Duplicate Button").clicked() {
                    pending_duplicate = Some(index);
                    ui.close();
                }
                if ui.button("Delete Button").clicked() {
                    pending_delete = Some(index);
                    ui.close();
                }
                ui.separator();
                if ui.button("Edit Button Bar...").clicked() {
                    event = Some(ButtonBarEvent::OpenEditor {
                        group: active.clone(),
                        button: None,
                    });
                    ui.close();
                }
            });
        }

        if ui
            .small_button("+")
            .on_hover_text("Add / edit Button Bar buttons and groups")
            .clicked()
        {
            event = Some(ButtonBarEvent::OpenEditor {
                group: active.clone(),
                button: None,
            });
        }
    });
    bar.response.context_menu(|ui| {
        if ui.button("Edit Button Bar...").clicked() {
            event = Some(ButtonBarEvent::OpenEditor {
                group: active.clone(),
                button: None,
            });
            ui.close();
        }
        if ui.button("New Button...").clicked() {
            event = Some(ButtonBarEvent::OpenEditor {
                group: active.clone(),
                button: Some(usize::MAX),
            });
            ui.close();
        }
    });

    if let Some(i) = pending_duplicate
        && config.duplicate_button(&active, i).is_some()
    {
        event = Some(ButtonBarEvent::Changed);
    }
    if let Some(i) = pending_delete
        && config.delete_button(&active, i)
    {
        event = Some(ButtonBarEvent::Changed);
    }
    event
}
