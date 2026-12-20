//! SecureCRT-style Button Bar: clickable quick commands organized into named groups.

use eframe::egui::{self, Ui};
use vaultcrt_core::config::ButtonBarConfig;

/// Command emitted when the user clicks a button on the Button Bar.
#[derive(Clone, Debug)]
pub struct ButtonCommand {
    pub bytes: Vec<u8>,
}

pub fn show_button_bar(ui: &mut Ui, config: &mut ButtonBarConfig) -> Option<ButtonCommand> {
    let mut triggered = None;
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("button_bar_group")
            .selected_text(&config.active_group)
            .width(100.0)
            .show_ui(ui, |ui| {
                for name in config.groups.keys() {
                    ui.selectable_value(&mut config.active_group, name.clone(), name);
                }
            });

        ui.separator();

        if let Some(buttons) = config.groups.get(&config.active_group) {
            for btn in buttons {
                let mut resp = ui.button(&btn.label);
                if !btn.tooltip.is_empty() {
                    resp = resp.on_hover_text(&btn.tooltip);
                }
                if resp.clicked() {
                    let mut bytes = btn.command.as_bytes().to_vec();
                    if btn.send_cr {
                        bytes.push(b'\r');
                    }
                    triggered = Some(ButtonCommand { bytes });
                }
            }
        }
    });
    triggered
}
