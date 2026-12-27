//! SecureCRT-style Command Window with Broadcast ("Send to All Sessions") toggle.
//!
//! Broadcast-input pattern adapted from Cuty-SSH (`c554962`, MIT).

use crate::layout::trailing_control_row;
use eframe::egui::{self, Color32, Key, RichText, Ui};

#[derive(Default)]
pub struct CommandWindowState {
    pub input: String,
    pub broadcast: bool,
    pub send_cr: bool,
}

impl CommandWindowState {
    pub fn new() -> Self {
        Self {
            input: String::new(),
            broadcast: false,
            send_cr: true,
        }
    }

    /// Renders the Command Window and returns `Some((bytes, broadcast))` when submitted.
    pub fn show(&mut self, ui: &mut Ui) -> Option<(Vec<u8>, bool)> {
        let mut submitted = None;

        ui.horizontal(|ui| {
            ui.label(RichText::new("Command Window").strong());
            ui.separator();
            let toggle_text = if self.broadcast {
                RichText::new("BROADCAST: ALL TABS")
                    .color(Color32::from_rgb(235, 110, 60))
                    .strong()
            } else {
                RichText::new("Send to Active Tab")
            };
            ui.checkbox(&mut self.broadcast, toggle_text);
            ui.checkbox(&mut self.send_cr, "Append CR");
        });

        let mut send_clicked = false;
        let edit = trailing_control_row(
            ui,
            |ui| {
                send_clicked = ui.button("Send").clicked();
            },
            |ui, width| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.input)
                        .hint_text("Type a command and press Enter...")
                        .desired_width(width),
                )
            },
        );
        let enter_pressed = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        if (enter_pressed || send_clicked) && !self.input.is_empty() {
            let mut bytes = self.input.as_bytes().to_vec();
            if self.send_cr {
                bytes.push(b'\r');
            }
            submitted = Some((bytes, self.broadcast));
            self.input.clear();
            edit.request_focus();
        }

        submitted
    }
}
