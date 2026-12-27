//! Host Key Manager dialog: view and remove entries in VaultCRT's own known_hosts,
//! add `@cert-authority` entries, and view `~/.ssh/known_hosts` read-only.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use vaultcrt_net::ssh::known_hosts::{self, KnownHostEntry};

#[derive(Default)]
pub struct HostKeyManagerState {
    pub open: bool,
    own_path: PathBuf,
    user_path: PathBuf,
    own: Vec<KnownHostEntry>,
    user: Vec<KnownHostEntry>,
    error: Option<String>,
    notice: Option<String>,
    /// Entry awaiting removal confirmation.
    confirm_remove: Option<KnownHostEntry>,
    ca_patterns: String,
    ca_key: String,
}

impl HostKeyManagerState {
    pub fn open_manager(&mut self, own: PathBuf, user: PathBuf) {
        self.own_path = own;
        self.user_path = user;
        self.open = true;
        self.error = None;
        self.notice = None;
        self.confirm_remove = None;
        self.reload();
    }

    fn reload(&mut self) {
        match known_hosts::list_entries(&self.own_path) {
            Ok(v) => self.own = v,
            Err(e) => {
                self.own.clear();
                self.error = Some(format!("Could not read {}: {e}", self.own_path.display()));
            }
        }
        self.user = known_hosts::list_entries(&self.user_path).unwrap_or_default();
    }
}

fn entries_table(
    ui: &mut egui::Ui,
    id: &str,
    entries: &[KnownHostEntry],
    removable: bool,
) -> Option<KnownHostEntry> {
    let mut remove = None;
    if entries.is_empty() {
        ui.label(RichText::new("(no entries)").weak());
        return None;
    }
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(180.0)
        .show(ui, |ui| {
            egui::Grid::new(id)
                .striped(true)
                .num_columns(if removable { 5 } else { 4 })
                .show(ui, |ui| {
                    ui.strong("Marker");
                    ui.strong("Host patterns");
                    ui.strong("Key type");
                    ui.strong("SHA-256 fingerprint");
                    if removable {
                        ui.strong("");
                    }
                    ui.end_row();
                    for e in entries {
                        let marker = if e.marker.is_empty() {
                            "-"
                        } else {
                            e.marker.as_str()
                        };
                        let text = RichText::new(marker);
                        ui.label(if e.marker == "@revoked" {
                            text.color(Color32::from_rgb(220, 90, 90))
                        } else {
                            text
                        });
                        ui.label(RichText::new(&e.hosts).monospace());
                        ui.label(&e.algorithm);
                        ui.label(RichText::new(&e.fingerprint).monospace());
                        if removable && ui.button("Remove").clicked() {
                            remove = Some(e.clone());
                        }
                        ui.end_row();
                    }
                });
        });
    remove
}

/// Draws the manager window.
pub fn show_host_key_manager(ctx: &egui::Context, state: &mut HostKeyManagerState) {
    if !state.open {
        return;
    }
    let mut open = state.open;
    egui::Window::new("Host Key Manager")
        .open(&mut open)
        .default_width(720.0)
        .show(ctx, |ui| {
            ui.label(format!(
                "VaultCRT known_hosts: {}",
                state.own_path.display()
            ));
            if let Some(e) = entries_table(ui, "hkm_own", &state.own, true) {
                state.confirm_remove = Some(e);
            }
            ui.separator();
            ui.label(RichText::new("Add @cert-authority").strong());
            ui.horizontal(|ui| {
                ui.label("Host pattern:");
                ui.add(
                    egui::TextEdit::singleline(&mut state.ca_patterns)
                        .hint_text("*.example.com,[host]:2222")
                        .desired_width(240.0),
                );
            });
            ui.label("CA public key:");
            ui.add(
                egui::TextEdit::multiline(&mut state.ca_key)
                    .hint_text("ssh-ed25519 AAAA... comment")
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
            if ui.button("Add CA").clicked() {
                state.error = None;
                state.notice = None;
                match known_hosts::validate_host_patterns(&state.ca_patterns)
                    .and_then(|()| known_hosts::parse_ca_public_key(&state.ca_key).map(|_| ()))
                {
                    Err(e) => state.error = Some(e),
                    Ok(()) => match known_hosts::add_cert_authority(
                        &state.own_path,
                        &state.ca_patterns,
                        &state.ca_key,
                    ) {
                        Ok(()) => {
                            state.notice = Some("Added @cert-authority entry".into());
                            state.ca_patterns.clear();
                            state.ca_key.clear();
                            state.reload();
                        }
                        Err(e) => state.error = Some(format!("Could not add entry: {e}")),
                    },
                }
            }
            ui.separator();
            ui.label(format!(
                "~/.ssh/known_hosts (read-only): {}",
                state.user_path.display()
            ));
            let _ = entries_table(ui, "hkm_user", &state.user, false);
            if let Some(n) = &state.notice {
                ui.colored_label(Color32::from_rgb(90, 180, 90), n);
            }
            if let Some(e) = &state.error {
                ui.colored_label(Color32::from_rgb(220, 90, 90), e);
            }
        });
    state.open = open;

    if let Some(entry) = state.confirm_remove.clone() {
        let mut close = false;
        egui::Modal::new(egui::Id::NULL.with("hkm_confirm_remove")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading("Remove known_hosts entry?");
            ui.label(format!(
                "{} {} {}",
                entry.marker, entry.hosts, entry.algorithm
            ));
            ui.label(RichText::new(&entry.fingerprint).monospace());
            ui.label("Hosts trusted only by this entry will prompt again on the next connection.");
            ui.horizontal(|ui| {
                if ui.button("Remove").clicked() {
                    match known_hosts::remove_entry(&state.own_path, entry.line_index, &entry.raw) {
                        Ok(true) => state.notice = Some("Removed entry".into()),
                        Ok(false) => {
                            state.error =
                                Some("The known_hosts file changed; nothing was removed".into())
                        }
                        Err(e) => state.error = Some(format!("Could not remove entry: {e}")),
                    }
                    state.reload();
                    close = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close {
            state.confirm_remove = None;
        }
    }
}
