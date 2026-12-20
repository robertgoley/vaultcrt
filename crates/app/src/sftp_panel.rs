//! Dockable SFTP file-transfer panel backed by vaultcrt-net's russh-sftp 4.0 engine.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText, Ui};
use russh_sftp::client::SftpSession;
use uuid::Uuid;
use vaultcrt_net::sftp::entry::{
    FileEntry, SortKey, format_time, human_size, mode_string, remote_join, remote_parent,
    sort_entries,
};

/// Actions emitted by the SFTP panel UI to be executed asynchronously on the tokio runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpAction {
    Navigate(String),
    Refresh,
    Upload {
        local_path: PathBuf,
        remote_path: String,
    },
    Download {
        remote_path: String,
        local_path: PathBuf,
    },
    Mkdir(String),
    Rename {
        from: String,
        to: String,
    },
    Delete(String),
    Close,
}

pub struct SftpPanelState {
    pub tab_id: Option<Uuid>,
    pub tab_title: String,
    pub session: Option<Arc<SftpSession>>,
    pub current_path: String,
    pub path_input: String,
    pub entries: Vec<FileEntry>,
    pub selected: Option<String>,
    pub sort_key: SortKey,
    pub sort_desc: bool,
    pub show_hidden: bool,
    pub busy: bool,
    pub status: String,
    pub error: Option<String>,
    pub upload_local_input: String,
    pub download_local_input: String,
    pub mkdir_input: String,
    pub rename_input: String,
    pub confirm_delete: Option<String>,
}

impl Default for SftpPanelState {
    fn default() -> Self {
        let default_download = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .to_string_lossy()
            .to_string();
        Self {
            tab_id: None,
            tab_title: String::new(),
            session: None,
            current_path: "/".into(),
            path_input: "/".into(),
            entries: Vec::new(),
            selected: None,
            sort_key: SortKey::Name,
            sort_desc: false,
            show_hidden: false,
            busy: false,
            status: "Select an active SSH2 tab and choose Session -> Open SFTP Panel.".into(),
            error: None,
            upload_local_input: String::new(),
            download_local_input: default_download,
            mkdir_input: String::new(),
            rename_input: String::new(),
            confirm_delete: None,
        }
    }
}

impl SftpPanelState {
    pub fn begin_connect(&mut self, tab_id: Uuid, tab_title: &str) {
        self.tab_id = Some(tab_id);
        self.tab_title = tab_title.to_string();
        self.session = None;
        self.entries.clear();
        self.selected = None;
        self.confirm_delete = None;
        self.busy = true;
        self.error = None;
        self.status = format!("Opening SFTP subsystem for {tab_title}...");
    }

    pub fn set_listing(&mut self, path: String, mut entries: Vec<FileEntry>) {
        sort_entries(&mut entries, self.sort_key, self.sort_desc);
        self.current_path = path.clone();
        self.path_input = path;
        self.entries = entries;
        self.selected = None;
        self.confirm_delete = None;
        self.busy = false;
        self.error = None;
        self.status = format!("{} items", self.entries.len());
    }

    pub fn set_error(&mut self, message: String) {
        self.busy = false;
        self.error = Some(message);
    }

    pub fn set_status(&mut self, message: String) {
        self.busy = false;
        self.error = None;
        self.status = message;
    }

    pub fn toggle_sort(&mut self, key: SortKey) {
        if self.sort_key == key {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_key = key;
            self.sort_desc = false;
        }
        sort_entries(&mut self.entries, self.sort_key, self.sort_desc);
    }

    pub fn disconnect_if_tab(&mut self, tab_id: Uuid) {
        if self.tab_id == Some(tab_id) {
            self.tab_id = None;
            self.session = None;
            self.entries.clear();
            self.selected = None;
            self.confirm_delete = None;
            self.busy = false;
            self.status = "SSH session closed.".into();
        }
    }

    pub fn selected_entry(&self) -> Option<&FileEntry> {
        let name = self.selected.as_deref()?;
        self.entries.iter().find(|e| e.name == name)
    }

    /// Renders the dockable SFTP panel and returns any requested async action.
    pub fn show(&mut self, ui: &mut Ui) -> Option<SftpAction> {
        let mut action = None;
        let connected = self.session.is_some();

        ui.horizontal(|ui| {
            ui.heading(if self.tab_title.is_empty() {
                "SFTP Browser".to_string()
            } else {
                format!("SFTP: {}", self.tab_title)
            });
            if self.busy {
                ui.spinner();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Close").clicked() {
                    action = Some(SftpAction::Close);
                }
                ui.checkbox(&mut self.show_hidden, "Hidden");
            });
        });
        ui.separator();

        // Path & navigation bar
        ui.horizontal(|ui| {
            if ui
                .add_enabled(connected && !self.busy, egui::Button::new("Up"))
                .clicked()
            {
                let parent = remote_parent(&self.current_path);
                action = Some(SftpAction::Navigate(parent));
            }
            if ui
                .add_enabled(connected && !self.busy, egui::Button::new("Refresh"))
                .clicked()
            {
                action = Some(SftpAction::Refresh);
            }
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.path_input)
                    .desired_width((ui.available_width() - 50.0).max(120.0)),
            );
            let go = ui
                .add_enabled(connected && !self.busy, egui::Button::new("Go"))
                .clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if go && connected && !self.busy {
                let target = self.path_input.trim().to_string();
                if !target.is_empty() {
                    action = Some(SftpAction::Navigate(target));
                }
            }
        });

        // File transfer & management bar
        ui.horizontal(|ui| {
            ui.label("Upload:");
            ui.add(
                egui::TextEdit::singleline(&mut self.upload_local_input)
                    .hint_text("/local/path/to/file")
                    .desired_width(180.0),
            );
            if ui
                .add_enabled(
                    connected && !self.busy && !self.upload_local_input.trim().is_empty(),
                    egui::Button::new("Upload"),
                )
                .clicked()
            {
                let local = PathBuf::from(self.upload_local_input.trim());
                if let Some(fname) = local.file_name().map(|n| n.to_string_lossy().to_string()) {
                    let remote = remote_join(&self.current_path, &fname);
                    action = Some(SftpAction::Upload {
                        local_path: local,
                        remote_path: remote,
                    });
                }
            }

            ui.separator();
            ui.label("Download dir:");
            ui.add(
                egui::TextEdit::singleline(&mut self.download_local_input)
                    .hint_text("/local/download/dir")
                    .desired_width(160.0),
            );
            let selected_file = self
                .selected_entry()
                .filter(|e| !e.is_dir)
                .map(|e| e.name.clone());
            if ui
                .add_enabled(
                    connected && !self.busy && selected_file.is_some(),
                    egui::Button::new("Download"),
                )
                .clicked()
                && let Some(fname) = selected_file
            {
                let remote = remote_join(&self.current_path, &fname);
                let local = PathBuf::from(self.download_local_input.trim()).join(&fname);
                action = Some(SftpAction::Download {
                    remote_path: remote,
                    local_path: local,
                });
            }
        });

        ui.horizontal(|ui| {
            ui.label("New folder:");
            ui.add(
                egui::TextEdit::singleline(&mut self.mkdir_input)
                    .hint_text("folder_name")
                    .desired_width(130.0),
            );
            if ui
                .add_enabled(
                    connected && !self.busy && !self.mkdir_input.trim().is_empty(),
                    egui::Button::new("Mkdir"),
                )
                .clicked()
            {
                let target = remote_join(&self.current_path, self.mkdir_input.trim());
                self.mkdir_input.clear();
                action = Some(SftpAction::Mkdir(target));
            }

            ui.separator();
            ui.label("Rename to:");
            ui.add(
                egui::TextEdit::singleline(&mut self.rename_input)
                    .hint_text("new_name")
                    .desired_width(130.0),
            );
            if ui
                .add_enabled(
                    connected
                        && !self.busy
                        && self.selected.is_some()
                        && !self.rename_input.trim().is_empty(),
                    egui::Button::new("Rename"),
                )
                .clicked()
                && let Some(old_name) = self.selected.clone()
            {
                let from = remote_join(&self.current_path, &old_name);
                let to = remote_join(&self.current_path, self.rename_input.trim());
                self.rename_input.clear();
                action = Some(SftpAction::Rename { from, to });
            }

            ui.separator();
            if let Some(ref target) = self.confirm_delete.clone() {
                ui.colored_label(Color32::from_rgb(230, 110, 80), format!("Delete {target}?"));
                if ui.small_button("Confirm").clicked() {
                    let full = remote_join(&self.current_path, target);
                    self.confirm_delete = None;
                    action = Some(SftpAction::Delete(full));
                }
                if ui.small_button("Cancel").clicked() {
                    self.confirm_delete = None;
                }
            } else if ui
                .add_enabled(
                    connected && !self.busy && self.selected.is_some(),
                    egui::Button::new("Delete"),
                )
                .clicked()
            {
                self.confirm_delete = self.selected.clone();
            }
        });

        if let Some(ref err) = self.error {
            ui.colored_label(Color32::from_rgb(220, 90, 90), format!("Error: {err}"));
        } else if !self.status.is_empty() {
            ui.label(RichText::new(&self.status).small().weak());
        }
        ui.separator();

        // Directory table
        let mut sort_click = None;
        let mut nav_dir = None;
        let mut select_name = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("sftp_entries_grid")
                .num_columns(4)
                .spacing([14.0, 4.0])
                .striped(true)
                .show(ui, |ui| {
                    if ui
                        .button(self.header_label("Name", SortKey::Name))
                        .clicked()
                    {
                        sort_click = Some(SortKey::Name);
                    }
                    if ui
                        .button(self.header_label("Size", SortKey::Size))
                        .clicked()
                    {
                        sort_click = Some(SortKey::Size);
                    }
                    ui.label(RichText::new("Permissions").strong());
                    if ui
                        .button(self.header_label("Modified", SortKey::Modified))
                        .clicked()
                    {
                        sort_click = Some(SortKey::Modified);
                    }
                    ui.end_row();

                    for entry in &self.entries {
                        if !self.show_hidden && entry.is_hidden() {
                            continue;
                        }
                        let is_selected = self.selected.as_deref() == Some(entry.name.as_str());
                        let display = if entry.is_dir {
                            format!("{}/", entry.name)
                        } else {
                            entry.name.clone()
                        };
                        let resp = ui.selectable_label(is_selected, display);
                        if resp.clicked() {
                            select_name = Some(entry.name.clone());
                        }
                        if resp.double_clicked() && entry.is_dir && connected && !self.busy {
                            nav_dir = Some(remote_join(&self.current_path, &entry.name));
                        }
                        ui.label(if entry.is_dir {
                            "-".to_string()
                        } else {
                            human_size(entry.size)
                        });
                        ui.monospace(
                            entry
                                .mode
                                .map(mode_string)
                                .unwrap_or_else(|| "---------".into()),
                        );
                        ui.label(entry.modified.map(format_time).unwrap_or_default());
                        ui.end_row();
                    }
                });
        });

        if let Some(k) = sort_click {
            self.toggle_sort(k);
        }
        if let Some(name) = select_name {
            self.rename_input = name.clone();
            self.selected = Some(name);
            self.confirm_delete = None;
        }
        if let Some(dir) = nav_dir {
            action = Some(SftpAction::Navigate(dir));
        }
        action
    }

    fn header_label(&self, title: &str, key: SortKey) -> String {
        if self.sort_key == key {
            if self.sort_desc {
                format!("{title} v")
            } else {
                format!("{title} ^")
            }
        } else {
            title.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<FileEntry> {
        vec![
            FileEntry {
                name: "b.txt".into(),
                is_dir: false,
                is_symlink: false,
                size: 200,
                modified: Some(100),
                mode: Some(0o644),
                link_target: None,
            },
            FileEntry {
                name: "docs".into(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                modified: Some(50),
                mode: Some(0o755),
                link_target: None,
            },
            FileEntry {
                name: "a.txt".into(),
                is_dir: false,
                is_symlink: false,
                size: 500,
                modified: Some(300),
                mode: Some(0o600),
                link_target: None,
            },
        ]
    }

    #[test]
    fn sftp_panel_listing_sorting_and_tab_disconnect() {
        let mut state = SftpPanelState::default();
        let tid = Uuid::new_v4();
        state.begin_connect(tid, "prod-01");
        assert!(state.busy);

        state.set_listing("/home/ops".into(), sample_entries());
        assert!(!state.busy);
        assert_eq!(state.current_path, "/home/ops");
        assert_eq!(state.entries[0].name, "docs");
        assert_eq!(state.entries[1].name, "a.txt");
        assert_eq!(state.entries[2].name, "b.txt");

        // Sort by size ascending, then descending.
        state.toggle_sort(SortKey::Size);
        assert_eq!(state.entries[1].name, "b.txt");
        state.toggle_sort(SortKey::Size);
        assert_eq!(state.entries[1].name, "a.txt");

        // Disconnecting another tab leaves state intact; disconnecting our tab clears it.
        state.disconnect_if_tab(Uuid::new_v4());
        assert_eq!(state.entries.len(), 3);
        state.disconnect_if_tab(tid);
        assert!(state.entries.is_empty());
        assert!(state.tab_id.is_none());
    }
}
