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
    ConnectTab(Uuid),
    Home,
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

/// Expands a leading `~` or `~/` (or `~\`) to the user's home directory.
pub fn expand_local_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

pub struct SftpPanelState {
    pub tab_id: Option<Uuid>,
    pub tab_title: String,
    pub selected_connect_tab: Option<Uuid>,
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
    pub last_action: Option<String>,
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
            selected_connect_tab: None,
            session: None,
            current_path: "/".into(),
            path_input: "/".into(),
            entries: Vec::new(),
            selected: None,
            sort_key: SortKey::Name,
            sort_desc: false,
            show_hidden: false,
            busy: false,
            status: "Connect an SSH2 session, then choose it above to browse files.".into(),
            last_action: None,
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
        self.selected_connect_tab = Some(tab_id);
        self.tab_title = tab_title.to_string();
        self.session = None;
        self.entries.clear();
        self.selected = None;
        self.confirm_delete = None;
        self.busy = true;
        self.error = None;
        self.last_action = None;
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

    pub fn set_session_with_error(
        &mut self,
        session: Arc<SftpSession>,
        path: String,
        message: String,
    ) {
        self.session = Some(session);
        self.current_path = path.clone();
        self.path_input = path;
        self.entries.clear();
        self.selected = None;
        self.confirm_delete = None;
        self.busy = false;
        self.error = Some(message);
    }

    pub fn set_error(&mut self, message: String) {
        self.busy = false;
        self.last_action = None;
        self.error = Some(message);
    }

    pub fn set_action_status(&mut self, message: String) {
        self.busy = false;
        self.error = None;
        self.last_action = Some(message);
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
        if self.selected_connect_tab == Some(tab_id) {
            self.selected_connect_tab = None;
        }
        if self.tab_id == Some(tab_id) {
            self.tab_id = None;
            self.tab_title.clear();
            self.session = None;
            self.entries.clear();
            self.selected = None;
            self.confirm_delete = None;
            self.busy = false;
            self.last_action = None;
            self.status = "SSH session closed.".into();
        }
    }

    pub fn selected_entry(&self) -> Option<&FileEntry> {
        let name = self.selected.as_deref()?;
        self.entries.iter().find(|e| e.name == name)
    }

    /// Renders the dockable SFTP panel and returns any requested async action.
    ///
    /// `ssh_tabs` lists currently connected SSH2 tabs as `(tab_id, title)` so the user can
    /// connect or switch the SFTP browser directly inside the panel.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        ssh_tabs: &[(Uuid, String)],
        active_tab: Option<Uuid>,
    ) -> Option<SftpAction> {
        let mut action = None;
        let connected = self.session.is_some();

        // Keep selected_connect_tab pointing at a valid SSH2 tab.
        if self
            .selected_connect_tab
            .is_none_or(|id| !ssh_tabs.iter().any(|(tid, _)| *tid == id))
        {
            self.selected_connect_tab = active_tab
                .filter(|aid| ssh_tabs.iter().any(|(tid, _)| tid == aid))
                .or_else(|| ssh_tabs.first().map(|(tid, _)| *tid));
        }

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

        // Session selector & Connect / Reconnect bar
        ui.horizontal(|ui| {
            ui.label("SSH Tab:");
            if ssh_tabs.is_empty() {
                ui.label(RichText::new("No connected SSH2 tabs").weak().italics());
            } else {
                let current_label = self
                    .selected_connect_tab
                    .and_then(|id| ssh_tabs.iter().find(|(tid, _)| *tid == id))
                    .map(|(_, t)| t.as_str())
                    .unwrap_or("(select tab)");
                egui::ComboBox::from_id_salt("sftp_ssh_tab_picker")
                    .selected_text(current_label)
                    .width((ui.available_width() - 95.0).max(120.0))
                    .show_ui(ui, |ui| {
                        for (tid, title) in ssh_tabs {
                            ui.selectable_value(&mut self.selected_connect_tab, Some(*tid), title);
                        }
                    });
                let target_tab = self.selected_connect_tab;
                let btn_label = if connected && self.tab_id == target_tab {
                    "Reconnect"
                } else {
                    "Connect"
                };
                if ui
                    .add_enabled(
                        !self.busy && target_tab.is_some(),
                        egui::Button::new(btn_label),
                    )
                    .clicked()
                    && let Some(tid) = target_tab
                {
                    action = Some(SftpAction::ConnectTab(tid));
                }
            }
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
                .add_enabled(connected && !self.busy, egui::Button::new("Home"))
                .clicked()
            {
                action = Some(SftpAction::Home);
            }
            if ui
                .add_enabled(connected && !self.busy, egui::Button::new("Refresh"))
                .clicked()
            {
                action = Some(SftpAction::Refresh);
            }
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.path_input)
                    .desired_width((ui.available_width() - 42.0).max(100.0)),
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

        // Upload row (fits comfortably at default 460px panel width)
        ui.horizontal(|ui| {
            ui.label("Upload file:");
            let w = (ui.available_width() - 68.0).max(100.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.upload_local_input)
                    .hint_text("/local/path/to/file")
                    .desired_width(w),
            );
            if ui
                .add_enabled(
                    connected && !self.busy && !self.upload_local_input.trim().is_empty(),
                    egui::Button::new("Upload"),
                )
                .clicked()
            {
                let local = expand_local_path(&self.upload_local_input);
                if let Some(fname) = local.file_name().map(|n| n.to_string_lossy().to_string()) {
                    let remote = remote_join(&self.current_path, &fname);
                    action = Some(SftpAction::Upload {
                        local_path: local,
                        remote_path: remote,
                    });
                }
            }
        });

        // Download row
        ui.horizontal(|ui| {
            ui.label("Download to:");
            let w = (ui.available_width() - 80.0).max(100.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.download_local_input)
                    .hint_text("/local/download/dir")
                    .desired_width(w),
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
                let local = expand_local_path(&self.download_local_input).join(&fname);
                action = Some(SftpAction::Download {
                    remote_path: remote,
                    local_path: local,
                });
            }
        });

        // Mkdir / Rename / Delete row
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.mkdir_input)
                    .hint_text("new folder")
                    .desired_width(105.0),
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
            ui.add(
                egui::TextEdit::singleline(&mut self.rename_input)
                    .hint_text("rename selected")
                    .desired_width(115.0),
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
        } else {
            ui.horizontal(|ui| {
                if let Some(ref msg) = self.last_action {
                    ui.colored_label(Color32::from_rgb(110, 200, 130), msg);
                    ui.label(RichText::new("|").weak());
                }
                if !self.status.is_empty() {
                    ui.label(RichText::new(&self.status).small().weak());
                }
            });
        }
        ui.separator();

        // Directory table
        let mut sort_click = None;
        let mut nav_dir = None;
        let mut select_name = None;
        let mut ctx_action: Option<SftpAction> = None;
        let mut ctx_delete: Option<String> = None;
        let can_go_up = connected && self.current_path != "/";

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

                    if can_go_up {
                        let up_resp = ui.selectable_label(false, "../");
                        if up_resp.double_clicked() && !self.busy {
                            nav_dir = Some(remote_parent(&self.current_path));
                        }
                        ui.label("-");
                        ui.monospace("d--------");
                        ui.label("");
                        ui.end_row();
                    }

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
                        let entry_name = entry.name.clone();
                        let entry_is_dir = entry.is_dir;
                        let current_path = self.current_path.clone();
                        let download_dir = self.download_local_input.clone();
                        resp.context_menu(|ui| {
                            if entry_is_dir {
                                if ui.button("Open Folder").clicked() {
                                    nav_dir = Some(remote_join(&current_path, &entry_name));
                                    ui.close();
                                }
                            } else if ui.button("Download").clicked() {
                                let remote = remote_join(&current_path, &entry_name);
                                let local = expand_local_path(&download_dir).join(&entry_name);
                                ctx_action = Some(SftpAction::Download {
                                    remote_path: remote,
                                    local_path: local,
                                });
                                ui.close();
                            }
                            if ui.button("Select for Rename").clicked() {
                                select_name = Some(entry_name.clone());
                                ui.close();
                            }
                            if ui.button("Delete...").clicked() {
                                select_name = Some(entry_name.clone());
                                ctx_delete = Some(entry_name.clone());
                                ui.close();
                            }
                        });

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
        if let Some(target) = ctx_delete {
            self.confirm_delete = Some(target);
        }
        if let Some(dir) = nav_dir {
            action = Some(SftpAction::Navigate(dir));
        } else if let Some(act) = ctx_action {
            action = Some(act);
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
                size: 100,
                modified: Some(200),
                mode: Some(0o644),
                link_target: None,
            },
            FileEntry {
                name: "alpha".into(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                modified: Some(100),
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
    fn listing_sorts_dirs_first_and_toggles_sort_direction() {
        let mut st = SftpPanelState::default();
        st.set_listing("/home/user".into(), sample_entries());
        assert_eq!(st.entries[0].name, "alpha");
        assert_eq!(st.entries[1].name, "a.txt");
        assert_eq!(st.entries[2].name, "b.txt");

        st.toggle_sort(SortKey::Size);
        assert_eq!(st.entries[0].name, "alpha");
        assert_eq!(st.entries[1].name, "b.txt");
        assert_eq!(st.entries[2].name, "a.txt");

        st.toggle_sort(SortKey::Size);
        assert_eq!(st.entries[0].name, "alpha");
        assert_eq!(st.entries[1].name, "a.txt");
        assert_eq!(st.entries[2].name, "b.txt");
    }

    #[test]
    fn action_status_persists_across_refresh_listing() {
        let mut st = SftpPanelState::default();
        st.set_action_status("Uploaded hello.txt (12 B)".into());
        st.set_listing("/home/user".into(), sample_entries());
        assert_eq!(st.last_action.as_deref(), Some("Uploaded hello.txt (12 B)"));
        assert_eq!(st.status, "3 items");
    }

    #[test]
    fn disconnect_clears_state_only_for_matching_tab() {
        let mut st = SftpPanelState::default();
        let tab_a = Uuid::new_v4();
        let tab_b = Uuid::new_v4();
        st.begin_connect(tab_a, "prod");
        st.set_listing("/var".into(), sample_entries());
        st.disconnect_if_tab(tab_b);
        assert_eq!(st.entries.len(), 3);
        st.disconnect_if_tab(tab_a);
        assert!(st.entries.is_empty());
        assert!(st.tab_id.is_none());
    }

    #[test]
    fn expand_local_path_handles_tilde() {
        let p = expand_local_path("~/downloads/test.txt");
        if let Some(home) = dirs::home_dir() {
            assert_eq!(p, home.join("downloads/test.txt"));
        }
        assert_eq!(
            expand_local_path("/tmp/foo.txt"),
            PathBuf::from("/tmp/foo.txt")
        );
    }
}
