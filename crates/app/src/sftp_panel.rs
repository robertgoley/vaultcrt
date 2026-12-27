//! Dockable SFTP file-transfer panel backed by vaultcrt-net's russh-sftp 4.0 engine.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText, Ui};
use russh_sftp::client::SftpSession;
use uuid::Uuid;
use vaultcrt_net::sftp::entry::{
    FileEntry, SortKey, format_time, human_size, mode_string, remote_join, remote_parent,
    sort_entries,
};
use vaultcrt_net::sftp::transfer::{OverwriteDecision, TransferRoot};

/// Actions emitted by the SFTP panel UI to be executed asynchronously on the tokio runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpAction {
    ConnectTab(Uuid),
    Home,
    Navigate(String),
    Refresh,
    /// Upload or download a queue of files and folders (recursive).
    Transfer(Vec<vaultcrt_net::sftp::transfer::TransferRoot>),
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

/// Builds the local path for downloading the remote file `remote_name` into `base_dir`.
/// See [`vaultcrt_net::sftp::transfer::safe_local_download_path`].
pub fn safe_local_download_path(base_dir: &Path, remote_name: &str) -> Result<PathBuf, String> {
    vaultcrt_net::sftp::transfer::safe_local_download_path(base_dir, remote_name)
}

fn allotted_hint(ui: &egui::Ui) -> egui::Rect {
    ui.max_rect()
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
    /// All selected entries (multi-selection); `selected` is the last clicked one.
    pub selected_many: BTreeSet<String>,
    selection_anchor: Option<String>,
    /// Control for the running transfer queue, if any.
    pub transfer: Option<vaultcrt_net::sftp::transfer::SharedTransfer>,
    /// "Apply to all" checkbox in the overwrite prompt.
    pub overwrite_apply_all: bool,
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
            selected_many: BTreeSet::new(),
            selection_anchor: None,
            transfer: None,
            overwrite_apply_all: false,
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
        self.selected_many.clear();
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
        self.selected_many.clear();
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
        self.selected_many.clear();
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
            self.selected_many.clear();
            self.confirm_delete = None;
            self.busy = false;
            if let Some(t) = self.transfer.take() {
                t.cancel();
            }
            self.last_action = None;
            self.status = "SSH session closed.".into();
        }
    }

    pub fn selected_entry(&self) -> Option<&FileEntry> {
        let name = self.selected.as_deref()?;
        self.entries.iter().find(|e| e.name == name)
    }

    /// True while a transfer queue is running.
    pub fn transferring(&self) -> bool {
        self.transfer.is_some()
    }

    /// Download action for every selected entry (files and folders, recursively).
    fn download_selection_action(&mut self) -> Option<SftpAction> {
        let base = expand_local_path(&self.download_local_input);
        let mut roots = Vec::new();
        for name in &self.selected_many {
            if let Err(e) = safe_local_download_path(&base, name) {
                self.error = Some(e);
                return None;
            }
            roots.push(TransferRoot::Download {
                remote: remote_join(&self.current_path, name),
                local_dir: base.clone(),
            });
        }
        (!roots.is_empty()).then_some(SftpAction::Transfer(roots))
    }

    /// Applies a click on `name` with the current modifiers to the multi-selection.
    fn click_select(&mut self, name: &str, ctrl: bool, shift: bool, visible: &[String]) {
        if shift
            && let Some(anchor) = self.selection_anchor.clone()
            && let (Some(a), Some(b)) = (
                visible.iter().position(|n| *n == anchor),
                visible.iter().position(|n| n == name),
            )
        {
            let (lo, hi) = (a.min(b), a.max(b));
            if !ctrl {
                self.selected_many.clear();
            }
            self.selected_many.extend(visible[lo..=hi].iter().cloned());
        } else if ctrl {
            if !self.selected_many.remove(name) {
                self.selected_many.insert(name.to_string());
            }
            self.selection_anchor = Some(name.to_string());
        } else {
            self.selected_many.clear();
            self.selected_many.insert(name.to_string());
            self.selection_anchor = Some(name.to_string());
        }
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
        // Draw into a child `Ui` pinned to the space the panel allotted us, and reserve
        // exactly that space in the parent. A resizable `egui::Panel` stores the size its
        // contents ended up with, so any row that is a few pixels too wide would otherwise
        // widen the panel a little on every repaint (e.g. while scrolling) until it swallowed
        // the window. Overflowing content is clipped instead.
        let allotted = ui.available_rect_before_wrap();
        ui.allocate_rect(allotted, egui::Sense::hover());
        let mut content_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(allotted)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        content_ui.set_clip_rect(allotted.intersect(ui.clip_rect()));
        self.show_contents(&mut content_ui, ssh_tabs, active_tab)
    }

    fn show_contents(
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
                let target_tab = self.selected_connect_tab;
                // Trailing controls are laid out right-to-left so the row fits the panel width
                // exactly instead of relying on guessed pixel reservations.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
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
                    let combo_width = ui.available_width();
                    egui::ComboBox::from_id_salt("sftp_ssh_tab_picker")
                        .selected_text(current_label)
                        .width(combo_width)
                        .show_ui(ui, |ui| {
                            for (tid, title) in ssh_tabs {
                                ui.selectable_value(
                                    &mut self.selected_connect_tab,
                                    Some(*tid),
                                    title,
                                );
                            }
                        });
                });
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
            let (resp, go_clicked) = ui
                .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let go_clicked = ui
                        .add_enabled(connected && !self.busy, egui::Button::new("Go"))
                        .clicked();
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.path_input)
                            .desired_width(ui.available_width()),
                    );
                    (resp, go_clicked)
                })
                .inner;
            let go =
                go_clicked || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if go && connected && !self.busy {
                let target = self.path_input.trim().to_string();
                if !target.is_empty() {
                    action = Some(SftpAction::Navigate(target));
                }
            }
        });

        // Upload row (fits comfortably at default 460px panel width)
        ui.horizontal(|ui| {
            ui.label("Upload:");
            let upload_clicked = ui
                .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let clicked = ui
                        .add_enabled(
                            connected && !self.busy && !self.upload_local_input.trim().is_empty(),
                            egui::Button::new("Upload"),
                        )
                        .clicked();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.upload_local_input)
                            .hint_text("/local/path/to/file")
                            .desired_width(ui.available_width()),
                    );
                    clicked
                })
                .inner;
            if upload_clicked {
                let local = expand_local_path(&self.upload_local_input);
                action = Some(SftpAction::Transfer(vec![TransferRoot::Upload {
                    local,
                    remote_dir: self.current_path.clone(),
                }]));
            }
        });

        // Download row
        ui.horizontal(|ui| {
            ui.label("Download to:");
            let selected_file = (!self.selected_many.is_empty()).then_some(());
            let download_clicked = ui
                .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let clicked = ui
                        .add_enabled(
                            connected && !self.busy && selected_file.is_some(),
                            egui::Button::new("Download"),
                        )
                        .clicked();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.download_local_input)
                            .hint_text("/local/download/dir")
                            .desired_width(ui.available_width()),
                    );
                    clicked
                })
                .inner;
            if download_clicked {
                action = self.download_selection_action();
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
        if let Some(control) = self.transfer.clone() {
            let p = control.progress();
            let frac = if p.bytes_total > 0 {
                (p.bytes_done as f32 / p.bytes_total as f32).clamp(0.0, 1.0)
            } else if p.finished {
                1.0
            } else {
                0.0
            };
            ui.horizontal(|ui| {
                let text = format!(
                    "{} / {} ({} of {} files)",
                    human_size(p.bytes_done),
                    human_size(p.bytes_total),
                    p.files_done,
                    p.files_total
                );
                let cancel = ui
                    .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let cancel = ui.button("Cancel").clicked();
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .text(text)
                                .desired_width(ui.available_width()),
                        );
                        cancel
                    })
                    .inner;
                if cancel {
                    control.cancel();
                }
            });
            if !p.current.is_empty() {
                ui.label(RichText::new(&p.current).small().weak());
            }
            if let Some(prompt) = control.pending_prompt() {
                ui.group(|ui| {
                    let what = match prompt.direction {
                        vaultcrt_net::sftp::transfer::Direction::Upload => "remote",
                        vaultcrt_net::sftp::transfer::Direction::Download => "local",
                    };
                    ui.colored_label(
                        Color32::from_rgb(230, 180, 80),
                        format!("The {what} file already exists:"),
                    );
                    ui.label(RichText::new(&prompt.destination).monospace());
                    ui.checkbox(&mut self.overwrite_apply_all, "Apply to all");
                    ui.horizontal(|ui| {
                        let all = self.overwrite_apply_all;
                        if ui.button("Overwrite").clicked() {
                            control.answer(OverwriteDecision::Overwrite, all);
                            self.overwrite_apply_all = false;
                        }
                        if ui.button("Skip").clicked() {
                            control.answer(OverwriteDecision::Skip, all);
                            self.overwrite_apply_all = false;
                        }
                        if ui.button("Cancel").clicked() {
                            control.answer(OverwriteDecision::Cancel, false);
                        }
                    });
                });
            }
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }

        ui.separator();

        // Directory table
        let mut sort_click = None;
        let mut nav_dir = None;
        let mut select_name = None;
        let mut click_mods: Option<(bool, bool)> = None;
        let visible_names: Vec<String> = self
            .entries
            .iter()
            .filter(|e| self.show_hidden || !e.is_hidden())
            .map(|e| e.name.clone())
            .collect();
        let mut ctx_download = false;
        let mut ctx_delete: Option<String> = None;
        let can_go_up = connected && self.current_path != "/";

        // `both` lets long file names scroll horizontally inside the listing rather than
        // widening it past the panel.
        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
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
                            let is_selected = self.selected_many.contains(&entry.name);
                            let display = if entry.is_dir {
                                format!("{}/", entry.name)
                            } else {
                                entry.name.clone()
                            };
                            let resp = ui.selectable_label(is_selected, display);
                            if resp.clicked() {
                                select_name = Some(entry.name.clone());
                                let (ctrl, shift) = ui.input(|i| {
                                    (i.modifiers.command || i.modifiers.ctrl, i.modifiers.shift)
                                });
                                click_mods = Some((ctrl, shift));
                            }
                            if resp.double_clicked() && entry.is_dir && connected && !self.busy {
                                nav_dir = Some(remote_join(&self.current_path, &entry.name));
                            }
                            let entry_name = entry.name.clone();
                            let entry_is_dir = entry.is_dir;
                            let current_path = self.current_path.clone();
                            resp.context_menu(|ui| {
                                if entry_is_dir && ui.button("Open Folder").clicked() {
                                    nav_dir = Some(remote_join(&current_path, &entry_name));
                                    ui.close();
                                }
                                if ui.button("Download").clicked() {
                                    if !self.selected_many.contains(&entry_name) {
                                        self.selected_many.clear();
                                        self.selected_many.insert(entry_name.clone());
                                        self.selected = Some(entry_name.clone());
                                    }
                                    ctx_download = true;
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
            let (ctrl, shift) = click_mods.unwrap_or((false, false));
            self.click_select(&name, ctrl, shift, &visible_names);
            self.selected = if self.selected_many.contains(&name) {
                Some(name)
            } else {
                self.selected_many.iter().next().cloned()
            };
            self.confirm_delete = None;
        }
        if let Some(target) = ctx_delete {
            self.confirm_delete = Some(target);
        }
        if let Some(dir) = nav_dir {
            action = Some(SftpAction::Navigate(dir));
        }
        if ctx_download && action.is_none() {
            action = self.download_selection_action();
        }
        // Drag-and-drop: local files and folders dropped onto the panel are uploaded into
        // the current remote directory.
        let dropped: Vec<PathBuf> = ui.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        if !dropped.is_empty() {
            if connected && self.transfer.is_none() {
                let remote_dir = self.current_path.clone();
                action = Some(SftpAction::Transfer(
                    dropped
                        .into_iter()
                        .map(|local| TransferRoot::Upload {
                            local,
                            remote_dir: remote_dir.clone(),
                        })
                        .collect(),
                ));
            } else if self.transfer.is_some() {
                self.error = Some(
                    "Wait for the current transfer to finish before dropping more files".into(),
                );
            }
        } else if connected && ui.input(|i| !i.raw.hovered_files.is_empty()) {
            ui.painter().rect_stroke(
                allotted_hint(ui),
                4.0,
                egui::Stroke::new(2.0, Color32::from_rgb(110, 170, 240)),
                egui::StrokeKind::Inside,
            );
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

    /// Minimal in-memory SFTP server so the panel can be rendered in its connected state.
    async fn dummy_session() -> Arc<SftpSession> {
        struct H;
        impl russh_sftp::server::Handler for H {
            type Error = russh_sftp::protocol::StatusCode;
            fn unimplemented(&self) -> Self::Error {
                russh_sftp::protocol::StatusCode::OpUnsupported
            }
        }
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(russh_sftp::server::run(server, H));
        Arc::new(SftpSession::new(client).await.unwrap())
    }

    const SCREEN: egui::Vec2 = egui::Vec2::new(1400.0, 800.0);

    /// Headless harness rendering the SFTP panel in a right `egui::Panel`, exactly as `app.rs` does.
    struct PanelHarness {
        ctx: egui::Context,
        state: SftpPanelState,
        tabs: Vec<(Uuid, String)>,
        tab: Uuid,
        time: f64,
        panel_rect: egui::Rect,
    }

    impl PanelHarness {
        async fn connected() -> Self {
            let mut state = SftpPanelState::default();
            let tab = Uuid::new_v4();
            state.tab_id = Some(tab);
            state.tab_title = "prod".into();
            state.session = Some(dummy_session().await);
            let entries: Vec<FileEntry> = (0..80)
                .map(|i| FileEntry {
                    name: if i == 3 {
                        format!("a-very-long-file-name-that-is-wider-than-the-panel-{i:03}.txt")
                    } else {
                        format!("file-number-{i:03}.txt")
                    },
                    is_dir: i % 10 == 0,
                    is_symlink: false,
                    size: 1234,
                    modified: Some(1_700_000_000),
                    mode: Some(0o644),
                    link_target: None,
                })
                .collect();
            state.set_listing("/home/robert/some/longish/path".into(), entries);
            Self {
                ctx: egui::Context::default(),
                state,
                tabs: vec![(tab, "prod".to_string())],
                tab,
                time: 0.0,
                panel_rect: egui::Rect::NOTHING,
            }
        }

        fn frame(&mut self, events: Vec<egui::Event>) -> f32 {
            self.time += 0.05;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, SCREEN)),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let Self {
                ctx,
                state,
                tabs,
                tab,
                panel_rect,
                ..
            } = self;
            let mut out = ctx.run_ui(input, |ui| {
                let r = egui::Panel::right("sftp_panel")
                    .default_size(460.0)
                    .resizable(true)
                    .show(ui, |ui| {
                        state.show(ui, tabs, Some(*tab));
                    });
                *panel_rect = r.response.rect;
                egui::CentralPanel::default().show(ui, |_| {});
            });
            out.textures_delta.clear();
            self.panel_rect.width()
        }

        fn wheel(&mut self, pointer: egui::Pos2) -> f32 {
            self.frame(vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Line,
                    delta: egui::vec2(0.0, -1.0),
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Wheel,
                    modifiers: egui::Modifiers::NONE,
                },
            ])
        }
    }

    #[tokio::test]
    async fn sftp_panel_width_stays_stable_while_scrolling() {
        let mut h = PanelHarness::connected().await;
        for _ in 0..5 {
            h.frame(vec![]);
        }
        let initial = h.panel_rect.width();
        assert!(
            (initial - 460.0).abs() < 1.0,
            "unexpected initial width {initial}"
        );

        // Scroll repeatedly over the file listing and over the toolbar rows.
        let listing = egui::pos2(SCREEN.x - 200.0, 500.0);
        let toolbar = egui::pos2(SCREEN.x - 200.0, 110.0);
        let mut widths = Vec::new();
        for i in 0..300 {
            let p = if i % 2 == 0 { listing } else { toolbar };
            widths.push(h.wheel(p));
        }
        for _ in 0..20 {
            widths.push(h.frame(vec![]));
        }
        for (i, w) in widths.iter().enumerate() {
            assert!(
                (w - initial).abs() < 0.5,
                "panel width changed without a resize drag: frame {i} width {w}, initial {initial}"
            );
        }
    }

    #[tokio::test]
    async fn sftp_panel_width_follows_edge_drag_and_then_stays_put() {
        let mut h = PanelHarness::connected().await;
        for _ in 0..5 {
            h.frame(vec![]);
        }
        let initial = h.panel_rect.width();
        let edge_x = h.panel_rect.left();
        let y = 400.0;
        let button = |pressed| egui::Event::PointerButton {
            pos: egui::pos2(edge_x, y),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        h.frame(vec![egui::Event::PointerMoved(egui::pos2(edge_x, y))]);
        h.frame(vec![button(true)]);
        for step in 1..=10 {
            h.frame(vec![egui::Event::PointerMoved(egui::pos2(
                edge_x - 8.0 * step as f32,
                y,
            ))]);
        }
        h.frame(vec![egui::Event::PointerButton {
            pos: egui::pos2(edge_x - 80.0, y),
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        let dragged = h.frame(vec![]);
        assert!(
            dragged > initial + 60.0,
            "dragging the edge left should widen the panel: {initial} -> {dragged}"
        );
        for _ in 0..100 {
            let w = h.wheel(egui::pos2(SCREEN.x - 200.0, 500.0));
            assert!(
                (w - dragged).abs() < 0.5,
                "panel drifted after drag: {dragged} -> {w}"
            );
        }
    }

    #[test]
    fn safe_download_path_accepts_normal_names_inside_download_dir() {
        let base = Path::new("/home/user/Downloads");
        for name in [
            "notes.txt",
            "my file (1).tar.gz",
            ".env",
            "..hidden",
            "foo:bar",
        ] {
            let got =
                safe_local_download_path(base, name).unwrap_or_else(|e| panic!("{name:?}: {e}"));
            assert_eq!(got, base.join(name));
            assert_eq!(got.parent(), Some(base));
        }
        // A trailing separator on the chosen directory still counts as the same directory.
        let trailing = Path::new("/home/user/Downloads/");
        let got = safe_local_download_path(trailing, "notes.txt").expect("trailing separator");
        assert_eq!(got, trailing.join("notes.txt"));
        // Relative download directories work too.
        let rel = Path::new("downloads");
        assert_eq!(
            safe_local_download_path(rel, "notes.txt").unwrap(),
            rel.join("notes.txt")
        );
    }

    #[test]
    fn safe_download_path_rejects_traversal_backslash_and_drive_prefixes() {
        let base = Path::new("/home/user/Downloads");
        for bad in [
            "",
            ".",
            "..",
            "../evil.txt",
            "a/b",
            "/etc/passwd",
            "..\\evil.txt",
            "a\\b",
            "\\Windows\\win.ini",
            "C:",
            "C:evil.txt",
            "C:\\evil.txt",
            "c:/Windows/win.ini",
            "bad\0name",
        ] {
            assert!(
                safe_local_download_path(base, bad).is_err(),
                "expected rejection: {bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    fn names() -> Vec<String> {
        ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn clicks_build_multi_selection_with_ctrl_and_shift() {
        let mut st = SftpPanelState::default();
        let v = names();
        st.click_select("b", false, false, &v);
        assert_eq!(st.selected_many.iter().cloned().collect::<Vec<_>>(), ["b"]);
        st.click_select("d", true, false, &v);
        assert_eq!(
            st.selected_many.iter().cloned().collect::<Vec<_>>(),
            ["b", "d"]
        );
        st.click_select("d", true, false, &v);
        assert_eq!(st.selected_many.iter().cloned().collect::<Vec<_>>(), ["b"]);
        st.click_select("a", false, false, &v);
        st.click_select("c", false, true, &v);
        assert_eq!(
            st.selected_many.iter().cloned().collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
    }

    #[test]
    fn download_selection_refuses_unsafe_names_and_includes_folders() {
        let mut st = SftpPanelState {
            current_path: "/".into(),
            download_local_input: "/tmp/dl".into(),
            ..Default::default()
        };
        st.selected_many.insert("folder".into());
        st.selected_many.insert("file.txt".into());
        match st.download_selection_action() {
            Some(SftpAction::Transfer(roots)) => {
                assert_eq!(roots.len(), 2);
                assert!(
                    roots.contains(&vaultcrt_net::sftp::transfer::TransferRoot::Download {
                        remote: "/folder".into(),
                        local_dir: PathBuf::from("/tmp/dl"),
                    })
                );
            }
            other => panic!("{other:?}"),
        }
        st.selected_many.insert("C:".into());
        assert!(st.download_selection_action().is_none());
        assert!(st.error.is_some());
    }
}
