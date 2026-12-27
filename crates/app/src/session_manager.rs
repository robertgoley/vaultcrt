//! Dockable SecureCRT-style Session Manager panel backed by vaultcrt_core::config::SessionTree.
//!
//! Visually inspired by TernaryShell's clean sidebar layout (src/ui/sidebar.rs, MIT).

use eframe::egui::{self, RichText, Sense, Ui};
use uuid::Uuid;
use vaultcrt_core::config::{SessionNode, SessionTree};
use vaultcrt_core::traits::ProtocolKind;

/// Action emitted by the Session Manager panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionManagerAction {
    OpenSession(Uuid),
    Connect(Uuid),
    ConnectAllInFolder(Uuid),
    OpenSftp(Uuid),
    QuickConnect,
    NewLocalShell,
    NewMockTerminal,
    NewFolder {
        parent: Option<Uuid>,
    },
    NewSession {
        parent: Option<Uuid>,
    },
    Edit(Uuid),
    Rename(Uuid),
    Duplicate(Uuid),
    MoveToFolder {
        id: Uuid,
        target_folder: Option<Uuid>,
    },
    Delete(Uuid),
    /// Open Export Profiles pre-scoped to all sessions (Root context menu).
    ExportAll,
    /// Open Export Profiles pre-scoped to a folder (Folder context menu).
    ExportFolder(Uuid),
    /// Open Export Profiles pre-scoped to one session (Session context menu).
    ExportSession(Uuid),
    /// Create a session from a pasted ssh command line.
    NewFromSshCommand {
        parent: Option<Uuid>,
    },
    /// Apply a preset to a session or folder.
    ApplyPreset(Uuid),
    /// Create many sessions in a folder from a host list.
    BulkCreate(Uuid),
}

#[derive(Default)]
pub struct SessionManagerState {
    pub filter: String,
    pub selected: Option<Uuid>,
    /// One-frame override applied by "Expand All" / "Collapse All" from the Root context menu.
    expand_override: Option<bool>,
}

impl SessionManagerState {
    pub fn show(&mut self, ui: &mut Ui, tree: &SessionTree) -> Option<SessionManagerAction> {
        let mut action = None;
        let expand_this_frame = self.expand_override.take();

        ui.horizontal(|ui| {
            ui.heading("Sessions");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("+ Mock")
                    .on_hover_text("Open Mock Terminal (MCP test)")
                    .clicked()
                {
                    action = Some(SessionManagerAction::NewMockTerminal);
                }
                if ui
                    .small_button("+ Local")
                    .on_hover_text("Open Local Shell")
                    .clicked()
                {
                    action = Some(SessionManagerAction::NewLocalShell);
                }
            });
        });

        let selected_node = self.selected.and_then(|id| tree.find_node(id));
        let selected_is_session = matches!(selected_node, Some(SessionNode::Session { .. }));
        let parent_for_new = match selected_node {
            Some(SessionNode::Folder { id, .. }) => Some(*id),
            Some(SessionNode::Session { id, .. }) => tree.parent_of(*id).flatten(),
            None => None,
        };
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(selected_is_session, egui::Button::new("Connect").small())
                .clicked()
                && let Some(id) = self.selected
            {
                action = Some(SessionManagerAction::Connect(id));
            }
            if ui.small_button("New Folder").clicked() {
                action = Some(SessionManagerAction::NewFolder {
                    parent: parent_for_new,
                });
            }
            if ui.small_button("New Session").clicked() {
                action = Some(SessionManagerAction::NewSession {
                    parent: parent_for_new,
                });
            }
            if ui
                .add_enabled(self.selected.is_some(), egui::Button::new("Edit").small())
                .clicked()
                && let Some(id) = self.selected
            {
                action = Some(SessionManagerAction::Edit(id));
            }
            if ui
                .add_enabled(self.selected.is_some(), egui::Button::new("Delete").small())
                .clicked()
                && let Some(id) = self.selected
            {
                action = Some(SessionManagerAction::Delete(id));
            }
        });

        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Filter sessions...")
                .desired_width(f32::INFINITY),
        );
        ui.separator();

        let filter_lower = self.filter.trim().to_lowercase();
        let all_folders = tree.folder_choices();
        let mut next_expand_override = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Visible "Sessions" root node with full Root context menu.
            let root_header = egui::CollapsingHeader::new(RichText::new("Sessions").strong())
                .id_salt("vaultcrt_sessions_root")
                .default_open(true)
                .open(expand_this_frame)
                .show(ui, |ui| {
                    for node in &tree.roots {
                        if let Some(a) = self.show_node(
                            ui,
                            tree,
                            node,
                            &filter_lower,
                            &all_folders,
                            expand_this_frame,
                        ) {
                            action = Some(a);
                        }
                    }
                });
            if root_header.header_response.clicked()
                || root_header.header_response.secondary_clicked()
            {
                self.selected = None;
            }
            root_header.header_response.context_menu(|ui| {
                show_root_context_menu(ui, &mut action, &mut next_expand_override);
            });

            // Empty background space below the tree also opens the Root context menu.
            let remaining = ui.available_size();
            let bg_size = egui::vec2(remaining.x.max(120.0), remaining.y.max(60.0));
            let bg_resp = ui.allocate_response(bg_size, Sense::click());
            if bg_resp.clicked() || bg_resp.secondary_clicked() {
                self.selected = None;
            }
            bg_resp.context_menu(|ui| {
                show_root_context_menu(ui, &mut action, &mut next_expand_override);
            });
        });

        if next_expand_override.is_some() {
            self.expand_override = next_expand_override;
        }
        action
    }

    #[allow(clippy::too_many_arguments)]
    fn show_node(
        &mut self,
        ui: &mut Ui,
        tree: &SessionTree,
        node: &SessionNode,
        filter: &str,
        all_folders: &[(Uuid, String)],
        expand_override: Option<bool>,
    ) -> Option<SessionManagerAction> {
        match node {
            SessionNode::Folder {
                id, name, children, ..
            } => {
                if !filter.is_empty() && !folder_matches(node, filter) {
                    return None;
                }
                let mut action = None;
                let selected = self.selected == Some(*id);
                let title = if selected {
                    RichText::new(name.clone()).strong().underline()
                } else {
                    RichText::new(name.clone()).strong()
                };
                let header = egui::CollapsingHeader::new(title)
                    .id_salt(*id)
                    .default_open(true)
                    .open(expand_override)
                    .show(ui, |ui| {
                        for child in children {
                            if let Some(a) = self.show_node(
                                ui,
                                tree,
                                child,
                                filter,
                                all_folders,
                                expand_override,
                            ) {
                                action = Some(a);
                            }
                        }
                    });
                if header.header_response.clicked() || header.header_response.secondary_clicked() {
                    self.selected = Some(*id);
                }
                let folder_name = name.clone();
                let session_count = tree.sessions_in_folder(*id).len();
                header.header_response.context_menu(|ui| {
                    if ui
                        .button(format!("New Session in \"{folder_name}\"..."))
                        .clicked()
                    {
                        action = Some(SessionManagerAction::NewSession { parent: Some(*id) });
                        ui.close();
                    }
                    if ui.button("New session from ssh command...").clicked() {
                        action =
                            Some(SessionManagerAction::NewFromSshCommand { parent: Some(*id) });
                        ui.close();
                    }
                    if ui.button("New sessions from list...").clicked() {
                        action = Some(SessionManagerAction::BulkCreate(*id));
                        ui.close();
                    }
                    if ui.button("Apply preset...").clicked() {
                        action = Some(SessionManagerAction::ApplyPreset(*id));
                        ui.close();
                    }
                    if ui.button("New Subfolder...").clicked() {
                        action = Some(SessionManagerAction::NewFolder { parent: Some(*id) });
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            session_count > 0,
                            egui::Button::new(format!("Connect All in Folder ({session_count})")),
                        )
                        .clicked()
                    {
                        action = Some(SessionManagerAction::ConnectAllInFolder(*id));
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Export...").clicked() {
                        action = Some(SessionManagerAction::ExportFolder(*id));
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Rename Folder...").clicked() {
                        action = Some(SessionManagerAction::Rename(*id));
                        ui.close();
                    }
                    if ui.button("Delete Folder...").clicked() {
                        action = Some(SessionManagerAction::Delete(*id));
                        ui.close();
                    }
                });
                action
            }
            SessionNode::Session {
                id,
                name,
                overrides,
            } => {
                if !filter.is_empty() && !name.to_lowercase().contains(filter) {
                    return None;
                }
                let proto = overrides.protocol.unwrap_or(ProtocolKind::Ssh2);
                let badge = match proto {
                    ProtocolKind::LocalShell => "SH",
                    ProtocolKind::Mock => "MK",
                    ProtocolKind::Ssh2 => "SSH",
                    ProtocolKind::Telnet => "TEL",
                    ProtocolKind::Raw => "RAW",
                    ProtocolKind::Serial => "SER",
                };
                let selected = self.selected == Some(*id);
                let label = format!("[{badge}] {name}");
                let resp = ui.selectable_label(selected, label);
                if resp.clicked() || resp.secondary_clicked() {
                    self.selected = Some(*id);
                }
                let mut action = None;
                if resp.double_clicked_by(egui::PointerButton::Primary) {
                    action = Some(SessionManagerAction::OpenSession(*id));
                }
                let current_parent = tree.parent_of(*id).flatten();
                let is_ssh = proto == ProtocolKind::Ssh2;
                resp.context_menu(|ui| {
                    if ui.button("Connect").clicked() {
                        action = Some(SessionManagerAction::Connect(*id));
                        ui.close();
                    }
                    if ui.button("Edit Properties...").clicked() {
                        action = Some(SessionManagerAction::Edit(*id));
                        ui.close();
                    }
                    if ui.button("Apply preset...").clicked() {
                        action = Some(SessionManagerAction::ApplyPreset(*id));
                        ui.close();
                    }
                    if ui.button("New session from ssh command...").clicked() {
                        action = Some(SessionManagerAction::NewFromSshCommand {
                            parent: tree.parent_of(*id).flatten(),
                        });
                        ui.close();
                    }
                    if ui.button("Duplicate").clicked() {
                        action = Some(SessionManagerAction::Duplicate(*id));
                        ui.close();
                    }
                    if ui.button("Rename...").clicked() {
                        action = Some(SessionManagerAction::Rename(*id));
                        ui.close();
                    }
                    ui.menu_button("Move to Folder", |ui| {
                        let at_root = current_parent.is_none();
                        if ui
                            .add_enabled(!at_root, egui::Button::new("/ (Root)"))
                            .clicked()
                        {
                            action = Some(SessionManagerAction::MoveToFolder {
                                id: *id,
                                target_folder: None,
                            });
                            ui.close();
                        }
                        for (fid, flabel) in all_folders {
                            let is_current = current_parent == Some(*fid);
                            if ui
                                .add_enabled(!is_current, egui::Button::new(flabel))
                                .clicked()
                            {
                                action = Some(SessionManagerAction::MoveToFolder {
                                    id: *id,
                                    target_folder: Some(*fid),
                                });
                                ui.close();
                            }
                        }
                    });
                    ui.separator();
                    if ui.button("Export...").clicked() {
                        action = Some(SessionManagerAction::ExportSession(*id));
                        ui.close();
                    }
                    if is_ssh && ui.button("Open SFTP").clicked() {
                        action = Some(SessionManagerAction::OpenSftp(*id));
                        ui.close();
                    }
                    if ui.button("Delete...").clicked() {
                        action = Some(SessionManagerAction::Delete(*id));
                        ui.close();
                    }
                });
                action
            }
        }
    }
}

fn show_root_context_menu(
    ui: &mut Ui,
    action: &mut Option<SessionManagerAction>,
    expand_override: &mut Option<bool>,
) {
    if ui.button("New Session...").clicked() {
        *action = Some(SessionManagerAction::NewSession { parent: None });
        ui.close();
    }
    if ui.button("New session from ssh command...").clicked() {
        *action = Some(SessionManagerAction::NewFromSshCommand { parent: None });
        ui.close();
    }
    if ui.button("New Folder...").clicked() {
        *action = Some(SessionManagerAction::NewFolder { parent: None });
        ui.close();
    }
    if ui.button("Quick Connect...").clicked() {
        *action = Some(SessionManagerAction::QuickConnect);
        ui.close();
    }
    ui.separator();
    if ui.button("Expand All").clicked() {
        *expand_override = Some(true);
        ui.close();
    }
    if ui.button("Collapse All").clicked() {
        *expand_override = Some(false);
        ui.close();
    }
    ui.separator();
    if ui.button("Export...").clicked() {
        *action = Some(SessionManagerAction::ExportAll);
        ui.close();
    }
}

fn folder_matches(node: &SessionNode, filter: &str) -> bool {
    match node {
        SessionNode::Session { name, .. } => name.to_lowercase().contains(filter),
        SessionNode::Folder { name, children, .. } => {
            name.to_lowercase().contains(filter)
                || children.iter().any(|c| folder_matches(c, filter))
        }
    }
}

#[cfg(test)]
mod export_context_menu_tests {
    use super::*;

    fn texts(shape: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
        match shape {
            egui::Shape::Text(t) => out.push((t.galley.text().to_string(), t.pos)),
            egui::Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
            _ => {}
        }
    }

    struct Harness {
        ctx: egui::Context,
        state: SessionManagerState,
        tree: SessionTree,
        last: Vec<(String, egui::Pos2)>,
    }

    impl Harness {
        fn frame(&mut self, events: Vec<egui::Event>) -> Option<SessionManagerAction> {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 600.0),
                )),
                events,
                ..Default::default()
            };
            let mut action = None;
            let mut out = self.ctx.run_ui(input, |ui| {
                action = self.state.show(ui, &self.tree);
            });
            let mut t = Vec::new();
            for cs in &out.shapes {
                texts(&cs.shape, &mut t);
            }
            out.textures_delta.clear();
            self.last = t;
            action
        }

        fn pos_of(&self, label: &str) -> Option<egui::Pos2> {
            self.last
                .iter()
                .rfind(|(t, _)| t == label)
                .map(|(_, p)| *p + egui::vec2(4.0, 4.0))
        }

        fn label_containing(&self, part: &str) -> String {
            self.last
                .iter()
                .map(|(t, _)| t.clone())
                .find(|t| t.contains(part))
                .unwrap_or_else(|| panic!("missing {part}: {:?}", self.last))
        }

        fn click(
            &mut self,
            pos: egui::Pos2,
            button: egui::PointerButton,
        ) -> Option<SessionManagerAction> {
            self.frame(vec![egui::Event::PointerMoved(pos)]);
            self.frame(vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }]);
            let a = self.frame(vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }]);
            let b = self.frame(vec![]);
            a.or(b)
        }

        /// Right-clicks the row with this label, then left-clicks the Export menu item.
        fn export_via_context_menu(&mut self, target: &str) -> Option<SessionManagerAction> {
            self.menu_item(target, "Export...")
        }

        fn menu_item(&mut self, target: &str, label: &str) -> Option<SessionManagerAction> {
            let pos = self
                .pos_of(target)
                .unwrap_or_else(|| panic!("missing {target}: {:?}", self.last));
            self.click(pos, egui::PointerButton::Secondary);
            self.frame(vec![]);
            let item = self
                .pos_of(label)
                .unwrap_or_else(|| panic!("no {label} item: {:?}", self.last));
            let a = self.click(item, egui::PointerButton::Primary);
            self.frame(vec![]);
            a
        }
    }

    fn harness() -> (Harness, Uuid, Uuid) {
        use vaultcrt_core::config::SessionOverride;
        let mut tree = SessionTree::default();
        tree.roots.clear();
        let folder = Uuid::new_v4();
        let session = Uuid::new_v4();
        tree.roots.push(SessionNode::Folder {
            id: folder,
            name: "Lab".into(),
            defaults: SessionOverride::default(),
            children: vec![SessionNode::Session {
                id: session,
                name: "inside".into(),
                overrides: SessionOverride::default(),
            }],
        });
        let mut h = Harness {
            ctx: egui::Context::default(),
            state: SessionManagerState::default(),
            tree,
            last: Vec::new(),
        };
        for _ in 0..3 {
            h.frame(vec![]);
        }
        (h, folder, session)
    }

    #[test]
    fn shorthand_context_menu_items() {
        let (mut h, folder, session) = harness();
        let f = h.label_containing("Lab");
        let s = h.label_containing("inside");
        assert_eq!(
            h.menu_item("Sessions", "New session from ssh command..."),
            Some(SessionManagerAction::NewFromSshCommand { parent: None })
        );
        assert_eq!(
            h.menu_item(&f, "New session from ssh command..."),
            Some(SessionManagerAction::NewFromSshCommand {
                parent: Some(folder)
            })
        );
        assert_eq!(
            h.menu_item(&f, "New sessions from list..."),
            Some(SessionManagerAction::BulkCreate(folder))
        );
        assert_eq!(
            h.menu_item(&f, "Apply preset..."),
            Some(SessionManagerAction::ApplyPreset(folder))
        );
        assert_eq!(
            h.menu_item(&s, "Apply preset..."),
            Some(SessionManagerAction::ApplyPreset(session))
        );
        assert_eq!(
            h.menu_item(&s, "New session from ssh command..."),
            Some(SessionManagerAction::NewFromSshCommand {
                parent: Some(folder)
            })
        );
    }

    #[test]
    fn root_context_menu_export_targets_all_sessions() {
        let (mut h, _, _) = harness();
        let action = h.export_via_context_menu("Sessions");
        assert!(
            matches!(action, Some(SessionManagerAction::ExportAll)),
            "{action:?}"
        );
    }

    #[test]
    fn folder_context_menu_export_targets_that_folder() {
        let (mut h, folder, _) = harness();
        let label = h.label_containing("Lab");
        let action = h.export_via_context_menu(&label);
        assert!(
            matches!(action, Some(SessionManagerAction::ExportFolder(id)) if id == folder),
            "{action:?}"
        );
    }

    #[test]
    fn session_context_menu_export_targets_that_session() {
        let (mut h, _, session) = harness();
        let label = h.label_containing("inside");
        let action = h.export_via_context_menu(&label);
        assert!(
            matches!(action, Some(SessionManagerAction::ExportSession(id)) if id == session),
            "{action:?}"
        );
    }
}
