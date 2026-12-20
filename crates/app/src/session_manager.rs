//! Dockable SecureCRT-style Session Manager panel backed by `termbot_core::config::SessionTree`.
//!
//! Visually inspired by TernaryShell's clean sidebar layout (`src/ui/sidebar.rs`, MIT).

use eframe::egui::{self, RichText, Ui};
use termbot_core::config::{SessionNode, SessionTree};
use termbot_core::traits::ProtocolKind;
use uuid::Uuid;

/// Action emitted by the Session Manager panel.
#[derive(Clone, Debug)]
pub enum SessionManagerAction {
    OpenSession(Uuid),
    NewLocalShell,
    NewMockTerminal,
}

#[derive(Default)]
pub struct SessionManagerState {
    pub filter: String,
    pub selected: Option<Uuid>,
}

impl SessionManagerState {
    pub fn show(&mut self, ui: &mut Ui, tree: &SessionTree) -> Option<SessionManagerAction> {
        let mut action = None;

        ui.horizontal(|ui| {
            ui.heading("Sessions");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("+ Mock").on_hover_text("Open Mock Terminal (MCP test)").clicked() {
                    action = Some(SessionManagerAction::NewMockTerminal);
                }
                if ui.small_button("+ Local").on_hover_text("Open Local Shell").clicked() {
                    action = Some(SessionManagerAction::NewLocalShell);
                }
            });
        });

        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Filter sessions...")
                .desired_width(f32::INFINITY),
        );
        ui.separator();

        let filter_lower = self.filter.trim().to_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for node in &tree.roots {
                if let Some(a) = self.show_node(ui, node, &filter_lower) {
                    action = Some(a);
                }
            }
        });

        action
    }

    fn show_node(
        &mut self,
        ui: &mut Ui,
        node: &SessionNode,
        filter: &str,
    ) -> Option<SessionManagerAction> {
        match node {
            SessionNode::Folder {
                id,
                name,
                children,
                ..
            } => {
                if !filter.is_empty() && !folder_matches(node, filter) {
                    return None;
                }
                let mut action = None;
                egui::CollapsingHeader::new(RichText::new(format!("📁 {name}")).strong())
                    .id_salt(*id)
                    .default_open(true)
                    .show(ui, |ui| {
                        for child in children {
                            if let Some(a) = self.show_node(ui, child, filter) {
                                action = Some(a);
                            }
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
                if resp.clicked() {
                    self.selected = Some(*id);
                }
                if resp.double_clicked() {
                    return Some(SessionManagerAction::OpenSession(*id));
                }
                None
            }
        }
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
