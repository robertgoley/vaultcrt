//! `File -> Export Profiles...` dialog: format selector, scope (All / Folder / Selected
//! sessions), live read-only preview, Copy to Clipboard, and atomic Save to File with an
//! overwrite confirmation.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_core::config::{SessionNode, SessionTree};
use vaultcrt_core::export::{ExportOutput, ExportScope, exporters, write_atomic};

const ERROR_COLOR: Color32 = Color32::from_rgb(220, 90, 90);
const WARN_COLOR: Color32 = Color32::from_rgb(220, 150, 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum ScopeKind {
    #[default]
    All,
    Folder,
    Selected,
}

#[derive(Default)]
pub struct ExportDialogState {
    pub open: bool,
    exporter_idx: usize,
    scope_kind: ScopeKind,
    folder: Option<Uuid>,
    selected: Vec<Uuid>,
    save_path: String,
    confirm_overwrite: bool,
    status: Option<(String, bool)>,
}

impl ExportDialogState {
    pub fn open_dialog(&mut self) {
        self.open = true;
        self.status = None;
        self.confirm_overwrite = false;
        if self.save_path.is_empty() {
            let dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
            self.save_path = dir.join("vaultcrt_ssh_config").display().to_string();
        }
    }

    /// Opens the dialog pre-scoped to a folder (Session Manager context menu).
    pub fn open_for_folder(&mut self, folder: Uuid) {
        self.open_dialog();
        self.scope_kind = ScopeKind::Folder;
        self.folder = Some(folder);
    }

    /// Scope currently selected in the dialog (for tests and callers).
    #[cfg(test)]
    pub fn current_scope(&self) -> ExportScope {
        self.scope()
    }

    /// Opens the dialog pre-scoped to all sessions (Session Manager Root context menu).
    pub fn open_for_all(&mut self) {
        self.open_dialog();
        self.scope_kind = ScopeKind::All;
        self.folder = None;
        self.selected.clear();
    }

    /// Opens the dialog pre-scoped to one session (Session Manager Session context menu).
    pub fn open_for_session(&mut self, session: Uuid) {
        self.open_dialog();
        self.scope_kind = ScopeKind::Selected;
        self.selected = vec![session];
    }

    fn scope(&self) -> ExportScope {
        match self.scope_kind {
            ScopeKind::All => ExportScope::All,
            ScopeKind::Folder => self
                .folder
                .map(ExportScope::Folder)
                .unwrap_or(ExportScope::All),
            ScopeKind::Selected => ExportScope::Selected(self.selected.clone()),
        }
    }

    fn generate(&self, tree: &SessionTree) -> ExportOutput {
        let exps = exporters();
        match exps.get(self.exporter_idx) {
            Some(e) => e.export(tree, &self.scope()),
            None => ExportOutput::default(),
        }
    }
}

fn session_checklist(
    ui: &mut egui::Ui,
    nodes: &[SessionNode],
    depth: usize,
    selected: &mut Vec<Uuid>,
) {
    for n in nodes {
        match n {
            SessionNode::Folder { name, children, .. } => {
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 16.0);
                    ui.label(RichText::new(format!("{name}/")).strong());
                });
                session_checklist(ui, children, depth + 1, selected);
            }
            SessionNode::Session { id, name, .. } => {
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 16.0);
                    let mut on = selected.contains(id);
                    if ui.checkbox(&mut on, name).changed() {
                        if on {
                            selected.push(*id);
                        } else {
                            selected.retain(|s| s != id);
                        }
                    }
                });
            }
        }
    }
}

pub fn show_export_dialog(ctx: &egui::Context, state: &mut ExportDialogState, tree: &SessionTree) {
    if !state.open {
        return;
    }
    let exps = exporters();
    let mut open = true;
    let output = state.generate(tree);
    egui::Window::new("Export Profiles")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(720.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Format:");
                egui::ComboBox::from_id_salt("export_format")
                    .selected_text(
                        exps.get(state.exporter_idx)
                            .map(|e| e.label())
                            .unwrap_or("?"),
                    )
                    .show_ui(ui, |ui| {
                        for (i, e) in exps.iter().enumerate() {
                            ui.selectable_value(&mut state.exporter_idx, i, e.label());
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.label("Scope:");
                ui.radio_value(&mut state.scope_kind, ScopeKind::All, "All sessions");
                ui.radio_value(&mut state.scope_kind, ScopeKind::Folder, "Folder");
                ui.radio_value(
                    &mut state.scope_kind,
                    ScopeKind::Selected,
                    "Selected sessions",
                );
            });
            if state.scope_kind == ScopeKind::Folder {
                let folders = tree.folder_choices();
                let current = state
                    .folder
                    .and_then(|f| folders.iter().find(|(id, _)| *id == f))
                    .map(|(_, l)| l.clone())
                    .unwrap_or_else(|| "Choose a folder...".into());
                egui::ComboBox::from_id_salt("export_folder")
                    .selected_text(current)
                    .width(260.0)
                    .show_ui(ui, |ui| {
                        for (id, label) in &folders {
                            ui.selectable_value(&mut state.folder, Some(*id), label);
                        }
                    });
            }
            if state.scope_kind == ScopeKind::Selected {
                egui::ScrollArea::vertical()
                    .id_salt("export_selection")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        session_checklist(ui, &tree.roots, 0, &mut state.selected);
                    });
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Preview: {} session(s) exported, {} skipped",
                    output.exported,
                    output.skipped.len()
                ))
                .strong(),
            );
            let mut preview = output.text.clone();
            egui::ScrollArea::both()
                .id_salt("export_preview")
                .max_height(260.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut preview)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .interactive(true),
                    );
                });
            if !output.skipped.is_empty() || !output.warnings.is_empty() {
                egui::CollapsingHeader::new(format!(
                    "Skipped ({}) / warnings ({})",
                    output.skipped.len(),
                    output.warnings.len()
                ))
                .default_open(true)
                .show(ui, |ui| {
                    for s in &output.skipped {
                        ui.label(format!("Skipped: {s}"));
                    }
                    for w in &output.warnings {
                        ui.colored_label(WARN_COLOR, w);
                    }
                });
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Copy to Clipboard").clicked() {
                    ui.ctx().copy_text(output.text.clone());
                    state.status = Some(("Copied export to clipboard".into(), false));
                }
                ui.label("Save to:");
                ui.add(egui::TextEdit::singleline(&mut state.save_path).desired_width(320.0));
                if ui.button("Save to File").clicked() {
                    let path = vaultcrt_core::import::expand_tilde(&state.save_path);
                    if path.exists() {
                        state.confirm_overwrite = true;
                    } else {
                        match write_atomic(&path, &output.text, false) {
                            Ok(()) => {
                                state.status = Some((format!("Saved {}", path.display()), false))
                            }
                            Err(e) => state.status = Some((e, true)),
                        }
                    }
                }
            });
            if state.confirm_overwrite {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        WARN_COLOR,
                        format!("{} exists. Overwrite?", state.save_path),
                    );
                    if ui.button("Overwrite").clicked() {
                        let path = vaultcrt_core::import::expand_tilde(&state.save_path);
                        match write_atomic(&path, &output.text, true) {
                            Ok(()) => {
                                state.status = Some((format!("Saved {}", path.display()), false))
                            }
                            Err(e) => state.status = Some((e, true)),
                        }
                        state.confirm_overwrite = false;
                    }
                    if ui.button("Cancel").clicked() {
                        state.confirm_overwrite = false;
                    }
                });
            }
            if let Some((msg, err)) = &state.status {
                if *err {
                    ui.colored_label(ERROR_COLOR, msg);
                } else {
                    ui.label(msg);
                }
            }
            ui.separator();
            if ui.button("Close").clicked() {
                state.open = false;
            }
        });
    if !open {
        state.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_dialog_renders_and_generates_preview() {
        let mut tree = SessionTree::sample();
        tree.roots.clear();
        let mut state = ExportDialogState::default();
        state.open_dialog();
        let out = state.generate(&tree);
        assert_eq!(out.exported, 0);
        let ctx = egui::Context::default();
        for _ in 0..2 {
            let mut o = ctx.run_ui(Default::default(), |ui| {
                show_export_dialog(ui.ctx(), &mut state, &tree);
            });
            o.textures_delta.clear();
        }
        assert!(state.open);
    }

    #[test]
    fn save_refuses_overwrite_until_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg");
        write_atomic(&path, "Host a\n", false).unwrap();
        assert!(write_atomic(&path, "Host b\n", false).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host a\n");
        write_atomic(&path, "Host b\n", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host b\n");
    }

    fn tree_with_ssh() -> (SessionTree, Uuid, Uuid) {
        use vaultcrt_core::config::{SessionNode, SessionOverride};
        let mut tree = SessionTree::default();
        tree.roots.clear();
        let folder = Uuid::new_v4();
        let inside = Uuid::new_v4();
        let outside = Uuid::new_v4();
        let ssh = |host: &str| SessionOverride {
            host: Some(host.into()),
            ..Default::default()
        };
        tree.roots.push(SessionNode::Session {
            id: outside,
            name: "outside".into(),
            overrides: ssh("outside.example.com"),
        });
        tree.roots.push(SessionNode::Folder {
            id: folder,
            name: "Lab".into(),
            defaults: SessionOverride::default(),
            children: vec![SessionNode::Session {
                id: inside,
                name: "inside".into(),
                overrides: ssh("inside.example.com"),
            }],
        });
        (tree, folder, inside)
    }

    #[test]
    fn context_menu_presets_select_the_right_scope() {
        let (tree, folder, inside) = tree_with_ssh();

        let mut state = ExportDialogState::default();
        // Start from a different scope to prove the preset overrides it.
        state.open_for_session(inside);
        state.open_for_all();
        assert!(state.open);
        assert_eq!(state.current_scope(), ExportScope::All);
        let out = state.generate(&tree);
        assert_eq!(out.exported, 2);

        state.open_for_folder(folder);
        assert_eq!(state.current_scope(), ExportScope::Folder(folder));
        let out = state.generate(&tree);
        assert_eq!(out.exported, 1);
        assert!(out.text.contains("inside.example.com"), "{}", out.text);
        assert!(!out.text.contains("outside.example.com"), "{}", out.text);

        state.open_for_session(inside);
        assert_eq!(state.current_scope(), ExportScope::Selected(vec![inside]));
        let out = state.generate(&tree);
        assert_eq!(out.exported, 1);
        assert!(out.text.contains("inside.example.com"));

        // Rendering the dialog with each preset keeps the scope.
        let ctx = egui::Context::default();
        for preset in 0..3 {
            match preset {
                0 => state.open_for_all(),
                1 => state.open_for_folder(folder),
                _ => state.open_for_session(inside),
            }
            let mut o = ctx.run_ui(Default::default(), |ui| {
                show_export_dialog(ui.ctx(), &mut state, &tree);
            });
            o.textures_delta.clear();
            assert!(state.open);
        }
        assert_eq!(state.current_scope(), ExportScope::Selected(vec![inside]));
    }
}
