//! `File -> Import Profiles...` dialog.
//!
//! Format selector (from the `ProfileImporter` registry), source path with a built-in
//! file/directory browser, dry-run preview with per-session checkboxes, target folder and
//! subfolder, duplicate policy, and a post-import summary.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_core::config::SessionTree;
use vaultcrt_core::import::{
    DuplicatePolicy, ImportBundle, ImportReport, ImportedNode, ProfileImporter, SourceKind,
    expand_tilde, importers, merge_bundle,
};

const ERROR_COLOR: Color32 = Color32::from_rgb(220, 90, 90);
const WARN_COLOR: Color32 = Color32::from_rgb(220, 150, 60);

#[derive(Default)]
pub struct ImportDialogState {
    pub open: bool,
    importer_idx: usize,
    path: String,
    bundle: Option<ImportBundle>,
    error: Option<String>,
    target: Option<Uuid>,
    subfolder: String,
    policy: DuplicatePolicy,
    report: Option<ImportReport>,
    browser: Option<Browser>,
}

struct Browser {
    dir: PathBuf,
    kind: SourceKind,
}

pub enum ImportOutcome {
    None,
    /// Sessions were merged into the tree; persist it.
    Imported(String),
}

impl ImportDialogState {
    pub fn open_dialog(&mut self) {
        self.open = true;
        self.report = None;
        self.error = None;
        if self.path.is_empty()
            && let Some(p) = importers()
                .get(self.importer_idx)
                .and_then(|i| i.default_source())
        {
            self.path = p.display().to_string();
        }
    }
}

fn scan(state: &mut ImportDialogState, imps: &[Box<dyn ProfileImporter>]) {
    state.report = None;
    state.bundle = None;
    state.error = None;
    let Some(imp) = imps.get(state.importer_idx) else {
        return;
    };
    let path = expand_tilde(&state.path);
    if state.path.trim().is_empty() {
        state.error = Some("Choose a source path".into());
        return;
    }
    match imp.import(&path) {
        Ok(b) => state.bundle = Some(b),
        Err(e) => state.error = Some(e),
    }
}

fn preview_nodes(ui: &mut egui::Ui, nodes: &mut [ImportedNode], depth: usize) {
    for n in nodes {
        match n {
            ImportedNode::Folder { name, children } => {
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 16.0);
                    let mut any = children_selected(children);
                    if ui.checkbox(&mut any, "").changed() {
                        set_selected(children, any);
                    }
                    ui.label(RichText::new(format!("[Folder] {name}")).strong());
                });
                preview_nodes(ui, children, depth + 1);
            }
            ImportedNode::Session(s) => {
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 16.0);
                    ui.checkbox(&mut s.selected, "");
                    ui.label(&s.name);
                    let o = &s.overrides;
                    let proto = o.protocol.map(|p| format!("{p:?}")).unwrap_or_default();
                    let host = o.host.clone().unwrap_or_default();
                    let user = o.username.clone().unwrap_or_default();
                    let port = o.port.map(|p| p.to_string()).unwrap_or_default();
                    let jumps = if s.jump_refs.is_empty() {
                        String::new()
                    } else {
                        format!("  jumps: {}", s.jump_refs.len())
                    };
                    ui.label(
                        RichText::new(format!("{proto} {user}`{host}:{port}{jumps}"))
                            .small()
                            .weak(),
                    );
                    if !s.warnings.is_empty() {
                        ui.colored_label(WARN_COLOR, format!("{} warning(s)", s.warnings.len()))
                            .on_hover_text(s.warnings.join("\n"));
                    }
                });
            }
        }
    }
}

fn children_selected(nodes: &[ImportedNode]) -> bool {
    nodes.iter().all(|n| match n {
        ImportedNode::Folder { children, .. } => children_selected(children),
        ImportedNode::Session(s) => s.selected,
    })
}

fn set_selected(nodes: &mut [ImportedNode], value: bool) {
    for n in nodes {
        match n {
            ImportedNode::Folder { children, .. } => set_selected(children, value),
            ImportedNode::Session(s) => s.selected = value,
        }
    }
}

fn browser_ui(ui: &mut egui::Ui, state: &mut ImportDialogState) {
    let Some(browser) = state.browser.as_mut() else {
        return;
    };
    let mut chosen: Option<PathBuf> = None;
    let mut close = false;
    ui.group(|ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Browse: {}", browser.dir.display())).small());
            if ui.small_button("Up").clicked()
                && let Some(p) = browser.dir.parent()
            {
                browser.dir = p.to_path_buf();
            }
            if browser.kind != SourceKind::File && ui.small_button("Use this folder").clicked() {
                chosen = Some(browser.dir.clone());
            }
            if ui.small_button("Close browser").clicked() {
                close = true;
            }
        });
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&browser.dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        egui::ScrollArea::vertical()
            .id_salt("import_browser")
            .max_height(160.0)
            .show(ui, |ui| {
                for p in entries {
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if name.starts_with('.') && !name.starts_with(".ssh") {
                        continue;
                    }
                    if p.is_dir() {
                        if ui.selectable_label(false, format!("{name}/")).clicked() {
                            browser.dir = p.clone();
                        }
                    } else if browser.kind != SourceKind::Directory
                        && ui.selectable_label(false, &name).clicked()
                    {
                        chosen = Some(p.clone());
                    }
                }
            });
    });
    if let Some(p) = chosen {
        state.path = p.display().to_string();
        state.browser = None;
    } else if close {
        state.browser = None;
    }
}

pub fn show_import_dialog(
    ctx: &egui::Context,
    state: &mut ImportDialogState,
    tree: &mut SessionTree,
) -> ImportOutcome {
    if !state.open {
        return ImportOutcome::None;
    }
    let imps = importers();
    let mut outcome = ImportOutcome::None;
    let mut open = true;
    let mut do_scan = false;
    let mut do_import = false;

    egui::Window::new("Import Profiles")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(720.0)
        .show(ctx, |ui| {
            egui::Grid::new("import_source_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Format:");
                    let before = state.importer_idx;
                    egui::ComboBox::from_id_salt("import_format")
                        .selected_text(
                            imps.get(state.importer_idx)
                                .map(|i| i.label())
                                .unwrap_or("?"),
                        )
                        .width(380.0)
                        .show_ui(ui, |ui| {
                            for (i, imp) in imps.iter().enumerate() {
                                ui.selectable_value(&mut state.importer_idx, i, imp.label());
                            }
                        });
                    if before != state.importer_idx {
                        state.bundle = None;
                        state.report = None;
                        state.browser = None;
                    }
                    ui.end_row();
                    ui.label("Source:");
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::TextEdit::singleline(&mut state.path).desired_width(380.0))
                            .lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            do_scan = true;
                        }
                        if ui.button("Browse...").clicked() {
                            let kind = imps
                                .get(state.importer_idx)
                                .map(|i| i.source_kind())
                                .unwrap_or(SourceKind::FileOrDirectory);
                            let start = expand_tilde(&state.path);
                            let dir = if start.is_dir() {
                                start
                            } else if start.parent().is_some_and(|p| p.is_dir()) {
                                start.parent().unwrap().to_path_buf()
                            } else {
                                dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
                            };
                            state.browser = Some(Browser { dir, kind });
                        }
                        if ui.button("Scan").clicked() {
                            do_scan = true;
                        }
                    });
                    ui.end_row();
                });
            if let Some(hint) = imps.get(state.importer_idx).map(|i| i.source_hint()) {
                ui.label(RichText::new(hint).small().weak());
            }
            browser_ui(ui, state);
            if let Some(e) = &state.error {
                ui.colored_label(ERROR_COLOR, e);
            }

            if state.bundle.is_some() {
                ui.separator();
                let count = state
                    .bundle
                    .as_ref()
                    .map(|b| b.session_count())
                    .unwrap_or(0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Preview: {count} session(s)")).strong());
                    if ui.small_button("Select all").clicked()
                        && let Some(b) = state.bundle.as_mut()
                    {
                        set_selected(&mut b.roots, true);
                    }
                    if ui.small_button("Select none").clicked()
                        && let Some(b) = state.bundle.as_mut()
                    {
                        set_selected(&mut b.roots, false);
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("import_preview")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        if let Some(b) = state.bundle.as_mut() {
                            preview_nodes(ui, &mut b.roots, 0);
                        }
                    });
                if let Some(b) = state.bundle.as_ref() {
                    let warnings = b.all_warnings();
                    if !warnings.is_empty() || !b.skipped.is_empty() {
                        egui::CollapsingHeader::new(format!(
                            "Warnings ({}) / skipped ({})",
                            warnings.len(),
                            b.skipped.len()
                        ))
                        .show(ui, |ui| {
                            for w in warnings.iter().chain(b.skipped.iter()) {
                                ui.colored_label(WARN_COLOR, w);
                            }
                        });
                    }
                }
                ui.separator();
                egui::Grid::new("import_target_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Target folder:");
                        let folders = tree.folder_choices();
                        let current = state
                            .target
                            .and_then(|t| folders.iter().find(|(id, _)| *id == t))
                            .map(|(_, l)| l.clone())
                            .unwrap_or_else(|| "(root)".into());
                        egui::ComboBox::from_id_salt("import_target")
                            .selected_text(current)
                            .width(260.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut state.target, None, "(root)");
                                for (id, label) in &folders {
                                    ui.selectable_value(&mut state.target, Some(*id), label);
                                }
                            });
                        ui.end_row();
                        ui.label("Import into subfolder:");
                        ui.add(
                            egui::TextEdit::singleline(&mut state.subfolder)
                                .hint_text("optional, e.g. Imported/SecureCRT")
                                .desired_width(260.0),
                        );
                        ui.end_row();
                        ui.label("Duplicates:");
                        egui::ComboBox::from_id_salt("import_dupes")
                            .selected_text(state.policy.label())
                            .show_ui(ui, |ui| {
                                for p in DuplicatePolicy::ALL {
                                    ui.selectable_value(&mut state.policy, p, p.label());
                                }
                            });
                        ui.end_row();
                    });
                let selected = state
                    .bundle
                    .as_ref()
                    .map(|b| b.sessions().iter().filter(|s| s.selected).count())
                    .unwrap_or(0);
                if ui
                    .add_enabled(
                        selected > 0,
                        egui::Button::new(format!("Import {selected} session(s)")),
                    )
                    .clicked()
                {
                    do_import = true;
                }
            }

            if let Some(r) = &state.report {
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Imported {}, overwritten {}, renamed {}, skipped {}, jump hosts linked {}",
                        r.imported,
                        r.overwritten,
                        r.renamed,
                        r.skipped.len(),
                        r.resolved_jumps
                    ))
                    .strong(),
                );
                egui::ScrollArea::vertical()
                    .id_salt("import_report")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        for s in &r.skipped {
                            ui.label(format!("Skipped: {s}"));
                        }
                        for w in &r.warnings {
                            ui.colored_label(WARN_COLOR, w);
                        }
                    });
            }
            ui.separator();
            if ui.button("Close").clicked() {
                state.open = false;
            }
        });
    if !open {
        state.open = false;
    }
    if do_scan {
        scan(state, &imps);
    }
    if do_import && let Some(bundle) = state.bundle.clone() {
        let report = merge_bundle(tree, &bundle, state.target, &state.subfolder, state.policy);
        outcome = ImportOutcome::Imported(format!(
            "Imported {} session(s)",
            report.imported + report.overwritten
        ));
        state.report = Some(report);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_dialog_scans_previews_and_imports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Host alpha\n HostName a.example.com\nHost beta\n HostName b.example.com\n ProxyJump alpha\n",
        )
        .unwrap();
        let mut state = ImportDialogState::default();
        state.open_dialog();
        state.importer_idx = 1;
        state.path = dir.path().join("config").display().to_string();
        let imps = importers();
        scan(&mut state, &imps);
        assert!(state.error.is_none(), "{:?}", state.error);
        assert_eq!(state.bundle.as_ref().unwrap().session_count(), 2);

        let ctx = egui::Context::default();
        let mut tree = SessionTree::default();
        for _ in 0..2 {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                show_import_dialog(ui.ctx(), &mut state, &mut tree);
            });
            out.textures_delta.clear();
        }
        let bundle = state.bundle.clone().unwrap();
        let report = merge_bundle(&mut tree, &bundle, None, "Imported", state.policy);
        assert_eq!(report.imported, 2);
        assert_eq!(report.resolved_jumps, 1);
    }
}
