//! Extensible profile export framework (`File -> Export Profiles...`).
//!
//! A [ProfileExporter] turns selected sessions of a [SessionTree] into text. The UI lists
//! exporters from [exporters], previews the output, and saves it atomically.

use std::collections::HashSet;
use std::path::Path;

use uuid::Uuid;

use crate::config::{SessionNode, SessionTree};

pub mod ssh_config;

/// Which sessions to export.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum ExportScope {
    #[default]
    All,
    /// A folder and everything inside it.
    Folder(Uuid),
    /// Explicitly selected sessions.
    Selected(Vec<Uuid>),
}

/// Generated export.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportOutput {
    pub text: String,
    /// Sessions written.
    pub exported: usize,
    /// Non-exportable sessions, with the reason.
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
    /// Suggested file name.
    pub suggested_name: String,
}

pub trait ProfileExporter: Send + Sync {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;
    fn export(&self, tree: &SessionTree, scope: &ExportScope) -> ExportOutput;
}

pub fn exporters() -> Vec<Box<dyn ProfileExporter>> {
    vec![Box::new(ssh_config::SshConfigExporter)]
}

/// One session in tree order with its resolved config and path label.
pub struct ScopedSession {
    pub id: Uuid,
    pub name: String,
    pub path: String,
    pub config: crate::config::SessionConfig,
}

/// Sessions in `scope`, depth-first in tree order.
pub fn sessions_in_scope(tree: &SessionTree, scope: &ExportScope) -> Vec<ScopedSession> {
    fn walk(
        tree: &SessionTree,
        nodes: &[SessionNode],
        prefix: &str,
        inside: bool,
        scope: &ExportScope,
        out: &mut Vec<ScopedSession>,
    ) {
        for n in nodes {
            let path = if prefix.is_empty() {
                n.name().to_string()
            } else {
                format!("{prefix}/{}", n.name())
            };
            match n {
                SessionNode::Folder { id, children, .. } => {
                    let inside = inside
                        || matches!(scope, ExportScope::Folder(f) if f == id)
                        || matches!(scope, ExportScope::All);
                    walk(tree, children, &path, inside, scope, out);
                }
                SessionNode::Session { id, name, .. } => {
                    let include = match scope {
                        ExportScope::All => true,
                        ExportScope::Folder(_) => inside,
                        ExportScope::Selected(ids) => ids.contains(id),
                    };
                    if include && let Some((_, config)) = tree.resolve_session(*id) {
                        out.push(ScopedSession {
                            id: *id,
                            name: name.clone(),
                            path,
                            config,
                        });
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    let inside = matches!(scope, ExportScope::All);
    walk(tree, &tree.roots, "", inside, scope, &mut out);
    out
}

/// Every session id in a folder (recursively).
pub fn folder_session_ids(tree: &SessionTree, folder: Uuid) -> HashSet<Uuid> {
    sessions_in_scope(tree, &ExportScope::Folder(folder))
        .into_iter()
        .map(|s| s.id)
        .collect()
}

/// Writes `text` to `path` atomically (temp file + rename). Refuses to replace an existing
/// file unless `overwrite` is true.
pub fn write_atomic(path: &Path, text: &str, overwrite: bool) -> Result<(), String> {
    use std::io::Write;
    if path.exists() && !overwrite {
        return Err(format!("{} already exists", path.display()));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".into());
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    Ok(())
}
