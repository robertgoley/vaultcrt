//! Extensible profile import framework (`File -> Import Profiles...`).
//!
//! A [ProfileImporter] reads an external profile source (read-only) and returns an
//! [ImportBundle]: a folder/session tree plus warnings and skipped items. The UI lists the
//! importers from [importers], shows a preview, and merges the chosen items into the
//! [SessionTree] with [merge_bundle]. New formats only need a new ProfileImporter.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::config::{JumpHostEntry, SessionNode, SessionOverride, SessionTree};

pub mod algorithms;
pub mod securecrt;
pub mod ssh_config;

/// A session discovered in an external source.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportedSession {
    pub name: String,
    /// Path of this session inside the imported tree (`Folder/Sub/Name`).
    pub path: String,
    /// Source identifier (file path or alias) for messages.
    pub source: String,
    pub overrides: SessionOverride,
    /// Jump hosts referenced by name/path in the source; resolved to session ids on merge.
    pub jump_refs: Vec<JumpRef>,
    pub warnings: Vec<String>,
    /// Included in the import (preview checkbox).
    pub selected: bool,
}

/// A jump host reference from the source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JumpRef {
    /// Another imported session, by its path inside the imported tree.
    ImportedPath(String),
    /// Another imported session, by name/alias.
    ImportedName(String),
    /// Raw `[user@]host[:port]` spec.
    Spec(String),
}

/// Warning for an imported -L/-D forward on a non-loopback address, which stays subject
/// to the per-forward opt-in.
fn non_loopback_warning(rule: &crate::config::PortForward) -> String {
    format!(
        "port forward {} listens on a non-loopback address; it will not start until you allow non-loopback binding for it",
        rule.describe()
    )
}

#[derive(Clone, Debug, PartialEq)]
pub enum ImportedNode {
    Folder {
        name: String,
        defaults: SessionOverride,
        children: Vec<ImportedNode>,
    },
    Session(Box<ImportedSession>),
}

/// Result of reading an external profile source.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportBundle {
    pub format: String,
    pub source: String,
    pub roots: Vec<ImportedNode>,
    pub warnings: Vec<String>,
    pub skipped: Vec<String>,
}

impl ImportBundle {
    pub fn session_count(&self) -> usize {
        fn count(nodes: &[ImportedNode]) -> usize {
            nodes
                .iter()
                .map(|n| match n {
                    ImportedNode::Folder { children, .. } => count(children),
                    ImportedNode::Session(_) => 1,
                })
                .sum()
        }
        count(&self.roots)
    }

    pub fn sessions(&self) -> Vec<&ImportedSession> {
        fn walk<'a>(nodes: &'a [ImportedNode], out: &mut Vec<&'a ImportedSession>) {
            for n in nodes {
                match n {
                    ImportedNode::Folder { children, .. } => walk(children, out),
                    ImportedNode::Session(s) => out.push(s),
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.roots, &mut out);
        out
    }

    pub fn sessions_mut(&mut self) -> Vec<&mut ImportedSession> {
        fn walk<'a>(nodes: &'a mut [ImportedNode], out: &mut Vec<&'a mut ImportedSession>) {
            for n in nodes {
                match n {
                    ImportedNode::Folder { children, .. } => walk(children, out),
                    ImportedNode::Session(s) => out.push(s),
                }
            }
        }
        let mut out = Vec::new();
        walk(&mut self.roots, &mut out);
        out
    }

    /// All warnings: bundle-level plus per-session.
    pub fn all_warnings(&self) -> Vec<String> {
        let mut out = self.warnings.clone();
        for s in self.sessions() {
            for w in &s.warnings {
                out.push(format!("{}: {w}", s.path));
            }
        }
        out
    }
}

/// What the user pointed the importer at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    File,
    Directory,
    FileOrDirectory,
}

/// An external profile format reader.
pub trait ProfileImporter: Send + Sync {
    /// Stable identifier (`securecrt`, `ssh_config`).
    fn id(&self) -> &'static str;
    /// Name shown in the format selector.
    fn label(&self) -> &'static str;
    /// Short hint about what to pick.
    fn source_hint(&self) -> &'static str;
    fn source_kind(&self) -> SourceKind;
    /// Suggested default source path, if any.
    fn default_source(&self) -> Option<PathBuf> {
        None
    }
    /// Reads `path` without modifying it.
    fn import(&self, path: &Path) -> Result<ImportBundle, String>;
}

/// Built-in importers, in display order.
pub fn importers() -> Vec<Box<dyn ProfileImporter>> {
    vec![
        Box::new(securecrt::SecureCrtImporter),
        Box::new(ssh_config::SshConfigImporter),
    ]
}

/// How to handle an imported session whose name already exists in the target folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DuplicatePolicy {
    /// Keep the existing session and do not import the duplicate.
    #[default]
    Skip,
    /// Import under a new name (`name (2)`, `name (3)`, ...).
    Rename,
    /// Replace the existing session's settings (keeping its id so references survive).
    Overwrite,
}

impl DuplicatePolicy {
    pub const ALL: [DuplicatePolicy; 3] = [
        DuplicatePolicy::Skip,
        DuplicatePolicy::Rename,
        DuplicatePolicy::Overwrite,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DuplicatePolicy::Skip => "Skip duplicates",
            DuplicatePolicy::Rename => "Rename duplicates",
            DuplicatePolicy::Overwrite => "Overwrite duplicates",
        }
    }
}

/// Summary of a merge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    pub overwritten: usize,
    pub renamed: usize,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
    /// Jump host references resolved to imported/existing sessions.
    pub resolved_jumps: usize,
    /// Paths of imported sessions whose jump-host chain forms a cycle (kept, flagged for user).
    pub jump_cycle_sessions: Vec<String>,
}

fn locate_children(nodes: &[SessionNode], fid: Uuid) -> Option<&[SessionNode]> {
    for n in nodes {
        if let SessionNode::Folder { id, children, .. } = n {
            if *id == fid {
                return Some(children);
            }
            if let Some(f) = locate_children(children, fid) {
                return Some(f);
            }
        }
    }
    None
}

fn children_of_mut(
    nodes: &mut Vec<SessionNode>,
    folder: Option<Uuid>,
) -> Option<&mut Vec<SessionNode>> {
    let Some(fid) = folder else {
        return Some(nodes);
    };
    for n in nodes.iter_mut() {
        if let SessionNode::Folder { id, children, .. } = n {
            if *id == fid {
                return Some(children);
            }
            if let Some(found) = children_of_mut(children, Some(fid)) {
                return Some(found);
            }
        }
    }
    None
}

fn siblings(tree: &SessionTree, folder: Option<Uuid>) -> &[SessionNode] {
    match folder {
        None => &tree.roots,
        Some(fid) => locate_children(&tree.roots, fid).unwrap_or(&[]),
    }
}

fn find_folder(tree: &SessionTree, parent: Option<Uuid>, name: &str) -> Option<Uuid> {
    siblings(tree, parent).iter().find_map(|n| match n {
        SessionNode::Folder { id, name: n, .. } if n.eq_ignore_ascii_case(name) => Some(*id),
        _ => None,
    })
}

fn ensure_folder(tree: &mut SessionTree, parent: Option<Uuid>, name: &str) -> Option<Uuid> {
    if let Some(id) = find_folder(tree, parent, name) {
        return Some(id);
    }
    let id = Uuid::new_v4();
    let node = SessionNode::Folder {
        id,
        name: name.to_string(),
        defaults: SessionOverride::default(),
        children: Vec::new(),
    };
    match children_of_mut(&mut tree.roots, parent) {
        Some(list) => list.push(node),
        None => tree.roots.push(node),
    }
    Some(id)
}

fn unique_name(existing: &[String], base: &str) -> String {
    let mut n = 2;
    loop {
        let candidate = format!("{base} ({n})");
        if !existing.iter().any(|e| e.eq_ignore_ascii_case(&candidate)) {
            return candidate;
        }
        n += 1;
    }
}

/// Folder that receives jump-host sessions created for inline hops.
pub const IMPORTED_JUMP_HOSTS_FOLDER: &str = "Imported jump hosts";

/// Finds or creates the jump-host session for an inline hop in the top-level
/// "Imported jump hosts" folder. One session per unique user, host and port; an existing
/// session with the same host, port and user (including from an earlier import) is reused.
fn imported_jump_session(
    tree: &mut SessionTree,
    hop: &ssh_config::JumpHopSpec,
    report: &mut ImportReport,
) -> Uuid {
    let folder = ensure_folder(tree, None, IMPORTED_JUMP_HOSTS_FOLDER);
    let port = hop.port.unwrap_or(22);
    let user = hop.user.clone().unwrap_or_default();
    let children = match children_of_mut(&mut tree.roots, folder) {
        Some(list) => list,
        None => &mut tree.roots,
    };
    for node in children.iter() {
        if let SessionNode::Session { id, overrides, .. } = node
            && overrides.host.as_deref() == Some(hop.host.as_str())
            && overrides.port.unwrap_or(22) == port
            && overrides.username.clone().unwrap_or_default() == user
            && overrides
                .protocol
                .unwrap_or(crate::traits::ProtocolKind::Ssh2)
                == crate::traits::ProtocolKind::Ssh2
        {
            return *id;
        }
    }
    let base = hop.to_spec();
    let names: Vec<String> = children
        .iter()
        .map(|n| match n {
            SessionNode::Session { name, .. } | SessionNode::Folder { name, .. } => name.clone(),
        })
        .collect();
    let name = if names.iter().any(|n| n.eq_ignore_ascii_case(&base)) {
        unique_name(&names, &base)
    } else {
        base
    };
    let id = Uuid::new_v4();
    children.push(SessionNode::Session {
        id,
        name: name.clone(),
        overrides: SessionOverride {
            protocol: Some(crate::traits::ProtocolKind::Ssh2),
            host: Some(hop.host.clone()),
            port: Some(port),
            username: hop.user.clone(),
            ..Default::default()
        },
    });
    report.imported += 1;
    report.warnings.push(format!(
        "created jump host session \"{IMPORTED_JUMP_HOSTS_FOLDER}/{name}\" for inline hop {}",
        hop.to_spec()
    ));
    id
}

struct Pending {
    id: Uuid,
    path: String,
    refs: Vec<JumpRef>,
}

/// Merges the selected sessions of `bundle` into `tree` under `target` (optionally inside a
/// new/existing subfolder path `subfolder`). Existing folders with the same name are reused.
pub fn merge_bundle(
    tree: &mut SessionTree,
    bundle: &ImportBundle,
    target: Option<Uuid>,
    subfolder: &str,
    policy: DuplicatePolicy,
) -> ImportReport {
    let mut report = ImportReport {
        warnings: bundle.all_warnings(),
        skipped: bundle.skipped.clone(),
        ..Default::default()
    };
    let mut root = target;
    for part in subfolder
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        root = ensure_folder(tree, root, part);
    }

    let mut pending: Vec<Pending> = Vec::new();
    let mut by_path: HashMap<String, Uuid> = HashMap::new();

    merge_nodes(
        tree,
        &bundle.roots,
        root,
        policy,
        &mut report,
        &mut pending,
        &mut by_path,
    );

    // Resolve jump references now that every imported session has an id.
    let mut by_name: HashMap<String, Vec<Uuid>> = HashMap::new();
    for (path, id) in &by_path {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        by_name.entry(name).or_default().push(*id);
    }
    for p in pending {
        let mut entries = Vec::new();
        for r in &p.refs {
            let (found, label, keep_spec) = match r {
                JumpRef::Spec(spec) => {
                    // Link a ProxyJump hop to the imported session with that alias only when
                    // the hop's user and port are unset or equal to that session's.
                    let mut linked = None;
                    if let Some(hop) = ssh_config::parse_jump_hop(spec)
                        && let Some(&id) = by_path.get(&hop.host)
                        && id != p.id
                        && let Some((_, target)) = tree.resolve_session(id)
                    {
                        let user_ok = hop.user.as_ref().is_none_or(|u| *u == target.username);
                        let port_ok = hop.port.is_none_or(|port| port == target.port);
                        if user_ok && port_ok {
                            linked = Some(id);
                        } else {
                            report.warnings.push(format!(
                                "{}: jump host {spec} overrides the user or port of \"{}\"; kept as an inline hop",
                                p.path, hop.host
                            ));
                        }
                    }
                    match linked {
                        Some(id) => {
                            entries.push(JumpHostEntry::Session { session_id: id });
                            report.resolved_jumps += 1;
                        }
                        // Opt-in fallback: keep the inline hop so connect time resolves it
                        // through ~/.ssh/config.
                        None if tree.preferences.resolve_inline_jumps_via_ssh_config => {
                            entries.push(JumpHostEntry::Spec { spec: spec.clone() });
                        }
                        None => match ssh_config::parse_jump_hop(spec) {
                            Some(hop) if hop.host != p.path => {
                                let id = imported_jump_session(tree, &hop, &mut report);
                                entries.push(JumpHostEntry::Session { session_id: id });
                                report.resolved_jumps += 1;
                            }
                            _ => entries.push(JumpHostEntry::Spec { spec: spec.clone() }),
                        },
                    }
                    continue;
                }
                JumpRef::ImportedPath(path) => {
                    let key = path.trim_matches('/').replace('\\', "/");
                    let leaf = key.rsplit('/').next().unwrap_or(&key).to_string();
                    let found = by_path
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                        .map(|(_, id)| *id)
                        .or_else(|| {
                            by_name
                                .get(&leaf.to_ascii_lowercase())
                                .filter(|v| v.len() == 1)
                                .map(|v| v[0])
                        })
                        .or_else(|| tree.find_session_by_name(&leaf));
                    (found, key, true)
                }
                JumpRef::ImportedName(name) => {
                    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name).to_string();
                    let found = by_name
                        .get(&leaf.to_ascii_lowercase())
                        .filter(|v| v.len() == 1)
                        .map(|v| v[0])
                        .or_else(|| tree.find_session_by_name(&leaf));
                    (found, name.clone(), false)
                }
            };
            match found {
                Some(id) if id != p.id => {
                    entries.push(JumpHostEntry::Session { session_id: id });
                    report.resolved_jumps += 1;
                }
                Some(_) => report
                    .warnings
                    .push(format!("{}: jump host refers to itself; ignored", p.path)),
                None => {
                    entries.push(JumpHostEntry::Spec {
                        spec: label.clone(),
                    });
                    if keep_spec {
                        report.warnings.push(format!(
                            "{}: jump host session \"{label}\" not found; kept as a raw spec",
                            p.path
                        ));
                    }
                }
            }
        }
        if let Some(SessionNode::Session { overrides, .. }) = tree.find_node_mut(p.id) {
            overrides.jump_hosts = Some(entries);
            overrides.proxy_jump = None;
        }
    }

    let mut ids: Vec<Uuid> = by_path.values().copied().collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        if let Some((_, cfg)) = tree.resolve_session(id)
            && let Err(e) = tree.resolve_jump_chain(Some(id), &cfg)
        {
            let path = tree.node_path(id).unwrap_or_default();
            if matches!(e, crate::config::JumpHostError::Cycle { .. }) {
                report.jump_cycle_sessions.push(path.clone());
            }
            report.warnings.push(format!(
                "{path}: jump host chain problem: {e}"
            ));
        }
    }
    report
}

#[allow(clippy::too_many_arguments)]
fn merge_nodes(
    tree: &mut SessionTree,
    nodes: &[ImportedNode],
    folder: Option<Uuid>,
    policy: DuplicatePolicy,
    report: &mut ImportReport,
    pending: &mut Vec<Pending>,
    by_path: &mut HashMap<String, Uuid>,
) {
    for node in nodes {
        match node {
            ImportedNode::Folder {
                name,
                defaults,
                children,
            } => {
                fn any(nodes: &[ImportedNode]) -> bool {
                    nodes.iter().any(|n| match n {
                        ImportedNode::Folder { children, .. } => any(children),
                        ImportedNode::Session(s) => s.selected,
                    })
                }
                if !any(children) {
                    continue;
                }
                let id = ensure_folder(tree, folder, name);
                if *defaults != SessionOverride::default()
                    && let Some(fid) = id
                    && let Some(SessionNode::Folder {
                        defaults: existing, ..
                    }) = tree.find_node_mut(fid)
                    && *existing == SessionOverride::default()
                {
                    *existing = defaults.clone();
                }
                merge_nodes(tree, children, id, policy, report, pending, by_path);
            }
            ImportedNode::Session(s) => {
                if !s.selected {
                    report.skipped.push(format!("{} (deselected)", s.path));
                    continue;
                }
                let existing: Vec<(Uuid, String, bool)> = siblings(tree, folder)
                    .iter()
                    .map(|n| {
                        (
                            n.id(),
                            n.name().to_string(),
                            matches!(n, SessionNode::Session { .. }),
                        )
                    })
                    .collect();
                let dup = existing
                    .iter()
                    .find(|(_, n, _)| n.eq_ignore_ascii_case(&s.name))
                    .cloned();
                let mut name = s.name.clone();
                let mut overwrite_id = None;
                if let Some((id, _, is_session)) = dup {
                    match policy {
                        DuplicatePolicy::Skip => {
                            report.skipped.push(format!("{} (already exists)", s.path));
                            if is_session {
                                by_path.insert(s.path.clone(), id);
                            }
                            continue;
                        }
                        DuplicatePolicy::Rename => {
                            let names: Vec<String> =
                                existing.iter().map(|(_, n, _)| n.clone()).collect();
                            name = unique_name(&names, &s.name);
                            report.renamed += 1;
                        }
                        DuplicatePolicy::Overwrite if is_session => {
                            overwrite_id = Some(id);
                        }
                        DuplicatePolicy::Overwrite => {
                            let names: Vec<String> =
                                existing.iter().map(|(_, n, _)| n.clone()).collect();
                            name = unique_name(&names, &s.name);
                            report.renamed += 1;
                            report.warnings.push(format!(
                                "{}: a folder with that name exists; imported as {name}",
                                s.path
                            ));
                        }
                    }
                }
                let id = if let Some(id) = overwrite_id {
                    if let Some(SessionNode::Session { overrides, .. }) = tree.find_node_mut(id) {
                        *overrides = s.overrides.clone();
                    }
                    report.overwritten += 1;
                    id
                } else {
                    let id = Uuid::new_v4();
                    let new_node = SessionNode::Session {
                        id,
                        name,
                        overrides: s.overrides.clone(),
                    };
                    match children_of_mut(&mut tree.roots, folder) {
                        Some(list) => list.push(new_node),
                        None => tree.roots.push(new_node),
                    }
                    report.imported += 1;
                    id
                };
                by_path.insert(s.path.clone(), id);
                if !s.jump_refs.is_empty() {
                    pending.push(Pending {
                        id,
                        path: s.path.clone(),
                        refs: s.jump_refs.clone(),
                    });
                }
            }
        }
    }
}

/// Expands a leading `~` to the home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    let path = path.trim();
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(rest)
    } else if path == "~" {
        dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
    } else {
        PathBuf::from(path)
    }
}
