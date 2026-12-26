//! OpenSSH `ssh_config` exporter.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::config::{ForwardKind, JumpHostEntry, PortForward, SessionTree};
use crate::traits::ProtocolKind;

use super::{ExportOutput, ExportScope, ProfileExporter, ScopedSession, sessions_in_scope};

pub struct SshConfigExporter;

impl ProfileExporter for SshConfigExporter {
    fn id(&self) -> &'static str {
        "ssh_config"
    }

    fn label(&self) -> &'static str {
        "OpenSSH ssh_config"
    }

    fn export(&self, tree: &SessionTree, scope: &ExportScope) -> ExportOutput {
        export_ssh_config(tree, scope)
    }
}

/// Turns a session name into a valid `Host` alias: whitespace becomes `_`, and characters
/// that are special in ssh patterns or separate tokens (`* ? ! # " ' =`, control chars) are
/// replaced with `_`.
pub fn sanitize_alias(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        if c.is_whitespace()
            || matches!(c, '*' | '?' | '!' | '#' | '"' | '\'' | '=' | '/' | '\\')
            || c.is_control()
        {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    if out.is_empty() {
        out.push_str("session");
    }
    out
}

fn quote(value: &str) -> String {
    if value.chars().any(char::is_whitespace) || value.contains('"') {
        format!("\"{}\"", value.replace('"', ""))
    } else {
        value.to_string()
    }
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn forward_lines(f: &PortForward) -> Option<String> {
    let bind = f.bind_host_or_loopback();
    let listen = if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]:{}", f.bind_port)
    } else {
        format!("{bind}:{}", f.bind_port)
    };
    Some(match f.kind {
        ForwardKind::Local => format!(
            "    LocalForward {listen} {}",
            host_port(&f.target_host, f.target_port)
        ),
        ForwardKind::Remote => format!(
            "    RemoteForward {listen} {}",
            host_port(&f.target_host, f.target_port)
        ),
        ForwardKind::Dynamic => format!("    DynamicForward {listen}"),
    })
}

/// Exports SSH2 sessions in `scope` as `ssh_config` `Host` blocks.
pub fn export_ssh_config(tree: &SessionTree, scope: &ExportScope) -> ExportOutput {
    let mut out = ExportOutput {
        suggested_name: "vaultcrt_ssh_config".into(),
        ..Default::default()
    };
    let scoped = sessions_in_scope(tree, scope);
    let mut ssh: Vec<&ScopedSession> = Vec::new();
    for s in &scoped {
        if s.config.protocol == ProtocolKind::Ssh2 {
            ssh.push(s);
        } else {
            out.skipped.push(format!(
                "{} ({:?} sessions are not exported to ssh_config)",
                s.path, s.config.protocol
            ));
        }
    }

    // Assign aliases: scoped sessions first, then jump-host sessions outside the scope.
    let mut alias_of: HashMap<Uuid, String> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let assign = |id: Uuid,
                  name: &str,
                  alias_of: &mut HashMap<Uuid, String>,
                  used: &mut HashSet<String>,
                  warnings: &mut Vec<String>| {
        if alias_of.contains_key(&id) {
            return;
        }
        let base = sanitize_alias(name);
        let mut alias = base.clone();
        let mut n = 2;
        while used.contains(&alias.to_ascii_lowercase()) {
            alias = format!("{base}_{n}");
            n += 1;
        }
        if alias != name {
            warnings.push(format!("session \"{name}\" exported as Host {alias}"));
        }
        used.insert(alias.to_ascii_lowercase());
        alias_of.insert(id, alias);
    };
    for s in &ssh {
        assign(s.id, &s.name, &mut alias_of, &mut used, &mut out.warnings);
    }

    // Jump hosts referenced by exported sessions are exported too (even outside the scope),
    // so ProxyJump aliases resolve.
    let mut extra: Vec<(Uuid, String, crate::config::SessionConfig)> = Vec::new();
    let mut queue: Vec<Uuid> = ssh.iter().map(|s| s.id).collect();
    let mut visited: HashSet<Uuid> = queue.iter().copied().collect();
    while let Some(id) = queue.pop() {
        let Some((_, cfg)) = tree.resolve_session(id) else {
            continue;
        };
        for entry in SessionTree::effective_jump_entries(&cfg) {
            if let JumpHostEntry::Session { session_id } = entry
                && visited.insert(session_id)
                && let Some((name, hop)) = tree.resolve_session(session_id)
                && hop.protocol == ProtocolKind::Ssh2
            {
                assign(
                    session_id,
                    &name,
                    &mut alias_of,
                    &mut used,
                    &mut out.warnings,
                );
                extra.push((session_id, name, hop));
                queue.push(session_id);
            }
        }
    }
    extra.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));

    let mut text = String::from("# Exported by VaultCRT\n");
    let mut blocks: Vec<(Uuid, String, crate::config::SessionConfig, String)> = ssh
        .iter()
        .map(|s| (s.id, s.name.clone(), s.config.clone(), s.path.clone()))
        .collect();
    for (id, name, cfg) in extra {
        let path = tree.node_path(id).unwrap_or_else(|| name.clone());
        out.warnings.push(format!(
            "jump host {path} is outside the export scope and was included"
        ));
        blocks.push((id, name, cfg, path));
    }

    for (id, _name, cfg, path) in blocks {
        let alias = alias_of
            .get(&id)
            .cloned()
            .unwrap_or_else(|| "session".into());
        text.push('\n');
        text.push_str(&format!("Host {alias}\n"));
        let host = cfg.host.trim();
        if host.is_empty() {
            out.warnings.push(format!("{path}: empty hostname"));
        } else if host != alias {
            text.push_str(&format!("    HostName {}\n", quote(host)));
        }
        if cfg.port != 22 {
            text.push_str(&format!("    Port {}\n", cfg.port));
        }
        if !cfg.username.trim().is_empty() {
            text.push_str(&format!("    User {}\n", quote(cfg.username.trim())));
        }
        if let Some(idf) = cfg
            .identity_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            text.push_str(&format!("    IdentityFile {}\n", quote(idf)));
        }
        let mut hops = Vec::new();
        for entry in SessionTree::effective_jump_entries(&cfg) {
            match entry {
                JumpHostEntry::Spec { spec } => {
                    let spec = spec.trim();
                    if !spec.is_empty() {
                        hops.push(spec.to_string());
                    }
                }
                JumpHostEntry::Session { session_id } => {
                    if let Some(a) = alias_of.get(&session_id) {
                        hops.push(a.clone());
                    } else {
                        out.warnings.push(format!(
                            "{path}: jump host session could not be exported; omitted"
                        ));
                    }
                }
            }
        }
        if !hops.is_empty() {
            text.push_str(&format!("    ProxyJump {}\n", hops.join(",")));
        }
        for f in &cfg.forwards {
            if let Some(line) = forward_lines(f) {
                text.push_str(&line);
                text.push('\n');
            }
        }
        if cfg.keepalive_secs > 0 {
            text.push_str(&format!("    ServerAliveInterval {}\n", cfg.keepalive_secs));
        }
        out.exported += 1;
    }
    out.text = text;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SessionNode, SessionOverride};
    use crate::import::ssh_config::SshConfigImporter;
    use crate::import::{DuplicatePolicy, ProfileImporter, merge_bundle};

    fn session(name: &str, o: SessionOverride) -> SessionNode {
        SessionNode::Session {
            id: Uuid::new_v4(),
            name: name.into(),
            overrides: o,
        }
    }

    #[test]
    fn sanitizes_aliases() {
        assert_eq!(sanitize_alias("web 1"), "web_1");
        assert_eq!(sanitize_alias("a*b?c"), "a_b_c");
        assert_eq!(sanitize_alias("  "), "session");
    }

    #[test]
    fn exports_nested_folders_jumps_and_forwards_and_round_trips() {
        let mut tree = SessionTree::default();
        tree.roots.clear();
        let bastion = session(
            "bastion",
            SessionOverride {
                host: Some("bastion.example.com".into()),
                port: Some(2222),
                username: Some("ops".into()),
                identity_file: Some("~/.ssh/id_ed25519".into()),
                ..Default::default()
            },
        );
        let bastion_id = bastion.id();
        let app = session(
            "app server",
            SessionOverride {
                host: Some("10.0.0.5".into()),
                jump_hosts: Some(vec![JumpHostEntry::Session {
                    session_id: bastion_id,
                }]),
                forwards: Some(vec![
                    PortForward {
                        kind: ForwardKind::Local,
                        bind_host: "127.0.0.1".into(),
                        bind_port: 8080,
                        target_host: "localhost".into(),
                        target_port: 80,
                        enabled: true,
                    },
                    PortForward {
                        kind: ForwardKind::Remote,
                        bind_host: "127.0.0.1".into(),
                        bind_port: 9000,
                        target_host: "localhost".into(),
                        target_port: 9001,
                        enabled: true,
                    },
                    PortForward {
                        kind: ForwardKind::Dynamic,
                        bind_host: "127.0.0.1".into(),
                        bind_port: 1080,
                        target_host: String::new(),
                        target_port: 0,
                        enabled: true,
                    },
                ]),
                ..Default::default()
            },
        );
        let app_id = app.id();
        let db = session(
            "app server",
            SessionOverride {
                host: Some("10.0.0.6".into()),
                jump_hosts: Some(vec![JumpHostEntry::Session { session_id: app_id }]),
                ..Default::default()
            },
        );
        let telnet = session(
            "console",
            SessionOverride {
                protocol: Some(ProtocolKind::Telnet),
                host: Some("console".into()),
                ..Default::default()
            },
        );
        tree.roots.push(bastion);
        tree.roots.push(SessionNode::Folder {
            id: Uuid::new_v4(),
            name: "Prod".into(),
            defaults: SessionOverride::default(),
            children: vec![app, db, telnet],
        });

        let out = export_ssh_config(&tree, &ExportScope::All);
        assert_eq!(out.exported, 3);
        assert_eq!(out.skipped.len(), 1);
        assert!(out.text.contains("Host bastion\n"), "{}", out.text);
        assert!(out.text.contains("Host app_server\n"), "{}", out.text);
        assert!(out.text.contains("Host app_server_2\n"), "{}", out.text);
        assert!(out.text.contains("ProxyJump bastion\n"), "{}", out.text);
        assert!(out.text.contains("ProxyJump app_server\n"), "{}", out.text);
        assert!(
            out.text
                .contains("LocalForward 127.0.0.1:8080 localhost:80")
        );
        assert!(
            out.text
                .contains("RemoteForward 127.0.0.1:9000 localhost:9001")
        );
        assert!(out.text.contains("DynamicForward 127.0.0.1:1080"));
        assert!(out.text.contains("Port 2222"));
        assert!(!out.text.to_lowercase().contains("password"));

        // Folder scope: Prod only, but bastion jump host is pulled in.
        let prod = tree.roots[1].id();
        let scoped = export_ssh_config(&tree, &ExportScope::Folder(prod));
        assert!(scoped.text.contains("Host bastion\n"), "{}", scoped.text);
        assert!(
            scoped
                .warnings
                .iter()
                .any(|w| w.contains("outside the export scope"))
        );

        // Round trip: export -> import -> compare.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        crate::export::write_atomic(&path, &out.text, false).unwrap();
        assert!(crate::export::write_atomic(&path, &out.text, false).is_err());
        let bundle = SshConfigImporter.import(&path).unwrap();
        assert_eq!(bundle.session_count(), 3);
        let mut imported = SessionTree::default();
        imported.roots.clear();
        let report = merge_bundle(&mut imported, &bundle, None, "", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 3);
        let id = imported.find_session_by_name("app_server").unwrap();
        let (_, cfg) = imported.resolve_session(id).unwrap();
        assert_eq!(cfg.host, "10.0.0.5");
        assert_eq!(cfg.forwards.len(), 3);
        assert!(matches!(cfg.jump_hosts[0], JumpHostEntry::Session { .. }));
        let chain = imported.resolve_jump_chain(Some(id), &cfg).unwrap();
        assert_eq!(chain.len(), 1);
        let db_id = imported.find_session_by_name("app_server_2").unwrap();
        let (_, db_cfg) = imported.resolve_session(db_id).unwrap();
        let chain = imported.resolve_jump_chain(Some(db_id), &db_cfg).unwrap();
        assert_eq!(chain.len(), 2, "multi-hop chain preserved");

        // import -> export -> import stability.
        let again = export_ssh_config(&imported, &ExportScope::All);
        std::fs::write(&path, &again.text).unwrap();
        let bundle2 = SshConfigImporter.import(&path).unwrap();
        assert_eq!(bundle2.session_count(), 3);
    }
}
