//! OpenSSH `ssh_config` importer: concrete `Host` aliases become native SSH2 sessions.
//!
//! Wildcard-only patterns (`Host *`) never become sessions but still supply defaults, as in
//! `ssh`. `Include` files are followed with bounded depth and file count, resolved relative to
//! the imported file's directory (or `~/.ssh`), and only regular files are read.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::config::{ForwardKind, PortForward, SessionOverride};
use crate::traits::ProtocolKind;

use super::{
    ImportBundle, ImportedNode, ImportedSession, JumpRef, ProfileImporter, SourceKind, expand_tilde,
};

pub struct SshConfigImporter;

impl ProfileImporter for SshConfigImporter {
    fn id(&self) -> &'static str {
        "ssh_config"
    }

    fn label(&self) -> &'static str {
        "OpenSSH ssh_config (Host aliases)"
    }

    fn source_hint(&self) -> &'static str {
        "Pick an OpenSSH client config file, e.g. ~/.ssh/config"
    }

    fn source_kind(&self) -> SourceKind {
        SourceKind::File
    }

    fn default_source(&self) -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(".ssh").join("config"))
    }

    fn import(&self, path: &Path) -> Result<ImportBundle, String> {
        let path = expand_tilde(&path.to_string_lossy());
        if !path.is_file() {
            return Err(format!("{} is not a file", path.display()));
        }
        let mut bundle = ImportBundle {
            format: self.id().into(),
            source: path.display().to_string(),
            ..Default::default()
        };
        let mut blocks = vec![Block::default()];
        let mut budget = 64usize;
        read_into(&path, &mut blocks, 0, &mut budget, &mut bundle.warnings)?;
        let hosts = resolve(&blocks);
        for h in hosts {
            bundle
                .roots
                .push(ImportedNode::Session(Box::new(session_from_host(&h))));
        }
        if bundle.roots.is_empty() {
            bundle.warnings.push(
                "No concrete Host aliases found (wildcard-only Host blocks are defaults)".into(),
            );
        }
        Ok(bundle)
    }
}

#[derive(Debug, Default)]
struct Block {
    patterns: Vec<String>,
    is_match: bool,
    options: Vec<(String, Vec<String>)>,
}

const MAX_FILE_BYTES: u64 = 1024 * 1024;

fn read_into(
    path: &Path,
    blocks: &mut Vec<Block>,
    depth: usize,
    budget: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} is not a regular config file", path.display()));
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
    parse_text(&text, &base, blocks, depth, budget, warnings);
    Ok(())
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let idx = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let key = line[..idx].to_ascii_lowercase();
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    Some((key, split_args(rest)))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn expand_include(arg: &str, base: &Path) -> Vec<PathBuf> {
    let path = if arg.starts_with('~') {
        expand_tilde(arg)
    } else if Path::new(arg).is_absolute() {
        PathBuf::from(arg)
    } else {
        // Relative Include paths are relative to ~/.ssh for the user config; for an imported
        // file, also try the file's own directory first.
        let local = base.join(arg);
        if local.exists()
            || local
                .parent()
                .is_some_and(|d| d.exists() && arg.contains(['*', '?']))
        {
            local
        } else {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".ssh")
                .join(arg)
        }
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !name.contains(['*', '?']) {
        return vec![path];
    }
    let Some(dir) = path.parent() else {
        return vec![];
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .is_some_and(|n| glob_match(&name, &n.to_string_lossy()))
        })
        .collect();
    files.sort();
    files
}

fn parse_text(
    text: &str,
    base: &Path,
    blocks: &mut Vec<Block>,
    depth: usize,
    budget: &mut usize,
    warnings: &mut Vec<String>,
) {
    for line in text.trim_start_matches('\u{feff}').lines() {
        let Some((key, args)) = split_line(line) else {
            continue;
        };
        match key.as_str() {
            "host" => blocks.push(Block {
                patterns: args,
                ..Default::default()
            }),
            "match" => blocks.push(Block {
                is_match: true,
                ..Default::default()
            }),
            "include" if depth < 8 => {
                if blocks.last().is_some_and(|b| b.is_match) {
                    continue;
                }
                let enclosing = blocks.last().map(|b| (b.patterns.clone(), b.is_match));
                let before = blocks.len();
                'inc: for arg in &args {
                    for file in expand_include(arg, base) {
                        if *budget == 0 {
                            warnings
                                .push("Include limit reached; remaining includes skipped".into());
                            break 'inc;
                        }
                        *budget -= 1;
                        if let Err(e) = read_into(&file, blocks, depth + 1, budget, warnings) {
                            warnings.push(format!("Include {arg}: {e}"));
                        }
                    }
                }
                if blocks.len() > before
                    && let Some((patterns, is_match)) = enclosing
                {
                    blocks.push(Block {
                        patterns,
                        is_match,
                        options: Vec::new(),
                    });
                }
            }
            "include" => warnings.push("Include nesting too deep; skipped".into()),
            _ => {
                if let Some(block) = blocks.last_mut()
                    && !args.is_empty()
                {
                    block.options.push((key, args));
                }
            }
        }
    }
}

fn block_matches(block: &Block, alias: &str) -> bool {
    if block.is_match {
        return false;
    }
    if block.patterns.is_empty() {
        return true;
    }
    let mut matched = false;
    for pat in &block.patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match(neg, alias) {
                return false;
            }
        } else if glob_match(pat, alias) {
            matched = true;
        }
    }
    matched
}

/// One resolved alias.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedHost {
    pub alias: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_jump: Vec<String>,
    pub forwards: Vec<PortForward>,
}

fn forward(key: &str, args: &[String]) -> Option<PortForward> {
    let port_of =
        |s: &str| -> Option<u16> { s.rsplit(':').next()?.parse::<u16>().ok().filter(|&p| p > 0) };
    let listen_port = port_of(args.first()?)?;
    let listen_spec = args.first()?.as_str();
    let bind_host = match listen_spec.rsplit_once(':') {
        Some((bind, _)) if !bind.is_empty() => {
            let b = bind.trim_start_matches('[').trim_end_matches(']');
            if b == "*" {
                "0.0.0.0".to_string()
            } else {
                b.to_string()
            }
        }
        _ => "127.0.0.1".to_string(),
    };
    if key == "dynamicforward" {
        return Some(PortForward {
            kind: ForwardKind::Dynamic,
            bind_host,
            bind_port: listen_port,
            target_host: String::new(),
            target_port: 0,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        });
    }
    let target = args.get(1)?;
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    let target_port = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    Some(PortForward {
        kind: if key == "localforward" {
            ForwardKind::Local
        } else {
            ForwardKind::Remote
        },
        bind_host,
        bind_port: listen_port,
        target_host: host.to_string(),
        target_port,
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    })
}

fn resolve(blocks: &[Block]) -> Vec<ResolvedHost> {
    let mut aliases: Vec<String> = Vec::new();
    for b in blocks.iter().filter(|b| !b.is_match) {
        for p in &b.patterns {
            if !p.contains(['*', '?', '!']) && !aliases.contains(p) {
                aliases.push(p.clone());
            }
        }
    }
    aliases
        .into_iter()
        .map(|alias| {
            let mut h = ResolvedHost {
                alias: alias.clone(),
                ..Default::default()
            };
            let (mut jump_seen, mut identity_seen) = (false, false);
            for block in blocks.iter().filter(|b| block_matches(b, &alias)) {
                for (key, args) in &block.options {
                    let value = &args[0];
                    match key.as_str() {
                        "hostname" if h.hostname.is_none() => {
                            h.hostname = Some(value.replace("%h", &alias));
                        }
                        "port" if h.port.is_none() => {
                            h.port = value.parse::<u16>().ok().filter(|&p| p > 0);
                        }
                        "user" if h.user.is_none() => h.user = Some(value.clone()),
                        "identityfile" if !identity_seen => {
                            identity_seen = true;
                            if !value.eq_ignore_ascii_case("none") {
                                h.identity_file = Some(value.clone());
                            }
                        }
                        "proxyjump" if !jump_seen => {
                            jump_seen = true;
                            if !value.eq_ignore_ascii_case("none") {
                                h.proxy_jump = value
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                            }
                        }
                        "localforward" | "remoteforward" | "dynamicforward" => {
                            if let Some(f) = forward(key, args) {
                                h.forwards.push(f);
                            }
                        }
                        _ => {}
                    }
                }
            }
            h
        })
        .collect()
}

/// Host part of a ProxyJump token (`[user`]host[:port]`), without user/port.
pub fn jump_alias(token: &str) -> String {
    let t = token.trim();
    let host = t.rsplit_once('`').map(|(_, h)| h).unwrap_or(t);
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    // host:port only when there is a single colon (bare IPv6 has more).
    if host.matches(':').count() == 1
        && let Some((h, p)) = host.rsplit_once(':')
        && p.chars().all(|c| c.is_ascii_digit())
    {
        return h.to_string();
    }
    host.to_string()
}

fn session_from_host(h: &ResolvedHost) -> ImportedSession {
    let mut o = SessionOverride {
        protocol: Some(ProtocolKind::Ssh2),
        host: Some(h.hostname.clone().unwrap_or_else(|| h.alias.clone())),
        port: Some(h.port.unwrap_or(22)),
        ..Default::default()
    };
    if let Some(u) = h.user.clone().filter(|u| !u.is_empty()) {
        o.username = Some(u);
    }
    if let Some(id) = h.identity_file.clone() {
        o.identity_file = Some(id);
        o.auth_method = Some(crate::traits::AuthMethod::PublicKey);
    }
    if !h.forwards.is_empty() {
        o.forwards = Some(h.forwards.clone());
    }
    let jump_refs = h
        .proxy_jump
        .iter()
        .map(|tok| {
            let alias = jump_alias(tok);
            if alias.eq_ignore_ascii_case(tok.trim()) {
                JumpRef::ImportedName(alias)
            } else {
                // user`alias or alias:port — keep as spec unless it is a bare alias; the merge
                // step only links bare aliases, so try the alias name when no user/port given.
                JumpRef::Spec(tok.clone())
            }
        })
        .collect();
    ImportedSession {
        name: h.alias.clone(),
        path: h.alias.clone(),
        source: h.alias.clone(),
        overrides: o,
        jump_refs,
        warnings: Vec::new(),
        selected: true,
    }
}

/// Marks jump tokens that name an imported alias (even with user/port) — used by tests.
pub fn alias_index(bundle: &ImportBundle) -> HashMap<String, String> {
    bundle
        .sessions()
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s.path.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JumpHostEntry, SessionTree};
    use crate::import::{DuplicatePolicy, merge_bundle};

    const CONFIG: &str = r#"
# sample
Host bastion
    HostName bastion.example.com
    User ops
    Port 2222
    IdentityFile ~/.ssh/bastion_ed25519

Host app
    HostName 10.0.0.5
    ProxyJump bastion
    LocalForward 8080 localhost:80
    RemoteForward 9000 localhost:9001
    DynamicForward 1080

Host db
    HostName 10.0.0.6
    ProxyJump ops`bastion:2222,app

Host *.internal
    User internal

Host *
    User fallback
    ServerAliveInterval 30
"#;

    #[test]
    fn imports_aliases_defaults_and_forwards() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, CONFIG).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let names: Vec<String> = bundle.sessions().iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, vec!["bastion", "app", "db"]);
        let app = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "app")
            .unwrap()
            .clone();
        assert_eq!(app.overrides.host.as_deref(), Some("10.0.0.5"));
        assert_eq!(app.overrides.username.as_deref(), Some("fallback"));
        assert_eq!(app.overrides.forwards.as_ref().unwrap().len(), 3);
        assert_eq!(app.jump_refs, vec![JumpRef::ImportedName("bastion".into())]);
        let bastion = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "bastion")
            .unwrap()
            .clone();
        assert_eq!(bastion.overrides.port, Some(2222));
        assert_eq!(bastion.overrides.username.as_deref(), Some("ops"));

        let mut tree = SessionTree::default();
        let report = merge_bundle(&mut tree, &bundle, None, "ssh", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 3);
        assert!(report.resolved_jumps >= 1);
        let app_id = tree.find_session_by_name("app").unwrap();
        let (_, cfg) = tree.resolve_session(app_id).unwrap();
        assert!(matches!(cfg.jump_hosts[0], JumpHostEntry::Session { .. }));
        let chain = tree.resolve_jump_chain(Some(app_id), &cfg).unwrap();
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn follows_includes_bounded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        std::fs::write(
            dir.path().join("conf.d").join("a.conf"),
            "Host included\n  HostName inc.example.com\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Include conf.d/*.conf\nHost main\n HostName main.example.com\n",
        )
        .unwrap();
        let bundle = SshConfigImporter
            .import(&dir.path().join("config"))
            .unwrap();
        let names: Vec<String> = bundle.sessions().iter().map(|s| s.name.clone()).collect();
        assert!(names.contains(&"included".to_string()), "{names:?}");
        assert!(names.contains(&"main".to_string()));
    }

    #[test]
    fn jump_alias_parsing() {
        assert_eq!(jump_alias("bastion"), "bastion");
        assert_eq!(jump_alias("ops`bastion:2222"), "bastion");
        assert_eq!(jump_alias("[::1]:22"), "::1");
    }
}

#[cfg(test)]
mod ipv6_bind_round_trip_tests {
    use super::*;
    use crate::config::{ForwardKind, SessionNode, SessionTree, split_bind_hosts};
    use crate::export::ExportScope;
    use crate::export::ssh_config::export_ssh_config;

    fn fwd(kind: ForwardKind, bind: &str, port: u16) -> PortForward {
        PortForward {
            kind,
            bind_host: bind.into(),
            bind_port: port,
            target_host: "db.internal".into(),
            target_port: 5432,
            ..Default::default()
        }
    }

    #[test]
    fn bracketed_and_bare_ipv6_bind_addresses_normalize() {
        assert_eq!(split_bind_hosts("[::1]"), vec!["::1"]);
        assert_eq!(split_bind_hosts("::1"), vec!["::1"]);
        assert_eq!(
            split_bind_hosts("127.0.0.1, [::1], ::1"),
            vec!["127.0.0.1", "::1"]
        );
        assert_eq!(crate::config::normalize_bind_host(" [::1] "), "::1");
        for h in ["::1", "[::1]", "[::1] "] {
            assert!(crate::config::is_loopback_bind_host(h), "{h}");
        }
        assert!(!crate::config::is_loopback_bind_host("[::]"));
        let rule = fwd(ForwardKind::Dynamic, "[::1]", 1080);
        let expanded = rule.expand_bind_hosts();
        assert_eq!(expanded.len(), 1);
        assert_eq!(expanded[0].bind_host, "::1");
    }

    #[test]
    fn ipv6_loopback_forwards_round_trip_through_ssh_config() {
        let mut tree = SessionTree::default();
        tree.roots.push(SessionNode::Session {
            id: uuid::Uuid::new_v4(),
            name: "v6".into(),
            overrides: SessionOverride {
                host: Some("2001:db8::1".into()),
                forwards: Some(vec![
                    fwd(ForwardKind::Local, "[::1]", 8080),
                    fwd(ForwardKind::Remote, "::1", 9000),
                    fwd(ForwardKind::Dynamic, "127.0.0.1, [::1]", 1080),
                ]),
                ..Default::default()
            },
        });
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text
                .contains("LocalForward [::1]:8080 db.internal:5432"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("RemoteForward [::1]:9000"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("DynamicForward [::1]:1080"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("DynamicForward 127.0.0.1:1080"),
            "{}",
            out.text
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, &out.text).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let v6 = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "v6")
            .unwrap()
            .clone();
        let forwards = v6.overrides.forwards.unwrap();
        let binds: Vec<(ForwardKind, String, u16)> = forwards
            .iter()
            .map(|f| (f.kind, f.bind_host.clone(), f.bind_port))
            .collect();
        assert!(
            binds.contains(&(ForwardKind::Local, "::1".into(), 8080)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Remote, "::1".into(), 9000)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Dynamic, "::1".into(), 1080)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Dynamic, "127.0.0.1".into(), 1080)),
            "{binds:?}"
        );
        assert!(forwards.iter().all(|f| f.binds_loopback_only()));
    }
}
