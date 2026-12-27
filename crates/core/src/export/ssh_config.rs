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

/// Turns a session name into a valid `Host` alias made only of `[A-Za-z0-9._-]`:
/// every other character (whitespace, ssh pattern characters `* ? !`, `#`, quotes,
/// `=`, path separators, control characters, non-ASCII) becomes `_`. Leading `-`
/// characters become `_` too, so the alias can never be mistaken for an `ssh`
/// command-line option (`ssh -oProxyCommand=...`).
pub fn sanitize_alias(name: &str) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let leading = out.len() - out.trim_start_matches('-').len();
    if leading > 0 {
        out.replace_range(..leading, &"_".repeat(leading));
    }
    if out.is_empty() {
        out.push_str("session");
    }
    out
}

/// Why a value cannot be written as a single `ssh_config` directive argument, if it can't.
///
/// Control characters (`\r`, `\n`, `\0`, ESC, ...) would end or corrupt the line and let the
/// rest of the value start a new directive. A `"` cannot be represented either: OpenSSH has
/// no escape for a double quote inside a quoted argument, and an unquoted `"` starts a
/// quoted string.
fn unsafe_reason(value: &str) -> Option<&'static str> {
    if value.chars().any(char::is_control) {
        Some("contains a line break or control character")
    } else if value.contains('"') {
        Some("contains a double quote, which ssh_config cannot represent")
    } else {
        None
    }
}

/// Quotes a directive argument that contains whitespace. Callers must only pass values
/// that passed [`unsafe_reason`], so the result is always one well-formed argument.
fn quote(value: &str) -> String {
    debug_assert!(unsafe_reason(value).is_none());
    if value.chars().any(char::is_whitespace) {
        format!("\"{value}\"")
    } else {
        value.to_string()
    }
}

/// Makes user-controlled text safe inside a `# ...` comment line: control characters
/// (including line breaks) become spaces so the text cannot start a new line.
fn sanitize_comment(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Checks every user-controlled value a session's `Host` block would emit. Returns the
/// first problem found, as `(field, reason)`.
fn unsafe_field(cfg: &crate::config::SessionConfig) -> Option<(&'static str, &'static str)> {
    let mut fields: Vec<(&'static str, &str)> =
        vec![("HostName", cfg.host.trim()), ("User", cfg.username.trim())];
    if let Some(idf) = cfg.identity_file.as_deref() {
        fields.push(("IdentityFile", idf.trim()));
    }
    let jumps = SessionTree::effective_jump_entries(cfg);
    for entry in &jumps {
        if let JumpHostEntry::Spec { spec } = entry {
            fields.push(("ProxyJump", spec.trim()));
        }
    }
    for (name, value) in &cfg.environment.set {
        fields.push(("SetEnv", name.as_str()));
        fields.push(("SetEnv", value.as_str()));
    }
    for f in &cfg.forwards {
        let label = match f.kind {
            ForwardKind::Local => "LocalForward",
            ForwardKind::Remote => "RemoteForward",
            ForwardKind::Dynamic => "DynamicForward",
        };
        fields.push((label, f.bind_host_or_loopback()));
        if f.kind != ForwardKind::Dynamic {
            fields.push((label, f.target_host.as_str()));
        }
    }
    fields
        .into_iter()
        .find_map(|(field, value)| unsafe_reason(value).map(|reason| (field, reason)))
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn forward_lines(f: &PortForward) -> String {
    let bind = f.bind_host_or_loopback();
    let listen = if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]:{}", f.bind_port)
    } else {
        format!("{bind}:{}", f.bind_port)
    };
    let listen = quote(&listen);
    let target = quote(&host_port(&f.target_host, f.target_port));
    match f.kind {
        ForwardKind::Local => format!("    LocalForward {listen} {target}"),
        ForwardKind::Remote => format!("    RemoteForward {listen} {target}"),
        ForwardKind::Dynamic => format!("    DynamicForward {listen}"),
    }
}


/// Returns true if an unmapped ssh_config key is safe to emit as a directive keyword.
fn is_safe_unmapped_key(key: &str) -> bool {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    !matches!(
        key.to_ascii_lowercase().as_str(),
        "host"
            | "match"
            | "include"
            | "proxycommand"
            | "localcommand"
            | "remotecommand"
            | "knownhostscommand"
    )
}

/// Converts a VaultCRT `RuleCondition` into OpenSSH `Match` criteria, if expressible.
fn condition_to_match_criteria(cond: &crate::rules::RuleCondition) -> Result<String, &'static str> {
    use crate::rules::RuleCondition;
    let prefix = |neg: bool, kw: &str| if neg { format!("!{kw}") } else { kw.to_string() };
    match cond {
        RuleCondition::LocalUser { names, negate } => {
            if names.is_empty() || names.iter().any(|n| unsafe_reason(n).is_some()) {
                return Err("local_user contains empty or unsafe values");
            }
            Ok(format!("{} {}", prefix(*negate, "localuser"), quote(&names.join(","))))
        }
        RuleCondition::LocalNetwork { cidrs, negate } => {
            if cidrs.is_empty() || cidrs.iter().any(|c| unsafe_reason(c).is_some()) {
                return Err("local_network contains empty or unsafe values");
            }
            Ok(format!("{} {}", prefix(*negate, "localnetwork"), quote(&cidrs.join(","))))
        }
        RuleCondition::SessionType { types, negate } => {
            if types.is_empty() {
                return Err("session_type is empty");
            }
            let csv = types
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(",");
            Ok(format!("{} {csv}", prefix(*negate, "sessiontype")))
        }
        RuleCondition::Exec { command, negate, .. } => {
            let cmd = command.trim();
            if cmd.is_empty() || unsafe_reason(cmd).is_some() {
                return Err("exec command is empty or contains unsafe characters");
            }
            Ok(format!("{} \"{cmd}\"", prefix(*negate, "exec")))
        }
        RuleCondition::All(items) => {
            if items.is_empty() {
                return Err("empty all() condition");
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(condition_to_match_criteria(item)?);
            }
            Ok(parts.join(" "))
        }
        _ => Err("native VaultCRT check cannot be expressed in ssh_config"),
    }
}

/// Formats the directives of a rule's `SessionOverride` inside a `Match` block.
fn format_rule_override_lines(
    ov: &crate::config::SessionOverride,
    alias_of: &HashMap<Uuid, String>,
) -> Result<Vec<String>, &'static str> {
    let mut lines = Vec::new();
    if let Some(ref h) = ov.host {
        let h = h.trim();
        if !h.is_empty() {
            if unsafe_reason(h).is_some() {
                return Err("HostName contains unsafe characters");
            }
            lines.push(format!("    HostName {}", quote(h)));
        }
    }
    if let Some(p) = ov.port {
        lines.push(format!("    Port {p}"));
    }
    if let Some(ref u) = ov.username {
        let u = u.trim();
        if !u.is_empty() {
            if unsafe_reason(u).is_some() {
                return Err("User contains unsafe characters");
            }
            lines.push(format!("    User {}", quote(u)));
        }
    }
    if let Some(ref idf) = ov.identity_file {
        let idf = idf.trim();
        if !idf.is_empty() {
            if unsafe_reason(idf).is_some() {
                return Err("IdentityFile contains unsafe characters");
            }
            lines.push(format!("    IdentityFile {}", quote(idf)));
        }
    }
    if let Some(ref cert) = ov.certificate_file {
        let cert = cert.trim();
        if !cert.is_empty() {
            if unsafe_reason(cert).is_some() {
                return Err("CertificateFile contains unsafe characters");
            }
            lines.push(format!("    CertificateFile {}", quote(cert)));
        }
    }
    if let Some(ref jumps) = ov.jump_hosts {
        let mut hops = Vec::new();
        for entry in jumps {
            match entry {
                JumpHostEntry::Spec { spec } => {
                    let s = spec.trim();
                    if !s.is_empty() {
                        if unsafe_reason(s).is_some() {
                            return Err("ProxyJump contains unsafe characters");
                        }
                        hops.push(s.to_string());
                    }
                }
                JumpHostEntry::Session { session_id } => {
                    if let Some(a) = alias_of.get(session_id) {
                        hops.push(a.clone());
                    }
                }
            }
        }
        if !hops.is_empty() {
            lines.push(format!("    ProxyJump {}", quote(&hops.join(","))));
        }
    }
    if let Some(ref fwds) = ov.forwards {
        for f in fwds.iter().flat_map(PortForward::expand_bind_hosts) {
            if unsafe_reason(f.bind_host.trim()).is_some()
                || unsafe_reason(f.target_host.trim()).is_some()
            {
                return Err("forward contains unsafe characters");
            }
            lines.push(forward_lines(&f));
        }
    }
    if let Some(ka) = ov.keepalive_secs {
        lines.push(format!("    ServerAliveInterval {ka}"));
    }
    if let Some(ct) = ov.ssh_connect_timeout_secs {
        lines.push(format!("    ConnectTimeout {ct}"));
    }
    if let Some(fa) = ov.forward_agent {
        lines.push(format!("    ForwardAgent {}", if fa { "yes" } else { "no" }));
    }
    Ok(lines)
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
                sanitize_comment(&s.path),
                s.config.protocol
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
            warnings.push(format!(
                "session \"{}\" exported as Host {alias}",
                sanitize_comment(name)
            ));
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

    let mut text = format!("# {}\n", sanitize_comment("Exported by VaultCRT"));
    let mut blocks: Vec<(Uuid, String, crate::config::SessionConfig, String)> = ssh
        .iter()
        .map(|s| (s.id, s.name.clone(), s.config.clone(), s.path.clone()))
        .collect();
    for (id, name, cfg) in extra {
        let path = tree.node_path(id).unwrap_or_else(|| name.clone());
        out.warnings.push(format!(
            "jump host {} is outside the export scope and was included",
            sanitize_comment(&path)
        ));
        blocks.push((id, name, cfg, path));
    }

    // Reject sessions whose emitted values could break out of their directive line
    // (line breaks, control characters, unrepresentable quotes). Dropping only the bad
    // directive could silently change where or how the session connects (e.g. a missing
    // HostName or ProxyJump), so the whole session is skipped and reported.
    let mut rejected: HashMap<Uuid, String> = HashMap::new();
    for (id, _name, cfg, path) in &blocks {
        if let Some((field, reason)) = unsafe_field(cfg) {
            rejected.insert(
                *id,
                format!(
                    "{}: skipped: {field} {reason}; not exported to ssh_config",
                    sanitize_comment(path)
                ),
            );
        }
    }
    // Sessions that jump through a rejected session are skipped too, rather than
    // exporting them with the jump host silently omitted.
    loop {
        let mut changed = false;
        for (id, _name, cfg, path) in &blocks {
            if rejected.contains_key(id) {
                continue;
            }
            let depends_on_rejected = SessionTree::effective_jump_entries(cfg)
                .iter()
                .any(|e| matches!(e, JumpHostEntry::Session { session_id } if rejected.contains_key(session_id)));
            if depends_on_rejected {
                rejected.insert(
                    *id,
                    format!(
                        "{}: skipped: a jump host session was skipped because it contains an unsafe ssh_config value",
                        sanitize_comment(path)
                    ),
                );
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (id, _name, cfg, path) in blocks {
        if let Some(reason) = rejected.get(&id) {
            out.skipped.push(reason.clone());
            continue;
        }
        let alias = alias_of
            .get(&id)
            .cloned()
            .unwrap_or_else(|| "session".into());
        text.push('\n');
        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            match condition_to_match_criteria(&rule.when) {
                Ok(criteria) => match format_rule_override_lines(&rule.set, &alias_of) {
                    Ok(lines) if !lines.is_empty() => {
                        text.push_str(&format!("Match originalhost {alias} {criteria}\n"));
                        for line in lines {
                            text.push_str(&line);
                            text.push('\n');
                        }
                        text.push('\n');
                    }
                    Ok(_) => {}
                    Err(reason) => {
                        out.warnings.push(format!(
                            "{}: rule \"{}\" skipped on export ({reason})",
                            sanitize_comment(&path),
                            sanitize_comment(&rule.display_name())
                        ));
                    }
                },
                Err(reason) => {
                    out.warnings.push(format!(
                        "{}: rule \"{}\" not exported to ssh_config ({reason})",
                        sanitize_comment(&path),
                        sanitize_comment(&rule.display_name())
                    ));
                }
            }
        }
        text.push_str(&format!("Host {alias}\n"));
        let host = cfg.host.trim();
        if host.is_empty() {
            out.warnings
                .push(format!("{}: empty hostname", sanitize_comment(&path)));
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
                            "{}: jump host session could not be exported; omitted",
                            sanitize_comment(&path)
                        ));
                    }
                }
            }
        }
        if !hops.is_empty() {
            text.push_str(&format!("    ProxyJump {}\n", quote(&hops.join(","))));
        }
        for f in cfg.forwards.iter().flat_map(PortForward::expand_bind_hosts) {
            let line = forward_lines(&f);
            text.push_str(&line);
            text.push('\n');
            if f.kind == ForwardKind::Dynamic
                && (f.socks_username_trimmed().is_some()
                    || f.socks_password_secret_ref
                        .as_deref()
                        .is_some_and(|r| !r.trim().is_empty()))
            {
                out.warnings.push(format!(
                    "{}: {} uses SOCKS5 username/password authentication (RFC 1929); OpenSSH DynamicForward does not support SOCKS5 authentication, so the exported ssh_config runs this -D forward unauthenticated (no credentials were exported)",
                    sanitize_comment(&path),
                    sanitize_comment(&f.describe())
                ));
            }
        }
        for (kind, keyword) in [
            (crate::shorthand::AlgKind::Ciphers, "Ciphers"),
            (crate::shorthand::AlgKind::Macs, "MACs"),
            (crate::shorthand::AlgKind::Kex, "KexAlgorithms"),
            (crate::shorthand::AlgKind::HostKey, "HostKeyAlgorithms"),
            (
                crate::shorthand::AlgKind::Pubkey,
                "PubkeyAcceptedAlgorithms",
            ),
        ] {
            let list = cfg.ssh_algorithms.get(kind).trim();
            if list.is_empty() {
                continue;
            }
            if let Some(reason) = unsafe_reason(list) {
                out.warnings.push(format!(
                    "{}: {keyword} {reason}; not exported",
                    sanitize_comment(&path)
                ));
            } else {
                text.push_str(&format!("    {keyword} {}\n", quote(list)));
            }
        }
        if !cfg.environment.send.is_empty() {
            let pats: Vec<String> = cfg.environment.send.iter().map(|p| quote(p)).collect();
            text.push_str(&format!("    SendEnv {}\n", pats.join(" ")));
        }
        if !cfg.environment.set.is_empty() {
            // unsafe_field already rejected control characters and double quotes.
            let pairs: Vec<String> = cfg
                .environment
                .set
                .iter()
                .map(|(k, v)| quote(&format!("{k}={v}")))
                .collect();
            text.push_str(&format!("    SetEnv {}\n", pairs.join(" ")));
        }
        for opt in &cfg.unmapped_ssh_options {
            let k = opt.key.trim();
            let v = opt.value.trim();
            if !is_safe_unmapped_key(k) {
                out.warnings.push(format!(
                    "{}: unmapped option \"{}\" not exported (disallowed or invalid keyword)",
                    sanitize_comment(&path),
                    sanitize_comment(k)
                ));
                continue;
            }
            if let Some(reason) = unsafe_reason(v) {
                out.warnings.push(format!(
                    "{}: unmapped option {k} {reason}; not exported",
                    sanitize_comment(&path)
                ));
                continue;
            }
            if !v.is_empty() {
                text.push_str(&format!("    {k} {v}\n"));
            }
        }
        // 0 is written too, so a disabled keepalive survives a round trip.
        text.push_str(&format!("    ServerAliveInterval {}\n", cfg.keepalive_secs));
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
                        allow_non_loopback: false,
                        ..Default::default()
                    },
                    PortForward {
                        kind: ForwardKind::Remote,
                        bind_host: "127.0.0.1".into(),
                        bind_port: 9000,
                        target_host: "localhost".into(),
                        target_port: 9001,
                        enabled: true,
                        allow_non_loopback: false,
                        ..Default::default()
                    },
                    PortForward {
                        kind: ForwardKind::Dynamic,
                        bind_host: "127.0.0.1".into(),
                        bind_port: 1080,
                        target_host: String::new(),
                        target_port: 0,
                        enabled: true,
                        allow_non_loopback: false,
                        ..Default::default()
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

    fn fwd(kind: ForwardKind, bind: &str, target: &str) -> PortForward {
        PortForward {
            kind,
            bind_host: bind.into(),
            bind_port: 1000,
            target_host: target.into(),
            target_port: 2000,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        }
    }

    fn export_one(name: &str, o: SessionOverride) -> (SessionTree, crate::export::ExportOutput) {
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(session(name, o));
        let out = export_ssh_config(&tree, &ExportScope::All);
        (tree, out)
    }

    /// Every non-comment output line is a single directive: no injected lines.
    fn assert_no_injected_directives(text: &str) {
        for line in text.lines() {
            assert!(
                !line.chars().any(char::is_control),
                "control char in {line:?}"
            );
            let t = line.trim_start();
            if t.is_empty()
                || t.starts_with('#')
                || !line.starts_with(char::is_whitespace) && t.starts_with("Host ")
            {
                continue;
            }
            let kw = t.split_whitespace().next().unwrap_or("");
            assert!(
                matches!(
                    kw,
                    "HostName"
                        | "Port"
                        | "User"
                        | "IdentityFile"
                        | "ProxyJump"
                        | "LocalForward"
                        | "RemoteForward"
                        | "DynamicForward"
                        | "ServerAliveInterval"
                ),
                "unexpected directive line {line:?} in:\n{text}"
            );
        }
        assert!(
            !text
                .lines()
                .any(|l| l.trim_start().starts_with("ProxyCommand")),
            "{text}"
        );
    }

    const INJECTIONS: [&str; 6] = [
        "good\n    ProxyCommand touch /tmp/pwned",
        "good\r\nProxyCommand evil",
        "good\rProxyCommand evil",
        "good\0ProxyCommand evil",
        "good\u{1b}]0;evil\u{7}",
        "good\u{7f}",
    ];

    #[test]
    fn rejects_control_characters_in_hostname_user_and_identity_file() {
        for bad in INJECTIONS {
            for (field, o) in [
                (
                    "HostName",
                    SessionOverride {
                        host: Some(bad.into()),
                        ..Default::default()
                    },
                ),
                (
                    "User",
                    SessionOverride {
                        host: Some("h.example".into()),
                        username: Some(bad.into()),
                        ..Default::default()
                    },
                ),
                (
                    "IdentityFile",
                    SessionOverride {
                        host: Some("h.example".into()),
                        identity_file: Some(bad.into()),
                        ..Default::default()
                    },
                ),
            ] {
                let (_, out) = export_one("web", o);
                assert_eq!(out.exported, 0, "{field} {bad:?}: {}", out.text);
                assert_eq!(out.skipped.len(), 1, "{field} {bad:?}: {:?}", out.skipped);
                assert!(out.skipped[0].contains(field), "{:?}", out.skipped);
                assert!(!out.text.contains("Host web"), "{}", out.text);
                assert_no_injected_directives(&out.text);
            }
        }
    }

    #[test]
    fn rejects_control_characters_in_proxyjump_specs() {
        for bad in INJECTIONS {
            let (_, out) = export_one(
                "web",
                SessionOverride {
                    host: Some("h.example".into()),
                    jump_hosts: Some(vec![JumpHostEntry::Spec { spec: bad.into() }]),
                    ..Default::default()
                },
            );
            assert_eq!(out.exported, 0, "{bad:?}: {}", out.text);
            assert!(out.skipped[0].contains("ProxyJump"), "{:?}", out.skipped);
            assert_no_injected_directives(&out.text);

            // Legacy raw proxy_jump string is checked the same way.
            let (_, out) = export_one(
                "web",
                SessionOverride {
                    host: Some("h.example".into()),
                    proxy_jump: Some(format!("bastion,{bad}")),
                    ..Default::default()
                },
            );
            assert_eq!(out.exported, 0, "{bad:?}: {}", out.text);
            assert_no_injected_directives(&out.text);
        }
    }

    #[test]
    fn rejects_unsafe_session_referenced_jump_hosts_and_dependents() {
        for bad in INJECTIONS {
            let mut tree = SessionTree::default();
            tree.roots.clear();
            let jump = session(
                "bastion\nProxyCommand evil",
                SessionOverride {
                    host: Some(bad.into()),
                    ..Default::default()
                },
            );
            let jump_id = jump.id();
            let app = session(
                "app",
                SessionOverride {
                    host: Some("10.0.0.5".into()),
                    jump_hosts: Some(vec![JumpHostEntry::Session {
                        session_id: jump_id,
                    }]),
                    ..Default::default()
                },
            );
            tree.roots.push(SessionNode::Folder {
                id: Uuid::new_v4(),
                name: "Folder\nProxyCommand evil".into(),
                defaults: SessionOverride::default(),
                children: vec![jump],
            });
            tree.roots.push(app);
            let out = export_ssh_config(&tree, &ExportScope::All);
            assert_eq!(out.exported, 0, "{bad:?}: {}", out.text);
            assert_eq!(out.skipped.len(), 2, "{:?}", out.skipped);
            assert!(
                out.skipped
                    .iter()
                    .any(|s| s.contains("jump host session was skipped")),
                "{:?}",
                out.skipped
            );
            for s in &out.skipped {
                assert!(!s.chars().any(char::is_control), "{s:?}");
            }
            assert!(!out.text.contains("ProxyJump"), "{}", out.text);
            assert_no_injected_directives(&out.text);
        }
    }

    #[test]
    fn session_referenced_jump_with_hostile_name_gets_safe_alias() {
        let mut tree = SessionTree::default();
        tree.roots.clear();
        let jump = session(
            "bastion\n    ProxyCommand evil",
            SessionOverride {
                host: Some("bastion.example".into()),
                ..Default::default()
            },
        );
        let jump_id = jump.id();
        tree.roots.push(jump);
        tree.roots.push(session(
            "app",
            SessionOverride {
                host: Some("10.0.0.5".into()),
                jump_hosts: Some(vec![JumpHostEntry::Session {
                    session_id: jump_id,
                }]),
                ..Default::default()
            },
        ));
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert_eq!(out.exported, 2);
        assert!(
            out.text.contains("Host bastion_____ProxyCommand_evil\n"),
            "{}",
            out.text
        );
        assert!(
            out.text
                .contains("ProxyJump bastion_____ProxyCommand_evil\n"),
            "{}",
            out.text
        );
        assert_no_injected_directives(&out.text);
    }

    #[test]
    fn rejects_control_characters_in_forwards() {
        for bad in INJECTIONS {
            for kind in [
                ForwardKind::Local,
                ForwardKind::Remote,
                ForwardKind::Dynamic,
            ] {
                for (bind, target) in [(bad, "localhost"), ("127.0.0.1", bad)] {
                    if kind == ForwardKind::Dynamic && target == bad {
                        continue;
                    }
                    let (_, out) = export_one(
                        "web",
                        SessionOverride {
                            host: Some("h.example".into()),
                            forwards: Some(vec![fwd(kind, bind, target)]),
                            ..Default::default()
                        },
                    );
                    assert_eq!(out.exported, 0, "{kind:?} {bad:?}: {}", out.text);
                    assert!(out.skipped[0].contains("Forward"), "{:?}", out.skipped);
                    assert_no_injected_directives(&out.text);
                }
            }
        }
    }

    #[test]
    fn rejects_double_quotes_that_ssh_config_cannot_represent() {
        let (_, out) = export_one(
            "web",
            SessionOverride {
                host: Some("h.example".into()),
                identity_file: Some("/keys/a\"b".into()),
                ..Default::default()
            },
        );
        assert_eq!(out.exported, 0);
        assert!(out.skipped[0].contains("double quote"), "{:?}", out.skipped);
        assert_eq!(quote("my key"), "\"my key\"");
        assert_eq!(quote("plain"), "plain");
    }

    #[test]
    fn hostile_session_and_folder_names_cannot_escape_aliases_or_comments() {
        assert_eq!(sanitize_alias("-oProxyCommand=evil"), "_oProxyCommand_evil");
        assert_eq!(sanitize_alias("--flag"), "__flag");
        assert_eq!(sanitize_alias("*"), "_");
        assert_eq!(sanitize_alias("a?b"), "a_b");
        assert_eq!(sanitize_alias("!neg"), "_neg");
        assert_eq!(sanitize_alias("web\nHost *"), "web_Host__");
        assert_eq!(sanitize_alias("caf\u{e9} host"), "caf__host");
        assert_eq!(sanitize_comment("a\r\nb\0c"), "a  b c");

        let mut tree = SessionTree::default();
        tree.roots.clear();
        for name in ["-oProxyCommand=evil", "*", "wild?card", "line\nbreak"] {
            tree.roots.push(SessionNode::Folder {
                id: Uuid::new_v4(),
                name: "f\nProxyCommand evil".into(),
                defaults: SessionOverride::default(),
                children: vec![session(
                    name,
                    SessionOverride {
                        host: Some("h.example".into()),
                        ..Default::default()
                    },
                )],
            });
        }
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert_eq!(out.exported, 4);
        let aliases: Vec<&str> = out
            .text
            .lines()
            .filter_map(|l| l.strip_prefix("Host "))
            .collect();
        assert_eq!(aliases.len(), 4);
        for a in &aliases {
            assert!(!a.starts_with('-'), "{a}");
            assert!(
                a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
                "{a}"
            );
        }
        for w in out.warnings.iter().chain(out.skipped.iter()) {
            assert!(!w.chars().any(char::is_control), "{w:?}");
        }
        assert_no_injected_directives(&out.text);
    }

    #[test]
    fn valid_sessions_with_spaces_and_ipv6_export_unchanged() {
        let (_, out) = export_one(
            "v6",
            SessionOverride {
                host: Some("2001:db8::1".into()),
                username: Some("ops user".into()),
                identity_file: Some("~/.ssh/my key".into()),
                jump_hosts: Some(vec![JumpHostEntry::Spec {
                    spec: "ops@jump.example:2222".into(),
                }]),
                forwards: Some(vec![
                    fwd(ForwardKind::Local, "::1", "db.internal"),
                    fwd(ForwardKind::Dynamic, "127.0.0.1", ""),
                ]),
                ..Default::default()
            },
        );
        assert_eq!(out.exported, 1);
        assert!(out.skipped.is_empty());
        assert_eq!(
            out.text,
            "# Exported by VaultCRT\n\nHost v6\n    HostName 2001:db8::1\n    User \"ops user\"\n    IdentityFile \"~/.ssh/my key\"\n    ProxyJump ops@jump.example:2222\n    LocalForward [::1]:1000 db.internal:2000\n    DynamicForward 127.0.0.1:1000\n    ServerAliveInterval 30\n"
        );
    }

    #[test]
    fn algorithms_and_environment_round_trip_through_ssh_config() {
        use crate::shorthand::{EnvironmentConfig, SshAlgorithms};
        let mut env = EnvironmentConfig::default();
        env.set.insert("LANG".into(), "C.UTF-8".into());
        env.set.insert("GREETING".into(), "hello there".into());
        let algs = SshAlgorithms {
            ciphers: "aes128-ctr,aes256-ctr".into(),
            macs: "hmac-sha2-256".into(),
            kex: "curve25519-sha256,ecdh-sha2-nistp256".into(),
            host_key: "ssh-ed25519".into(),
            pubkey: "ssh-ed25519,rsa-sha2-256".into(),
        };
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(session(
            "alg",
            SessionOverride {
                host: Some("alg.example.com".into()),
                ssh_algorithms: Some(algs.clone()),
                environment: Some(env.clone()),
                ..Default::default()
            },
        ));
        let out = export_ssh_config(&tree, &ExportScope::All);
        for line in [
            "    Ciphers aes128-ctr,aes256-ctr\n",
            "    MACs hmac-sha2-256\n",
            "    KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
            "    HostKeyAlgorithms ssh-ed25519\n",
            "    PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-256\n",
            "    SetEnv \"GREETING=hello there\" LANG=C.UTF-8\n",
        ] {
            assert!(
                out.text.contains(line),
                "{line:?} missing in:\n{}",
                out.text
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, &out.text).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let mut imported = SessionTree::default();
        imported.roots.clear();
        merge_bundle(&mut imported, &bundle, None, "", DuplicatePolicy::Skip);
        let id = imported.find_session_by_name("alg").unwrap();
        let cfg = imported.resolve_session(id).unwrap().1;
        assert_eq!(cfg.ssh_algorithms, algs);
        assert_eq!(cfg.environment, env);
    }

    #[test]
    fn legacy_algorithms_round_trip_and_reenable_legacy_on_import() {
        use crate::shorthand::SshAlgorithms;
        let algs = SshAlgorithms {
            ciphers: "aes128-ctr,aes256-cbc".into(),
            host_key: "ssh-rsa,ssh-ed25519".into(),
            pubkey: "ssh-rsa,rsa-sha2-256".into(),
            ..Default::default()
        };
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(session(
            "legacy",
            SessionOverride {
                host: Some("legacy.example.com".into()),
                ssh_algorithms: Some(algs.clone()),
                allow_legacy_ssh_algorithms: Some(true),
                ..Default::default()
            },
        ));
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text.contains("    Ciphers aes128-ctr,aes256-cbc\n"),
            "{}",
            out.text
        );
        assert!(
            out.text
                .contains("    HostKeyAlgorithms ssh-rsa,ssh-ed25519\n")
        );
        assert!(
            out.text
                .contains("    PubkeyAcceptedAlgorithms ssh-rsa,rsa-sha2-256\n")
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, &out.text).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let mut imported = SessionTree::default();
        imported.roots.clear();
        merge_bundle(&mut imported, &bundle, None, "", DuplicatePolicy::Skip);
        let id = imported.find_session_by_name("legacy").unwrap();
        let cfg = imported.resolve_session(id).unwrap().1;
        assert_eq!(cfg.ssh_algorithms, algs);
        assert!(cfg.allow_legacy_ssh_algorithms);
    }

    #[test]
    fn send_environment_round_trips_through_ssh_config() {
        use crate::shorthand::EnvironmentConfig;
        let mut env = EnvironmentConfig::default();
        env.set.insert("LANG".into(), "C".into());
        env.send = vec!["LC_*".into(), "TZ".into()];
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(session(
            "fwd",
            SessionOverride {
                host: Some("fwd.example.com".into()),
                environment: Some(env.clone()),
                ..Default::default()
            },
        ));
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text.contains(
                "    SendEnv LC_* TZ
"
            ),
            "{}",
            out.text
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, &out.text).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let mut imported = SessionTree::default();
        imported.roots.clear();
        merge_bundle(&mut imported, &bundle, None, "", DuplicatePolicy::Skip);
        let id = imported.find_session_by_name("fwd").unwrap();
        let cfg = imported.resolve_session(id).unwrap().1;
        assert_eq!(cfg.environment, env);
    }
}

#[cfg(test)]
mod socks_auth_export_tests {
    use super::*;
    use crate::config::{SessionNode, SessionOverride};

    #[test]
    fn authenticated_socks_exports_dynamic_forward_without_credentials_and_warns() {
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(SessionNode::Session {
            id: Uuid::new_v4(),
            name: "proxy".into(),
            overrides: SessionOverride {
                host: Some("proxy.example.com".into()),
                forwards: Some(vec![PortForward {
                    kind: ForwardKind::Dynamic,
                    bind_host: "127.0.0.1".into(),
                    bind_port: 1080,
                    socks_username: Some("alice".into()),
                    socks_password_secret_ref: Some("s/socks_forward/f1".into()),
                    socks_password: Some(zeroize::Zeroizing::new("socks-pw-XYZ".into())),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        });
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text.contains("DynamicForward 127.0.0.1:1080"),
            "{}",
            out.text
        );
        assert!(!out.text.contains("alice"), "{}", out.text);
        assert!(!out.text.contains("socks-pw-XYZ"), "{}", out.text);
        assert!(!out.text.contains("socks_forward"), "{}", out.text);
        assert!(
            out.warnings.iter().any(|w| w.contains("proxy")
                && w.contains("OpenSSH DynamicForward does not support SOCKS5 authentication")),
            "{:?}",
            out.warnings
        );

        // Unauthenticated -D forwards produce no such warning.
        let mut tree2 = SessionTree::default();
        tree2.roots.clear();
        tree2.roots.push(SessionNode::Session {
            id: Uuid::new_v4(),
            name: "plain".into(),
            overrides: SessionOverride {
                host: Some("plain.example.com".into()),
                forwards: Some(vec![PortForward::default()]),
                ..Default::default()
            },
        });
        let out2 = export_ssh_config(&tree2, &ExportScope::All);
        assert!(
            !out2
                .warnings
                .iter()
                .any(|w| w.contains("SOCKS5 authentication")),
            "{:?}",
            out2.warnings
        );
    }

    #[test]
    fn exports_match_rules_unmapped_options_and_warns_on_native_checks() {
        use crate::rules::{ConditionalRule, RuleCondition, UnmappedSshOption};
        let mut tree = SessionTree::default();
        tree.roots.clear();
        tree.roots.push(crate::config::SessionNode::Session {
            id: Uuid::new_v4(),
            name: "db".into(),
            overrides: crate::config::SessionOverride {
                host: Some("10.20.0.10".into()),
                username: Some("base".into()),
                unmapped_ssh_options: Some(vec![
                    UnmappedSshOption {
                        key: "Compression".into(),
                        value: "yes".into(),
                    },
                    UnmappedSshOption {
                        key: "ProxyCommand".into(),
                        value: "evil".into(),
                    },
                ]),
                rules: Some(vec![
                    ConditionalRule {
                        name: "VPN network".into(),
                        when: RuleCondition::LocalNetwork {
                            cidrs: vec!["10.8.0.0/24".into()],
                            negate: false,
                        },
                        set: Box::new(SessionOverride {
                            username: Some("vpn-ops".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    ConditionalRule {
                        name: "Native TCP probe".into(),
                        when: RuleCondition::TcpReachable {
                            host: None,
                            port: None,
                            negate: true,
                        },
                        set: Box::new(SessionOverride {
                            port: Some(2222),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ]),
                forwards: Some(vec![PortForward {
                    kind: ForwardKind::Remote,
                    bind_host: "127.0.0.1".into(),
                    bind_port: 0,
                    target_host: "localhost".into(),
                    target_port: 8080,
                    enabled: true,
                    allow_non_loopback: false,
                    ..Default::default()
                }]),
                ..Default::default()
            },
        });
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text
                .contains("Match originalhost db localnetwork 10.8.0.0/24
    User vpn-ops
"),
            "{}",
            out.text
        );
        assert!(out.text.contains("    Compression yes
"), "{}", out.text);
        assert!(!out.text.contains("ProxyCommand"), "{}", out.text);
        assert!(
            out.text
                .contains("    RemoteForward 127.0.0.1:0 localhost:8080
"),
            "{}",
            out.text
        );
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("Native TCP probe") && w.contains("not exported")),
            "{:?}",
            out.warnings
        );
    }
}
