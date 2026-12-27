//! Parsers and models for the shorthand configuration UI (docs/profile-definition.md §6).
//!
//! Every parser here is strict: it rejects control characters, line breaks and anything
//! that could later inject an `ssh_config` directive, and it never accepts a secret.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{
    ForwardKind, JumpHostEntry, LogonAction, PortForward, SessionConfig, SessionNode,
    SessionOverride, SessionTree,
};
use crate::traits::{AuthMethod, Emulation, ProtocolKind};

/// Longest single-line shorthand accepted.
pub const MAX_LINE: usize = 4096;
/// Most sessions one bulk-create may add.
pub const MAX_BULK_SESSIONS: usize = 500;
/// Most hops in one jump chain.
pub const MAX_JUMP_HOPS: usize = 16;
/// Most environment variables on one session.
pub const MAX_ENV_VARS: usize = 64;

type R<T> = Result<T, String>;

fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}'
        )
}

/// Rejects oversized input and control or invisible formatting characters.
fn check_line(input: &str, what: &str) -> R<()> {
    if input.len() > MAX_LINE {
        return Err(format!("{what} is longer than {MAX_LINE} bytes"));
    }
    if input.chars().any(is_forbidden_char) {
        return Err(format!(
            "{what} contains a line break, control or invisible character"
        ));
    }
    Ok(())
}

/// Parses a TCP port in 1..=65535 (digits only).
pub fn parse_port(s: &str) -> R<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("port must be a number between 1 and 65535".into());
    }
    match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err("port must be a number between 1 and 65535".into()),
    }
}

fn validate_hostname(host: &str) -> R<String> {
    if host.is_empty() {
        return Err("hostname is required".into());
    }
    if host.len() > 253 {
        return Err("hostname is too long".into());
    }
    if host.starts_with('-') {
        return Err("hostname cannot start with '-'".into());
    }
    if !host
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("hostname may only contain letters, digits, '.', '-' and '_'".into());
    }
    if host.chars().all(|c| c == '.') {
        return Err("hostname is not valid".into());
    }
    Ok(host.to_string())
}

fn validate_ipv6(inner: &str) -> R<String> {
    inner
        .parse::<Ipv6Addr>()
        .map(|_| inner.to_string())
        .map_err(|_| "brackets must contain an IPv6 address".to_string())
}

/// Validates a username. `user:password` is refused so a password is never stored.
pub fn validate_user(user: &str) -> R<String> {
    if user.is_empty() {
        return Err("username is empty".into());
    }
    if user.contains(':') {
        return Err("username cannot contain ':'; passwords are not accepted here".into());
    }
    if user.len() > 128 {
        return Err("username is too long".into());
    }
    if user.starts_with('-') {
        return Err("username cannot start with '-'".into());
    }
    if !user
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '$' | '@' | '\\' | '+'))
    {
        return Err("username contains an unsupported character".into());
    }
    Ok(user.to_string())
}

fn validate_path(path: &str, what: &str) -> R<String> {
    check_line(path, what)?;
    let p = path.trim();
    if p.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if p.contains('"') || p.starts_with('-') {
        return Err(format!("{what} is not a valid path"));
    }
    Ok(p.to_string())
}

// ---------------------------------------------------------------------------
// 1. One-line target
// ---------------------------------------------------------------------------

/// A parsed `[user@]host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub user: Option<String>,
    /// Hostname or IP address; IPv6 is stored without brackets.
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    /// Canonical `[user@]host[:port]` text, bracketing IPv6.
    pub fn to_spec(&self) -> String {
        let mut s = String::new();
        if let Some(u) = &self.user {
            s.push_str(u);
            s.push('@');
        }
        if self.host.contains(':') {
            s.push('[');
            s.push_str(&self.host);
            s.push(']');
        } else {
            s.push_str(&self.host);
        }
        if let Some(p) = self.port {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s
    }

    /// Human-readable preview of the fields this target fills.
    pub fn preview(&self) -> String {
        format!(
            "User: {}   Host: {}   Port: {}",
            self.user.as_deref().unwrap_or("(unchanged)"),
            self.host,
            self.port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "(unchanged)".into())
        )
    }
}

/// Parses `[user@]host[:port]`, with IPv6 in brackets.
pub fn parse_target(input: &str) -> R<Target> {
    check_line(input, "target")?;
    let t = input.trim();
    if t.is_empty() {
        return Err("enter [user@]host[:port]".into());
    }
    if t.contains(char::is_whitespace) {
        return Err("target cannot contain spaces".into());
    }
    let (user, rest) = match t.rsplit_once('@') {
        Some((u, r)) => (Some(validate_user(u)?), r),
        None => (None, t),
    };
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (addr, after) = inner
            .split_once(']')
            .ok_or_else(|| "missing ']' after IPv6 address".to_string())?;
        let host = validate_ipv6(addr)?;
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_port(p)?)
        } else {
            return Err("expected ':port' after the IPv6 address".into());
        };
        (host, port)
    } else {
        match rest.matches(':').count() {
            0 => (validate_hostname(rest)?, None),
            1 => {
                let (h, p) = rest.split_once(':').unwrap_or((rest, ""));
                (validate_hostname(h)?, Some(parse_port(p)?))
            }
            _ => return Err("put IPv6 addresses in brackets, e.g. [2001:db8::1]:22".into()),
        }
    };
    Ok(Target { user, host, port })
}

// ---------------------------------------------------------------------------
// 2. Forward shorthand
// ---------------------------------------------------------------------------

/// Splits a forward spec on ':' outside brackets. Returns (text, was_bracketed).
fn split_forward(spec: &str) -> R<Vec<(String, bool)>> {
    let mut out = Vec::new();
    let mut rest = spec;
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let (addr, after) = inner
                .split_once(']')
                .ok_or_else(|| "missing ']' in forward".to_string())?;
            out.push((addr.to_string(), true));
            if after.is_empty() {
                break;
            }
            rest = after
                .strip_prefix(':')
                .ok_or_else(|| "expected ':' after ']'".to_string())?;
        } else {
            let (part, after) = match rest.split_once(':') {
                Some((p, a)) => (p, Some(a)),
                None => (rest, None),
            };
            if part.contains(['[', ']']) {
                return Err("misplaced bracket in forward".into());
            }
            out.push((part.to_string(), false));
            match after {
                Some(a) => rest = a,
                None => break,
            }
        }
        if out.len() > 4 {
            return Err("too many fields in forward; bracket IPv6 addresses".into());
        }
    }
    Ok(out)
}

fn forward_host(part: &(String, bool)) -> R<String> {
    if part.1 {
        validate_ipv6(&part.0)
    } else {
        validate_hostname(&part.0)
    }
}

fn forward_bind(part: &(String, bool)) -> R<String> {
    if !part.1 && (part.0.is_empty() || part.0 == "*") {
        return Ok("0.0.0.0".into());
    }
    forward_host(part)
}

fn forward_port(part: &(String, bool)) -> R<u16> {
    if part.1 {
        return Err("port cannot be bracketed".into());
    }
    parse_port(&part.0)
}

/// Parses the argument of `ssh -L/-R/-D`. The result never opts in to non-loopback binds.
pub fn parse_forward_spec(kind: ForwardKind, spec: &str) -> R<PortForward> {
    check_line(spec, "forward")?;
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("enter a forward such as 8080:host:80".into());
    }
    if spec.contains('/') {
        return Err("Unix-socket forwards are not supported".into());
    }
    if spec.contains(char::is_whitespace) {
        return Err("forward cannot contain spaces".into());
    }
    let parts = split_forward(spec)?;
    let mut f = PortForward {
        kind,
        allow_non_loopback: false,
        ..PortForward::default()
    };
    match (kind, parts.as_slice()) {
        (ForwardKind::Dynamic, [p]) => f.bind_port = forward_port(p)?,
        (ForwardKind::Dynamic, [b, p]) => {
            f.bind_host = forward_bind(b)?;
            f.bind_port = forward_port(p)?;
        }
        (ForwardKind::Dynamic, _) => return Err("use D [bind:]port".into()),
        (_, [p, h, hp]) => {
            f.bind_port = forward_port(p)?;
            f.target_host = forward_host(h)?;
            f.target_port = forward_port(hp)?;
        }
        (_, [b, p, h, hp]) => {
            f.bind_host = forward_bind(b)?;
            f.bind_port = forward_port(p)?;
            f.target_host = forward_host(h)?;
            f.target_port = forward_port(hp)?;
        }
        _ => return Err("use [bind:]port:host:hostport".into()),
    }
    Ok(f)
}

/// Parses one forward shorthand line: `L 8080:intranet:80`, `R 9000:localhost:9001`, `D 1080`.
pub fn parse_forward(input: &str) -> R<PortForward> {
    check_line(input, "forward")?;
    let t = input.trim();
    let t = t.strip_prefix('-').unwrap_or(t);
    let mut chars = t.chars();
    let kind = match chars.next() {
        Some('L' | 'l') => ForwardKind::Local,
        Some('R' | 'r') => ForwardKind::Remote,
        Some('D' | 'd') => ForwardKind::Dynamic,
        _ => return Err("start with L, R or D, e.g. L 8080:intranet:80".into()),
    };
    parse_forward_spec(kind, chars.as_str())
}

/// Preview text for a parsed forward, including the non-loopback opt-in reminder.
pub fn forward_preview(f: &PortForward) -> String {
    let mut s = f.describe();
    if f.needs_non_loopback_opt_in() {
        s.push_str(" (non-loopback bind: stays refused until you allow non-loopback)");
    }
    s
}

// ---------------------------------------------------------------------------
// 3. Jump chain
// ---------------------------------------------------------------------------

fn all_sessions(tree: &SessionTree) -> Vec<(Uuid, String, String)> {
    fn walk(nodes: &[SessionNode], prefix: &str, out: &mut Vec<(Uuid, String, String)>) {
        for n in nodes {
            let path = if prefix.is_empty() {
                n.name().to_string()
            } else {
                format!("{prefix}/{}", n.name())
            };
            match n {
                SessionNode::Session { id, name, .. } => out.push((*id, name.clone(), path)),
                SessionNode::Folder { children, .. } => walk(children, &path, out),
            }
        }
    }
    let mut out = Vec::new();
    walk(&tree.roots, "", &mut out);
    out
}

/// Parses a comma-separated jump chain (outermost first). Each hop is a saved session
/// path or unique name, or `[user@]host[:port]`. `none` yields an empty chain.
pub fn parse_jump_chain(
    input: &str,
    tree: &SessionTree,
    editing_id: Option<Uuid>,
) -> R<Vec<JumpHostEntry>> {
    check_line(input, "jump chain")?;
    let t = input.trim();
    if t.is_empty() {
        return Err("enter hops separated by commas, or none".into());
    }
    if t.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let sessions = all_sessions(tree);
    let mut out: Vec<JumpHostEntry> = Vec::new();
    for (i, raw) in t.split(',').enumerate() {
        let hop = raw.trim();
        let n = i + 1;
        if n > MAX_JUMP_HOPS {
            return Err(format!("at most {MAX_JUMP_HOPS} hops are allowed"));
        }
        if hop.is_empty() {
            return Err(format!("hop {n} is empty"));
        }
        let mut found: Vec<Uuid> = sessions
            .iter()
            .filter(|(_, _, path)| path == hop)
            .map(|s| s.0)
            .collect();
        if found.is_empty() {
            found = sessions
                .iter()
                .filter(|(_, name, _)| name == hop)
                .map(|s| s.0)
                .collect();
        }
        let entry = match found.as_slice() {
            [] => {
                let target = parse_target(hop).map_err(|e| format!("hop {n}: {e}"))?;
                JumpHostEntry::Spec {
                    spec: target.to_spec(),
                }
            }
            [id] => JumpHostEntry::Session { session_id: *id },
            _ => {
                return Err(format!(
                    "hop {n}: more than one saved session is named \"{hop}\"; use its folder path"
                ));
            }
        };
        if out.contains(&entry) {
            return Err(format!("hop {n} repeats an earlier hop"));
        }
        out.push(entry);
    }
    let probe = SessionConfig {
        jump_hosts: out.clone(),
        ..SessionConfig::default()
    };
    tree.resolve_jump_chain(editing_id, &probe)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Text form of a jump chain, using saved session paths.
pub fn format_jump_chain(entries: &[JumpHostEntry], tree: &SessionTree) -> String {
    entries
        .iter()
        .map(|e| match e {
            JumpHostEntry::Session { session_id } => tree
                .node_path(*session_id)
                .unwrap_or_else(|| session_id.to_string()),
            JumpHostEntry::Spec { spec } => spec.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// 5. Presets
// ---------------------------------------------------------------------------

/// Built-in session presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    NetworkDeviceSsh,
    NetworkDeviceTelnet,
    LegacyDevice,
}

impl Preset {
    pub const ALL: [Preset; 3] = [
        Preset::NetworkDeviceSsh,
        Preset::NetworkDeviceTelnet,
        Preset::LegacyDevice,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Preset::NetworkDeviceSsh => "Network device (SSH)",
            Preset::NetworkDeviceTelnet => "Network device (Telnet)",
            Preset::LegacyDevice => "Legacy device",
        }
    }

    /// The overrides this preset sets.
    pub fn overrides(self) -> SessionOverride {
        match self {
            Preset::NetworkDeviceSsh | Preset::NetworkDeviceTelnet => SessionOverride {
                protocol: Some(if self == Preset::NetworkDeviceSsh {
                    ProtocolKind::Ssh2
                } else {
                    ProtocolKind::Telnet
                }),
                emulation: Some(Emulation::Vt100),
                anti_idle: Some(true),
                ..SessionOverride::default()
            },
            Preset::LegacyDevice => SessionOverride {
                protocol: Some(ProtocolKind::Ssh2),
                allow_legacy_ssh_algorithms: Some(true),
                ssh_algorithms: Some(SshAlgorithms::default()),
                ..SessionOverride::default()
            },
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Preset::NetworkDeviceSsh => {
                "SSH2, VT100 emulation, anti-idle on. Anti-idle only sends on Telnet and Raw TCP; SSH2 uses its keepalive."
            }
            Preset::NetworkDeviceTelnet => "Telnet, VT100 emulation, anti-idle on.",
            Preset::LegacyDevice => "SSH2 with legacy SSH algorithms allowed.",
        }
    }

    pub fn warning(self) -> Option<&'static str> {
        match self {
            Preset::NetworkDeviceSsh => None,
            Preset::NetworkDeviceTelnet => {
                Some("Warning: Telnet sends everything, including passwords, unencrypted.")
            }
            Preset::LegacyDevice => Some(
                "Warning: legacy algorithms (CBC ciphers, DSA, SHA-1) are weaker. Use only for old devices that need them.",
            ),
        }
    }

    /// Applies the preset onto an existing override layer. A port that equals the old
    /// protocol's default is dropped so the new protocol's default applies.
    pub fn apply(self, o: &mut SessionOverride, current: &SessionConfig) {
        let p = self.overrides();
        if let Some(proto) = p.protocol {
            if proto != current.protocol && o.port == Some(current.protocol.default_port()) {
                o.port = None;
            }
            o.protocol = Some(proto);
        }
        if p.emulation.is_some() {
            o.emulation = p.emulation;
        }
        if p.anti_idle.is_some() {
            o.anti_idle = p.anti_idle;
        }
        if p.allow_legacy_ssh_algorithms.is_some() {
            o.allow_legacy_ssh_algorithms = p.allow_legacy_ssh_algorithms;
            o.ssh_algorithms = p.ssh_algorithms;
        }
    }
}

/// Applies a preset to a saved session's overrides or a folder's defaults.
pub fn apply_preset_to_node(tree: &mut SessionTree, id: Uuid, preset: Preset) -> R<()> {
    let parent = tree
        .parent_of(id)
        .ok_or_else(|| "that item no longer exists".to_string())?;
    let inherited = tree.inherited_config_in_folder(parent);
    let o = match tree.find_node_mut(id) {
        Some(SessionNode::Session { overrides, .. }) => overrides,
        Some(SessionNode::Folder { defaults, .. }) => defaults,
        None => return Err("that item no longer exists".into()),
    };
    let current = o.apply_onto(inherited);
    preset.apply(o, &current);
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Bulk create
// ---------------------------------------------------------------------------

/// One session parsed from a host list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkEntry {
    pub name: String,
    pub target: Target,
}

impl BulkEntry {
    /// Only the fields the line gave; everything else inherits from the folder.
    pub fn overrides(&self) -> SessionOverride {
        SessionOverride {
            host: Some(self.target.host.clone()),
            username: self.target.user.clone(),
            port: self.target.port,
            ..SessionOverride::default()
        }
    }
}

/// Parses lines of `target` or `name,target`. Blank lines and `#` comments are skipped.
pub fn parse_host_list(input: &str) -> R<Vec<BulkEntry>> {
    if input.len() > 256 * 1024 {
        return Err("host list is too large".into());
    }
    let mut out: Vec<BulkEntry> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, line) in input.split('\n').enumerate() {
        let n = i + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        check_line(line, "line").map_err(|e| format!("line {n}: {e}"))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_BULK_SESSIONS {
            return Err(format!("at most {MAX_BULK_SESSIONS} sessions at once"));
        }
        let (name, target_text) = match line.split_once(',') {
            Some((a, b)) => (Some(a.trim()), b.trim()),
            None => (None, line),
        };
        let target = parse_target(target_text).map_err(|e| format!("line {n}: {e}"))?;
        let name = match name {
            Some("") => return Err(format!("line {n}: name is empty")),
            Some(s) => {
                if s.len() > 128 || s.contains(['/', '"']) {
                    return Err(format!(
                        "line {n}: name is too long or contains '/' or '\"'"
                    ));
                }
                s.to_string()
            }
            None => target.host.clone(),
        };
        if !seen.insert(name.clone()) {
            return Err(format!("line {n}: duplicate name \"{name}\""));
        }
        out.push(BulkEntry { name, target });
    }
    if out.is_empty() {
        return Err("enter at least one host".into());
    }
    Ok(out)
}

/// Adds the entries as sessions inside `folder`.
pub fn bulk_create(tree: &mut SessionTree, folder: Uuid, entries: &[BulkEntry]) -> R<usize> {
    let Some(SessionNode::Folder { children, .. }) = tree.find_node_mut(folder) else {
        return Err("that folder no longer exists".into());
    };
    for e in entries {
        if children.iter().any(|c| c.name() == e.name) {
            return Err(format!("\"{}\" already exists in this folder", e.name));
        }
    }
    for e in entries {
        children.push(SessionNode::Session {
            id: Uuid::new_v4(),
            name: e.name.clone(),
            overrides: e.overrides(),
        });
    }
    Ok(entries.len())
}

// ---------------------------------------------------------------------------
// 7. Logon action one-liner
// ---------------------------------------------------------------------------

fn check_escapes(send: &str) -> R<()> {
    let b = send.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            match b.get(i + 1) {
                Some(b'r' | b'n' | b't' | b'e' | b'0' | b'\\') => i += 2,
                Some(b'x') => {
                    let hex = b.get(i + 2..i + 4);
                    if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                        return Err("\\x needs two hex digits".into());
                    }
                    i += 4;
                }
                _ => return Err("unknown escape; use \\r \\n \\t \\e \\0 \\xHH or \\\\".into()),
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Parses `expect => send`. `secret:` as the send creates a hidden step whose value is
/// entered afterwards in the masked Send field and stored in the credential store.
pub fn parse_logon_action(input: &str) -> R<LogonAction> {
    check_line(input, "logon action")?;
    let (expect, send) = input
        .split_once("=>")
        .ok_or_else(|| "use expect => send, e.g. login: => admin\\r".to_string())?;
    let expect = expect.trim().to_string();
    let send = send.trim();
    if send.is_empty() {
        return Err("enter the text to send after =>".into());
    }
    if send.len() >= 7 && send.is_char_boundary(7) && send[..7].eq_ignore_ascii_case("secret:") {
        if !send[7..].trim().is_empty() {
            return Err(
                "don't type the secret here; use just secret: and enter it in the masked Send field"
                    .into(),
            );
        }
        return Ok(LogonAction {
            expect,
            hide_echo: true,
            ..LogonAction::default()
        });
    }
    check_escapes(send)?;
    Ok(LogonAction {
        expect,
        send: send.to_string(),
        ..LogonAction::default()
    })
}

/// True when a plain send follows a prompt that looks like a password prompt.
pub fn logon_looks_secret(a: &LogonAction) -> bool {
    let e = a.expect.to_lowercase();
    !a.hide_echo && (e.contains("pass") || e.contains("secret") || e.contains("token"))
}

// ---------------------------------------------------------------------------
// 8. Environment
// ---------------------------------------------------------------------------

/// SSH environment variables (`SetEnv`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvironmentConfig {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    /// Local variable names or `*`/`?` patterns (`SendEnv`) forwarded with their local
    /// values at connect time. Empty forwards nothing; there is no built-in list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub send: Vec<String>,
}

impl EnvironmentConfig {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.send.is_empty()
    }

    /// Validates every variable (also used for hand-edited files at connect time).
    pub fn validate(&self) -> R<()> {
        if self.set.len() > MAX_ENV_VARS {
            return Err(format!("at most {MAX_ENV_VARS} environment variables"));
        }
        for (k, v) in &self.set {
            validate_env(k, v)?;
        }
        if self.send.len() > MAX_ENV_VARS {
            return Err(format!(
                "at most {MAX_ENV_VARS} forwarded variable patterns"
            ));
        }
        for p in &self.send {
            validate_send_pattern(p)?;
        }
        Ok(())
    }

    /// Local variables to forward: every `(name, value)` in `local` whose name matches a
    /// `send` pattern and is not already in `set` (`set` wins on conflicts).
    pub fn forwarded<'a>(
        &self,
        local: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (name, value) in local {
            if self.set.contains_key(name) || out.iter().any(|(n, _)| n == name) {
                continue;
            }
            if self.send.iter().any(|p| glob_match(p, name)) {
                out.push((name.to_string(), value.to_string()));
            }
        }
        out.sort();
        out
    }
}

/// Case-sensitive `*`/`?` glob match for forwarded variable patterns.
pub fn glob_match(pattern: &str, text: &str) -> bool {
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

/// A forwarded-variable entry: a variable name that may contain `*` and `?`.
pub fn validate_send_pattern(p: &str) -> R<()> {
    let mut chars = p.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '*' || c == '?')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '*' | '?'))
        && p.len() <= 128;
    if !ok {
        return Err(format!(
            "{p:?}: forwarded variable names use letters, digits, '_', '*' and '?', up to 128 characters"
        ));
    }
    Ok(())
}

/// Parses a whitespace- or comma-separated list of forwarded variable names/patterns.
pub fn parse_send_patterns(input: &str) -> R<Vec<String>> {
    check_line(input, "forwarded variables")?;
    let mut out: Vec<String> = Vec::new();
    for tok in input.split(|c: char| c.is_whitespace() || c == ',') {
        if tok.is_empty() {
            continue;
        }
        validate_send_pattern(tok)?;
        if !out.iter().any(|o| o == tok) {
            out.push(tok.to_string());
        }
    }
    if out.len() > MAX_ENV_VARS {
        return Err(format!(
            "at most {MAX_ENV_VARS} forwarded variable patterns"
        ));
    }
    Ok(out)
}

pub(crate) fn validate_env(name: &str, value: &str) -> R<()> {
    let mut chars = name.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128;
    if !ok {
        return Err(
            "variable names use letters, digits and '_' and don't start with a digit".into(),
        );
    }
    check_line(value, "variable value")?;
    if value.len() > 1024 || value.contains('"') {
        return Err(format!("{name}: value is too long or contains '\"'"));
    }
    Ok(())
}

/// A non-blocking warning when an environment variable name looks like it holds a secret.
/// Such variables are still accepted: they are stored in plain text and sent to the server.
pub fn secretish_env_warning(name: &str) -> Option<String> {
    let upper = name.to_ascii_uppercase();
    const SECRETISH: [&str; 9] = [
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "SECRET",
        "TOKEN",
        "APIKEY",
        "API_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
    ];
    SECRETISH.iter().any(|s| upper.contains(s)).then(|| {
        format!("{name} looks like a secret; environment variables are stored in plain text and sent to the server")
    })
}

/// Secret-name warnings for every variable in the environment.
pub fn secretish_env_warnings(env: &EnvironmentConfig) -> Vec<String> {
    env.set
        .keys()
        .chain(env.send.iter())
        .filter_map(|k| secretish_env_warning(k))
        .collect()
}

/// Parses space-separated `NAME=VALUE` pairs. Quote a value that contains spaces.
pub fn parse_environment(input: &str) -> R<EnvironmentConfig> {
    check_line(input, "environment")?;
    let mut env = EnvironmentConfig::default();
    for tok in tokenize(input)? {
        let (k, v) = tok
            .split_once('=')
            .ok_or_else(|| "use NAME=VALUE pairs separated by spaces".to_string())?;
        validate_env(k, v)?;
        if env.set.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("{k} is set twice"));
        }
        if env.set.len() > MAX_ENV_VARS {
            return Err(format!("at most {MAX_ENV_VARS} environment variables"));
        }
    }
    Ok(env)
}

/// Text form of an environment, round-trippable through `parse_environment`.
pub fn format_environment(env: &EnvironmentConfig) -> String {
    env.set
        .iter()
        .map(|(k, v)| {
            if v.contains(char::is_whitespace) || v.contains('\'') {
                format!("{k}=\"{v}\"")
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// 9. Algorithms
// ---------------------------------------------------------------------------

/// Custom SSH algorithm lists in OpenSSH syntax. An empty list keeps the preset's list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshAlgorithms {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ciphers: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub macs: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host_key: String,
    /// Public-key signature algorithms offered for publickey authentication
    /// (ssh_config `PubkeyAcceptedAlgorithms`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pubkey: String,
}

/// One algorithm category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgKind {
    Ciphers,
    Macs,
    Kex,
    HostKey,
    Pubkey,
}

impl AlgKind {
    pub const ALL: [AlgKind; 5] = [
        AlgKind::Ciphers,
        AlgKind::Macs,
        AlgKind::Kex,
        AlgKind::HostKey,
        AlgKind::Pubkey,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AlgKind::Ciphers => "Ciphers",
            AlgKind::Macs => "MACs",
            AlgKind::Kex => "Kex",
            AlgKind::HostKey => "Host key",
            AlgKind::Pubkey => "Public key",
        }
    }

    /// Modern algorithms in VaultCRT's preference order (kept in sync with vaultcrt-net).
    pub fn modern(self) -> &'static [&'static str] {
        match self {
            AlgKind::Ciphers => &[
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ],
            AlgKind::Macs => &[
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
            ],
            AlgKind::Kex => &[
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp521",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group17-sha512",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group15-sha512",
                "diffie-hellman-group14-sha256",
            ],
            AlgKind::HostKey => &[
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-mldsa44-ed25519",
                "ssh-mldsa87-p384",
            ],
            // OpenSSH's default PubkeyAcceptedAlgorithms order (certificate variants
            // first), plus the ML-DSA composite keys russh supports.
            AlgKind::Pubkey => &[
                "ssh-ed25519-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                "sk-ssh-ed25519-cert-v01@openssh.com",
                "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "rsa-sha2-512-cert-v01@openssh.com",
                "rsa-sha2-256-cert-v01@openssh.com",
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "sk-ssh-ed25519@openssh.com",
                "sk-ecdsa-sha2-nistp256@openssh.com",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-mldsa44-ed25519",
                "ssh-mldsa87-p384",
            ],
        }
    }

    /// Legacy algorithms, available only with `allow_legacy_ssh_algorithms`.
    pub fn legacy(self) -> &'static [&'static str] {
        match self {
            AlgKind::Ciphers => &["aes256-cbc", "aes192-cbc", "aes128-cbc"],
            AlgKind::Macs => &["hmac-sha1-etm@openssh.com", "hmac-sha1"],
            AlgKind::Kex => &[
                "diffie-hellman-group-exchange-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group1-sha1",
            ],
            AlgKind::HostKey => &["ssh-rsa", "ssh-dss"],
            AlgKind::Pubkey => &[
                "ssh-rsa-cert-v01@openssh.com",
                "ssh-dss-cert-v01@openssh.com",
                "ssh-rsa",
                "ssh-dss",
            ],
        }
    }

    /// Resolves an OpenSSH-style list (`a,b`, `+a`, `-a`, `^a`) against the preset.
    pub fn resolve(self, spec: &str, allow_legacy: bool) -> R<Vec<&'static str>> {
        check_line(spec, self.label())?;
        let mut base: Vec<&'static str> = self.modern().to_vec();
        if allow_legacy {
            base.extend_from_slice(self.legacy());
        }
        let spec = spec.trim();
        if spec.is_empty() {
            return Ok(base);
        }
        let (mode, body) = match spec.as_bytes()[0] {
            b'+' | b'-' | b'^' => (spec.as_bytes()[0], &spec[1..]),
            _ => (0, spec),
        };
        let mut names: Vec<&'static str> = Vec::new();
        for raw in body.split(',') {
            let n = raw.trim();
            if n.is_empty() {
                return Err(format!("{}: empty entry in list", self.label()));
            }
            let found = if let Some(m) = self.modern().iter().find(|m| **m == n) {
                *m
            } else if let Some(l) = self.legacy().iter().find(|l| **l == n) {
                if !allow_legacy && mode != b'-' {
                    return Err(format!(
                        "{}: {n} is a legacy algorithm; allow legacy algorithms first",
                        self.label()
                    ));
                }
                *l
            } else {
                return Err(format!("{}: unsupported algorithm \"{n}\"", self.label()));
            };
            if !names.contains(&found) {
                names.push(found);
            }
        }
        let out: Vec<&'static str> = match mode {
            b'+' => {
                for n in names {
                    if !base.contains(&n) {
                        base.push(n);
                    }
                }
                base
            }
            b'-' => base.into_iter().filter(|b| !names.contains(b)).collect(),
            b'^' => {
                for b in base {
                    if !names.contains(&b) {
                        names.push(b);
                    }
                }
                names
            }
            _ => names,
        };
        if out.is_empty() {
            return Err(format!("{}: no algorithms left", self.label()));
        }
        Ok(out)
    }
}

impl SshAlgorithms {
    pub fn is_empty(&self) -> bool {
        AlgKind::ALL.iter().all(|k| self.get(*k).is_empty())
    }

    pub fn get(&self, k: AlgKind) -> &str {
        match k {
            AlgKind::Ciphers => &self.ciphers,
            AlgKind::Macs => &self.macs,
            AlgKind::Kex => &self.kex,
            AlgKind::HostKey => &self.host_key,
            AlgKind::Pubkey => &self.pubkey,
        }
    }

    pub fn get_mut(&mut self, k: AlgKind) -> &mut String {
        match k {
            AlgKind::Ciphers => &mut self.ciphers,
            AlgKind::Macs => &mut self.macs,
            AlgKind::Kex => &mut self.kex,
            AlgKind::HostKey => &mut self.host_key,
            AlgKind::Pubkey => &mut self.pubkey,
        }
    }

    pub fn validate(&self, allow_legacy: bool) -> R<()> {
        for k in AlgKind::ALL {
            k.resolve(self.get(k), allow_legacy)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. ssh command line
// ---------------------------------------------------------------------------

/// Splits on spaces with single and double quotes. Backslashes stay literal so Windows
/// paths survive.
fn tokenize(input: &str) -> R<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    for c in input.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_tok = true;
            }
            None if c.is_whitespace() => {
                if in_tok {
                    out.push(std::mem::take(&mut cur));
                    in_tok = false;
                }
            }
            None => {
                cur.push(c);
                in_tok = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".into());
    }
    if in_tok {
        out.push(cur);
    }
    Ok(out)
}

/// Result of parsing a pasted `ssh` command line.
#[derive(Clone, Debug, PartialEq)]
pub struct SshCommand {
    /// Overrides to apply. `forward_agent` is never set to true here.
    pub overrides: SessionOverride,
    /// The command asked for agent forwarding (`-A` or `ForwardAgent=yes`); the user must
    /// opt in separately.
    pub wants_forward_agent: bool,
    /// Options that were not applied.
    pub ignored: Vec<String>,
    /// Non-blocking warnings, such as environment variable names that look like secrets.
    pub warnings: Vec<String>,
}

impl SshCommand {
    /// Overrides with the user's agent-forwarding decision applied.
    pub fn to_overrides(&self, enable_forward_agent: bool) -> SessionOverride {
        let mut o = self.overrides.clone();
        if self.wants_forward_agent {
            o.forward_agent = Some(enable_forward_agent);
        }
        o
    }

    /// Preview lines of what will be applied.
    pub fn preview(&self, tree: &SessionTree) -> Vec<String> {
        let o = &self.overrides;
        let mut v = Vec::new();
        let mut add = |k: &str, val: Option<String>| {
            if let Some(val) = val {
                v.push(format!("{k}: {val}"));
            }
        };
        add("Host", o.host.clone());
        add("User", o.username.clone());
        add("Port", o.port.map(|p| p.to_string()));
        add("Key file", o.identity_file.clone());
        add("Certificate", o.certificate_file.clone());
        add(
            "Jump hosts",
            o.jump_hosts.as_ref().map(|j| {
                if j.is_empty() {
                    "none".into()
                } else {
                    format_jump_chain(j, tree)
                }
            }),
        );
        for f in o.forwards.iter().flatten() {
            add("Forward", Some(forward_preview(f)));
        }
        add("Keepalive (s)", o.keepalive_secs.map(|s| s.to_string()));
        add(
            "Connect timeout (s)",
            o.ssh_connect_timeout_secs.map(|s| s.to_string()),
        );
        add(
            "Environment",
            o.environment.as_ref().map(format_environment),
        );
        if let Some(a) = &o.ssh_algorithms {
            for k in AlgKind::ALL {
                if !a.get(k).is_empty() {
                    add(k.label(), Some(a.get(k).to_string()));
                }
            }
        }
        if o.forward_agent == Some(false) {
            add("Agent forwarding", Some("off".into()));
        }
        v
    }
}

fn parse_yes_no(v: &str, key: &str) -> R<bool> {
    match v.to_ascii_lowercase().as_str() {
        "yes" | "true" => Ok(true),
        "no" | "false" => Ok(false),
        _ => Err(format!("{key} must be yes or no")),
    }
}

fn parse_secs(v: &str, key: &str) -> R<u64> {
    if v.is_empty() || v.len() > 6 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{key} must be a whole number of seconds"));
    }
    v.parse::<u64>().map_err(|e| e.to_string())
}

/// `-o LocalForward="8080 host:80"` style forward.
fn parse_config_forward(kind: ForwardKind, v: &str) -> R<PortForward> {
    let parts: Vec<&str> = v.split_whitespace().collect();
    match (kind, parts.as_slice()) {
        (ForwardKind::Dynamic, [one]) => parse_forward_spec(kind, one),
        (ForwardKind::Local | ForwardKind::Remote, [a, b]) => {
            if !b.contains(':') {
                return Err("forward destination must be host:port".into());
            }
            parse_forward_spec(kind, &format!("{a}:{b}"))
        }
        _ => Err("unsupported forward form".into()),
    }
}

/// True when the text looks like a pasted `ssh` command rather than a bare target.
pub fn looks_like_ssh_command(input: &str) -> bool {
    let mut words = input.split_whitespace();
    let first = words.next().unwrap_or("");
    is_ssh_program(first) && words.next().is_some()
}

fn is_ssh_program(s: &str) -> bool {
    let base = s.rsplit(['/', '\\']).next().unwrap_or(s);
    base.eq_ignore_ascii_case("ssh") || base.eq_ignore_ascii_case("ssh.exe")
}

/// Parses an `ssh ...` command line into session overrides. Nothing is executed.
pub fn parse_ssh_command(input: &str, tree: &SessionTree) -> R<SshCommand> {
    // A pasted command often ends with one line break.
    let input = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(input);
    check_line(input, "ssh command")?;
    let tokens = tokenize(input)?;
    let Some(first) = tokens.first() else {
        return Err("paste an ssh command".into());
    };
    if !is_ssh_program(first) {
        return Err("the command must start with ssh".into());
    }
    let mut o = SessionOverride {
        protocol: Some(ProtocolKind::Ssh2),
        ..SessionOverride::default()
    };
    let mut ignored = Vec::new();
    let mut warnings = Vec::new();
    let mut forwards: Vec<PortForward> = Vec::new();
    let mut agent: Option<bool> = None;
    let mut env = EnvironmentConfig::default();
    let mut algs = SshAlgorithms::default();
    let mut dest: Option<Target> = None;
    let mut hostname_override: Option<String> = None;
    let mut i = 1;
    let mut options_done = false;
    while i < tokens.len() {
        let tok = tokens[i].clone();
        i += 1;
        if !options_done && tok == "--" {
            options_done = true;
            continue;
        }
        if options_done || !tok.starts_with('-') || tok.len() == 1 {
            if dest.is_some() {
                ignored.push("remote command (not supported)".to_string());
                break;
            }
            let d = match tok.strip_prefix("ssh://") {
                Some(u) => u.strip_suffix('/').unwrap_or(u),
                None => tok.as_str(),
            };
            // ssh accepts a bare IPv6 destination.
            let (u, h) = match d.rsplit_once('@') {
                Some((u, h)) => (Some(u), h),
                None => (None, d),
            };
            let target = if matches!(h.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                Target {
                    user: u.map(validate_user).transpose()?,
                    host: h.to_string(),
                    port: None,
                }
            } else {
                parse_target(d).map_err(|e| format!("destination: {e}"))?
            };
            dest = Some(target);
            continue;
        }
        let flags: Vec<char> = tok[1..].chars().collect();
        let mut j = 0;
        while j < flags.len() {
            let f = flags[j];
            j += 1;
            let takes_arg = "BbcDEeFIiJLlmOopQRSWw".contains(f);
            if !takes_arg {
                match f {
                    'A' => agent = Some(true),
                    'a' => agent = Some(false),
                    c if c.is_ascii_alphanumeric() => ignored.push(format!("-{c}")),
                    _ => return Err("invalid option in ssh command".into()),
                }
                continue;
            }
            let arg: String = if j < flags.len() {
                let s = flags[j..].iter().collect();
                j = flags.len();
                s
            } else if i < tokens.len() {
                i += 1;
                tokens[i - 1].clone()
            } else {
                return Err(format!("-{f} needs a value"));
            };
            match f {
                'p' => o.port = Some(parse_port(&arg).map_err(|e| format!("-p: {e}"))?),
                'l' => o.username = Some(validate_user(&arg).map_err(|e| format!("-l: {e}"))?),
                'i' => {
                    let p = validate_path(&arg, "-i")?;
                    if o.identity_file.is_some() {
                        ignored.push("additional -i key file (only the first is used)".into());
                    } else {
                        o.identity_file = Some(p);
                        o.auth_method = Some(AuthMethod::PublicKey);
                    }
                }
                'J' => {
                    o.jump_hosts =
                        Some(parse_jump_chain(&arg, tree, None).map_err(|e| format!("-J: {e}"))?);
                }
                'L' | 'R' | 'D' => {
                    let kind = match f {
                        'L' => ForwardKind::Local,
                        'R' => ForwardKind::Remote,
                        _ => ForwardKind::Dynamic,
                    };
                    forwards
                        .push(parse_forward_spec(kind, &arg).map_err(|e| format!("-{f}: {e}"))?);
                }
                'o' => {
                    let a = arg.trim();
                    let split = a
                        .find(|c: char| c == '=' || c.is_whitespace())
                        .ok_or_else(|| "-o needs Key=Value".to_string())?;
                    let key = &a[..split];
                    let val = a[split..].trim_start();
                    let val = val.strip_prefix('=').unwrap_or(val).trim();
                    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
                        return Err("-o has an invalid option name".into());
                    }
                    let lk = key.to_ascii_lowercase();
                    let err = |e: String| format!("-o {key}: {e}");
                    match lk.as_str() {
                        "hostname" => {
                            let h = if let Some(inner) =
                                val.strip_prefix('[').and_then(|v| v.strip_suffix(']'))
                            {
                                validate_ipv6(inner)
                            } else if val.parse::<Ipv6Addr>().is_ok() {
                                Ok(val.to_string())
                            } else {
                                validate_hostname(val)
                            }
                            .map_err(err)?;
                            hostname_override.get_or_insert(h);
                        }
                        "port" => {
                            let p = parse_port(val).map_err(err)?;
                            o.port.get_or_insert(p);
                        }
                        "user" => {
                            let u = validate_user(val).map_err(err)?;
                            o.username.get_or_insert(u);
                        }
                        "identityfile" => {
                            let p = validate_path(val, "IdentityFile")?;
                            if o.identity_file.is_none() {
                                o.identity_file = Some(p);
                                o.auth_method = Some(AuthMethod::PublicKey);
                            } else {
                                ignored.push(
                                    "additional IdentityFile (only the first is used)".into(),
                                );
                            }
                        }
                        "certificatefile" => {
                            let p = validate_path(val, "CertificateFile")?;
                            o.certificate_file.get_or_insert(p);
                        }
                        "proxyjump" => {
                            let jh = parse_jump_chain(val, tree, None).map_err(err)?;
                            o.jump_hosts.get_or_insert(jh);
                        }
                        "forwardagent" => {
                            let b = parse_yes_no(val, "ForwardAgent")?;
                            agent.get_or_insert(b);
                        }
                        "localforward" => forwards
                            .push(parse_config_forward(ForwardKind::Local, val).map_err(err)?),
                        "remoteforward" => forwards
                            .push(parse_config_forward(ForwardKind::Remote, val).map_err(err)?),
                        "dynamicforward" => forwards
                            .push(parse_config_forward(ForwardKind::Dynamic, val).map_err(err)?),
                        "serveraliveinterval" => {
                            let s = parse_secs(val, "ServerAliveInterval")?;
                            o.keepalive_secs.get_or_insert(s);
                        }
                        "connecttimeout" => {
                            let s = if val.eq_ignore_ascii_case("none") {
                                0
                            } else {
                                parse_secs(val, "ConnectTimeout")?
                            };
                            o.ssh_connect_timeout_secs.get_or_insert(s);
                        }
                        "sendenv" => {
                            // Accumulates like OpenSSH; a leading '-' removes earlier patterns
                            // that match.
                            for tok in val.split(|c: char| c.is_whitespace() || c == ',') {
                                if tok.is_empty() {
                                    continue;
                                }
                                if let Some(pat) = tok.strip_prefix('-') {
                                    env.send.retain(|e| !glob_match(pat, e));
                                    continue;
                                }
                                validate_send_pattern(tok).map_err(err)?;
                                if !env.send.iter().any(|e| e == tok) {
                                    env.send.push(tok.to_string());
                                }
                            }
                        }
                        "setenv" => {
                            let e = parse_environment(val).map_err(err)?;
                            for (k, v) in e.set {
                                env.set.entry(k).or_insert(v);
                            }
                        }
                        "ciphers"
                        | "macs"
                        | "kexalgorithms"
                        | "hostkeyalgorithms"
                        | "pubkeyacceptedalgorithms"
                        | "pubkeyacceptedkeytypes" => {
                            let k = match lk.as_str() {
                                "ciphers" => AlgKind::Ciphers,
                                "macs" => AlgKind::Macs,
                                "kexalgorithms" => AlgKind::Kex,
                                "hostkeyalgorithms" => AlgKind::HostKey,
                                _ => AlgKind::Pubkey,
                            };
                            if !val.is_empty() && k.resolve(val, false).is_ok() {
                                let slot = algs.get_mut(k);
                                if slot.is_empty() {
                                    *slot = val.to_string();
                                }
                            } else {
                                ignored
                                    .push(format!("-o {key} (unsupported or legacy algorithms)"));
                            }
                        }
                        _ => ignored.push(format!("-o {key}")),
                    }
                }
                other => ignored.push(format!("-{other}")),
            }
        }
    }
    let dest = dest.ok_or_else(|| "the ssh command has no destination".to_string())?;
    o.host = Some(hostname_override.unwrap_or(dest.host));
    if let Some(u) = dest.user {
        o.username = Some(u);
    }
    if let Some(p) = dest.port {
        o.port.get_or_insert(p);
    }
    if forwards.len() > 64 {
        return Err("too many forwards".into());
    }
    if !forwards.is_empty() {
        o.forwards = Some(forwards);
    }
    if !env.is_empty() {
        env.validate()?;
        warnings.extend(secretish_env_warnings(&env));
        o.environment = Some(env);
    }
    if !algs.is_empty() {
        o.ssh_algorithms = Some(algs);
        o.allow_legacy_ssh_algorithms = Some(false);
    }
    if agent == Some(false) {
        o.forward_agent = Some(false);
    }
    Ok(SshCommand {
        overrides: o,
        wants_forward_agent: agent == Some(true),
        ignored,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// 10. Log template
// ---------------------------------------------------------------------------

/// Tokens supported by `expand_log_template`.
pub const LOG_TOKENS: [(&str, &str); 9] = [
    ("%Y", "Year"),
    ("%M", "Month"),
    ("%D", "Day"),
    ("%h", "Hour"),
    ("%m", "Minute"),
    ("%s", "Second"),
    ("%H", "Host"),
    ("%S", "Session name"),
    ("%%", "Literal %"),
];

/// `%x` sequences in a template that the logging code leaves unexpanded.
pub fn unknown_log_tokens(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = template.chars().peekable();
    while let Some(c) = it.next() {
        if c == '%'
            && let Some(&n) = it.peek()
        {
            let tok = format!("%{n}");
            if LOG_TOKENS.iter().any(|(t, _)| *t == tok) {
                it.next();
            } else if !out.contains(&tok) {
                out.push(tok);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 11. Effective values
// ---------------------------------------------------------------------------

/// Where a resolved setting came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueSource {
    Default,
    Folder(String),
    Session,
}

impl ValueSource {
    pub fn label(&self) -> String {
        match self {
            ValueSource::Default => "Default".into(),
            ValueSource::Folder(p) => format!("Folder \"{p}\""),
            ValueSource::Session => "Session".into(),
        }
    }
}

/// One row of the effective-value viewer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveValue {
    pub key: &'static str,
    pub value: String,
    pub source: ValueSource,
}

struct Field {
    key: &'static str,
    is_set: fn(&SessionOverride) -> bool,
    clear: fn(&mut SessionOverride),
    show: fn(&SessionConfig) -> String,
}

fn opt_s(v: &Option<String>) -> String {
    v.clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(unset)".into())
}

fn plain(s: &str) -> String {
    if s.is_empty() {
        "(unset)".into()
    } else {
        s.to_string()
    }
}

macro_rules! field {
    ($f:ident, |$c:ident| $e:expr) => {
        Field {
            key: stringify!($f),
            is_set: |o| o.$f.is_some(),
            clear: |o| o.$f = None,
            show: |$c| $e,
        }
    };
}

macro_rules! log_field {
    ($f:ident, |$c:ident| $e:expr) => {
        Field {
            key: concat!("logging.", stringify!($f)),
            is_set: |o| o.logging.as_ref().is_some_and(|l| l.$f.is_some()),
            clear: |o| {
                if let Some(l) = o.logging.as_mut() {
                    l.$f = None;
                    if l.is_empty() {
                        o.logging = None;
                    }
                }
            },
            show: |$c| $e,
        }
    };
}

fn fields() -> Vec<Field> {
    vec![
        field!(protocol, |c| c.protocol.label().into()),
        field!(host, |c| plain(&c.host)),
        Field {
            key: "port",
            // Setting a protocol also resets the port.
            is_set: |o| o.port.is_some() || o.protocol.is_some(),
            clear: |o| o.port = None,
            show: |c| c.port.to_string(),
        },
        field!(username, |c| plain(&c.username)),
        field!(auth_method, |c| format!("{:?}", c.auth_method)),
        field!(identity_file, |c| opt_s(&c.identity_file)),
        field!(certificate_file, |c| opt_s(&c.certificate_file)),
        field!(credential_ref, |c| opt_s(&c.credential_ref)),
        field!(allow_legacy_ssh_algorithms, |c| c
            .allow_legacy_ssh_algorithms
            .to_string()),
        field!(ssh_algorithms, |c| {
            if c.ssh_algorithms.is_empty() {
                "(preset)".into()
            } else {
                AlgKind::ALL
                    .iter()
                    .filter(|k| !c.ssh_algorithms.get(**k).is_empty())
                    .map(|k| format!("{}={}", k.label(), c.ssh_algorithms.get(*k)))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }),
        field!(forward_agent, |c| c.forward_agent.to_string()),
        field!(jump_hosts, |c| format!("{} hop(s)", c.jump_hosts.len())),
        field!(proxy_jump, |c| opt_s(&c.proxy_jump)),
        field!(reuse_auth_on_jump_hosts, |c| c
            .reuse_auth_on_jump_hosts
            .to_string()),
        field!(forwards, |c| {
            if c.forwards.is_empty() {
                "(none)".into()
            } else {
                c.forwards
                    .iter()
                    .map(PortForward::describe)
                    .collect::<Vec<_>>()
                    .join("; ")
            }
        }),
        field!(environment, |c| plain(&format_environment(&c.environment))),
        Field {
            key: "environment_send",
            is_set: |o| o.environment.as_ref().is_some_and(|e| !e.send.is_empty()),
            clear: |o| {
                if let Some(e) = &mut o.environment {
                    e.send.clear();
                }
            },
            show: |c| {
                if c.environment.send.is_empty() {
                    "(none)".into()
                } else {
                    plain(&c.environment.send.join(" "))
                }
            },
        },
        field!(keepalive_secs, |c| c.keepalive_secs.to_string()),
        field!(ssh_connect_timeout_secs, |c| c
            .ssh_connect_timeout_secs
            .to_string()),
        field!(auto_reconnect, |c| c.auto_reconnect.to_string()),
        field!(auto_reconnect_max_attempts, |c| c
            .auto_reconnect_max_attempts
            .to_string()),
        field!(anti_idle, |c| c.anti_idle.to_string()),
        field!(anti_idle_interval_secs, |c| c
            .anti_idle_interval_secs
            .to_string()),
        field!(anti_idle_string, |c| plain(&c.anti_idle_string)),
        field!(emulation, |c| c.emulation.label().into()),
        field!(color_scheme, |c| plain(&c.color_scheme)),
        field!(font_family, |c| opt_s(&c.font_family)),
        field!(font_size, |c| c.font_size.to_string()),
        field!(foreground_color, |c| opt_s(&c.foreground_color)),
        field!(background_color, |c| opt_s(&c.background_color)),
        field!(scrollback_lines, |c| c.scrollback_lines.to_string()),
        field!(highlight_set, |c| opt_s(&c.highlight_set)),
        Field {
            key: "logging.file_template",
            is_set: |o| {
                o.log_file.is_some()
                    || o.logging
                        .as_ref()
                        .is_some_and(|l| l.file_template.is_some())
            },
            clear: |o| {
                o.log_file = None;
                if let Some(l) = o.logging.as_mut() {
                    l.file_template = None;
                    if l.is_empty() {
                        o.logging = None;
                    }
                }
            },
            show: |c| opt_s(&c.logging.file_template),
        },
        log_field!(auto_start, |c| c.logging.auto_start.to_string()),
        log_field!(append, |c| c.logging.append.to_string()),
        log_field!(timestamp_lines, |c| c.logging.timestamp_lines.to_string()),
        log_field!(strip_ansi_from_logs, |c| c
            .logging
            .strip_ansi_from_logs
            .to_string()),
        log_field!(record_cast, |c| c.logging.record_cast.to_string()),
        log_field!(cast_file_template, |c| opt_s(&c.logging.cast_file_template)),
        // Only a count: hidden sends are never displayed.
        field!(logon_actions, |c| format!(
            "{} step(s)",
            c.logon_actions.len()
        )),
    ]
}

/// Resolves every setting of a session placed in `parent` with overrides `own`.
pub fn effective_values(
    tree: &SessionTree,
    parent: Option<Uuid>,
    own: &SessionOverride,
) -> Vec<EffectiveValue> {
    let mut chain: Vec<(String, &SessionOverride)> = Vec::new();
    let mut cur = parent;
    while let Some(id) = cur {
        if let Some(SessionNode::Folder { defaults, .. }) = tree.find_node(id) {
            chain.push((tree.node_path(id).unwrap_or_default(), defaults));
        }
        cur = tree.parent_of(id).flatten();
    }
    chain.reverse();
    let mut cfg = tree.default_session.clone();
    for (_, d) in &chain {
        cfg = d.apply_onto(cfg);
    }
    let cfg = own.apply_onto(cfg);
    fields()
        .iter()
        .map(|f| {
            let source = if (f.is_set)(own) {
                ValueSource::Session
            } else {
                chain
                    .iter()
                    .rev()
                    .find(|(_, d)| (f.is_set)(d))
                    .map(|(p, _)| ValueSource::Folder(p.clone()))
                    .unwrap_or(ValueSource::Default)
            };
            EffectiveValue {
                key: f.key,
                value: (f.show)(&cfg),
                source,
            }
        })
        .collect()
}

/// Clears one override so the setting is inherited again. Returns false for unknown keys.
pub fn reset_to_inherited(o: &mut SessionOverride, key: &str) -> bool {
    match fields().iter().find(|f| f.key == key) {
        Some(f) => {
            (f.clear)(o);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests;
