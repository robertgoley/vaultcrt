//! SecureCRT-style session & folder-tree configuration model with `Default` inheritance,
//! persisted as human-readable TOML on disk.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::traits::{AuthMethod, Emulation, ProtocolKind};

/// SSH port-forwarding direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// Port-forwarding rule attached to an SSH session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForward {
    pub kind: ForwardKind,
    /// Local bind address for -L/-D listeners (default loopback); remote bind address for -R.
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    pub bind_port: u16,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Permit a `-L`/`-D` listener on a non-loopback bind address (for example
    /// `0.0.0.0`, `::`, or a LAN IP). Defaults to `false`: such listeners are refused
    /// unless the user explicitly opts in, because the SOCKS5 proxy is unauthenticated.
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// Optional RFC 1929 username required by clients of a dynamic SOCKS5 (`-D`) listener.
    /// `None`/empty keeps the unauthenticated (method `0x00`) behaviour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_username: Option<String>,
    /// Opaque key in `CredentialStore` (e.g. `<session-uuid>/socks_forward/<forward-uuid>`)
    /// holding the RFC 1929 password for this `-D` listener. The password itself is never
    /// written to `sessions.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_password_secret_ref: Option<String>,
    /// Transient plaintext SOCKS5 password: either newly entered in the UI (before it is
    /// externalized into `CredentialStore` on save) or resolved from
    /// `socks_password_secret_ref` just before the listener starts. Never serialized.
    #[serde(skip)]
    pub socks_password: Option<zeroize::Zeroizing<String>>,
}

impl std::fmt::Debug for PortForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pw: Option<&str> = self.socks_password.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("PortForward")
            .field("kind", &self.kind)
            .field("bind_host", &self.bind_host)
            .field("bind_port", &self.bind_port)
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("enabled", &self.enabled)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("socks_username", &self.socks_username)
            .field("socks_password_secret_ref", &self.socks_password_secret_ref)
            .field("socks_password", &pw)
            .finish()
    }
}

fn default_true() -> bool {
    true
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

impl Default for PortForward {
    fn default() -> Self {
        Self {
            kind: ForwardKind::Dynamic,
            bind_host: default_bind_host(),
            bind_port: 1080,
            target_host: String::new(),
            target_port: 0,
            enabled: true,
            allow_non_loopback: false,
            socks_username: None,
            socks_password_secret_ref: None,
            socks_password: None,
        }
    }
}

/// Splits a bind-host field into individual bind addresses.
///
/// Like repeating OpenSSH `-L`/`-R`/`-D`, one field may list several local addresses
/// separated by commas (for example `127.0.0.1, ::1`). Surrounding brackets on IPv6
/// literals (`[::1]`) are removed. A blank field means `127.0.0.1`.
pub fn split_bind_hosts(bind_host: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in bind_host.split(',') {
        let part = part.trim();
        let part = part
            .strip_prefix('[')
            .and_then(|p| p.strip_suffix(']'))
            .unwrap_or(part)
            .trim();
        if part.is_empty() {
            continue;
        }
        if !out.iter().any(|h| h == part) {
            out.push(part.to_string());
        }
    }
    if out.is_empty() {
        out.push("127.0.0.1".to_string());
    }
    out
}

/// Normalizes one bind address: trims whitespace and removes surrounding IPv6
/// brackets (`[::1]` -> `::1`). Returns an empty string for a blank input.
pub fn normalize_bind_host(host: &str) -> String {
    let h = host.trim();
    h.strip_prefix('[')
        .and_then(|p| p.strip_suffix(']'))
        .unwrap_or(h)
        .trim()
        .to_string()
}

/// Returns true when `host` names only the local machine: blank (defaults to
/// `127.0.0.1`), `localhost`, or any loopback IP (`127.0.0.0/8`, `::1`, including
/// bracketed or IPv4-mapped forms). Wildcards (`0.0.0.0`, `::`, `*`) and any other
/// address or hostname are treated as non-loopback.
pub fn is_loopback_bind_host(host: &str) -> bool {
    let h = host.trim();
    let h = h
        .strip_prefix('[')
        .and_then(|p| p.strip_suffix(']'))
        .unwrap_or(h)
        .trim();
    if h.is_empty() || h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

impl PortForward {
    /// Trimmed RFC 1929 username, if one is configured (non-empty).
    pub fn socks_username_trimmed(&self) -> Option<&str> {
        self.socks_username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }

    /// True when this `-D` rule is configured to require RFC 1929 username/password
    /// authentication (a username, a stored password reference, or a transient password).
    pub fn socks_auth_configured(&self) -> bool {
        self.kind == ForwardKind::Dynamic
            && (self.socks_username_trimmed().is_some()
                || self
                    .socks_password_secret_ref
                    .as_deref()
                    .is_some_and(|r| !r.trim().is_empty())
                || self.socks_password.as_ref().is_some_and(|p| !p.is_empty()))
    }

    /// Removes every SOCKS5 authentication setting from this rule.
    pub fn clear_socks_auth(&mut self) {
        self.socks_username = None;
        self.socks_password_secret_ref = None;
        if let Some(p) = self.socks_password.as_mut() {
            zeroize::Zeroize::zeroize(p);
        }
        self.socks_password = None;
    }

    pub fn bind_host_or_loopback(&self) -> &str {
        if self.bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            self.bind_host.trim()
        }
    }

    /// Individual bind addresses of this rule (comma-separated lists expanded).
    pub fn bind_hosts(&self) -> Vec<String> {
        split_bind_hosts(&self.bind_host)
    }

    /// True when every bind address of this rule is loopback.
    pub fn binds_loopback_only(&self) -> bool {
        self.bind_hosts().iter().all(|h| is_loopback_bind_host(h))
    }

    /// True when this `-L`/`-D` rule would listen on a non-loopback address without
    /// the explicit opt-in, so starting it will be refused.
    pub fn needs_non_loopback_opt_in(&self) -> bool {
        self.kind != ForwardKind::Remote && !self.binds_loopback_only() && !self.allow_non_loopback
    }

    /// Expands a comma-separated bind-host list into one rule per bind address.
    /// Rules with a single bind address are returned unchanged.
    pub fn expand_bind_hosts(&self) -> Vec<PortForward> {
        let hosts = self.bind_hosts();
        if hosts.len() == 1 && hosts[0] == self.bind_host {
            return vec![self.clone()];
        }
        hosts
            .into_iter()
            .map(|h| PortForward {
                bind_host: h,
                ..self.clone()
            })
            .collect()
    }

    /// OpenSSH-style description, e.g. "-D 127.0.0.1:1080".
    pub fn describe(&self) -> String {
        match self.kind {
            ForwardKind::Local => format!(
                "-L {}:{}:{}:{}",
                self.bind_host_or_loopback(),
                self.bind_port,
                self.target_host,
                self.target_port
            ),
            ForwardKind::Remote => format!(
                "-R {}:{}:{}:{}",
                self.bind_host_or_loopback(),
                self.bind_port,
                self.target_host,
                self.target_port
            ),
            ForwardKind::Dynamic => {
                format!(
                    "-D {}:{} (SOCKS5)",
                    self.bind_host_or_loopback(),
                    self.bind_port
                )
            }
        }
    }
}

/// One entry in a session's ordered JumpHost chain (outermost hop first).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JumpHostEntry {
    /// Reference to an existing saved SSH2 session by its stable UUID.
    Session { session_id: Uuid },
    /// Raw OpenSSH ProxyJump destination (`[user@]host[:port]` or `~/.ssh/config` alias).
    Spec { spec: String },
}

/// One resolved hop produced by `SessionTree::resolve_jump_chain`, in connection order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedJumpStep {
    /// Concrete SSH hop resolved from a saved VaultCRT session.
    SessionHop {
        session_id: Uuid,
        label: String,
        host: String,
        port: u16,
        username: Option<String>,
        identity_file: Option<String>,
    },
    /// Raw OpenSSH ProxyJump spec to be expanded against `~/.ssh/config` by `vaultcrt-net`.
    RawSpec(String),
}

/// Error returned when resolving a session's JumpHost chain fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JumpHostError {
    Cycle {
        chain: Vec<String>,
    },
    MissingSession {
        session_id: Uuid,
    },
    NonSshSession {
        label: String,
        protocol: ProtocolKind,
    },
    EmptyHost {
        label: String,
    },
}

impl std::fmt::Display for JumpHostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cycle { chain } => write!(f, "JumpHost cycle detected: {}", chain.join(" -> ")),
            Self::MissingSession { session_id } => {
                write!(
                    f,
                    "Referenced JumpHost session ({session_id}) no longer exists"
                )
            }
            Self::NonSshSession { label, protocol } => write!(
                f,
                "JumpHost \"{label}\" uses {} instead of SSH2",
                protocol.label()
            ),
            Self::EmptyHost { label } => {
                write!(f, "JumpHost \"{label}\" has no hostname configured")
            }
        }
    }
}

impl std::error::Error for JumpHostError {}

/// SecureCRT-style session logging configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLogConfig {
    /// Path template supporting %Y, %M, %D, %h, %m, %s, %H (host), %S (session name).
    pub file_template: Option<String>,
    /// Start logging automatically when the session opens.
    pub auto_start: bool,
    /// Append to an existing log file instead of overwriting it.
    pub append: bool,
    /// Prefix each logged line with a local timestamp.
    pub timestamp_lines: bool,
    /// Strip ANSI / CSI / OSC / ESC escape sequences from plain-text session logs.
    /// Default true. Turn off to record raw escape sequences. (Asciinema .cast
    /// recordings always stay raw.)
    #[serde(default = "default_true")]
    pub strip_ansi_from_logs: bool,
    /// Start an asciinema v2 `.cast` recording automatically when the session opens.
    /// Default false. Recordings can also be started/stopped from the live session UI.
    pub record_cast: bool,
    /// Path template for `.cast` recordings, using the same tokens as `file_template`.
    /// `None` uses `<config-dir>/logs/%Y%M%D-%h%m%s-%S.cast`.
    pub cast_file_template: Option<String>,
}

impl Default for SessionLogConfig {
    fn default() -> Self {
        Self {
            file_template: None,
            auto_start: false,
            append: true,
            timestamp_lines: false,
            strip_ansi_from_logs: true,
            record_cast: false,
            cast_file_template: None,
        }
    }
}

/// Sparse logging override layer for SessionOverride.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLogOverride {
    pub file_template: Option<String>,
    pub auto_start: Option<bool>,
    pub append: Option<bool>,
    pub timestamp_lines: Option<bool>,
    pub strip_ansi_from_logs: Option<bool>,
    pub record_cast: Option<bool>,
    pub cast_file_template: Option<String>,
}

impl SessionLogOverride {
    pub fn is_empty(&self) -> bool {
        self.file_template.is_none()
            && self.auto_start.is_none()
            && self.append.is_none()
            && self.timestamp_lines.is_none()
            && self.strip_ansi_from_logs.is_none()
            && self.record_cast.is_none()
            && self.cast_file_template.is_none()
    }

    pub fn apply_onto(&self, mut base: SessionLogConfig) -> SessionLogConfig {
        if let Some(ref v) = self.file_template {
            base.file_template = Some(v.clone());
        }
        if let Some(v) = self.auto_start {
            base.auto_start = v;
        }
        if let Some(v) = self.append {
            base.append = v;
        }
        if let Some(v) = self.timestamp_lines {
            base.timestamp_lines = v;
        }
        if let Some(v) = self.strip_ansi_from_logs {
            base.strip_ansi_from_logs = v;
        }
        if let Some(v) = self.record_cast {
            base.record_cast = v;
        }
        if let Some(ref v) = self.cast_file_template {
            base.cast_file_template = Some(v.clone());
        }
        base
    }
}

fn sanitize_path_token(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // Reject ".", ".." and any all-dots / empty result so a hostile host or session name
    // can never turn a log path component into a directory traversal.
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        "session".to_string()
    } else {
        cleaned
    }
}

/// Expands a SecureCRT-style log path template using the current local time.
/// Supported tokens: %Y (year), %M (month), %D (day), %h (hour), %m (minute),
/// %s (second), %H (host), %S (session name), %% (literal %).
pub fn expand_log_template(template: &str, host: &str, session_name: &str) -> std::path::PathBuf {
    expand_log_template_at(template, host, session_name, &jiff::ZonedDateTime::now())
}

/// Deterministic version of expand_log_template for unit tests.
pub fn expand_log_template_at(
    template: &str,
    host: &str,
    session_name: &str,
    now: &jiff::ZonedDateTime,
) -> std::path::PathBuf {
    let host_clean = sanitize_path_token(host);
    let sess_clean = sanitize_path_token(session_name);
    let mut out = String::with_capacity(template.len() + 32);
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%'
            && let Some(&next) = chars.peek()
        {
            match next {
                'Y' => {
                    chars.next();
                    out.push_str(&format!("{:04}", now.year()));
                }
                'M' => {
                    chars.next();
                    out.push_str(&format!("{:02}", now.month()));
                }
                'D' => {
                    chars.next();
                    out.push_str(&format!("{:02}", now.day()));
                }
                'h' => {
                    chars.next();
                    out.push_str(&format!("{:02}", now.hour()));
                }
                'm' => {
                    chars.next();
                    out.push_str(&format!("{:02}", now.minute()));
                }
                's' => {
                    chars.next();
                    out.push_str(&format!("{:02}", now.second()));
                }
                'H' => {
                    chars.next();
                    out.push_str(&host_clean);
                }
                'S' => {
                    chars.next();
                    out.push_str(&sess_clean);
                }
                '%' => {
                    chars.next();
                    out.push('%');
                }
                _ => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    if let Some(rest) = out.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    std::path::PathBuf::from(out)
}

/// Minimum supported terminal font size in points.
pub const MIN_FONT_SIZE: f32 = 8.0;
/// Maximum supported terminal font size in points.
pub const MAX_FONT_SIZE: f32 = 32.0;
/// Default terminal font size in points.
pub const DEFAULT_FONT_SIZE: f32 = 14.0;

/// Clamps a terminal font size into `MIN_FONT_SIZE..=MAX_FONT_SIZE`, replacing non-finite values.
pub fn clamp_font_size(size: f32) -> f32 {
    if !size.is_finite() {
        DEFAULT_FONT_SIZE
    } else {
        size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE)
    }
}

/// Normalizes a stored color setting: blank means unset, valid colors become lowercase
/// `#rrggbb`, and unrecognized text is kept (trimmed) so resolution can fall back safely.
fn normalize_color_setting(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(match crate::color::parse_html_color(trimmed) {
        Ok(rgb) => crate::color::format_html_color(rgb),
        Err(_) => trimmed.to_string(),
    })
}

/// Parses an optional stored HTML color, returning `None` when unset, blank, or invalid.
pub fn color_setting_rgb(value: Option<&str>) -> Option<[u8; 3]> {
    let v = value?.trim();
    if v.is_empty() {
        return None;
    }
    crate::color::parse_html_color(v).ok()
}

/// One keyword highlighting rule inside a named [`HighlightSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HighlightRule {
    /// Text (or regular expression when `is_regex`) to match on plain terminal cells.
    pub pattern: String,
    /// Treat `pattern` as a regular expression instead of literal text.
    pub is_regex: bool,
    /// Match case-sensitively (default `false`: case-insensitive).
    pub case_sensitive: bool,
    /// Draw matching text in bold.
    pub bold: bool,
    /// Foreground HTML color (empty = keep the cell's foreground).
    pub foreground: String,
    /// Background HTML color (empty = keep the cell's background).
    pub background: String,
    /// Disabled rules are kept but not applied.
    pub enabled: bool,
}

impl Default for HighlightRule {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            is_regex: false,
            case_sensitive: false,
            bold: false,
            foreground: "#ffff00".to_string(),
            background: String::new(),
            enabled: true,
        }
    }
}

/// A named list of keyword highlighting rules, assignable to sessions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HighlightSet {
    pub name: String,
    pub rules: Vec<HighlightRule>,
}

/// Finds a highlight set by name (exact match).
pub fn find_highlight_set<'a>(sets: &'a [HighlightSet], name: &str) -> Option<&'a HighlightSet> {
    sets.iter().find(|s| s.name == name)
}

/// Returns a unique set name based on `base` ("Name", "Name 2", "Name 3", ...).
pub fn unique_highlight_set_name(sets: &[HighlightSet], base: &str) -> String {
    let base = if base.trim().is_empty() {
        "Highlight Set"
    } else {
        base.trim()
    };
    if find_highlight_set(sets, base).is_none() {
        return base.to_string();
    }
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|c| find_highlight_set(sets, c).is_none())
        .unwrap_or_else(|| base.to_string())
}

fn fix_assignment(value: &mut Option<String>, old: &str, new: Option<&str>) {
    if value.as_deref() == Some(old) {
        *value = new.map(str::to_string);
    }
}

fn walk_assignments(nodes: &mut [SessionNode], old: &str, new: Option<&str>) {
    for node in nodes {
        match node {
            SessionNode::Folder {
                defaults, children, ..
            } => {
                fix_assignment(&mut defaults.highlight_set, old, new);
                walk_assignments(children, old, new);
            }
            SessionNode::Session { overrides, .. } => {
                fix_assignment(&mut overrides.highlight_set, old, new);
            }
        }
    }
}

/// Renames a highlight set and updates every Default/folder/session assignment that referenced it.
pub fn rename_highlight_set(tree: &mut SessionTree, old: &str, new: &str) -> bool {
    let new = new.trim();
    if new.is_empty() || old == new || find_highlight_set(&tree.highlight_sets, new).is_some() {
        return false;
    }
    let Some(set) = tree.highlight_sets.iter_mut().find(|s| s.name == old) else {
        return false;
    };
    set.name = new.to_string();
    fix_assignment(&mut tree.default_session.highlight_set, old, Some(new));
    walk_assignments(&mut tree.roots, old, Some(new));
    true
}

/// Deletes a highlight set and clears assignments that referenced it (they fall back to inherited).
pub fn delete_highlight_set(tree: &mut SessionTree, name: &str) -> bool {
    let before = tree.highlight_sets.len();
    tree.highlight_sets.retain(|s| s.name != name);
    if tree.highlight_sets.len() == before {
        return false;
    }
    fix_assignment(&mut tree.default_session.highlight_set, name, None);
    walk_assignments(&mut tree.roots, name, None);
    true
}

/// Default per-step timeout for Logon Actions, in milliseconds.
pub const DEFAULT_LOGON_TIMEOUT_MS: u64 = 10_000;

/// One SecureCRT-style Logon Action step: wait for `expect`, then send `send`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogonAction {
    /// Text (or regular expression when `is_regex`) to wait for in the session output.
    /// Empty means "send immediately" without waiting.
    pub expect: String,
    /// Text to send when the step matches; escape sequences (`\r` `\n` `\t` `\xHH` `\\`)
    /// are decoded. For `hide_echo = true` steps persisted via `CredentialStore`, this
    /// field is kept empty on disk and the secret is referenced by `send_secret_ref`.
    pub send: String,
    /// Opaque key in `CredentialStore` (e.g. `<session-uuid>/logon_action/<action-uuid>`)
    /// holding the secret `send` payload when `hide_echo = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_secret_ref: Option<String>,
    pub is_regex: bool,
    /// Treat `send` as a secret: never log it, store it in `CredentialStore`, and mask it
    /// if the remote echoes it.
    pub hide_echo: bool,
    /// Milliseconds to wait for `expect` before aborting the remaining steps (0 = no timeout).
    pub timeout_ms: u64,
    pub enabled: bool,
}

impl std::fmt::Debug for LogonAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let send_display: &dyn std::fmt::Debug = if self.hide_echo {
            &"[REDACTED]"
        } else {
            &self.send
        };
        f.debug_struct("LogonAction")
            .field("expect", &self.expect)
            .field("send", send_display)
            .field("send_secret_ref", &self.send_secret_ref)
            .field("is_regex", &self.is_regex)
            .field("hide_echo", &self.hide_echo)
            .field("timeout_ms", &self.timeout_ms)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl Default for LogonAction {
    fn default() -> Self {
        Self {
            expect: String::new(),
            send: String::new(),
            send_secret_ref: None,
            is_regex: false,
            hide_echo: false,
            timeout_ms: DEFAULT_LOGON_TIMEOUT_MS,
            enabled: true,
        }
    }
}

/// Concrete, fully resolved session configuration (also used as the root `Default` session).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub emulation: Emulation,
    pub color_scheme: String,
    /// Optional system monospace font family name or custom .ttf/.otf file path.
    /// `None` or empty uses VaultCRT's built-in monospace font.
    pub font_family: Option<String>,
    pub font_size: f32,
    /// Default terminal text color as an HTML color (`#RRGGBB`, `#RGB`, or a CSS name).
    /// `None` uses the active color scheme's foreground. Explicit ANSI / 256 / truecolor
    /// output from programs still overrides it.
    #[serde(default)]
    pub foreground_color: Option<String>,
    /// Default terminal background color as an HTML color. `None` uses the active color
    /// scheme's background. Explicit ANSI / 256 / truecolor backgrounds still override it.
    #[serde(default)]
    pub background_color: Option<String>,
    pub scrollback_lines: usize,
    pub auth_method: AuthMethod,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub jump_hosts: Vec<JumpHostEntry>,
    pub keepalive_secs: u64,
    pub credential_ref: Option<String>,
    pub forwards: Vec<PortForward>,
    pub log_file: Option<String>,
    pub logging: SessionLogConfig,
    /// Name of the assigned keyword highlight set. `None` or empty = no keyword set
    /// (unless inherited). Resolved Default -> folder -> session.
    #[serde(default)]
    pub highlight_set: Option<String>,
    /// Ordered Logon Actions (expect/send automation) run after the session connects.
    #[serde(default)]
    pub logon_actions: Vec<LogonAction>,
    /// Allow legacy SSH algorithms (CBC ciphers, DSA / ssh-rsa SHA-1 host keys, SHA-1 key
    /// exchange and MACs) for this session. Default false: modern algorithms only.
    #[serde(default)]
    pub allow_legacy_ssh_algorithms: bool,
    /// Allow ProxyJump hops that have no credentials of their own to reuse this
    /// (destination) session's credentials. Default false: each hop uses its own
    /// credentials or prompts individually.
    #[serde(default)]
    pub reuse_auth_on_jump_hosts: bool,
    /// Optional explicit OpenSSH user certificate (`*-cert.pub`) used with `identity_file`.
    /// `None` or empty: use `CertificateFile` from `~/.ssh/config`, else a sibling
    /// `<identity_file>-cert.pub` when present.
    #[serde(default)]
    pub certificate_file: Option<String>,
    /// Seconds allowed for the TCP connect and SSH handshake (and authentication network
    /// time) of each SSH connection, including each ProxyJump hop. Time spent waiting in
    /// host-key or credential prompts is not counted. 0 disables the timeout. Default 15.
    #[serde(default = "default_ssh_connect_timeout_secs")]
    pub ssh_connect_timeout_secs: u64,
    /// Automatically reconnect an SSH session that drops unexpectedly. Default false.
    #[serde(default)]
    pub auto_reconnect: bool,
    /// Maximum automatic reconnect attempts before giving up. Default 5.
    #[serde(default = "default_auto_reconnect_max_attempts")]
    pub auto_reconnect_max_attempts: u32,
    /// Forward the local SSH agent to the destination host (never to jump hops).
    /// Default false.
    #[serde(default)]
    pub forward_agent: bool,
    /// Send an anti-idle string on Telnet and Raw TCP sessions after a period without user
    /// input. Default false. Ignored for other protocols.
    #[serde(default)]
    pub anti_idle: bool,
    /// Seconds without user input before the anti-idle string is sent (and between repeats
    /// while idle). Default 60.
    #[serde(default = "default_anti_idle_interval_secs")]
    pub anti_idle_interval_secs: u64,
    /// Anti-idle string, with Button Bar send-string escapes (`\r`, `\n`, `\xHH`, ...).
    /// Stored in plain text in `sessions.toml`; it must not be a secret. Default empty.
    #[serde(default)]
    pub anti_idle_string: String,
    /// Environment variables sent to the SSH destination with `env` channel requests.
    #[serde(
        default,
        skip_serializing_if = "crate::shorthand::EnvironmentConfig::is_empty"
    )]
    pub environment: crate::shorthand::EnvironmentConfig,
    /// Custom SSH algorithm lists. Empty lists use the preset chosen by
    /// `allow_legacy_ssh_algorithms`.
    #[serde(
        default,
        skip_serializing_if = "crate::shorthand::SshAlgorithms::is_empty"
    )]
    pub ssh_algorithms: crate::shorthand::SshAlgorithms,
    /// Runtime conditional rules evaluated at connect time (design doc §2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<crate::rules::ConditionalRule>,
    /// Read-only ssh_config options not natively mapped by VaultCRT, kept for export.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmapped_ssh_options: Vec<crate::rules::UnmappedSshOption>,
}

/// Default anti-idle interval in seconds.
pub const DEFAULT_ANTI_IDLE_INTERVAL_SECS: u64 = 60;

fn default_anti_idle_interval_secs() -> u64 {
    DEFAULT_ANTI_IDLE_INTERVAL_SECS
}

/// Default SSH connect timeout in seconds.
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default maximum number of automatic reconnect attempts.
pub const DEFAULT_AUTO_RECONNECT_MAX_ATTEMPTS: u32 = 5;

fn default_ssh_connect_timeout_secs() -> u64 {
    DEFAULT_SSH_CONNECT_TIMEOUT_SECS
}

fn default_auto_reconnect_max_attempts() -> u32 {
    DEFAULT_AUTO_RECONNECT_MAX_ATTEMPTS
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            protocol: ProtocolKind::Ssh2,
            host: String::new(),
            port: 22,
            username: String::new(),
            emulation: Emulation::Xterm256Color,
            color_scheme: "TernaryShell Dark".to_string(),
            font_family: None,
            font_size: DEFAULT_FONT_SIZE,
            foreground_color: None,
            background_color: None,
            scrollback_lines: 10_000,
            auth_method: AuthMethod::Auto,
            identity_file: None,
            proxy_jump: None,
            jump_hosts: Vec::new(),
            keepalive_secs: 30,
            credential_ref: None,
            forwards: Vec::new(),
            log_file: None,
            logging: SessionLogConfig::default(),
            highlight_set: None,
            logon_actions: Vec::new(),
            allow_legacy_ssh_algorithms: false,
            reuse_auth_on_jump_hosts: false,
            certificate_file: None,
            ssh_connect_timeout_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            auto_reconnect: false,
            auto_reconnect_max_attempts: DEFAULT_AUTO_RECONNECT_MAX_ATTEMPTS,
            forward_agent: false,
            anti_idle: false,
            anti_idle_interval_secs: DEFAULT_ANTI_IDLE_INTERVAL_SECS,
            anti_idle_string: String::new(),
            environment: crate::shorthand::EnvironmentConfig::default(),
            ssh_algorithms: crate::shorthand::SshAlgorithms::default(),
            rules: Vec::new(),
            unmapped_ssh_options: Vec::new(),
        }
    }
}

impl SessionConfig {
    /// Configured default terminal foreground RGB, or `None` to use the color scheme's.
    pub fn foreground_rgb(&self) -> Option<[u8; 3]> {
        color_setting_rgb(self.foreground_color.as_deref())
    }

    /// Configured default terminal background RGB, or `None` to use the color scheme's.
    pub fn background_rgb(&self) -> Option<[u8; 3]> {
        color_setting_rgb(self.background_color.as_deref())
    }

    /// Effective default foreground RGB, falling back to `fallback` (the scheme color)
    /// when unset or invalid.
    pub fn resolved_foreground_rgb(&self, fallback: [u8; 3]) -> [u8; 3] {
        self.foreground_rgb().unwrap_or(fallback)
    }

    /// Effective default background RGB, falling back to `fallback` (the scheme color)
    /// when unset or invalid.
    pub fn resolved_background_rgb(&self, fallback: [u8; 3]) -> [u8; 3] {
        self.background_rgb().unwrap_or(fallback)
    }
}

/// Sparse override layer applied on top of `Default` and any parent folder defaults.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOverride {
    pub protocol: Option<ProtocolKind>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub emulation: Option<Emulation>,
    pub color_scheme: Option<String>,
    pub font_family: Option<String>,
    pub font_size: Option<f32>,
    /// HTML color override; `Some("")` clears back to the inherited / scheme color.
    pub foreground_color: Option<String>,
    /// HTML color override; `Some("")` clears back to the inherited / scheme color.
    pub background_color: Option<String>,
    pub scrollback_lines: Option<usize>,
    pub auth_method: Option<AuthMethod>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub jump_hosts: Option<Vec<JumpHostEntry>>,
    pub keepalive_secs: Option<u64>,
    pub credential_ref: Option<String>,
    pub forwards: Option<Vec<PortForward>>,
    pub log_file: Option<String>,
    pub logging: Option<SessionLogOverride>,
    /// Highlight set assignment override. `Some("")` clears back to no set; `None` inherits.
    #[serde(default)]
    pub highlight_set: Option<String>,
    /// Logon Actions override; `None` inherits from Default/folder.
    #[serde(default)]
    pub logon_actions: Option<Vec<LogonAction>>,
    /// Legacy SSH algorithms override; None inherits from Default/folder.
    #[serde(default)]
    pub allow_legacy_ssh_algorithms: Option<bool>,
    /// Reuse destination credentials on jump hosts override; None inherits.
    #[serde(default)]
    pub reuse_auth_on_jump_hosts: Option<bool>,
    /// Explicit client certificate path override. `Some("")` clears; None inherits.
    #[serde(default)]
    pub certificate_file: Option<String>,
    /// SSH connect timeout override (seconds); None inherits.
    #[serde(default)]
    pub ssh_connect_timeout_secs: Option<u64>,
    /// Auto-reconnect override; None inherits.
    #[serde(default)]
    pub auto_reconnect: Option<bool>,
    /// Auto-reconnect attempt limit override; None inherits.
    #[serde(default)]
    pub auto_reconnect_max_attempts: Option<u32>,
    /// Agent forwarding override; None inherits.
    #[serde(default)]
    pub forward_agent: Option<bool>,
    /// Anti-idle override; None inherits.
    #[serde(default)]
    pub anti_idle: Option<bool>,
    /// Anti-idle interval override (seconds); None inherits.
    #[serde(default)]
    pub anti_idle_interval_secs: Option<u64>,
    /// Anti-idle string override; None inherits.
    #[serde(default)]
    pub anti_idle_string: Option<String>,
    /// Environment override (whole table); None inherits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<crate::shorthand::EnvironmentConfig>,
    /// Custom SSH algorithm override (whole table); None inherits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_algorithms: Option<crate::shorthand::SshAlgorithms>,
    /// Conditional rules at this level; accumulate across levels unless `rules_inherit = false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<crate::rules::ConditionalRule>>,
    /// Set to `Some(false)` to discard rules inherited from less specific levels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_inherit: Option<bool>,
    /// Read-only unmapped ssh_config options stored on this session/folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped_ssh_options: Option<Vec<crate::rules::UnmappedSshOption>>,
}

impl SessionOverride {
    /// Applies every `Some(...)` field in `self` onto `base`, returning the merged config.
    pub fn apply_onto(&self, mut base: SessionConfig) -> SessionConfig {
        if let Some(v) = self.protocol {
            base.protocol = v;
            if self.port.is_none() {
                base.port = v.default_port();
            }
        }
        if let Some(ref v) = self.host {
            base.host = v.clone();
        }
        if let Some(v) = self.port {
            base.port = v;
        }
        if let Some(ref v) = self.username {
            base.username = v.clone();
        }
        if let Some(v) = self.emulation {
            base.emulation = v;
        }
        if let Some(ref v) = self.color_scheme {
            base.color_scheme = v.clone();
        }
        if let Some(ref v) = self.font_family {
            let trimmed = v.trim();
            base.font_family = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(v) = self.font_size {
            base.font_size = clamp_font_size(v);
        }
        if let Some(ref v) = self.foreground_color {
            base.foreground_color = normalize_color_setting(v);
        }
        if let Some(ref v) = self.background_color {
            base.background_color = normalize_color_setting(v);
        }
        if let Some(v) = self.scrollback_lines {
            base.scrollback_lines = v;
        }
        if let Some(v) = self.auth_method {
            base.auth_method = v;
        }
        if let Some(ref v) = self.identity_file {
            base.identity_file = Some(v.clone());
        }
        if let Some(ref v) = self.proxy_jump {
            base.proxy_jump = Some(v.clone());
        }
        if let Some(ref v) = self.jump_hosts {
            base.jump_hosts = v.clone();
        }
        if let Some(v) = self.keepalive_secs {
            base.keepalive_secs = v;
        }
        if let Some(ref v) = self.credential_ref {
            base.credential_ref = Some(v.clone());
        }
        if let Some(ref v) = self.forwards {
            base.forwards = v.clone();
        }
        if let Some(ref v) = self.log_file {
            base.log_file = Some(v.clone());
            if base.logging.file_template.is_none() {
                base.logging.file_template = Some(v.clone());
            }
        }
        if let Some(ref v) = self.logging {
            base.logging = v.apply_onto(base.logging);
        }
        if let Some(ref v) = self.highlight_set {
            let trimmed = v.trim();
            base.highlight_set = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(ref v) = self.logon_actions {
            base.logon_actions = v.clone();
        }
        if let Some(v) = self.allow_legacy_ssh_algorithms {
            base.allow_legacy_ssh_algorithms = v;
        }
        if let Some(v) = self.reuse_auth_on_jump_hosts {
            base.reuse_auth_on_jump_hosts = v;
        }
        if let Some(ref v) = self.certificate_file {
            let trimmed = v.trim();
            base.certificate_file = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(v) = self.ssh_connect_timeout_secs {
            base.ssh_connect_timeout_secs = v;
        }
        if let Some(v) = self.auto_reconnect {
            base.auto_reconnect = v;
        }
        if let Some(v) = self.auto_reconnect_max_attempts {
            base.auto_reconnect_max_attempts = v;
        }
        if let Some(v) = self.forward_agent {
            base.forward_agent = v;
        }
        if let Some(v) = self.anti_idle {
            base.anti_idle = v;
        }
        if let Some(v) = self.anti_idle_interval_secs {
            base.anti_idle_interval_secs = v;
        }
        if let Some(ref v) = self.anti_idle_string {
            base.anti_idle_string = v.clone();
        }
        if let Some(ref v) = self.environment {
            base.environment = v.clone();
        }
        if let Some(ref v) = self.ssh_algorithms {
            base.ssh_algorithms = v.clone();
        }
        if self.rules_inherit == Some(false) {
            base.rules.clear();
        }
        if let Some(ref v) = self.rules {
            base.rules.extend(v.iter().cloned());
        }
        if let Some(ref v) = self.unmapped_ssh_options {
            base.unmapped_ssh_options = v.clone();
        }
        base
    }
}

/// Tree node in SecureCRT's Session Manager hierarchy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SessionNode {
    Folder {
        id: Uuid,
        name: String,
        #[serde(default)]
        defaults: SessionOverride,
        #[serde(default)]
        children: Vec<SessionNode>,
    },
    Session {
        id: Uuid,
        name: String,
        #[serde(default)]
        overrides: SessionOverride,
    },
}

impl SessionNode {
    pub fn id(&self) -> Uuid {
        match self {
            SessionNode::Folder { id, .. } | SessionNode::Session { id, .. } => *id,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            SessionNode::Folder { name, .. } | SessionNode::Session { name, .. } => name,
        }
    }
}

pub use crate::buttons::{ButtonAction, ButtonBarConfig, CommandButton};

/// Which credential backend VaultCRT uses to persist secrets (such as hidden Logon Actions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialBackend {
    /// Use the OS Keyring when available; automatically fall back to the local encrypted
    /// vault (`vault.enc`) when no OS keyring daemon is available.
    #[default]
    Auto,
    /// Always use the local encrypted vault (`vault.enc`, Argon2id + XChaCha20-Poly1305),
    /// opting out of the OS keyring/keystore.
    LocalVault,
    /// Prefer the OS Keyring only (falls back to ephemeral in-memory storage if unavailable).
    OsKeyring,
}

impl CredentialBackend {
    pub const ALL: [CredentialBackend; 3] = [
        CredentialBackend::Auto,
        CredentialBackend::LocalVault,
        CredentialBackend::OsKeyring,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            CredentialBackend::Auto => "Auto (OS Keyring, fallback to Local Encrypted Vault)",
            CredentialBackend::LocalVault => "Local Encrypted Vault (vault.enc — no OS keyring)",
            CredentialBackend::OsKeyring => "OS Keyring only",
        }
    }
}

/// How remote OSC 52 clipboard-store requests (a program in the session asking to set the
/// system clipboard) are handled. Persisted as `preferences.osc52_clipboard_policy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Osc52ClipboardPolicy {
    /// Ignore remote OSC 52 clipboard writes (default).
    #[default]
    Disabled,
    /// Ask the user with a confirmation prompt before writing to the clipboard.
    Prompt,
    /// Write remote OSC 52 requests to the system clipboard without asking.
    Allow,
}

impl Osc52ClipboardPolicy {
    pub const ALL: [Osc52ClipboardPolicy; 3] = [
        Osc52ClipboardPolicy::Disabled,
        Osc52ClipboardPolicy::Prompt,
        Osc52ClipboardPolicy::Allow,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Osc52ClipboardPolicy::Disabled => "Disabled (ignore remote clipboard writes)",
            Osc52ClipboardPolicy::Prompt => "Prompt before writing to the clipboard",
            Osc52ClipboardPolicy::Allow => "Allow remote clipboard writes",
        }
    }
}

/// Decision for one remote OSC 52 clipboard-store request under a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Osc52Decision {
    Ignore,
    Ask,
    Write,
}

/// Pure gating rule for remote OSC 52 clipboard writes.
pub fn osc52_decision(policy: Osc52ClipboardPolicy) -> Osc52Decision {
    match policy {
        Osc52ClipboardPolicy::Disabled => Osc52Decision::Ignore,
        Osc52ClipboardPolicy::Prompt => Osc52Decision::Ask,
        Osc52ClipboardPolicy::Allow => Osc52Decision::Write,
    }
}

/// Application-wide UI preferences persisted in `sessions.toml` under `[preferences]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppPreferences {
    /// When `true`, middle-clicking (scroll-wheel button) a tab title closes that tab.
    /// Defaults to `false` so accidental middle-clicks (common on Linux, where the
    /// middle button is also used for primary-selection paste) never close a tab.
    pub middle_click_close_tab: bool,
    /// When `true` (default), closing the whole VaultCRT application (window close
    /// button, `File -> Quit`, or the `Ctrl+Q` quit shortcut) first asks for
    /// confirmation. Set to `false` via the prompt's "Don't ask again" checkbox or
    /// `Options -> Global Settings...` to close immediately.
    #[serde(default = "default_true")]
    pub confirm_app_close: bool,
    /// Credential storage backend preference (`auto`, `local-vault`, or `os-keyring`).
    #[serde(default)]
    pub credential_backend: CredentialBackend,
    /// How remote OSC 52 clipboard writes are handled (disabled, prompt, or allow).
    #[serde(default)]
    pub osc52_clipboard_policy: Osc52ClipboardPolicy,
    /// Minutes of inactivity after which an unlocked local encrypted vault (`vault.enc`)
    /// is locked automatically. `0` (default) disables auto-lock.
    #[serde(default)]
    pub vault_auto_lock_minutes: u32,
    /// Ask for confirmation before sending pasted text that contains more than one line.
    /// Default `true`.
    #[serde(default = "default_true")]
    pub confirm_multiline_paste: bool,
    /// Show terminal bell alerts: a brief flash on the active terminal and a marker on
    /// background tabs. Default `true`.
    #[serde(default = "default_true")]
    pub bell_alerts: bool,
    /// What middle-clicking inside a terminal pastes. Defaults to the PRIMARY selection
    /// (the X11/Wayland "cut buffer" filled by selecting text), like xterm.
    #[serde(default)]
    pub middle_click_paste: MiddleClickPaste,
    /// When `true` (default), finishing a mouse selection in a terminal copies it to
    /// CLIPBOARD as well as PRIMARY. When `false`, selecting only fills PRIMARY. Explicit
    /// Copy always fills both.
    #[serde(default = "default_true")]
    pub copy_selection_to_clipboard: bool,
    /// Largest copy or paste, in MiB, and the most input one tab may queue for its session.
    /// Larger copies and pastes are refused whole rather than truncated.
    #[serde(default = "default_clipboard_max_mib")]
    pub clipboard_max_mib: u32,
    /// How control characters in pasted text are handled. Default `warn`.
    #[serde(default)]
    pub paste_control_chars: PasteControlChars,
    /// Resolve inline jump-host specs (`[user@]host[:port]` entries that are not saved
    /// sessions) through `~/.ssh/config` at connect time, as `ssh` does for ProxyJump aliases.
    /// Off by default: an inline hop then connects to the host name exactly as written.
    #[serde(default)]
    pub resolve_inline_jumps_via_ssh_config: bool,
    /// Per-check timeout in milliseconds for remote conditional rule checks (default 2000, range 250-10000).
    #[serde(default = "default_rule_check_timeout_ms")]
    pub rule_check_timeout_ms: u64,
    /// Global opt-in to execute `Match exec` rule commands at connect time. Off by default.
    #[serde(default)]
    pub allow_match_exec: bool,
}

/// Handling of control characters (other than CR, LF and Tab) in pasted text
/// (`preferences.paste_control_chars`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasteControlChars {
    /// Send them unchanged, without asking.
    Exact,
    /// Ask for confirmation, then send them unchanged (default).
    #[default]
    Warn,
    /// Remove them from the paste.
    Strip,
}

impl PasteControlChars {
    pub const ALL: [PasteControlChars; 3] = [
        PasteControlChars::Exact,
        PasteControlChars::Warn,
        PasteControlChars::Strip,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            PasteControlChars::Exact => "Exact (send unchanged)",
            PasteControlChars::Warn => "Warn (ask, then send unchanged)",
            PasteControlChars::Strip => "Strip (remove them)",
        }
    }
}

/// Target of middle-click paste inside a terminal (`preferences.middle_click_paste`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MiddleClickPaste {
    /// The PRIMARY selection / cut buffer (default). On Windows, the internal selection buffer.
    #[default]
    Primary,
    /// The regular CLIPBOARD.
    Clipboard,
    /// Middle-click does not paste.
    Disabled,
}

impl MiddleClickPaste {
    pub const ALL: [MiddleClickPaste; 3] = [
        MiddleClickPaste::Primary,
        MiddleClickPaste::Clipboard,
        MiddleClickPaste::Disabled,
    ];

    pub fn label(self) -> &'static str {
        match self {
            MiddleClickPaste::Primary => "Primary selection (cut buffer)",
            MiddleClickPaste::Clipboard => "Clipboard",
            MiddleClickPaste::Disabled => "Disabled",
        }
    }
}

/// Default limit for one copy or paste and for a tab's queued input.
pub const DEFAULT_CLIPBOARD_MAX_MIB: u32 = 64;
/// Smallest accepted `clipboard_max_mib`.
pub const MIN_CLIPBOARD_MAX_MIB: u32 = 1;
/// Largest accepted `clipboard_max_mib`.
pub const MAX_CLIPBOARD_MAX_MIB: u32 = 1024;

fn default_clipboard_max_mib() -> u32 {
    DEFAULT_CLIPBOARD_MAX_MIB
}

fn default_rule_check_timeout_ms() -> u64 {
    crate::rules::DEFAULT_RULE_CHECK_TIMEOUT_MS
}

/// `clipboard_max_mib` clamped to the accepted range, in bytes.
pub fn clipboard_limit_bytes(mib: u32) -> usize {
    (mib.clamp(MIN_CLIPBOARD_MAX_MIB, MAX_CLIPBOARD_MAX_MIB) as usize) * 1024 * 1024
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            middle_click_close_tab: false,
            confirm_app_close: true,
            credential_backend: CredentialBackend::Auto,
            osc52_clipboard_policy: Osc52ClipboardPolicy::Disabled,
            vault_auto_lock_minutes: 0,
            confirm_multiline_paste: true,
            bell_alerts: true,
            middle_click_paste: MiddleClickPaste::Primary,
            copy_selection_to_clipboard: true,
            clipboard_max_mib: DEFAULT_CLIPBOARD_MAX_MIB,
            paste_control_chars: PasteControlChars::Warn,
            resolve_inline_jumps_via_ssh_config: false,
            rule_check_timeout_ms: crate::rules::DEFAULT_RULE_CHECK_TIMEOUT_MS,
            allow_match_exec: false,
        }
    }
}

/// True when an unlocked local vault should be auto-locked: auto-lock is enabled
/// (`auto_lock_minutes > 0`) and the vault has been idle for at least that long.
pub fn vault_auto_lock_due(auto_lock_minutes: u32, idle: std::time::Duration) -> bool {
    auto_lock_minutes > 0
        && idle >= std::time::Duration::from_secs(u64::from(auto_lock_minutes) * 60)
}

/// Time remaining before an unlocked local vault is auto-locked, or `None` when
/// auto-lock is disabled.
pub fn vault_auto_lock_remaining(
    auto_lock_minutes: u32,
    idle: std::time::Duration,
) -> Option<std::time::Duration> {
    if auto_lock_minutes == 0 {
        return None;
    }
    Some(std::time::Duration::from_secs(u64::from(auto_lock_minutes) * 60).saturating_sub(idle))
}

/// Root persisted configuration file (`sessions.toml`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionTree {
    pub default_session: SessionConfig,
    pub roots: Vec<SessionNode>,
    pub button_bar: ButtonBarConfig,
    pub preferences: AppPreferences,
    /// Named keyword highlight sets assignable to the Default session, folders, and sessions.
    #[serde(default)]
    pub highlight_sets: Vec<HighlightSet>,
    /// Command Manager saved commands, grouped into folders.
    #[serde(default)]
    pub command_groups: Vec<crate::buttons::CommandGroup>,
    /// Custom terminal color schemes (built-in schemes live in `vaultcrt_term::scheme`).
    #[serde(default)]
    pub color_schemes: Vec<crate::schemes::ColorSchemeDef>,
    /// Keyboard shortcut overrides (missing entries use the built-in defaults).
    #[serde(default)]
    pub keymap: crate::keymap::KeymapConfig,
}

impl SessionTree {
    /// Creates a starter tree with Local Shell, Mock, and sample Lab/Production folders.
    pub fn sample() -> Self {
        let local_id = Uuid::new_v4();
        let mock_id = Uuid::new_v4();
        let lab_folder_id = Uuid::new_v4();
        let lab_ssh_id = Uuid::new_v4();
        let lab_telnet_id = Uuid::new_v4();

        Self {
            default_session: SessionConfig::default(),
            roots: vec![
                SessionNode::Session {
                    id: local_id,
                    name: "Local Shell".into(),
                    overrides: SessionOverride {
                        protocol: Some(ProtocolKind::LocalShell),
                        ..Default::default()
                    },
                },
                SessionNode::Session {
                    id: mock_id,
                    name: "Mock Terminal (MCP Test)".into(),
                    overrides: SessionOverride {
                        protocol: Some(ProtocolKind::Mock),
                        ..Default::default()
                    },
                },
                SessionNode::Folder {
                    id: lab_folder_id,
                    name: "Lab".into(),
                    defaults: SessionOverride {
                        username: Some("admin".into()),
                        emulation: Some(Emulation::Xterm256Color),
                        ..Default::default()
                    },
                    children: vec![
                        SessionNode::Session {
                            id: lab_ssh_id,
                            name: "lab-router-01 (SSH)".into(),
                            overrides: SessionOverride {
                                protocol: Some(ProtocolKind::Ssh2),
                                host: Some("10.0.0.1".into()),
                                ..Default::default()
                            },
                        },
                        SessionNode::Session {
                            id: lab_telnet_id,
                            name: "lab-switch-01 (Telnet)".into(),
                            overrides: SessionOverride {
                                protocol: Some(ProtocolKind::Telnet),
                                host: Some("10.0.0.2".into()),
                                ..Default::default()
                            },
                        },
                    ],
                },
            ],
            button_bar: ButtonBarConfig::default(),
            highlight_sets: Vec::new(),
            command_groups: Vec::new(),
            color_schemes: Vec::new(),
            keymap: Default::default(),
            preferences: AppPreferences::default(),
        }
    }

    /// Resolves a session by ID, merging `default_session` -> ancestor folder defaults -> session overrides.
    pub fn resolve_session(&self, target_id: Uuid) -> Option<(String, SessionConfig)> {
        Self::resolve_in_nodes(&self.roots, target_id, &self.default_session)
    }

    fn resolve_in_nodes(
        nodes: &[SessionNode],
        target_id: Uuid,
        inherited: &SessionConfig,
    ) -> Option<(String, SessionConfig)> {
        for node in nodes {
            match node {
                SessionNode::Session {
                    id,
                    name,
                    overrides,
                } if *id == target_id => {
                    return Some((name.clone(), overrides.apply_onto(inherited.clone())));
                }
                SessionNode::Folder {
                    defaults, children, ..
                } => {
                    let folder_cfg = defaults.apply_onto(inherited.clone());
                    if let Some(found) = Self::resolve_in_nodes(children, target_id, &folder_cfg) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Collects conditional rule levels for `session_id` ordered most-specific first
    /// (Session -> innermost Folder -> ... -> Default), honoring `rules_inherit = false`.
    pub fn collect_rule_levels(&self, session_id: Uuid) -> Vec<crate::rules::RuleLevel> {
        let mut chain: Vec<crate::rules::RuleLevel> = Vec::new();
        let mut inherited_stops = false;
        fn walk(
            nodes: &[SessionNode],
            target_id: Uuid,
            prefix: &str,
            chain: &mut Vec<crate::rules::RuleLevel>,
            inherited_stops: &mut bool,
        ) -> bool {
            for node in nodes {
                match node {
                    SessionNode::Session {
                        id,
                        name,
                        overrides,
                    } if *id == target_id => {
                        let stop = overrides.rules_inherit == Some(false);
                        chain.push(crate::rules::RuleLevel {
                            label: format!("Session ({name})"),
                            rules: overrides.rules.clone().unwrap_or_default(),
                            stored_override: Some(overrides.clone()),
                        });
                        if stop {
                            *inherited_stops = true;
                        }
                        return true;
                    }
                    SessionNode::Folder {
                        name,
                        defaults,
                        children,
                        ..
                    } => {
                        let path = if prefix.is_empty() {
                            name.clone()
                        } else {
                            format!("{prefix}/{name}")
                        };
                        if walk(children, target_id, &path, chain, inherited_stops) {
                            if !*inherited_stops {
                                let stop = defaults.rules_inherit == Some(false);
                                chain.push(crate::rules::RuleLevel {
                                    label: format!("Folder ({path})"),
                                    rules: defaults.rules.clone().unwrap_or_default(),
                                    stored_override: Some(defaults.clone()),
                                });
                                if stop {
                                    *inherited_stops = true;
                                }
                            }
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            false
        }
        let found = walk(&self.roots, session_id, "", &mut chain, &mut inherited_stops);
        if found && !inherited_stops {
            chain.push(crate::rules::RuleLevel {
                label: "Default".to_string(),
                rules: self.default_session.rules.clone(),
                stored_override: None,
            });
        }
        chain
    }

    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serialize session tree to TOML")
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("parse session tree TOML")
    }

    pub fn save_to_toml(&self, path: &Path) -> Result<()> {
        let body = self.to_toml_string()?;
        crate::fs_secure::write_private_file(path, body.as_bytes())
            .with_context(|| format!("write {}", path.display()))
    }

    pub fn load_from_toml(path: &Path) -> Result<Self> {
        let body =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::from_toml_str(&body)
    }
}

impl SessionTree {
    /// Writes sessions.toml atomically with private permissions (0600 file / 0700 dir on Unix):
    /// serialize to a sibling temp file, fsync it, then rename it over the destination so a
    /// crash never leaves a half-written file.
    pub fn save_to_toml_atomic(&self, path: &Path) -> Result<()> {
        let body = self.to_toml_string()?;
        crate::fs_secure::write_private_file_atomic(path, body.as_bytes())
            .with_context(|| format!("write {}", path.display()))
    }

    /// Loads sessions.toml; returns the starter sample tree when the file does not exist yet.
    pub fn load_or_sample(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load_from_toml(path)
        } else {
            Ok(Self::sample())
        }
    }

    /// Lists every folder as (id, "Parent/Child") path labels, depth-first (for folder pickers).
    pub fn folder_choices(&self) -> Vec<(Uuid, String)> {
        fn walk(nodes: &[SessionNode], prefix: &str, out: &mut Vec<(Uuid, String)>) {
            for n in nodes {
                if let SessionNode::Folder {
                    id, name, children, ..
                } = n
                {
                    let label = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    out.push((*id, label.clone()));
                    walk(children, &label, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.roots, "", &mut out);
        out
    }

    /// Inserts node into parent folder (or at the root when None/not found).
    pub fn insert_node(&mut self, parent: Option<Uuid>, node: SessionNode) {
        if let Some(pid) = parent
            && insert_into(&mut self.roots, pid, &node)
        {
            return;
        }
        self.roots.push(node);
    }

    /// Removes the node (and its subtree) with id, returning it.
    pub fn remove_node(&mut self, id: Uuid) -> Option<SessionNode> {
        remove_from(&mut self.roots, id)
    }

    /// Finds a node by id.
    pub fn find_node(&self, id: Uuid) -> Option<&SessionNode> {
        fn walk(nodes: &[SessionNode], id: Uuid) -> Option<&SessionNode> {
            for n in nodes {
                if n.id() == id {
                    return Some(n);
                }
                if let SessionNode::Folder { children, .. } = n
                    && let Some(found) = walk(children, id)
                {
                    return Some(found);
                }
            }
            None
        }
        walk(&self.roots, id)
    }

    /// Finds a mutable node by id.
    pub fn find_node_mut(&mut self, id: Uuid) -> Option<&mut SessionNode> {
        fn walk(nodes: &mut [SessionNode], id: Uuid) -> Option<&mut SessionNode> {
            for n in nodes {
                if n.id() == id {
                    return Some(n);
                }
                if let SessionNode::Folder { children, .. } = n
                    && let Some(found) = walk(children, id)
                {
                    return Some(found);
                }
            }
            None
        }
        walk(&mut self.roots, id)
    }

    /// Effective config inherited by items placed directly in `folder` (`None` = root):
    /// `default_session` with that folder's and all ancestor folders' defaults applied.
    pub fn inherited_config_in_folder(&self, folder: Option<Uuid>) -> SessionConfig {
        let mut chain = Vec::new();
        let mut cur = folder;
        while let Some(id) = cur {
            chain.push(id);
            cur = self.parent_of(id).flatten();
        }
        let mut cfg = self.default_session.clone();
        for id in chain.into_iter().rev() {
            if let Some(SessionNode::Folder { defaults, .. }) = self.find_node(id) {
                cfg = defaults.apply_onto(cfg);
            }
        }
        cfg
    }

    /// Parent folder id of id (Some(None) = root, None = not found).
    pub fn parent_of(&self, id: Uuid) -> Option<Option<Uuid>> {
        fn walk(nodes: &[SessionNode], id: Uuid, parent: Option<Uuid>) -> Option<Option<Uuid>> {
            for n in nodes {
                if n.id() == id {
                    return Some(parent);
                }
                if let SessionNode::Folder {
                    id: fid, children, ..
                } = n
                    && let Some(found) = walk(children, id, Some(*fid))
                {
                    return Some(found);
                }
            }
            None
        }
        walk(&self.roots, id, None)
    }

    /// Returns all descendant session IDs inside a folder, depth-first.
    pub fn sessions_in_folder(&self, folder_id: Uuid) -> Vec<Uuid> {
        fn collect(nodes: &[SessionNode], out: &mut Vec<Uuid>) {
            for n in nodes {
                match n {
                    SessionNode::Session { id, .. } => out.push(*id),
                    SessionNode::Folder { children, .. } => collect(children, out),
                }
            }
        }
        let mut out = Vec::new();
        if let Some(SessionNode::Folder { children, .. }) = self.find_node(folder_id) {
            collect(children, &mut out);
        }
        out
    }

    /// Returns `(session_count, subfolder_count)` inside `folder_id`.
    pub fn folder_descendant_counts(&self, folder_id: Uuid) -> (usize, usize) {
        fn count(nodes: &[SessionNode]) -> (usize, usize) {
            let mut sessions = 0;
            let mut folders = 0;
            for n in nodes {
                match n {
                    SessionNode::Session { .. } => sessions += 1,
                    SessionNode::Folder { children, .. } => {
                        folders += 1;
                        let (cs, cf) = count(children);
                        sessions += cs;
                        folders += cf;
                    }
                }
            }
            (sessions, folders)
        }
        match self.find_node(folder_id) {
            Some(SessionNode::Folder { children, .. }) => count(children),
            _ => (0, 0),
        }
    }

    /// Returns the display path of a node, e.g. `"Production/web-01"` or `"Local Shell"`.
    pub fn node_path(&self, target_id: Uuid) -> Option<String> {
        fn walk(nodes: &[SessionNode], target_id: Uuid, prefix: &str) -> Option<String> {
            for n in nodes {
                let label = if prefix.is_empty() {
                    n.name().to_string()
                } else {
                    format!("{prefix}/{}", n.name())
                };
                if n.id() == target_id {
                    return Some(label);
                }
                if let SessionNode::Folder { children, .. } = n
                    && let Some(found) = walk(children, target_id, &label)
                {
                    return Some(found);
                }
            }
            None
        }
        walk(&self.roots, target_id, "")
    }

    /// Renames a folder or session in place. Returns false if the node wasn't found or name is empty.
    pub fn rename_node(&mut self, id: Uuid, new_name: String) -> bool {
        let trimmed = new_name.trim().to_string();
        if trimmed.is_empty() {
            return false;
        }
        match self.find_node_mut(id) {
            Some(SessionNode::Folder { name, .. }) | Some(SessionNode::Session { name, .. }) => {
                *name = trimmed;
                true
            }
            None => false,
        }
    }

    /// Duplicates a session into the same parent folder with a `"<name> (Copy)"` suffix.
    pub fn duplicate_session(&mut self, session_id: Uuid) -> Option<(Uuid, String)> {
        let parent = self.parent_of(session_id)?;
        let (orig_name, overrides) = match self.find_node(session_id)? {
            SessionNode::Session {
                name, overrides, ..
            } => (name.clone(), overrides.clone()),
            SessionNode::Folder { .. } => return None,
        };
        let copy_name = format!("{orig_name} (Copy)");
        let new_id = Uuid::new_v4();
        let node = SessionNode::Session {
            id: new_id,
            name: copy_name.clone(),
            overrides,
        };
        self.insert_node(parent, node);
        Some((new_id, copy_name))
    }

    /// Moves a session or folder under `new_parent` (None = root), preventing folder cycles.
    pub fn move_node(&mut self, id: Uuid, new_parent: Option<Uuid>) -> bool {
        let Some(current_parent) = self.parent_of(id) else {
            return false;
        };
        if current_parent == new_parent {
            return false;
        }
        if let Some(target) = new_parent {
            let mut cur = Some(target);
            while let Some(c) = cur {
                if c == id {
                    return false;
                }
                cur = self.parent_of(c).flatten();
            }
        }
        if let Some(node) = self.remove_node(id) {
            self.insert_node(new_parent, node);
            true
        } else {
            false
        }
    }

    /// Lists every saved SSH2 session as `(id, "Folder/Name", "user@host:port")` for JumpHost pickers.
    pub fn ssh_session_choices(&self) -> Vec<(Uuid, String, String)> {
        fn walk(
            tree: &SessionTree,
            nodes: &[SessionNode],
            prefix: &str,
            out: &mut Vec<(Uuid, String, String)>,
        ) {
            for n in nodes {
                let path = if prefix.is_empty() {
                    n.name().to_string()
                } else {
                    format!("{prefix}/{}", n.name())
                };
                match n {
                    SessionNode::Session { id, .. } => {
                        if let Some((_, cfg)) = tree.resolve_session(*id)
                            && cfg.protocol == ProtocolKind::Ssh2
                        {
                            let summary = if cfg.host.trim().is_empty() {
                                "(no host)".to_string()
                            } else if cfg.username.trim().is_empty() {
                                format!("{}:{}", cfg.host.trim(), cfg.port)
                            } else {
                                format!("{}@{}:{}", cfg.username.trim(), cfg.host.trim(), cfg.port)
                            };
                            out.push((*id, path, summary));
                        }
                    }
                    SessionNode::Folder { children, .. } => {
                        walk(tree, children, &path, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(self, &self.roots, "", &mut out);
        out
    }

    /// All saved sessions as (id, path) pairs, in tree order.
    pub fn all_session_choices(&self) -> Vec<(String, String)> {
        fn walk(nodes: &[SessionNode], prefix: &str, out: &mut Vec<(String, String)>) {
            for n in nodes {
                let path = if prefix.is_empty() {
                    n.name().to_string()
                } else {
                    format!("{prefix}/{}", n.name())
                };
                match n {
                    SessionNode::Session { name, .. } => out.push((name.clone(), path)),
                    SessionNode::Folder { children, .. } => walk(children, &path, out),
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.roots, "", &mut out);
        out
    }

    /// Finds a saved session by name, or by folder path ("Folder/Name"). First match wins.
    pub fn find_session_by_name(&self, name: &str) -> Option<Uuid> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        fn walk(
            nodes: &[SessionNode],
            prefix: &str,
            name: &str,
            by_name: &mut Option<Uuid>,
        ) -> Option<Uuid> {
            for n in nodes {
                let path = if prefix.is_empty() {
                    n.name().to_string()
                } else {
                    format!("{prefix}/{}", n.name())
                };
                match n {
                    SessionNode::Session { id, .. } => {
                        if path == name {
                            return Some(*id);
                        }
                        if n.name() == name && by_name.is_none() {
                            *by_name = Some(*id);
                        }
                    }
                    SessionNode::Folder { children, .. } => {
                        if let Some(id) = walk(children, &path, name, by_name) {
                            return Some(id);
                        }
                    }
                }
            }
            None
        }
        let mut by_name = None;
        walk(&self.roots, "", name, &mut by_name).or(by_name)
    }

    /// Returns effective JumpHost entries for `cfg`, falling back to legacy `proxy_jump`
    /// comma-separated tokens when `jump_hosts` is empty.
    pub fn effective_jump_entries(cfg: &SessionConfig) -> Vec<JumpHostEntry> {
        if !cfg.jump_hosts.is_empty() {
            return cfg.jump_hosts.clone();
        }
        let Some(raw) = cfg.proxy_jump.as_deref() else {
            return Vec::new();
        };
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .map(|s| JumpHostEntry::Spec {
                spec: s.to_string(),
            })
            .collect()
    }

    /// Resolves a session's JumpHost chain recursively into connection order (outermost hop first),
    /// enforcing cycle detection and missing-session checks.
    pub fn resolve_jump_chain(
        &self,
        target_session_id: Option<Uuid>,
        cfg: &SessionConfig,
    ) -> Result<Vec<ResolvedJumpStep>, JumpHostError> {
        let mut visiting = Vec::new();
        let mut labels = Vec::new();
        if let Some(tid) = target_session_id {
            visiting.push(tid);
            labels.push(self.node_path(tid).unwrap_or_else(|| tid.to_string()));
        }
        let mut out = Vec::new();
        self.resolve_jump_entries(
            &Self::effective_jump_entries(cfg),
            &mut visiting,
            &mut labels,
            &mut out,
        )?;
        Ok(out)
    }

    fn resolve_jump_entries(
        &self,
        entries: &[JumpHostEntry],
        visiting: &mut Vec<Uuid>,
        labels: &mut Vec<String>,
        out: &mut Vec<ResolvedJumpStep>,
    ) -> Result<(), JumpHostError> {
        for entry in entries {
            match entry {
                JumpHostEntry::Spec { spec } => {
                    let trimmed = spec.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                        out.push(ResolvedJumpStep::RawSpec(trimmed.to_string()));
                    }
                }
                JumpHostEntry::Session { session_id } => {
                    let hop_label = self
                        .node_path(*session_id)
                        .unwrap_or_else(|| session_id.to_string());
                    if visiting.contains(session_id) {
                        let mut chain = labels.clone();
                        chain.push(hop_label);
                        return Err(JumpHostError::Cycle { chain });
                    }
                    let Some((_, hop_cfg)) = self.resolve_session(*session_id) else {
                        return Err(JumpHostError::MissingSession {
                            session_id: *session_id,
                        });
                    };
                    if hop_cfg.protocol != ProtocolKind::Ssh2 {
                        return Err(JumpHostError::NonSshSession {
                            label: hop_label,
                            protocol: hop_cfg.protocol,
                        });
                    }
                    if hop_cfg.host.trim().is_empty() {
                        return Err(JumpHostError::EmptyHost { label: hop_label });
                    }
                    visiting.push(*session_id);
                    labels.push(hop_label.clone());
                    let nested = Self::effective_jump_entries(&hop_cfg);
                    self.resolve_jump_entries(&nested, visiting, labels, out)?;
                    labels.pop();
                    visiting.pop();

                    out.push(ResolvedJumpStep::SessionHop {
                        session_id: *session_id,
                        label: hop_label,
                        host: hop_cfg.host.trim().to_string(),
                        port: hop_cfg.port,
                        username: (!hop_cfg.username.trim().is_empty())
                            .then(|| hop_cfg.username.trim().to_string()),
                        identity_file: hop_cfg
                            .identity_file
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned),
                    });
                }
            }
        }
        Ok(())
    }

    /// Returns true if adding `candidate_id` as a JumpHost of `editing_id` would create a cycle.
    pub fn would_create_jump_cycle(&self, editing_id: Option<Uuid>, candidate_id: Uuid) -> bool {
        let Some(target) = editing_id else {
            return false;
        };
        if target == candidate_id {
            return true;
        }
        let Some((_, cfg)) = self.resolve_session(candidate_id) else {
            return false;
        };
        let mut test_cfg = cfg;
        // Resolve candidate starting with `target` already on the visiting stack.
        let mut visiting = vec![target, candidate_id];
        let mut labels = vec![target.to_string(), candidate_id.to_string()];
        let mut out = Vec::new();
        let entries = Self::effective_jump_entries(&test_cfg);
        test_cfg.jump_hosts.clear();
        matches!(
            self.resolve_jump_entries(&entries, &mut visiting, &mut labels, &mut out),
            Err(JumpHostError::Cycle { .. })
        )
    }
}

fn insert_into(nodes: &mut [SessionNode], parent: Uuid, node: &SessionNode) -> bool {
    for n in nodes.iter_mut() {
        if let SessionNode::Folder { id, children, .. } = n {
            if *id == parent {
                children.push(node.clone());
                return true;
            }
            if insert_into(children, parent, node) {
                return true;
            }
        }
    }
    false
}

fn remove_from(nodes: &mut Vec<SessionNode>, id: Uuid) -> Option<SessionNode> {
    if let Some(pos) = nodes.iter().position(|n| n.id() == id) {
        return Some(nodes.remove(pos));
    }
    for n in nodes.iter_mut() {
        if let SessionNode::Folder { children, .. } = n
            && let Some(found) = remove_from(children, id)
        {
            return Some(found);
        }
    }
    None
}

/// Platform default configuration directory:
/// - Linux: $XDG_CONFIG_HOME/vaultcrt or ~/.config/vaultcrt
/// - Windows: %APPDATA%\VaultCRT
/// - macOS: ~/Library/Application Support/VaultCRT
pub fn default_config_dir() -> std::path::PathBuf {
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("VaultCRT")
    }
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("Library/Application Support/VaultCRT")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return std::path::PathBuf::from(xdg).join("vaultcrt");
        }
        dirs::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(".config/vaultcrt")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_folder_inheritance() {
        let session_id = Uuid::new_v4();
        let tree = SessionTree {
            default_session: SessionConfig {
                username: "default-user".into(),
                font_size: 14.0,
                keepalive_secs: 45,
                ..Default::default()
            },
            roots: vec![SessionNode::Folder {
                id: Uuid::new_v4(),
                name: "Prod".into(),
                defaults: SessionOverride {
                    username: Some("ops".into()),
                    emulation: Some(Emulation::Vt220),
                    proxy_jump: Some("bastion.prod".into()),
                    ..Default::default()
                },
                children: vec![SessionNode::Session {
                    id: session_id,
                    name: "db-01".into(),
                    overrides: SessionOverride {
                        host: Some("db-01.internal".into()),
                        port: Some(2222),
                        ..Default::default()
                    },
                }],
            }],
            button_bar: ButtonBarConfig::default(),
            highlight_sets: Vec::new(),
            command_groups: Vec::new(),
            color_schemes: Vec::new(),
            keymap: Default::default(),
            ..Default::default()
        };

        let (name, resolved) = tree.resolve_session(session_id).unwrap();
        assert_eq!(name, "db-01");
        assert_eq!(resolved.host, "db-01.internal");
        assert_eq!(resolved.port, 2222);
        // Inherited from folder
        assert_eq!(resolved.username, "ops");
        assert_eq!(resolved.emulation, Emulation::Vt220);
        assert_eq!(resolved.proxy_jump.as_deref(), Some("bastion.prod"));
        // Inherited from Default session
        assert_eq!(resolved.font_size, 14.0);
        assert_eq!(resolved.keepalive_secs, 45);
    }

    #[test]
    fn toml_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let sample = SessionTree::sample();
        sample.save_to_toml(&path).unwrap();
        let loaded = SessionTree::load_from_toml(&path).unwrap();
        assert_eq!(sample, loaded);
    }

    #[test]
    fn atomic_persistence_round_trip_and_crud() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("sessions.toml");
        let mut tree = SessionTree::load_or_sample(&path).unwrap();
        let folder = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder,
                name: "Prod".into(),
                defaults: SessionOverride::default(),
                children: vec![],
            },
        );
        let sess = Uuid::new_v4();
        tree.insert_node(
            Some(folder),
            SessionNode::Session {
                id: sess,
                name: "db".into(),
                overrides: SessionOverride {
                    host: Some("db.prod".into()),
                    ..Default::default()
                },
            },
        );
        assert_eq!(tree.parent_of(sess), Some(Some(folder)));
        assert!(
            tree.folder_choices()
                .iter()
                .any(|(id, l)| *id == folder && l == "Prod")
        );
        tree.save_to_toml_atomic(&path).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let mut loaded = SessionTree::load_or_sample(&path).unwrap();
        assert_eq!(loaded, tree);
        if let Some(SessionNode::Session { name, .. }) = loaded.find_node_mut(sess) {
            *name = "db-renamed".into();
        } else {
            panic!("session missing");
        }
        let removed = loaded.remove_node(folder).unwrap();
        assert_eq!(removed.name(), "Prod");
        assert!(loaded.find_node(sess).is_none());
        loaded.save_to_toml_atomic(&path).unwrap();
        assert_eq!(SessionTree::load_from_toml(&path).unwrap(), loaded);
    }

    #[test]
    fn default_config_dir_is_named_for_app() {
        let d = default_config_dir();
        let name = d.file_name().unwrap().to_string_lossy().to_lowercase();
        assert_eq!(name, "vaultcrt");
    }

    #[test]
    fn log_template_expansion_and_inheritance() {
        let dt = jiff::civil::date(2026, 12, 20)
            .at(9, 5, 7, 0)
            .in_tz("UTC")
            .unwrap();
        let path = expand_log_template_at(
            "/tmp/logs/%Y-%M-%D/%h%m%s-%H-%S-%%.log",
            "db:01.prod",
            "Prod/Core",
            &dt,
        );
        assert_eq!(
            path,
            std::path::PathBuf::from("/tmp/logs/2026-12-20/090507-db_01.prod-Prod_Core-%.log")
        );

        let session_id = Uuid::new_v4();
        let tree = SessionTree {
            default_session: SessionConfig {
                logging: SessionLogConfig {
                    file_template: Some("/var/log/vaultcrt/%S-%Y%M%D.log".into()),
                    auto_start: true,
                    append: true,
                    timestamp_lines: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            roots: vec![SessionNode::Folder {
                id: Uuid::new_v4(),
                name: "Prod".into(),
                defaults: SessionOverride {
                    logging: Some(SessionLogOverride {
                        timestamp_lines: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                children: vec![SessionNode::Session {
                    id: session_id,
                    name: "web-01".into(),
                    overrides: SessionOverride {
                        host: Some("web-01.prod".into()),
                        logging: Some(SessionLogOverride {
                            append: Some(false),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                }],
            }],
            button_bar: ButtonBarConfig::default(),
            highlight_sets: Vec::new(),
            command_groups: Vec::new(),
            color_schemes: Vec::new(),
            keymap: Default::default(),
            ..Default::default()
        };
        let (_, resolved) = tree.resolve_session(session_id).unwrap();
        assert_eq!(
            resolved.logging.file_template.as_deref(),
            Some("/var/log/vaultcrt/%S-%Y%M%D.log")
        );
        assert!(resolved.logging.auto_start);
        assert!(!resolved.logging.append);
        assert!(resolved.logging.timestamp_lines);
    }

    #[test]
    fn font_family_and_size_inherit_persist_and_clamp() {
        let mut tree = SessionTree::default();
        tree.default_session.font_family = Some("DejaVu Sans Mono".into());
        tree.default_session.font_size = 15.0;

        let folder_id = Uuid::new_v4();
        let s_inherit = Uuid::new_v4();
        let s_custom = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder_id,
                name: "Prod".into(),
                defaults: SessionOverride {
                    font_size: Some(16.0),
                    ..Default::default()
                },
                children: vec![
                    SessionNode::Session {
                        id: s_inherit,
                        name: "web-1".into(),
                        overrides: SessionOverride {
                            host: Some("10.0.0.1".into()),
                            ..Default::default()
                        },
                    },
                    SessionNode::Session {
                        id: s_custom,
                        name: "db-1".into(),
                        overrides: SessionOverride {
                            host: Some("10.0.0.2".into()),
                            font_family: Some("JetBrains Mono".into()),
                            font_size: Some(99.0),
                            ..Default::default()
                        },
                    },
                ],
            },
        );

        let (_, cfg_inherit) = tree.resolve_session(s_inherit).unwrap();
        assert_eq!(cfg_inherit.font_family.as_deref(), Some("DejaVu Sans Mono"));
        assert_eq!(cfg_inherit.font_size, 16.0);

        let (_, cfg_custom) = tree.resolve_session(s_custom).unwrap();
        assert_eq!(cfg_custom.font_family.as_deref(), Some("JetBrains Mono"));
        assert_eq!(cfg_custom.font_size, MAX_FONT_SIZE);

        assert_eq!(clamp_font_size(2.0), MIN_FONT_SIZE);
        assert_eq!(clamp_font_size(f32::NAN), DEFAULT_FONT_SIZE);

        // Round-trip through TOML
        let toml_str = toml::to_string_pretty(&tree).unwrap();
        let loaded: SessionTree = toml::from_str(&toml_str).unwrap();
        let (_, reloaded) = loaded.resolve_session(s_custom).unwrap();
        assert_eq!(reloaded.font_family.as_deref(), Some("JetBrains Mono"));
        assert_eq!(reloaded.font_size, MAX_FONT_SIZE);
    }

    #[test]
    fn folder_create_rename_duplicate_move_and_delete_work() {
        let mut tree = SessionTree::default();
        let prod_id = Uuid::new_v4();
        let sub_id = Uuid::new_v4();
        let web_id = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: prod_id,
                name: "Prod".into(),
                defaults: SessionOverride::default(),
                children: vec![SessionNode::Folder {
                    id: sub_id,
                    name: "EU".into(),
                    defaults: SessionOverride::default(),
                    children: vec![SessionNode::Session {
                        id: web_id,
                        name: "web-01".into(),
                        overrides: SessionOverride {
                            host: Some("10.1.0.10".into()),
                            ..Default::default()
                        },
                    }],
                }],
            },
        );

        // Empty folder persists
        let empty_id = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: empty_id,
                name: "Empty".into(),
                defaults: SessionOverride::default(),
                children: Vec::new(),
            },
        );
        assert_eq!(tree.folder_descendant_counts(empty_id), (0, 0));
        assert_eq!(tree.folder_descendant_counts(prod_id), (1, 1));
        assert_eq!(tree.sessions_in_folder(prod_id), vec![web_id]);
        assert_eq!(tree.node_path(web_id).as_deref(), Some("Prod/EU/web-01"));

        // Renaming ancestor folder updates descendant paths automatically
        assert!(tree.rename_node(prod_id, "Production".into()));
        assert_eq!(
            tree.node_path(web_id).as_deref(),
            Some("Production/EU/web-01")
        );

        // Duplicate session keeps same parent folder
        let (copy_id, copy_name) = tree.duplicate_session(web_id).unwrap();
        assert_eq!(copy_name, "web-01 (Copy)");
        assert_eq!(tree.parent_of(copy_id), Some(Some(sub_id)));
        assert_eq!(tree.folder_descendant_counts(prod_id), (2, 1));

        // Move session to another folder, and prevent folder cycle
        assert!(tree.move_node(copy_id, Some(empty_id)));
        assert_eq!(tree.parent_of(copy_id), Some(Some(empty_id)));
        assert_eq!(
            tree.node_path(copy_id).as_deref(),
            Some("Empty/web-01 (Copy)")
        );
        assert!(!tree.move_node(prod_id, Some(sub_id)));

        // Delete folder removes subtree
        tree.remove_node(prod_id);
        assert!(tree.find_node(prod_id).is_none());
        assert!(tree.find_node(sub_id).is_none());
        assert!(tree.find_node(web_id).is_none());
        assert!(tree.find_node(copy_id).is_some());
    }

    #[test]
    fn session_jump_host_single_chained_mixed_cycles_missing_and_toml_compat() {
        let mut tree = SessionTree::default();
        tree.default_session.username = "defaultuser".into();

        let jump1_id = Uuid::new_v4();
        let jump2_id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let mixed_id = Uuid::new_v4();
        let legacy_id = Uuid::new_v4();

        tree.insert_node(
            None,
            SessionNode::Session {
                id: jump1_id,
                name: "bastion-outer".into(),
                overrides: SessionOverride {
                    protocol: Some(ProtocolKind::Ssh2),
                    host: Some("203.0.113.10".into()),
                    port: Some(2222),
                    username: Some("ops".into()),
                    identity_file: Some("~/.ssh/id_bastion".into()),
                    ..Default::default()
                },
            },
        );
        tree.insert_node(
            None,
            SessionNode::Session {
                id: jump2_id,
                name: "bastion-inner".into(),
                overrides: SessionOverride {
                    protocol: Some(ProtocolKind::Ssh2),
                    host: Some("10.0.1.5".into()),
                    jump_hosts: Some(vec![JumpHostEntry::Session {
                        session_id: jump1_id,
                    }]),
                    ..Default::default()
                },
            },
        );
        tree.insert_node(
            None,
            SessionNode::Session {
                id: target_id,
                name: "prod-db".into(),
                overrides: SessionOverride {
                    protocol: Some(ProtocolKind::Ssh2),
                    host: Some("10.0.2.20".into()),
                    jump_hosts: Some(vec![JumpHostEntry::Session {
                        session_id: jump2_id,
                    }]),
                    ..Default::default()
                },
            },
        );
        tree.insert_node(
            None,
            SessionNode::Session {
                id: mixed_id,
                name: "mixed-target".into(),
                overrides: SessionOverride {
                    protocol: Some(ProtocolKind::Ssh2),
                    host: Some("10.0.9.9".into()),
                    jump_hosts: Some(vec![
                        JumpHostEntry::Session {
                            session_id: jump1_id,
                        },
                        JumpHostEntry::Spec {
                            spec: "relay@10.0.5.5:2200".into(),
                        },
                    ]),
                    ..Default::default()
                },
            },
        );
        tree.insert_node(
            None,
            SessionNode::Session {
                id: legacy_id,
                name: "legacy-target".into(),
                overrides: SessionOverride {
                    protocol: Some(ProtocolKind::Ssh2),
                    host: Some("10.0.8.8".into()),
                    proxy_jump: Some("alice@198.51.100.1:22, bob@10.0.0.2".into()),
                    ..Default::default()
                },
            },
        );

        // 1. Single hop inherits host, port, user, key
        let (_, j2_cfg) = tree.resolve_session(jump2_id).unwrap();
        let single = tree.resolve_jump_chain(Some(jump2_id), &j2_cfg).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(
            single[0],
            ResolvedJumpStep::SessionHop {
                session_id: jump1_id,
                label: "bastion-outer".into(),
                host: "203.0.113.10".into(),
                port: 2222,
                username: Some("ops".into()),
                identity_file: Some("~/.ssh/id_bastion".into()),
            }
        );

        // 2. Chained hops: target -> jump2 -> jump1 resolves in connection order [jump1, jump2]
        let (_, target_cfg) = tree.resolve_session(target_id).unwrap();
        let chained = tree
            .resolve_jump_chain(Some(target_id), &target_cfg)
            .unwrap();
        assert_eq!(chained.len(), 2);
        match (&chained[0], &chained[1]) {
            (
                ResolvedJumpStep::SessionHop { host: h1, .. },
                ResolvedJumpStep::SessionHop {
                    host: h2,
                    username: u2,
                    ..
                },
            ) => {
                assert_eq!(h1, "203.0.113.10");
                assert_eq!(h2, "10.0.1.5");
                assert_eq!(u2.as_deref(), Some("defaultuser"));
            }
            other => panic!("unexpected chain: {other:?}"),
        }

        // 3. Mixed session-ref + raw spec
        let (_, mixed_cfg) = tree.resolve_session(mixed_id).unwrap();
        let mixed = tree.resolve_jump_chain(Some(mixed_id), &mixed_cfg).unwrap();
        assert_eq!(mixed.len(), 2);
        assert!(matches!(mixed[0], ResolvedJumpStep::SessionHop { .. }));
        assert_eq!(
            mixed[1],
            ResolvedJumpStep::RawSpec("relay@10.0.5.5:2200".into())
        );

        // 4. Legacy proxy_jump string backwards compatibility
        let (_, legacy_cfg) = tree.resolve_session(legacy_id).unwrap();
        let legacy = tree
            .resolve_jump_chain(Some(legacy_id), &legacy_cfg)
            .unwrap();
        assert_eq!(
            legacy,
            vec![
                ResolvedJumpStep::RawSpec("alice@198.51.100.1:22".into()),
                ResolvedJumpStep::RawSpec("bob@10.0.0.2".into()),
            ]
        );

        // 5. TOML round-trip
        let toml_str = tree.to_toml_string().unwrap();
        let reloaded = SessionTree::from_toml_str(&toml_str).unwrap();
        let (_, reloaded_target) = reloaded.resolve_session(target_id).unwrap();
        assert_eq!(
            reloaded
                .resolve_jump_chain(Some(target_id), &reloaded_target)
                .unwrap(),
            chained
        );

        // 6. Cycle detection: self-ref and indirect A -> B -> A
        assert!(tree.would_create_jump_cycle(Some(jump1_id), jump1_id));
        assert!(tree.would_create_jump_cycle(Some(jump1_id), target_id));
        assert!(!tree.would_create_jump_cycle(Some(target_id), jump1_id));

        if let Some(SessionNode::Session { overrides, .. }) = tree.find_node_mut(jump1_id) {
            overrides.jump_hosts = Some(vec![JumpHostEntry::Session {
                session_id: target_id,
            }]);
        }
        let (_, cyc_cfg) = tree.resolve_session(target_id).unwrap();
        assert!(matches!(
            tree.resolve_jump_chain(Some(target_id), &cyc_cfg),
            Err(JumpHostError::Cycle { .. })
        ));

        // 7. Missing/deleted session reference error
        let missing_id = Uuid::new_v4();
        let mut missing_cfg = SessionConfig::default();
        missing_cfg.jump_hosts.push(JumpHostEntry::Session {
            session_id: missing_id,
        });
        assert_eq!(
            tree.resolve_jump_chain(None, &missing_cfg),
            Err(JumpHostError::MissingSession {
                session_id: missing_id
            })
        );
    }

    #[test]
    fn mouse_clipboard_preferences_defaults_and_round_trip() {
        let d = AppPreferences::default();
        assert_eq!(d.middle_click_paste, MiddleClickPaste::Primary);
        assert!(d.copy_selection_to_clipboard);
        assert_eq!(d.clipboard_max_mib, 64);
        assert_eq!(d.paste_control_chars, PasteControlChars::Warn);
        assert_eq!(clipboard_limit_bytes(0), 1024 * 1024);
        assert_eq!(clipboard_limit_bytes(u32::MAX), 1024 * 1024 * 1024);
        // Legacy configs without these keys get the defaults.
        let legacy =
            SessionTree::from_toml_str("[preferences]\nmiddle_click_close_tab = true\n").unwrap();
        assert_eq!(
            legacy.preferences.middle_click_paste,
            MiddleClickPaste::Primary
        );
        assert!(legacy.preferences.copy_selection_to_clipboard);
        assert_eq!(
            legacy.preferences.paste_control_chars,
            PasteControlChars::Warn
        );
        for (name, mode) in [
            ("exact", PasteControlChars::Exact),
            ("warn", PasteControlChars::Warn),
            ("strip", PasteControlChars::Strip),
        ] {
            let t = SessionTree::from_toml_str(&format!(
                "[preferences]\npaste_control_chars = \"{name}\"\n"
            ))
            .unwrap();
            assert_eq!(t.preferences.paste_control_chars, mode);
        }
        assert_eq!(
            legacy.preferences.clipboard_max_mib,
            DEFAULT_CLIPBOARD_MAX_MIB
        );
        let empty = SessionTree::from_toml_str("").unwrap();
        assert_eq!(
            empty.preferences.middle_click_paste,
            MiddleClickPaste::Primary
        );
        for value in MiddleClickPaste::ALL {
            let mut tree = SessionTree::sample();
            tree.preferences.middle_click_paste = value;
            tree.preferences.copy_selection_to_clipboard = false;
            tree.preferences.clipboard_max_mib = 128;
            tree.preferences.paste_control_chars = PasteControlChars::Strip;
            let text = tree.to_toml_string().unwrap();
            let back = SessionTree::from_toml_str(&text).unwrap();
            assert_eq!(back.preferences.middle_click_paste, value);
            assert!(!back.preferences.copy_selection_to_clipboard);
            assert_eq!(back.preferences.clipboard_max_mib, 128);
            assert_eq!(
                back.preferences.paste_control_chars,
                PasteControlChars::Strip
            );
        }
        let clip =
            SessionTree::from_toml_str("[preferences]\nmiddle_click_paste = \"clipboard\"\n")
                .unwrap();
        assert_eq!(
            clip.preferences.middle_click_paste,
            MiddleClickPaste::Clipboard
        );
        let off = SessionTree::from_toml_str("[preferences]\nmiddle_click_paste = \"disabled\"\n")
            .unwrap();
        assert_eq!(
            off.preferences.middle_click_paste,
            MiddleClickPaste::Disabled
        );
    }

    #[test]
    fn middle_click_close_tab_defaults_to_false() {
        assert!(!AppPreferences::default().middle_click_close_tab);
        assert!(!SessionTree::default().preferences.middle_click_close_tab);
        assert!(!SessionTree::sample().preferences.middle_click_close_tab);
    }

    #[test]
    fn legacy_config_without_preferences_loads_middle_click_close_disabled() {
        // Config written before the preference existed: no [preferences] table at all.
        let legacy = r#"
[default_session]
protocol = "ssh2"
host = "example.com"
port = 22
username = "admin"
"#;
        let tree = SessionTree::from_toml_str(legacy).unwrap();
        assert!(!tree.preferences.middle_click_close_tab);
        assert_eq!(tree.default_session.host, "example.com");

        // Empty [preferences] table also falls back to the default.
        let empty_prefs = SessionTree::from_toml_str("[preferences]\n").unwrap();
        assert!(!empty_prefs.preferences.middle_click_close_tab);

        // Completely empty file.
        let empty = SessionTree::from_toml_str("").unwrap();
        assert!(!empty.preferences.middle_click_close_tab);
    }

    #[test]
    fn middle_click_close_tab_round_trips_through_toml() {
        for value in [true, false] {
            let mut tree = SessionTree::sample();
            tree.preferences.middle_click_close_tab = value;
            let text = tree.to_toml_string().unwrap();
            assert!(text.contains("[preferences]"), "{text}");
            assert!(
                text.contains(&format!("middle_click_close_tab = {value}")),
                "{text}"
            );
            let loaded = SessionTree::from_toml_str(&text).unwrap();
            assert_eq!(loaded.preferences.middle_click_close_tab, value);
            assert_eq!(loaded, tree);
        }
    }

    #[test]
    fn middle_click_close_tab_survives_atomic_file_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let mut tree = SessionTree::sample();
        tree.preferences.middle_click_close_tab = true;
        tree.save_to_toml_atomic(&path).unwrap();
        let loaded = SessionTree::load_from_toml(&path).unwrap();
        assert!(loaded.preferences.middle_click_close_tab);
    }
}

#[cfg(test)]
mod confirm_app_close_tests {
    use super::*;

    #[test]
    fn confirm_app_close_defaults_to_true() {
        assert!(AppPreferences::default().confirm_app_close);
        assert!(SessionTree::default().preferences.confirm_app_close);
        assert!(SessionTree::sample().preferences.confirm_app_close);
    }

    #[test]
    fn legacy_config_without_confirm_app_close_keeps_confirmation_enabled() {
        // No [preferences] table at all.
        let legacy =
            SessionTree::from_toml_str("[default_session]\nhost = \"example.com\"\n").unwrap();
        assert!(legacy.preferences.confirm_app_close);

        // [preferences] written by an older version that only knew middle_click_close_tab.
        let older =
            SessionTree::from_toml_str("[preferences]\nmiddle_click_close_tab = true\n").unwrap();
        assert!(older.preferences.confirm_app_close);
        assert!(older.preferences.middle_click_close_tab);

        assert!(
            SessionTree::from_toml_str("")
                .unwrap()
                .preferences
                .confirm_app_close
        );
    }

    #[test]
    fn confirm_app_close_round_trips_through_toml_independently() {
        for value in [true, false] {
            let mut tree = SessionTree::sample();
            tree.preferences.confirm_app_close = value;
            tree.preferences.middle_click_close_tab = true;
            let text = tree.to_toml_string().unwrap();
            assert!(
                text.contains(&format!("confirm_app_close = {value}")),
                "{text}"
            );
            let loaded = SessionTree::from_toml_str(&text).unwrap();
            assert_eq!(loaded.preferences.confirm_app_close, value);
            assert!(loaded.preferences.middle_click_close_tab);
            assert_eq!(loaded, tree);
        }
    }

    #[test]
    fn confirm_app_close_survives_atomic_file_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let mut tree = SessionTree::sample();
        tree.preferences.confirm_app_close = false;
        tree.save_to_toml_atomic(&path).unwrap();
        let loaded = SessionTree::load_from_toml(&path).unwrap();
        assert!(!loaded.preferences.confirm_app_close);
    }
}

#[cfg(test)]
mod terminal_color_tests {
    use super::*;

    #[test]
    fn terminal_colors_inherit_default_folder_session_and_persist() {
        let mut tree = SessionTree::default();
        tree.default_session.foreground_color = Some("#D8DEE9".into());
        tree.default_session.background_color = Some("navy".into());
        // Normalize the root defaults the same way overrides are normalized.
        tree.default_session = SessionOverride {
            foreground_color: tree.default_session.foreground_color.clone(),
            background_color: tree.default_session.background_color.clone(),
            ..Default::default()
        }
        .apply_onto(tree.default_session.clone());
        assert_eq!(
            tree.default_session.foreground_color.as_deref(),
            Some("#d8dee9")
        );
        assert_eq!(
            tree.default_session.background_color.as_deref(),
            Some("#000080")
        );

        let folder_id = Uuid::new_v4();
        let s_inherit = Uuid::new_v4();
        let s_folder = Uuid::new_v4();
        let s_custom = Uuid::new_v4();
        let sub_id = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder_id,
                name: "Prod".into(),
                defaults: SessionOverride {
                    background_color: Some("#0F8".into()),
                    ..Default::default()
                },
                children: vec![
                    SessionNode::Session {
                        id: s_folder,
                        name: "web-1".into(),
                        overrides: SessionOverride::default(),
                    },
                    SessionNode::Folder {
                        id: sub_id,
                        name: "EU".into(),
                        defaults: SessionOverride::default(),
                        children: vec![SessionNode::Session {
                            id: s_inherit,
                            name: "eu-1".into(),
                            overrides: SessionOverride::default(),
                        }],
                    },
                    SessionNode::Session {
                        id: s_custom,
                        name: "db-1".into(),
                        overrides: SessionOverride {
                            foreground_color: Some("Black".into()),
                            background_color: Some("white".into()),
                            ..Default::default()
                        },
                    },
                ],
            },
        );
        let plain = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Session {
                id: plain,
                name: "root-session".into(),
                overrides: SessionOverride::default(),
            },
        );

        let (_, root) = tree.resolve_session(plain).unwrap();
        assert_eq!(root.foreground_rgb(), Some([0xd8, 0xde, 0xe9]));
        assert_eq!(root.background_rgb(), Some([0x00, 0x00, 0x80]));

        for id in [s_folder, s_inherit] {
            let (_, cfg) = tree.resolve_session(id).unwrap();
            assert_eq!(cfg.foreground_rgb(), Some([0xd8, 0xde, 0xe9]));
            assert_eq!(cfg.background_color.as_deref(), Some("#00ff88"));
            assert_eq!(cfg.background_rgb(), Some([0x00, 0xff, 0x88]));
        }

        let (_, custom) = tree.resolve_session(s_custom).unwrap();
        assert_eq!(custom.foreground_rgb(), Some([0, 0, 0]));
        assert_eq!(custom.background_rgb(), Some([255, 255, 255]));

        let toml_str = tree.to_toml_string().unwrap();
        let loaded = SessionTree::from_toml_str(&toml_str).unwrap();
        let (_, reloaded) = loaded.resolve_session(s_custom).unwrap();
        assert_eq!(reloaded, custom);
        let (_, reloaded_folder) = loaded.resolve_session(s_inherit).unwrap();
        assert_eq!(reloaded_folder.background_rgb(), Some([0x00, 0xff, 0x88]));
    }

    #[test]
    fn empty_override_clears_inherited_color_and_invalid_falls_back() {
        let base = SessionConfig {
            foreground_color: Some("#112233".into()),
            background_color: Some("#445566".into()),
            ..Default::default()
        };
        let cleared = SessionOverride {
            foreground_color: Some("  ".into()),
            ..Default::default()
        }
        .apply_onto(base.clone());
        assert_eq!(cleared.foreground_color, None);
        assert_eq!(cleared.background_color.as_deref(), Some("#445566"));

        let invalid = SessionConfig {
            foreground_color: Some("not-a-color".into()),
            background_color: Some("#12".into()),
            ..Default::default()
        };
        assert_eq!(invalid.foreground_rgb(), None);
        assert_eq!(
            invalid.resolved_foreground_rgb([0xdc, 0xde, 0xe4]),
            [0xdc, 0xde, 0xe4]
        );
        assert_eq!(
            invalid.resolved_background_rgb([0x15, 0x15, 0x17]),
            [0x15, 0x15, 0x17]
        );
        assert_eq!(base.resolved_foreground_rgb([1, 2, 3]), [0x11, 0x22, 0x33]);
        assert_eq!(
            SessionConfig::default().resolved_background_rgb([9, 9, 9]),
            [9, 9, 9]
        );
    }

    #[test]
    fn legacy_config_without_terminal_colors_loads_unset() {
        let legacy = r#"
[default_session]
username = "rgoley"
font_size = 14.0

[[roots]]
kind = "session"
id = "6f1c2d3e-4a5b-4c6d-8e7f-901234567890"
name = "old"

[roots.overrides]
host = "10.0.0.9"
"#;
        let tree = SessionTree::from_toml_str(legacy).unwrap();
        assert_eq!(tree.default_session.foreground_color, None);
        assert_eq!(tree.default_session.background_color, None);
        let id = Uuid::parse_str("6f1c2d3e-4a5b-4c6d-8e7f-901234567890").unwrap();
        let (_, cfg) = tree.resolve_session(id).unwrap();
        assert_eq!(cfg.foreground_rgb(), None);
        assert_eq!(cfg.background_rgb(), None);
    }
}

#[cfg(test)]
mod highlight_set_tests {
    use super::*;

    fn rule(pattern: &str) -> HighlightRule {
        HighlightRule {
            pattern: pattern.into(),
            ..Default::default()
        }
    }

    #[test]
    fn highlight_sets_persist_and_legacy_configs_load() {
        let mut tree = SessionTree::default();
        tree.highlight_sets.push(HighlightSet {
            name: "Ops".into(),
            rules: vec![
                rule("ERROR"),
                HighlightRule {
                    pattern: r"\d+%".into(),
                    is_regex: true,
                    case_sensitive: true,
                    bold: true,
                    foreground: "#ffffff".into(),
                    background: "navy".into(),
                    enabled: false,
                },
            ],
        });
        tree.default_session.highlight_set = Some("Ops".into());
        let text = tree.to_toml_string().unwrap();
        let back = SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back, tree);
        assert!(!back.highlight_sets[0].rules[1].enabled);

        // Legacy sessions.toml without highlight fields.
        let legacy = SessionTree::from_toml_str("[default_session]\nport = 2222\n").unwrap();
        assert!(legacy.highlight_sets.is_empty());
        assert_eq!(legacy.default_session.highlight_set, None);
        assert_eq!(legacy.default_session.port, 2222);

        // Partial rule tables get defaults (enabled = true).
        let partial = SessionTree::from_toml_str(
            "[[highlight_sets]]\nname = \"P\"\n[[highlight_sets.rules]]\npattern = \"x\"\n",
        )
        .unwrap();
        assert!(partial.highlight_sets[0].rules[0].enabled);
        assert_eq!(partial.highlight_sets[0].rules[0].foreground, "#ffff00");
    }

    #[test]
    fn highlight_set_inherits_default_folder_session() {
        let mut tree = SessionTree::default();
        tree.default_session.highlight_set = Some("Base".into());
        let folder = Uuid::new_v4();
        let s_inherit = Uuid::new_v4();
        let s_folder = Uuid::new_v4();
        let s_none = Uuid::new_v4();
        let s_own = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Session {
                id: s_inherit,
                name: "root-session".into(),
                overrides: SessionOverride::default(),
            },
        );
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder,
                name: "Prod".into(),
                defaults: SessionOverride {
                    highlight_set: Some("Folder".into()),
                    ..Default::default()
                },
                children: vec![
                    SessionNode::Session {
                        id: s_folder,
                        name: "a".into(),
                        overrides: SessionOverride::default(),
                    },
                    SessionNode::Session {
                        id: s_none,
                        name: "b".into(),
                        overrides: SessionOverride {
                            highlight_set: Some(String::new()),
                            ..Default::default()
                        },
                    },
                    SessionNode::Session {
                        id: s_own,
                        name: "c".into(),
                        overrides: SessionOverride {
                            highlight_set: Some("Own".into()),
                            ..Default::default()
                        },
                    },
                ],
            },
        );
        let get = |id| tree.resolve_session(id).unwrap().1.highlight_set;
        assert_eq!(get(s_inherit).as_deref(), Some("Base"));
        assert_eq!(get(s_folder).as_deref(), Some("Folder"));
        assert_eq!(get(s_none), None);
        assert_eq!(get(s_own).as_deref(), Some("Own"));
    }

    #[test]
    fn rename_and_delete_sets_update_references() {
        let mut tree = SessionTree::default();
        for n in ["A", "B"] {
            tree.highlight_sets.push(HighlightSet {
                name: n.into(),
                rules: vec![rule("x")],
            });
        }
        let folder = Uuid::new_v4();
        let sid = Uuid::new_v4();
        tree.default_session.highlight_set = Some("A".into());
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder,
                name: "F".into(),
                defaults: SessionOverride {
                    highlight_set: Some("A".into()),
                    ..Default::default()
                },
                children: vec![SessionNode::Session {
                    id: sid,
                    name: "s".into(),
                    overrides: SessionOverride {
                        highlight_set: Some("A".into()),
                        ..Default::default()
                    },
                }],
            },
        );
        assert!(!rename_highlight_set(&mut tree, "A", "B"), "duplicate name");
        assert!(rename_highlight_set(&mut tree, "A", "Alpha"));
        assert_eq!(
            tree.resolve_session(sid)
                .unwrap()
                .1
                .highlight_set
                .as_deref(),
            Some("Alpha")
        );
        assert_eq!(tree.default_session.highlight_set.as_deref(), Some("Alpha"));
        assert!(delete_highlight_set(&mut tree, "Alpha"));
        assert_eq!(tree.resolve_session(sid).unwrap().1.highlight_set, None);
        assert_eq!(unique_highlight_set_name(&tree.highlight_sets, "B"), "B 2");
        assert_eq!(unique_highlight_set_name(&tree.highlight_sets, "C"), "C");
    }
}

#[cfg(test)]
mod logon_action_tests {
    use super::*;

    #[test]
    fn logon_actions_persist_inherit_and_load_legacy() {
        let mut tree = SessionTree::default();
        tree.default_session.logon_actions = vec![LogonAction {
            expect: "login:".into(),
            send: r"admin\r".into(),
            ..Default::default()
        }];
        let folder = Uuid::new_v4();
        let s_inherit = Uuid::new_v4();
        let s_folder = Uuid::new_v4();
        let s_own = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Session {
                id: s_inherit,
                name: "inherit".into(),
                overrides: SessionOverride::default(),
            },
        );
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: folder,
                name: "F".into(),
                defaults: SessionOverride {
                    logon_actions: Some(vec![LogonAction {
                        expect: "Password:".into(),
                        send: r"pw\r".into(),
                        hide_echo: true,
                        timeout_ms: 2500,
                        ..Default::default()
                    }]),
                    ..Default::default()
                },
                children: vec![
                    SessionNode::Session {
                        id: s_folder,
                        name: "folder".into(),
                        overrides: SessionOverride::default(),
                    },
                    SessionNode::Session {
                        id: s_own,
                        name: "own".into(),
                        overrides: SessionOverride {
                            logon_actions: Some(Vec::new()),
                            ..Default::default()
                        },
                    },
                ],
            },
        );
        let text = tree.to_toml_string().unwrap();
        let back = SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back, tree);
        assert_eq!(
            back.resolve_session(s_inherit)
                .unwrap()
                .1
                .logon_actions
                .len(),
            1
        );
        let f = back.resolve_session(s_folder).unwrap().1.logon_actions;
        assert_eq!(f[0].expect, "Password:");
        assert!(f[0].hide_echo);
        assert_eq!(f[0].timeout_ms, 2500);
        assert!(
            back.resolve_session(s_own)
                .unwrap()
                .1
                .logon_actions
                .is_empty()
        );

        let legacy = SessionTree::from_toml_str("[default_session]\nport = 22\n").unwrap();
        assert!(legacy.default_session.logon_actions.is_empty());
        let partial =
            SessionTree::from_toml_str("[[default_session.logon_actions]]\nexpect = \"x\"\n")
                .unwrap();
        let a = &partial.default_session.logon_actions[0];
        assert!(a.enabled);
        assert_eq!(a.timeout_ms, DEFAULT_LOGON_TIMEOUT_MS);
    }
}

#[cfg(test)]
mod f04_forward_tests {
    use super::*;

    #[test]
    fn older_sessions_toml_without_allow_non_loopback_loads_as_false() {
        let old = r#"
kind = "dynamic"
bind_host = "0.0.0.0"
bind_port = 1080
"#;
        let f: PortForward = toml::from_str(old).unwrap();
        assert!(!f.allow_non_loopback);
        assert!(f.enabled);
        assert!(f.needs_non_loopback_opt_in());

        let opted: PortForward =
            toml::from_str(&format!("{old}allow_non_loopback = true\n")).unwrap();
        assert!(opted.allow_non_loopback);
        assert!(!opted.needs_non_loopback_opt_in());
        let text = toml::to_string(&opted).unwrap();
        assert_eq!(toml::from_str::<PortForward>(&text).unwrap(), opted);
    }

    #[test]
    fn bind_host_lists_split_and_expand_per_address() {
        assert_eq!(split_bind_hosts(""), vec!["127.0.0.1"]);
        assert_eq!(
            split_bind_hosts("127.0.0.1, ::1,[::1] , 127.0.0.1"),
            vec!["127.0.0.1", "::1"]
        );
        let rule = PortForward {
            kind: ForwardKind::Local,
            bind_host: "127.0.0.1, ::1".into(),
            bind_port: 8080,
            target_host: "intranet".into(),
            target_port: 80,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        };
        let expanded = rule.expand_bind_hosts();
        assert_eq!(expanded.len(), 2);
        assert_eq!(expanded[0].bind_host, "127.0.0.1");
        assert_eq!(expanded[1].bind_host, "::1");
        assert!(
            expanded
                .iter()
                .all(|f| f.bind_port == 8080 && f.target_port == 80)
        );
        let single = PortForward {
            bind_host: "127.0.0.1".into(),
            ..rule.clone()
        };
        assert_eq!(single.expand_bind_hosts(), vec![single.clone()]);
        // -R binds on the server; the local opt-in does not gate it.
        let remote = PortForward {
            kind: ForwardKind::Remote,
            bind_host: "0.0.0.0".into(),
            ..rule
        };
        assert!(!remote.needs_non_loopback_opt_in());
    }
}

#[cfg(test)]
mod socks_auth_config_tests {
    use super::*;

    #[test]
    fn older_sessions_toml_without_socks_auth_fields_loads_cleanly() {
        let old = r#"
kind = "dynamic"
bind_host = "127.0.0.1"
bind_port = 1080
allow_non_loopback = false
"#;
        let f: PortForward = toml::from_str(old).unwrap();
        assert_eq!(f.socks_username, None);
        assert_eq!(f.socks_password_secret_ref, None);
        assert_eq!(f.socks_password, None);
        assert!(!f.socks_auth_configured());
        // Unauthenticated rules serialize without the new fields (older readers unaffected).
        let text = toml::to_string(&f).unwrap();
        assert!(!text.contains("socks_"), "{text}");
    }

    #[test]
    fn transient_socks_password_is_never_serialized_and_debug_is_redacted() {
        let f = PortForward {
            socks_username: Some("alice".into()),
            socks_password_secret_ref: Some("s/socks_forward/f".into()),
            socks_password: Some(zeroize::Zeroizing::new("hunter2-socks".into())),
            ..Default::default()
        };
        assert!(f.socks_auth_configured());
        let text = toml::to_string(&f).unwrap();
        assert!(!text.contains("hunter2-socks"), "{text}");
        assert!(text.contains("socks_username"));
        assert!(text.contains("socks_password_secret_ref"));
        let back: PortForward = toml::from_str(&text).unwrap();
        assert_eq!(back.socks_password, None);
        assert_eq!(back.socks_username.as_deref(), Some("alice"));
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("hunter2-socks"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"));
    }
}

#[cfg(test)]
mod ssh_security_option_tests {
    use super::*;

    #[test]
    fn legacy_and_reuse_flags_default_off_inherit_and_round_trip() {
        assert!(!SessionConfig::default().allow_legacy_ssh_algorithms);
        assert!(!SessionConfig::default().reuse_auth_on_jump_hosts);

        let folder_id = Uuid::new_v4();
        let inherited_id = Uuid::new_v4();
        let override_id = Uuid::new_v4();
        let tree = SessionTree {
            default_session: SessionConfig::default(),
            roots: vec![SessionNode::Folder {
                id: folder_id,
                name: "Legacy".into(),
                defaults: SessionOverride {
                    allow_legacy_ssh_algorithms: Some(true),
                    reuse_auth_on_jump_hosts: Some(true),
                    ..Default::default()
                },
                children: vec![
                    SessionNode::Session {
                        id: inherited_id,
                        name: "switch".into(),
                        overrides: SessionOverride::default(),
                    },
                    SessionNode::Session {
                        id: override_id,
                        name: "modern".into(),
                        overrides: SessionOverride {
                            allow_legacy_ssh_algorithms: Some(false),
                            reuse_auth_on_jump_hosts: Some(false),
                            ..Default::default()
                        },
                    },
                ],
            }],
            ..Default::default()
        };
        let (_, a) = tree.resolve_session(inherited_id).unwrap();
        assert!(a.allow_legacy_ssh_algorithms);
        assert!(a.reuse_auth_on_jump_hosts);
        let (_, b) = tree.resolve_session(override_id).unwrap();
        assert!(!b.allow_legacy_ssh_algorithms);
        assert!(!b.reuse_auth_on_jump_hosts);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        tree.save_to_toml(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("allow_legacy_ssh_algorithms = true"),
            "{text}"
        );
        assert!(text.contains("reuse_auth_on_jump_hosts = true"), "{text}");
        let loaded = SessionTree::load_from_toml(&path).unwrap();
        assert_eq!(loaded, tree);
        let (_, a) = loaded.resolve_session(inherited_id).unwrap();
        assert!(a.allow_legacy_ssh_algorithms && a.reuse_auth_on_jump_hosts);
    }

    #[test]
    fn log_token_rejects_dot_components() {
        assert_eq!(sanitize_path_token("."), "session");
        assert_eq!(sanitize_path_token(".."), "session");
        assert_eq!(sanitize_path_token("..."), "session");
        assert_eq!(sanitize_path_token("  ..  "), "session");
        assert_eq!(sanitize_path_token(""), "session");
        // "../foo": the separator is neutralized, so it stays a single literal component.
        let t = sanitize_path_token("../foo");
        assert_eq!(t, ".._foo");
        assert!(!t.contains('/') && !t.contains('\\'));
        assert_eq!(sanitize_path_token("..\\foo"), ".._foo");
        assert_eq!(sanitize_path_token("Prod/Core"), "Prod_Core");
        assert_eq!(sanitize_path_token(".hidden"), ".hidden");
        assert_eq!(sanitize_path_token("web..01"), "web..01");

        let now = jiff::ZonedDateTime::now();
        let p = expand_log_template_at("/logs/%S.log", "h", "..", &now);
        assert_eq!(p, std::path::PathBuf::from("/logs/session.log"));
        let p = expand_log_template_at("/logs/%H-%S.log", ".", "../x", &now);
        assert_eq!(p, std::path::PathBuf::from("/logs/session-.._x.log"));
    }

    #[test]
    fn osc52_policy_defaults_round_trip_and_gating() {
        assert_eq!(
            AppPreferences::default().osc52_clipboard_policy,
            Osc52ClipboardPolicy::Disabled
        );
        assert_eq!(
            osc52_decision(Osc52ClipboardPolicy::Disabled),
            Osc52Decision::Ignore
        );
        assert_eq!(
            osc52_decision(Osc52ClipboardPolicy::Prompt),
            Osc52Decision::Ask
        );
        assert_eq!(
            osc52_decision(Osc52ClipboardPolicy::Allow),
            Osc52Decision::Write
        );
        // Legacy preferences without the field load as Disabled.
        let legacy: SessionTree =
            toml::from_str("[preferences]\nconfirm_app_close = true\n").unwrap();
        assert_eq!(
            legacy.preferences.osc52_clipboard_policy,
            Osc52ClipboardPolicy::Disabled
        );
        for (policy, name) in [
            (Osc52ClipboardPolicy::Disabled, "disabled"),
            (Osc52ClipboardPolicy::Prompt, "prompt"),
            (Osc52ClipboardPolicy::Allow, "allow"),
        ] {
            let mut tree = SessionTree::default();
            tree.preferences.osc52_clipboard_policy = policy;
            let text = toml::to_string(&tree).unwrap();
            assert!(
                text.contains(&format!("osc52_clipboard_policy = \"{name}\"")),
                "{text}"
            );
            let back: SessionTree = toml::from_str(&text).unwrap();
            assert_eq!(back.preferences.osc52_clipboard_policy, policy);
        }
    }

    #[test]
    fn cast_recording_settings_default_inherit_and_round_trip() {
        let d = SessionLogConfig::default();
        assert!(!d.record_cast);
        assert!(d.cast_file_template.is_none());
        // Legacy configs without the new keys keep recording off.
        let legacy: SessionLogConfig = toml::from_str("auto_start = true\n").unwrap();
        assert!(!legacy.record_cast);
        assert!(legacy.cast_file_template.is_none());

        let folder = SessionLogOverride {
            record_cast: Some(true),
            cast_file_template: Some("~/casts/%S-%h%m%s.cast".into()),
            ..Default::default()
        };
        assert!(!folder.is_empty());
        let merged = folder.apply_onto(d);
        assert!(merged.record_cast);
        assert_eq!(
            merged.cast_file_template.as_deref(),
            Some("~/casts/%S-%h%m%s.cast")
        );
        let session = SessionLogOverride {
            record_cast: Some(false),
            ..Default::default()
        };
        let merged = session.apply_onto(merged);
        assert!(!merged.record_cast);
        assert_eq!(
            merged.cast_file_template.as_deref(),
            Some("~/casts/%S-%h%m%s.cast"),
            "None inherits the folder template"
        );

        let mut tree = SessionTree::sample();
        tree.default_session.logging.record_cast = true;
        tree.default_session.logging.cast_file_template = Some("%Y%M%D-%h%m%s-%S.cast".into());
        let text = toml::to_string(&tree).unwrap();
        assert!(text.contains("record_cast = true"), "{text}");
        let back: SessionTree = toml::from_str(&text).unwrap();
        assert!(back.default_session.logging.record_cast);
        assert_eq!(
            back.default_session.logging.cast_file_template.as_deref(),
            Some("%Y%M%D-%h%m%s-%S.cast")
        );
    }

    #[test]
    fn strip_ansi_from_logs_defaults_inherits_and_round_trips() {
        assert!(SessionLogConfig::default().strip_ansi_from_logs);
        // Legacy logging tables without the field default to stripping.
        let legacy: SessionTree =
            toml::from_str("[default_session.logging]\ntimestamp_lines = true\n").unwrap();
        assert!(legacy.default_session.logging.strip_ansi_from_logs);

        let base = SessionLogConfig::default();
        let off = SessionLogOverride {
            strip_ansi_from_logs: Some(false),
            ..Default::default()
        };
        assert!(!off.is_empty());
        let merged = off.apply_onto(base.clone());
        assert!(!merged.strip_ansi_from_logs);
        // A later layer can re-enable it; None inherits.
        let on = SessionLogOverride {
            strip_ansi_from_logs: Some(true),
            ..Default::default()
        };
        assert!(on.apply_onto(merged.clone()).strip_ansi_from_logs);
        assert!(
            !SessionLogOverride::default()
                .apply_onto(merged)
                .strip_ansi_from_logs
        );

        let mut tree = SessionTree::default();
        tree.default_session.logging.strip_ansi_from_logs = false;
        let text = toml::to_string(&tree).unwrap();
        assert!(text.contains("strip_ansi_from_logs = false"), "{text}");
        let back: SessionTree = toml::from_str(&text).unwrap();
        assert!(!back.default_session.logging.strip_ansi_from_logs);
    }
}

#[cfg(test)]
mod vault_auto_lock_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn vault_auto_lock_minutes_round_trips_and_defaults_to_disabled() {
        assert_eq!(AppPreferences::default().vault_auto_lock_minutes, 0);
        let legacy =
            SessionTree::from_toml_str("[preferences]\nmiddle_click_close_tab = true\n").unwrap();
        assert_eq!(legacy.preferences.vault_auto_lock_minutes, 0);
        let mut tree = SessionTree::default();
        tree.preferences.vault_auto_lock_minutes = 15;
        let text = tree.to_toml_string().unwrap();
        assert!(text.contains("vault_auto_lock_minutes = 15"), "{text}");
        let back = SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back.preferences.vault_auto_lock_minutes, 15);
    }

    #[test]
    fn vault_auto_lock_idle_expiry() {
        assert!(!vault_auto_lock_due(0, Duration::from_secs(10 * 24 * 3600)));
        assert!(!vault_auto_lock_due(5, Duration::from_secs(299)));
        assert!(vault_auto_lock_due(5, Duration::from_secs(300)));
        assert!(vault_auto_lock_due(5, Duration::from_secs(301)));
        assert_eq!(vault_auto_lock_remaining(0, Duration::ZERO), None);
        assert_eq!(
            vault_auto_lock_remaining(1, Duration::from_secs(20)),
            Some(Duration::from_secs(40))
        );
        assert_eq!(
            vault_auto_lock_remaining(1, Duration::from_secs(90)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn alpha13_session_fields_default_inherit_and_round_trip() {
        let d = SessionConfig::default();
        assert_eq!(d.ssh_connect_timeout_secs, 15);
        assert!(!d.auto_reconnect);
        assert_eq!(d.auto_reconnect_max_attempts, 5);
        assert!(!d.forward_agent);
        assert!(d.certificate_file.is_none());

        // Older files without the new keys load the defaults.
        let legacy: SessionConfig = toml::from_str("host = \"h\"").unwrap();
        assert_eq!(legacy.ssh_connect_timeout_secs, 15);
        assert_eq!(legacy.auto_reconnect_max_attempts, 5);

        let folder = SessionOverride {
            ssh_connect_timeout_secs: Some(40),
            auto_reconnect: Some(true),
            auto_reconnect_max_attempts: Some(3),
            forward_agent: Some(true),
            certificate_file: Some("/keys/user-cert.pub".into()),
            ..Default::default()
        };
        let merged = folder.apply_onto(d.clone());
        assert_eq!(merged.ssh_connect_timeout_secs, 40);
        assert!(merged.auto_reconnect && merged.forward_agent);
        assert_eq!(merged.auto_reconnect_max_attempts, 3);
        assert_eq!(
            merged.certificate_file.as_deref(),
            Some("/keys/user-cert.pub")
        );

        let session = SessionOverride {
            auto_reconnect: Some(false),
            certificate_file: Some(String::new()),
            ..Default::default()
        };
        let merged = session.apply_onto(merged);
        assert!(!merged.auto_reconnect);
        assert!(merged.forward_agent, "None inherits");
        assert_eq!(merged.ssh_connect_timeout_secs, 40, "None inherits");
        assert!(merged.certificate_file.is_none(), "empty clears");

        let text = toml::to_string(&merged).unwrap();
        assert!(text.contains("ssh_connect_timeout_secs = 40"), "{text}");
        let back: SessionConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, merged);
    }
}

#[cfg(test)]
mod paste_pref_tests {
    use super::*;

    #[test]
    fn confirm_multiline_paste_defaults_on_and_round_trips() {
        assert!(AppPreferences::default().confirm_multiline_paste);
        let legacy: AppPreferences = toml::from_str("").unwrap();
        assert!(legacy.confirm_multiline_paste);
        let off: AppPreferences = toml::from_str("confirm_multiline_paste = false").unwrap();
        assert!(!off.confirm_multiline_paste);
        let text = toml::to_string(&off).unwrap();
        assert!(text.contains("confirm_multiline_paste = false"));
    }
}

#[cfg(test)]
mod bell_pref_tests {
    use super::*;

    #[test]
    fn bell_alerts_default_on_and_round_trip() {
        assert!(AppPreferences::default().bell_alerts);
        let legacy: AppPreferences = toml::from_str("").unwrap();
        assert!(legacy.bell_alerts);
        let off: AppPreferences = toml::from_str("bell_alerts = false").unwrap();
        assert!(!off.bell_alerts);
    }
}

#[cfg(test)]
mod anti_idle_config_tests {
    use super::*;

    #[test]
    fn anti_idle_defaults_inherits_and_round_trips() {
        let d = SessionConfig::default();
        assert!(!d.anti_idle);
        assert_eq!(d.anti_idle_interval_secs, 60);
        assert!(d.anti_idle_string.is_empty());
        let folder = SessionOverride {
            anti_idle: Some(true),
            anti_idle_interval_secs: Some(30),
            anti_idle_string: Some(r"\r".into()),
            ..Default::default()
        };
        let merged = folder.apply_onto(SessionConfig::default());
        assert!(merged.anti_idle);
        assert_eq!(merged.anti_idle_interval_secs, 30);
        assert_eq!(merged.anti_idle_string, r"\r");
        let session = SessionOverride {
            anti_idle: Some(false),
            ..Default::default()
        };
        let merged = session.apply_onto(merged);
        assert!(!merged.anti_idle);
        assert_eq!(merged.anti_idle_interval_secs, 30);
        let text = toml::to_string(&merged).unwrap();
        assert!(text.contains("anti_idle_interval_secs = 30"));
        let back: SessionConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.anti_idle_string, r"\r");
    }
}
