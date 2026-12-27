//! Session Manager CRUD dialogs: New Folder, New/Edit Session, Delete confirmation.

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_core::color::{format_html_color, parse_html_color};
use vaultcrt_core::config::{
    DEFAULT_FONT_SIZE, ForwardKind, JumpHostEntry, MAX_FONT_SIZE, MIN_FONT_SIZE, PortForward,
    ResolvedJumpStep, SessionConfig, SessionLogOverride, SessionNode, SessionOverride, SessionTree,
    color_setting_rgb,
};

use crate::fonts::{BUILTIN_FONT_LABEL, DiscoveredFont};
use vaultcrt_core::traits::{AuthMethod, Emulation, ProtocolKind};

use crate::quick_connect::{AUTH_CHOICES, auth_label};
use crate::shorthand_ui::{self as sui, SshCommandDraft};
use vaultcrt_core::shorthand::{self as sh, EnvironmentConfig, Preset, SshAlgorithms};

/// Transient input state of the shorthand controls in the session dialog.
#[derive(Clone, Debug, Default)]
pub struct ShorthandState {
    pub target: String,
    pub forward: String,
    pub jump: String,
    pub logon: String,
    pub env: String,
    /// Draft of the "Forward local variables" field; `None` shows the stored list.
    pub env_send: Option<String>,
    pub preset: Option<Preset>,
    pub custom_algs_open: bool,
    pub effective_tab: bool,
    /// Overrides not edited by the form that were reset from the effective-value tab.
    pub reset_keys: Vec<&'static str>,
    /// Extra overrides carried by a pasted ssh command (e.g. keepalive).
    pub extra: SessionOverride,
    /// The jump chain was explicitly set to none.
    pub clear_jumps: bool,
}

/// Protocols offered when creating/editing a saved session.
const SESSION_PROTOCOLS: [ProtocolKind; 5] = [
    ProtocolKind::Ssh2,
    ProtocolKind::Telnet,
    ProtocolKind::Raw,
    ProtocolKind::LocalShell,
    ProtocolKind::Mock,
];

#[derive(Clone, Debug)]
pub struct SessionForm {
    pub name: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth_method: Option<AuthMethod>,
    pub identity_file: String,
    pub proxy_jump: String,
    pub jump_hosts: Vec<JumpHostEntry>,
    pub raw_jump_input: String,
    pub browse_jumps_open: bool,
    pub browse_jumps_filter: String,
    pub credential_ref: String,
    pub emulation: Option<Emulation>,
    pub font_family: String,
    pub font_size: String,
    /// HTML default terminal foreground override (empty = inherit).
    pub foreground_color: String,
    /// HTML default terminal background override (empty = inherit).
    pub background_color: String,
    /// Port forwards (-L / -R / dynamic SOCKS5 -D) configured for this session.
    pub forwards: Vec<ForwardRow>,
    /// SecureCRT-style log path template (%Y,%M,%D,%h,%m,%s,%H,%S).
    pub log_file_template: String,
    pub log_auto_start: Option<bool>,
    pub log_append: Option<bool>,
    pub log_timestamp_lines: Option<bool>,
    pub log_strip_ansi: Option<bool>,
    /// Start an asciinema `.cast` recording when the session opens (None = inherit).
    pub log_record_cast: Option<bool>,
    /// `.cast` recording path template (empty = inherit).
    pub cast_file_template: String,
    /// Keyword highlight set assignment: `None` = inherit, `Some("")` = explicitly none,
    /// `Some(name)` = that set.
    pub highlight_set: Option<String>,
    /// Color scheme assignment: `None` or empty = inherit, otherwise a scheme name.
    pub color_scheme: Option<String>,
    /// When true, Logon Actions are inherited from Default/folder.
    pub logon_inherit: bool,
    /// Logon Actions edited for this session (used when `logon_inherit` is false).
    pub logon_actions: Vec<vaultcrt_core::config::LogonAction>,
    /// Allow legacy SSH algorithms (None = inherit).
    pub allow_legacy_ssh_algorithms: Option<bool>,
    /// Reuse destination credentials on jump hosts (None = inherit).
    pub reuse_auth_on_jump_hosts: Option<bool>,
    /// Explicit OpenSSH user certificate path (empty = inherit / automatic).
    pub certificate_file: String,
    /// SSH connect timeout seconds (empty = inherit).
    pub ssh_connect_timeout_secs: String,
    /// Auto-reconnect dropped SSH sessions (None = inherit).
    pub auto_reconnect: Option<bool>,
    /// Auto-reconnect attempt limit (empty = inherit).
    pub auto_reconnect_max_attempts: String,
    /// Forward the local SSH agent to the destination (None = inherit).
    pub forward_agent: Option<bool>,
    /// Anti-idle for Telnet / Raw TCP (None = inherit).
    pub anti_idle: Option<bool>,
    /// Anti-idle interval seconds (empty = inherit).
    pub anti_idle_interval_secs: String,
    /// Anti-idle string (empty = inherit).
    pub anti_idle_string: String,
    /// SSH environment variables (None = inherit).
    pub environment: Option<EnvironmentConfig>,
    /// Custom SSH algorithm lists (None = inherit).
    pub ssh_algorithms: Option<SshAlgorithms>,
    pub shorthand: ShorthandState,
}

/// Editable row of the session dialog's Port Forwarding list (ports kept as text while typing).
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardRow {
    pub kind: ForwardKind,
    pub bind_host: String,
    pub bind_port: String,
    pub target_host: String,
    pub target_port: String,
    pub enabled: bool,
    /// Explicit opt-in for binding a `-L`/`-D` listener on a non-loopback address.
    pub allow_non_loopback: bool,
    /// Optional RFC 1929 username for a `-D` SOCKS5 listener (blank = no authentication).
    pub socks_username: String,
    /// Newly typed SOCKS5 password (blank = keep the stored one). Never persisted here.
    pub socks_password: String,
    /// Existing `CredentialStore` reference for the stored SOCKS5 password, if any.
    pub socks_password_secret_ref: Option<String>,
}

impl std::fmt::Debug for ForwardRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardRow")
            .field("kind", &self.kind)
            .field("bind_host", &self.bind_host)
            .field("bind_port", &self.bind_port)
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("enabled", &self.enabled)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("socks_username", &self.socks_username)
            .field(
                "socks_password",
                &if self.socks_password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("socks_password_secret_ref", &self.socks_password_secret_ref)
            .finish()
    }
}

impl Default for ForwardRow {
    fn default() -> Self {
        Self {
            kind: ForwardKind::Dynamic,
            bind_host: "127.0.0.1".into(),
            bind_port: "1080".into(),
            target_host: String::new(),
            target_port: String::new(),
            enabled: true,
            allow_non_loopback: false,
            socks_username: String::new(),
            socks_password: String::new(),
            socks_password_secret_ref: None,
        }
    }
}

/// True when a `-D` row is configured for RFC 1929 SOCKS5 authentication.
pub fn forward_row_has_socks_auth(row: &ForwardRow) -> bool {
    row.kind == ForwardKind::Dynamic
        && (!row.socks_username.trim().is_empty()
            || !row.socks_password.is_empty()
            || row.socks_password_secret_ref.is_some())
}

/// True when a bind-host field (possibly a comma-separated list) names any
/// non-loopback address, i.e. the non-loopback opt-in is relevant.
pub fn bind_field_has_non_loopback(bind_host: &str) -> bool {
    vaultcrt_core::config::split_bind_hosts(bind_host)
        .iter()
        .any(|h| !vaultcrt_core::config::is_loopback_bind_host(h))
}

/// True when the "Allow non-loopback bind" opt-in applies to this row: `-L`/`-D`
/// listeners with at least one non-loopback bind address. (`-R` binds on the server,
/// which decides exposure via its own GatewayPorts setting.)
pub fn forward_row_shows_non_loopback_opt_in(row: &ForwardRow) -> bool {
    row.kind != ForwardKind::Remote && bind_field_has_non_loopback(&row.bind_host)
}

/// Inline warning shown when a non-loopback bind is allowed.
pub fn non_loopback_warning(kind: ForwardKind) -> &'static str {
    non_loopback_warning_auth(kind, false)
}

/// Inline warning shown when a non-loopback bind is allowed; for `-D` the text depends on
/// whether RFC 1929 SOCKS5 authentication is configured.
pub fn non_loopback_warning_auth(kind: ForwardKind, socks_auth: bool) -> &'static str {
    if kind == ForwardKind::Dynamic && socks_auth {
        return "Note: SOCKS5 password authentication is sent in cleartext over the local network (RFC 1929); only bind non-loopback on trusted networks.";
    }
    match kind {
        ForwardKind::Dynamic => {
            "Warning: SOCKS5 has no authentication; binding to a non-loopback address exposes this proxy to your network."
        }
        _ => {
            "Warning: binding to a non-loopback address exposes this forwarded port to your network."
        }
    }
}

impl ForwardRow {
    pub fn from_forward(f: &PortForward) -> Self {
        let port = |p: u16| if p == 0 { String::new() } else { p.to_string() };
        Self {
            kind: f.kind,
            bind_host: f.bind_host.clone(),
            bind_port: port(f.bind_port),
            target_host: f.target_host.clone(),
            target_port: port(f.target_port),
            enabled: f.enabled,
            allow_non_loopback: f.allow_non_loopback,
            socks_username: if f.kind == ForwardKind::Dynamic {
                f.socks_username.clone().unwrap_or_default()
            } else {
                String::new()
            },
            socks_password: String::new(),
            socks_password_secret_ref: if f.kind == ForwardKind::Dynamic {
                f.socks_password_secret_ref.clone()
            } else {
                None
            },
        }
    }

    /// Validates the row into a PortForward.
    pub fn to_forward(&self, index: usize) -> Result<PortForward, String> {
        let n = index + 1;
        let parse = |s: &str, what: &str| -> Result<u16, String> {
            match s.trim().parse::<u16>() {
                Ok(p) if p > 0 => Ok(p),
                _ => Err(format!(
                    "Port forward {n}: {what} must be a number between 1 and 65535"
                )),
            }
        };
        let bind_port = parse(&self.bind_port, "listen port")?;
        let (target_host, target_port) = if self.kind == ForwardKind::Dynamic {
            (String::new(), 0)
        } else {
            if self.target_host.trim().is_empty() {
                return Err(format!("Port forward {n}: destination host is required"));
            }
            (
                self.target_host.trim().to_string(),
                parse(&self.target_port, "destination port")?,
            )
        };
        let hosts = vaultcrt_core::config::split_bind_hosts(&self.bind_host);
        let bind_host = hosts.join(", ");
        let (socks_username, socks_password_secret_ref, socks_password) =
            self.socks_auth_fields(n)?;
        Ok(PortForward {
            kind: self.kind,
            bind_host,
            bind_port,
            target_host,
            target_port,
            enabled: self.enabled,
            allow_non_loopback: self.allow_non_loopback
                && forward_row_shows_non_loopback_opt_in(self),
            socks_username,
            socks_password_secret_ref,
            socks_password,
        })
    }
}

type SocksAuthFields = (
    Option<String>,
    Option<String>,
    Option<zeroize::Zeroizing<String>>,
);

impl ForwardRow {
    /// Validates the optional RFC 1929 settings of a `-D` row into
    /// `(socks_username, socks_password_secret_ref, transient socks_password)`.
    ///
    /// Clearing the username removes authentication (and the stored password reference).
    /// A blank password keeps the previously stored secret.
    fn socks_auth_fields(&self, n: usize) -> Result<SocksAuthFields, String> {
        if self.kind != ForwardKind::Dynamic {
            return Ok((None, None, None));
        }
        let user = self.socks_username.trim();
        if user.is_empty() {
            if !self.socks_password.is_empty() {
                return Err(format!(
                    "Port forward {n}: enter a SOCKS5 username to require password authentication, or clear the password"
                ));
            }
            return Ok((None, None, None));
        }
        if user.len() > 255 {
            return Err(format!(
                "Port forward {n}: SOCKS5 username must be at most 255 bytes (RFC 1929)"
            ));
        }
        if self.socks_password.len() > 255 {
            return Err(format!(
                "Port forward {n}: SOCKS5 password must be at most 255 bytes (RFC 1929)"
            ));
        }
        let stored = self
            .socks_password_secret_ref
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .map(str::to_string);
        if self.socks_password.is_empty() {
            if stored.is_none() {
                return Err(format!(
                    "Port forward {n}: enter a SOCKS5 password for user '{user}', or clear the username to disable authentication"
                ));
            }
            return Ok((Some(user.to_string()), stored, None));
        }
        Ok((
            Some(user.to_string()),
            stored,
            Some(zeroize::Zeroizing::new(self.socks_password.clone())),
        ))
    }
}

pub fn forward_kind_label(kind: ForwardKind) -> &'static str {
    match kind {
        ForwardKind::Local => "Local (-L)",
        ForwardKind::Remote => "Remote (-R)",
        ForwardKind::Dynamic => "Dynamic SOCKS5 (-D)",
    }
}

impl Default for SessionForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: ProtocolKind::Ssh2,
            host: String::new(),
            port: String::new(),
            username: String::new(),
            auth_method: None,
            identity_file: String::new(),
            proxy_jump: String::new(),
            jump_hosts: Vec::new(),
            raw_jump_input: String::new(),
            browse_jumps_open: false,
            browse_jumps_filter: String::new(),
            credential_ref: String::new(),
            emulation: None,
            font_family: String::new(),
            font_size: String::new(),
            foreground_color: String::new(),
            background_color: String::new(),
            forwards: Vec::new(),
            log_file_template: String::new(),
            log_auto_start: None,
            log_append: None,
            log_timestamp_lines: None,
            log_strip_ansi: None,
            log_record_cast: None,
            cast_file_template: String::new(),
            highlight_set: None,
            color_scheme: None,
            logon_inherit: true,
            logon_actions: Vec::new(),
            allow_legacy_ssh_algorithms: None,
            reuse_auth_on_jump_hosts: None,
            certificate_file: String::new(),
            ssh_connect_timeout_secs: String::new(),
            auto_reconnect: None,
            auto_reconnect_max_attempts: String::new(),
            forward_agent: None,
            anti_idle: None,
            anti_idle_interval_secs: String::new(),
            anti_idle_string: String::new(),
            environment: None,
            ssh_algorithms: None,
            shorthand: ShorthandState::default(),
        }
    }
}

impl SessionForm {
    pub fn from_session(name: &str, o: &SessionOverride) -> Self {
        Self {
            name: name.to_string(),
            protocol: o.protocol.unwrap_or(ProtocolKind::Ssh2),
            host: o.host.clone().unwrap_or_default(),
            port: o.port.map(|p| p.to_string()).unwrap_or_default(),
            username: o.username.clone().unwrap_or_default(),
            auth_method: o.auth_method,
            identity_file: o.identity_file.clone().unwrap_or_default(),
            proxy_jump: o.proxy_jump.clone().unwrap_or_default(),
            jump_hosts: {
                if let Some(ref jh) = o.jump_hosts {
                    jh.clone()
                } else if let Some(ref pj) = o.proxy_jump {
                    pj.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                        .map(|s| JumpHostEntry::Spec {
                            spec: s.to_string(),
                        })
                        .collect()
                } else {
                    Vec::new()
                }
            },
            raw_jump_input: String::new(),
            browse_jumps_open: false,
            browse_jumps_filter: String::new(),
            credential_ref: o.credential_ref.clone().unwrap_or_default(),
            emulation: o.emulation,
            font_family: o.font_family.clone().unwrap_or_default(),
            font_size: o.font_size.map(format_font_size).unwrap_or_default(),
            foreground_color: o.foreground_color.clone().unwrap_or_default(),
            background_color: o.background_color.clone().unwrap_or_default(),
            forwards: o
                .forwards
                .iter()
                .flatten()
                .map(ForwardRow::from_forward)
                .collect(),
            log_file_template: o
                .logging
                .as_ref()
                .and_then(|l| l.file_template.clone())
                .or_else(|| o.log_file.clone())
                .unwrap_or_default(),
            log_auto_start: o.logging.as_ref().and_then(|l| l.auto_start),
            log_append: o.logging.as_ref().and_then(|l| l.append),
            log_timestamp_lines: o.logging.as_ref().and_then(|l| l.timestamp_lines),
            log_strip_ansi: o.logging.as_ref().and_then(|l| l.strip_ansi_from_logs),
            log_record_cast: o.logging.as_ref().and_then(|l| l.record_cast),
            cast_file_template: o
                .logging
                .as_ref()
                .and_then(|l| l.cast_file_template.clone())
                .unwrap_or_default(),
            highlight_set: o.highlight_set.clone(),
            color_scheme: o.color_scheme.clone(),
            logon_inherit: o.logon_actions.is_none(),
            logon_actions: o.logon_actions.clone().unwrap_or_default(),
            allow_legacy_ssh_algorithms: o.allow_legacy_ssh_algorithms,
            reuse_auth_on_jump_hosts: o.reuse_auth_on_jump_hosts,
            certificate_file: o.certificate_file.clone().unwrap_or_default(),
            ssh_connect_timeout_secs: o
                .ssh_connect_timeout_secs
                .map(|v| v.to_string())
                .unwrap_or_default(),
            auto_reconnect: o.auto_reconnect,
            auto_reconnect_max_attempts: o
                .auto_reconnect_max_attempts
                .map(|v| v.to_string())
                .unwrap_or_default(),
            forward_agent: o.forward_agent,
            anti_idle: o.anti_idle,
            anti_idle_interval_secs: o
                .anti_idle_interval_secs
                .map(|v| v.to_string())
                .unwrap_or_default(),
            anti_idle_string: o.anti_idle_string.clone().unwrap_or_default(),
            environment: o.environment.clone(),
            ssh_algorithms: o.ssh_algorithms.clone(),
            shorthand: ShorthandState::default(),
        }
    }

    /// Fills host, and username and port when given, from a one-line target.
    pub fn apply_target(&mut self, t: &sh::Target) {
        self.host = t.host.clone();
        if let Some(u) = &t.user {
            self.username = u.clone();
        }
        if let Some(p) = t.port {
            self.port = p.to_string();
        }
        if self.name.trim().is_empty() {
            self.name = t.host.clone();
        }
    }

    /// Builds a new-session form from overrides parsed out of an ssh command.
    pub fn from_ssh_command(o: &SessionOverride) -> Self {
        let name = o.host.clone().unwrap_or_default();
        let mut form = Self::from_session(&name, o);
        form.shorthand.extra.keepalive_secs = o.keepalive_secs;
        form
    }

    /// Applies a preset to the form.
    pub fn apply_preset(&mut self, p: Preset) {
        let o = p.overrides();
        if let Some(proto) = o.protocol {
            if proto != self.protocol
                && self.port.trim() == self.protocol.default_port().to_string()
            {
                self.port.clear();
            }
            self.protocol = proto;
        }
        if o.emulation.is_some() {
            self.emulation = o.emulation;
        }
        if o.anti_idle.is_some() {
            self.anti_idle = o.anti_idle;
        }
        if o.allow_legacy_ssh_algorithms.is_some() {
            self.allow_legacy_ssh_algorithms = o.allow_legacy_ssh_algorithms;
            self.ssh_algorithms = o.ssh_algorithms;
            self.shorthand.custom_algs_open = false;
        }
    }

    /// Whether the effective-value tab can reset `key`. Protocol and a required host are
    /// always written by this dialog.
    pub fn can_reset(&self, key: &str) -> bool {
        match key {
            "protocol" => false,
            "host" => !matches!(
                self.protocol,
                ProtocolKind::Ssh2 | ProtocolKind::Telnet | ProtocolKind::Raw
            ),
            "port" => !self.port.trim().is_empty(),
            _ => true,
        }
    }

    /// Clears one setting so it is inherited again.
    pub fn reset_field(&mut self, key: &'static str) {
        match key {
            "host" => self.host.clear(),
            "port" => self.port.clear(),
            "username" => self.username.clear(),
            "auth_method" => self.auth_method = None,
            "identity_file" => self.identity_file.clear(),
            "certificate_file" => self.certificate_file.clear(),
            "credential_ref" => self.credential_ref.clear(),
            "allow_legacy_ssh_algorithms" => {
                self.allow_legacy_ssh_algorithms = None;
                self.ssh_algorithms = None;
                self.shorthand.custom_algs_open = false;
            }
            "ssh_algorithms" => {
                self.ssh_algorithms = None;
                self.shorthand.custom_algs_open = false;
            }
            "forward_agent" => self.forward_agent = None,
            "jump_hosts" | "proxy_jump" => {
                self.jump_hosts.clear();
                self.proxy_jump.clear();
                self.shorthand.clear_jumps = false;
                self.shorthand.reset_keys.push("jump_hosts");
                self.shorthand.reset_keys.push("proxy_jump");
            }
            "reuse_auth_on_jump_hosts" => self.reuse_auth_on_jump_hosts = None,
            "forwards" => {
                self.forwards.clear();
                self.shorthand.reset_keys.push("forwards");
            }
            "environment" | "environment_send" => self.environment = None,
            "ssh_connect_timeout_secs" => self.ssh_connect_timeout_secs.clear(),
            "auto_reconnect" => self.auto_reconnect = None,
            "auto_reconnect_max_attempts" => self.auto_reconnect_max_attempts.clear(),
            "anti_idle" => self.anti_idle = None,
            "anti_idle_interval_secs" => self.anti_idle_interval_secs.clear(),
            "anti_idle_string" => self.anti_idle_string.clear(),
            "emulation" => self.emulation = None,
            "color_scheme" => self.color_scheme = None,
            "font_family" => self.font_family.clear(),
            "font_size" => self.font_size.clear(),
            "foreground_color" => self.foreground_color.clear(),
            "background_color" => self.background_color.clear(),
            "highlight_set" => self.highlight_set = None,
            "logging.file_template" => self.log_file_template.clear(),
            "logging.auto_start" => self.log_auto_start = None,
            "logging.append" => self.log_append = None,
            "logging.timestamp_lines" => self.log_timestamp_lines = None,
            "logging.strip_ansi_from_logs" => self.log_strip_ansi = None,
            "logging.record_cast" => self.log_record_cast = None,
            "logging.cast_file_template" => self.cast_file_template.clear(),
            "logon_actions" => {
                self.logon_inherit = true;
                self.logon_actions.clear();
            }
            other => self.shorthand.reset_keys.push(other),
        }
    }

    /// Validates and converts the form to (name, overrides), preserving unrelated overrides.
    pub fn to_overrides(
        &self,
        base: &SessionOverride,
    ) -> Result<(String, SessionOverride), String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("Session name is required".into());
        }
        let needs_host = matches!(
            self.protocol,
            ProtocolKind::Ssh2 | ProtocolKind::Telnet | ProtocolKind::Raw
        );
        if needs_host && self.host.trim().is_empty() {
            return Err("Hostname is required".into());
        }
        let port = if self.port.trim().is_empty() {
            None
        } else {
            match self.port.trim().parse::<u16>() {
                Ok(0) | Err(_) => return Err("Port must be a number between 1 and 65535".into()),
                Ok(p) => Some(p),
            }
        };
        let opt = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let mut o = base.clone();
        if self.shorthand.extra.keepalive_secs.is_some() {
            o.keepalive_secs = self.shorthand.extra.keepalive_secs;
        }
        for key in &self.shorthand.reset_keys {
            sh::reset_to_inherited(&mut o, key);
        }
        o.protocol = Some(self.protocol);
        o.host = opt(&self.host);
        o.port = port;
        o.username = opt(&self.username);
        o.auth_method = self.auth_method;
        o.identity_file = opt(&self.identity_file);
        if !self.jump_hosts.is_empty() || o.jump_hosts.is_some() || self.shorthand.clear_jumps {
            o.jump_hosts = Some(self.jump_hosts.clone());
            // Keep legacy proxy_jump cleared when structured jump_hosts is authoritative.
            o.proxy_jump = None;
        } else {
            o.proxy_jump = opt(&self.proxy_jump);
        }
        o.credential_ref = opt(&self.credential_ref);
        o.emulation = self.emulation;
        o.font_family = opt(&self.font_family);
        o.font_size = if self.font_size.trim().is_empty() {
            None
        } else {
            match self.font_size.trim().parse::<f32>() {
                Ok(v) if v.is_finite() && (MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&v) => Some(v),
                _ => {
                    return Err(format!(
                        "Font size must be between {} and {} pt",
                        MIN_FONT_SIZE as u32, MAX_FONT_SIZE as u32
                    ));
                }
            }
        };
        o.foreground_color = parse_color_field(&self.foreground_color, "Foreground color")?;
        o.background_color = parse_color_field(&self.background_color, "Background color")?;
        if self.protocol == ProtocolKind::Ssh2 || !self.forwards.is_empty() {
            let mut forwards = Vec::with_capacity(self.forwards.len());
            for (i, row) in self.forwards.iter().enumerate() {
                // A comma-separated bind list becomes one saved rule per bind address,
                // like repeating OpenSSH -L/-R/-D.
                forwards.extend(row.to_forward(i)?.expand_bind_hosts());
            }
            // Keep "inherit" (None) when nothing was configured and nothing was inherited.
            if !forwards.is_empty() || o.forwards.is_some() {
                o.forwards = Some(forwards);
            }
        }
        let log_override = SessionLogOverride {
            file_template: opt(&self.log_file_template),
            auto_start: self.log_auto_start,
            append: self.log_append,
            timestamp_lines: self.log_timestamp_lines,
            strip_ansi_from_logs: self.log_strip_ansi,
            record_cast: self.log_record_cast,
            cast_file_template: opt(&self.cast_file_template),
        };
        o.logging = (!log_override.is_empty()).then_some(log_override);
        o.log_file = opt(&self.log_file_template);
        o.highlight_set = self.highlight_set.clone();
        o.color_scheme = self.color_scheme.clone().filter(|s| !s.trim().is_empty());
        o.logon_actions = if self.logon_inherit {
            None
        } else {
            Some(self.logon_actions.clone())
        };
        o.allow_legacy_ssh_algorithms = self.allow_legacy_ssh_algorithms;
        o.reuse_auth_on_jump_hosts = self.reuse_auth_on_jump_hosts;
        o.certificate_file = opt(&self.certificate_file);
        o.ssh_connect_timeout_secs = self.ssh_connect_timeout_secs.trim().parse::<u64>().ok();
        o.auto_reconnect = self.auto_reconnect;
        o.auto_reconnect_max_attempts = self.auto_reconnect_max_attempts.trim().parse::<u32>().ok();
        o.forward_agent = self.forward_agent;
        o.anti_idle = self.anti_idle;
        o.anti_idle_interval_secs = self.anti_idle_interval_secs.trim().parse::<u64>().ok();
        o.anti_idle_string =
            (!self.anti_idle_string.is_empty()).then(|| self.anti_idle_string.clone());
        if let Some(env) = &self.environment {
            env.validate().map_err(|e| format!("Environment: {e}"))?;
        }
        o.environment = self.environment.clone();
        o.ssh_algorithms = self.ssh_algorithms.clone().map(|mut a| {
            for k in sh::AlgKind::ALL {
                let s = a.get_mut(k);
                if s.trim().is_empty() {
                    s.clear();
                } else {
                    *s = s.trim().to_string();
                }
            }
            a
        });
        if let (Some(a), Some(allow)) = (&o.ssh_algorithms, self.allow_legacy_ssh_algorithms) {
            a.validate(allow)?;
        }
        Ok((name, o))
    }
}

#[derive(Clone, Debug)]
pub enum SessionDialog {
    NewFolder {
        parent: Option<Uuid>,
        name: String,
        error: Option<String>,
    },
    EditFolder {
        id: Uuid,
        name: String,
        error: Option<String>,
    },
    RenameSession {
        id: Uuid,
        name: String,
        error: Option<String>,
    },
    NewSession {
        parent: Option<Uuid>,
        form: Box<SessionForm>,
        error: Option<String>,
    },
    EditSession {
        id: Uuid,
        parent: Option<Uuid>,
        form: Box<SessionForm>,
        base: Box<SessionOverride>,
        error: Option<String>,
    },
    ConfirmDelete {
        id: Uuid,
    },
    FromSshCommand {
        parent: Option<Uuid>,
        draft: SshCommandDraft,
    },
    ApplyPreset {
        id: Uuid,
        choice: Option<Preset>,
        error: Option<String>,
    },
    BulkCreate {
        folder: Uuid,
        text: String,
        error: Option<String>,
    },
}

/// Outcome of a dialog interaction.
#[derive(Clone, Debug, PartialEq)]
pub enum DialogOutcome {
    None,
    Closed,
    /// The tree was modified and must be persisted.
    Changed(String),
}

/// Validates an HTML color form field: blank = inherit (`None`), otherwise normalized `#rrggbb`.
pub fn parse_color_field(value: &str, label: &str) -> Result<Option<String>, String> {
    let t = value.trim();
    if t.is_empty() {
        return Ok(None);
    }
    parse_html_color(t)
        .map(|rgb| Some(format_html_color(rgb)))
        .map_err(|e| format!("{label}: {e}"))
}

/// One HTML color editor row: text input, synced color swatch/picker, and Inherit/Reset.
/// `inherited` is the color shown when the field is blank.
pub fn html_color_edit(
    ui: &mut egui::Ui,
    text: &mut String,
    inherited: [u8; 3],
    hint: &str,
    reset_label: &str,
) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(text)
                .hint_text(hint.to_string())
                .desired_width(120.0),
        );
        let parsed = color_setting_rgb(Some(text.as_str()));
        let mut rgb = parsed.unwrap_or(inherited);
        let before = rgb;
        if ui
            .color_edit_button_srgb(&mut rgb)
            .on_hover_text("Pick a color")
            .changed()
            && rgb != before
        {
            *text = format_html_color(rgb);
        }
        if ui
            .small_button(reset_label)
            .on_hover_text("Clear this override")
            .clicked()
        {
            text.clear();
        }
    });
    let t = text.trim();
    if !t.is_empty()
        && let Err(e) = parse_html_color(t)
    {
        ui.colored_label(Color32::from_rgb(220, 90, 90), e);
    }
}

fn folder_label(tree: &SessionTree, parent: Option<Uuid>) -> String {
    parent
        .and_then(|p| {
            tree.folder_choices()
                .into_iter()
                .find(|(id, _)| *id == p)
                .map(|(_, l)| l)
        })
        .unwrap_or_else(|| "/ (root)".into())
}

fn folder_picker(ui: &mut egui::Ui, tree: &SessionTree, parent: &mut Option<Uuid>, salt: &str) {
    ui.horizontal(|ui| {
        ui.label("Folder:");
        egui::ComboBox::from_id_salt(salt)
            .selected_text(folder_label(tree, *parent))
            .show_ui(ui, |ui| {
                ui.selectable_value(parent, None, "/ (root)");
                for (id, label) in tree.folder_choices() {
                    ui.selectable_value(parent, Some(id), label);
                }
            });
    });
}

fn format_font_size(size: f32) -> String {
    if (size - size.round()).abs() < 0.05 {
        format!("{}", size.round() as i32)
    } else {
        format!("{size:.1}")
    }
}

/// Keyword highlight set selector with inheritance.
fn highlight_set_ui(
    ui: &mut egui::Ui,
    choice: &mut Option<String>,
    sets: &[vaultcrt_core::config::HighlightSet],
    inherited: Option<&str>,
) {
    let inherit_label = match inherited.filter(|s| !s.is_empty()) {
        Some(name) => format!("Inherit ({name})"),
        None => "Inherit (none)".to_string(),
    };
    let selected = match choice {
        None => inherit_label.clone(),
        Some(s) if s.trim().is_empty() => "(none)".to_string(),
        Some(s) => s.clone(),
    };
    egui::ComboBox::from_id_salt("sf_highlight_set")
        .selected_text(selected)
        .width(220.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(choice, None, inherit_label.clone());
            ui.selectable_value(choice, Some(String::new()), "(none)");
            for set in sets {
                ui.selectable_value(choice, Some(set.name.clone()), &set.name);
            }
        });
    if let Some(name) = choice.as_deref()
        && !name.is_empty()
        && !sets.iter().any(|s| s.name == name)
    {
        ui.colored_label(
            Color32::from_rgb(220, 150, 60),
            format!("Set \"{name}\" no longer exists"),
        );
    }
}

fn session_form_ui(
    ui: &mut egui::Ui,
    form: &mut SessionForm,
    fonts: &[DiscoveredFont],
    inherited: &SessionConfig,
    highlight_sets: &[vaultcrt_core::config::HighlightSet],
    scheme_names: &[String],
) {
    egui::Grid::new("session_form_grid")
        .num_columns(2)
        .spacing([10.0, 6.0])
        .show(ui, |ui| {
            ui.label("Name:");
            ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(260.0));
            ui.end_row();
            ui.label("Protocol:");
            egui::ComboBox::from_id_salt("sf_protocol")
                .selected_text(form.protocol.label())
                .show_ui(ui, |ui| {
                    for p in SESSION_PROTOCOLS {
                        ui.selectable_value(&mut form.protocol, p, p.label());
                    }
                });
            ui.end_row();
            if matches!(
                form.protocol,
                ProtocolKind::Ssh2 | ProtocolKind::Telnet | ProtocolKind::Raw
            ) {
                ui.label("Quick target:");
                let applied = ui
                    .vertical(|ui| sui::target_line(ui, &mut form.shorthand.target))
                    .inner;
                if let Some(t) = applied {
                    form.apply_target(&t);
                }
                ui.end_row();
            }
            ui.label("Hostname:");
            ui.add(egui::TextEdit::singleline(&mut form.host).desired_width(260.0));
            ui.end_row();
            ui.label("Port:");
            ui.add(
                egui::TextEdit::singleline(&mut form.port)
                    .hint_text(format!("inherit ({})", form.protocol.default_port()))
                    .desired_width(90.0),
            );
            ui.end_row();
            ui.label("Username:");
            ui.add(
                egui::TextEdit::singleline(&mut form.username)
                    .hint_text("inherit")
                    .desired_width(260.0),
            );
            ui.end_row();
            ui.label("Authentication:");
            let current = form.auth_method.map(auth_label).unwrap_or("inherit");
            egui::ComboBox::from_id_salt("sf_auth")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut form.auth_method, None, "inherit");
                    for a in AUTH_CHOICES {
                        ui.selectable_value(&mut form.auth_method, Some(a), auth_label(a));
                    }
                });
            ui.end_row();
            ui.label("Key file:");
            ui.add(egui::TextEdit::singleline(&mut form.identity_file).desired_width(260.0));
            ui.end_row();
            ui.label("Credential ref:");
            ui.add(egui::TextEdit::singleline(&mut form.credential_ref).desired_width(260.0));
            ui.end_row();
            ui.label("Emulation:");
            let emu = form.emulation.map(|e| e.label()).unwrap_or("inherit");
            egui::ComboBox::from_id_salt("sf_emulation")
                .selected_text(emu)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut form.emulation, None, "inherit");
                    for e in Emulation::ALL {
                        ui.selectable_value(&mut form.emulation, Some(e), e.label());
                    }
                });
            ui.end_row();
            ui.label("Terminal font:");
            ui.horizontal(|ui| {
                let selected_label = if form.font_family.trim().is_empty() {
                    "inherit".to_string()
                } else {
                    form.font_family.clone()
                };
                egui::ComboBox::from_id_salt("sf_font_family")
                    .selected_text(selected_label)
                    .width(190.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(form.font_family.trim().is_empty(), "inherit")
                            .clicked()
                        {
                            form.font_family.clear();
                        }
                        if ui
                            .selectable_label(
                                form.font_family.eq_ignore_ascii_case(BUILTIN_FONT_LABEL),
                                BUILTIN_FONT_LABEL,
                            )
                            .clicked()
                        {
                            form.font_family = BUILTIN_FONT_LABEL.to_string();
                        }
                        for f in fonts {
                            if ui
                                .selectable_label(
                                    form.font_family.eq_ignore_ascii_case(&f.family),
                                    &f.family,
                                )
                                .clicked()
                            {
                                form.font_family = f.family.clone();
                            }
                        }
                    });
                if ui.small_button("Reset").clicked() {
                    form.font_family.clear();
                    form.font_size.clear();
                }
            });
            ui.end_row();
            ui.label("Custom font path:");
            ui.add(
                egui::TextEdit::singleline(&mut form.font_family)
                    .hint_text("optional family name or /path/to/font.ttf")
                    .desired_width(260.0),
            );
            ui.end_row();
            ui.label("Font size (pt):");
            ui.add(
                egui::TextEdit::singleline(&mut form.font_size)
                    .hint_text(format!("inherit ({})", DEFAULT_FONT_SIZE as u32))
                    .desired_width(90.0),
            );
            ui.end_row();
            ui.label("Foreground color:");
            let inh_fg = inherited.resolved_foreground_rgb([0xdc, 0xde, 0xe4]);
            html_color_edit(
                ui,
                &mut form.foreground_color,
                inh_fg,
                &format!("inherit ({})", format_html_color(inh_fg)),
                "Inherit",
            );
            ui.end_row();
            ui.label("Background color:");
            let inh_bg = inherited.resolved_background_rgb([0x15, 0x15, 0x17]);
            html_color_edit(
                ui,
                &mut form.background_color,
                inh_bg,
                &format!("inherit ({})", format_html_color(inh_bg)),
                "Inherit",
            );
            ui.end_row();
            ui.label("Log file:");
            ui.vertical(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut form.log_file_template)
                        .hint_text("e.g. ~/logs/%S-%Y%M%D-%h%m%s.log")
                        .desired_width(260.0),
                );
                let host = if form.host.trim().is_empty() {
                    inherited.host.as_str()
                } else {
                    form.host.as_str()
                };
                sui::log_template_builder(
                    ui,
                    &mut form.log_file_template,
                    inherited.logging.file_template.as_deref(),
                    host,
                    &form.name,
                );
            });
            ui.end_row();
            ui.label("Color scheme:");
            let scheme_choice = form.color_scheme.clone().filter(|s| !s.trim().is_empty());
            let scheme_selected = scheme_choice
                .clone()
                .unwrap_or_else(|| format!("inherit ({})", inherited.color_scheme));
            egui::ComboBox::from_id_salt("sf_color_scheme")
                .selected_text(scheme_selected)
                .width(220.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            scheme_choice.is_none(),
                            format!("inherit ({})", inherited.color_scheme),
                        )
                        .clicked()
                    {
                        form.color_scheme = None;
                    }
                    for name in scheme_names {
                        if ui
                            .selectable_label(scheme_choice.as_deref() == Some(name.as_str()), name)
                            .clicked()
                        {
                            form.color_scheme = Some(name.clone());
                        }
                    }
                });
            ui.end_row();
            ui.label("Keyword highlights:");
            highlight_set_ui(
                ui,
                &mut form.highlight_set,
                highlight_sets,
                inherited.highlight_set.as_deref(),
            );
            ui.end_row();
            ui.label("Logging options:");
            ui.horizontal(|ui| {
                tristate_bool(ui, "sf_log_auto", "Auto-start", &mut form.log_auto_start);
                tristate_bool(ui, "sf_log_append", "Append", &mut form.log_append);
                tristate_bool(ui, "sf_log_ts", "Timestamps", &mut form.log_timestamp_lines);
                tristate_bool(
                    ui,
                    "sf_log_strip_ansi",
                    "Strip ANSI",
                    &mut form.log_strip_ansi,
                );
            });
            ui.end_row();
            ui.label("Asciinema recording:");
            ui.horizontal(|ui| {
                tristate_bool(
                    ui,
                    "sf_log_record_cast",
                    "Record .cast on connect",
                    &mut form.log_record_cast,
                );
                ui.add(
                    egui::TextEdit::singleline(&mut form.cast_file_template)
                        .hint_text(".cast template, e.g. ~/logs/%Y%M%D-%h%m%s-%S.cast")
                        .desired_width(260.0),
                )
                .on_hover_text(
                    "Asciinema v2 recording path template (same tokens as the log file). Empty inherits; the default is <config-dir>/logs/%Y%M%D-%h%m%s-%S.cast. Recordings always keep raw escape sequences.",
                );
            });
            ui.end_row();
            ui.label("SSH security:");
            ui.vertical(|ui| {
                sui::algorithm_ui(
                    ui,
                    &mut form.allow_legacy_ssh_algorithms,
                    &mut form.ssh_algorithms,
                    &mut form.shorthand.custom_algs_open,
                    inherited,
                );
                tristate_bool(
                    ui,
                    "sf_reuse_jump",
                    "Reuse destination credentials on jump hosts",
                    &mut form.reuse_auth_on_jump_hosts,
                );
                ui.label(
                    egui::RichText::new(
                        "Off by default: each jump host uses its own credentials or asks. Turn on only for same-environment AD/LDAP setups.",
                    )
                    .small()
                    .weak(),
                );
                ui.horizontal(|ui| {
                    ui.label("Certificate file:");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.certificate_file)
                            .hint_text("inherit / automatic (<key>-cert.pub or CertificateFile)")
                            .desired_width(260.0),
                    )
                    .on_hover_text(
                        "Optional OpenSSH user certificate used with the key file. Empty uses CertificateFile from ~/.ssh/config, or <key>-cert.pub next to the key if present. The certificate is tried first; if rejected, the plain key is tried.",
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("SSH connect timeout (s):");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.ssh_connect_timeout_secs)
                            .hint_text("inherit (15)")
                            .desired_width(80.0),
                    )
                    .on_hover_text(
                        "Seconds allowed for each SSH connection (including each jump hop). Time spent in host-key or credential prompts is not counted. 0 disables the timeout.",
                    );
                });
                tristate_bool(
                    ui,
                    "sf_auto_reconnect",
                    "Auto-reconnect dropped sessions",
                    &mut form.auto_reconnect,
                );
                ui.horizontal(|ui| {
                    ui.label("Auto-reconnect max attempts:");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.auto_reconnect_max_attempts)
                            .hint_text("inherit (5)")
                            .desired_width(80.0),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        "Auto-reconnect is off by default and uses exponential backoff. It never retries after an authentication failure, host-key rejection, cancel, or intentional disconnect.",
                    )
                    .small()
                    .weak(),
                );
                tristate_bool(
                    ui,
                    "sf_forward_agent",
                    "Forward SSH agent to remote host",
                    &mut form.forward_agent,
                );
                ui.label(
                    egui::RichText::new(
                        "Warning: with agent forwarding, the remote host (and anyone with root there) can use your local SSH agent to authenticate as you to other hosts while the session is open. Never forwarded to jump hosts.",
                    )
                    .small()
                    .color(egui::Color32::from_rgb(220, 160, 60)),
                );
            });
            ui.end_row();

            if form.protocol == ProtocolKind::Ssh2 {
                ui.label("Environment:");
                ui.vertical(|ui| environment_ui(ui, form, &inherited.environment));
                ui.end_row();
            }

            ui.label("Anti-idle (Telnet / Raw TCP):");
            ui.vertical(|ui| {
                tristate_bool(ui, "sf_anti_idle", "Send anti-idle string", &mut form.anti_idle);
                ui.horizontal(|ui| {
                    ui.label("Interval (s):");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.anti_idle_interval_secs)
                            .hint_text("inherit (60)")
                            .desired_width(80.0),
                    );
                    ui.label("String:");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.anti_idle_string)
                            .hint_text(r"inherit / e.g. \r")
                            .desired_width(160.0),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        r"Off by default. When on, the string is sent after this many seconds without user input, and again after each further idle interval. Escapes (\r, \n, \t, \xHH, \\) are decoded. The string is stored in plain text in sessions.toml; do not use a secret.",
                    )
                    .small()
                    .weak(),
                );
            });
            ui.end_row();
        });
}

/// Environment section of the SSH settings.
fn environment_ui(ui: &mut egui::Ui, form: &mut SessionForm, inherited: &EnvironmentConfig) {
    let current = form.environment.as_ref().unwrap_or(inherited).clone();
    if form.environment.is_none() {
        let text = if inherited.is_empty() {
            "Inherited: none".to_string()
        } else {
            format!("Inherited: {}", sh::format_environment(inherited))
        };
        ui.small(text);
    }
    let mut remove = None;
    for (k, v) in &current.set {
        ui.horizontal(|ui| {
            ui.monospace(format!("{k}={v}"));
            if ui
                .small_button("X")
                .on_hover_text("Remove variable")
                .clicked()
            {
                remove = Some(k.clone());
            }
        });
    }
    if let Some(k) = remove {
        let mut next = current.clone();
        next.set.remove(&k);
        form.environment = Some(next);
    }
    if let Some(added) = sui::environment_line(ui, &mut form.shorthand.env) {
        let mut next = form
            .environment
            .clone()
            .unwrap_or_else(|| inherited.clone());
        next.set.extend(added.set);
        form.environment = Some(next);
    }
    if let Some(env) = &form.environment
        && let Err(e) = env.validate()
    {
        sui::err_label(ui, e);
    }
    for w in sh::secretish_env_warnings(&current) {
        sui::warn_label(ui, w);
    }
    ui.add_space(4.0);
    ui.label("Forward local variables (names or patterns)");
    let mut text = form
        .shorthand
        .env_send
        .clone()
        .unwrap_or_else(|| current.send.join(" "));
    if ui
        .add(
            egui::TextEdit::singleline(&mut text)
                .hint_text("LANG LC_*")
                .desired_width(260.0),
        )
        .changed()
    {
        match sh::parse_send_patterns(&text) {
            Ok(send) => {
                let mut next = form
                    .environment
                    .clone()
                    .unwrap_or_else(|| inherited.clone());
                next.send = send;
                form.environment = Some(next);
                form.shorthand.env_send = None;
            }
            Err(e) => {
                sui::err_label(ui, e);
                form.shorthand.env_send = Some(text);
            }
        }
    }
    if form.environment.is_some() && ui.small_button("Inherit environment").clicked() {
        form.environment = None;
        form.shorthand.env_send = None;
    }
    ui.label(
        RichText::new("Forwarded variables are read from this computer's environment when the connection opens; their values are never saved. Nothing is forwarded unless listed here. Sent with SSH env requests when the shell opens. The server must allow each name in AcceptEnv. Stored in plain text; do not use secrets.")
            .small()
            .weak(),
    );
}

fn tristate_bool(ui: &mut egui::Ui, id: &str, label: &str, val: &mut Option<bool>) {
    let text = match *val {
        None => format!("{label}: inherit"),
        Some(true) => format!("{label}: on"),
        Some(false) => format!("{label}: off"),
    };
    egui::ComboBox::from_id_salt(id)
        .selected_text(text)
        .width(108.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(val, None, "inherit");
            ui.selectable_value(val, Some(true), "on");
            ui.selectable_value(val, Some(false), "off");
        });
}
fn is_descendant_folder(_tree: &SessionTree, _id: Uuid) -> bool {
    false
}

/// Moves node id under new_parent (no-op if unchanged or if it would create a cycle).
fn move_node(tree: &mut SessionTree, id: Uuid, new_parent: Option<Uuid>) {
    let _ = is_descendant_folder(tree, id);
    if tree.parent_of(id) == Some(new_parent) {
        return;
    }
    // Prevent moving a folder into itself or one of its descendants.
    if let Some(target) = new_parent {
        let mut cur = Some(target);
        while let Some(c) = cur {
            if c == id {
                return;
            }
            cur = tree.parent_of(c).flatten();
        }
    }
    if let Some(node) = tree.remove_node(id) {
        tree.insert_node(new_parent, node);
    }
}

enum FolderTarget {
    New(Option<Uuid>),
    Rename(Uuid),
}

/// Draws the active dialog, applying changes to tree.
pub fn show_dialog(
    ctx: &egui::Context,
    dialog: &mut SessionDialog,
    tree: &mut SessionTree,
    fonts: &[DiscoveredFont],
) -> DialogOutcome {
    // Dispatch by cloning out the editable fields' owners: each branch borrows dialog mutably.
    let is_folder = matches!(
        dialog,
        SessionDialog::NewFolder { .. } | SessionDialog::EditFolder { .. }
    );
    let is_session = matches!(
        dialog,
        SessionDialog::NewSession { .. } | SessionDialog::EditSession { .. }
    );
    if is_folder {
        return show_folder_dialog(ctx, dialog, tree);
    }
    if is_session {
        return show_session_dialog(ctx, dialog, tree, fonts);
    }
    if matches!(
        dialog,
        SessionDialog::FromSshCommand { .. }
            | SessionDialog::ApplyPreset { .. }
            | SessionDialog::BulkCreate { .. }
    ) {
        return show_shorthand_dialog(ctx, dialog, tree);
    }
    if let SessionDialog::RenameSession { id, name, error } = dialog {
        let id = *id;
        let mut save = false;
        let mut cancel = false;
        let resp = egui::Modal::new(egui::Id::NULL.with("rename_session_dialog")).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.heading("Rename Session");
            ui.horizontal(|ui| {
                ui.label("Name:");
                let edit = ui.add(egui::TextEdit::singleline(name).desired_width(240.0));
                if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save = true;
                }
            });
            if let Some(err) = error.as_deref() {
                ui.colored_label(Color32::from_rgb(220, 90, 90), err);
            }
            ui.horizontal(|ui| {
                if ui.button("Rename").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if resp.should_close() {
            cancel = true;
        }
        if save {
            let trimmed = name.trim().to_string();
            if trimmed.is_empty() {
                *error = Some("Session name cannot be empty".into());
                return DialogOutcome::None;
            }
            if tree.rename_node(id, trimmed.clone()) {
                return DialogOutcome::Changed(format!("Renamed session to {trimmed}"));
            }
            return DialogOutcome::Closed;
        } else if cancel {
            return DialogOutcome::Closed;
        }
        return DialogOutcome::None;
    }
    if let SessionDialog::ConfirmDelete { id } = dialog {
        let id = *id;
        let name = tree
            .find_node(id)
            .map(|n| n.name().to_string())
            .unwrap_or_default();
        let is_folder = matches!(tree.find_node(id), Some(SessionNode::Folder { .. }));
        let (sub_sessions, sub_folders) = if is_folder {
            tree.folder_descendant_counts(id)
        } else {
            (0, 0)
        };
        let mut yes = false;
        let mut no = false;
        let resp = egui::Modal::new(egui::Id::NULL.with("delete_dialog")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading(if is_folder {
                "Delete Folder"
            } else {
                "Delete Session"
            });
            ui.label(if is_folder {
                if sub_sessions == 0 && sub_folders == 0 {
                    format!("Delete empty folder \"{name}\"?")
                } else {
                    format!(
                        "Delete folder \"{name}\" containing {sub_sessions} session(s) and {sub_folders} subfolder(s)?"
                    )
                }
            } else {
                format!("Delete session \"{name}\"?")
            });
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("Delete").color(Color32::from_rgb(220, 80, 80)))
                    .clicked()
                {
                    yes = true;
                }
                if ui.button("Cancel").clicked() {
                    no = true;
                }
            });
        });
        if resp.should_close() {
            no = true;
        }
        if yes {
            tree.remove_node(id);
            return DialogOutcome::Changed(format!("Deleted {name}"));
        } else if no {
            return DialogOutcome::Closed;
        }
    }
    DialogOutcome::None
}

fn show_folder_dialog(
    ctx: &egui::Context,
    dialog: &mut SessionDialog,
    tree: &mut SessionTree,
) -> DialogOutcome {
    let (target, name, error) = match dialog {
        SessionDialog::NewFolder {
            parent,
            name,
            error,
        } => (FolderTarget::New(*parent), name, error),
        SessionDialog::EditFolder { id, name, error } => (FolderTarget::Rename(*id), name, error),
        _ => return DialogOutcome::None,
    };
    let editing = matches!(target, FolderTarget::Rename(_));
    let mut parent_edit = match target {
        FolderTarget::New(p) => p,
        FolderTarget::Rename(_) => None,
    };
    let mut submit = false;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::NULL.with("folder_dialog")).show(ctx, |ui| {
        ui.set_width(360.0);
        ui.heading(if editing {
            "Rename Folder"
        } else {
            "New Folder"
        });
        ui.horizontal(|ui| {
            ui.label("Name:");
            ui.add(egui::TextEdit::singleline(&mut *name).desired_width(240.0))
                .request_focus();
        });
        if !editing {
            folder_picker(ui, tree, &mut parent_edit, "new_folder_parent");
        }
        if let Some(e) = error.as_ref() {
            ui.colored_label(Color32::from_rgb(220, 80, 80), e);
        }
        ui.horizontal(|ui| {
            if ui.button("OK").clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if resp.should_close() {
        cancel = true;
    }
    if submit {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            *error = Some("Folder name is required".into());
            return DialogOutcome::None;
        }
        match target {
            FolderTarget::New(_) => {
                tree.insert_node(
                    parent_edit,
                    SessionNode::Folder {
                        id: Uuid::new_v4(),
                        name: trimmed.clone(),
                        defaults: SessionOverride::default(),
                        children: Vec::new(),
                    },
                );
                DialogOutcome::Changed(format!("Created folder {trimmed}"))
            }
            FolderTarget::Rename(id) => {
                if let Some(SessionNode::Folder { name: n, .. }) = tree.find_node_mut(id) {
                    *n = trimmed.clone();
                }
                DialogOutcome::Changed(format!("Renamed folder to {trimmed}"))
            }
        }
    } else if cancel {
        DialogOutcome::Closed
    } else {
        DialogOutcome::None
    }
}

fn show_session_dialog(
    ctx: &egui::Context,
    dialog: &mut SessionDialog,
    tree: &mut SessionTree,
    fonts: &[DiscoveredFont],
) -> DialogOutcome {
    let (editing_id, parent, form, base, error) = match dialog {
        SessionDialog::NewSession {
            parent,
            form,
            error,
        } => (None, parent, form, SessionOverride::default(), error),
        SessionDialog::EditSession {
            id,
            parent,
            form,
            base,
            error,
        } => (Some(*id), parent, form, (**base).clone(), error),
        _ => return DialogOutcome::None,
    };
    let editing = editing_id.is_some();
    let mut parent_edit = *parent;
    let mut submit = false;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::NULL.with("session_dialog")).show(ctx, |ui| {
        ui.set_width(490.0);
        ui.heading(if editing {
            "Edit Session"
        } else {
            "New Session"
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut form.shorthand.effective_tab, false, "Settings");
            ui.selectable_value(&mut form.shorthand.effective_tab, true, "Effective values");
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .max_height(540.0)
            .show(ui, |ui| {
                if form.shorthand.effective_tab {
                    let own = match form.to_overrides(&base) {
                        Ok((_, o)) => o,
                        Err(e) => {
                            sui::warn_label(
                                ui,
                                format!(
                                    "Fix this to see unsaved changes: {e}. Showing saved values."
                                ),
                            );
                            base.clone()
                        }
                    };
                    let reset = sui::effective_values_ui(ui, tree, parent_edit, &own, |k| {
                        form.can_reset(k)
                    });
                    if let Some(k) = reset {
                        form.reset_field(k);
                    }
                    return;
                }
                if !editing {
                    sui::preset_picker(ui, &mut form.shorthand.preset, "sf_preset");
                    if let Some(p) = form.shorthand.preset
                        && ui.button("Apply preset").clicked()
                    {
                        form.apply_preset(p);
                        form.shorthand.preset = None;
                    }
                    ui.separator();
                }
                let inherited = tree.inherited_config_in_folder(*parent);
                let scheme_names: Vec<String> =
                    vaultcrt_term::scheme::all_schemes(&tree.color_schemes)
                        .iter()
                        .map(|s| s.name.to_string())
                        .collect();
                session_form_ui(
                    ui,
                    form,
                    fonts,
                    &inherited,
                    &tree.highlight_sets,
                    &scheme_names,
                );
                let inherited_logon = tree.inherited_config_in_folder(*parent).logon_actions;
                logon_actions_ui(ui, form, &inherited_logon);
                if form.protocol == ProtocolKind::Ssh2 {
                    jump_hosts_ui(ui, form, tree, editing_id);
                    forwards_ui(ui, &mut form.forwards, &mut form.shorthand.forward);
                }
                ui.separator();
                folder_picker(ui, tree, &mut parent_edit, "session_parent");
            });
        if let Some(e) = error.as_ref() {
            ui.colored_label(Color32::from_rgb(220, 80, 80), e);
        }
        ui.horizontal(|ui| {
            if ui.button("OK").clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if resp.should_close() {
        cancel = true;
    }
    if submit {
        let inherited = tree.inherited_config_in_folder(parent_edit);
        let checked = form.to_overrides(&base).and_then(|(n, o)| {
            let cfg = o.apply_onto(inherited);
            if o.ssh_algorithms.is_some() || o.allow_legacy_ssh_algorithms.is_some() {
                cfg.ssh_algorithms
                    .validate(cfg.allow_legacy_ssh_algorithms)?;
            }
            Ok((n, o))
        });
        match checked {
            Ok((name, overrides)) => match editing_id {
                None => {
                    tree.insert_node(
                        parent_edit,
                        SessionNode::Session {
                            id: Uuid::new_v4(),
                            name: name.clone(),
                            overrides,
                        },
                    );
                    DialogOutcome::Changed(format!("Created session {name}"))
                }
                Some(id) => {
                    if let Some(SessionNode::Session {
                        name: n,
                        overrides: o,
                        ..
                    }) = tree.find_node_mut(id)
                    {
                        *n = name.clone();
                        *o = overrides;
                    }
                    move_node(tree, id, parent_edit);
                    DialogOutcome::Changed(format!("Saved session {name}"))
                }
            },
            Err(e) => {
                *error = Some(e);
                DialogOutcome::None
            }
        }
    } else if cancel {
        DialogOutcome::Closed
    } else {
        DialogOutcome::None
    }
}

fn show_shorthand_dialog(
    ctx: &egui::Context,
    dialog: &mut SessionDialog,
    tree: &mut SessionTree,
) -> DialogOutcome {
    let mut outcome = DialogOutcome::None;
    let mut next: Option<SessionDialog> = None;
    let mut cancel = false;
    let resp = egui::Modal::new(egui::Id::NULL.with("shorthand_dialog")).show(ctx, |ui| {
        ui.set_width(520.0);
        match dialog {
            SessionDialog::FromSshCommand { parent, draft } => {
                ui.heading("New session from ssh command");
                ui.small("Paste an ssh command. It is only parsed, never run.");
                folder_picker(ui, tree, parent, "ssh_cmd_parent");
                if let Some(o) = sui::ssh_command_ui(ui, draft, tree, "Continue to New Session") {
                    next = Some(SessionDialog::NewSession {
                        parent: *parent,
                        form: Box::new(SessionForm::from_ssh_command(&o)),
                        error: None,
                    });
                }
            }
            SessionDialog::ApplyPreset { id, choice, error } => {
                let path = tree.node_path(*id).unwrap_or_default();
                let folder = matches!(tree.find_node(*id), Some(SessionNode::Folder { .. }));
                ui.heading("Apply preset");
                ui.label(if folder {
                    format!("Sets the defaults of folder \"{path}\".")
                } else {
                    format!("Changes session \"{path}\".")
                });
                sui::preset_picker(ui, choice, "apply_preset");
                if let Some(e) = error.as_deref() {
                    sui::err_label(ui, e);
                }
                if ui
                    .add_enabled(choice.is_some(), egui::Button::new("Apply"))
                    .clicked()
                    && let Some(p) = *choice
                {
                    match sh::apply_preset_to_node(tree, *id, p) {
                        Ok(()) => {
                            outcome = DialogOutcome::Changed(format!(
                                "Applied preset {} to {path}",
                                p.label()
                            ));
                        }
                        Err(e) => *error = Some(e),
                    }
                }
            }
            SessionDialog::BulkCreate {
                folder,
                text,
                error,
            } => {
                let path = tree.node_path(*folder).unwrap_or_default();
                ui.heading("New sessions from list");
                ui.label(format!(
                    "New sessions go in \"{path}\" and inherit its defaults."
                ));
                ui.small("One per line: [user@]host[:port] or name,target. Lines starting with # are ignored.");
                egui::ScrollArea::vertical()
                    .id_salt("bulk_input")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(text)
                                .hint_text("core-sw1, admin@10.0.0.1\ncore-sw2, admin@10.0.0.2")
                                .desired_rows(6)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                let parsed = sh::parse_host_list(text);
                if !text.trim().is_empty() {
                    match &parsed {
                        Ok(list) => {
                            sui::ok_label(ui, format!("{} session(s):", list.len()));
                            egui::ScrollArea::vertical()
                                .id_salt("bulk_preview")
                                .max_height(140.0)
                                .show(ui, |ui| {
                                    for e in list {
                                        ui.small(format!("{} -> {}", e.name, e.target.to_spec()));
                                    }
                                });
                        }
                        Err(e) => sui::err_label(ui, e.as_str()),
                    }
                }
                if let Some(e) = error.as_deref() {
                    sui::err_label(ui, e);
                }
                if ui
                    .add_enabled(parsed.is_ok(), egui::Button::new("Create sessions"))
                    .clicked()
                    && let Ok(list) = parsed
                {
                    match sh::bulk_create(tree, *folder, &list) {
                        Ok(n) => {
                            outcome =
                                DialogOutcome::Changed(format!("Created {n} session(s) in {path}"));
                        }
                        Err(e) => *error = Some(e),
                    }
                }
            }
            _ => {}
        }
        if ui.button("Cancel").clicked() {
            cancel = true;
        }
    });
    if let Some(n) = next {
        *dialog = n;
        return DialogOutcome::None;
    }
    if outcome == DialogOutcome::None && (cancel || resp.should_close()) {
        return DialogOutcome::Closed;
    }
    outcome
}

/// Logon Actions (expect/send) editor section.
fn logon_actions_ui(
    ui: &mut egui::Ui,
    form: &mut SessionForm,
    inherited: &[vaultcrt_core::config::LogonAction],
) {
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Logon Actions").strong());
        if ui
            .checkbox(&mut form.logon_inherit, "Inherit from Default / folder")
            .changed()
            && !form.logon_inherit
            && form.logon_actions.is_empty()
        {
            form.logon_actions = inherited.to_vec();
        }
    });
    if form.logon_inherit {
        ui.small(format!(
            "Inherited: {} step(s). Uncheck to define steps for this session.",
            inherited.len()
        ));
    } else {
        ui.small("Runs in order after connect. Escapes in Send: \\r \\n \\t \\xHH. Empty Expect sends immediately.");
    }
    if let Some(step) = sui::logon_line(ui, &mut form.shorthand.logon) {
        if form.logon_inherit {
            form.logon_inherit = false;
            if form.logon_actions.is_empty() {
                form.logon_actions = inherited.to_vec();
            }
        }
        form.logon_actions.push(step);
    }
    if form.logon_inherit {
        return;
    }
    let mut op: Option<(usize, i32)> = None;
    for (i, step) in form.logon_actions.iter_mut().enumerate() {
        ui.push_id(("logon_step", i), |ui| {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut step.enabled, format!("Step {}", i + 1));
                    ui.label("Expect:");
                    ui.add(
                        egui::TextEdit::singleline(&mut step.expect)
                            .desired_width(150.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.checkbox(&mut step.is_regex, "Regex");
                });
                ui.horizontal(|ui| {
                    ui.label("Send:");
                    let has_stored_secret =
                        step.hide_echo && step.send.is_empty() && step.send_secret_ref.is_some();
                    let mut edit = egui::TextEdit::singleline(&mut step.send)
                        .desired_width(150.0)
                        .font(egui::TextStyle::Monospace);
                    if step.hide_echo {
                        edit = edit.password(true);
                        if has_stored_secret {
                            edit = edit.hint_text("(stored in vault; blank to keep)");
                        }
                    }
                    ui.add(edit);
                    ui.checkbox(&mut step.hide_echo, "Hide")
                        .on_hover_text("Treat Send as a secret: masked here and if echoed");
                    ui.label("Timeout ms:");
                    ui.add(
                        egui::DragValue::new(&mut step.timeout_ms)
                            .range(0..=600_000)
                            .speed(100),
                    );
                });
                if step.is_regex
                    && !step.expect.is_empty()
                    && let Err(e) =
                        vaultcrt_term::keywords::validate_pattern(&step.expect, true, true)
                {
                    ui.colored_label(
                        Color32::from_rgb(220, 90, 90),
                        format!("Invalid regex (step will never match): {e}"),
                    );
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(i > 0, egui::Button::new("Up").small())
                        .clicked()
                    {
                        op = Some((i, -1));
                    }
                    if ui.small_button("Down").clicked() {
                        op = Some((i, 1));
                    }
                    if ui.small_button("Delete").clicked() {
                        op = Some((i, 3));
                    }
                });
            });
        });
    }
    if let Some((i, code)) = op {
        let steps = &mut form.logon_actions;
        match code {
            -1 if i > 0 => steps.swap(i, i - 1),
            1 if i + 1 < steps.len() => steps.swap(i, i + 1),
            3 if i < steps.len() => {
                steps.remove(i);
            }
            _ => {}
        }
    }
    if ui.button("Add Step").clicked() {
        form.logon_actions
            .push(vaultcrt_core::config::LogonAction::default());
    }
}

fn jump_hosts_ui(
    ui: &mut egui::Ui,
    form: &mut SessionForm,
    tree: &SessionTree,
    editing_id: Option<Uuid>,
) {
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new("JumpHosts (ProxyJump)").strong());
        let browse_label = if form.browse_jumps_open {
            "Hide Session Browser"
        } else {
            "Browse Sessions..."
        };
        if ui.button(browse_label).clicked() {
            form.browse_jumps_open = !form.browse_jumps_open;
        }
    });

    if form.jump_hosts.is_empty() {
        ui.label(
            RichText::new("Direct connection (no JumpHosts configured)")
                .small()
                .weak(),
        );
    } else {
        let mut move_up: Option<usize> = None;
        let mut move_down: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let len = form.jump_hosts.len();

        for (i, entry) in form.jump_hosts.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(format!("{}.", i + 1));
                match entry {
                    JumpHostEntry::Session { session_id } => {
                        if let Some(path) = tree.node_path(*session_id) {
                            let summary = tree
                                .resolve_session(*session_id)
                                .map(|(_, cfg)| {
                                    if cfg.username.trim().is_empty() {
                                        format!("{}:{}", cfg.host.trim(), cfg.port)
                                    } else {
                                        format!(
                                            "{}@{}:{}",
                                            cfg.username.trim(),
                                            cfg.host.trim(),
                                            cfg.port
                                        )
                                    }
                                })
                                .unwrap_or_default();
                            ui.label(format!("[Session] {path} ({summary})"));
                        } else {
                            ui.colored_label(
                                Color32::from_rgb(220, 90, 90),
                                format!("[Missing Session {session_id}]"),
                            );
                        }
                    }
                    JumpHostEntry::Spec { spec } => {
                        ui.label(format!("[Spec] {spec}"));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("X").on_hover_text("Remove hop").clicked() {
                        remove_idx = Some(i);
                    }
                    if ui
                        .add_enabled(i + 1 < len, egui::Button::new("Down").small())
                        .clicked()
                    {
                        move_down = Some(i);
                    }
                    if ui
                        .add_enabled(i > 0, egui::Button::new("Up").small())
                        .clicked()
                    {
                        move_up = Some(i);
                    }
                });
            });
        }
        if let Some(i) = remove_idx {
            form.jump_hosts.remove(i);
        } else if let Some(i) = move_up
            && i > 0
        {
            form.jump_hosts.swap(i - 1, i);
        } else if let Some(i) = move_down
            && i + 1 < form.jump_hosts.len()
        {
            form.jump_hosts.swap(i, i + 1);
        }
    }

    ui.horizontal(|ui| {
        ui.label("Jump chain:");
        if !form.jump_hosts.is_empty() && ui.small_button("Edit as text").clicked() {
            form.shorthand.jump = sh::format_jump_chain(&form.jump_hosts, tree);
        }
    });
    if let Some(hops) = sui::jump_chain_line(ui, &mut form.shorthand.jump, tree, editing_id) {
        form.shorthand.clear_jumps = hops.is_empty();
        form.jump_hosts = hops;
        form.proxy_jump.clear();
    }

    // Add raw OpenSSH spec row
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(&mut form.raw_jump_input)
                .hint_text("user@host:port or ssh_config alias")
                .desired_width(270.0),
        );
        let add_clicked = ui
            .add_enabled(
                !form.raw_jump_input.trim().is_empty(),
                egui::Button::new("+ Add Spec"),
            )
            .clicked()
            || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if add_clicked {
            let trimmed = form.raw_jump_input.trim();
            if !trimmed.is_empty() {
                for tok in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    form.jump_hosts.push(JumpHostEntry::Spec {
                        spec: tok.to_string(),
                    });
                }
                form.raw_jump_input.clear();
            }
        }
    });

    // Inline Session Browser for picking existing SSH2 sessions as JumpHosts
    if form.browse_jumps_open {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Select Saved SSH Session:").strong());
                ui.add(
                    egui::TextEdit::singleline(&mut form.browse_jumps_filter)
                        .hint_text("Filter sessions...")
                        .desired_width(180.0),
                );
            });
            let filter_lower = form.browse_jumps_filter.trim().to_lowercase();
            let candidates: Vec<(Uuid, String, String)> = tree
                .ssh_session_choices()
                .into_iter()
                .filter(|(cid, path, summary)| {
                    if editing_id == Some(*cid) {
                        return false;
                    }
                    if tree.would_create_jump_cycle(editing_id, *cid) {
                        return false;
                    }
                    if filter_lower.is_empty() {
                        return true;
                    }
                    path.to_lowercase().contains(&filter_lower)
                        || summary.to_lowercase().contains(&filter_lower)
                })
                .collect();

            if candidates.is_empty() {
                ui.label(
                    RichText::new("No eligible saved SSH2 sessions available.")
                        .small()
                        .weak(),
                );
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("jump_session_browser_scroll")
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for (cid, path, summary) in candidates {
                            let label = format!("{path}  ({summary})");
                            if ui.selectable_label(false, label).clicked() {
                                form.jump_hosts
                                    .push(JumpHostEntry::Session { session_id: cid });
                            }
                        }
                    });
            }
        });
    }

    // Live chain preview
    if !form.jump_hosts.is_empty() {
        let preview_cfg = SessionConfig {
            jump_hosts: form.jump_hosts.clone(),
            ..SessionConfig::default()
        };
        match tree.resolve_jump_chain(editing_id, &preview_cfg) {
            Ok(steps) => {
                let mut parts: Vec<String> = steps
                    .into_iter()
                    .map(|s| match s {
                        ResolvedJumpStep::SessionHop {
                            label,
                            host,
                            port,
                            username,
                            ..
                        } => {
                            if let Some(u) = username {
                                format!("{label} ({u}@{host}:{port})")
                            } else {
                                format!("{label} ({host}:{port})")
                            }
                        }
                        ResolvedJumpStep::RawSpec(spec) => spec,
                    })
                    .collect();
                let target_label = if form.name.trim().is_empty() {
                    "target".to_string()
                } else {
                    form.name.trim().to_string()
                };
                parts.push(target_label);
                ui.label(
                    RichText::new(format!("Chain: {}", parts.join(" -> ")))
                        .small()
                        .color(Color32::from_rgb(120, 200, 140)),
                );
            }
            Err(e) => {
                ui.colored_label(
                    Color32::from_rgb(220, 90, 90),
                    format!("JumpHost error: {e}"),
                );
            }
        }
    }
}

fn forwards_ui(ui: &mut egui::Ui, rows: &mut Vec<ForwardRow>, draft: &mut String) {
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Port Forwarding").strong());
        if ui.button("+ SOCKS5 (-D)").clicked() {
            rows.push(ForwardRow::default());
        }
        if ui.button("+ Local (-L)").clicked() {
            rows.push(ForwardRow {
                kind: ForwardKind::Local,
                bind_port: String::new(),
                target_host: "localhost".into(),
                ..Default::default()
            });
        }
        if ui.button("+ Remote (-R)").clicked() {
            rows.push(ForwardRow {
                kind: ForwardKind::Remote,
                bind_port: String::new(),
                target_host: "localhost".into(),
                ..Default::default()
            });
        }
    });
    if let Some(f) = sui::forward_line(ui, draft) {
        rows.push(ForwardRow::from_forward(&f));
    }
    if rows.is_empty() {
        ui.label(RichText::new("No port forwards. A SOCKS5 (-D) forward opens a local proxy through this SSH session.").small().weak());
        return;
    }
    let mut remove = None;
    ui.label(
        RichText::new(
            "Bind host accepts several local addresses separated by commas (e.g. 127.0.0.1, ::1), like repeating -L/-R/-D; each is saved as its own forward. Blank means 127.0.0.1.",
        )
        .small()
        .weak(),
    );
    let mut warnings: Vec<&'static str> = Vec::new();
    egui::Grid::new("session_forwards_grid")
        .num_columns(8)
        .spacing([6.0, 4.0])
        .striped(true)
        .show(ui, |ui| {
            ui.label("On");
            ui.label("Type");
            ui.label("Bind host");
            ui.label("Listen port");
            ui.label("Destination host");
            ui.label("Dest. port");
            ui.label("Non-loopback");
            ui.label("");
            ui.end_row();
            for (i, row) in rows.iter_mut().enumerate() {
                ui.checkbox(&mut row.enabled, "");
                egui::ComboBox::from_id_salt(("fwd_kind", i))
                    .selected_text(forward_kind_label(row.kind))
                    .show_ui(ui, |ui| {
                        for k in [
                            ForwardKind::Dynamic,
                            ForwardKind::Local,
                            ForwardKind::Remote,
                        ] {
                            ui.selectable_value(&mut row.kind, k, forward_kind_label(k));
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut row.bind_host)
                        .desired_width(120.0)
                        .hint_text("127.0.0.1 or 127.0.0.1, ::1"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut row.bind_port)
                        .desired_width(60.0)
                        .hint_text(if row.kind == ForwardKind::Dynamic {
                            "1080"
                        } else {
                            "port"
                        }),
                );
                if row.kind == ForwardKind::Dynamic {
                    ui.label(RichText::new("(chosen by SOCKS client)").small().weak());
                    ui.label("");
                } else {
                    ui.add(egui::TextEdit::singleline(&mut row.target_host).desired_width(120.0));
                    ui.add(egui::TextEdit::singleline(&mut row.target_port).desired_width(60.0));
                }
                if forward_row_shows_non_loopback_opt_in(row) {
                    ui.checkbox(&mut row.allow_non_loopback, "Allow")
                        .on_hover_text(
                            "Allow this listener to bind a non-loopback address (off by default).",
                        );
                    if row.allow_non_loopback {
                        let w =
                            non_loopback_warning_auth(row.kind, forward_row_has_socks_auth(row));
                        if !warnings.contains(&w) {
                            warnings.push(w);
                        }
                    }
                } else {
                    ui.label("");
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
                ui.end_row();
                if row.kind == ForwardKind::Dynamic {
                    socks_auth_row_ui(ui, i, row);
                }
            }
        });
    if let Some(i) = remove {
        rows.remove(i);
    }
    for w in warnings {
        ui.label(
            RichText::new(w)
                .small()
                .color(Color32::from_rgb(230, 170, 60)),
        );
    }
    let refused = rows
        .iter()
        .filter(|r| forward_row_shows_non_loopback_opt_in(r) && !r.allow_non_loopback && r.enabled)
        .count();
    if refused > 0 {
        ui.label(
            RichText::new(format!(
                "{refused} enabled forward(s) bind a non-loopback address without 'Allow'; they will be refused when started."
            ))
            .small()
            .weak(),
        );
    }
}

/// Optional RFC 1929 username/password controls shown under each `-D` row.
fn socks_auth_row_ui(ui: &mut egui::Ui, i: usize, row: &mut ForwardRow) {
    ui.label("");
    ui.label(RichText::new("SOCKS5 auth").small().weak())
        .on_hover_text(
            "Optional RFC 1929 username/password authentication for this SOCKS5 proxy. Leave the username blank for no authentication.",
        );
    ui.horizontal(|ui| {
        ui.label(RichText::new("User").small());
        ui.add(
            egui::TextEdit::singleline(&mut row.socks_username)
                .id_salt(("fwd_socks_user", i))
                .desired_width(90.0)
                .hint_text("(none)"),
        );
    });
    let stored = row
        .socks_password_secret_ref
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());
    ui.horizontal(|ui| {
        ui.label(RichText::new("Password").small());
        ui.add(
            egui::TextEdit::singleline(&mut row.socks_password)
                .id_salt(("fwd_socks_pass", i))
                .password(true)
                .desired_width(150.0)
                .hint_text(if stored {
                    "(stored in vault; blank to keep)"
                } else {
                    "(none)"
                }),
        );
    });
    ui.horizontal(|ui| {
        if forward_row_has_socks_auth(row)
            && ui
                .small_button("Clear auth")
                .on_hover_text(
                    "Remove SOCKS5 authentication from this forward (the stored password is deleted on save).",
                )
                .clicked()
        {
            row.socks_username.clear();
            zeroize::Zeroize::zeroize(&mut row.socks_password);
            row.socks_password_secret_ref = None;
        }
    });
    ui.label("");
    ui.label("");
    ui.label("");
    ui.end_row();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_form_html_colors_validate_normalize_and_inherit() {
        let mut f = SessionForm {
            name: "web".into(),
            host: "10.0.0.1".into(),
            ..Default::default()
        };
        let (_, o) = f.to_overrides(&SessionOverride::default()).unwrap();
        assert_eq!(o.foreground_color, None);
        assert_eq!(o.background_color, None);

        f.foreground_color = " #D8DEE9 ".into();
        f.background_color = "Navy".into();
        let (_, o) = f.to_overrides(&SessionOverride::default()).unwrap();
        assert_eq!(o.foreground_color.as_deref(), Some("#d8dee9"));
        assert_eq!(o.background_color.as_deref(), Some("#000080"));
        let back = SessionForm::from_session("web", &o);
        assert_eq!(back.foreground_color, "#d8dee9");
        assert_eq!(back.background_color, "#000080");

        f.background_color = "#0f8".into();
        let (_, o) = f.to_overrides(&SessionOverride::default()).unwrap();
        assert_eq!(o.background_color.as_deref(), Some("#00ff88"));

        f.foreground_color = "not-a-color".into();
        assert!(
            f.to_overrides(&SessionOverride::default())
                .unwrap_err()
                .contains("Foreground color")
        );
        f.foreground_color.clear();
        f.background_color = "#12345".into();
        assert!(
            f.to_overrides(&SessionOverride::default())
                .unwrap_err()
                .contains("Background color")
        );
    }

    #[test]
    fn session_form_validation_and_override_conversion() {
        let mut f = SessionForm::default();
        assert!(f.to_overrides(&SessionOverride::default()).is_err());
        f.name = "edge".into();
        assert!(
            f.to_overrides(&SessionOverride::default())
                .unwrap_err()
                .contains("Hostname")
        );
        f.host = "10.1.1.1".into();
        f.port = "abc".into();
        assert!(f.to_overrides(&SessionOverride::default()).is_err());
        f.port = "2200".into();
        f.username = "ops".into();
        let base = SessionOverride {
            keepalive_secs: Some(15),
            ..Default::default()
        };
        let (name, o) = f.to_overrides(&base).unwrap();
        assert_eq!(name, "edge");
        assert_eq!(o.port, Some(2200));
        assert_eq!(o.username.as_deref(), Some("ops"));
        assert_eq!(o.keepalive_secs, Some(15), "unrelated overrides preserved");
    }

    #[test]
    fn move_node_refuses_cycles() {
        let mut tree = SessionTree::default();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        tree.insert_node(
            None,
            SessionNode::Folder {
                id: a,
                name: "A".into(),
                defaults: Default::default(),
                children: vec![],
            },
        );
        tree.insert_node(
            Some(a),
            SessionNode::Folder {
                id: b,
                name: "B".into(),
                defaults: Default::default(),
                children: vec![],
            },
        );
        move_node(&mut tree, a, Some(b));
        assert_eq!(tree.parent_of(a), Some(None));
        move_node(&mut tree, b, None);
        assert_eq!(tree.parent_of(b), Some(None));
    }

    #[test]
    fn session_form_round_trips_socks5_and_validates_forwards() {
        let mut f = SessionForm {
            name: "proxy".into(),
            host: "jump.example".into(),
            ..Default::default()
        };
        f.forwards.push(ForwardRow {
            bind_host: "127.0.0.1".into(),
            bind_port: "1080".into(),
            ..Default::default()
        });
        f.forwards.push(ForwardRow {
            kind: ForwardKind::Local,
            bind_host: "".into(),
            bind_port: "8080".into(),
            target_host: "intranet".into(),
            target_port: "80".into(),
            enabled: false,
            allow_non_loopback: false,
            ..Default::default()
        });
        let (_, o) = f.to_overrides(&SessionOverride::default()).unwrap();
        let fw = o.forwards.clone().unwrap();
        assert_eq!(fw.len(), 2);
        assert_eq!(fw[0].kind, ForwardKind::Dynamic);
        assert_eq!(fw[0].bind_port, 1080);
        assert_eq!(fw[0].describe(), "-D 127.0.0.1:1080 (SOCKS5)");
        assert_eq!(fw[1].bind_host, "127.0.0.1");
        assert!(!fw[1].enabled);

        let back = SessionForm::from_session("proxy", &o);
        assert_eq!(
            back.forwards,
            f.forwards
                .iter()
                .map(|r| {
                    let mut r = r.clone();
                    if r.bind_host.is_empty() {
                        r.bind_host = "127.0.0.1".into();
                    }
                    r
                })
                .collect::<Vec<_>>()
        );

        // TOML persistence keeps bind_host.
        let text = toml_roundtrip(&fw);
        assert!(text.contains("bind_host"));

        let mut bad = f.clone();
        bad.forwards[0].bind_port = "0".into();
        assert!(
            bad.to_overrides(&SessionOverride::default())
                .unwrap_err()
                .contains("listen port")
        );
        let mut bad = f.clone();
        bad.forwards[1].target_port = "".into();
        assert!(
            bad.to_overrides(&SessionOverride::default())
                .unwrap_err()
                .contains("destination port")
        );

        // Untouched sessions keep inheriting forwards.
        let plain = SessionForm {
            name: "x".into(),
            host: "h".into(),
            ..Default::default()
        };
        assert_eq!(
            plain
                .to_overrides(&SessionOverride::default())
                .unwrap()
                .1
                .forwards,
            None
        );
    }

    fn toml_roundtrip(fw: &[PortForward]) -> String {
        let o = SessionOverride {
            forwards: Some(fw.to_vec()),
            ..Default::default()
        };
        let text = toml::to_string(&o).unwrap();
        let back: SessionOverride = toml::from_str(&text).unwrap();
        assert_eq!(back.forwards.as_deref(), Some(fw));
        text
    }
}
