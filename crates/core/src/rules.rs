//! Runtime conditional rules and native check definitions for VaultCRT sessions.
//!
//! See `docs/conditional-rules-design.md` for the full specification of rule levels,
//! inheritance, precedence, native conditions, security limits, and `Match` mapping.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::{SessionConfig, SessionOverride};

/// Default per-check timeout in milliseconds for remote rule checks.
pub const DEFAULT_RULE_CHECK_TIMEOUT_MS: u64 = 2000;
/// Minimum allowed per-check timeout in milliseconds.
pub const MIN_RULE_CHECK_TIMEOUT_MS: u64 = 250;
/// Maximum allowed per-check timeout in milliseconds.
pub const MAX_RULE_CHECK_TIMEOUT_MS: u64 = 10_000;
/// Overall time budget in milliseconds for evaluating all rules on one connection attempt.
pub const RULE_EVAL_BUDGET_MS: u64 = 10_000;
/// Maximum number of rules evaluated on one connection attempt.
pub const MAX_RULES_PER_ATTEMPT: usize = 64;
/// Maximum number of unique remote checks allowed on one connection attempt.
pub const MAX_REMOTE_CHECKS_PER_ATTEMPT: usize = 16;
/// Maximum nesting depth for combining forms (`all`, `any`, `not`).
pub const MAX_CONDITION_DEPTH: usize = 4;
/// Default timeout in milliseconds for `Match exec` commands when execution is opted in.
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 5000;

/// Clamps `rule_check_timeout_ms` to the valid range (250..=10000 ms).
pub fn clamp_rule_check_timeout_ms(ms: u64) -> u64 {
    ms.clamp(MIN_RULE_CHECK_TIMEOUT_MS, MAX_RULE_CHECK_TIMEOUT_MS)
}

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// What to do when a check cannot be completed due to an error (invalid host name,
/// local resolver error, etc.) rather than a normal negative result (timeout or refused).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnCheckError {
    #[default]
    ConditionFalse,
    SkipRule,
    FailConnect,
}

impl OnCheckError {
    pub fn label(self) -> &'static str {
        match self {
            Self::ConditionFalse => "Treat as false",
            Self::SkipRule => "Skip rule (warn)",
            Self::FailConnect => "Fail connection",
        }
    }
}

/// Connection purpose for the `session_type` native condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSessionType {
    Shell,
    Sftp,
}

impl RuleSessionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Sftp => "sftp",
        }
    }
}

/// Provenance for rules imported from external formats such as `ssh_config`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSource {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criteria: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_command: Option<String>,
}

/// An `ssh_config` directive that VaultCRT does not natively map yet, kept read-only on
/// the session and written back on export.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmappedSshOption {
    pub key: String,
    pub value: String,
}

/// Condition evaluated at connect time to decide whether a [`ConditionalRule`] applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCondition {
    /// True when a TCP connection to `host:port` succeeds within the timeout.
    TcpReachable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when a TCP connection to any listed port on `host` succeeds within the timeout.
    HostReachable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ports: Vec<u16>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when `name` resolves to at least one IP address (IP literals are always true).
    DnsResolves {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when at least one active local interface has an address inside one of `cidrs`.
    LocalNetwork {
        #[serde(default)]
        cidrs: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when an active network interface matching `name` (exact or trailing `*`) is up.
    InterfaceUp {
        name: String,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when the local OS user matches one of `names`.
    LocalUser {
        #[serde(default)]
        names: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when the connection is being opened for one of `types` (`shell` or `sftp`).
    SessionType {
        #[serde(default)]
        types: Vec<RuleSessionType>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// True when local environment variable `name` is set (and equals `value` if provided).
    EnvPresent {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// Imported or user-defined `Match exec` command. Off by default unless opted in.
    Exec {
        command: String,
        /// Per-rule opt-in to execute this command (default `false`).
        #[serde(default, skip_serializing_if = "is_false")]
        allow_exec: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// Imported `Match` criterion that cannot be evaluated as a native check yet
    /// (for example `canonical`, `final`, `command`, or `tagged`).
    Unsupported {
        criterion: String,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    /// Logical AND of nested conditions.
    All(Vec<RuleCondition>),
    /// Logical OR of nested conditions.
    Any(Vec<RuleCondition>),
    /// Logical NOT of a nested condition.
    Not(Box<RuleCondition>),
}

impl Default for RuleCondition {
    fn default() -> Self {
        Self::TcpReachable {
            host: None,
            port: None,
            negate: false,
        }
    }
}

impl RuleCondition {
    /// Returns the nesting depth of combining forms (`0` for a leaf condition).
    pub fn depth(&self) -> usize {
        match self {
            Self::All(items) | Self::Any(items) => {
                1 + items.iter().map(Self::depth).max().unwrap_or(0)
            }
            Self::Not(inner) => 1 + inner.depth(),
            _ => 0,
        }
    }

    /// True if this condition or any nested condition performs a remote network/DNS check.
    pub fn has_remote_check(&self) -> bool {
        match self {
            Self::TcpReachable { .. } | Self::HostReachable { .. } | Self::DnsResolves { .. } => {
                true
            }
            Self::All(items) | Self::Any(items) => items.iter().any(Self::has_remote_check),
            Self::Not(inner) => inner.has_remote_check(),
            _ => false,
        }
    }

    /// True if this condition or any nested condition is an `Exec` check.
    pub fn has_exec(&self) -> bool {
        match self {
            Self::Exec { .. } => true,
            Self::All(items) | Self::Any(items) => items.iter().any(Self::has_exec),
            Self::Not(inner) => inner.has_exec(),
            _ => false,
        }
    }

    /// Human-readable summary for logs, tooltips, and the Rules editor.
    pub fn describe(&self) -> String {
        let neg = |n: bool| if n { "NOT " } else { "" };
        match self {
            Self::TcpReachable { host, port, negate } => {
                let h = host.as_deref().unwrap_or("<session host>");
                let p = port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "<session port>".into());
                format!("{}tcp_reachable({h}:{p})", neg(*negate))
            }
            Self::HostReachable {
                host,
                ports,
                negate,
            } => {
                let h = host.as_deref().unwrap_or("<session host>");
                let ps = if ports.is_empty() {
                    "<session port>".into()
                } else {
                    ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                format!("{}host_reachable({h}:[{ps}])", neg(*negate))
            }
            Self::DnsResolves { name, negate } => {
                let n = name.as_deref().unwrap_or("<session host>");
                format!("{}dns_resolves({n})", neg(*negate))
            }
            Self::LocalNetwork { cidrs, negate } => {
                format!("{}local_network({})", neg(*negate), cidrs.join(", "))
            }
            Self::InterfaceUp { name, negate } => {
                format!("{}interface_up({name})", neg(*negate))
            }
            Self::LocalUser { names, negate } => {
                format!("{}local_user({})", neg(*negate), names.join(", "))
            }
            Self::SessionType { types, negate } => {
                let ts = types
                    .iter()
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{}session_type({ts})", neg(*negate))
            }
            Self::EnvPresent {
                name,
                value,
                negate,
            } => {
                if value.is_some() {
                    format!("{}env_present({name}=<redacted>)", neg(*negate))
                } else {
                    format!("{}env_present({name})", neg(*negate))
                }
            }
            Self::Exec {
                command,
                allow_exec,
                negate,
            } => {
                let opt = if *allow_exec { "enabled" } else { "opt-in off" };
                format!("{}exec(\"{command}\") [{opt}]", neg(*negate))
            }
            Self::Unsupported { criterion, negate } => {
                format!("{}unsupported({criterion})", neg(*negate))
            }
            Self::All(items) => {
                let parts = items
                    .iter()
                    .map(Self::describe)
                    .collect::<Vec<_>>()
                    .join(" AND ");
                format!("all({parts})")
            }
            Self::Any(items) => {
                let parts = items
                    .iter()
                    .map(Self::describe)
                    .collect::<Vec<_>>()
                    .join(" OR ");
                format!("any({parts})")
            }
            Self::Not(inner) => format!("not({})", inner.describe()),
        }
    }
}

/// One conditional rule attached to `Default`, a folder, or a session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConditionalRule {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub when: RuleCondition,
    #[serde(default)]
    pub set: Box<SessionOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub warn_on_check_failure: bool,
    #[serde(default)]
    pub on_check_error: OnCheckError,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<RuleSource>,
}

impl Default for ConditionalRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            when: RuleCondition::default(),
            set: Box::new(SessionOverride::default()),
            timeout_ms: None,
            warn_on_check_failure: false,
            on_check_error: OnCheckError::default(),
            source: None,
        }
    }
}

impl ConditionalRule {
    /// Display name for logs and dialogs, falling back to a description of the condition.
    pub fn display_name(&self) -> String {
        let trimmed = self.name.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            self.when.describe()
        }
    }
}

/// One level in the inheritance hierarchy, ordered most-specific first (Session -> Folder -> Default).
#[derive(Clone, Debug)]
pub struct RuleLevel {
    pub label: String,
    pub rules: Vec<ConditionalRule>,
    /// Stored override at this level (`None` for `Default`), used to enforce §2.3 precedence:
    /// a value stored at a more specific level wins over rules from less specific levels.
    pub stored_override: Option<SessionOverride>,
}

/// Record of how one matched rule affected the resolved `SessionConfig`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleApplicationEntry {
    pub level: String,
    pub rule_name: String,
    pub applied_fields: Vec<&'static str>,
    pub ignored_fields: Vec<&'static str>,
}

/// Returns the list of field names explicitly set (`Some(...)`) on a `SessionOverride`
/// (excluding `rules` and `rules_inherit`, which cannot be nested).
pub fn override_set_fields(ov: &SessionOverride) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if ov.protocol.is_some() {
        fields.push("protocol");
    }
    if ov.host.is_some() {
        fields.push("host");
    }
    if ov.port.is_some() {
        fields.push("port");
    }
    if ov.username.is_some() {
        fields.push("username");
    }
    if ov.emulation.is_some() {
        fields.push("emulation");
    }
    if ov.color_scheme.is_some() {
        fields.push("color_scheme");
    }
    if ov.font_family.is_some() {
        fields.push("font_family");
    }
    if ov.font_size.is_some() {
        fields.push("font_size");
    }
    if ov.foreground_color.is_some() {
        fields.push("foreground_color");
    }
    if ov.background_color.is_some() {
        fields.push("background_color");
    }
    if ov.scrollback_lines.is_some() {
        fields.push("scrollback_lines");
    }
    if ov.auth_method.is_some() {
        fields.push("auth_method");
    }
    if ov.identity_file.is_some() {
        fields.push("identity_file");
    }
    if ov.proxy_jump.is_some() {
        fields.push("proxy_jump");
    }
    if ov.jump_hosts.is_some() {
        fields.push("jump_hosts");
    }
    if ov.keepalive_secs.is_some() {
        fields.push("keepalive_secs");
    }
    if ov.credential_ref.is_some() {
        fields.push("credential_ref");
    }
    if ov.forwards.is_some() {
        fields.push("forwards");
    }
    if ov.log_file.is_some() {
        fields.push("log_file");
    }
    if ov.logging.is_some() {
        fields.push("logging");
    }
    if ov.highlight_set.is_some() {
        fields.push("highlight_set");
    }
    if ov.logon_actions.is_some() {
        fields.push("logon_actions");
    }
    if ov.allow_legacy_ssh_algorithms.is_some() {
        fields.push("allow_legacy_ssh_algorithms");
    }
    if ov.reuse_auth_on_jump_hosts.is_some() {
        fields.push("reuse_auth_on_jump_hosts");
    }
    if ov.certificate_file.is_some() {
        fields.push("certificate_file");
    }
    if ov.ssh_connect_timeout_secs.is_some() {
        fields.push("ssh_connect_timeout_secs");
    }
    if ov.auto_reconnect.is_some() {
        fields.push("auto_reconnect");
    }
    if ov.auto_reconnect_max_attempts.is_some() {
        fields.push("auto_reconnect_max_attempts");
    }
    if ov.forward_agent.is_some() {
        fields.push("forward_agent");
    }
    if ov.anti_idle.is_some() {
        fields.push("anti_idle");
    }
    if ov.anti_idle_interval_secs.is_some() {
        fields.push("anti_idle_interval_secs");
    }
    if ov.anti_idle_string.is_some() {
        fields.push("anti_idle_string");
    }
    if ov.environment.is_some() {
        fields.push("environment");
    }
    if ov.ssh_algorithms.is_some() {
        fields.push("ssh_algorithms");
    }
    if ov.unmapped_ssh_options.is_some() {
        fields.push("unmapped_ssh_options");
    }
    fields
}

/// Applies only the unclaimed fields of `ov` onto `cfg`, claiming each applied field.
fn apply_unclaimed_fields(
    ov: &SessionOverride,
    cfg: &mut SessionConfig,
    claimed: &mut HashSet<&'static str>,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut applied = Vec::new();
    let mut ignored = Vec::new();
    let mut filtered = SessionOverride::default();

    macro_rules! check_field {
        ($field:ident, $name:literal) => {
            if ov.$field.is_some() {
                if claimed.insert($name) {
                    filtered.$field = ov.$field.clone();
                    applied.push($name);
                } else {
                    ignored.push($name);
                }
            }
        };
    }

    check_field!(protocol, "protocol");
    check_field!(host, "host");
    check_field!(port, "port");
    check_field!(username, "username");
    check_field!(emulation, "emulation");
    check_field!(color_scheme, "color_scheme");
    check_field!(font_family, "font_family");
    check_field!(font_size, "font_size");
    check_field!(foreground_color, "foreground_color");
    check_field!(background_color, "background_color");
    check_field!(scrollback_lines, "scrollback_lines");
    check_field!(auth_method, "auth_method");
    check_field!(identity_file, "identity_file");
    check_field!(proxy_jump, "proxy_jump");
    check_field!(jump_hosts, "jump_hosts");
    check_field!(keepalive_secs, "keepalive_secs");
    check_field!(credential_ref, "credential_ref");
    check_field!(forwards, "forwards");
    check_field!(log_file, "log_file");
    check_field!(logging, "logging");
    check_field!(highlight_set, "highlight_set");
    check_field!(logon_actions, "logon_actions");
    check_field!(allow_legacy_ssh_algorithms, "allow_legacy_ssh_algorithms");
    check_field!(reuse_auth_on_jump_hosts, "reuse_auth_on_jump_hosts");
    check_field!(certificate_file, "certificate_file");
    check_field!(ssh_connect_timeout_secs, "ssh_connect_timeout_secs");
    check_field!(auto_reconnect, "auto_reconnect");
    check_field!(auto_reconnect_max_attempts, "auto_reconnect_max_attempts");
    check_field!(forward_agent, "forward_agent");
    check_field!(anti_idle, "anti_idle");
    check_field!(anti_idle_interval_secs, "anti_idle_interval_secs");
    check_field!(anti_idle_string, "anti_idle_string");
    check_field!(environment, "environment");
    check_field!(ssh_algorithms, "ssh_algorithms");
    check_field!(unmapped_ssh_options, "unmapped_ssh_options");

    if !applied.is_empty() {
        *cfg = filtered.apply_onto(cfg.clone());
    }
    (applied, ignored)
}

/// Applies matched rules onto `baseline` following the precedence in
/// `docs/conditional-rules-design.md` §2.3:
///
/// `session rules -> session stored values -> innermost folder rules -> innermost folder defaults -> ... -> Default rules`.
///
/// `levels` must be ordered most-specific first, and `matched_per_level[i]` holds the indices
/// of matching rules inside `levels[i].rules` in stored order.
pub fn apply_matched_rules(
    baseline: &SessionConfig,
    levels: &[RuleLevel],
    matched_per_level: &[Vec<usize>],
) -> (SessionConfig, Vec<RuleApplicationEntry>) {
    let mut result = baseline.clone();
    let mut claimed: HashSet<&'static str> = HashSet::new();
    let mut entries = Vec::new();

    for (level_idx, level) in levels.iter().enumerate() {
        if let Some(matched) = matched_per_level.get(level_idx) {
            for &rule_idx in matched {
                if let Some(rule) = level.rules.get(rule_idx) {
                    let (applied, ignored) =
                        apply_unclaimed_fields(&rule.set, &mut result, &mut claimed);
                    entries.push(RuleApplicationEntry {
                        level: level.label.clone(),
                        rule_name: rule.display_name(),
                        applied_fields: applied,
                        ignored_fields: ignored,
                    });
                }
            }
        }
        // Any field explicitly stored at this level prevents less-specific rules from overriding it.
        if let Some(ref stored) = level.stored_override {
            for field in override_set_fields(stored) {
                claimed.insert(field);
            }
            // Note: `proxy_jump` and `jump_hosts` both control the jump chain; if either is
            // explicitly stored at this level, claim both so a parent rule cannot override jumps.
            if stored.jump_hosts.is_some() || stored.proxy_jump.is_some() {
                claimed.insert("jump_hosts");
                claimed.insert("proxy_jump");
            }
        }
    }

    (result, entries)
}

/// Returns `true` if an environment variable name looks like it may hold a secret
/// and must not be read by `env_present` rules (design doc §3.2 & §8).
pub fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const PATTERNS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "CREDENTIAL",
        "API_KEY",
        "APIKEY",
        "AUTH_KEY",
        "ACCESS_KEY",
        "SSH_KEY",
        "COOKIE",
        "PASSPHRASE",
    ];
    PATTERNS.iter().any(|p| upper.contains(p))
}

/// Returns `true` if `ip` falls inside `cidr` (IPv4 or IPv6 CIDR notation, or a bare IP).
pub fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let cidr = cidr.trim();
    let (addr_str, prefix_opt) = match cidr.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (cidr, None),
    };
    let Ok(net) = addr_str.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

/// Returns `true` if `ip` is a non-link-local, non-unspecified unicast address
/// suitable for considering an interface connected.
pub fn is_assigned_non_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_link_local() && !v4.is_broadcast() && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_unspecified() && !is_link_local && !v6.is_multicast()
        }
    }
}

/// Matches an OS interface name against an exact name or trailing `*` prefix pattern
/// (for example `tun*` matches `tun0`).
pub fn iface_name_matches(pattern: &str, iface: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        iface.starts_with(prefix)
    } else {
        iface == pattern
    }
}

/// Recognizes simple probe commands from imported `Match exec` rules and suggests an
/// equivalent native [`RuleCondition`] (design doc §7).
pub fn suggest_native_from_exec(command: &str) -> Option<RuleCondition> {
    let mut s = command.trim();
    let mut negate = false;
    if let Some(rest) = s.strip_prefix('!') {
        negate = true;
        s = rest.trim();
    }
    if let Some(prefix) = s.strip_suffix("|| exit 1") {
        s = prefix.trim();
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    match parts[0] {
        // nc -z [-w N] HOST PORT  or  nc -zw N HOST PORT
        "nc" | "ncat" => {
            let mut has_z = false;
            let mut positional = Vec::new();
            let mut i = 1;
            while i < parts.len() {
                let p = parts[i];
                if p == "-z" {
                    has_z = true;
                } else if p == "-w" {
                    i += 1; // skip timeout value
                } else if let Some(flags) = p.strip_prefix('-') {
                    if flags.contains('z') {
                        has_z = true;
                    }
                    if flags.ends_with('w') {
                        i += 1; // skip timeout value
                    }
                } else {
                    positional.push(p);
                }
                i += 1;
            }
            if has_z && positional.len() == 2 {
                let port = positional[1].parse::<u16>().ok()?;
                return Some(RuleCondition::TcpReachable {
                    host: Some(positional[0].to_string()),
                    port: Some(port),
                    negate,
                });
            }
            None
        }
        // ping -c 1 [-W N] HOST
        "ping" => {
            let mut host = None;
            let mut i = 1;
            while i < parts.len() {
                let p = parts[i];
                if matches!(p, "-c" | "-W" | "-w" | "-t" | "-n") {
                    i += 2;
                    continue;
                }
                if !p.starts_with('-') {
                    host = Some(p.to_string());
                }
                i += 1;
            }
            host.map(|h| RuleCondition::HostReachable {
                host: Some(h),
                ports: Vec::new(),
                negate,
            })
        }
        // ip link show IFACE / ip addr show IFACE
        "ip" if parts.len() >= 4
            && (parts[1] == "link" || parts[1] == "addr" || parts[1] == "address")
            && parts[2] == "show" =>
        {
            let iface = if parts[3] == "dev" {
                parts.get(4).copied()?
            } else {
                parts[3]
            };
            Some(RuleCondition::InterfaceUp {
                name: iface.to_string(),
                negate,
            })
        }
        // test -d /sys/class/net/IFACE
        "test" if parts.len() == 3 && (parts[1] == "-d" || parts[1] == "-e") => {
            let iface = parts[2].strip_prefix("/sys/class/net/")?;
            let iface = iface.trim_end_matches('/');
            if iface.is_empty() || iface.contains('/') {
                return None;
            }
            Some(RuleCondition::InterfaceUp {
                name: iface.to_string(),
                negate,
            })
        }
        // getent hosts NAME
        "getent" if parts.len() == 3 && (parts[1] == "hosts" || parts[1] == "ahosts") => {
            Some(RuleCondition::DnsResolves {
                name: Some(parts[2].to_string()),
                negate,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::JumpHostEntry;

    #[test]
    fn toml_roundtrip_matches_design_doc_examples() {
        let toml_str = r#"
name = "Direct over WireGuard"

[when]
any = [
  { interface_up = { name = "wg0" } },
  { local_network = { cidrs = ["10.8.0.0/24"] } },
]

[[set.jump_hosts]]
kind = "spec"
spec = "none"
"#;
        let rule: ConditionalRule = toml::from_str(toml_str).expect("parse design doc example");
        assert_eq!(rule.name, "Direct over WireGuard");
        assert!(rule.enabled);
        assert!(!rule.warn_on_check_failure);
        assert_eq!(rule.on_check_error, OnCheckError::ConditionFalse);
        assert_eq!(
            rule.when,
            RuleCondition::Any(vec![
                RuleCondition::InterfaceUp {
                    name: "wg0".into(),
                    negate: false
                },
                RuleCondition::LocalNetwork {
                    cidrs: vec!["10.8.0.0/24".into()],
                    negate: false
                },
            ])
        );
        assert_eq!(
            rule.set.jump_hosts,
            Some(vec![JumpHostEntry::Spec {
                spec: "none".into()
            }])
        );

        let serialized = toml::to_string_pretty(&rule).expect("serialize rule");
        let reparsed: ConditionalRule = toml::from_str(&serialized).expect("reparse rule");
        assert_eq!(reparsed, rule);
    }

    #[test]
    fn precedence_session_override_beats_folder_rule_but_session_rule_beats_session_override() {
        let baseline = SessionConfig {
            host: "10.20.0.11".into(),
            username: "base".into(),
            jump_hosts: vec![JumpHostEntry::Spec {
                spec: "stored-bastion".into(),
            }],
            ..Default::default()
        };

        let folder_rule = ConditionalRule {
            name: "Folder bastion".into(),
            when: RuleCondition::TcpReachable {
                host: None,
                port: None,
                negate: true,
            },
            set: Box::new(SessionOverride {
                jump_hosts: Some(vec![JumpHostEntry::Spec {
                    spec: "folder-bastion".into(),
                }]),
                username: Some("folder-user".into()),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Case 1: Session explicitly stores jump_hosts, inherits username.
        let levels = vec![
            RuleLevel {
                label: "Session (db-01)".into(),
                rules: vec![],
                stored_override: Some(SessionOverride {
                    jump_hosts: Some(vec![JumpHostEntry::Spec {
                        spec: "stored-bastion".into(),
                    }]),
                    ..Default::default()
                }),
            },
            RuleLevel {
                label: "Folder (Datacenter)".into(),
                rules: vec![folder_rule.clone()],
                stored_override: Some(SessionOverride::default()),
            },
        ];
        let (resolved, log) = apply_matched_rules(&baseline, &levels, &[vec![], vec![0]]);
        assert_eq!(
            resolved.jump_hosts,
            vec![JumpHostEntry::Spec {
                spec: "stored-bastion".into()
            }],
            "stored session jump_hosts must beat folder rule"
        );
        assert_eq!(
            resolved.username, "folder-user",
            "inherited username picks up folder rule"
        );
        assert_eq!(log[0].applied_fields, vec!["username"]);
        assert_eq!(log[0].ignored_fields, vec!["jump_hosts"]);

        // Case 2: Session itself has a rule overriding its own stored jump_hosts.
        let session_rule = ConditionalRule {
            name: "Direct on VPN".into(),
            when: RuleCondition::InterfaceUp {
                name: "wg0".into(),
                negate: false,
            },
            set: Box::new(SessionOverride {
                jump_hosts: Some(vec![JumpHostEntry::Spec {
                    spec: "none".into(),
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let levels2 = vec![
            RuleLevel {
                label: "Session (db-01)".into(),
                rules: vec![session_rule],
                stored_override: Some(SessionOverride {
                    jump_hosts: Some(vec![JumpHostEntry::Spec {
                        spec: "stored-bastion".into(),
                    }]),
                    ..Default::default()
                }),
            },
            RuleLevel {
                label: "Folder (Datacenter)".into(),
                rules: vec![folder_rule],
                stored_override: Some(SessionOverride::default()),
            },
        ];
        let (resolved2, _) = apply_matched_rules(&baseline, &levels2, &[vec![0], vec![0]]);
        assert_eq!(
            resolved2.jump_hosts,
            vec![JumpHostEntry::Spec {
                spec: "none".into()
            }],
            "session rule overrides session's own stored jump_hosts"
        );
    }

    #[test]
    fn cidr_matching_ipv4_and_ipv6() {
        assert!(ip_matches_cidr("10.8.0.42".parse().unwrap(), "10.8.0.0/24"));
        assert!(!ip_matches_cidr(
            "10.9.0.1".parse().unwrap(),
            "10.8.0.0/24"
        ));
        assert!(ip_matches_cidr(
            "2001:db8:10::1".parse().unwrap(),
            "2001:db8:10::/48"
        ));
        assert!(!ip_matches_cidr(
            "2001:db8:11::1".parse().unwrap(),
            "2001:db8:10::/48"
        ));
        assert!(ip_matches_cidr("192.168.1.5".parse().unwrap(), "0.0.0.0/0"));
    }

    #[test]
    fn secret_env_name_detection() {
        assert!(is_secret_env_name("AWS_SECRET_ACCESS_KEY"));
        assert!(is_secret_env_name("GITHUB_TOKEN"));
        assert!(is_secret_env_name("DB_PASSWORD"));
        assert!(!is_secret_env_name("CORP_VPN_ACTIVE"));
        assert!(!is_secret_env_name("HOME"));
    }

    #[test]
    fn suggest_native_from_exec_recognizes_probes() {
        assert_eq!(
            suggest_native_from_exec("nc -z -w 2 10.0.0.1 22"),
            Some(RuleCondition::TcpReachable {
                host: Some("10.0.0.1".into()),
                port: Some(22),
                negate: false,
            })
        );
        assert_eq!(
            suggest_native_from_exec("! nc -zw 2 10.0.0.1 22"),
            Some(RuleCondition::TcpReachable {
                host: Some("10.0.0.1".into()),
                port: Some(22),
                negate: true,
            })
        );
        assert_eq!(
            suggest_native_from_exec("ping -c 1 bastion.corp"),
            Some(RuleCondition::HostReachable {
                host: Some("bastion.corp".into()),
                ports: vec![],
                negate: false,
            })
        );
        assert_eq!(
            suggest_native_from_exec("ip link show wg0"),
            Some(RuleCondition::InterfaceUp {
                name: "wg0".into(),
                negate: false,
            })
        );
        assert_eq!(
            suggest_native_from_exec("test -d /sys/class/net/tailscale0"),
            Some(RuleCondition::InterfaceUp {
                name: "tailscale0".into(),
                negate: false,
            })
        );
        assert_eq!(
            suggest_native_from_exec("getent hosts internal.corp"),
            Some(RuleCondition::DnsResolves {
                name: Some("internal.corp".into()),
                negate: false,
            })
        );
        assert_eq!(suggest_native_from_exec("my-custom-script --foo"), None);
    }
}
