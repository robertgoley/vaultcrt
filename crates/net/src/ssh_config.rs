//! Adapted from TernaryShell (`src/bookmarks/ssh_config.rs`, commit `ca1c818`, MIT).

//! Reader for OpenSSH client config files (`~/.ssh/config`).
//!
//! Every concrete `Host` alias becomes one entry. Options are resolved the way `ssh` does it:
//! blocks are scanned in file order and the first value obtained for each option wins, so
//! `Host *` defaults at the end of the file fill in what specific blocks leave unset.

use std::path::{Path, PathBuf};

use crate::ssh::{expand_tilde, home_dir};
use vaultcrt_core::config::{ForwardKind, PortForward as Forward};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshConfigHost {
    pub alias: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    /// `ProxyJump`: the hops, as written (`none` leaves it empty).
    pub proxy_jump: Vec<String>,
    /// `IdentityAgent`: the agent's socket, empty for `SSH_AUTH_SOCK`.
    pub identity_agent: Option<String>,
    /// `CertificateFile`: OpenSSH user certificate for this host.
    pub certificate_file: Option<String>,
    /// `LocalForward`, `RemoteForward` and `DynamicForward` (all of them apply, as in ssh).
    pub forwards: Vec<Forward>,
}

#[derive(Debug, Default)]
struct Block {
    patterns: Vec<String>,
    /// `Match` blocks are skipped: their conditions can't be evaluated statically.
    is_match: bool,
    options: Vec<(String, Vec<String>)>,
}

/// Largest config file read (anything bigger is not a hand-written config).
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Most files read through `Include` (globs that include each other can't multiply forever).
const MAX_INCLUDED_FILES: usize = 64;

/// Parses the user's config file at `path`, following `Include` directives.
pub fn parse_file(path: &Path) -> std::io::Result<Vec<SshConfigHost>> {
    let mut blocks = vec![Block::default()];
    let mut budget = Some(MAX_INCLUDED_FILES);
    read_into(path, &mut blocks, 0, &mut budget)?;
    Ok(resolve(&blocks))
}

/// Parses config text from an imported file. `Include` lines are ignored: a file from
/// elsewhere must not make the app read other local files.
pub fn parse_str(text: &str) -> Vec<SshConfigHost> {
    let mut blocks = vec![Block::default()];
    parse_text(text, &mut blocks, 0, &mut None);
    resolve(&blocks)
}

/// Reads one regular file of at most `MAX_FILE_BYTES` (never a device or FIFO).
fn read_config_text(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular config file",
        ));
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES).read_to_string(&mut text)?;
    Ok(text)
}

/// `budget` is the number of files `Include` may still read; `None` disables `Include`.
fn read_into(
    path: &Path,
    blocks: &mut Vec<Block>,
    depth: usize,
    budget: &mut Option<usize>,
) -> std::io::Result<()> {
    let text = read_config_text(path)?;
    parse_text(&text, blocks, depth, budget);
    Ok(())
}

fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Keyword is separated by whitespace and/or a single '='.
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].to_ascii_lowercase();
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    Some((key, split_args(rest)))
}

/// Splits arguments on whitespace, honouring double quotes.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

fn parse_text(text: &str, blocks: &mut Vec<Block>, depth: usize, budget: &mut Option<usize>) {
    for line in text.lines() {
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
            "include" if depth < 8 && budget.is_some() => {
                // Skip Include directives inside unsupported Match blocks.
                if blocks.last().is_some_and(|b| b.is_match) {
                    continue;
                }
                let enclosing = blocks.last().map(|b| (b.patterns.clone(), b.is_match));
                let before = blocks.len();
                'inc: for arg in args {
                    for file in expand_include(&arg) {
                        match budget {
                            Some(n) if *n > 0 => *n -= 1,
                            _ => break 'inc,
                        }
                        // Included files start in the context of the current block, as in ssh.
                        let _ = read_into(&file, blocks, depth + 1, budget);
                    }
                }
                // Restore the enclosing Host block for options that follow Include in this file.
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
            "include" => {}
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

fn expand_include(arg: &str) -> Vec<PathBuf> {
    let path = if arg.starts_with('~') || arg.starts_with('/') {
        expand_tilde(arg)
    } else {
        home_dir().join(".ssh").join(arg)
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
                && p.file_name().is_some_and(|n| {
                    crate::ssh::known_hosts::wildcard_match(&name, &n.to_string_lossy())
                })
        })
        .collect();
    files.sort();
    files
}

/// Case-sensitive `*` and `?` wildcard match, as OpenSSH uses for `Host` patterns
/// (linear time, no recursion).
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

fn block_matches(block: &Block, alias: &str) -> bool {
    if block.is_match {
        return false;
    }
    if block.patterns.is_empty() {
        return true; // options before the first Host apply to every host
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

fn resolve(blocks: &[Block]) -> Vec<SshConfigHost> {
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
            let mut h = SshConfigHost {
                alias: alias.clone(),
                ..Default::default()
            };
            let mut jump_seen = false;
            let mut agent_seen = false;
            let mut identity_seen = false;
            let mut certificate_seen = false;
            for block in blocks.iter().filter(|b| block_matches(b, &alias)) {
                for (key, args) in &block.options {
                    let value = &args[0];
                    match key.as_str() {
                        "hostname" if h.hostname.is_none() => {
                            h.hostname = Some(value.replace("%h", &alias))
                        }
                        "port" if h.port.is_none() => {
                            h.port = value.parse::<u16>().ok().filter(|&p| p > 0);
                        }
                        "user" if h.user.is_none() => h.user = Some(value.clone()),
                        "identityfile" if !identity_seen => {
                            identity_seen = true;
                            if !value.eq_ignore_ascii_case("none") {
                                let home = home_dir();
                                let v = value.replace("%d", &home.to_string_lossy());
                                h.identity_file = Some(v);
                            }
                        }
                        "certificatefile" if !certificate_seen => {
                            certificate_seen = true;
                            if !value.eq_ignore_ascii_case("none") {
                                let home = home_dir();
                                h.certificate_file =
                                    Some(value.replace("%d", &home.to_string_lossy()));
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
                        "identityagent" if !agent_seen => {
                            agent_seen = true;
                            if !value.eq_ignore_ascii_case("none") {
                                h.identity_agent = Some(match value.as_str() {
                                    "SSH_AUTH_SOCK" => String::new(),
                                    v => v.replace("%d", &home_dir().to_string_lossy()),
                                });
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

/// A `LocalForward`/`RemoteForward` (`[bind:]port host:port`) or `DynamicForward`
/// (`[bind:]port`). Unix socket forwards are not supported (`None`).
fn forward(key: &str, args: &[String]) -> Option<Forward> {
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
        return Some(Forward {
            kind: ForwardKind::Dynamic,
            bind_host: bind_host.clone(),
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
    Some(Forward {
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

/// One resolved SSH jump hop for ProxyJump (`-J`).
#[derive(Clone, PartialEq)]
pub struct JumpHop {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub identity_file: Option<PathBuf>,
    /// Credentials belonging to this hop itself (from its own saved VaultCRT session).
    /// None means the hop has no saved credentials of its own.
    pub auth: Option<crate::ssh::session::SshAuth>,
    /// Saved VaultCRT session name, when this hop references a session.
    pub session_name: Option<String>,
    /// Legacy SSH algorithm setting of this hop's own session. None uses the
    /// destination session's setting.
    pub allow_legacy_ssh_algorithms: Option<bool>,
    /// Explicit client certificate for this hop (its own session's `certificate_file`).
    pub certificate_file: Option<PathBuf>,
    /// `CertificateFile` from `~/.ssh/config` for this hop.
    pub ssh_config_certificate_file: Option<PathBuf>,
    /// Custom algorithm lists of this hop's own session. None uses the destination's.
    pub ssh_algorithms: Option<vaultcrt_core::shorthand::SshAlgorithms>,
}

impl std::fmt::Debug for JumpHop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JumpHop")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("identity_file", &self.identity_file)
            .field("auth", &self.auth)
            .field("session_name", &self.session_name)
            .field(
                "allow_legacy_ssh_algorithms",
                &self.allow_legacy_ssh_algorithms,
            )
            .field("certificate_file", &self.certificate_file)
            .field(
                "ssh_config_certificate_file",
                &self.ssh_config_certificate_file,
            )
            .field("ssh_algorithms", &self.ssh_algorithms)
            .finish()
    }
}

impl JumpHop {
    /// A hop with no saved credentials of its own.
    pub fn new(
        host: String,
        port: u16,
        username: Option<String>,
        identity_file: Option<PathBuf>,
    ) -> Self {
        Self {
            host,
            port,
            username,
            identity_file,
            auth: None,
            session_name: None,
            allow_legacy_ssh_algorithms: None,
            certificate_file: None,
            ssh_config_certificate_file: None,
            ssh_algorithms: None,
        }
    }
}

/// Parses a single OpenSSH destination spec `[user@]host[:port]` (supports IPv6 `[::1]:2222`).
pub fn parse_jump_token(token: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let t = token.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("none") {
        return None;
    }
    let (user, hostport) = match t.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_string()), hp),
        _ => (None, t),
    };
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0);
        return Some((user, host.to_string(), port));
    }
    if let Some((h, p)) = hostport.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
        && port > 0
    {
        return Some((user, h.to_string(), Some(port)));
    }
    Some((user, hostport.to_string(), None))
}

/// Resolves ProxyJump hops from an explicit session `proxy_jump` string or from `~/.ssh/config`.
/// Expands aliases found in `config_hosts` recursively (bounded to prevent cycles).
pub fn resolve_proxy_jumps(
    target_host: &str,
    explicit_proxy_jump: Option<&str>,
    config_hosts: &[SshConfigHost],
) -> Vec<JumpHop> {
    let raw_tokens: Vec<String> = match explicit_proxy_jump.map(str::trim) {
        Some(s) if !s.is_empty() => {
            if s.eq_ignore_ascii_case("none") {
                return Vec::new();
            }
            s.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect()
        }
        _ => config_hosts
            .iter()
            .find(|h| h.alias == target_host || h.hostname.as_deref() == Some(target_host))
            .map(|h| h.proxy_jump.clone())
            .unwrap_or_default(),
    };
    let mut out = Vec::new();
    let mut visited = Vec::new();
    for token in raw_tokens {
        expand_jump_token(&token, config_hosts, &mut visited, &mut out, 0);
    }
    out
}

fn expand_jump_token(
    token: &str,
    config_hosts: &[SshConfigHost],
    visited: &mut Vec<String>,
    out: &mut Vec<JumpHop>,
    depth: usize,
) {
    if depth >= 8 {
        return;
    }
    let Some((user, host, port)) = parse_jump_token(token) else {
        return;
    };
    if let Some(cfg) = config_hosts.iter().find(|h| h.alias == host) {
        if visited.iter().any(|v| v == &cfg.alias) {
            return;
        }
        visited.push(cfg.alias.clone());
        for nested in &cfg.proxy_jump {
            expand_jump_token(nested, config_hosts, visited, out, depth + 1);
        }
        let mut hop = JumpHop::new(
            cfg.hostname.clone().unwrap_or_else(|| host.clone()),
            port.or(cfg.port).unwrap_or(22),
            user.or_else(|| cfg.user.clone()),
            cfg.identity_file.as_deref().map(expand_tilde),
        );
        hop.ssh_config_certificate_file = cfg.certificate_file.as_deref().map(expand_tilde);
        out.push(hop);
    } else {
        out.push(JumpHop::new(host, port.unwrap_or(22), user, None));
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jump_hosts_agents_and_forwards() {
        let cfg = r#"
Host bastion
    HostName bastion.example.com
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"

Host app
    HostName 10.0.0.9
    ProxyJump bastion
    LocalForward 8080 localhost:80
    LocalForward 127.0.0.1:5433 [::1]:5432
    RemoteForward 9000 localhost:3000
    DynamicForward 1080

Host *
    ProxyJump none
"#;
        let hosts = parse_str(cfg);
        let bastion = &hosts[0];
        assert!(bastion.proxy_jump.is_empty());
        assert_eq!(
            bastion.identity_agent.as_deref(),
            Some("~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
        );
        let app = &hosts[1];
        assert_eq!(app.proxy_jump, ["bastion"]);
        let f = |kind, listen_port, host: &str, port| Forward {
            kind,
            bind_host: "127.0.0.1".into(),
            bind_port: listen_port,
            target_host: host.into(),
            target_port: port,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        };
        assert_eq!(
            app.forwards,
            [
                f(ForwardKind::Local, 8080, "localhost", 80),
                f(ForwardKind::Local, 5433, "::1", 5432),
                f(ForwardKind::Remote, 9000, "localhost", 3000),
                f(ForwardKind::Dynamic, 1080, "", 0),
            ]
        );
    }

    #[test]
    fn parses_blocks_with_defaults_and_negation() {
        let cfg = r#"
# global
User fallback

Host web prod-web
    HostName 10.0.0.5
    Port 2222
    IdentityFile ~/.ssh/id_web

Host db
  HostName=db.internal
  User = postgres

Host *.lan !nas.lan
  User lanuser

Host *
  IdentityFile ~/.ssh/id_ed25519
  Port 22

Match host foo
  User nobody
"#;
        let hosts = parse_str(cfg);
        let names: Vec<_> = hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(names, ["web", "prod-web", "db"]);
        let web = &hosts[0];
        assert_eq!(web.hostname.as_deref(), Some("10.0.0.5"));
        assert_eq!(web.port, Some(2222));
        assert_eq!(web.user.as_deref(), Some("fallback"));
        assert_eq!(web.identity_file.as_deref(), Some("~/.ssh/id_web"));
        let db = &hosts[2];
        assert_eq!(
            db.user.as_deref(),
            Some("fallback"),
            "first obtained value wins"
        );
        assert_eq!(db.port, Some(22));
        assert_eq!(db.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
    }

    #[test]
    fn glob_and_quotes() {
        assert!(glob_match("*.lan", "pi.lan"));
        assert!(!glob_match("*.lan", "pi.LAN"));
        assert!(glob_match("web-??", "web-01"));
        assert!(!glob_match("web-??", "web-1"));
        assert_eq!(
            split_args(r#""/path with space/key" x"#),
            ["/path with space/key", "x"]
        );
    }

    #[test]
    fn host_patterns_match_case_sensitively() {
        let hosts = parse_str(
            "Host WEB*\n User upper\nHost web1\n Port 2200\nHost * !WEB1\n IdentityFile k\n",
        );
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].alias, "web1");
        assert_eq!(hosts[0].user, None);
        assert_eq!(hosts[0].port, Some(2200));
        assert_eq!(hosts[0].identity_file.as_deref(), Some("k"));
    }

    #[test]
    fn include_reads_relative_files() {
        let dir = tempfile::tempdir().unwrap();
        let inc = dir.path().join("extra.conf");
        std::fs::write(&inc, "Host extra\n  HostName 1.2.3.4\n").unwrap();
        let main = dir.path().join("config");
        std::fs::write(
            &main,
            format!("Include {}\nHost main\n  User me\n", inc.display()),
        )
        .unwrap();
        let hosts = parse_file(&main).unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].alias, "extra");
        assert_eq!(hosts[0].hostname.as_deref(), Some("1.2.3.4"));

        // Imported text never follows Include.
        let text = std::fs::read_to_string(&main).unwrap();
        assert_eq!(parse_str(&text).len(), 1);
    }

    #[test]
    fn include_loops_and_devices_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        // Every file includes every file: without a budget this is 3^8 reads.
        for name in ["a.conf", "b.conf", "c.conf"] {
            std::fs::write(
                dir.path().join(name),
                format!(
                    "Include {}/*.conf\nInclude /dev/zero\nHost {}\n",
                    dir.path().display(),
                    name.trim_end_matches(".conf")
                ),
            )
            .unwrap();
        }
        let start = std::time::Instant::now();
        let hosts = parse_file(&dir.path().join("a.conf")).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        let mut names: Vec<_> = hosts.iter().map(|h| h.alias.clone()).collect();
        names.sort();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[test]
    fn proxy_jump_resolution_handles_aliases_chains_and_cycles() {
        let cfg = r#"
Host outer
    HostName outer.example.com
    User ops
    Port 2222

Host inner
    HostName 10.0.0.5
    ProxyJump outer

Host db
    HostName 10.0.1.9
    ProxyJump inner

Host loop_a
    ProxyJump loop_b
Host loop_b
    ProxyJump loop_a
"#;
        let hosts = parse_str(cfg);
        // Implicit resolution from ssh_config expands inner -> outer.
        let hops = resolve_proxy_jumps("db", None, &hosts);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].host, "outer.example.com");
        assert_eq!(hops[0].port, 2222);
        assert_eq!(hops[0].username.as_deref(), Some("ops"));
        assert_eq!(hops[1].host, "10.0.0.5");
        assert_eq!(hops[1].port, 22);

        // Explicit override takes precedence and parses inline user@host:port.
        let explicit = resolve_proxy_jumps("db", Some("admin@jump.local:2200,outer"), &hosts);
        assert_eq!(explicit.len(), 2);
        assert_eq!(explicit[0].host, "jump.local");
        assert_eq!(explicit[0].port, 2200);
        assert_eq!(explicit[0].username.as_deref(), Some("admin"));
        assert_eq!(explicit[1].host, "outer.example.com");

        // Explicit "none" disables ssh_config ProxyJump.
        assert!(resolve_proxy_jumps("db", Some("none"), &hosts).is_empty());

        // Cycles terminate cleanly.
        let cyc = resolve_proxy_jumps("loop_a", None, &hosts);
        assert!(cyc.len() <= 2);
    }
}
