//! Async SSH2 session & interactive shell transport built on `russh` 0.66.
//!
//! Adapted from TernaryShell (`src/ssh/session.rs`, commit `ca1c818`, MIT) and upgraded to
//! `russh` 0.66 + `russh-sftp` 4.0, decoupled from `egui` and TernaryShell's bookmark model.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, Handle, Handler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use tokio::sync::mpsc;
use vaultcrt_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};
use zeroize::Zeroizing;

use crate::OutputSink;
use crate::ssh::keys;
use crate::ssh::known_hosts::{self, Check};

/// Host-key verification policy for an SSH connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Reject unknown or changed host keys (strict `known_hosts` verification).
    #[default]
    Strict,
    /// Accept and record new host keys on first use (TOFU), still rejecting changed/revoked keys.
    AcceptNew,
}

/// Why the host key needs a user decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyIssue {
    /// Nothing is recorded for this host (first use).
    Unknown,
    /// A different key is recorded for this host (possible MITM or server reinstall).
    Changed {
        previous: Vec<known_hosts::KnownKey>,
    },
}

/// Details shown in the host-key verification modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub issue: HostKeyIssue,
}

/// The user's answer to a host-key challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Trust and record the key in known_hosts.
    AcceptAndSave,
    /// Trust for this connection only.
    AcceptOnce,
    /// Abort the handshake.
    Reject,
}

/// Result of applying a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostKeyOutcome {
    pub accept: bool,
    pub save: bool,
}

/// Pure decision logic for the TOFU flow (unit-tested independently of the network).
pub fn apply_host_key_decision(decision: HostKeyDecision) -> HostKeyOutcome {
    match decision {
        HostKeyDecision::AcceptAndSave => HostKeyOutcome {
            accept: true,
            save: true,
        },
        HostKeyDecision::AcceptOnce => HostKeyOutcome {
            accept: true,
            save: false,
        },
        HostKeyDecision::Reject => HostKeyOutcome {
            accept: false,
            save: false,
        },
    }
}

/// Builds the challenge for a known_hosts check result, or None when no prompt is needed
/// (key already known) or prompting is not allowed (revoked).
pub fn challenge_for(
    check: &Check,
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint_sha256: &str,
) -> Option<HostKeyChallenge> {
    let issue = match check {
        Check::Unknown => HostKeyIssue::Unknown,
        Check::Changed { known } => HostKeyIssue::Changed {
            previous: known.clone(),
        },
        Check::Known | Check::Revoked => return None,
    };
    Some(HostKeyChallenge {
        host: host.to_string(),
        port,
        algorithm: algorithm.to_string(),
        fingerprint_sha256: fingerprint_sha256.to_string(),
        issue,
    })
}

pub type HostKeyFuture = Pin<Box<dyn Future<Output = HostKeyDecision> + Send>>;
/// Async callback invoked while the SSH handshake is paused on an unknown/changed host key.
pub type HostKeyPrompt = Arc<dyn Fn(HostKeyChallenge) -> HostKeyFuture + Send + Sync>;

/// Authentication credentials supplied when opening an SSH session.
///
/// Passwords and key passphrases are held in zeroizing buffers and never printed by
/// the Debug implementation.
#[derive(Clone, PartialEq)]
pub enum SshAuth {
    Password(Zeroizing<String>),
    KeyFile {
        path: PathBuf,
        passphrase: Option<Zeroizing<String>>,
        /// Explicit OpenSSH user certificate. When None, `CertificateFile` from
        /// `~/.ssh/config` (see `SshConnectParams::ssh_config_certificate_file`) or a
        /// sibling `<path>-cert.pub` is used if present.
        certificate: Option<PathBuf>,
    },
    /// Keyboard-interactive only (prompt-based login, MFA / one-time codes). An optional
    /// saved password may answer a single non-echo password prompt once.
    KeyboardInteractive {
        password: Option<Zeroizing<String>>,
    },
    /// Keys held by the SSH agent (SSH_AUTH_SOCK on Unix, OpenSSH named pipe / Pageant on Windows).
    Agent,
    None,
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshAuth::Password(_) => f.debug_tuple("Password").field(&"<redacted>").finish(),
            SshAuth::KeyFile {
                path,
                passphrase,
                certificate,
            } => f
                .debug_struct("KeyFile")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
                .field("certificate", certificate)
                .finish(),
            SshAuth::KeyboardInteractive { password } => f
                .debug_struct("KeyboardInteractive")
                .field("password", &password.as_ref().map(|_| "<redacted>"))
                .finish(),
            SshAuth::Agent => f.write_str("Agent"),
            SshAuth::None => f.write_str("None"),
        }
    }
}

/// SSH algorithms offered during negotiation.
///
/// With allow_legacy false (the default) only modern algorithms are offered: AEAD and CTR
/// ciphers, ML-KEM / Curve25519 / ECDH / SHA-2 Diffie-Hellman key exchange, Ed25519 / ECDSA /
/// RSA-SHA2 host keys, and SHA-2 MACs. With allow_legacy true the legacy CBC ciphers,
/// ssh-dss, ssh-rsa (SHA-1), SHA-1 key exchanges and HMAC-SHA1 are appended after the
/// modern ones, so legacy switches and appliances stay reachable when opted in.
pub fn preferred_algorithms(allow_legacy: bool) -> russh::Preferred {
    use std::borrow::Cow;

    let base = russh::Preferred::DEFAULT;
    let mut kex: Vec<russh::kex::Name> = Vec::new();
    for name in base.kex.iter() {
        kex.push(*name);
        // Offer NIST ECDH right after the Curve25519 variants.
        if *name == russh::kex::CURVE25519_PRE_RFC_8731 {
            kex.push(russh::kex::ECDH_SHA2_NISTP256);
            kex.push(russh::kex::ECDH_SHA2_NISTP384);
            kex.push(russh::kex::ECDH_SHA2_NISTP521);
        }
    }
    let mut key: Vec<russh::keys::Algorithm> = base
        .key
        .iter()
        .filter(|a| !matches!(a, russh::keys::Algorithm::Rsa { hash: None }))
        .cloned()
        .collect();
    let mut cipher: Vec<russh::cipher::Name> = base.cipher.to_vec();
    let mut mac: Vec<russh::mac::Name> = base.mac.to_vec();

    if allow_legacy {
        key.push(russh::keys::Algorithm::Rsa { hash: None });
        key.push(russh::keys::Algorithm::Dsa);
        cipher.push(russh::cipher::AES_256_CBC);
        cipher.push(russh::cipher::AES_192_CBC);
        cipher.push(russh::cipher::AES_128_CBC);
        kex.push(russh::kex::DH_GEX_SHA1);
        kex.push(russh::kex::DH_G14_SHA1);
        kex.push(russh::kex::DH_G1_SHA1);
        mac.push(russh::mac::HMAC_SHA1_ETM);
        mac.push(russh::mac::HMAC_SHA1);
    }

    russh::Preferred {
        kex: Cow::Owned(kex),
        // No host certificate algorithms by default. `client_config` advertises the
        // certificate variants only for a host that has a matching `@cert-authority`
        // entry (as OpenSSH does), so servers with a HostCertificate stay reachable
        // through their plain host key for users without a trusted CA.
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Owned(key),
        cipher: Cow::Owned(cipher),
        mac: Cow::Owned(mac),
        ..base
    }
}

fn is_kex_marker(name: &russh::kex::Name) -> bool {
    matches!(
        *name,
        russh::kex::EXTENSION_SUPPORT_AS_CLIENT
            | russh::kex::EXTENSION_SUPPORT_AS_SERVER
            | russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT
            | russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER
    )
}

fn pick<T: Clone>(names: &[&str], pool: &[T], name_of: impl Fn(&T) -> String) -> Vec<T> {
    names
        .iter()
        .filter_map(|n| pool.iter().find(|a| name_of(a) == *n).cloned())
        .collect()
}

/// Applies custom algorithm lists on top of `preferred_algorithms(allow_legacy)`. Fails on
/// unsupported names, on legacy names without `allow_legacy`, and on empty results. The
/// key-exchange extension markers (including strict kex) are always kept.
pub fn custom_algorithms(
    allow_legacy: bool,
    custom: &vaultcrt_core::shorthand::SshAlgorithms,
) -> Result<russh::Preferred> {
    use std::borrow::Cow;
    use vaultcrt_core::shorthand::AlgKind;

    let base = preferred_algorithms(allow_legacy);
    if custom.is_empty() {
        return Ok(base);
    }
    let list = |k: AlgKind| {
        k.resolve(custom.get(k), allow_legacy)
            .map_err(|e| anyhow!(e))
    };
    // Public-key signature algorithms are not negotiated; they are applied during
    // authentication (see pubkey_plan). Validate them here so a bad list fails the
    // connection like the other lists.
    list(AlgKind::Pubkey)?;
    let mut kex = pick(&list(AlgKind::Kex)?, &base.kex, |n| n.as_ref().to_string());
    kex.extend(base.kex.iter().filter(|n| is_kex_marker(n)).copied());
    Ok(russh::Preferred {
        kex: Cow::Owned(kex),
        key: Cow::Owned(pick(&list(AlgKind::HostKey)?, &base.key, |a| a.to_string())),
        cipher: Cow::Owned(pick(&list(AlgKind::Ciphers)?, &base.cipher, |n| {
            n.as_ref().to_string()
        })),
        mac: Cow::Owned(pick(&list(AlgKind::Macs)?, &base.mac, |n| {
            n.as_ref().to_string()
        })),
        ..base
    })
}

/// Parameters for connecting an SSH2 session.
#[derive(Clone)]
pub struct SshConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub term_env: String,
    pub cols: u32,
    pub rows: u32,
    pub keepalive_secs: u64,
    pub host_key_policy: HostKeyPolicy,
    /// App known_hosts file (read/write). Defaults to ~/.ssh/known_hosts.
    pub known_hosts_path: Option<PathBuf>,
    /// Read-only user known_hosts consulted in addition (e.g. ~/.ssh/known_hosts).
    pub user_known_hosts: Option<PathBuf>,
    /// Interactive prompt for unknown/changed host keys. When None, host_key_policy decides.
    pub host_key_prompt: Option<HostKeyPrompt>,
    /// Optional ProxyJump hops (`-J`) to tunnel through before reaching `host:port`.
    pub jump_hops: Vec<crate::ssh_config::JumpHop>,
    /// Offer legacy SSH algorithms (CBC, DSA, SHA-1) to the destination. Default false.
    pub allow_legacy_ssh_algorithms: bool,
    /// Allow jump hops without credentials of their own to reuse the destination's
    /// credentials. Default false.
    pub reuse_auth_on_jump_hosts: bool,
    /// Interactive credential prompt for jump hops (and a destination whose password or
    /// passphrase is not known yet). Asked in connection order.
    pub hop_auth_prompt: Option<HopAuthPrompt>,
    /// The destination password / key passphrase is not known yet: ask hop_auth_prompt
    /// for it after every jump hop has authenticated.
    pub destination_auth_prompt: bool,
    /// Label of the destination session, shown in prompts.
    pub session_name: Option<String>,
    /// Explicit OpenSSH user certificate for the destination key (session setting).
    pub certificate_file: Option<PathBuf>,
    /// `CertificateFile` from `~/.ssh/config` for the destination host.
    pub ssh_config_certificate_file: Option<PathBuf>,
    /// Keyboard-interactive prompt (server name, instructions, prompts). None disables
    /// interactive keyboard-interactive login.
    pub kbd_interactive_prompt: Option<KbdInteractivePrompt>,
    /// Seconds allowed for TCP connect, handshake and authentication of each connection
    /// (destination and each jump hop), excluding time spent in prompts. 0 = no timeout.
    pub connect_timeout_secs: u64,
    /// Request SSH agent forwarding on the destination session (never on jump hops).
    pub forward_agent: bool,
    /// Custom algorithm lists for the destination (and raw jump hops).
    pub ssh_algorithms: vaultcrt_core::shorthand::SshAlgorithms,
    /// Key file tried on the destination before `auth` (Auto authentication with a key
    /// file). If the key does not log in, authentication continues with `auth`.
    pub auto_key_file: Option<PathBuf>,
}

impl SshConnectParams {
    /// Resolved app known_hosts path.
    pub fn known_hosts_file(&self) -> PathBuf {
        self.known_hosts_path
            .clone()
            .unwrap_or_else(|| crate::ssh::home_dir().join(".ssh/known_hosts"))
    }
}

struct ClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    known_hosts_path: PathBuf,
    user_known_hosts: Option<PathBuf>,
    prompt: Option<HostKeyPrompt>,
    /// Remote (-R) forwards: server listen port -> rules listening on that port.
    remote_targets: RemoteTargets,
    /// Prompt wait accounting for the connect timeout.
    clock: PromptClock,
    /// Relay `auth-agent` channels to the local SSH agent. Only ever true for the
    /// destination session when agent forwarding is enabled.
    forward_agent: bool,
}

/// One active remote (-R) forward: the requested server bind address and the local
/// (host, port) to deliver connections to.
#[derive(Clone, Debug)]
pub struct RemoteTarget {
    pub bind_host: String,
    pub target_host: String,
    pub target_port: u16,
    /// Live count of `forwarded-tcpip` connections served for this rule.
    pub active_conns: crate::ssh::forward::ActiveConnCounter,
}

/// Shared table of active remote forwards keyed by the port the server listens on.
/// Several rules may share a port when they bind different server addresses
/// (for example `-R 127.0.0.1:9000` and `-R 192.168.1.5:9000`).
pub type RemoteTargets = Arc<Mutex<HashMap<u16, Vec<RemoteTarget>>>>;

/// Normalizes a `-R` bind address before sending `tcpip-forward`: surrounding IPv6
/// brackets (`[::1]`) are removed because the SSH protocol carries the bare address.
/// A blank address stays blank (server default).
pub fn normalize_remote_bind_request(bind_host: &str) -> String {
    let b = bind_host.trim();
    b.strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(b)
        .trim()
        .to_string()
}

fn normalize_bind(addr: &str) -> String {
    let a = addr.trim();
    let a = a
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(a);
    if a.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        a.to_ascii_lowercase()
    }
}

fn is_wildcard_bind(addr: &str) -> bool {
    matches!(normalize_bind(addr).as_str(), "" | "*" | "0.0.0.0" | "::")
}

/// Picks the remote-forward target for a `forwarded-tcpip` channel.
pub fn select_remote_target(
    map: &HashMap<u16, Vec<RemoteTarget>>,
    connected_address: &str,
    connected_port: u32,
) -> Option<(String, u16)> {
    select_remote_target_counted(map, connected_address, connected_port)
        .map(|(host, port, _)| (host, port))
}

/// [`select_remote_target`], also returning the matched rule's live connection counter.
pub fn select_remote_target_counted(
    map: &HashMap<u16, Vec<RemoteTarget>>,
    connected_address: &str,
    connected_port: u32,
) -> Option<(String, u16, crate::ssh::forward::ActiveConnCounter)> {
    let pick =
        |t: &RemoteTarget| Some((t.target_host.clone(), t.target_port, t.active_conns.clone()));
    if let Some(rules) = map.get(&(connected_port as u16)) {
        if rules.len() == 1 {
            return pick(&rules[0]);
        }
        let want = normalize_bind(connected_address);
        if let Some(t) = rules.iter().find(|t| normalize_bind(&t.bind_host) == want) {
            return pick(t);
        }
        // The server may report the concrete address a wildcard listener accepted on.
        if let Some(t) = rules.iter().find(|t| is_wildcard_bind(&t.bind_host)) {
            return pick(t);
        }
        // Ambiguous: every rule delivers to the same place anyway.
        if let Some(first) = rules.first()
            && rules
                .iter()
                .all(|t| t.target_host == first.target_host && t.target_port == first.target_port)
        {
            return pick(first);
        }
        return None;
    }
    // Server-assigned ports (requested 0): fall back to the only rule.
    let mut all = map.values().flatten();
    if let Some(only) = all.next()
        && all.next().is_none()
    {
        return pick(only);
    }
    None
}

fn register_remote_target(
    map: &RemoteTargets,
    port: u16,
    bind_host: &str,
    target_host: &str,
    target_port: u16,
) -> crate::ssh::forward::ActiveConnCounter {
    let counter = crate::ssh::forward::ActiveConnCounter::new();
    if let Ok(mut map) = map.lock() {
        let rules = map.entry(port).or_default();
        rules.retain(|t| normalize_bind(&t.bind_host) != normalize_bind(bind_host));
        rules.push(RemoteTarget {
            bind_host: bind_host.to_string(),
            target_host: target_host.to_string(),
            target_port,
            active_conns: counter.clone(),
        });
    }
    counter
}

fn unregister_remote_target(map: &RemoteTargets, port: u16, bind_host: &str) {
    if let Ok(mut map) = map.lock()
        && let Some(rules) = map.get_mut(&port)
    {
        rules.retain(|t| normalize_bind(&t.bind_host) != normalize_bind(bind_host));
        if rules.is_empty() {
            map.remove(&port);
        }
    }
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if !self.forward_agent {
            // Agent forwarding disabled (the default): refuse the channel.
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;
        tokio::spawn(async move {
            match connect_local_agent().await {
                Ok(agent) => {
                    let mut agent_stream = agent.into_inner();
                    let mut remote = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut remote, &mut agent_stream).await;
                }
                Err(e) => log::warn!("agent forwarding: {e}"),
            }
        });
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::Certificate(cert) = server_public_key {
            // A host certificate replaces the raw-key check: it is trusted only when a
            // matching `@cert-authority` entry vouches for it. Never fall back to TOFU.
            return match known_hosts::check_certificate(
                &self.known_hosts_path,
                self.user_known_hosts.as_deref(),
                &self.host,
                self.port,
                cert,
            )? {
                known_hosts::CertCheck::Trusted { key_id } => {
                    log::info!(
                        "host certificate for {}:{} accepted via @cert-authority (key id {key_id:?})",
                        self.host,
                        self.port
                    );
                    Ok(true)
                }
                known_hosts::CertCheck::Rejected { reason } => bail!(
                    "host certificate for {}:{} rejected: {reason} - connection refused",
                    self.host,
                    self.port
                ),
            };
        }
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Ok(false);
        };
        let pubkey = key.clone();
        let path = self.known_hosts_path.clone();
        let check = known_hosts::check(
            &path,
            self.user_known_hosts.as_deref(),
            &self.host,
            self.port,
            &pubkey,
        )?;
        if check == Check::Known {
            return Ok(true);
        }
        if check == Check::Revoked {
            bail!(
                "host key for {}:{} is @revoked - connection refused",
                self.host,
                self.port
            );
        }
        if let Some(prompt) = &self.prompt {
            let fingerprint = pubkey.fingerprint(russh::keys::HashAlg::Sha256).to_string();
            let algorithm = pubkey.algorithm().to_string();
            let Some(challenge) =
                challenge_for(&check, &self.host, self.port, &algorithm, &fingerprint)
            else {
                return Ok(false);
            };
            let outcome = apply_host_key_decision(self.clock.during(prompt(challenge)).await);
            if outcome.accept && outcome.save {
                known_hosts::learn(&path, &self.host, self.port, &pubkey)
                    .with_context(|| format!("save host key to {}", path.display()))?;
            }
            return Ok(outcome.accept);
        }
        match check {
            Check::Unknown if self.policy == HostKeyPolicy::AcceptNew => {
                let _ = known_hosts::learn(&path, &self.host, self.port, &pubkey);
                Ok(true)
            }
            Check::Unknown => bail!("unknown host key for {}:{}", self.host, self.port),
            _ => bail!(
                "HOST KEY CHANGED for {}:{} - connection refused",
                self.host,
                self.port
            ),
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let Some((host, port, counter)) =
            self.remote_target_counted(connected_address, connected_port)
        else {
            return Ok(()); // dropped reply rejects the channel
        };
        reply.accept().await;
        let conn_guard = counter.acquire();
        tokio::spawn(async move {
            let _conn_guard = conn_guard;
            if let Ok(mut local) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut local).await;
            }
        });
        Ok(())
    }
}

impl ClientHandler {
    fn remote_target_counted(
        &self,
        connected_address: &str,
        connected_port: u32,
    ) -> Option<(String, u16, crate::ssh::forward::ActiveConnCounter)> {
        let map = self.remote_targets.lock().ok()?;
        select_remote_target_counted(&map, connected_address, connected_port)
    }
}

/// Authenticates with keys held by the running SSH agent.
/// Connection to the local SSH agent (SSH_AUTH_SOCK on Unix; the OpenSSH named pipe or
/// Pageant on Windows), shared by agent authentication and agent forwarding.
async fn connect_local_agent() -> Result<
    russh::keys::agent::client::AgentClient<
        Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>,
    >,
> {
    use russh::keys::agent::client::AgentClient;
    #[cfg(unix)]
    {
        let agent = AgentClient::connect_env()
            .await
            .map_err(|e| anyhow!("no SSH agent reachable via SSH_AUTH_SOCK: {e}"))?;
        Ok(agent.dynamic())
    }
    #[cfg(windows)]
    {
        let pipe = std::env::var("SSH_AUTH_SOCK")
            .unwrap_or_else(|_| r"\\.\pipe\openssh-ssh-agent".to_string());
        match AgentClient::connect_named_pipe(&pipe).await {
            Ok(a) => Ok(a.dynamic()),
            Err(_) => AgentClient::connect_pageant()
                .await
                .map(|a| a.dynamic())
                .map_err(|e| anyhow!("no SSH agent reachable (named pipe or Pageant): {e}")),
        }
    }
}

/// Authenticates with keys held by the running SSH agent.
async fn authenticate_with_agent(
    handle: &mut Handle<ClientHandler>,
    ctx: &HopCtx<'_>,
) -> Result<bool> {
    let username = ctx.username;
    use russh::keys::agent::AgentIdentity;

    let mut agent = connect_local_agent().await?;

    let identities = agent
        .request_identities()
        .await
        .map_err(|e| anyhow!("SSH agent did not answer: {e}"))?;
    let keys: Vec<_> = identities
        .into_iter()
        .filter_map(|id| match id {
            AgentIdentity::PublicKey { key, .. } => Some(key),
            AgentIdentity::Certificate { .. } => None,
        })
        .collect();
    if keys.is_empty() {
        bail!("the SSH agent has no keys (add one with ssh-add)");
    }
    let rsa_hash = handle.best_supported_rsa_hash().await?.flatten();
    for key in keys.into_iter().take(5) {
        let hashes: Vec<Option<russh::keys::HashAlg>> = match pubkey_plan(
            ctx.pubkey,
            ctx.allow_legacy,
            &key.algorithm(),
            false,
        )? {
            Some(plan) if plan.is_empty() => {
                log::warn!(
                    "SSH agent key ({}) skipped for {}@{}:{}: ssh_algorithms.pubkey ({}) allows no signature algorithm usable with this key",
                    key.algorithm(),
                    username,
                    ctx.host,
                    ctx.port,
                    ctx.pubkey
                );
                continue;
            }
            Some(plan) => {
                log::debug!(
                    "SSH agent key ({}): trying {}",
                    key.algorithm(),
                    plan_names(&plan)
                );
                plan.iter().map(|p| p.hash).collect()
            }
            None => vec![if key.algorithm().is_rsa() {
                rsa_hash.or(Some(russh::keys::HashAlg::Sha256))
            } else {
                None
            }],
        };
        for hash in hashes {
            let result = handle
                .authenticate_publickey_with(username, key.clone(), hash, &mut agent)
                .await
                .map_err(|e| anyhow!("SSH agent could not sign: {e}"))?;
            if result.success() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

enum ShellCmd {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Connected SSH2 client handle capable of opening interactive shells and SFTP channels.
#[derive(Clone)]
pub struct SshClient {
    handle: Arc<Handle<ClientHandler>>,
    _jump_handles: Vec<Arc<Handle<ClientHandler>>>,
    remote_targets: RemoteTargets,
    forward_agent: bool,
}

/// Result of one authentication attempt.
#[derive(Clone, Copy, Debug, Default)]
struct AuthAttempt {
    success: bool,
    partial_success: bool,
    offers_kbd_interactive: bool,
}

impl AuthAttempt {
    fn from_result(r: russh::client::AuthResult) -> Self {
        match r {
            russh::client::AuthResult::Success => Self {
                success: true,
                ..Default::default()
            },
            russh::client::AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => Self {
                success: false,
                partial_success,
                offers_kbd_interactive: remaining_methods
                    .contains(&russh::MethodKind::KeyboardInteractive),
            },
        }
    }

    /// Keyboard-interactive should be tried next: the server offers it, or an earlier
    /// factor was accepted and more authentication is required.
    fn wants_kbd_interactive(&self) -> bool {
        !self.success && (self.offers_kbd_interactive || self.partial_success)
    }
}

/// Resolves the OpenSSH user certificate to try with `key_path`:
/// explicit session path, then `CertificateFile` from `~/.ssh/config`, then a sibling
/// `<key>-cert.pub`. Only existing files are returned.
pub fn resolve_client_certificate(
    key_path: &std::path::Path,
    explicit: Option<&std::path::Path>,
    ssh_config: Option<&std::path::Path>,
) -> Option<PathBuf> {
    if let Some(p) = explicit
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }
    if let Some(p) = ssh_config
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }
    let mut sibling = key_path.as_os_str().to_os_string();
    sibling.push("-cert.pub");
    let sibling = PathBuf::from(sibling);
    sibling.is_file().then_some(sibling)
}

/// Loads a user certificate if it is a user certificate for `key`.
fn load_user_certificate(
    path: &std::path::Path,
    key: &russh::keys::PrivateKey,
) -> Option<russh::keys::Certificate> {
    let cert = russh::keys::load_openssh_certificate(path).ok()?;
    if cert.cert_type() != russh::keys::ssh_key::certificate::CertType::User {
        log::warn!("{} is not a user certificate; ignoring it", path.display());
        return None;
    }
    if cert.public_key() != key.public_key().key_data() {
        log::warn!(
            "certificate {} does not belong to the configured key; ignoring it",
            path.display()
        );
        return None;
    }
    Some(cert)
}

/// Context for authenticating one hop.
struct HopCtx<'a> {
    username: &'a str,
    host: &'a str,
    port: u16,
    index: usize,
    total: usize,
    is_destination: bool,
    allow_legacy: bool,
    /// ssh_algorithms.pubkey of this hop (empty keeps VaultCRT's default behavior).
    pubkey: &'a str,
    explicit_cert: Option<PathBuf>,
    ssh_config_cert: Option<PathBuf>,
    clock: &'a PromptClock,
}

/// One public-key signature algorithm to try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PubkeySig {
    /// Algorithm name as in PubkeyAcceptedAlgorithms (certificate variant for certificates).
    name: &'static str,
    /// RSA hash: Some(Sha512)/Some(Sha256) for rsa-sha2-*, None for ssh-rsa (SHA-1)
    /// and for non-RSA keys.
    hash: Option<russh::keys::HashAlg>,
}

/// Signature algorithms usable with the key algorithm, in VaultCRT's preference order.
/// cert selects the OpenSSH certificate variant names.
fn pubkey_candidates(algorithm: &russh::keys::Algorithm, cert: bool) -> Vec<PubkeySig> {
    use russh::keys::ssh_key::Algorithm as A;
    use russh::keys::{EcdsaCurve, HashAlg};
    let plain: Vec<(&'static str, Option<HashAlg>)> = match algorithm {
        A::Rsa { .. } => vec![
            ("rsa-sha2-512", Some(HashAlg::Sha512)),
            ("rsa-sha2-256", Some(HashAlg::Sha256)),
            ("ssh-rsa", None),
        ],
        A::Ed25519 => vec![("ssh-ed25519", None)],
        A::Ecdsa { curve } => vec![(
            match curve {
                EcdsaCurve::NistP256 => "ecdsa-sha2-nistp256",
                EcdsaCurve::NistP384 => "ecdsa-sha2-nistp384",
                EcdsaCurve::NistP521 => "ecdsa-sha2-nistp521",
            },
            None,
        )],
        A::Dsa => vec![("ssh-dss", None)],
        A::SkEd25519 => vec![("sk-ssh-ed25519@openssh.com", None)],
        A::SkEcdsaSha2NistP256 => vec![("sk-ecdsa-sha2-nistp256@openssh.com", None)],
        A::MlDsa44Ed25519 => vec![("ssh-mldsa44-ed25519", None)],
        A::MlDsa87P384 => vec![("ssh-mldsa87-p384", None)],
        _ => vec![],
    };
    const CERT_NAMES: &[(&str, &str)] = &[
        ("rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com"),
        ("rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com"),
        ("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"),
        ("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
        (
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        ),
        (
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        ),
        (
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        ),
        ("ssh-dss", "ssh-dss-cert-v01@openssh.com"),
        (
            "sk-ssh-ed25519@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
        ),
        (
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        ),
    ];
    plain
        .into_iter()
        .filter_map(|(name, hash)| {
            let name = if cert {
                CERT_NAMES
                    .iter()
                    .find(|(p, _)| *p == name)
                    .map(|(_, c)| *c)?
            } else {
                name
            };
            Some(PubkeySig { name, hash })
        })
        .collect()
}

fn is_legacy_pubkey_sig(name: &str) -> bool {
    vaultcrt_core::shorthand::AlgKind::Pubkey
        .legacy()
        .contains(&name)
}

/// Signature algorithms to try for one key (or its certificate), in order.
///
/// With an empty pubkey list, Ok(None) keeps VaultCRT's previous behavior.
/// Otherwise the resolved list filters and orders the algorithms usable with the key;
/// legacy SHA-1 algorithms are dropped unless legacy algorithms are allowed. An empty
/// result means publickey authentication must be skipped for this key.
fn pubkey_plan(
    ctx_pubkey: &str,
    allow_legacy: bool,
    algorithm: &russh::keys::Algorithm,
    cert: bool,
) -> Result<Option<Vec<PubkeySig>>> {
    use vaultcrt_core::shorthand::AlgKind;
    if ctx_pubkey.trim().is_empty() {
        return Ok(None);
    }
    let list = AlgKind::Pubkey
        .resolve(ctx_pubkey, allow_legacy)
        .map_err(|e| anyhow!(e))?;
    let candidates = pubkey_candidates(algorithm, cert);
    let mut plan: Vec<PubkeySig> = list
        .iter()
        .filter_map(|n| candidates.iter().find(|c| c.name == *n).copied())
        .filter(|c| allow_legacy || !is_legacy_pubkey_sig(c.name))
        .collect();
    plan.dedup();
    Ok(Some(plan))
}

fn plan_names(plan: &[PubkeySig]) -> String {
    plan.iter().map(|p| p.name).collect::<Vec<_>>().join(",")
}

/// RSA hash to use: never SHA-1 unless legacy algorithms are enabled.
async fn rsa_hash_for(
    handle: &mut Handle<ClientHandler>,
    allow_legacy: bool,
) -> Option<russh::keys::HashAlg> {
    let best = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();
    match best {
        None if !allow_legacy => Some(russh::keys::HashAlg::Sha256),
        other => other,
    }
}

/// Tries key authentication: the certificate first when one is available, then the plain key.
///
/// The session's public-key algorithm list (see pubkey_plan) limits and orders the signature
/// algorithms. For RSA keys each allowed hash is tried in list order until one logs in.
async fn try_key_auth(
    handle: &mut Handle<ClientHandler>,
    ctx: &HopCtx<'_>,
    path: &std::path::Path,
    passphrase: Option<&str>,
) -> Result<AuthAttempt> {
    let raw = keys::read_key_file(path).map_err(|e| anyhow!("read key {}: {e}", path.display()))?;
    let key = keys::decode_key(&raw, passphrase)
        .map_err(|e| anyhow!("decode key {}: {e}", path.display()))?;
    let is_rsa = key.algorithm().is_rsa();
    let is_dsa = matches!(key.algorithm(), russh::keys::Algorithm::Dsa);
    let default_hash = if is_rsa {
        rsa_hash_for(handle, ctx.allow_legacy).await
    } else {
        None
    };
    let cert_plan = pubkey_plan(ctx.pubkey, ctx.allow_legacy, &key.algorithm(), true)?;
    let key_plan = pubkey_plan(ctx.pubkey, ctx.allow_legacy, &key.algorithm(), false)?;
    let mut last = AuthAttempt::default();
    // Legacy certificate algorithms (ssh-dss certificates) are only offered when legacy
    // algorithms are enabled.
    if !(is_dsa && !ctx.allow_legacy)
        && let Some(cert_path) = resolve_client_certificate(
            path,
            ctx.explicit_cert.as_deref(),
            ctx.ssh_config_cert.as_deref(),
        )
        && let Some(cert) = load_user_certificate(&cert_path, &key)
    {
        let hashes: Vec<Option<russh::keys::HashAlg>> = match &cert_plan {
            Some(plan) if plan.is_empty() => {
                log::warn!(
                    "certificate {} skipped for {}@{}:{}: ssh_algorithms.pubkey ({}) allows no certificate signature algorithm usable with this key",
                    cert_path.display(),
                    ctx.username,
                    ctx.host,
                    ctx.port,
                    ctx.pubkey
                );
                Vec::new()
            }
            Some(plan) => plan.iter().map(|p| p.hash).collect(),
            None => vec![default_hash],
        };
        for hash in hashes {
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key.clone()), hash);
            match handle
                .authenticate_openssh_cert(ctx.username, key_with_alg, cert.clone())
                .await
            {
                Ok(r) => {
                    last = AuthAttempt::from_result(r);
                    if last.success || last.partial_success {
                        return Ok(last);
                    }
                    log::info!(
                        "certificate {} rejected by {}:{}; trying the next signature algorithm or the plain key",
                        cert_path.display(),
                        ctx.host,
                        ctx.port
                    );
                }
                Err(e) => {
                    log::info!(
                        "certificate authentication error: {e}; trying the next signature algorithm or the plain key"
                    )
                }
            }
        }
    }
    let hashes: Vec<Option<russh::keys::HashAlg>> = match &key_plan {
        Some(plan) if plan.is_empty() => {
            log::warn!(
                "publickey authentication with {} skipped for {}@{}:{}: ssh_algorithms.pubkey ({}) allows no signature algorithm usable with this key; trying the next authentication method",
                path.display(),
                ctx.username,
                ctx.host,
                ctx.port,
                ctx.pubkey
            );
            return Ok(probe_methods(handle, ctx.username).await);
        }
        Some(plan) => {
            log::debug!("publickey {}: trying {}", path.display(), plan_names(plan));
            plan.iter().map(|p| p.hash).collect()
        }
        None => vec![default_hash],
    };
    let mut attempt = AuthAttempt::default();
    for hash in hashes {
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key.clone()), hash);
        let r = handle
            .authenticate_publickey(ctx.username, key_with_alg)
            .await
            .context("SSH publickey auth")?;
        attempt = AuthAttempt::from_result(r);
        if attempt.success || attempt.partial_success {
            return Ok(attempt);
        }
    }
    if !attempt.success && !attempt.partial_success && last.partial_success {
        return Ok(last);
    }
    Ok(attempt)
}

/// Attempts `auth` once and reports the server's answer.
async fn attempt_auth(
    handle: &mut Handle<ClientHandler>,
    ctx: &HopCtx<'_>,
    auth: &SshAuth,
) -> AuthAttempt {
    match auth {
        SshAuth::Password(pw) => handle
            .authenticate_password(ctx.username, pw.as_str())
            .await
            .map(AuthAttempt::from_result)
            .unwrap_or_default(),
        SshAuth::KeyFile {
            path, passphrase, ..
        } => try_key_auth(handle, ctx, path, passphrase.as_deref().map(|p| p.as_str()))
            .await
            .unwrap_or_default(),
        SshAuth::Agent => {
            if authenticate_with_agent(handle, ctx).await.unwrap_or(false) {
                AuthAttempt {
                    success: true,
                    ..Default::default()
                }
            } else {
                // The agent API does not report remaining methods; probe with `none`.
                probe_methods(handle, ctx.username).await
            }
        }
        SshAuth::None | SshAuth::KeyboardInteractive { .. } => {
            probe_methods(handle, ctx.username).await
        }
    }
}

/// Sends `none` authentication to learn which methods the server offers.
async fn probe_methods(handle: &mut Handle<ClientHandler>, username: &str) -> AuthAttempt {
    handle
        .authenticate_none(username)
        .await
        .map(AuthAttempt::from_result)
        .unwrap_or_default()
}

/// Password already entered for this hop, if any, for a single password prompt.
fn known_password(auth: &SshAuth) -> Option<Zeroizing<String>> {
    match auth {
        SshAuth::Password(pw) => Some(pw.clone()),
        SshAuth::KeyboardInteractive { password } => password.clone(),
        _ => None,
    }
}

/// Runs keyboard-interactive authentication, prompting the user for each round.
/// Returns Ok(true) on success. Errors only on cancel or protocol failure.
async fn keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    ctx: &HopCtx<'_>,
    mut password: Option<Zeroizing<String>>,
) -> Result<bool> {
    use russh::client::KeyboardInteractiveAuthResponse as Resp;
    let mut resp = handle
        .authenticate_keyboard_interactive_start(ctx.username, None::<String>)
        .await
        .context("SSH keyboard-interactive auth")?;
    let mut round = 0;
    loop {
        match resp {
            Resp::Success => return Ok(true),
            Resp::Failure { .. } => return Ok(false),
            Resp::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                round += 1;
                if round > MAX_KBD_INTERACTIVE_ROUNDS {
                    bail!(
                        "SSH authentication failed for {}@{}: too many keyboard-interactive rounds",
                        ctx.username,
                        ctx.host
                    );
                }
                let items: Vec<KbdInteractivePromptItem> = prompts
                    .iter()
                    .map(|p| KbdInteractivePromptItem {
                        prompt: p.prompt.clone(),
                        echo: p.echo,
                    })
                    .collect();
                let answers: Vec<Zeroizing<String>> = if items.is_empty() {
                    Vec::new()
                } else if is_single_password_prompt(&items) && password.is_some() {
                    vec![password.take().unwrap_or_default()]
                } else {
                    let Some(prompt) = &params.kbd_interactive_prompt else {
                        bail!(
                            "SSH authentication failed for {}@{}: keyboard-interactive login required but no prompt is available",
                            ctx.username,
                            ctx.host
                        );
                    };
                    let challenge = KbdInteractiveChallenge {
                        index: ctx.index,
                        total: ctx.total,
                        is_destination: ctx.is_destination,
                        username: ctx.username.to_string(),
                        host: ctx.host.to_string(),
                        port: ctx.port,
                        name,
                        instructions,
                        prompts: items.clone(),
                        round,
                    };
                    match ctx.clock.during(prompt(challenge)).await {
                        Some(a) => a,
                        None => bail!("cancelled by user"),
                    }
                };
                if answers.len() != items.len() {
                    bail!("cancelled by user");
                }
                // russh takes ownership of plain Strings; zeroize them right after sending.
                let mut plain: Vec<String> = answers.iter().map(|a| a.to_string()).collect();
                let sent = handle
                    .authenticate_keyboard_interactive_respond(plain.clone())
                    .await;
                for s in &mut plain {
                    zeroize::Zeroize::zeroize(s);
                }
                drop(answers);
                resp = sent.context("SSH keyboard-interactive response")?;
            }
        }
    }
}

/// After a failed attempt, falls back to keyboard-interactive when appropriate.
async fn maybe_kbd_interactive(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    ctx: &HopCtx<'_>,
    attempt: AuthAttempt,
    password: Option<Zeroizing<String>>,
    force: bool,
) -> Result<bool> {
    if attempt.success {
        return Ok(true);
    }
    if force || attempt.wants_kbd_interactive() {
        return keyboard_interactive(handle, params, ctx, password).await;
    }
    Ok(false)
}

async fn authenticate_handle(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    ctx: &HopCtx<'_>,
    auth: &SshAuth,
) -> Result<()> {
    let attempt = attempt_auth(handle, ctx, auth).await;
    let force = matches!(auth, SshAuth::KeyboardInteractive { .. });
    if maybe_kbd_interactive(handle, params, ctx, attempt, known_password(auth), force).await? {
        return Ok(());
    }
    bail!(
        "SSH authentication failed for {}@{}",
        ctx.username,
        ctx.host
    )
}

/// One prompt of a keyboard-interactive challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KbdInteractivePromptItem {
    pub prompt: String,
    /// When false the response must be masked in the UI.
    pub echo: bool,
}

/// A keyboard-interactive challenge from one hop, raised in connection order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KbdInteractiveChallenge {
    /// 1-based position of this hop in connection order (the destination is last).
    pub index: usize,
    pub total: usize,
    pub is_destination: bool,
    pub username: String,
    pub host: String,
    pub port: u16,
    /// Server-supplied name.
    pub name: String,
    /// Server-supplied instructions.
    pub instructions: String,
    pub prompts: Vec<KbdInteractivePromptItem>,
    /// 1-based round number of this challenge for this hop.
    pub round: usize,
}

impl KbdInteractiveChallenge {
    /// Short label such as "Jump hop 1/3" or "Destination 3/3".
    pub fn label(&self) -> String {
        if self.is_destination {
            format!("Destination {}/{}", self.index, self.total)
        } else {
            format!("Jump hop {}/{}", self.index, self.total)
        }
    }
}

pub type KbdInteractiveFuture =
    Pin<Box<dyn Future<Output = Option<Vec<Zeroizing<String>>>> + Send>>;
/// Async callback showing a keyboard-interactive challenge. Returning None cancels.
pub type KbdInteractivePrompt =
    Arc<dyn Fn(KbdInteractiveChallenge) -> KbdInteractiveFuture + Send + Sync>;

/// Most keyboard-interactive rounds accepted from one server before giving up.
pub const MAX_KBD_INTERACTIVE_ROUNDS: usize = 10;

/// Whether an info request is a single hidden "password" prompt that may be answered
/// once with an already-entered password.
pub fn is_single_password_prompt(prompts: &[KbdInteractivePromptItem]) -> bool {
    prompts.len() == 1
        && !prompts[0].echo
        && prompts[0].prompt.to_ascii_lowercase().contains("password")
}

/// Tracks time the user spends answering prompts so the connect timeout excludes it.
#[derive(Clone, Default)]
pub struct PromptClock {
    inner: Arc<Mutex<PromptClockInner>>,
}

#[derive(Default)]
struct PromptClockInner {
    paused_total: Duration,
    paused_since: Option<std::time::Instant>,
    depth: usize,
}

impl PromptClock {
    fn pause(&self) {
        if let Ok(mut g) = self.inner.lock() {
            if g.depth == 0 {
                g.paused_since = Some(std::time::Instant::now());
            }
            g.depth += 1;
        }
    }

    fn resume(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.depth = g.depth.saturating_sub(1);
            if g.depth == 0
                && let Some(since) = g.paused_since.take()
            {
                g.paused_total += since.elapsed();
            }
        }
    }

    /// Total time spent paused in prompts, including a pause in progress.
    pub fn paused(&self) -> Duration {
        let Ok(g) = self.inner.lock() else {
            return Duration::ZERO;
        };
        g.paused_total
            + g.paused_since
                .map(|s| s.elapsed())
                .unwrap_or(Duration::ZERO)
    }

    async fn during<T>(&self, fut: impl Future<Output = T>) -> T {
        self.pause();
        let out = fut.await;
        self.resume();
        out
    }
}

/// Why an SSH connection attempt failed, so callers can decide whether to reconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectFailure {
    /// Authentication failed or was refused.
    Authentication,
    /// The host key was rejected (by the user or by policy) or a certificate failed.
    HostKey,
    /// The user cancelled a prompt.
    Cancelled,
    /// The connect timeout elapsed.
    Timeout,
    /// Network or protocol error.
    Other,
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ConnectFailure::Authentication => "authentication failed",
            ConnectFailure::HostKey => "host key rejected",
            ConnectFailure::Cancelled => "cancelled by user",
            ConnectFailure::Timeout => "connection timed out",
            ConnectFailure::Other => "connection error",
        })
    }
}

impl std::error::Error for ConnectFailure {}

/// Classifies a connection error produced by [`SshClient::connect`].
pub fn classify_connect_error(err: &anyhow::Error) -> ConnectFailure {
    for cause in err.chain() {
        if let Some(k) = cause.downcast_ref::<ConnectFailure>() {
            return *k;
        }
    }
    let text = format!("{err:#}").to_ascii_lowercase();
    if text.contains("cancelled by user") {
        ConnectFailure::Cancelled
    } else if text.contains("authentication failed") || text.contains("auth") {
        ConnectFailure::Authentication
    } else if text.contains("host key") || text.contains("host certificate") {
        ConnectFailure::HostKey
    } else if text.contains("timed out") {
        ConnectFailure::Timeout
    } else {
        ConnectFailure::Other
    }
}

/// What secret a hop credential prompt asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HopAuthKind {
    Password,
    Passphrase,
}

/// A credential request for one hop, raised in connection order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopAuthChallenge {
    /// 1-based position of this hop in connection order (the destination is last).
    pub index: usize,
    /// Total number of hops including the destination.
    pub total: usize,
    /// True when this request is for the final destination rather than a jump host.
    pub is_destination: bool,
    pub username: String,
    pub host: String,
    pub port: u16,
    /// Saved session name, if the hop is a saved VaultCRT session.
    pub session_name: Option<String>,
    pub kind: HopAuthKind,
    /// True when an earlier attempt for this hop failed.
    pub retry: bool,
}

impl HopAuthChallenge {
    /// Short label such as "Jump hop 1/3" or "Destination 3/3".
    pub fn label(&self) -> String {
        if self.is_destination {
            format!("Destination {}/{}", self.index, self.total)
        } else {
            format!("Jump hop {}/{}", self.index, self.total)
        }
    }
}

pub type HopAuthFuture = Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>;
/// Async callback asking the user for a hop's password or key passphrase.
/// Returning None cancels the connection.
pub type HopAuthPrompt = Arc<dyn Fn(HopAuthChallenge) -> HopAuthFuture + Send + Sync>;

/// Where a hop's credentials come from before any interactive prompt.
#[derive(Clone, Debug, PartialEq)]
pub enum HopAuthSource {
    /// The hop's own saved credentials or IdentityFile.
    Own(SshAuth),
    /// The destination session's credentials (only with reuse_auth_on_jump_hosts).
    Destination(SshAuth),
    /// Nothing saved: try the SSH agent, then prompt.
    AgentOrPrompt,
}

/// Decides which credentials a jump hop starts with. The destination's credentials are
/// only ever used when reuse is explicitly enabled and the hop has nothing of its own.
pub fn hop_auth_source(
    hop: &crate::ssh_config::JumpHop,
    destination_auth: &SshAuth,
    reuse_destination: bool,
) -> HopAuthSource {
    if let Some(auth) = &hop.auth {
        return HopAuthSource::Own(auth.clone());
    }
    if let Some(path) = &hop.identity_file {
        return HopAuthSource::Own(SshAuth::KeyFile {
            path: path.clone(),
            passphrase: None,
            certificate: hop.certificate_file.clone(),
        });
    }
    if reuse_destination {
        return HopAuthSource::Destination(destination_auth.clone());
    }
    HopAuthSource::AgentOrPrompt
}

fn key_needs_passphrase(path: &std::path::Path) -> bool {
    keys::read_key_file(path)
        .map(|text| keys::is_encrypted(&text))
        .unwrap_or(false)
}

/// Authenticates one jump hop with its own credentials, prompting in place when needed.
/// Keyboard-interactive challenges for this hop are asked before moving to the next hop.
async fn authenticate_jump_hop(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    hop: &crate::ssh_config::JumpHop,
    index: usize,
    total: usize,
    clock: &PromptClock,
) -> Result<()> {
    let username = hop.username.as_deref().unwrap_or(&params.username);
    let source = match (
        hop_auth_source(hop, &params.auth, params.reuse_auth_on_jump_hosts),
        &params.auto_key_file,
    ) {
        (HopAuthSource::Destination(_), Some(path)) => {
            HopAuthSource::Destination(SshAuth::KeyFile {
                path: path.clone(),
                passphrase: None,
                certificate: params.certificate_file.clone(),
            })
        }
        (source, _) => source,
    };
    // Certificates: the hop's own explicit certificate (or the one carried by its own key),
    // and its ~/.ssh/config CertificateFile. A hop reusing the destination credentials
    // (opt-in only) also reuses the destination's certificate.
    let (explicit_cert, ssh_config_cert) = match &source {
        HopAuthSource::Destination(_) => (
            params.certificate_file.clone(),
            params.ssh_config_certificate_file.clone(),
        ),
        _ => (
            hop.certificate_file.clone(),
            hop.ssh_config_certificate_file.clone(),
        ),
    };
    let ctx = HopCtx {
        username,
        host: &hop.host,
        port: hop.port,
        index,
        total,
        is_destination: false,

        allow_legacy: hop
            .allow_legacy_ssh_algorithms
            .unwrap_or(params.allow_legacy_ssh_algorithms),
        pubkey: &hop
            .ssh_algorithms
            .as_ref()
            .unwrap_or(&params.ssh_algorithms)
            .pubkey,
        explicit_cert,
        ssh_config_cert,
        clock,
    };
    let mut attempted: Option<SshAuth> = None;
    let mut attempt = AuthAttempt::default();
    let mut used_password: Option<Zeroizing<String>> = None;
    match &source {
        HopAuthSource::Own(auth) | HopAuthSource::Destination(auth) => {
            // A key that needs a passphrase we don't have goes straight to the prompt.
            let missing_passphrase = matches!(
                auth,
                SshAuth::KeyFile { path, passphrase: None, .. } if key_needs_passphrase(path)
            );
            if !missing_passphrase {
                attempt = attempt_auth(handle, &ctx, auth).await;
            }
            used_password = known_password(auth);
            attempted = Some(auth.clone());
        }
        HopAuthSource::AgentOrPrompt => {
            attempt = attempt_auth(handle, &ctx, &SshAuth::Agent).await;
        }
    }
    if attempt.success {
        return Ok(());
    }
    let force_kbd = matches!(attempted, Some(SshAuth::KeyboardInteractive { .. }));
    // Partial success (for example a key accepted, then keyboard-interactive required) or a
    // server offering keyboard-interactive: continue with keyboard-interactive for this hop.
    if (force_kbd || attempt.wants_kbd_interactive())
        && keyboard_interactive(handle, params, &ctx, used_password.clone()).await?
    {
        return Ok(());
    }
    let Some(prompt) = &params.hop_auth_prompt else {
        bail!(
            "SSH authentication failed for jump hop {index}/{total} {username}@{}:{} (no saved credentials for this hop)",
            hop.host,
            hop.port
        );
    };
    let key_path = match &attempted {
        Some(SshAuth::KeyFile { path, .. }) => Some(path.clone()),
        _ => None,
    };
    let kind = match &key_path {
        Some(path) if key_needs_passphrase(path) => HopAuthKind::Passphrase,
        _ => HopAuthKind::Password,
    };
    for retry in 0..3 {
        let answer = clock
            .during(prompt(HopAuthChallenge {
                index,
                total,
                is_destination: false,
                username: username.to_string(),
                host: hop.host.clone(),
                port: hop.port,
                session_name: hop.session_name.clone(),
                kind,
                retry: retry > 0
                    || attempted.is_some() && !matches!(source, HopAuthSource::AgentOrPrompt),
            }))
            .await;
        let Some(secret) = answer else {
            bail!("cancelled by user");
        };
        let auth = match (&kind, &key_path) {
            (HopAuthKind::Passphrase, Some(path)) => SshAuth::KeyFile {
                path: path.clone(),
                passphrase: Some(secret),
                certificate: ctx.explicit_cert.clone(),
            },
            _ => SshAuth::Password(secret),
        };
        let attempt = attempt_auth(handle, &ctx, &auth).await;
        if attempt.success {
            return Ok(());
        }
        if attempt.wants_kbd_interactive()
            && keyboard_interactive(handle, params, &ctx, known_password(&auth)).await?
        {
            return Ok(());
        }
    }
    bail!(
        "SSH authentication failed for jump hop {index}/{total} {username}@{}:{}",
        hop.host,
        hop.port
    )
}

/// Authenticates the final destination, prompting after all jump hops when its secret
/// is not known yet.
async fn authenticate_destination(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    clock: &PromptClock,
) -> Result<()> {
    let total = params.jump_hops.len() + 1;
    let ctx = HopCtx {
        username: &params.username,
        host: &params.host,
        port: params.port,
        index: total,
        total,
        is_destination: true,

        allow_legacy: params.allow_legacy_ssh_algorithms,
        pubkey: &params.ssh_algorithms.pubkey,
        explicit_cert: params.certificate_file.clone(),
        ssh_config_cert: params.ssh_config_certificate_file.clone(),
        clock,
    };
    if let Some(path) = &params.auto_key_file {
        let passphrase = if key_needs_passphrase(path) {
            let Some(prompt) = &params.hop_auth_prompt else {
                bail!("cancelled by user");
            };
            let answer = clock
                .during(prompt(HopAuthChallenge {
                    index: total,
                    total,
                    is_destination: true,
                    username: params.username.clone(),
                    host: params.host.clone(),
                    port: params.port,
                    session_name: params.session_name.clone(),
                    kind: HopAuthKind::Passphrase,
                    retry: false,
                }))
                .await;
            let Some(secret) = answer else {
                bail!("cancelled by user");
            };
            Some(secret)
        } else {
            None
        };
        let key = SshAuth::KeyFile {
            path: path.clone(),
            passphrase,
            certificate: params.certificate_file.clone(),
        };
        let attempt = attempt_auth(handle, &ctx, &key).await;
        if maybe_kbd_interactive(
            handle,
            params,
            &ctx,
            attempt,
            known_password(&params.auth),
            false,
        )
        .await?
        {
            return Ok(());
        }
    }
    if !params.destination_auth_prompt {
        return authenticate_handle(handle, params, &ctx, &params.auth).await;
    }
    // Keyboard-interactive destinations with no saved password go straight to the
    // server's prompts.
    if matches!(
        params.auth,
        SshAuth::KeyboardInteractive { .. } | SshAuth::None
    ) && matches!(params.auth, SshAuth::KeyboardInteractive { .. })
    {
        let attempt = probe_methods(handle, &params.username).await;
        if attempt.success {
            return Ok(());
        }
        if keyboard_interactive(handle, params, &ctx, None).await? {
            return Ok(());
        }
        bail!(
            "SSH authentication failed for {}@{}",
            params.username,
            params.host
        );
    }
    let Some(prompt) = &params.hop_auth_prompt else {
        bail!("cancelled by user");
    };
    let key_path = match &params.auth {
        SshAuth::KeyFile { path, .. } => Some(path.clone()),
        _ => None,
    };
    let kind = if key_path.is_some() {
        HopAuthKind::Passphrase
    } else {
        HopAuthKind::Password
    };
    for attempt_no in 0..3 {
        let answer = clock
            .during(prompt(HopAuthChallenge {
                index: total,
                total,
                is_destination: true,
                username: params.username.clone(),
                host: params.host.clone(),
                port: params.port,
                session_name: params.session_name.clone(),
                kind,
                retry: attempt_no > 0,
            }))
            .await;
        let Some(secret) = answer else {
            bail!("cancelled by user");
        };
        let auth = match &key_path {
            Some(path) => SshAuth::KeyFile {
                path: path.clone(),
                passphrase: Some(secret),
                certificate: params.certificate_file.clone(),
            },
            None => SshAuth::Password(secret),
        };
        let attempt = attempt_auth(handle, &ctx, &auth).await;
        if attempt.success {
            return Ok(());
        }
        if attempt.wants_kbd_interactive()
            && keyboard_interactive(handle, params, &ctx, known_password(&auth)).await?
        {
            return Ok(());
        }
    }
    bail!(
        "SSH authentication failed for {}@{}",
        params.username,
        params.host
    )
}

/// Client config for one connection to `host:port` (the destination or one jump hop).
///
/// Host certificate algorithms are advertised only when a matching `@cert-authority`
/// entry exists for that host and port, decided independently for each hop.
#[cfg(test)]
fn client_config(
    params: &SshConnectParams,
    allow_legacy: bool,
    host: &str,
    port: u16,
) -> client::Config {
    client_config_with(params, preferred_algorithms(allow_legacy), host, port)
}

fn client_config_with(
    params: &SshConnectParams,
    mut preferred: russh::Preferred,
    host: &str,
    port: u16,
) -> client::Config {
    if known_hosts::has_cert_authority_for(
        &params.known_hosts_file(),
        params.user_known_hosts.as_deref(),
        host,
        port,
    ) {
        preferred.host_key_certificates = preferred.key.clone();
    }
    let mut config = client::Config {
        preferred,
        ..Default::default()
    };
    if params.keepalive_secs > 0 {
        config.keepalive_interval = Some(Duration::from_secs(params.keepalive_secs));
        config.keepalive_max = 3;
    }
    config
}

impl SshClient {
    pub async fn connect(params: &SshConnectParams) -> Result<Self> {
        let clock = PromptClock::default();
        let timeout = Duration::from_secs(params.connect_timeout_secs);
        if timeout.is_zero() {
            return Self::connect_inner(params, clock).await;
        }
        let started = std::time::Instant::now();
        let fut = Self::connect_inner(params, clock.clone());
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => return r,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    let active = started.elapsed().saturating_sub(clock.paused());
                    if active >= timeout {
                        return Err(anyhow!(ConnectFailure::Timeout).context(format!(
                            "SSH connection to {}:{} timed out after {} seconds",
                            params.host, params.port, params.connect_timeout_secs
                        )));
                    }
                }
            }
        }
    }

    async fn connect_inner(params: &SshConnectParams, clock: PromptClock) -> Result<Self> {
        let config = Arc::new(client_config_with(
            params,
            custom_algorithms(params.allow_legacy_ssh_algorithms, &params.ssh_algorithms)?,
            &params.host,
            params.port,
        ));
        let mut jump_handles: Vec<Arc<Handle<ClientHandler>>> = Vec::new();
        let hop_total = params.jump_hops.len() + 1;

        for (hop_idx, hop) in params.jump_hops.iter().enumerate() {
            let hop_legacy = hop
                .allow_legacy_ssh_algorithms
                .unwrap_or(params.allow_legacy_ssh_algorithms);
            let hop_algs = hop
                .ssh_algorithms
                .as_ref()
                .unwrap_or(&params.ssh_algorithms);
            let hop_config = Arc::new(client_config_with(
                params,
                custom_algorithms(hop_legacy, hop_algs)?,
                &hop.host,
                hop.port,
            ));
            let hop_handler = ClientHandler {
                host: hop.host.clone(),
                port: hop.port,
                policy: params.host_key_policy,
                known_hosts_path: params.known_hosts_file(),
                user_known_hosts: params.user_known_hosts.clone(),
                prompt: params.host_key_prompt.clone(),
                remote_targets: Arc::new(Mutex::new(HashMap::new())),
                clock: clock.clone(),
                // Never forward the agent to intermediate jump hops.
                forward_agent: false,
            };
            let mut hop_handle = if let Some(prev) = jump_handles.last() {
                let ch = prev
                    .channel_open_direct_tcpip(
                        hop.host.clone(),
                        u32::from(hop.port),
                        "127.0.0.1",
                        0,
                    )
                    .await
                    .with_context(|| format!("ProxyJump channel to {}:{}", hop.host, hop.port))?;
                client::connect_stream(hop_config.clone(), ch.into_stream(), hop_handler)
                    .await
                    .with_context(|| {
                        format!("ProxyJump SSH handshake to {}:{}", hop.host, hop.port)
                    })?
            } else {
                client::connect(
                    hop_config.clone(),
                    (hop.host.as_str(), hop.port),
                    hop_handler,
                )
                .await
                .with_context(|| format!("ProxyJump connect to {}:{}", hop.host, hop.port))?
            };
            authenticate_jump_hop(&mut hop_handle, params, hop, hop_idx + 1, hop_total, &clock)
                .await?;
            jump_handles.push(Arc::new(hop_handle));
        }

        let handler = ClientHandler {
            host: params.host.clone(),
            port: params.port,
            policy: params.host_key_policy,
            known_hosts_path: params.known_hosts_file(),
            user_known_hosts: params.user_known_hosts.clone(),
            prompt: params.host_key_prompt.clone(),
            remote_targets: Arc::new(Mutex::new(HashMap::new())),
            clock: clock.clone(),
            forward_agent: params.forward_agent,
        };
        let remote_targets = handler.remote_targets.clone();
        let mut handle = if let Some(prev) = jump_handles.last() {
            let ch = prev
                .channel_open_direct_tcpip(
                    params.host.clone(),
                    u32::from(params.port),
                    "127.0.0.1",
                    0,
                )
                .await
                .with_context(|| format!("ProxyJump tunnel to {}:{}", params.host, params.port))?;
            client::connect_stream(config, ch.into_stream(), handler)
                .await
                .with_context(|| {
                    format!(
                        "SSH connect via ProxyJump to {}:{}",
                        params.host, params.port
                    )
                })?
        } else {
            client::connect(config, (params.host.as_str(), params.port), handler)
                .await
                .with_context(|| format!("SSH connect to {}:{}", params.host, params.port))?
        };

        authenticate_destination(&mut handle, params, &clock).await?;

        Ok(Self {
            handle: Arc::new(handle),
            _jump_handles: jump_handles,
            remote_targets,
            forward_agent: params.forward_agent,
        })
    }

    /// Opens an interactive PTY shell channel and returns a `Transport` handle.
    pub async fn open_shell(
        &self,
        term_env: &str,
        cols: u32,
        rows: u32,
        sink: OutputSink,
    ) -> Result<SshShellTransport> {
        self.open_shell_with_env(term_env, cols, rows, sink, &Default::default())
            .await
    }

    /// Like `open_shell`, sending `env` variables as SSH `env` requests before the shell
    /// starts. Servers only accept names their `AcceptEnv` allows.
    pub async fn open_shell_with_env(
        &self,
        term_env: &str,
        cols: u32,
        rows: u32,
        sink: OutputSink,
        env: &vaultcrt_core::shorthand::EnvironmentConfig,
    ) -> Result<SshShellTransport> {
        env.validate().map_err(|e| anyhow!(e))?;
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .context("open SSH session channel")?;
        if self.forward_agent {
            // Ask the server to accept forwarded agent channels (auth-agent-req).
            if let Err(e) = channel.agent_forward(true).await {
                log::warn!("agent forwarding request failed: {e}");
            }
        }
        for (name, value) in &env.set {
            channel
                .set_env(false, name.as_str(), value.as_str())
                .await
                .with_context(|| format!("send environment variable {name}"))?;
        }
        // Forward local variables named by the profile's environment.send patterns.
        // Values are read at connect time and never stored or logged; only the name
        // appears in an error.
        if !env.send.is_empty() {
            let local: Vec<(String, String)> = std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect();
            for (name, value) in env.forwarded(local.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            {
                channel
                    .set_env(false, name.as_str(), value.as_str())
                    .await
                    .with_context(|| format!("forward local environment variable {name}"))?;
            }
        }
        channel
            .request_pty(false, term_env, cols, rows, 0, 0, &[])
            .await
            .context("request PTY")?;
        channel
            .request_shell(false)
            .await
            .context("request shell")?;

        let (tx, mut rx) = mpsc::unbounded_channel::<ShellCmd>();
        let connected = Arc::new(AtomicBool::new(true));
        let connected_task = connected.clone();
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queued_task = queued.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => sink(&data),
                            Some(ChannelMsg::ExtendedData { data, .. }) => sink(&data),
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                    cmd = rx.recv() => {
                        match cmd {
                            Some(ShellCmd::Data(bytes)) => {
                                let sent = channel.data(&bytes[..]).await;
                                queued_task.fetch_sub(bytes.len(), Ordering::SeqCst);
                                if sent.is_err() {
                                    break;
                                }
                            }
                            Some(ShellCmd::Resize(c, r)) => {
                                let _ = channel.window_change(c, r, 0, 0).await;
                            }
                            Some(ShellCmd::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                }
            }
            connected_task.store(false, Ordering::SeqCst);
        });

        Ok(SshShellTransport {
            tx,
            connected,
            queued,
        })
    }

    /// Opens an SFTP subsystem channel wrapped in `russh_sftp::client::SftpSession`.
    pub async fn open_sftp(&self) -> Result<Arc<SftpSession>> {
        let channel = self
            .handle
            .channel_open_session()
            .await
            .context("open SSH channel for SFTP")?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .context("request sftp subsystem")?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .context("initialize SFTP session")?;
        Ok(Arc::new(sftp))
    }

    /// Starts every enabled port forward configured for this session:
    /// local (-L), dynamic SOCKS5 (-D) and remote (-R).
    /// Individual failures are reported per rule instead of failing the session.
    pub async fn start_forwards(&self, rules: &[vaultcrt_core::config::PortForward]) -> ForwardSet {
        use vaultcrt_core::config::ForwardKind;
        let mut set = ForwardSet::default();
        for rule in rules.iter().filter(|r| r.enabled) {
            match rule.kind {
                ForwardKind::Local | ForwardKind::Dynamic => {
                    let handle = self.handle.clone();
                    let opener = Arc::new(move |host: String, port: u16| {
                        let handle = handle.clone();
                        async move {
                            let ch = handle
                                .channel_open_direct_tcpip(
                                    host.clone(),
                                    u32::from(port),
                                    "127.0.0.1",
                                    0,
                                )
                                .await
                                .with_context(|| {
                                    format!("open direct-tcpip channel to {host}:{port}")
                                })?;
                            Ok(ch.into_stream())
                        }
                    });
                    match crate::ssh::forward::start_local_or_socks(rule.clone(), opener).await {
                        Ok(active) => {
                            set.status.push(format!(
                                "{} listening on {}",
                                rule.describe(),
                                active.bound_addr
                            ));
                            set.local.push(active);
                        }
                        Err(e) => set
                            .status
                            .push(format!("{} failed: {e:#}", rule.describe())),
                    }
                }
                ForwardKind::Remote => {
                    let bind = normalize_remote_bind_request(rule.bind_host_or_loopback());
                    match self
                        .handle
                        .tcpip_forward(bind.clone(), u32::from(rule.bind_port))
                        .await
                    {
                        Ok(assigned) => {
                            let key = if rule.bind_port == 0 {
                                assigned as u16
                            } else {
                                rule.bind_port
                            };
                            register_remote_target(
                                &self.remote_targets,
                                key,
                                &bind,
                                &rule.target_host,
                                rule.target_port,
                            );
                            set.remote.push((bind.clone(), u32::from(key)));
                            let shown = if rule.bind_port == 0 {
                                assigned
                            } else {
                                u32::from(rule.bind_port)
                            };
                            set.status.push(format!(
                                "{} listening on server port {shown}",
                                rule.describe()
                            ));
                        }
                        Err(e) => set.status.push(format!("{} failed: {e}", rule.describe())),
                    }
                }
            }
        }
        set
    }

    /// Starts a single port-forwarding rule (-L, -D SOCKS5, or -R).
    pub async fn start_one_forward(
        &self,
        rule: &vaultcrt_core::config::PortForward,
    ) -> Result<RunningForward> {
        use vaultcrt_core::config::ForwardKind;
        match rule.kind {
            ForwardKind::Local | ForwardKind::Dynamic => {
                let handle = self.handle.clone();
                let opener = Arc::new(move |host: String, port: u16| {
                    let handle = handle.clone();
                    async move {
                        let ch = handle
                            .channel_open_direct_tcpip(
                                host.clone(),
                                u32::from(port),
                                "127.0.0.1",
                                0,
                            )
                            .await
                            .with_context(|| {
                                format!("open direct-tcpip channel to {host}:{port}")
                            })?;
                        Ok(ch.into_stream())
                    }
                });
                let active =
                    crate::ssh::forward::start_local_or_socks(rule.clone(), opener).await?;
                Ok(RunningForward::Local(active))
            }
            ForwardKind::Remote => {
                let bind = normalize_remote_bind_request(rule.bind_host_or_loopback());
                let assigned = self
                    .handle
                    .tcpip_forward(bind.clone(), u32::from(rule.bind_port))
                    .await
                    .with_context(|| format!("request remote forward {bind}:{}", rule.bind_port))?;
                let key = if rule.bind_port == 0 {
                    assigned as u16
                } else {
                    rule.bind_port
                };
                let active_conns = register_remote_target(
                    &self.remote_targets,
                    key,
                    &bind,
                    &rule.target_host,
                    rule.target_port,
                );
                Ok(RunningForward::Remote {
                    bind_host: bind,
                    port: u32::from(key),
                    active_conns,
                })
            }
        }
    }

    /// Stops a running port forward (cancels local listener or remote tcpip_forward).
    pub async fn stop_forward(&self, running: RunningForward) -> Result<()> {
        match running {
            RunningForward::Local(active) => {
                active.stop();
                Ok(())
            }
            RunningForward::Remote {
                bind_host, port, ..
            } => {
                unregister_remote_target(&self.remote_targets, port as u16, &bind_host);
                self.handle
                    .cancel_tcpip_forward(bind_host, port)
                    .await
                    .context("cancel remote tcpip_forward")
            }
        }
    }
    pub async fn disconnect(&self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "closing session", "en")
            .await
            .context("SSH disconnect")
    }
}

/// Interactive SSH2 shell implementing `vaultcrt_core::traits::Transport`.
pub struct SshShellTransport {
    tx: mpsc::UnboundedSender<ShellCmd>,
    connected: Arc<AtomicBool>,
    /// Bytes queued in `tx` and not yet written to the channel.
    queued: Arc<std::sync::atomic::AtomicUsize>,
}

impl Transport for SshShellTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Ssh2
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        self.queued.fetch_add(data.len(), Ordering::SeqCst);
        self.tx.send(ShellCmd::Data(data.to_vec())).map_err(|_| {
            self.queued.fetch_sub(data.len(), Ordering::SeqCst);
            CoreError::Transport("SSH shell channel closed".into())
        })
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.tx
            .send(ShellCmd::Resize(u32::from(cols), u32::from(rows)))
            .map_err(|_| CoreError::Transport("SSH shell channel closed".into()))
    }

    fn close(&self) -> CoreResult<()> {
        let _ = self.tx.send(ShellCmd::Close);
        self.connected.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    fn queued_output_bytes(&self) -> usize {
        if self.is_connected() {
            self.queued.load(Ordering::SeqCst)
        } else {
            0
        }
    }
}

#[cfg(test)]
mod host_key_tests {
    use super::*;

    #[test]
    fn decision_flow_maps_to_accept_and_save() {
        assert_eq!(
            apply_host_key_decision(HostKeyDecision::AcceptAndSave),
            HostKeyOutcome {
                accept: true,
                save: true
            }
        );
        assert_eq!(
            apply_host_key_decision(HostKeyDecision::AcceptOnce),
            HostKeyOutcome {
                accept: true,
                save: false
            }
        );
        assert_eq!(
            apply_host_key_decision(HostKeyDecision::Reject),
            HostKeyOutcome {
                accept: false,
                save: false
            }
        );
    }

    #[test]
    fn challenge_distinguishes_unknown_changed_known_and_revoked() {
        let unknown = challenge_for(&Check::Unknown, "h", 22, "ssh-ed25519", "SHA256:abc").unwrap();
        assert_eq!(unknown.issue, HostKeyIssue::Unknown);
        assert_eq!(unknown.fingerprint_sha256, "SHA256:abc");

        let prev = vec![known_hosts::KnownKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:old".into(),
        }];
        let changed = challenge_for(
            &Check::Changed {
                known: prev.clone(),
            },
            "h",
            2222,
            "ssh-rsa",
            "SHA256:new",
        )
        .unwrap();
        assert_eq!(changed.issue, HostKeyIssue::Changed { previous: prev });
        assert_eq!(changed.port, 2222);

        assert!(challenge_for(&Check::Known, "h", 22, "ssh-ed25519", "x").is_none());
        assert!(challenge_for(&Check::Revoked, "h", 22, "ssh-ed25519", "x").is_none());
    }
}

/// Handle to a single active port forward (-L, -D SOCKS5, or -R).
pub enum RunningForward {
    Local(crate::ssh::forward::ActiveForward),
    Remote {
        bind_host: String,
        port: u32,
        active_conns: crate::ssh::forward::ActiveConnCounter,
    },
}

impl RunningForward {
    /// Shared live connection counter for this active forward.
    pub fn active_counter(&self) -> crate::ssh::forward::ActiveConnCounter {
        match self {
            RunningForward::Local(a) => a.active_counter(),
            RunningForward::Remote { active_conns, .. } => active_conns.clone(),
        }
    }

    /// Live number of client connections currently served by this forward.
    pub fn active_connections(&self) -> usize {
        self.active_counter().get()
    }
}

impl RunningForward {
    pub fn bound_summary(&self) -> String {
        match self {
            RunningForward::Local(a) => format!("listening on {}", a.bound_summary()),
            RunningForward::Remote {
                bind_host, port, ..
            } => {
                if bind_host.contains(':') && !bind_host.starts_with('[') {
                    format!("server listening on [{bind_host}]:{port}")
                } else {
                    format!("server listening on {bind_host}:{port}")
                }
            }
        }
    }
}
/// Running forwards for one SSH connection; dropping it stops local/SOCKS5 listeners.
#[derive(Default)]
pub struct ForwardSet {
    pub local: Vec<crate::ssh::forward::ActiveForward>,
    pub remote: Vec<(String, u32)>,
    /// Human-readable per-rule results for the status line.
    pub status: Vec<String>,
}

impl ForwardSet {
    pub fn is_empty(&self) -> bool {
        self.local.is_empty() && self.remote.is_empty()
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::ssh_config::JumpHop;

    fn names<T: AsRef<str>>(v: &[T]) -> Vec<String> {
        v.iter().map(|x| x.as_ref().to_string()).collect()
    }

    fn key_names(p: &russh::Preferred) -> Vec<String> {
        p.key.iter().map(|k| k.to_string()).collect()
    }

    fn is_legacy(name: &str) -> bool {
        name.contains("cbc")
            || name == "ssh-dss"
            || name == "ssh-rsa"
            || name.starts_with("hmac-sha1")
            || matches!(
                name,
                "diffie-hellman-group1-sha1"
                    | "diffie-hellman-group14-sha1"
                    | "diffie-hellman-group-exchange-sha1"
            )
    }

    #[test]
    fn modern_preferred_algorithms_exclude_legacy() {
        let p = preferred_algorithms(false);
        let mut all = names(&p.kex);
        all.extend(key_names(&p));
        all.extend(names(&p.cipher));
        all.extend(names(&p.mac));
        for n in &all {
            assert!(!is_legacy(n), "legacy algorithm offered by default: {n}");
        }
        let ciphers = names(&p.cipher);
        assert!(ciphers.iter().any(|c| c == "chacha20-poly1305@openssh.com"));
        assert!(ciphers.iter().any(|c| c == "aes256-ctr"));
        let kex = names(&p.kex);
        assert!(kex.iter().any(|k| k == "mlkem768x25519-sha256"));
        assert!(kex.iter().any(|k| k == "curve25519-sha256"));
        assert!(kex.iter().any(|k| k == "ecdh-sha2-nistp256"));
        assert!(kex.iter().any(|k| k == "diffie-hellman-group14-sha256"));
        let keys = key_names(&p);
        assert!(keys.iter().any(|k| k == "ssh-ed25519"));
        assert!(keys.iter().any(|k| k == "rsa-sha2-256"));
        assert!(names(&p.mac).iter().any(|m| m == "hmac-sha2-256"));
    }

    #[test]
    fn legacy_preferred_algorithms_include_legacy_after_modern() {
        let p = preferred_algorithms(true);
        let ciphers = names(&p.cipher);
        for c in ["aes256-cbc", "aes192-cbc", "aes128-cbc"] {
            assert!(ciphers.iter().any(|x| x == c), "missing {c}");
        }
        assert!(
            ciphers.iter().position(|c| c == "aes256-ctr")
                < ciphers.iter().position(|c| c == "aes256-cbc")
        );
        let keys = key_names(&p);
        assert!(keys.iter().any(|k| k == "ssh-dss"));
        assert!(keys.iter().any(|k| k == "ssh-rsa"));
        assert!(
            keys.iter().position(|k| k == "ssh-ed25519") < keys.iter().position(|k| k == "ssh-dss")
        );
        let kex = names(&p.kex);
        for k in [
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
        ] {
            assert!(kex.iter().any(|x| x == k), "missing {k}");
        }
        let macs = names(&p.mac);
        assert!(macs.iter().any(|m| m == "hmac-sha1"));
        assert!(macs.iter().any(|m| m == "hmac-sha1-etm@openssh.com"));
    }

    #[test]
    fn core_algorithm_catalog_matches_russh() {
        use vaultcrt_core::shorthand::AlgKind;
        for legacy in [false, true] {
            let p = preferred_algorithms(legacy);
            let kex: Vec<String> = p
                .kex
                .iter()
                .filter(|k| !is_kex_marker(k))
                .map(|k| k.as_ref().to_string())
                .collect();
            for (kind, actual) in [
                (AlgKind::Ciphers, names(&p.cipher)),
                (AlgKind::Macs, names(&p.mac)),
                (AlgKind::Kex, kex),
                (AlgKind::HostKey, key_names(&p)),
            ] {
                assert_eq!(kind.resolve("", legacy).unwrap(), actual, "{kind:?}");
            }
        }
    }

    #[test]
    fn custom_algorithms_apply_and_keep_kex_markers() {
        let custom = vaultcrt_core::shorthand::SshAlgorithms {
            ciphers: "aes128-ctr".into(),
            kex: "curve25519-sha256".into(),
            host_key: "ssh-ed25519".into(),
            macs: "-hmac-sha2-512".into(),
            ..Default::default()
        };
        let p = custom_algorithms(false, &custom).unwrap();
        assert_eq!(names(&p.cipher), ["aes128-ctr"]);
        assert_eq!(key_names(&p), ["ssh-ed25519"]);
        assert_eq!(p.kex[0], russh::kex::CURVE25519);
        assert!(
            p.kex
                .contains(&russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
        );
        assert_eq!(p.mac.len(), 3);
        let legacy = vaultcrt_core::shorthand::SshAlgorithms {
            ciphers: "aes128-cbc".into(),
            ..Default::default()
        };
        assert!(custom_algorithms(false, &legacy).is_err());
        assert!(custom_algorithms(true, &legacy).is_ok());
        let bad_pubkey = vaultcrt_core::shorthand::SshAlgorithms {
            pubkey: "not-a-real-alg".into(),
            ..Default::default()
        };
        assert!(custom_algorithms(false, &bad_pubkey).is_err());
        let legacy_pubkey = vaultcrt_core::shorthand::SshAlgorithms {
            pubkey: "+ssh-rsa".into(),
            ..Default::default()
        };
        assert!(custom_algorithms(false, &legacy_pubkey).is_err());
        assert!(custom_algorithms(true, &legacy_pubkey).is_ok());
    }

    #[test]
    fn pubkey_plan_filters_orders_and_gates_legacy() {
        use russh::keys::HashAlg;
        use russh::keys::ssh_key::Algorithm as A;

        let rsa = A::Rsa { hash: None };
        let ed = A::Ed25519;

        // Empty list keeps default behavior (None).
        assert_eq!(pubkey_plan("", false, &rsa, false).unwrap(), None);
        assert_eq!(pubkey_plan("   ", true, &ed, true).unwrap(), None);

        // RSA orders hashes according to the configured list.
        let plan = pubkey_plan("rsa-sha2-256,rsa-sha2-512", false, &rsa, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            plan,
            vec![
                PubkeySig {
                    name: "rsa-sha2-256",
                    hash: Some(HashAlg::Sha256),
                },
                PubkeySig {
                    name: "rsa-sha2-512",
                    hash: Some(HashAlg::Sha512),
                },
            ]
        );

        // Legacy ssh-rsa requires allow_legacy = true.
        assert!(pubkey_plan("+ssh-rsa", false, &rsa, false).is_err());
        let legacy_plan = pubkey_plan("rsa-sha2-256,ssh-rsa", true, &rsa, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            legacy_plan,
            vec![
                PubkeySig {
                    name: "rsa-sha2-256",
                    hash: Some(HashAlg::Sha256),
                },
                PubkeySig {
                    name: "ssh-rsa",
                    hash: None,
                },
            ]
        );

        // Key with no matching algorithm produces an empty plan (skip).
        let skip = pubkey_plan("rsa-sha2-256", false, &ed, false)
            .unwrap()
            .unwrap();
        assert!(skip.is_empty());

        // Certificate variants are matched separately from plain keys.
        let cert_only = pubkey_plan("ssh-ed25519-cert-v01@openssh.com", false, &ed, true)
            .unwrap()
            .unwrap();
        assert_eq!(
            cert_only,
            vec![PubkeySig {
                name: "ssh-ed25519-cert-v01@openssh.com",
                hash: None,
            }]
        );
        assert!(
            pubkey_plan("ssh-ed25519-cert-v01@openssh.com", false, &ed, false)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(
            pubkey_plan("ssh-ed25519", false, &ed, true)
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn ssh_auth_debug_redacts_secrets() {
        let pw = SshAuth::Password("hunter2-secret".to_string().into());
        let dbg = format!("{pw:?}");
        assert!(!dbg.contains("hunter2-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"));
        let key = SshAuth::KeyFile {
            path: PathBuf::from("/home/u/.ssh/id_ed25519"),
            passphrase: Some("phrase-secret".to_string().into()),
            certificate: None,
        };
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("phrase-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("id_ed25519"));
        let hop = JumpHop {
            auth: Some(SshAuth::Password("hop-secret".to_string().into())),
            ..JumpHop::new("bastion".into(), 22, None, None)
        };
        let dbg = format!("{hop:?}");
        assert!(!dbg.contains("hop-secret"), "{dbg}");
        assert_eq!(format!("{:?}", SshAuth::Agent), "Agent");
    }

    #[test]
    fn hop_auth_source_rules() {
        let dest = SshAuth::Password("dest-pass".to_string().into());
        let bare = JumpHop::new("bastion".into(), 22, None, None);
        assert_eq!(
            hop_auth_source(&bare, &dest, false),
            HopAuthSource::AgentOrPrompt
        );
        assert_eq!(
            hop_auth_source(&bare, &dest, true),
            HopAuthSource::Destination(dest.clone())
        );
        let own = JumpHop {
            auth: Some(SshAuth::Password("own".to_string().into())),
            ..JumpHop::new("bastion".into(), 22, None, None)
        };
        assert_eq!(
            hop_auth_source(&own, &dest, true),
            HopAuthSource::Own(SshAuth::Password("own".to_string().into()))
        );
        let keyed = JumpHop::new("bastion".into(), 22, None, Some(PathBuf::from("/k")));
        assert_eq!(
            hop_auth_source(&keyed, &dest, false),
            HopAuthSource::Own(SshAuth::KeyFile {
                path: PathBuf::from("/k"),
                passphrase: None,
                certificate: None,
            })
        );
    }
}

#[cfg(test)]
mod cert_advertisement_tests {
    use super::*;

    fn params(
        own: &std::path::Path,
        user: Option<&std::path::Path>,
        host: &str,
        port: u16,
    ) -> SshConnectParams {
        SshConnectParams {
            host: host.into(),
            port,
            username: "u".into(),
            auth: SshAuth::Agent,
            term_env: "xterm".into(),
            cols: 80,
            rows: 24,
            keepalive_secs: 0,
            host_key_policy: HostKeyPolicy::Strict,
            known_hosts_path: Some(own.to_path_buf()),
            user_known_hosts: user.map(std::path::Path::to_path_buf),
            host_key_prompt: None,
            jump_hops: Vec::new(),
            allow_legacy_ssh_algorithms: false,
            reuse_auth_on_jump_hosts: false,
            hop_auth_prompt: None,
            destination_auth_prompt: false,
            session_name: None,
            certificate_file: None,
            ssh_config_certificate_file: None,
            kbd_interactive_prompt: None,
            connect_timeout_secs: 0,
            forward_agent: false,
            ssh_algorithms: Default::default(),
            auto_key_file: None,
        }
    }

    fn ca_line(patterns: &str) -> String {
        // Any syntactically valid public key works: advertisement only checks patterns.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca");
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let text = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        let mut it = text.split_whitespace();
        format!(
            "@cert-authority {patterns} {} {}\n",
            it.next().unwrap(),
            it.next().unwrap()
        )
    }

    #[test]
    fn preferred_algorithms_do_not_advertise_certificates_by_default() {
        assert!(preferred_algorithms(false).host_key_certificates.is_empty());
        assert!(preferred_algorithms(true).host_key_certificates.is_empty());
    }

    #[test]
    fn certificate_algorithms_advertised_only_with_matching_cert_authority() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");

        // No known_hosts at all.
        let p = params(&own, Some(&user), "web.example", 22);
        assert!(
            client_config(&p, false, "web.example", 22)
                .preferred
                .host_key_certificates
                .is_empty()
        );

        // Plain host key entries and a CA for a different host do not count.
        std::fs::write(
            &own,
            format!("web.example ssh-ed25519 AAAA\n{}", ca_line("*.internal")),
        )
        .unwrap();
        assert!(
            client_config(&p, false, "web.example", 22)
                .preferred
                .host_key_certificates
                .is_empty()
        );

        // Matching CA in the user's file: advertise the certificate variant of each
        // offered host key algorithm.
        std::fs::write(&user, ca_line("*.example,!bad.example")).unwrap();
        let cfg = client_config(&p, false, "web.example", 22);
        assert!(!cfg.preferred.host_key_certificates.is_empty());
        assert_eq!(
            cfg.preferred.host_key_certificates.to_vec(),
            cfg.preferred.key.to_vec()
        );
        // Negated pattern: not advertised.
        assert!(
            client_config(&p, false, "bad.example", 22)
                .preferred
                .host_key_certificates
                .is_empty()
        );

        // Port-specific CA entry only matches that port.
        std::fs::remove_file(&user).unwrap();
        std::fs::write(&own, ca_line("[web.example]:2222")).unwrap();
        assert!(
            client_config(&p, false, "web.example", 22)
                .preferred
                .host_key_certificates
                .is_empty()
        );
        assert!(
            !client_config(&p, false, "web.example", 2222)
                .preferred
                .host_key_certificates
                .is_empty()
        );

        // Per-hop decision: a jump hop is evaluated for its own host, independently of
        // the destination.
        std::fs::write(&own, ca_line("bastion.example")).unwrap();
        let p = params(&own, None, "web.example", 22);
        assert!(
            !client_config(&p, false, "bastion.example", 22)
                .preferred
                .host_key_certificates
                .is_empty()
        );
        assert!(
            client_config(&p, false, &p.host, p.port)
                .preferred
                .host_key_certificates
                .is_empty()
        );
    }
}

#[cfg(test)]
mod alpha13_tests {
    use super::*;

    #[test]
    fn single_password_prompt_detection() {
        let p = |prompt: &str, echo: bool| KbdInteractivePromptItem {
            prompt: prompt.into(),
            echo,
        };
        assert!(is_single_password_prompt(&[p("Password: ", false)]));
        assert!(!is_single_password_prompt(&[p("Password: ", true)]));
        assert!(!is_single_password_prompt(&[p(
            "Verification code: ",
            false
        )]));
        assert!(!is_single_password_prompt(&[
            p("Password: ", false),
            p("Password: ", false)
        ]));
    }

    #[test]
    fn sibling_certificate_is_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id_x");
        std::fs::write(&key, "k").unwrap();
        assert!(resolve_client_certificate(&key, None, None).is_none());
        let cert = dir.path().join("id_x-cert.pub");
        std::fs::write(&cert, "c").unwrap();
        assert_eq!(
            resolve_client_certificate(&key, None, None),
            Some(cert.clone())
        );
        let explicit = dir.path().join("explicit-cert.pub");
        std::fs::write(&explicit, "c").unwrap();
        assert_eq!(
            resolve_client_certificate(&key, Some(&explicit), None),
            Some(explicit)
        );
    }

    #[test]
    fn prompt_clock_accumulates_pause() {
        let clock = PromptClock::default();
        clock.pause();
        std::thread::sleep(Duration::from_millis(20));
        assert!(clock.paused() >= Duration::from_millis(15));
        clock.resume();
        let p = clock.paused();
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(clock.paused(), p);
    }

    #[test]
    fn keyboard_interactive_auth_debug_is_redacted() {
        let a = SshAuth::KeyboardInteractive {
            password: Some("topsecret".to_string().into()),
        };
        let d = format!("{a:?}");
        assert!(!d.contains("topsecret"));
    }
}
