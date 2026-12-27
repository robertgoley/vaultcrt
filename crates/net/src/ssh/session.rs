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
    },
    /// Keys held by the SSH agent (SSH_AUTH_SOCK on Unix, OpenSSH named pipe / Pageant on Windows).
    Agent,
    None,
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshAuth::Password(_) => f.debug_tuple("Password").field(&"<redacted>").finish(),
            SshAuth::KeyFile { path, passphrase } => f
                .debug_struct("KeyFile")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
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
            let outcome = apply_host_key_decision(prompt(challenge).await);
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
async fn authenticate_with_agent(
    handle: &mut Handle<ClientHandler>,
    username: &str,
) -> Result<bool> {
    use russh::keys::agent::AgentIdentity;
    use russh::keys::agent::client::AgentClient;

    #[cfg(unix)]
    let mut agent = AgentClient::connect_env()
        .await
        .map_err(|e| anyhow!("no SSH agent reachable via SSH_AUTH_SOCK: {e}"))?;
    #[cfg(windows)]
    let mut agent = {
        let pipe = std::env::var("SSH_AUTH_SOCK")
            .unwrap_or_else(|_| r"\\.\pipe\openssh-ssh-agent".to_string());
        match AgentClient::connect_named_pipe(&pipe).await {
            Ok(a) => a.dynamic(),
            Err(_) => AgentClient::connect_pageant()
                .await
                .map(|a| a.dynamic())
                .map_err(|e| anyhow!("no SSH agent reachable (named pipe or Pageant): {e}"))?,
        }
    };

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
        let hash = if key.algorithm().is_rsa() {
            rsa_hash.or(Some(russh::keys::HashAlg::Sha256))
        } else {
            None
        };
        let result = handle
            .authenticate_publickey_with(username, key, hash, &mut agent)
            .await
            .map_err(|e| anyhow!("SSH agent could not sign: {e}"))?;
        if result.success() {
            return Ok(true);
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
}

async fn authenticate_handle(
    handle: &mut Handle<ClientHandler>,
    username: &str,
    host: &str,
    auth: &SshAuth,
) -> Result<()> {
    let authed = match auth {
        SshAuth::Password(pw) => handle
            .authenticate_password(username, pw.as_str())
            .await
            .context("SSH password auth")?
            .success(),
        SshAuth::KeyFile { path, passphrase } => {
            let raw = keys::read_key_file(path)
                .map_err(|e| anyhow!("read key {}: {e}", path.display()))?;
            let key = keys::decode_key(&raw, passphrase.as_deref().map(|p| p.as_str()))
                .map_err(|e| anyhow!("decode key {}: {e}", path.display()))?;
            let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            handle
                .authenticate_publickey(username, key_with_alg)
                .await
                .context("SSH publickey auth")?
                .success()
        }
        SshAuth::Agent => authenticate_with_agent(handle, username).await?,
        SshAuth::None => handle
            .authenticate_none(username)
            .await
            .context("SSH none auth")?
            .success(),
    };
    if !authed {
        bail!("SSH authentication failed for {username}@{host}");
    }
    Ok(())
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

async fn try_auth(handle: &mut Handle<ClientHandler>, username: &str, auth: &SshAuth) -> bool {
    match auth {
        SshAuth::Password(pw) => handle
            .authenticate_password(username, pw.as_str())
            .await
            .map(|r| r.success())
            .unwrap_or(false),
        SshAuth::KeyFile { path, passphrase } => {
            let Ok(raw) = keys::read_key_file(path) else {
                return false;
            };
            let Ok(key) = keys::decode_key(&raw, passphrase.as_deref().map(|p| p.as_str())) else {
                return false;
            };
            let hash_alg = handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            handle
                .authenticate_publickey(username, key_with_alg)
                .await
                .map(|r| r.success())
                .unwrap_or(false)
        }
        SshAuth::Agent => authenticate_with_agent(handle, username)
            .await
            .unwrap_or(false),
        SshAuth::None => handle
            .authenticate_none(username)
            .await
            .map(|r| r.success())
            .unwrap_or(false),
    }
}

/// Authenticates one jump hop with its own credentials, prompting in place when needed.
async fn authenticate_jump_hop(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
    hop: &crate::ssh_config::JumpHop,
    index: usize,
    total: usize,
) -> Result<()> {
    let username = hop.username.as_deref().unwrap_or(&params.username);
    let source = hop_auth_source(hop, &params.auth, params.reuse_auth_on_jump_hosts);
    let mut attempted: Option<SshAuth> = None;
    let mut ok = false;
    match &source {
        HopAuthSource::Own(auth) | HopAuthSource::Destination(auth) => {
            // A key that needs a passphrase we don't have goes straight to the prompt.
            let missing_passphrase = matches!(
                auth,
                SshAuth::KeyFile { path, passphrase: None } if key_needs_passphrase(path)
            );
            if !missing_passphrase {
                ok = try_auth(handle, username, auth).await;
            }
            attempted = Some(auth.clone());
        }
        HopAuthSource::AgentOrPrompt => {
            ok = try_auth(handle, username, &SshAuth::Agent).await;
        }
    }
    if ok {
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
    for attempt in 0..3 {
        let answer = prompt(HopAuthChallenge {
            index,
            total,
            is_destination: false,
            username: username.to_string(),
            host: hop.host.clone(),
            port: hop.port,
            session_name: hop.session_name.clone(),
            kind,
            retry: attempt > 0
                || attempted.is_some() && !matches!(source, HopAuthSource::AgentOrPrompt),
        })
        .await;
        let Some(secret) = answer else {
            bail!("cancelled by user");
        };
        let auth = match (&kind, &key_path) {
            (HopAuthKind::Passphrase, Some(path)) => SshAuth::KeyFile {
                path: path.clone(),
                passphrase: Some(secret),
            },
            _ => SshAuth::Password(secret),
        };
        if try_auth(handle, username, &auth).await {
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
) -> Result<()> {
    if !params.destination_auth_prompt {
        return authenticate_handle(handle, &params.username, &params.host, &params.auth).await;
    }
    let total = params.jump_hops.len() + 1;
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
    for attempt in 0..3 {
        let answer = prompt(HopAuthChallenge {
            index: total,
            total,
            is_destination: true,
            username: params.username.clone(),
            host: params.host.clone(),
            port: params.port,
            session_name: params.session_name.clone(),
            kind,
            retry: attempt > 0,
        })
        .await;
        let Some(secret) = answer else {
            bail!("cancelled by user");
        };
        let auth = match &key_path {
            Some(path) => SshAuth::KeyFile {
                path: path.clone(),
                passphrase: Some(secret),
            },
            None => SshAuth::Password(secret),
        };
        if try_auth(handle, &params.username, &auth).await {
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
fn client_config(
    params: &SshConnectParams,
    allow_legacy: bool,
    host: &str,
    port: u16,
) -> client::Config {
    let mut preferred = preferred_algorithms(allow_legacy);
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
        let config = Arc::new(client_config(
            params,
            params.allow_legacy_ssh_algorithms,
            &params.host,
            params.port,
        ));
        let mut jump_handles: Vec<Arc<Handle<ClientHandler>>> = Vec::new();
        let hop_total = params.jump_hops.len() + 1;

        for (hop_idx, hop) in params.jump_hops.iter().enumerate() {
            let hop_legacy = hop
                .allow_legacy_ssh_algorithms
                .unwrap_or(params.allow_legacy_ssh_algorithms);
            let hop_config = Arc::new(client_config(params, hop_legacy, &hop.host, hop.port));
            let hop_handler = ClientHandler {
                host: hop.host.clone(),
                port: hop.port,
                policy: params.host_key_policy,
                known_hosts_path: params.known_hosts_file(),
                user_known_hosts: params.user_known_hosts.clone(),
                prompt: params.host_key_prompt.clone(),
                remote_targets: Arc::new(Mutex::new(HashMap::new())),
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
            authenticate_jump_hop(&mut hop_handle, params, hop, hop_idx + 1, hop_total).await?;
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

        authenticate_destination(&mut handle, params).await?;

        Ok(Self {
            handle: Arc::new(handle),
            _jump_handles: jump_handles,
            remote_targets,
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
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .context("open SSH session channel")?;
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
                                if channel.data(&bytes[..]).await.is_err() {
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

        Ok(SshShellTransport { tx, connected })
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
}

impl Transport for SshShellTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Ssh2
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        self.tx
            .send(ShellCmd::Data(data.to_vec()))
            .map_err(|_| CoreError::Transport("SSH shell channel closed".into()))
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
    fn ssh_auth_debug_redacts_secrets() {
        let pw = SshAuth::Password("hunter2-secret".to_string().into());
        let dbg = format!("{pw:?}");
        assert!(!dbg.contains("hunter2-secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"));
        let key = SshAuth::KeyFile {
            path: PathBuf::from("/home/u/.ssh/id_ed25519"),
            passphrase: Some("phrase-secret".to_string().into()),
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
                passphrase: None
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
