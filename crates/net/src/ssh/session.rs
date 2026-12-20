//! Async SSH2 session & interactive shell transport built on `russh` 0.66.
//!
//! Adapted from TernaryShell (`src/ssh/session.rs`, commit `ca1c818`, MIT) and upgraded to
//! `russh` 0.66 + `russh-sftp` 4.0, decoupled from `egui` and TernaryShell's bookmark model.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, Handle, Handler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use termbot_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};
use tokio::sync::mpsc;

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

/// Authentication credentials supplied when opening an SSH session.
#[derive(Clone, Debug)]
pub enum SshAuth {
    Password(String),
    KeyFile {
        path: PathBuf,
        passphrase: Option<String>,
    },
    None,
}

/// Parameters for connecting an SSH2 session.
#[derive(Clone, Debug)]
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
}

struct ClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => russh::keys::PublicKey::from(c.public_key().clone()),
        };
        let path = crate::ssh::home_dir().join(".ssh/known_hosts");
        match known_hosts::check(&path, None, &self.host, self.port, &pubkey)? {
            Check::Known => Ok(true),
            Check::Unknown if self.policy == HostKeyPolicy::AcceptNew => {
                let _ = known_hosts::learn(&path, &self.host, self.port, &pubkey);
                Ok(true)
            }
            Check::Unknown => bail!("unknown host key for {}:{}", self.host, self.port),
            Check::Changed { .. } => {
                bail!("HOST KEY CHANGED for {}:{} — connection refused", self.host, self.port)
            }
            Check::Revoked => {
                bail!("host key for {}:{} is @revoked — connection refused", self.host, self.port)
            }
        }
    }
}

enum ShellCmd {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Connected SSH2 client handle capable of opening interactive shells and SFTP channels.
pub struct SshClient {
    handle: Arc<Handle<ClientHandler>>,
}

impl SshClient {
    pub async fn connect(params: &SshConnectParams) -> Result<Self> {
        let mut config = client::Config::default();
        if params.keepalive_secs > 0 {
            config.keepalive_interval = Some(Duration::from_secs(params.keepalive_secs));
            config.keepalive_max = 3;
        }
        let handler = ClientHandler {
            host: params.host.clone(),
            port: params.port,
            policy: params.host_key_policy,
        };
        let mut handle = client::connect(
            Arc::new(config),
            (params.host.as_str(), params.port),
            handler,
        )
        .await
        .with_context(|| format!("SSH connect to {}:{}", params.host, params.port))?;

        let authed = match &params.auth {
            SshAuth::Password(pw) => handle
                .authenticate_password(&params.username, pw)
                .await
                .context("SSH password auth")?
                .success(),
            SshAuth::KeyFile { path, passphrase } => {
                let raw = keys::read_key_file(path)
                    .map_err(|e| anyhow!("read key {}: {e}", path.display()))?;
                let key = keys::decode_key(&raw, passphrase.as_deref())
                    .map_err(|e| anyhow!("decode key {}: {e}", path.display()))?;
                let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
                let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                handle
                    .authenticate_publickey(&params.username, key_with_alg)
                    .await
                    .context("SSH publickey auth")?
                    .success()
            }
            SshAuth::None => handle
                .authenticate_none(&params.username)
                .await
                .context("SSH none auth")?
                .success(),
        };

        if !authed {
            bail!("SSH authentication failed for {}@{}", params.username, params.host);
        }

        Ok(Self {
            handle: Arc::new(handle),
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
        channel.request_shell(false).await.context("request shell")?;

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

    pub async fn disconnect(&self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "closing session", "en")
            .await
            .context("SSH disconnect")
    }
}

/// Interactive SSH2 shell implementing `termbot_core::traits::Transport`.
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
