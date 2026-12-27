//! Network & session transports for VaultCRT:
//! - SSH2 (`russh` 0.66) with host-key verification, key loading, RSA signing, ProxyJump, and port forwarding
//! - SFTP (`russh-sftp` 4.0) remote file operations
//! - OpenSSH `~/.ssh/config` parser
//! - Telnet (RFC 854) & Raw TCP transports
//! - Local Shell PTY (`portable-pty` 0.9: Unix PTY / Windows ConPTY)
//! - Deterministic `MockTransport` for automated & MCP testing
//! - Asciinema v2 session recording

use std::sync::Arc;

pub mod local_pty;
pub mod logon_actions;
pub mod mock;
pub mod recording;
pub mod rules;
pub mod sftp;
pub mod ssh;
pub mod ssh_config;
pub mod switchable;
pub mod telnet;

/// Callback invoked whenever a transport receives output bytes from a remote or local session.
pub type OutputSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Callback invoked to wake the UI (e.g., `egui::Context::request_repaint`) without coupling
/// `vaultcrt-net` to `egui`.
pub type RepaintCallback = Arc<dyn Fn() + Send + Sync>;
