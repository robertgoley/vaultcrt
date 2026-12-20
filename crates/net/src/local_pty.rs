//! Local Shell transport using `portable-pty` (Unix PTY and Windows ConPTY).

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use portable_pty::{CommandBuilder, MasterPty, NativePtySystem, PtySize, PtySystem};
use vaultcrt_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};

use crate::OutputSink;

/// Local interactive shell running inside a native PTY / ConPTY.
pub struct LocalPtyTransport {
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    connected: Arc<AtomicBool>,
}

impl LocalPtyTransport {
    /// Spawns the user's default login shell (or `shell_override` if provided).
    pub fn spawn(
        cols: u16,
        rows: u16,
        term_env: &str,
        shell_override: Option<&str>,
        sink: OutputSink,
    ) -> Result<Self> {
        let pty_system = NativePtySystem::default();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(1),
                cols: cols.max(2),
                pixel_width: 0,
                pixel_height: 0,
            })
            .context("open local PTY")?;

        let shell_cmd = shell_override
            .map(ToOwned::to_owned)
            .unwrap_or_else(default_shell);

        let mut cmd = CommandBuilder::new(&shell_cmd);
        cmd.env("TERM", term_env);
        if let Some(home) = dirs::home_dir() {
            cmd.cwd(home);
        }

        let _child = pair
            .slave
            .spawn_command(cmd)
            .with_context(|| format!("spawn local shell: {shell_cmd}"))?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().context("clone PTY reader")?;
        let writer = pair.master.take_writer().context("take PTY writer")?;
        let connected = Arc::new(AtomicBool::new(true));
        let connected_flag = connected.clone();

        std::thread::Builder::new()
            .name("vaultcrt-pty-reader".into())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sink(&buf[..n]),
                    }
                }
                connected_flag.store(false, Ordering::SeqCst);
            })?;

        Ok(Self {
            master: Mutex::new(pair.master),
            writer: Mutex::new(writer),
            connected,
        })
    }
}

fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string())
    }
}

impl Transport for LocalPtyTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::LocalShell
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        let mut w = self.writer.lock();
        w.write_all(data)
            .and_then(|_| w.flush())
            .map_err(|e| CoreError::Transport(format!("PTY write: {e}")))
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.master
            .lock()
            .resize(PtySize {
                rows: rows.max(1),
                cols: cols.max(2),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| CoreError::Transport(format!("PTY resize: {e}")))
    }

    fn close(&self) -> CoreResult<()> {
        self.connected.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}
