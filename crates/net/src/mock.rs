//! Deterministic in-memory `MockTransport` for automated unit tests and MCP UI testing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use termbot_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};

use crate::OutputSink;

/// Deterministic mock transport:
/// - Tests and MCP tools call `inject_output(bytes)` to feed arbitrary VT/ANSI streams into the terminal.
/// - Keystrokes & command-window sends are captured in `sent_input()`, and optionally echoed back.
pub struct MockTransport {
    sink: OutputSink,
    sent: Mutex<Vec<u8>>,
    resizes: Mutex<Vec<(u16, u16)>>,
    connected: AtomicBool,
    local_echo: AtomicBool,
}

impl MockTransport {
    pub fn new(sink: OutputSink, local_echo: bool) -> Arc<Self> {
        Arc::new(Self {
            sink,
            sent: Mutex::new(Vec::new()),
            resizes: Mutex::new(Vec::new()),
            connected: AtomicBool::new(true),
            local_echo: AtomicBool::new(local_echo),
        })
    }

    /// Injects synthetic remote output bytes directly into the attached terminal.
    pub fn inject_output(&self, bytes: &[u8]) {
        (self.sink)(bytes);
    }

    /// Returns a copy of all input bytes sent through this transport so far.
    pub fn sent_input(&self) -> Vec<u8> {
        self.sent.lock().clone()
    }

    /// Clears captured input bytes.
    pub fn clear_sent(&self) {
        self.sent.lock().clear();
    }

    /// Returns recorded `(cols, rows)` resize notifications.
    pub fn resizes(&self) -> Vec<(u16, u16)> {
        self.resizes.lock().clone()
    }

    pub fn set_local_echo(&self, enabled: bool) {
        self.local_echo.store(enabled, Ordering::SeqCst);
    }
}

impl Transport for MockTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Mock
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        if !self.is_connected() {
            return Err(CoreError::Transport("MockTransport is closed".into()));
        }
        self.sent.lock().extend_from_slice(data);
        if self.local_echo.load(Ordering::SeqCst) {
            // Translate CR to CRLF for convenient interactive mock echo
            let mut echoed = Vec::with_capacity(data.len());
            for &b in data {
                if b == b'\r' {
                    echoed.extend_from_slice(b"\r\n");
                } else {
                    echoed.push(b);
                }
            }
            (self.sink)(&echoed);
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        self.resizes.lock().push((cols, rows));
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        self.connected.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_transport_inject_and_echo() {
        let out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_c = out.clone();
        let mock = MockTransport::new(
            Arc::new(move |b| out_c.lock().extend_from_slice(b)),
            true,
        );
        mock.inject_output(b"welcome> ");
        mock.send_bytes(b"ls\r").unwrap();
        mock.resize(120, 40).unwrap();

        assert_eq!(mock.sent_input(), b"ls\r");
        assert_eq!(out.lock().as_slice(), b"welcome> ls\r\n");
        assert_eq!(mock.resizes(), vec![(120, 40)]);

        mock.close().unwrap();
        assert!(mock.send_bytes(b"x").is_err());
    }
}
