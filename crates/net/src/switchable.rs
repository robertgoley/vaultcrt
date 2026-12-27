//! Transport placeholder for tabs whose connection is still being established in the background.
//!
//! The tab is created immediately with a SwitchableTransport; input sent while connecting
//! (logon actions, terminal replies) is buffered up to [`MAX_BUFFERED_INPUT`] and flushed once
//! the real transport is attached. User input and pastes wait in the app's per-tab writer
//! instead, which holds them until this transport is attached.

use std::sync::Arc;

use parking_lot::Mutex;
use vaultcrt_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};
use zeroize::Zeroizing;

/// Most input buffered by a SwitchableTransport before its real transport is attached.
pub const MAX_BUFFERED_INPUT: usize = 64 * 1024;

struct Inner {
    inner: Option<Arc<dyn Transport>>,
    pending: Zeroizing<Vec<u8>>,
    size: Option<(u16, u16)>,
    closed: bool,
}

/// A Transport that forwards to a real transport once it is attached.
pub struct SwitchableTransport {
    protocol: ProtocolKind,
    state: Mutex<Inner>,
}

impl SwitchableTransport {
    pub fn new(protocol: ProtocolKind) -> Arc<Self> {
        Arc::new(Self {
            protocol,
            state: Mutex::new(Inner {
                inner: None,
                pending: Zeroizing::new(Vec::new()),
                size: None,
                closed: false,
            }),
        })
    }

    /// Attaches the connected transport, flushing buffered input and the latest resize.
    pub fn attach(&self, transport: Arc<dyn Transport>) {
        let mut st = self.state.lock();
        if st.closed {
            let _ = transport.close();
            return;
        }
        if let Some((c, r)) = st.size {
            let _ = transport.resize(c, r);
        }
        if !st.pending.is_empty() {
            let pending = std::mem::take(&mut st.pending);
            let _ = transport.send_bytes(&pending);
        }
        st.inner = Some(transport);
    }

    pub fn is_attached(&self) -> bool {
        self.state.lock().inner.is_some()
    }

    /// The attached transport, if any.
    pub fn attached(&self) -> Option<Arc<dyn Transport>> {
        let st = self.state.lock();
        if st.closed {
            return None;
        }
        st.inner.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().closed
    }
}

impl Transport for SwitchableTransport {
    fn protocol(&self) -> ProtocolKind {
        self.protocol
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        let mut st = self.state.lock();
        if let Some(inner) = st.inner.clone() {
            // Never hold the state lock across a write that may block.
            drop(st);
            return inner.send_bytes(data);
        }
        if st.closed {
            return Ok(());
        }
        if st.pending.len().saturating_add(data.len()) > MAX_BUFFERED_INPUT {
            return Err(CoreError::Transport(
                "input buffer before connecting is full".into(),
            ));
        }
        st.pending.extend_from_slice(data);
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        let mut st = self.state.lock();
        st.size = Some((cols, rows));
        if let Some(inner) = st.inner.clone() {
            drop(st);
            return inner.resize(cols, rows);
        }
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        let mut st = self.state.lock();
        st.closed = true;
        st.pending = Zeroizing::new(Vec::new());
        if let Some(inner) = st.inner.clone() {
            drop(st);
            return inner.close();
        }
        Ok(())
    }

    fn is_connected(&self) -> bool {
        let inner = {
            let st = self.state.lock();
            if st.closed {
                return false;
            }
            st.inner.clone()
        };
        inner.is_some_and(|i| i.is_connected())
    }

    fn queued_output_bytes(&self) -> usize {
        self.attached().map_or(0, |i| i.queued_output_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockTransport;

    #[test]
    fn buffers_input_until_attached_then_forwards() {
        let sw = SwitchableTransport::new(ProtocolKind::Ssh2);
        let mock = MockTransport::new(Arc::new(|_| {}), false);
        assert!(!sw.is_connected());
        sw.send_bytes(b"abc").unwrap();
        sw.resize(100, 30).unwrap();
        sw.attach(mock.clone());
        assert!(sw.is_connected());
        sw.send_bytes(b"d").unwrap();
        assert_eq!(mock.sent_input(), b"abcd");
        assert_eq!(mock.resizes(), vec![(100, 30)]);
        sw.close().unwrap();
        assert!(!sw.is_connected());
        assert!(sw.attached().is_none());
    }

    #[test]
    fn pre_connect_buffer_is_bounded() {
        let sw = SwitchableTransport::new(ProtocolKind::Ssh2);
        sw.send_bytes(&vec![b'x'; MAX_BUFFERED_INPUT]).unwrap();
        assert!(sw.send_bytes(b"y").is_err());
        let mock = MockTransport::new(Arc::new(|_| {}), false);
        sw.attach(mock.clone());
        assert_eq!(mock.sent_input().len(), MAX_BUFFERED_INPUT);
    }
}
