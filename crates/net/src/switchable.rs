//! Transport placeholder for tabs whose connection is still being established in the background.
//!
//! The tab is created immediately with a SwitchableTransport; keystrokes typed while
//! connecting are buffered (bounded) and flushed once the real transport is attached.

use std::sync::Arc;

use parking_lot::Mutex;
use vaultcrt_core::traits::{CoreResult, ProtocolKind, Transport};

const MAX_BUFFERED_INPUT: usize = 64 * 1024;

struct Inner {
    inner: Option<Arc<dyn Transport>>,
    pending: Vec<u8>,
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
                pending: Vec::new(),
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
}

impl Transport for SwitchableTransport {
    fn protocol(&self) -> ProtocolKind {
        self.protocol
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        let mut st = self.state.lock();
        if let Some(inner) = &st.inner {
            return inner.send_bytes(data);
        }
        if !st.closed && st.pending.len() + data.len() <= MAX_BUFFERED_INPUT {
            st.pending.extend_from_slice(data);
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        let mut st = self.state.lock();
        st.size = Some((cols, rows));
        if let Some(inner) = &st.inner {
            return inner.resize(cols, rows);
        }
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        let mut st = self.state.lock();
        st.closed = true;
        st.pending.clear();
        if let Some(inner) = &st.inner {
            return inner.close();
        }
        Ok(())
    }

    fn is_connected(&self) -> bool {
        let st = self.state.lock();
        !st.closed && st.inner.as_ref().is_some_and(|i| i.is_connected())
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
    }
}
