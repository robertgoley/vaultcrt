//! Ordered, non-blocking delivery of input bytes to a session transport.
//!
//! Writing to a local PTY, Telnet or Raw TCP socket can block when the remote side stops
//! reading (a paused program, a slow link). A multi-megabyte paste written straight from the
//! UI thread would freeze the window. Each tab therefore owns an [`OutputQueue`]: the UI
//! thread only enqueues, and a dedicated writer thread sends the bytes in chunks, in order,
//! blocking only itself when the transport applies backpressure. Keystrokes typed while a
//! large paste is still draining queue up behind it.
//!
//! The queue is bounded by the clipboard size limit. A write that does not fit is refused
//! whole, so a paste is never sent partially. Queued bytes are zeroized once written or
//! discarded, since typed input may be a password.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use vaultcrt_core::traits::Transport;
use vaultcrt_net::switchable::SwitchableTransport;
use zeroize::Zeroizing;

/// Largest slice handed to `Transport::send_bytes` at once.
pub const CHUNK_SIZE: usize = 32 * 1024;

/// The writer waits while a buffering transport (SSH) holds more than this many bytes.
pub const TRANSPORT_HIGH_WATER: usize = 1024 * 1024;

const POLL: Duration = Duration::from_millis(5);
const ATTACH_POLL: Duration = Duration::from_millis(50);

/// Splits `data` into chunks of at most `size` bytes, never splitting a UTF-8 sequence, so the
/// concatenation of the chunks is exactly `data`.
pub fn chunks(data: &[u8], size: usize) -> impl Iterator<Item = &[u8]> {
    let size = size.max(1);
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= data.len() {
            return None;
        }
        let mut end = (pos + size).min(data.len());
        // Back off while `end` lands on a UTF-8 continuation byte (0b10xx_xxxx).
        while end < data.len() && end > pos && (data[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
        }
        if end == pos {
            // The chunk size is smaller than this character: take the whole character.
            end = pos + 1;
            while end < data.len() && (data[end] & 0b1100_0000) == 0b1000_0000 {
                end += 1;
            }
        }
        let chunk = &data[pos..end];
        pos = end;
        Some(chunk)
    })
}

struct Item {
    bytes: Zeroizing<Vec<u8>>,
    generation: u64,
}

struct QueueState {
    queue: VecDeque<Item>,
    closed: bool,
    /// Bytes still waiting or being written.
    pending_bytes: usize,
    limit: usize,
    /// Bumped by [`OutputQueue::discard`] so an in-flight write stops.
    generation: u64,
}

impl QueueState {
    fn stale(&self, generation: u64) -> bool {
        self.closed || self.generation != generation
    }
}

struct Shared {
    state: Mutex<QueueState>,
    ready: Condvar,
}

enum Target {
    Fixed(Arc<dyn Transport>),
    Switchable(Arc<SwitchableTransport>),
}

/// Per-tab writer queue with a background thread.
pub struct OutputQueue {
    shared: Arc<Shared>,
    /// Used directly if the writer thread could not be started.
    fallback: Option<Arc<dyn Transport>>,
}

impl OutputQueue {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self::start(Target::Fixed(transport.clone()), transport)
    }

    /// A queue whose writer holds input until `transport` is attached.
    pub fn for_switchable(transport: Arc<SwitchableTransport>) -> Self {
        Self::start(Target::Switchable(transport.clone()), transport)
    }

    fn start(target: Target, fallback: Arc<dyn Transport>) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState {
                queue: VecDeque::new(),
                closed: false,
                pending_bytes: 0,
                limit: vaultcrt_core::config::clipboard_limit_bytes(
                    vaultcrt_core::config::DEFAULT_CLIPBOARD_MAX_MIB,
                ),
                generation: 0,
            }),
            ready: Condvar::new(),
        });
        let worker = shared.clone();
        let spawned = std::thread::Builder::new()
            .name("vaultcrt-tab-writer".into())
            .spawn(move || writer_loop(&worker, &target));
        let fallback = match spawned {
            Ok(_) => None,
            Err(e) => {
                tracing::warn!("could not start tab writer thread: {e}");
                Some(fallback)
            }
        };
        Self { shared, fallback }
    }

    /// Sets the most bytes this queue may hold.
    pub fn set_limit(&self, limit: usize) {
        self.shared.state.lock().limit = limit;
    }

    /// Whether `len` more bytes fit in the queue.
    pub fn has_room(&self, len: usize) -> bool {
        let st = self.shared.state.lock();
        st.pending_bytes.saturating_add(len) <= st.limit
    }

    /// Queues bytes for the session. Returns immediately, and `false` (queuing nothing) when
    /// the bytes do not fit under the limit.
    pub fn send(&self, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        self.send_owned(Zeroizing::new(data.to_vec()))
    }

    /// Like [`Self::send`], taking ownership of the buffer.
    pub fn send_owned(&self, data: Zeroizing<Vec<u8>>) -> bool {
        if data.is_empty() {
            return true;
        }
        if let Some(t) = &self.fallback {
            return t.send_bytes(&data).is_ok();
        }
        let mut st = self.shared.state.lock();
        if st.closed || st.pending_bytes.saturating_add(data.len()) > st.limit {
            return false;
        }
        st.pending_bytes += data.len();
        let generation = st.generation;
        st.queue.push_back(Item {
            bytes: data,
            generation,
        });
        drop(st);
        self.shared.ready.notify_one();
        true
    }

    /// Drops everything still queued and stops the write in progress (used when a session
    /// ends, so leftover input never reaches a reconnected session).
    pub fn discard(&self) {
        let mut st = self.shared.state.lock();
        st.generation += 1;
        let dropped: usize = st.queue.drain(..).map(|i| i.bytes.len()).sum();
        st.pending_bytes = st.pending_bytes.saturating_sub(dropped);
        drop(st);
        self.shared.ready.notify_all();
    }

    /// Wakes the writer, e.g. after the transport was attached.
    pub fn wake(&self) {
        let _st = self.shared.state.lock();
        self.shared.ready.notify_all();
    }

    /// Bytes queued but not yet written.
    pub fn pending_bytes(&self) -> usize {
        self.shared.state.lock().pending_bytes
    }
}

impl Drop for OutputQueue {
    fn drop(&mut self) {
        {
            let mut st = self.shared.state.lock();
            st.closed = true;
            let dropped: usize = st.queue.drain(..).map(|i| i.bytes.len()).sum();
            st.pending_bytes = st.pending_bytes.saturating_sub(dropped);
        }
        // The thread is detached: a blocked transport write must not hang tab closing.
        self.shared.ready.notify_all();
    }
}

/// Waits up to `timeout`; returns `false` once `generation` is stale.
fn pause(shared: &Shared, generation: u64, timeout: Duration) -> bool {
    let mut st = shared.state.lock();
    if st.stale(generation) {
        return false;
    }
    shared.ready.wait_for(&mut st, timeout);
    !st.stale(generation)
}

fn resolve(shared: &Shared, target: &Target, generation: u64) -> Option<Arc<dyn Transport>> {
    match target {
        Target::Fixed(t) => Some(t.clone()),
        Target::Switchable(sw) => loop {
            if shared.state.lock().stale(generation) || sw.is_closed() {
                return None;
            }
            if let Some(t) = sw.attached() {
                return Some(t);
            }
            if !pause(shared, generation, ATTACH_POLL) {
                return None;
            }
        },
    }
}

fn writer_loop(shared: &Shared, target: &Target) {
    loop {
        let item = {
            let mut st = shared.state.lock();
            loop {
                if let Some(item) = st.queue.pop_front() {
                    break item;
                }
                if st.closed {
                    return;
                }
                shared.ready.wait(&mut st);
            }
        };
        let mut failed = false;
        // One item always goes to the transport that was attached when it started.
        if let Some(transport) = resolve(shared, target, item.generation) {
            for chunk in chunks(&item.bytes, CHUNK_SIZE) {
                while transport.queued_output_bytes() > TRANSPORT_HIGH_WATER {
                    if !pause(shared, item.generation, POLL) {
                        break;
                    }
                }
                if shared.state.lock().stale(item.generation) {
                    break;
                }
                if let Err(e) = transport.send_bytes(chunk) {
                    tracing::debug!("session write failed: {e}");
                    failed = !transport.is_connected();
                    break;
                }
            }
        }
        let mut st = shared.state.lock();
        st.pending_bytes = st.pending_bytes.saturating_sub(item.bytes.len());
        if failed && !st.stale(item.generation) {
            // Drop what is left for a dead session rather than spin.
            let dropped: usize = st.queue.drain(..).map(|i| i.bytes.len()).sum();
            st.pending_bytes = st.pending_bytes.saturating_sub(dropped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use vaultcrt_core::traits::{CoreResult, ProtocolKind};

    /// Records writes; optionally blocks each write until released (backpressure).
    #[derive(Default)]
    struct Sink {
        data: Mutex<Vec<u8>>,
        writes: Mutex<Vec<usize>>,
        block: AtomicBool,
        gate: (Mutex<bool>, Condvar),
        connected: AtomicBool,
        buffered: std::sync::atomic::AtomicUsize,
    }

    impl Transport for Sink {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Mock
        }
        fn queued_output_bytes(&self) -> usize {
            self.buffered.load(Ordering::SeqCst)
        }
        fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
            if self.block.load(Ordering::SeqCst) {
                let mut open = self.gate.0.lock();
                while !*open {
                    self.gate.1.wait(&mut open);
                }
            }
            self.data.lock().extend_from_slice(data);
            self.writes.lock().push(data.len());
            Ok(())
        }
        fn resize(&self, _c: u16, _r: u16) -> CoreResult<()> {
            Ok(())
        }
        fn close(&self) -> CoreResult<()> {
            Ok(())
        }
        fn is_connected(&self) -> bool {
            !self.connected.load(Ordering::SeqCst)
        }
    }

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn chunks_reassemble_and_respect_utf8_boundaries() {
        let text = "aé漢😀z".repeat(1000);
        let data = text.as_bytes();
        for size in [1, 2, 3, 5, 7, 64, CHUNK_SIZE] {
            let parts: Vec<&[u8]> = chunks(data, size).collect();
            let joined: Vec<u8> = parts.concat();
            assert_eq!(joined, data);
            for p in &parts {
                assert!(std::str::from_utf8(p).is_ok(), "chunk split a character");
                assert!(p.len() <= size.max(4));
            }
        }
        assert_eq!(chunks(b"", 10).count(), 0);
    }

    #[test]
    fn large_paste_is_chunked_in_order_and_does_not_block_sender() {
        let sink = Arc::new(Sink::default());
        sink.block.store(true, Ordering::SeqCst);
        let q = OutputQueue::new(sink.clone());

        // `12 MB paste, bracketed, encoded once.
        let body = "0123456789 abcdefghij\n".repeat(600_000);
        let paste = vaultcrt_term::input::encode_paste(&body, true);
        assert!(paste.len() > 10 * 1024 * 1024);
        let t0 = Instant::now();
        q.send(&paste);
        q.send(b"typed-after");
        let enqueue = t0.elapsed();
        assert!(
            enqueue < Duration::from_secs(2),
            "enqueue blocked: {enqueue:?}"
        );
        assert!(
            sink.data.lock().is_empty(),
            "writer is blocked by backpressure"
        );

        // Release the transport: everything arrives, in order.
        *sink.gate.0.lock() = true;
        sink.gate.1.notify_all();
        let mut expected = paste.clone();
        expected.extend_from_slice(b"typed-after");
        assert!(wait_until(|| sink.data.lock().len() == expected.len()));
        assert_eq!(*sink.data.lock(), expected);
        assert!(sink.writes.lock().iter().all(|&n| n <= CHUNK_SIZE));
        assert!(sink.writes.lock().len() > 300);
        assert_eq!(q.pending_bytes(), 0);
    }

    #[test]
    fn dropping_queue_does_not_hang_on_blocked_transport() {
        let sink = Arc::new(Sink::default());
        sink.block.store(true, Ordering::SeqCst);
        let q = OutputQueue::new(sink.clone());
        q.send(b"stuck");
        let t0 = Instant::now();
        drop(q);
        assert!(t0.elapsed() < Duration::from_secs(2));
        *sink.gate.0.lock() = true;
        sink.gate.1.notify_all();
    }

    #[test]
    fn queue_is_bounded_and_refuses_whole_writes() {
        let sink = Arc::new(Sink::default());
        sink.block.store(true, Ordering::SeqCst);
        let q = OutputQueue::new(sink.clone());
        q.set_limit(10);
        assert!(q.send(b"12345678"));
        assert!(!q.send(b"abc"));
        assert!(q.send(b"90"));
        assert_eq!(q.pending_bytes(), 10);
        *sink.gate.0.lock() = true;
        sink.gate.1.notify_all();
        assert!(wait_until(|| sink.data.lock().len() == 10));
        assert_eq!(*sink.data.lock(), b"1234567890");
    }

    #[test]
    fn input_waits_for_attach_and_keeps_large_pastes() {
        let sw = SwitchableTransport::new(ProtocolKind::Ssh2);
        let q = OutputQueue::for_switchable(sw.clone());
        let paste = vec![b'p'; 256 * 1024];
        assert!(q.send(&paste));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(q.pending_bytes(), paste.len());
        let mock = vaultcrt_net::mock::MockTransport::new(Arc::new(|_| {}), false);
        sw.attach(mock.clone());
        q.wake();
        assert!(wait_until(|| mock.sent_input().len() == paste.len()));
        assert_eq!(mock.sent_input(), paste);
    }

    #[test]
    fn discard_drops_queued_input() {
        let sw = SwitchableTransport::new(ProtocolKind::Ssh2);
        let q = OutputQueue::for_switchable(sw.clone());
        assert!(q.send(b"old session"));
        q.discard();
        let mock = vaultcrt_net::mock::MockTransport::new(Arc::new(|_| {}), false);
        sw.attach(mock.clone());
        assert!(q.send(b"new"));
        assert!(wait_until(|| q.pending_bytes() == 0));
        assert_eq!(mock.sent_input(), b"new");
    }

    #[test]
    fn writer_applies_backpressure_to_buffering_transports() {
        let sink = Arc::new(Sink::default());
        sink.buffered
            .store(TRANSPORT_HIGH_WATER + 1, Ordering::SeqCst);
        let q = OutputQueue::new(sink.clone());
        assert!(q.send(b"later"));
        std::thread::sleep(Duration::from_millis(50));
        assert!(sink.data.lock().is_empty());
        sink.buffered.store(0, Ordering::SeqCst);
        assert!(wait_until(|| sink.data.lock().len() == 5));
    }

    #[test]
    fn dropping_queue_discards_remaining_input() {
        let sw = SwitchableTransport::new(ProtocolKind::Ssh2);
        let q = OutputQueue::for_switchable(sw.clone());
        q.send(b"secret");
        let shared = q.shared.clone();
        drop(q);
        assert!(wait_until(|| shared.state.lock().pending_bytes == 0));
    }
}
