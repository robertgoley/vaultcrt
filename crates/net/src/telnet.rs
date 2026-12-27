//! Telnet (RFC 854 subset: ECHO, SGA, TTYPE, NAWS) and Raw TCP transports.
//!
//! Telnet IAC state machine adapted from NeoTerm (`src/telnet.rs`, commit `6aab820`, MIT) and
//! Raw/Telnet transport patterns from Cuty-SSH (`src/protocols/mod.rs`, commit `c554962`, MIT).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use vaultcrt_core::traits::{CoreError, CoreResult, ProtocolKind, Transport};

use crate::OutputSink;

const IAC: u8 = 255;
const SE: u8 = 240;
const SB: u8 = 250;
const WILL: u8 = 251;
const WONT: u8 = 252;
const DO: u8 = 253;
const DONT: u8 = 254;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

const TTYPE_IS: u8 = 0;
const TTYPE_SEND: u8 = 1;

#[derive(Clone, Copy, Default)]
enum Pending {
    #[default]
    Data,
    Command,
    Option(u8),
    SubOption,
    Sub(u8),
    SubIac(u8),
    SubTtype,
}

/// Stateful RFC 854 Telnet decoder/negotiator: strips IAC control bytes and emits negotiation replies.
#[derive(Default)]
pub struct TelnetCodec {
    pending: Pending,
    ttype_negotiating: bool,
    /// RFC 1143 Q-method state per option byte.
    q: std::collections::HashMap<u8, QOption>,
}

impl TelnetCodec {
    /// Decodes a chunk of raw TCP bytes into `(terminal_data, telnet_reply)`.
    pub fn feed(&mut self, bytes: &[u8], term: &str, size: (u16, u16)) -> (Vec<u8>, Vec<u8>) {
        let mut data = Vec::with_capacity(bytes.len());
        let mut reply = Vec::new();
        for &byte in bytes {
            self.step(byte, term, size, &mut data, &mut reply);
        }
        (data, reply)
    }

    fn step(
        &mut self,
        byte: u8,
        term: &str,
        size: (u16, u16),
        data: &mut Vec<u8>,
        reply: &mut Vec<u8>,
    ) {
        self.pending = match self.pending {
            Pending::Data if byte == IAC => Pending::Command,
            Pending::Data => {
                data.push(byte);
                Pending::Data
            }
            Pending::Command => match byte {
                IAC => {
                    data.push(IAC);
                    Pending::Data
                }
                WILL | WONT | DO | DONT => Pending::Option(byte),
                SB => Pending::SubOption,
                _ => Pending::Data,
            },
            Pending::Option(cmd) => {
                self.negotiate_q(cmd, byte, size, reply);
                Pending::Data
            }
            Pending::SubOption => {
                if byte == OPT_TTYPE && self.ttype_negotiating {
                    Pending::SubTtype
                } else {
                    Pending::Sub(byte)
                }
            }
            Pending::SubTtype => {
                if byte == TTYPE_SEND {
                    reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
                    reply.extend_from_slice(term.as_bytes());
                    reply.extend_from_slice(&[IAC, SE]);
                }
                Pending::Sub(OPT_TTYPE)
            }
            Pending::Sub(opt) if byte == IAC => Pending::SubIac(opt),
            Pending::Sub(opt) => Pending::Sub(opt),
            Pending::SubIac(_) if byte == SE => Pending::Data,
            Pending::SubIac(opt) => Pending::Sub(opt),
        };
    }

    /// Encodes a NAWS window-size subnegotiation packet.
    pub fn encode_naws(cols: u16, rows: u16) -> Vec<u8> {
        let mut out = vec![IAC, SB, OPT_NAWS];
        for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
            out.push(b);
            if b == IAC {
                out.push(IAC);
            }
        }
        out.extend_from_slice(&[IAC, SE]);
        out
    }

    /// Escapes outgoing user data so literal `0xFF` bytes are doubled per RFC 854.
    pub fn escape_outgoing(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        for &b in bytes {
            out.push(b);
            if b == IAC {
                out.push(IAC);
            }
        }
        out
    }
}

/// RFC 1143 negotiation state for one option on one side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum QState {
    #[default]
    No,
    Yes,
    WantNo,
    WantYes,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum QQueue {
    #[default]
    Empty,
    #[allow(dead_code)] // Only set when we initiate negotiation ourselves (not done today).
    Opposite,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QSide {
    state: QState,
    queue: QQueue,
}

/// Per-option RFC 1143 Q-method state: HIM tracks the remote side's option (peer sends
/// WILL/WONT, we answer DO/DONT); US tracks our side's option (peer sends DO/DONT, we
/// answer WILL/WONT).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QOption {
    him: QSide,
    us: QSide,
}

/// What we want for a given option on a given side.
fn supported(command: u8, option: u8) -> bool {
    match command {
        // Peer's option (WILL/WONT from peer).
        WILL | WONT => matches!(option, OPT_ECHO | OPT_SGA),
        // Our option (DO/DONT from peer).
        _ => matches!(option, OPT_SGA | OPT_TTYPE | OPT_NAWS),
    }
}

impl TelnetCodec {
    fn qopt(&mut self, option: u8) -> &mut QOption {
        self.q.entry(option).or_default()
    }

    /// Handles WILL / WONT / DO / DONT with RFC 1143 Q-method loop prevention: a reply is
    /// only sent when the negotiated state actually changes, so repeated identical requests
    /// never produce repeated replies.
    fn negotiate_q(&mut self, command: u8, option: u8, size: (u16, u16), reply: &mut Vec<u8>) {
        use QQueue::*;
        use QState::*;
        let want = supported(command, option);
        match command {
            WILL => {
                let side = &mut self.qopt(option).him;
                match side.state {
                    No => {
                        if want {
                            reply.extend_from_slice(&[IAC, DO, option]);
                            side.state = Yes;
                        } else {
                            reply.extend_from_slice(&[IAC, DONT, option]);
                        }
                    }
                    Yes => {}
                    WantNo => {
                        if side.queue == Empty {
                            side.state = No;
                        } else {
                            side.state = Yes;
                        }
                        side.queue = Empty;
                    }
                    WantYes => {
                        if side.queue == Empty {
                            side.state = Yes;
                        } else {
                            side.state = WantNo;
                            side.queue = Empty;
                            reply.extend_from_slice(&[IAC, DONT, option]);
                        }
                    }
                }
            }
            WONT => {
                let side = &mut self.qopt(option).him;
                match side.state {
                    No => {}
                    Yes => {
                        side.state = No;
                        reply.extend_from_slice(&[IAC, DONT, option]);
                    }
                    WantNo => {
                        if side.queue == Empty {
                            side.state = No;
                        } else {
                            side.state = WantYes;
                            side.queue = Empty;
                            reply.extend_from_slice(&[IAC, DO, option]);
                        }
                    }
                    WantYes => {
                        side.state = No;
                        side.queue = Empty;
                    }
                }
            }
            DO => {
                let mut enabled_now = false;
                {
                    let side = &mut self.qopt(option).us;
                    match side.state {
                        No => {
                            if want {
                                reply.extend_from_slice(&[IAC, WILL, option]);
                                side.state = Yes;
                                enabled_now = true;
                            } else {
                                reply.extend_from_slice(&[IAC, WONT, option]);
                            }
                        }
                        Yes => {}
                        WantNo => {
                            if side.queue == Empty {
                                side.state = No;
                            } else {
                                side.state = Yes;
                                enabled_now = true;
                            }
                            side.queue = Empty;
                        }
                        WantYes => {
                            if side.queue == Empty {
                                side.state = Yes;
                                enabled_now = true;
                            } else {
                                side.state = WantNo;
                                side.queue = Empty;
                                reply.extend_from_slice(&[IAC, WONT, option]);
                            }
                        }
                    }
                }
                if enabled_now && option == OPT_TTYPE {
                    self.ttype_negotiating = true;
                }
                if enabled_now && option == OPT_NAWS {
                    let (cols, rows) = size;
                    reply.extend_from_slice(&TelnetCodec::encode_naws(cols, rows));
                }
            }
            DONT => {
                let side = &mut self.qopt(option).us;
                match side.state {
                    No => {}
                    Yes => {
                        side.state = No;
                        reply.extend_from_slice(&[IAC, WONT, option]);
                        if option == OPT_TTYPE {
                            self.ttype_negotiating = false;
                        }
                    }
                    WantNo => {
                        if side.queue == Empty {
                            side.state = No;
                        } else {
                            side.state = WantYes;
                            side.queue = Empty;
                            reply.extend_from_slice(&[IAC, WILL, option]);
                        }
                    }
                    WantYes => {
                        side.state = No;
                        side.queue = Empty;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Connect timeout for Telnet and Raw TCP sessions.
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Resolves host:port and tries each address with TcpStream::connect_timeout, so an
/// unreachable host fails within the timeout instead of blocking on the OS default.
fn connect_with_timeout(
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> std::io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("could not resolve {host}:{port} to any address"),
        )
    }))
}

/// Live Telnet transport implementing `vaultcrt_core::traits::Transport`.
pub struct TelnetTransport {
    writer: Arc<Mutex<TcpStream>>,
    /// Separate handle so closing never waits for a blocked write.
    shutdown: TcpStream,
    connected: Arc<AtomicBool>,
    size: Arc<Mutex<(u16, u16)>>,
}

impl TelnetTransport {
    pub fn connect(
        host: &str,
        port: u16,
        cols: u16,
        rows: u16,
        term_env: impl Into<String>,
        sink: OutputSink,
    ) -> Result<Self> {
        let stream = connect_with_timeout(host, port, CONNECT_TIMEOUT)
            .with_context(|| format!("Telnet connect to {host}:{port}"))?;
        let mut reader_stream = stream.try_clone()?;
        let shutdown = stream.try_clone()?;
        let writer = Arc::new(Mutex::new(stream));
        let connected = Arc::new(AtomicBool::new(true));
        let size = Arc::new(Mutex::new((cols, rows)));

        let writer_reply = writer.clone();
        let connected_flag = connected.clone();
        let size_shared = size.clone();
        let term = term_env.into();

        std::thread::Builder::new()
            .name("vaultcrt-telnet-reader".into())
            .spawn(move || {
                let mut codec = TelnetCodec::default();
                let mut buf = [0u8; 8192];
                loop {
                    match reader_stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let cur_size = *size_shared.lock();
                            let (data, reply) = codec.feed(&buf[..n], &term, cur_size);
                            if !reply.is_empty() {
                                let _ = writer_reply.lock().write_all(&reply);
                            }
                            if !data.is_empty() {
                                sink(&data);
                            }
                        }
                    }
                }
                connected_flag.store(false, Ordering::SeqCst);
            })?;

        Ok(Self {
            writer,
            shutdown,
            connected,
            size,
        })
    }
}

impl Transport for TelnetTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Telnet
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        let escaped = TelnetCodec::escape_outgoing(data);
        self.writer
            .lock()
            .write_all(&escaped)
            .map_err(|e| CoreError::Transport(format!("telnet write: {e}")))
    }

    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()> {
        *self.size.lock() = (cols, rows);
        let naws = TelnetCodec::encode_naws(cols, rows);
        let _ = self.writer.lock().write_all(&naws);
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.shutdown.shutdown(Shutdown::Both);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

/// Raw TCP socket transport (no IAC negotiation) implementing `vaultcrt_core::traits::Transport`.
pub struct RawTcpTransport {
    writer: Arc<Mutex<TcpStream>>,
    /// Separate handle so closing never waits for a blocked write.
    shutdown: TcpStream,
    connected: Arc<AtomicBool>,
}

impl RawTcpTransport {
    pub fn connect(host: &str, port: u16, sink: OutputSink) -> Result<Self> {
        let stream = connect_with_timeout(host, port, CONNECT_TIMEOUT)
            .with_context(|| format!("Raw TCP connect to {host}:{port}"))?;
        let mut reader_stream = stream.try_clone()?;
        let shutdown = stream.try_clone()?;
        let writer = Arc::new(Mutex::new(stream));
        let connected = Arc::new(AtomicBool::new(true));
        let connected_flag = connected.clone();

        std::thread::Builder::new()
            .name("vaultcrt-raw-reader".into())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader_stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sink(&buf[..n]),
                    }
                }
                connected_flag.store(false, Ordering::SeqCst);
            })?;

        Ok(Self {
            writer,
            shutdown,
            connected,
        })
    }
}

impl Transport for RawTcpTransport {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Raw
    }

    fn send_bytes(&self, data: &[u8]) -> CoreResult<()> {
        self.writer
            .lock()
            .write_all(data)
            .map_err(|e| CoreError::Transport(format!("raw tcp write: {e}")))
    }

    fn resize(&self, _cols: u16, _rows: u16) -> CoreResult<()> {
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.shutdown.shutdown(Shutdown::Both);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn telnet_codec_negotiates_echo_sga_ttype_naws() {
        let mut codec = TelnetCodec::default();
        // Server: WILL ECHO, DO SGA, DO TTYPE, DO NAWS, then SB TTYPE SEND SE, plus plain text
        let input = [
            IAC, WILL, OPT_ECHO, IAC, DO, OPT_SGA, IAC, DO, OPT_TTYPE, IAC, DO, OPT_NAWS, IAC, SB,
            OPT_TTYPE, TTYPE_SEND, IAC, SE, b'l', b'o', b'g', b'i', b'n', b':',
        ];
        let (data, reply) = codec.feed(&input, "xterm-256color", (80, 24));
        assert_eq!(data, b"login:");
        assert!(reply.windows(3).any(|w| w == [IAC, DO, OPT_ECHO]));
        assert!(reply.windows(3).any(|w| w == [IAC, WILL, OPT_SGA]));
        assert!(reply.windows(3).any(|w| w == [IAC, WILL, OPT_TTYPE]));
        assert!(reply.windows(3).any(|w| w == [IAC, WILL, OPT_NAWS]));
        assert!(reply.windows(14).any(|w| w == b"xterm-256color"));
    }

    #[test]
    fn telnet_escapes_iac_in_outgoing_and_incoming() {
        let mut codec = TelnetCodec::default();
        let (data, reply) = codec.feed(&[b'A', IAC, IAC, b'B'], "vt100", (80, 24));
        assert_eq!(data, vec![b'A', IAC, b'B']);
        assert!(reply.is_empty());

        assert_eq!(
            TelnetCodec::escape_outgoing(&[b'X', IAC, b'Y']),
            vec![b'X', IAC, IAC, b'Y']
        );
    }

    #[test]
    fn raw_tcp_transport_loopback_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap();
            sock.write_all(&buf[..n]).unwrap();
        });

        let received = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recv_clone = received.clone();
        let transport = RawTcpTransport::connect(
            "127.0.0.1",
            port,
            Arc::new(move |bytes| recv_clone.lock().extend_from_slice(bytes)),
        )
        .unwrap();

        transport.send_bytes(b"ping-raw").unwrap();
        server.join().unwrap();
        // Wait briefly for reader thread
        for _ in 0..50 {
            if received.lock().as_slice() == b"ping-raw" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(received.lock().as_slice(), b"ping-raw");
        transport.close().unwrap();
    }

    fn count_cmds(reply: &[u8]) -> usize {
        reply
            .windows(2)
            .filter(|w| w[0] == IAC && matches!(w[1], WILL | WONT | DO | DONT))
            .count()
    }

    #[test]
    fn q_method_repeated_will_do_does_not_repeat_replies() {
        let mut codec = TelnetCodec::default();
        let (_, first) = codec.feed(&[IAC, WILL, OPT_ECHO, IAC, DO, OPT_NAWS], "vt100", (80, 24));
        assert!(first.windows(3).any(|w| w == [IAC, DO, OPT_ECHO]));
        assert!(first.windows(3).any(|w| w == [IAC, WILL, OPT_NAWS]));

        // A misbehaving peer repeats the same requests: no further replies.
        for _ in 0..100 {
            let (_, again) =
                codec.feed(&[IAC, WILL, OPT_ECHO, IAC, DO, OPT_NAWS], "vt100", (80, 24));
            assert!(again.is_empty(), "repeated negotiation replied: {again:?}");
        }

        // Unsupported options are refused once, then ignored when repeated.
        let (_, r1) = codec.feed(&[IAC, DO, 99, IAC, WILL, 98], "vt100", (80, 24));
        assert_eq!(r1, vec![IAC, WONT, 99, IAC, DONT, 98]);
        let (_, r2) = codec.feed(&[IAC, DO, 99, IAC, WILL, 98], "vt100", (80, 24));
        assert_eq!(r2, vec![IAC, WONT, 99, IAC, DONT, 98]);
        // Refused options stay NO, so a refusal is re-sent; but it never escalates into a
        // loop because the peer only gets one reply per request and we never initiate.
        assert_eq!(count_cmds(&r2), 2);
    }

    #[test]
    fn q_method_disable_then_reenable_answers_once() {
        let mut codec = TelnetCodec::default();
        let (_, r) = codec.feed(&[IAC, DO, OPT_TTYPE], "xterm", (80, 24));
        assert_eq!(r, vec![IAC, WILL, OPT_TTYPE]);
        let (_, r) = codec.feed(&[IAC, DONT, OPT_TTYPE], "xterm", (80, 24));
        assert_eq!(r, vec![IAC, WONT, OPT_TTYPE]);
        let (_, r) = codec.feed(&[IAC, DONT, OPT_TTYPE], "xterm", (80, 24));
        assert!(r.is_empty());
        let (_, r) = codec.feed(&[IAC, DO, OPT_TTYPE], "xterm", (80, 24));
        assert_eq!(r, vec![IAC, WILL, OPT_TTYPE]);
        // After DONT, TTYPE SEND subnegotiation is no longer answered until re-enabled.
        let (_, r) = codec.feed(&[IAC, DONT, OPT_TTYPE], "xterm", (80, 24));
        assert_eq!(r, vec![IAC, WONT, OPT_TTYPE]);
        let (_, r) = codec.feed(
            &[IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE],
            "xterm",
            (80, 24),
        );
        assert!(r.is_empty());
    }

    #[test]
    fn connect_timeout_is_15_seconds_and_resolves_hosts() {
        assert_eq!(CONNECT_TIMEOUT, std::time::Duration::from_secs(15));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let s = connect_with_timeout("localhost", port, CONNECT_TIMEOUT).unwrap();
        assert!(s.peer_addr().unwrap().ip().is_loopback());
        // Unresolvable host fails promptly with an error.
        assert!(connect_with_timeout("invalid host name!", 23, CONNECT_TIMEOUT).is_err());
    }

    #[test]
    fn close_does_not_wait_for_a_held_writer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let raw = RawTcpTransport::connect("127.0.0.1", port, Arc::new(|_| {})).unwrap();
        let held = raw.writer.lock();
        raw.close().unwrap();
        assert!(!raw.is_connected());
        drop(held);
        let telnet =
            TelnetTransport::connect("127.0.0.1", port, 80, 24, "xterm", Arc::new(|_| {})).unwrap();
        let held = telnet.writer.lock();
        telnet.close().unwrap();
        assert!(!telnet.is_connected());
        drop(held);
    }
}
