//! SSH port forwarding: local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`).
//!
//! Adapted from TernaryShell (`src/ssh/forward.rs`, commit `ca1c818`, MIT), decoupled from `egui`.
//!
//! Hardening (F-04): `-L`/`-D` listeners bind loopback by default and refuse a non-loopback
//! bind address unless the rule explicitly sets `allow_non_loopback`; the SOCKS5 handshake is
//! bounded by a timeout; and each listener caps its concurrent connections.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use vaultcrt_core::config::{ForwardKind, PortForward, is_loopback_bind_host};

/// Maximum time a SOCKS5 client may take to complete the greeting + CONNECT request.
pub const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of concurrently served connections per `-L`/`-D` listener.
pub const MAX_CONCURRENT_FORWARD_CONNS: usize = 128;

/// Tunable limits for a listener (defaults are the production constants).
#[derive(Clone, Copy, Debug)]
pub struct ForwardLimits {
    pub socks5_handshake_timeout: Duration,
    pub max_concurrent_conns: usize,
}

impl Default for ForwardLimits {
    fn default() -> Self {
        Self {
            socks5_handshake_timeout: SOCKS5_HANDSHAKE_TIMEOUT,
            max_concurrent_conns: MAX_CONCURRENT_FORWARD_CONNS,
        }
    }
}

/// Checks the loopback-by-default policy for a `-L`/`-D` listener.
///
/// Returns an error when `bind_host` is not loopback and the rule has not explicitly
/// opted in with `allow_non_loopback`.
pub fn check_bind_allowed(rule: &PortForward, bind_host: &str) -> Result<()> {
    if is_loopback_bind_host(bind_host) || rule.allow_non_loopback {
        return Ok(());
    }
    let (flag, what) = match rule.kind {
        ForwardKind::Dynamic => (
            "-D",
            "the SOCKS5 proxy is unauthenticated, so a non-loopback bind would expose it to the network",
        ),
        ForwardKind::Remote => ("-R", "a non-loopback bind would expose the forwarded port"),
        ForwardKind::Local => (
            "-L",
            "a non-loopback bind would expose the forwarded port to the network",
        ),
    };
    bail!(
        "refusing to bind {flag} {bind_host}:{}: non-loopback bind addresses require explicitly enabling \"Allow non-loopback bind\" for this forward ({what})",
        rule.bind_port
    )
}

/// Active port-forward handle; dropping or cancelling stops the listener(s).
///
/// One rule may list several bind addresses (comma-separated, like repeating an
/// OpenSSH `-L`/`-D`); each gets its own listener sharing this handle.
pub struct ActiveForward {
    pub rule: PortForward,
    /// First bound address (kept for compatibility).
    pub bound_addr: SocketAddr,
    /// Every bound address, one per bind address of the rule.
    pub bound_addrs: Vec<SocketAddr>,
    cancel: CancellationToken,
}

impl ActiveForward {
    pub fn stop(&self) {
        self.cancel.cancel();
    }

    /// Human-readable list of bound addresses, e.g. `127.0.0.1:1080, [::1]:1080`.
    pub fn bound_summary(&self) -> String {
        self.bound_addrs
            .iter()
            .map(SocketAddr::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl Drop for ActiveForward {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Starts loopback TCP listener(s) for a Local (`-L`) or Dynamic SOCKS5 (`-D`) forward.
/// Each accepted stream is handed to `open_tunnel(target_host, target_port)`.
pub async fn start_local_or_socks<F, Fut, S>(
    rule: PortForward,
    open_tunnel: Arc<F>,
) -> Result<ActiveForward>
where
    F: Fn(String, u16) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<S>> + Send + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    start_local_or_socks_with_limits(rule, open_tunnel, ForwardLimits::default()).await
}

/// [`start_local_or_socks`] with explicit handshake timeout and connection cap.
pub async fn start_local_or_socks_with_limits<F, Fut, S>(
    rule: PortForward,
    open_tunnel: Arc<F>,
    limits: ForwardLimits,
) -> Result<ActiveForward>
where
    F: Fn(String, u16) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<S>> + Send + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if rule.kind == ForwardKind::Remote {
        bail!("use remote_forward on the SSH session handle for -R rules");
    }
    let bind_hosts = rule.bind_hosts();
    for host in &bind_hosts {
        check_bind_allowed(&rule, host)?;
    }

    // Bind every address first so a partial failure leaves nothing listening.
    let mut listeners = Vec::with_capacity(bind_hosts.len());
    // Port 0 asks the OS for a free port; reuse the first assigned port so every
    // bind address of the rule listens on the same port.
    let mut port = rule.bind_port;
    for host in &bind_hosts {
        let listener = TcpListener::bind((host.as_str(), port))
            .await
            .with_context(|| format!("bind {host}:{}", rule.bind_port))?;
        if port == 0 {
            port = listener.local_addr()?.port();
        }
        listeners.push(listener);
    }
    let mut bound_addrs = Vec::with_capacity(listeners.len());
    for listener in &listeners {
        bound_addrs.push(listener.local_addr()?);
    }
    let bound_addr = bound_addrs[0];
    let cancel = CancellationToken::new();

    for listener in listeners {
        let child_cancel = cancel.clone();
        let rule_clone = rule.clone();
        let opener = open_tunnel.clone();
        let permits = Arc::new(Semaphore::new(limits.max_concurrent_conns.max(1)));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((inbound, peer)) = accepted else { break };
                        let Some(permit) = try_acquire_conn_slot(&permits) else {
                            log::warn!(
                                "port forward {} on {} refused connection from {peer}: {} concurrent connections already open",
                                rule_clone.describe(),
                                listener_addr(&inbound),
                                limits.max_concurrent_conns
                            );
                            drop(inbound);
                            continue;
                        };
                        let opener = opener.clone();
                        let rule_conn = rule_clone.clone();
                        tokio::spawn(async move {
                            let _permit: OwnedSemaphorePermit = permit;
                            serve_forward_conn(inbound, &rule_conn, opener, limits).await;
                        });
                    }
                }
            }
        });
    }

    Ok(ActiveForward {
        rule,
        bound_addr,
        bound_addrs,
        cancel,
    })
}

fn listener_addr(stream: &TcpStream) -> String {
    stream
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into())
}

/// Takes a connection slot without waiting; `None` means the cap is reached.
pub fn try_acquire_conn_slot(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    permits.clone().try_acquire_owned().ok()
}

async fn serve_forward_conn<F, Fut, S>(
    mut inbound: TcpStream,
    rule: &PortForward,
    opener: Arc<F>,
    limits: ForwardLimits,
) where
    F: Fn(String, u16) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<S>> + Send + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (dest_host, dest_port) = match rule.kind {
        ForwardKind::Local => (rule.target_host.clone(), rule.target_port),
        ForwardKind::Dynamic => {
            match socks5_handshake_with_timeout(&mut inbound, limits.socks5_handshake_timeout).await
            {
                Ok(dest) => dest,
                Err(e) => {
                    log::debug!("SOCKS5 handshake failed: {e:#}");
                    return;
                }
            }
        }
        ForwardKind::Remote => return,
    };
    if let Ok(mut outbound) = opener(dest_host, dest_port).await {
        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    }
}

/// Runs the SOCKS5 handshake, failing if it does not finish within `timeout`.
pub async fn socks5_handshake_with_timeout<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(String, u16)> {
    match tokio::time::timeout(timeout, socks5_handshake(stream)).await {
        Ok(result) => result,
        Err(_) => bail!("SOCKS5 handshake timed out after {timeout:?}"),
    }
}

/// Minimal RFC 1928 SOCKS5 CONNECT handshake (no-auth, IPv4/IPv6/domain).
async fn socks5_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Result<(String, u16)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        bail!("no acceptable SOCKS5 auth method");
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("unsupported SOCKS5 command");
    }
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            String::from_utf8(dom)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => bail!("unknown SOCKS5 address type"),
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vaultcrt_core::config::is_loopback_bind_host;

    fn rule(kind: ForwardKind, bind: &str, port: u16, allow: bool) -> PortForward {
        PortForward {
            kind,
            bind_host: bind.into(),
            bind_port: port,
            target_host: "127.0.0.1".into(),
            target_port: 9,
            enabled: true,
            allow_non_loopback: allow,
        }
    }

    /// Tunnel opener that echoes nothing: connects to a local echo server is not needed,
    /// so return a duplex stream whose peer half is dropped.
    fn dummy_opener() -> Arc<
        impl Fn(String, u16) -> std::future::Ready<Result<tokio::io::DuplexStream>> + Send + Sync,
    > {
        Arc::new(|_h: String, _p: u16| std::future::ready(Ok(tokio::io::duplex(64).0)))
    }

    #[test]
    fn loopback_bind_address_classification() {
        for h in [
            "",
            "  ",
            "127.0.0.1",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST",
            "127.0.0.2",
            "127.255.255.254",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_loopback_bind_host(h), "{h:?} should be loopback");
        }
        for h in [
            "0.0.0.0",
            "::",
            "[::]",
            "*",
            "192.168.1.10",
            "10.0.0.1",
            "2001:db8::1",
            "example.com",
            "localhost.example.com",
        ] {
            assert!(!is_loopback_bind_host(h), "{h:?} should be non-loopback");
        }
    }

    #[test]
    fn non_loopback_policy_errors_are_explicit() {
        let socks = rule(ForwardKind::Dynamic, "0.0.0.0", 1080, false);
        let err = check_bind_allowed(&socks, "0.0.0.0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("allow_non_loopback") || err.contains("Allow non-loopback"));
        assert!(err.contains("unauthenticated"));
        assert!(
            check_bind_allowed(
                &rule(ForwardKind::Dynamic, "0.0.0.0", 1080, true),
                "0.0.0.0"
            )
            .is_ok()
        );
        assert!(
            check_bind_allowed(
                &rule(ForwardKind::Local, "192.168.1.10", 80, false),
                "192.168.1.10"
            )
            .is_err()
        );
        assert!(check_bind_allowed(&rule(ForwardKind::Local, "", 80, false), "127.0.0.1").is_ok());
    }

    #[tokio::test]
    async fn non_loopback_listeners_refused_unless_opted_in() {
        for kind in [ForwardKind::Dynamic, ForwardKind::Local] {
            // Port 0 lets the OS pick, so parallel tests never collide on a port.
            let port = 0;
            let err = start_local_or_socks(rule(kind, "0.0.0.0", port, false), dummy_opener())
                .await
                .err()
                .expect("non-loopback bind must be refused by default");
            let msg = format!("{err:#}");
            assert!(msg.contains("non-loopback"), "{msg}");
            assert!(msg.contains("Allow non-loopback bind"), "{msg}");
            if kind == ForwardKind::Dynamic {
                assert!(msg.contains("unauthenticated"), "{msg}");
            }
            let active = start_local_or_socks(rule(kind, "0.0.0.0", port, true), dummy_opener())
                .await
                .expect("opt-in allows non-loopback bind");
            assert!(active.bound_addr.ip().is_unspecified());
            active.stop();
        }
    }

    #[tokio::test]
    async fn blank_bind_defaults_to_loopback() {
        let active = start_local_or_socks(rule(ForwardKind::Dynamic, "", 0, false), dummy_opener())
            .await
            .unwrap();
        assert!(active.bound_addr.ip().is_loopback());
    }

    #[tokio::test]
    async fn multiple_bind_addresses_on_same_port() {
        // Separate rules: 127.0.0.1 and 127.0.0.2 on the same port.
        let a = start_local_or_socks(
            rule(ForwardKind::Dynamic, "127.0.0.1", 0, false),
            dummy_opener(),
        )
        .await
        .unwrap();
        let port = a.bound_addr.port();
        let b = start_local_or_socks(
            rule(ForwardKind::Dynamic, "127.0.0.2", port, false),
            dummy_opener(),
        )
        .await
        .unwrap();
        assert_eq!(a.bound_addr, format!("127.0.0.1:{port}").parse().unwrap());
        assert_eq!(b.bound_addr, format!("127.0.0.2:{port}").parse().unwrap());
        TcpStream::connect(a.bound_addr).await.unwrap();
        TcpStream::connect(b.bound_addr).await.unwrap();

        // One rule with a comma-separated list binds every address.
        let v6_ok = std::net::TcpListener::bind(("::1", 0)).is_ok();
        let list = if v6_ok {
            "127.0.0.1, ::1"
        } else {
            "127.0.0.1, 127.0.0.3"
        };
        let c = start_local_or_socks(rule(ForwardKind::Local, list, 0, false), dummy_opener())
            .await
            .unwrap();
        assert_eq!(c.bound_addrs.len(), 2, "{list}");
        for addr in &c.bound_addrs {
            assert_eq!(addr.port(), c.bound_addr.port());
            TcpStream::connect(addr).await.unwrap();
        }
        assert!(c.bound_summary().contains(", "));

        // A comma list containing a non-loopback address is refused without opt-in,
        // and the loopback listener from it is not left behind.
        let err = start_local_or_socks(
            rule(ForwardKind::Dynamic, "127.0.0.1, 0.0.0.0", 0, false),
            dummy_opener(),
        )
        .await
        .err()
        .expect("mixed list refused");
        assert!(format!("{err:#}").contains("non-loopback"));
    }

    #[tokio::test]
    async fn socks5_handshake_timeout_drops_stalled_client() {
        let timeout = Duration::from_millis(200);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let started = std::time::Instant::now();
            let res = socks5_handshake_with_timeout(&mut s, timeout).await;
            (res.is_err(), started.elapsed())
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        // Send a partial greeting and then stall.
        client.write_all(&[0x05]).await.unwrap();
        let (failed, elapsed) = server.await.unwrap();
        assert!(failed);
        assert!(elapsed >= timeout, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

        // End to end: a stalled client of a live -D listener is disconnected after the timeout.
        let limits = ForwardLimits {
            socks5_handshake_timeout: timeout,
            max_concurrent_conns: 8,
        };
        let active = start_local_or_socks_with_limits(
            rule(ForwardKind::Dynamic, "127.0.0.1", 0, false),
            dummy_opener(),
            limits,
        )
        .await
        .unwrap();
        let mut stalled = TcpStream::connect(active.bound_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), stalled.read(&mut buf))
            .await
            .expect("stalled client should be closed by the handshake timeout")
            .unwrap_or(0);
        assert_eq!(n, 0, "server should close the stalled connection");
    }

    #[tokio::test]
    async fn socks5_handshake_succeeds_within_timeout() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            socks5_handshake_with_timeout(&mut server, Duration::from_secs(5)).await
        });
        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb,
            ])
            .await
            .unwrap();
        let (host, port) = srv.await.unwrap().unwrap();
        assert_eq!((host.as_str(), port), ("127.0.0.1", 443));
    }

    #[test]
    fn connection_cap_limits_semaphore_slots() {
        let permits = Arc::new(Semaphore::new(2));
        let a = try_acquire_conn_slot(&permits).expect("slot 1");
        let b = try_acquire_conn_slot(&permits).expect("slot 2");
        assert!(try_acquire_conn_slot(&permits).is_none(), "cap reached");
        drop(a);
        let c = try_acquire_conn_slot(&permits).expect("slot freed");
        drop((b, c));
        assert_eq!(permits.available_permits(), 2);
    }

    #[tokio::test]
    async fn connection_cap_refuses_excess_connections_and_recovers() {
        let limits = ForwardLimits {
            socks5_handshake_timeout: Duration::from_secs(30),
            max_concurrent_conns: 1,
        };
        let active = start_local_or_socks_with_limits(
            rule(ForwardKind::Dynamic, "127.0.0.1", 0, false),
            dummy_opener(),
            limits,
        )
        .await
        .unwrap();
        // First client stalls mid-handshake and holds the only slot.
        let _first = TcpStream::connect(active.bound_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Second client is accepted by the kernel but dropped by the cap.
        let mut second = TcpStream::connect(active.bound_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
            .await
            .expect("excess connection should be closed promptly")
            .unwrap_or(0);
        assert_eq!(n, 0);

        // -L listeners are capped too.
        let active_l = start_local_or_socks_with_limits(
            rule(ForwardKind::Local, "127.0.0.1", 0, false),
            dummy_opener(),
            limits,
        )
        .await
        .unwrap();
        let _held = TcpStream::connect(active_l.bound_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut extra = TcpStream::connect(active_l.bound_addr).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut buf))
            .await
            .expect("excess -L connection should be closed promptly")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    #[test]
    fn remote_targets_distinguish_bind_addresses_on_same_port() {
        use crate::ssh::session::{RemoteTarget, select_remote_target};
        use std::collections::HashMap;
        let t = |bind: &str, host: &str, port: u16| RemoteTarget {
            bind_host: bind.into(),
            target_host: host.into(),
            target_port: port,
        };
        let mut map: HashMap<u16, Vec<RemoteTarget>> = HashMap::new();
        map.insert(9000, vec![t("127.0.0.1", "a", 1), t("192.168.1.5", "b", 2)]);
        assert_eq!(
            select_remote_target(&map, "192.168.1.5", 9000),
            Some(("b".into(), 2))
        );
        assert_eq!(
            select_remote_target(&map, "127.0.0.1", 9000),
            Some(("a".into(), 1))
        );
        assert_eq!(select_remote_target(&map, "10.0.0.9", 9000), None);
        // Single rule on a port keeps the legacy behaviour regardless of reported address.
        map.insert(9001, vec![t("localhost", "c", 3)]);
        assert_eq!(
            select_remote_target(&map, "::1", 9001),
            Some(("c".into(), 3))
        );
    }
}
