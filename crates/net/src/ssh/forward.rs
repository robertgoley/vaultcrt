//! SSH port forwarding: local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`).
//!
//! Adapted from TernaryShell (`src/ssh/forward.rs`, commit `ca1c818`, MIT), decoupled from `egui`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vaultcrt_core::config::{ForwardKind, PortForward};

/// Active port-forward handle; dropping or cancelling stops the listener.
pub struct ActiveForward {
    pub rule: PortForward,
    pub bound_addr: SocketAddr,
    cancel: CancellationToken,
}

impl ActiveForward {
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for ActiveForward {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Starts a loopback TCP listener for a Local (`-L`) or Dynamic SOCKS5 (`-D`) forward.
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
    if rule.kind == ForwardKind::Remote {
        bail!("use remote_forward on the SSH session handle for -R rules");
    }
    let bind_host = rule.bind_host_or_loopback().to_string();
    let listener = TcpListener::bind((bind_host.as_str(), rule.bind_port))
        .await
        .with_context(|| format!("bind {bind_host}:{}", rule.bind_port))?;
    let bound_addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let child_cancel = cancel.clone();
    let rule_clone = rule.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = child_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut inbound, _peer)) = accepted else { break };
                    let opener = open_tunnel.clone();
                    let kind = rule_clone.kind;
                    let target_host = rule_clone.target_host.clone();
                    let target_port = rule_clone.target_port;
                    tokio::spawn(async move {
                        let (dest_host, dest_port) = match kind {
                            ForwardKind::Local => (target_host, target_port),
                            ForwardKind::Dynamic => match socks5_handshake(&mut inbound).await {
                                Ok(dest) => dest,
                                Err(_) => return,
                            },
                            ForwardKind::Remote => return,
                        };
                        if let Ok(mut outbound) = opener(dest_host, dest_port).await {
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            }
        }
    });

    Ok(ActiveForward {
        rule,
        bound_addr,
        cancel,
    })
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
