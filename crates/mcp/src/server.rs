//! Loopback-only TCP JSON-RPC server for runtime opt-in MCP testing.

use std::net::SocketAddr;

use anyhow::{Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::tools::McpHandler;

/// Validates that `addr` is strictly loopback (`127.0.0.0/8` or `::1`).
/// Refuses `0.0.0.0`, `::`, LAN, or public addresses.
pub fn validate_loopback(addr: SocketAddr) -> Result<SocketAddr> {
    if !addr.ip().is_loopback() {
        bail!(
            "Refusing to bind VaultCRT MCP test server to non-loopback address {addr}; use 127.0.0.1:<port> or [::1]:<port>"
        );
    }
    Ok(addr)
}

/// Handle to a running loopback MCP test server; dropping aborts the listener task.
pub struct McpServerHandle {
    pub local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts the newline-delimited JSON-RPC 2.0 MCP server on a validated loopback address.
pub async fn serve_loopback(addr: SocketAddr, handler: McpHandler) -> Result<McpServerHandle> {
    let addr = validate_loopback(addr)?;
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let resp = match serde_json::from_str::<serde_json::Value>(&line) {
                        Ok(req) => h.handle_jsonrpc_async(&req).await,
                        Err(e) => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": { "code": -32700, "message": format!("parse error: {e}") }
                        }),
                    };
                    let mut out = resp.to_string();
                    out.push('\n');
                    if writer.write_all(out.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    Ok(McpServerHandle { local_addr, task })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn loopback_validation_blocks_external_interfaces() {
        assert!(validate_loopback(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9222)).is_ok());
        assert!(validate_loopback(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9222)).is_ok());
        assert!(
            validate_loopback(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9222)).is_err()
        );
        assert!(
            validate_loopback(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                9222
            ))
            .is_err()
        );
    }
}
