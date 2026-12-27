//! Loopback-only TCP JSON-RPC server for runtime opt-in MCP testing.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, bail};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::tools::McpHandler;

/// Maximum accepted length of one newline-delimited JSON-RPC request line (1 MiB).
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Length of the per-launch bearer token in hex characters (32 random bytes).
const TOKEN_HEX_LEN: usize = 64;

/// Validates that addr is strictly loopback (127.0.0.0/8 or ::1).
/// Refuses 0.0.0.0, ::, LAN, or public addresses.
pub fn validate_loopback(addr: SocketAddr) -> Result<SocketAddr> {
    if !addr.ip().is_loopback() {
        bail!(
            "Refusing to bind VaultCRT MCP test server to non-loopback address {addr}; use 127.0.0.1:<port> or [::1]:<port>"
        );
    }
    Ok(addr)
}

/// Generates a fresh per-launch MCP bearer token: 32 random bytes, hex-encoded.
pub fn generate_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("system RNG failed: {e}"))?;
    let mut out = String::with_capacity(TOKEN_HEX_LEN);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Constant-time comparison of two byte strings.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extracts the bearer token from a JSON-RPC request. Accepted forms:
/// top-level "auth": "<token>", top-level "authorization": "Bearer <token>",
/// or params.auth / params.authorization with the same forms.
pub fn request_token(req: &serde_json::Value) -> Option<&str> {
    fn norm(v: &serde_json::Value) -> Option<&str> {
        let s = v.as_str()?.trim();
        Some(
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
                .unwrap_or(s)
                .trim(),
        )
    }
    let obj = req.as_object()?;
    if let Some(t) = obj.get("auth").and_then(norm) {
        return Some(t);
    }
    if let Some(t) = obj.get("authorization").and_then(norm) {
        return Some(t);
    }
    let params = obj.get("params")?.as_object()?;
    params
        .get("auth")
        .and_then(norm)
        .or_else(|| params.get("authorization").and_then(norm))
}

/// Returns true when the request carries the expected token.
pub fn request_authorized(req: &serde_json::Value, token: &str) -> bool {
    request_token(req).is_some_and(|t| ct_eq(t.as_bytes(), token.as_bytes()))
}

/// Result of reading one capped line.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    /// A complete line (newline stripped), at most MAX_LINE_BYTES long.
    Line(Vec<u8>),
    /// The line exceeded MAX_LINE_BYTES.
    TooLong,
    /// EOF.
    Eof,
}

/// Reads one newline-delimited line without ever buffering more than MAX_LINE_BYTES + 1.
pub async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<LineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if buf.is_empty() {
                LineRead::Eof
            } else if buf.len() > max {
                LineRead::TooLong
            } else {
                LineRead::Line(buf)
            });
        }
        let nl = available.iter().position(|&b| b == b'\n');
        let take = nl.unwrap_or(available.len());
        if buf.len() + take > max {
            return Ok(LineRead::TooLong);
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(nl.is_some()));
        if nl.is_some() {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(LineRead::Line(buf));
        }
    }
}

/// Handle to a running loopback MCP test server; dropping aborts the listener task.
pub struct McpServerHandle {
    pub local_addr: SocketAddr,
    /// Per-launch bearer token clients must send with every JSON-RPC request.
    pub token: String,
    task: JoinHandle<()>,
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn error_response(code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": code, "message": message }
    })
}

/// Starts the newline-delimited JSON-RPC 2.0 MCP server on a validated loopback address with
/// a fresh random bearer token. Every request must carry the token ("auth" field); a request
/// without a valid token gets an error response and the connection is closed. Lines longer
/// than 1 MiB are rejected and the connection is closed.
pub async fn serve_loopback(addr: SocketAddr, handler: McpHandler) -> Result<McpServerHandle> {
    let token = generate_token()?;
    serve_loopback_with_token(addr, handler, token).await
}

/// Like serve_loopback, but with a caller-supplied token (tests).
pub async fn serve_loopback_with_token(
    addr: SocketAddr,
    handler: McpHandler,
    token: String,
) -> Result<McpServerHandle> {
    let addr = validate_loopback(addr)?;
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let token = Arc::new(token);
    let handle_token = token.as_ref().clone();

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            let token = token.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                loop {
                    let line = match read_capped_line(&mut reader, MAX_LINE_BYTES).await {
                        Ok(LineRead::Line(l)) => l,
                        Ok(LineRead::TooLong) => {
                            let mut out = error_response(
                                -32600,
                                "request line exceeds the 1 MiB MCP limit; closing connection",
                            )
                            .to_string();
                            out.push('\n');
                            let _ = writer.write_all(out.as_bytes()).await;
                            break;
                        }
                        Ok(LineRead::Eof) | Err(_) => break,
                    };
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    let resp = match serde_json::from_slice::<serde_json::Value>(&line) {
                        Ok(req) => {
                            if !request_authorized(&req, &token) {
                                let mut out = error_response(
                                    -32001,
                                    "unauthorized: missing or invalid MCP token (send \"auth\": \"<VAULTCRT_MCP_TOKEN>\")",
                                )
                                .to_string();
                                out.push('\n');
                                let _ = writer.write_all(out.as_bytes()).await;
                                break;
                            }
                            h.handle_jsonrpc_async(&req).await
                        }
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

    Ok(McpServerHandle {
        local_addr,
        token: handle_token,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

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

    #[test]
    fn tokens_are_random_hex_and_validated() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert_eq!(a.len(), TOKEN_HEX_LEN);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);

        let ok = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping","auth": a});
        assert!(request_authorized(&ok, &a));
        let bearer = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping","authorization": format!("Bearer {a}")});
        assert!(request_authorized(&bearer, &a));
        let params =
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping","params": {"auth": a}});
        assert!(request_authorized(&params, &a));
        let missing = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping"});
        assert!(!request_authorized(&missing, &a));
        let wrong = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping","auth": b});
        assert!(!request_authorized(&wrong, &a));
        let prefix = serde_json::json!({"auth": &a[..10]});
        assert!(!request_authorized(&prefix, &a));
    }

    #[tokio::test]
    async fn capped_line_reader_rejects_oversized_lines() {
        let mut small = BufReader::new(&b"abc\r\ndef"[..]);
        assert_eq!(
            read_capped_line(&mut small, 8).await.unwrap(),
            LineRead::Line(b"abc".to_vec())
        );
        assert_eq!(
            read_capped_line(&mut small, 8).await.unwrap(),
            LineRead::Line(b"def".to_vec())
        );
        assert_eq!(
            read_capped_line(&mut small, 8).await.unwrap(),
            LineRead::Eof
        );

        let mut exact = BufReader::new(&b"12345678\n"[..]);
        assert_eq!(
            read_capped_line(&mut exact, 8).await.unwrap(),
            LineRead::Line(b"12345678".to_vec())
        );
        let mut big = BufReader::new(&b"123456789\n"[..]);
        assert_eq!(
            read_capped_line(&mut big, 8).await.unwrap(),
            LineRead::TooLong
        );
        // No newline at all, still bounded.
        let huge = vec![b'x'; MAX_LINE_BYTES * 2];
        let mut r = BufReader::new(&huge[..]);
        assert_eq!(
            read_capped_line(&mut r, MAX_LINE_BYTES).await.unwrap(),
            LineRead::TooLong
        );
    }

    async fn read_line(stream: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut s = String::new();
        stream.read_line(&mut s).await.unwrap();
        s
    }

    #[tokio::test]
    async fn server_requires_token_and_closes_on_bad_auth_or_oversized_line() {
        let handler = McpHandler::new(crate::registry::TerminalRegistry::new());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = serve_loopback(addr, handler).await.unwrap();
        assert_eq!(server.token.len(), TOKEN_HEX_LEN);

        // Missing token: error and close.
        let s = TcpStream::connect(server.local_addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        let resp: serde_json::Value = serde_json::from_str(&read_line(&mut r).await).unwrap();
        assert_eq!(resp["error"]["code"], -32001);
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "connection should be closed");

        // Wrong token: error and close.
        let s = TcpStream::connect(server.local_addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"auth\":\"nope\"}\n")
            .await
            .unwrap();
        let resp: serde_json::Value = serde_json::from_str(&read_line(&mut r).await).unwrap();
        assert_eq!(resp["error"]["code"], -32001);

        // Correct token: handled normally, connection stays open.
        let s = TcpStream::connect(server.local_addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let req = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"ping","auth": server.token});
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        let resp: serde_json::Value = serde_json::from_str(&read_line(&mut r).await).unwrap();
        assert_ne!(resp["error"]["code"], -32001, "{resp}");
        assert_eq!(resp["id"], 7);

        // Oversized line: rejected and closed.
        let s = TcpStream::connect(server.local_addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut big = vec![b'a'; MAX_LINE_BYTES + 10];
        big.push(b'\n');
        let _ = w.write_all(&big).await;
        let line = read_line(&mut r).await;
        let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["error"]["code"], -32600, "{line}");
    }
}
