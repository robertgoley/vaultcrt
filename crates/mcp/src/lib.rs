//! Loopback-only embedded MCP test harness for VaultCRT.
//!
//! Integrates `egui_inspection` / `egui_inspection_tools` (0.38.1 / 0.1.0, behind the
//! `mcp-test` feature) with custom VaultCRT MCP tools for inspecting terminal grids, reading
//! scrollback, listing open tabs, sending input, and injecting deterministic byte streams into
//! `MockTransport` tabs.
//!
//! Security boundary: the server strictly refuses to bind to any non-loopback IP address and
//! only starts when explicitly opted in at runtime (e.g. `--mcp-listen 127.0.0.1:0`).

pub mod registry;
pub mod server;
pub mod tools;

pub use registry::{TabHandle, TabInfo, TerminalRegistry};
pub use server::{McpServerHandle, validate_loopback};
pub use tools::{McpHandler, ToolDescriptor};

#[cfg(feature = "mcp-test")]
pub mod ui_bridge;
