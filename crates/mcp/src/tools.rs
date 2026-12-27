//! Custom VaultCRT MCP tools and JSON-RPC 2.0 dispatcher.
#[cfg(feature = "mcp-test")]
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::registry::TerminalRegistry;

/// Descriptor exposed in MCP `tools/list`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Dispatcher for VaultCRT MCP requests (both JSON-RPC 2.0 and direct Rust calls).
#[derive(Clone)]
pub struct McpHandler {
    registry: TerminalRegistry,
    #[cfg(feature = "mcp-test")]
    ui: Option<Arc<crate::ui_bridge::PluginTransport>>,
}

impl McpHandler {
    pub fn new(registry: TerminalRegistry) -> Self {
        Self {
            registry,
            #[cfg(feature = "mcp-test")]
            ui: None,
        }
    }

    /// Attaches the live egui app so ui_* inspection tools are served.
    #[cfg(feature = "mcp-test")]
    pub fn with_ui(mut self, ctx: egui::Context) -> Self {
        self.ui = Some(Arc::new(crate::ui_bridge::PluginTransport::new(ctx)));
        self
    }

    /// Lists all custom VaultCRT tools (plus `egui_inspection_tools` when `mcp-test` is enabled).
    pub fn list_tools(&self) -> Vec<ToolDescriptor> {
        #[cfg_attr(not(feature = "mcp-test"), allow(unused_mut))]
        let mut list = vec![
            ToolDescriptor {
                name: "term_list_tabs".into(),
                description: "List all open terminal tabs with protocol, dimensions, and active state.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            ToolDescriptor {
                name: "term_get_grid".into(),
                description: "Read the visible terminal grid lines, cursor position, dimensions, and alt-screen state.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tab_id": { "type": "string", "description": "Optional UUID of the tab; defaults to active tab." }
                    },
                    "additionalProperties": false
                }),
            },
            ToolDescriptor {
                name: "term_get_scrollback".into(),
                description: "Read the most recent lines from a terminal tab's scrollback history.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tab_id": { "type": "string" },
                        "max_lines": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 200 }
                    },
                    "additionalProperties": false
                }),
            },
            ToolDescriptor {
                name: "term_inject_bytes".into(),
                description: "Inject synthetic output bytes (UTF-8 `text` or `base64`) into a MockTransport tab.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tab_id": { "type": "string" },
                        "text": { "type": "string" },
                        "base64": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
            },
            ToolDescriptor {
                name: "term_send_input".into(),
                description: "Send keyboard/text input bytes to a terminal tab's transport.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tab_id": { "type": "string" },
                        "text": { "type": "string" }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }),
            },
        ];

        #[cfg(feature = "mcp-test")]
        {
            for t in egui_inspection_tools::tools() {
                list.push(ToolDescriptor {
                    name: t.name.to_string(),
                    description: t.description.to_string(),
                    input_schema: serde_json::to_value(&t.input_schema)
                        .unwrap_or_else(|_| json!({})),
                });
            }
        }

        list
    }

    /// Invokes a named VaultCRT tool with JSON arguments.
    pub fn call_tool(&self, name: &str, args: &Value) -> Result<Value> {
        let tab_id = parse_optional_uuid(args.get("tab_id"))?;
        match name {
            "term_list_tabs" => {
                let tabs = self.registry.list();
                Ok(serde_json::to_value(tabs)?)
            }
            "term_get_grid" => {
                let snap = self
                    .registry
                    .snapshot(tab_id)
                    .ok_or_else(|| anyhow!("no matching terminal tab found"))?;
                Ok(serde_json::to_value(snap)?)
            }
            "term_get_scrollback" => {
                let max_lines =
                    args.get("max_lines").and_then(Value::as_u64).unwrap_or(200) as usize;
                let lines = self
                    .registry
                    .scrollback(tab_id, max_lines)
                    .ok_or_else(|| anyhow!("no matching terminal tab found"))?;
                Ok(json!({ "lines": lines, "count": lines.len() }))
            }
            "term_inject_bytes" => {
                let tab = self
                    .registry
                    .get(tab_id)
                    .ok_or_else(|| anyhow!("no matching terminal tab found"))?;
                let mock = tab
                    .mock
                    .as_ref()
                    .ok_or_else(|| anyhow!("tab '{}' is not backed by MockTransport", tab.title))?;
                let bytes = if let Some(b64) = args.get("base64").and_then(Value::as_str) {
                    B64.decode(b64)?
                } else if let Some(text) = args.get("text").and_then(Value::as_str) {
                    text.as_bytes().to_vec()
                } else {
                    bail!("term_inject_bytes requires either 'text' or 'base64'");
                };
                let len = bytes.len();
                mock.inject_output(&bytes);
                Ok(json!({ "injected_bytes": len, "tab_id": tab.id }))
            }
            "term_send_input" => {
                let tab = self
                    .registry
                    .get(tab_id)
                    .ok_or_else(|| anyhow!("no matching terminal tab found"))?;
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("term_send_input requires 'text'"))?;
                tab.transport.send_bytes(text.as_bytes())?;
                Ok(json!({ "sent_bytes": text.len(), "tab_id": tab.id }))
            }
            other => bail!("unknown or unattached MCP tool: {other}"),
        }
    }

    /// Handles one JSON-RPC 2.0 request object (async so ui_* tools can await egui frames).
    pub async fn handle_jsonrpc_async(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        if method == "tools/call" {
            #[cfg_attr(not(feature = "mcp-test"), allow(unused_variables))]
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            #[cfg_attr(not(feature = "mcp-test"), allow(unused_variables))]
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            #[cfg(feature = "mcp-test")]
            if name.starts_with("ui_") {
                let result = self.call_ui(name, &args).await;
                return match result {
                    Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": err.to_string() }
                    }),
                };
            }
        }
        if method == "notifications/initialized" || method.starts_with("notifications/") {
            return Value::Null;
        }
        if method == "ping" {
            return json!({ "jsonrpc": "2.0", "id": id, "result": {} });
        }
        self.handle_jsonrpc(req)
    }

    #[cfg(feature = "mcp-test")]
    async fn call_ui(&self, name: &str, args: &Value) -> Result<Value> {
        let Some(ui) = &self.ui else {
            bail!("UI inspection is not attached to this MCP server");
        };
        let out = crate::ui_bridge::call_ui_tool(ui, name, args).await;
        let mut content = Vec::new();
        for c in out.content {
            match c {
                egui_inspection_tools::Content::Text(text) => {
                    content.push(json!({ "type": "text", "text": text }));
                }
                egui_inspection_tools::Content::Image { bytes, mime_type } => {
                    content.push(json!({
                        "type": "image",
                        "data": B64.encode(bytes),
                        "mimeType": mime_type,
                    }));
                }
            }
        }
        Ok(json!({ "content": content, "isError": out.is_error }))
    }

    /// Handles one JSON-RPC 2.0 request object and returns a JSON-RPC 2.0 response object.
    pub fn handle_jsonrpc(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let result: Result<Value> = match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "serverInfo": { "name": "vaultcrt-mcp", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": { "tools": {} }
            })),
            "tools/list" => Ok(json!({ "tools": self.list_tools() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                self.call_tool(name, &args).map(|val| {
                    json!({
                        "content": [{ "type": "text", "text": val.to_string() }]
                    })
                })
            }
            other => Err(anyhow!("unsupported method: {other}")),
        };

        match result {
            Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
            Err(err) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": err.to_string() }
            }),
        }
    }
}

fn parse_optional_uuid(v: Option<&Value>) -> Result<Option<Uuid>> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(Uuid::parse_str(s)?)),
        Some(_) => bail!("tab_id must be a UUID string"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::registry::TabHandle;
    use vaultcrt_core::traits::ProtocolKind;
    use vaultcrt_net::mock::MockTransport;
    use vaultcrt_term::core::{
        CursorPref, Feeder, GridSize, QueryPalette, new_terminal, term_config,
    };
    use vaultcrt_term::scheme::SCHEMES;

    #[test]
    fn mcp_tools_list_inspect_inject_and_send() {
        let registry = TerminalRegistry::new();
        let (terminal, rx) = new_terminal(
            term_config(1000, CursorPref::Block, false),
            GridSize { cols: 80, rows: 24 },
            QueryPalette::from(&SCHEMES[0]),
        );
        let feeder = Arc::new(parking_lot::Mutex::new(Feeder::new(terminal.clone(), rx)));
        let mock = MockTransport::new(
            Arc::new(move |bytes| {
                let _ = feeder.lock().feed(bytes);
            }),
            false,
        );

        let tab_id = Uuid::new_v4();
        registry.register(TabHandle {
            id: tab_id,
            title: "Mock-1".into(),
            protocol: ProtocolKind::Mock,
            terminal: terminal.clone(),
            transport: mock.clone(),
            mock: Some(mock.clone()),
        });

        let handler = McpHandler::new(registry);

        // 1. tools/list via JSON-RPC
        let list_resp = handler.handle_jsonrpc(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list"
        }));
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "term_get_grid"));

        // 2. term_list_tabs
        let tabs = handler.call_tool("term_list_tabs", &json!({})).unwrap();
        assert_eq!(tabs.as_array().unwrap().len(), 1);
        assert_eq!(tabs[0]["title"], "Mock-1");

        // 3. term_inject_bytes -> term_get_grid
        handler
            .call_tool(
                "term_inject_bytes",
                &json!({ "text": "router# show ver\r\nOK" }),
            )
            .unwrap();
        let grid = handler.call_tool("term_get_grid", &json!({})).unwrap();
        assert_eq!(grid["lines"][0], "router# show ver");
        assert_eq!(grid["lines"][1], "OK");

        // 4. term_send_input
        handler
            .call_tool("term_send_input", &json!({ "text": "exit\r" }))
            .unwrap();
        assert_eq!(mock.sent_input(), b"exit\r");
    }
}
