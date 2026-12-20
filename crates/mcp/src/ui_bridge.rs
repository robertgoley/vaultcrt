//! Bridge from MCP ui_* tools to the live egui app through egui_inspection's InspectionPlugin.

use std::sync::Arc;
use std::time::Duration;

use egui_inspection::InspectionPlugin;
use egui_inspection::protocol::{Request, Response};
use egui_inspection_tools::transport::{BoxFuture, Transport};
use tokio::sync::oneshot;

/// Submits inspection requests to the InspectionPlugin registered on the app's egui context.
pub struct PluginTransport {
    ctx: egui::Context,
}

impl PluginTransport {
    pub fn new(ctx: egui::Context) -> Self {
        Self { ctx }
    }
}

impl Transport for PluginTransport {
    fn request(&self, req: Request) -> BoxFuture<'_, Result<Response, String>> {
        let ctx = self.ctx.clone();
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let tx = std::sync::Mutex::new(Some(tx));
            let submitted = ctx.with_plugin::<InspectionPlugin, _>(|plugin| {
                plugin.submit(req, move |resp| {
                    if let Some(tx) = tx.lock().unwrap().take() {
                        let _ = tx.send(resp);
                    }
                });
            });
            if submitted.is_none() {
                return Err("egui inspection plugin is not registered on the app".into());
            }
            ctx.send_viewport_cmd_to(
                egui::ViewportId::ROOT,
                egui::ViewportCommand::RequestPaintWhileHidden,
            );
            ctx.request_repaint();
            match tokio::time::timeout(Duration::from_secs(15), rx).await {
                Ok(Ok(resp)) => Ok(resp),
                Ok(Err(_)) => Err("inspection reply channel closed".into()),
                Err(_) => Err(
                    "timed out waiting for the egui frame to serve the inspection request".into(),
                ),
            }
        })
    }
}

/// Runs one egui_inspection_tools tool (ui_widget_tree, ui_click, ...) against the live app.
pub async fn call_ui_tool(
    transport: &Arc<PluginTransport>,
    name: &str,
    args: &serde_json::Value,
) -> egui_inspection_tools::ToolOutput {
    let arguments = match args {
        serde_json::Value::Object(map) => map.clone(),
        serde_json::Value::Null => serde_json::Map::new(),
        _ => {
            return egui_inspection_tools::ToolOutput::error("arguments must be a JSON object");
        }
    };
    let sleep = |d: Duration| -> BoxFuture<'static, ()> { Box::pin(tokio::time::sleep(d)) };
    egui_inspection_tools::call(transport.as_ref(), &sleep, name, arguments).await
}
