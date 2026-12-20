//! TermBot — Rust SecureCRT-style terminal client (`egui` 0.38 + `russh` 0.66).

mod app;
mod button_bar;
mod command_window;
mod session_manager;
mod terminal_widget;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use app::{AppOptions, TermBotApp};

fn parse_args() -> Result<(bool, Option<SocketAddr>)> {
    let mut start_mock = false;
    let mut mcp_addr = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mock" => start_mock = true,
            "--mcp-listen" => {
                let val = args
                    .next()
                    .context("--mcp-listen requires a loopback socket address like 127.0.0.1:9222")?;
                let parsed: SocketAddr = val
                    .parse()
                    .with_context(|| format!("invalid --mcp-listen address: {val}"))?;
                termbot_mcp::validate_loopback(parsed)?;
                mcp_addr = Some(parsed);
            }
            _ => {}
        }
    }
    Ok((start_mock, mcp_addr))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let (start_mock, mcp_addr) = parse_args()?;
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("start tokio runtime")?,
    );

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("TermBot")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };

    let opts = AppOptions {
        start_mock,
        mcp_addr,
        runtime,
    };

    eframe::run_native(
        "TermBot",
        native_options,
        Box::new(move |cc| Ok(Box::new(TermBotApp::new(cc, opts)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))
}
