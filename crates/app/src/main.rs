//! VaultCRT - Rust SecureCRT-style terminal client (egui 0.38 + russh 0.66).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use vaultcrt_app::app::{AppOptions, VaultCRTApp};

struct Args {
    start_mock: bool,
    mcp_addr: Option<SocketAddr>,
    config_dir: Option<PathBuf>,
}

fn parse_args() -> Result<Args> {
    let mut out = Args {
        start_mock: false,
        mcp_addr: None,
        config_dir: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mock" => out.start_mock = true,
            "--mcp-listen" => {
                let val = args
                    .next()
                    .context("--mcp-listen requires a loopback socket address like 127.0.0.1:0")?;
                let parsed: SocketAddr = val
                    .parse()
                    .with_context(|| format!("invalid --mcp-listen address: {val}"))?;
                vaultcrt_mcp::validate_loopback(parsed)?;
                out.mcp_addr = Some(parsed);
            }
            "--config-dir" => {
                let val = args.next().context("--config-dir requires a path")?;
                out.config_dir = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                println!("vaultcrt [--mock] [--config-dir <path>] [--mcp-listen 127.0.0.1:<port>]");
                std::process::exit(0);
            }
            other => eprintln!("vaultcrt: ignoring unknown argument {other}"),
        }
    }
    Ok(out)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = parse_args()?;
    let config_dir = args
        .config_dir
        .unwrap_or_else(vaultcrt_core::config::default_config_dir);
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("start tokio runtime")?,
    );

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("VaultCRT")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };

    let opts = AppOptions {
        start_mock: args.start_mock,
        mcp_addr: args.mcp_addr,
        runtime,
        config_dir,
    };

    eframe::run_native(
        "VaultCRT",
        native_options,
        Box::new(move |cc| Ok(Box::new(VaultCRTApp::new(cc, opts)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))
}
