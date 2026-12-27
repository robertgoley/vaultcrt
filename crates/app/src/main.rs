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
    scale: Option<f64>,
}

/// Checks if the CLI invocation is the headless `vault` subcommand (supporting an optional
/// leading `--config-dir <path>`), returning `Some((vault_args, config_dir))` when matched.
fn extract_vault_subcommand(raw_args: &[String]) -> Option<(Vec<String>, Option<PathBuf>)> {
    let mut i = 0;
    let mut config_dir: Option<PathBuf> = None;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "vault" => {
                return Some((raw_args[i + 1..].to_vec(), config_dir));
            }
            "--config-dir" if i + 1 < raw_args.len() => {
                config_dir = Some(PathBuf::from(&raw_args[i + 1]));
                i += 2;
            }
            other if other.starts_with("--config-dir=") => {
                config_dir = Some(PathBuf::from(&other["--config-dir=".len()..]));
                i += 1;
            }
            _ => return None,
        }
    }
    None
}

fn parse_args() -> Result<Args> {
    let mut out = Args {
        start_mock: false,
        mcp_addr: None,
        config_dir: None,
        scale: None,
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
            "--scale" => {
                let val = args
                    .next()
                    .context("--scale requires a factor like 1, 1.25, or 2")?;
                out.scale =
                    Some(vaultcrt_app::scale::parse_scale_arg(&val).map_err(anyhow::Error::msg)?);
            }
            other if other.starts_with("--scale=") => {
                let val = &other["--scale=".len()..];
                out.scale =
                    Some(vaultcrt_app::scale::parse_scale_arg(val).map_err(anyhow::Error::msg)?);
            }
            "--help" | "-h" => {
                println!(
                    "vaultcrt [--mock] [--config-dir <path>] [--mcp-listen 127.0.0.1:<port>] [--scale <factor>]\n\
vaultcrt vault <list|get|set|delete|passwd> [--vault <path>] [--config-dir <dir>]"
                );
                std::process::exit(0);
            }
            other => eprintln!("vaultcrt: ignoring unknown argument {other}"),
        }
    }
    Ok(out)
}

fn main() -> Result<()> {
    // Handle headless `vaultcrt vault ...` before GUI/winit initialization so it works
    // completely offline without X11 or Wayland.
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some((vault_args, cfg_dir)) = extract_vault_subcommand(&raw_args) {
        return vaultcrt_app::vault_cli::run_from_args(&vault_args, cfg_dir);
    }

    // Must run before any thread starts and before winit reads WINIT_X11_SCALE_FACTOR.
    let cli_scale = parse_args().ok().and_then(|a| a.scale);
    let scale_decision = vaultcrt_app::scale::apply_scale_policy(cli_scale);

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = parse_args()?;
    tracing::info!(
        "UI scale policy: {}{}",
        scale_decision.reason,
        scale_decision
            .set_env
            .as_deref()
            .map(|v| format!(" (WINIT_X11_SCALE_FACTOR={v})"))
            .unwrap_or_default()
    );
    let config_dir = args
        .config_dir
        .unwrap_or_else(vaultcrt_core::config::default_config_dir);
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("start tokio runtime")?,
    );

    // Restore window geometry and panel visibility from <config-dir>/ui_state.toml.
    let ui_state = vaultcrt_core::ui_state::UiState::load(&config_dir);
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title("VaultCRT")
        .with_min_inner_size([640.0, 400.0]);
    viewport = match (ui_state.window_width, ui_state.window_height) {
        (Some(w), Some(h)) => viewport.with_inner_size([w, h]),
        _ => viewport.with_inner_size([1280.0, 800.0]),
    };
    if let (Some(x), Some(y)) = (ui_state.window_pos_x, ui_state.window_pos_y) {
        viewport = viewport.with_position([x, y]);
    }
    if ui_state.window_maximized {
        viewport = viewport.with_maximized(true);
    }
    let native_options = eframe::NativeOptions {
        viewport,
        // Window geometry is restored from VaultCRT's own ui_state.toml (eframe persistence
        // is not enabled).
        persist_window: false,
        ..Default::default()
    };

    let opts = AppOptions {
        start_mock: args.start_mock,
        mcp_addr: args.mcp_addr,
        runtime,
        config_dir,
        ui_state,
    };

    eframe::run_native(
        "VaultCRT",
        native_options,
        Box::new(move |cc| Ok(Box::new(VaultCRTApp::new(cc, opts)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))
}
