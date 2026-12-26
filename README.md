# VaultCRT

[![Download Latest Release](https://img.shields.io/github/v/release/robertgoley/vaultcrt?include_prereleases&label=Download%20Latest%20Release&style=for-the-badge&color=2ea44f)](https://github.com/robertgoley/vaultcrt/releases)

> **Download prebuilt Linux & Windows binaries:** **[Releases Page](https://github.com/robertgoley/vaultcrt/releases)** · **[Latest Release](https://github.com/robertgoley/vaultcrt/releases/latest)**
>
> Prebuilt archives (`.tar.gz` for Linux Ubuntu 22.04+ / RHEL 9+ and `.zip` for Windows x64) with SHA-256 checksums are published on the [GitHub Releases page](https://github.com/robertgoley/vaultcrt/releases).

VaultCRT is a cross-platform, SecureCRT-style terminal client for Linux and Windows, written in Rust. It is built on [`egui`/`eframe` 0.38](https://github.com/emilk/egui), [`russh` 0.66](https://github.com/warp-tech/russh) and [`alacritty_terminal` 0.26](https://github.com/alacritty/alacritty).

## Features

- **Protocols:** SSH2 (password, key file, or SSH agent), Telnet (RFC 854), Raw TCP, and a local shell via PTY. VT100/VT220/Linux/xterm/xterm-256color emulation.
- **SecureCRT-style workspace:** menu bar, dockable Session Manager with folders and `Default` inheritance, tabs and splits (`egui_dock`), Button Bar, Command Window with broadcast, and a status bar.
- **Quick Connect (`Alt+Q`)** and Session Manager create/edit/delete dialogs, saved atomically to `sessions.toml`.
- **Host-key trust on first use:** a prompt for unknown or changed host keys, with Accept & Save, Accept Once and Reject.
- **Port forwarding:** local (`-L`), remote (`-R`) and dynamic SOCKS5 (`-D`), configurable per session.
- **Credentials:** a pluggable `CredentialStore` trait with an OS keychain backend, and an optional OpenBao backend planned behind the same trait.
- **Built-in MCP test harness:** a loopback-only Model Context Protocol server for UI automation and testing.

## Crate layout

| Crate | Path | Purpose |
| --- | --- | --- |
| `vaultcrt-core` | `crates/core` | Session tree and config model, crypto, credential stores, extension-point traits |
| `vaultcrt-term` | `crates/term` | Terminal engine (`alacritty_terminal`), key/mouse encoding, color schemes, headless replay |
| `vaultcrt-net` | `crates/net` | SSH2, `known_hosts`, keys, port forwarding/SOCKS5, SFTP, Telnet/Raw, local PTY, mock transport |
| `vaultcrt-mcp` | `crates/mcp` | Loopback MCP server, `term_*` tools and `egui_inspection_tools` UI bridge |
| `vaultcrt-app` | `crates/app` | egui application shell and the `vaultcrt` binary |

## Build and test

Requires Rust 1.100.1 (pinned in `rust-toolchain.toml`).

```sh
cargo build --workspace --release
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets
cargo test --workspace
```

Run the app:

```sh
cargo run -p vaultcrt-app --bin vaultcrt
```

## Configuration

Settings live in the platform config directory: `~/.config/vaultcrt` on Linux (or `$XDG_CONFIG_HOME/vaultcrt`) and `%APPDATA%\VaultCRT` on Windows. Use `--config-dir <path>` for portable installs or isolated test runs.

## MCP UI testing

Start the app with the loopback MCP server on an ephemeral port:

```sh
vaultcrt --mock --mcp-listen 127.0.0.1:0 --config-dir /tmp/vaultcrt-test
```

Once the server is listening, VaultCRT prints `VAULTCRT_MCP_READY=127.0.0.1:<port>` to stdout and stderr. Test harnesses connect to that address and speak newline-delimited JSON-RPC 2.0. They can use `term_list_tabs`, `term_get_grid`, `term_get_scrollback`, `term_inject_bytes` and `term_send_input`, plus the `ui_*` inspection tools (`ui_widget_tree`, `ui_click`, `ui_type_text`, `ui_screenshot`, ...). On headless Linux, run under `xvfb-run -a` with `LIBGL_ALWAYS_SOFTWARE=1`. `crates/app/tests/mcp_e2e.rs` does exactly this.

## License

MIT, Copyright (c) 2026 Robert Goley. See [LICENSE](LICENSE). Third-party code and its licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
