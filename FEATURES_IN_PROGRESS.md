# VaultCRT — Features in Progress & Agent Handoff Backlog

This document tracks locked-in design parameters, completed milestones, active work, and self-contained feature specs so any coding agent can pick up a backlog item cold.

---

## Design Parameters

Every contributor and coding agent must adhere to these locked-in constraints:

- **Target Platforms:** Linux and Windows (cross-platform). Do not introduce Linux-only or Windows-only hard dependencies; isolate platform-specific code behind `#[cfg(unix)]` / `#[cfg(windows)]`.
- **Rust Toolchain & Stack:** Rust `1.100.1` (pinned in `rust-toolchain.toml`), edition `2024`.
  - GUI: `egui` `0.38.1` + `eframe` `0.38.1` (reactive `glow` 2D rendering on Linux; `glow` + Windows DX12 `wgpu` fallback on Windows; no 3D requirement; 0% idle repaint; 60 Hz output repaint throttling; AccessKit enabled).
  - Layout: `egui_dock` `0.23.0` for dockable tabs and split panes.
  - Terminal emulation: `alacritty_terminal` `0.26.0`.
  - Networking & PTY: `russh` `0.66.2` (`ring` crypto backend), `russh-sftp` `4.0.0`, `portable-pty` `0.9.0`.
- **Terminal Emulations:** Strictly `VT100`, `VT220`, `Linux`, `xterm` / `xterm-256color` / truecolor. Do not add legacy TN3270, Wyse, or SCOANSI emulations.
- **Protocols:** SSH2 (`russh`, including OpenSSH keys, Unix socket / Windows named-pipe / Pageant agents, `~/.ssh/config` parsing, ProxyJump `-J`, and `-L`/`-R`/`-D` SOCKS5 port forwarding), SFTP, Telnet (RFC 854), Raw TCP, and Local Shell. No SSH-1.
- **Deferred Extension Stubs:** Keep these behind clean traits in `vaultcrt-core/src/traits.rs` and do not implement them unless explicitly assigned:
  - Serial (`Transport`)
  - Kerberos/GSSAPI & PKCS#11 (`AuthProvider`)
  - OpenBao (`CredentialStore`)
  - Zmodem/Kermit (`TransferProtocol`)
  - Scripting (`ScriptHook`)
- **Built-in MCP UI Testing:** Feature-gated behind `mcp-test` and opt-in at runtime via `--mcp-listen 127.0.0.1:0` (strictly loopback-only). Exposes `egui_inspection_tools` (`ui_*`) alongside custom `term_*` tools, printing `VAULTCRT_MCP_READY=127.0.0.1:<port>` on startup. Verified headlessly under `xvfb-run -a` with `LIBGL_ALWAYS_SOFTWARE=1`.
- **Quality & Git Workflow Bar:** Before every commit:
  - `cargo fmt --all -- --check` passes
  - `cargo check --workspace --all-targets` passes with **0 warnings**
  - `cargo clippy --workspace --all-targets` passes with **0 warnings**
  - `cargo test --workspace` passes with **0 failures**
  - Maintain MIT license (`LICENSE`) and accurate attributions in `THIRD_PARTY_NOTICES.md`.
  - Commit and push to `origin/main` after each verified feature (do not leave finished work uncommitted).

---

## Completed

- [x] **5-Crate Workspace & Core Shell** (`1b02e40`, `df90f57`): `vaultcrt-core`, `vaultcrt-term`, `vaultcrt-net`, `vaultcrt-mcp`, `vaultcrt-app` (`vaultcrt` binary), Menu bar, Session Manager, `egui_dock` tabs/splits, Button Bar, Command Window with Broadcast toggle, Status Bar, `alacritty_terminal` widget with 60 Hz repaint throttling.
- [x] **Quick Connect, Session Manager CRUD, Host-Key TOFU & SOCKS5 Config** (`7c0f3d0`): `Alt+Q` Quick Connect modal, atomic `sessions.toml` persistence (`--config-dir`), `Default` & folder inheritance, unknown/changed host-key TOFU modal + `known_hosts`, `-D` SOCKS5 / `-L` / `-R` forwarding rules, and live GUI MCP end-to-end test (`crates/app/tests/mcp_e2e.rs`).
- [x] **Session Logging** (`02c705c`): `SessionLogConfig` / `SessionLogOverride` with inheritance, `%Y`/`%M`/`%D`/`%h`/`%m`/`%s`/`%H`/`%S`/`%%` path template expansion, non-blocking buffered `SessionLogWriter` / `SessionLogSlot`, `File -> Log Session / Stop Logging` toggle, status-bar `LOG` badge, and Session Edit fields.
- [x] **ProxyJump & Live Forwarding Manager** (`7c685f9`): Multi-hop ProxyJump resolution from `SessionConfig` and `~/.ssh/config` chained over `direct-tcpip` streams (`russh::client::connect_stream`), Jump Host field in Session Edit, per-forward Start/Stop on `SshClient`, and dockable `Forwarding Manager` panel (`View -> Forwarding Manager`).
- [x] **Dockable SFTP File-Transfer Panel** (`fcefeac`): Async `russh-sftp` 4.0 panel (`Session -> Open SFTP Panel`, `View -> SFTP Panel`) with path bar, Up/Refresh, sortable Name/Size/Permissions/Modified listing, streaming Upload/Download, Mkdir, Rename, and confirmed Delete.

---

## In Progress

### 1. Automated Real-SSH, SFTP & SOCKS5 Integration Tests
- **Status:** In progress
- **Goal:** Exercise `SshClient` end-to-end against an in-process `russh::server` (zero dependency on `/usr/sbin/sshd`) covering SSH2 authentication + interactive shell I/O, SFTP listing/upload/download, and live `-L` Local, `-R` Remote, and `-D` Dynamic SOCKS5 TCP tunneling.
- **Crates/Files to Touch:** `crates/net/tests/ssh_e2e.rs` (and `crates/net/Cargo.toml` dev-dependencies if needed).
- **Interfaces/Constraints:** Must bind only to `127.0.0.1:0` ephemeral ports, clean up all spawned tasks, and run deterministically under `cargo test --workspace` on both Linux and Windows.
- **Acceptance Criteria:**
  - In-process `russh::server` accepts password/key auth, PTY + shell echo, SFTP subsystem, `direct-tcpip`, and `tcpip_forward`.
  - Tests verify shell round-trip, SFTP `list`/`upload_file`/`download_file` byte-for-byte match, and real TCP echo traffic flowing through `-L`, `-R`, and `-D` SOCKS5.
- **How to Verify:** `cargo test -p vaultcrt-net --test ssh_e2e` and full `cargo check`/`clippy`/`test --workspace`.

---

## Ready for Agent Pickup (Backlog)

### 2. Scrollback Find Bar & Terminal Scrollbar
- **Goal:** Add a SecureCRT-style incremental Find bar (`Ctrl+Shift+F` / `Edit -> Find`) that searches the terminal grid + scrollback buffer with case-sensitivity and regex toggles, match count, next/previous navigation, and highlight rendering, plus a clickable/draggable vertical scrollbar on `TermView`.
- **Crates/Files to Touch:** `crates/term/src/core.rs` (scrollback search helper), `crates/app/src/terminal_widget.rs` (scrollbar + match highlights), `crates/app/src/app.rs` (Find bar UI & shortcut).
- **Interfaces/Constraints:** Must not allocate per frame when Find is closed; must preserve 0% idle repaint and 60 Hz output throttling.
- **Acceptance Criteria:**
  - `Ctrl+Shift+F` opens Find bar, highlights matches in visible rows, scrolls viewport to active match on Enter / Shift+Enter, closes on Escape.
  - Vertical scrollbar reflects `display_offset` / `history_size` and supports mouse drag.
- **How to Verify:** Unit tests for scrollback search (plain, case-insensitive, regex) in `vaultcrt-term`; live MCP e2e test or manual check; `cargo check`/`clippy`/`test --workspace`.

### 3. Keyword Highlighting UI Editor
- **Goal:** Expose `vaultcrt-term::highlight` rules in the UI so users can create, edit, enable/disable, and assign named keyword highlight sets per session (with `Default` inheritance).
- **Crates/Files to Touch:** `crates/core/src/config.rs` (highlight rule set config + `SessionConfig` reference), `crates/term/src/highlight.rs` (compile rules from config), `crates/app/src/session_dialogs.rs` + new `crates/app/src/highlight_editor.rs`.
- **Interfaces/Constraints:** Compile regexes once on config change (never per frame); invalid regexes must show inline validation errors without panicking.
- **Acceptance Criteria:**
  - Highlight sets persist atomically in `sessions.toml` and inherit from `Default`/folder.
  - Applying a highlight set immediately styles matching unstyled terminal cells.
- **How to Verify:** Unit tests for config serialization and regex compilation/matching; `cargo check`/`clippy`/`test --workspace`.

### 4. Button Bar & Command Manager Editors
- **Goal:** Allow users to add, edit, reorder, group, and delete Button Bar commands (including send-string escape sequences like `\r`, `\n`, `\t`, `\x03`) and persist changes atomically in `sessions.toml`, plus a searchable Command Manager drawer.
- **Crates/Files to Touch:** `crates/core/src/config.rs` (`ButtonBarConfig` CRUD + escape parser), `crates/app/src/button_bar.rs`, `crates/app/src/app.rs`.
- **Interfaces/Constraints:** Escape-sequence parsing must be deterministic and safe on arbitrary UTF-8.
- **Acceptance Criteria:**
  - Right-click or `+` button on Button Bar opens add/edit/delete modal and persists to `sessions.toml`.
  - Clicking a button sends parsed bytes to active tab (or all tabs when Broadcast is active).
- **How to Verify:** Unit tests for escape-sequence parsing and `ButtonBarConfig` persistence; `cargo check`/`clippy`/`test --workspace`.

### 5. Logon Actions (Expect / Send Automation)
- **Goal:** Add SecureCRT-style per-session Logon Actions (ordered list of `expect` substring/regex -> `send` text, with optional `hide_input` for secrets and timeout) that run automatically after a session connects.
- **Crates/Files to Touch:** `crates/core/src/config.rs` (`LogonAction` structs on `SessionConfig`/`SessionOverride`), `crates/net/src/` (new `logon_actions.rs` state machine), `crates/app/src/session_dialogs.rs`, `crates/app/src/app.rs`.
- **Interfaces/Constraints:** Must never log hidden/secret `send` strings; must cleanly abort if the tab disconnects or the user cancels.
- **Acceptance Criteria:**
  - State machine matches incoming terminal output chunks across partial-read boundaries and sends configured replies.
  - Configurable in Session Edit modal and persisted to `sessions.toml`.
- **How to Verify:** Unit tests feeding chunked prompt bytes through the expect/send engine against `MockTransport`; `cargo check`/`clippy`/`test --workspace`.

### 6. Global Options, Color Scheme & Keymap Editors
- **Goal:** Add an `Options -> Global Options` modal to edit the root `Default` session (font size, scrollback lines, emulation, color scheme, default log template, keepalive) and custom keybindings.
- **Crates/Files to Touch:** `crates/core/src/config.rs` (keymap config), `crates/term/src/input.rs` (keymap lookup), `crates/app/src/` (new `options_dialog.rs`, wired into `app.rs`).
- **Interfaces/Constraints:** Changes to `Default` session persist atomically to `sessions.toml` and take effect cleanly without restarting.
- **Acceptance Criteria:**
  - Users can edit `Default` session settings and preview/switch color schemes.
  - Keymap overrides persist and dispatch correctly in `TermView`.
- **How to Verify:** Unit tests for `Default` save/reload and keymap dispatch; `cargo check`/`clippy`/`test --workspace`.

### 7. SecureCRT `.ini` Session Importer
- **Goal:** Import existing SecureCRT session `.ini` files and folder trees into VaultCRT's `SessionTree` (mapping Protocol, Hostname, Port, Username, Emulation, Identity file, Port Forwards, and Log Filename).
- **Crates/Files to Touch:** `crates/core/src/` (new `import_securecrt.rs`), `crates/app/src/app.rs` (`File -> Import SecureCRT Sessions...`).
- **Interfaces/Constraints:** Read-only on source `.ini` files; handle UTF-8 BOM and Windows CRLF cleanly; never import plaintext passwords silently (warn/skip or map to `CredentialStore`).
- **Acceptance Criteria:**
  - Parses SecureCRT `S:` / `D:` / `Z:` typed INI lines and directory hierarchy into `SessionNode::Folder` / `SessionNode::Session`.
  - Merges imported folder under root without clobbering existing sessions.
- **How to Verify:** Unit tests with realistic fixture `.ini` files covering SSH2, Telnet, port forwards, and log templates; `cargo check`/`clippy`/`test --workspace`.

### 8. OpenBao `CredentialStore` Backend (Tiers 1–3)
- **Goal:** Implement the optional OpenBao credential backend behind `vaultcrt_core::traits::CredentialStore` for `openbao://mount/path#field` references.
- **Crates/Files to Touch:** `crates/core/src/traits.rs` (already defines `OpenBaoRef` & `CredentialStore`), new `crates/net/src/openbao.rs` (or `crates/core/src/openbao.rs` behind an optional feature), `crates/app/src/app.rs` (settings & token auth).
- **Interfaces/Constraints:** Tier 1: KV v2 static secret read with Token/AppRole auth; Tier 2: OIDC/LDAP interactive login & token renewal; Tier 3: SSH secrets engine (signed client certificates / OTP). Never log tokens or fetched secrets; zeroize in memory.
- **Acceptance Criteria:**
  - `openbao://` refs resolve passwords and SSH keys transparently during session connect.
  - Clean error reporting when OpenBao is unreachable or token is expired.
- **How to Verify:** Unit & wiremock/local-HTTP integration tests for KV v2 parsing and auth; `cargo check`/`clippy`/`test --workspace`.

### 9. Windows & Linux Packaging and CI
- **Goal:** Add GitHub Actions CI building and testing Linux (`x86_64-unknown-linux-gnu`) and Windows (`x86_64-pc-windows-msvc`), plus release packaging (Linux `.tar.gz`/`.deb`/AppImage, Windows `.zip`/MSI).
- **Crates/Files to Touch:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`, packaging metadata.
- **Interfaces/Constraints:** Linux CI runs `xvfb-run` + `LIBGL_ALWAYS_SOFTWARE=1` for `mcp_e2e`; Windows CI verifies `glow` + `wgpu` DX12 compilation.
- **Acceptance Criteria:**
  - CI enforces `cargo fmt --check`, `cargo check`, `cargo clippy` (0 warnings), and `cargo test --workspace` on both platforms.
- **How to Verify:** Trigger workflow on GitHub Actions and verify green checks on Linux and Windows.
