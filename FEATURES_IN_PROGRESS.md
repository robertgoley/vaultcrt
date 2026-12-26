# VaultCRT — Features in Progress & Agent Handoff Backlog

This document tracks locked-in design parameters, completed milestones, active work, and self-contained feature specs so any coding agent can pick up a backlog item cold.

---

## Design Parameters

Every contributor and coding agent must adhere to these locked-in constraints:

- **Target Platforms:** Linux and Windows (cross-platform). Do not introduce Linux-only or Windows-only hard dependencies; isolate platform-specific code behind `#[cfg(unix)]` / `#[cfg(windows)]`.
- **Linux Binary Compatibility:** The Linux `x86_64` release executable must run on Ubuntu 22.04-26.04, RHEL 9.x, and similar distros. The Linux release job in `.github/workflows/release.yml` builds inside an AlmaLinux 9 container (EL9 / glibc 2.34 baseline) and fails if the binary requires any `GLIBC_*` symbol version newer than 2.34; it also prints `ldd` / `DT_NEEDED` so linked sonames stay limited to libraries common to RHEL 9 and Ubuntu 22.04-26.04.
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
- [x] **Automated Real-SSH, SFTP & SOCKS5 Integration Tests** (`crates/net/tests/ssh_e2e.rs`): In-process `russh::server` + `russh_sftp::server` test suite verifying SSH2 auth/TOFU/shell I/O, SFTP list/upload/download/mkdir/rename/delete, and live `-L`, `-R`, and `-D` SOCKS5 TCP tunneling with zero external `sshd` dependency.
- [x] **Scrollback Find Bar & Terminal Scrollbar**: `vaultcrt_term::search` (`crates/term/src/search.rs`) searches every grid line from the top of scrollback to the bottom visible row and returns `(grid_line, start_col, end_col)` spans (wide-char aware). Plain search is case-insensitive by default, with `Aa` case-sensitive and `.*` regex toggles; invalid regexes return an inline `Invalid regex: ...` error. `Ctrl+Shift+F` / `Edit -> Find...` opens the incremental Find bar (`crates/app/src/find_bar.rs`) with query, toggles, match count (`3 / 17`, `0 matches`), Prev (`Shift+Enter`), Next (`Enter`), and Close (`Escape` / `x`). Matches are highlighted in the pane (orange active match, softer gold for others) and the viewport scrolls to the active match. A vertical scrollbar on the right edge of `TermView` reflects `display_offset` / `history_size`, supports thumb drag, track click paging, and hides when there is no scrollback; drags on it never start a text selection. Unit tests cover plain, case-insensitive, case-sensitive, literal metacharacters, regex, invalid regex, and scrollback-offset matching.
- [x] **Windows & Linux CI and Release Packaging**: `.github/workflows/ci.yml` runs on pushes to `main` and pull requests with Rust `1.100.1` (`dtolnay/rust-toolchain@1.100.1`). The Linux job (`ubuntu-latest`) installs Xvfb/Mesa/X11/Wayland/XCB dev packages and runs `cargo fmt --all -- --check`, `cargo check`, `cargo clippy -- -D warnings`, and `xvfb-run -a cargo test --workspace` with `LIBGL_ALWAYS_SOFTWARE=1` (so the live `mcp_e2e` GUI test runs headless). The Windows job (`windows-latest`) runs check, clippy `-D warnings`, and `cargo test --workspace`; `mcp_e2e` launches the GUI directly on the Windows desktop instead of Xvfb. `.github/workflows/release.yml` runs on `v*` tags and `workflow_dispatch`, building `vaultcrt-<version>-x86_64-unknown-linux-gnu.tar.gz` and `vaultcrt-<version>-x86_64-pc-windows-msvc.zip` with SHA256 checksums and publishing them to the GitHub Release. Windows portability fixes: SSH agent named-pipe/Pageant clients unified via `AgentClient::dynamic()`, and unused `tracing` dependencies removed from `vaultcrt-net` and `vaultcrt-mcp` (flagged by Cargo's unused-dependency lint).

- [x] **SFTP Browser Fixes** (`15098cf`): Auto-attaches SFTP when opening `View -> SFTP Panel` or when an SSH2 tab connects, adds built-in SSH tab selector & Connect/Reconnect bar, fixes horizontal control clipping, adds `Home` button, `..` parent row, right-click entry menu, preserves action status across auto-refresh, keeps session attached on initial listing error, and calls `AsyncWriteExt::shutdown`/`flush` on transfers.
- [x] **Terminal Font Family & Size** (`4738de3`): Adds lazy pure-Rust Linux/Windows monospace font discovery (`crates/app/src/fonts.rs`, zero C/system library dependencies), live `FontDefinitions` registration per tab, `Options -> Terminal Font...` & `View -> Font Size` live modal/shortcuts, and per-session font controls in Session Properties with `Default` -> folder -> session inheritance and clamping (8–32 pt).
- [x] **Session Manager Context Menus** (`0096c65`): Adds visible `Sessions` root node and empty-space Root context menu (New Session, New Folder, Quick Connect, Expand All, Collapse All), Folder context menu (New Session in folder, New Subfolder, Connect All in Folder, Rename Folder, Delete Folder with counts), and Session context menu (Connect, Edit Properties, Duplicate, Rename, Move to Folder submenu, Open SFTP, Delete).
- [x] **Session-Referenced JumpHosts & Browser**: Adds structured `JumpHostEntry` (`Session { session_id }` / `Spec { spec }`) with recursive chain resolution, cycle detection, missing-session errors, legacy `proxy_jump` compatibility, live SSH connection wiring, and an inline `Browse Sessions...` JumpHost picker + reorderable hop list & chain preview in the Connection Editor.
- [x] **Confirm Before Closing VaultCRT**: Closing the whole application now asks for confirmation. The window close button / OS close request, `File -> Quit`, and egui's built-in `Ctrl+Q` (`Cmd+Q` on macOS) quit shortcut all arrive as a root-viewport close request; `App::logic` (which also runs while the window is minimized or hidden) detects `ctx.input(|i| i.viewport().close_requested())` and answers with `ViewportCommand::CancelClose` while opening a modal **Close VaultCRT?** prompt (`crates/app/src/close_confirm.rs`). The prompt reports how many sessions are still connected (e.g. "1 session is still connected and will be disconnected."), offers **Close** / **Cancel** and a **Don't ask again** checkbox. `Enter` confirms, `Escape` or a backdrop click cancels. Confirming sends `ViewportCommand::Close`, and the resulting close request is then allowed through; ticking **Don't ask again** saves `preferences.confirm_app_close = false`. The preference lives in `sessions.toml` under `[preferences]` (serde default `true`, so legacy configs keep the confirmation) and can be re-enabled with the **Confirm before closing VaultCRT** checkbox under `Options -> Global Settings...` -> *Closing*. Signals such as the `SIGTERM` used by `mcp_e2e` bypass the window close path, so automated shutdowns never wait on the modal. Unit tests cover the confirm-state transitions, Enter/Escape handling in the modal, and preference defaults/legacy loading/TOML and atomic-save round trips.
- [x] **SFTP Panel Width Creep Fix**: The right-docked SFTP panel (`crates/app/src/sftp_panel.rs`) no longer grows on every repaint. Root cause: the Download row sized its text field as `available_width - 80`, which was ~3 px less than the Download button plus spacing needed, so the row overflowed the panel; a resizable `egui::Panel` stores the size its contents ended up with, so each repaint (e.g. while scrolling) widened the panel by ~3 px until it filled the window. The panel contents are now drawn in a child `Ui` pinned and clipped to the space the panel allotted, so content can never change the panel width; only dragging the edge does. The SSH tab, path, Upload, and Download rows lay out their trailing button right-to-left so they fit exactly at any width, and the listing uses `ScrollArea::both` so long names scroll horizontally instead of widening the panel. Headless multi-frame regression tests render the connected panel with wheel events and check that the width stays put, and that an edge drag still resizes it.
- [x] **Terminal Default Foreground & Background HTML Colors (#10)**: Adds `foreground_color` / `background_color` (HTML color strings) to `SessionConfig` and `SessionOverride`, persisted in `sessions.toml` with `Default` -> folder -> session inheritance (`Some("")` clears back to inherited) and serde defaults so legacy configs load unchanged. `vaultcrt_core::color` parses `#RRGGBB`, `RRGGBB`, `#RGB`, `RGB` (case-insensitive, trimmed) and common CSS/HTML names (`black`, `navy`, `grey`/`gray`, `orange`, ...), returning a clear error for invalid input. The renderer (`crates/app/src/terminal_widget.rs`) uses the configured colors only for the default foreground (`NamedColor::Foreground`, `BrightForeground`, dimmed `DimForeground`) and the canvas default background; explicit ANSI 16-color (e.g. `ls --color` green/blue), 256-color, and 24-bit truecolor output still override them, `Flags::INVERSE` swaps the resolved custom colors, and OSC 10/11 overrides from the remote take precedence. OSC 10/11 color queries report the configured defaults. Session Properties gains **Foreground color** / **Background color** rows with an HTML text field (placeholder shows the inherited value), a synced color swatch/picker, inline validation, and **Inherit**. `Options -> Terminal Font & Colors...` (also under `View -> Font Size`) gains the same color inputs, pickers, a live preview that also shows ANSI `ls` colors, and **Apply to Active Tab** / **Save as Default**. Unit tests cover parsing, persistence/inheritance/legacy loading, form validation, and renderer resolution including ANSI overrides and inverse.
- [x] **Keyword Highlighting UI Editor (#3)**: Named keyword highlight sets (`HighlightSet` / `HighlightRule`: pattern, regex toggle, case-sensitive toggle, bold, foreground/background HTML colors parsed with `vaultcrt_core::color`, enabled toggle) persist in `sessions.toml` under `[[highlight_sets]]`, and a `highlight_set` assignment on `SessionConfig` / `SessionOverride` resolves `Default` -> folder -> session (`Some("")` disables an inherited set; legacy configs load unchanged). `vaultcrt_term::keywords::CompiledHighlights` compiles enabled rules once per config change (plain patterns are regex-escaped; invalid regexes are skipped, never panicking) and styles only plain cells, so ANSI / 256-color / truecolor output such as `ls --color` keeps its own colors; earlier rules win on overlap, and wide/multibyte cells map back to columns. `Options -> Keyword Highlighting...` (`crates/app/src/highlight_editor.rs`) creates/duplicates/renames/deletes sets (renames and deletes update assignments), adds/edits/reorders/duplicates/deletes/toggles rules with color fields, swatches, preview chips, and inline invalid-regex errors, assigns the Default session set, previews live in open terminals, and saves atomically (Cancel reverts). Session Properties gains a **Keyword highlights** selector (Inherit / none / named set). Unit tests cover compilation, literal/case/regex matching, invalid regex, disabled rules, priority, wide chars, zero-width regexes, persistence, legacy loading, inheritance, and rename/delete reference updates.

---

## In Progress

_None currently active — pick any item from the backlog below._

---

## Ready for Agent Pickup (Backlog)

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

### 7. Extensible Profile Import (`File -> Import Profiles...`)
- **Goal:** Provide a unified, extensible profile import framework behind a `ProfileImporter` trait so multiple external terminal/SSH profile formats plug in cleanly with a shared preview/dry-run report, target subfolder picker, and non-destructive merge into `SessionTree`.
- **Import Types (Phase 1):**
  - **Type 1 — SecureCRT Profiles:** Import SecureCRT's `Config/Sessions/` `.ini` folder tree + `Global.ini` (and optional single-file `.xml` export). Parses `S:` / `D:` / `Z:` typed INI lines (handling UTF-8 BOM, CRLF, and ignoring `__FolderData__.ini`), preserves nested folders and `Default.ini` inheritance, maps SSH2/Telnet/Raw, hostname, port, username, identity key paths, `Firewall Name` / `Session:` dependent-session JumpHosts into VaultCRT's `JumpHostEntry::Session` references, `-L`/`-R`/`-D` port forwards, terminal emulation, font/scrollback, and log templates. Skips proprietary encrypted `Password V2` blobs with explicit warnings in the import report.
  - **Type 2 — OpenSSH `ssh_config` (`~/.ssh/config` + `Include`):** Import concrete `Host` aliases as native saved VaultCRT SSH2 sessions, preserving `HostName`, `Port`, `User`, `IdentityFile`, `LocalForward`, `RemoteForward`, and `DynamicForward`, and converting `ProxyJump` references to other imported aliases into native `JumpHostEntry::Session` references (leaving external specs as `JumpHostEntry::Spec`).
  - **Future Extensibility:** Trait-based registry designed so PuTTY, MobaXterm, Tabby, etc. can be added as new `ProfileImporter` implementations without changing the import modal.
- **Crates/Files to Touch:** `crates/core/src/import/` (`mod.rs` with `ProfileImporter` trait & `ImportReport`, `securecrt.rs`, `ssh_config.rs`), `crates/net/src/ssh_config.rs` (reuse/share parser as needed), `crates/app/src/import_dialog.rs`, `crates/app/src/app.rs` (`File -> Import Profiles...`).
- **Interfaces/Constraints:** Strictly read-only on source files; never decrypt proprietary password blobs or silently overwrite existing sessions; pure Rust (no extra C/system library dependencies).
- **Acceptance Criteria:**
  - `File -> Import Profiles...` opens a modal where the user selects an import type (SecureCRT or OpenSSH `ssh_config`), picks a source path and optional target subfolder, reviews a dry-run preview (imported count, resolved session JumpHosts, skipped items, warnings), and confirms non-destructive merge.
  - Both SecureCRT `.ini` trees and OpenSSH `ssh_config` files (including `ProxyJump` alias chaining) round-trip cleanly into `sessions.toml`.
- **How to Verify:** Fixture-based unit tests for both SecureCRT (`.ini` + `Global.ini` + `Password V2` warning + `Session:` JumpHost) and OpenSSH `ssh_config` (`Include`, `ProxyJump` -> `JumpHostEntry::Session`, `-L`/`-R`/`-D` forwards); `cargo check`/`clippy`/`test --workspace`.

### 8. Extensible Profile Export (`File -> Export Profiles...`)
- **Goal:** Provide a unified, extensible profile export framework behind a `ProfileExporter` trait allowing users to export all sessions, a specific folder, or selected sessions with a dry-run preview and conflict-safe file output.
- **Export Types (Phase 1):**
  - **Type 1 — OpenSSH `ssh_config` format:** Export SSH2 sessions as clean, idiomatic OpenSSH `Host` blocks (`HostName`, `Port`, `User`, `IdentityFile`, `LocalForward`, `RemoteForward`, `DynamicForward`, and `ProxyJump` mapping VaultCRT's `JumpHostEntry::Session` references to their exported `Host` aliases while preserving `JumpHostEntry::Spec` entries). Non-SSH sessions (Telnet/Raw/Local) are cleanly skipped and listed in the export summary.
  - **Future Extensibility:** Trait-based registry allowing future exporters (e.g., VaultCRT portable bundle, JSON/CSV inventory) without changing the export modal.
- **Crates/Files to Touch:** `crates/core/src/export/` (`mod.rs` with `ProfileExporter` trait & `ExportReport`, `ssh_config.rs`), `crates/app/src/export_dialog.rs`, `crates/app/src/app.rs` (`File -> Export Profiles...`, plus optional Session Manager folder/session right-click `Export...`).
- **Interfaces/Constraints:** Never export secrets/passwords into `ssh_config`; sanitize duplicate/unsafe `Host` alias names deterministically; write output atomically (or preview/copy to clipboard) without clobbering existing files unless confirmed.
- **Acceptance Criteria:**
  - `File -> Export Profiles...` lets the user pick scope (All / Folder / Selected), format (OpenSSH `ssh_config`), inspect the generated preview and warnings, and write atomically to a destination file.
  - Exported `ssh_config` parses back cleanly through VaultCRT's `ssh_config` parser and preserves multi-hop `ProxyJump` chains and port forwards.
- **How to Verify:** Unit tests exporting nested folders with session-referenced JumpHosts + `-L`/`-R`/`-D` forwards and re-parsing the output with `vaultcrt_net::ssh_config`; `cargo check`/`clippy`/`test --workspace`.

### 9. OpenBao `CredentialStore` Backend (Tiers 1–3)
- **Goal:** Implement the optional OpenBao credential backend behind `vaultcrt_core::traits::CredentialStore` for `openbao://mount/path#field` references.
- **Crates/Files to Touch:** `crates/core/src/traits.rs` (already defines `OpenBaoRef` & `CredentialStore`), new `crates/net/src/openbao.rs` (or `crates/core/src/openbao.rs` behind an optional feature), `crates/app/src/app.rs` (settings & token auth).
- **Interfaces/Constraints:** Tier 1: KV v2 static secret read with Token/AppRole auth; Tier 2: OIDC/LDAP interactive login & token renewal; Tier 3: SSH secrets engine (signed client certificates / OTP). Never log tokens or fetched secrets; zeroize in memory.
- **Acceptance Criteria:**
  - `openbao://` refs resolve passwords and SSH keys transparently during session connect.
  - Clean error reporting when OpenBao is unreachable or token is expired.
- **How to Verify:** Unit & wiremock/local-HTTP integration tests for KV v2 parsing and auth; `cargo check`/`clippy`/`test --workspace`.

