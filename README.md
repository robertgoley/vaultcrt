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
- **Shorthand configuration:** one-line targets, `-L`/`-R`/`-D` forward shorthand, jump chains, sessions from a pasted `ssh` command, presets, bulk create from a host list, logon-action one-liners, SSH environment variables, algorithm presets, a log filename builder and an effective-value viewer. See [`docs/profile-definition.md`](docs/profile-definition.md).
- **Host-key trust on first use:** a prompt for unknown or changed host keys, with Accept & Save, Accept Once and Reject.
- **Port forwarding:** local (`-L`), remote (`-R`) and dynamic SOCKS5 (`-D`), configurable per session.
  - Bind addresses accept IPv4 (`127.0.0.1`) and IPv6 loopback, written bare (`::1`) or bracketed (`[::1]`); brackets are stripped when parsing, and comma-separated lists (for example `127.0.0.1, [::1]`) bind each address. Both forms count as loopback for the non-loopback opt-in check. `ssh_config` export writes IPv6 binds in brackets (`DynamicForward [::1]:1080`), and a bracketed `-R` bind is sent to the server without brackets. The Forwarding Manager shows the live number of client connections served by each running rule (`Active: N`).
- **Credentials:** a pluggable `CredentialStore` trait with an OS keychain backend, and an optional OpenBao backend planned behind the same trait.
- **Mouse copy & paste:** selecting text fills both the PRIMARY selection (cut buffer) and the clipboard, and so does Copy. Middle-click pastes PRIMARY (configurable), Shift+Insert pastes PRIMARY on Linux, and the right-click and Edit menus offer Copy, Paste and Paste Selection. Hold Shift to select or paste while a program is using the mouse.
- **Built-in MCP test harness:** a loopback-only, token-authenticated Model Context Protocol server for UI automation and testing, compiled only with the `mcp-test` feature (excluded from default and release builds).

## Documentation

Format references for profile import and export, kept up to date as the importers change:

- [`docs/profile-definition.md`](docs/profile-definition.md): the `sessions.toml` session schema, inheritance, and the shorthand configuration UI.
- [`docs/securecrt-import-definition.md`](docs/securecrt-import-definition.md): SecureCRT `Config/Sessions` `.ini` trees and XML exports, and how they map to VaultCRT sessions (**File → Import Profiles...**).
- [`docs/ssh_config-import-definition.md`](docs/ssh_config-import-definition.md): OpenSSH `ssh_config`, and how it maps to VaultCRT sessions for import and export (**File → Import Profiles...** / **File → Export Profiles...**).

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

### Wayland end-to-end tests (Linux)

`scripts/wayland-test.sh` runs VaultCRT as a native Wayland client inside a headless `sway` compositor (with `DISPLAY` unset and XWayland disabled) and executes `crates/app/tests/wayland_e2e.rs` over the loopback MCP server, verifying native Wayland startup, local shell I/O, CLIPBOARD/PRIMARY copy via `wl-paste`, paste, middle-click PRIMARY paste, and multi-line paste confirmation:

```sh
scripts/wayland-test.sh
```

Requires `sway`, `wl-clipboard`, `wtype`, and Mesa software rendering (`LIBGL_ALWAYS_SOFTWARE=1`). The script keeps a virtual keyboard connected so the headless seat retains keyboard capability for Wayland clipboard binding.

### Dependency audit (advisories and licenses)

CI runs these checks on pushes to `main`, on pull requests, and daily (`.github/workflows/audit.yml`). To run them locally:

```sh
cargo install cargo-audit cargo-deny --locked
cargo deny check advisories licenses bans sources
cargo audit
```

`cargo deny` uses [`deny.toml`](deny.toml): vulnerabilities and yanked crates fail the check, duplicate crate versions warn, only licenses compatible with distributing an MIT binary are allowed, and dependencies must come from crates.io. `cargo audit` reports RustSec advisories and lists unmaintained crates as warnings. Accepted exceptions are listed with their reasons in `deny.toml` (`[advisories] ignore`) and [`.cargo/audit.toml`](.cargo/audit.toml); keep the two lists in sync.

## Configuration, Stored Files & Filename Patterns

### Config directory

VaultCRT keeps its own files in one platform config directory:

| Platform | Default config directory |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/vaultcrt` if `XDG_CONFIG_HOME` is set and non-empty, otherwise `~/.config/vaultcrt` |
| Windows | `%APPDATA%\VaultCRT` |
| Any | `--config-dir <path>` (also `--config-dir=<path>`) overrides the default, for portable installs or isolated test runs. The `vaultcrt vault` CLI accepts the same flag. |

On Unix the config directory is created (or reset) with `0700` permissions whenever VaultCRT writes `sessions.toml` or `vault.enc`. Writing `known_hosts` creates the directory if it is missing, but with default permissions. If the home directory cannot be determined, the default falls back to the current directory (`./vaultcrt` on Linux, `./VaultCRT` on Windows).

### Files VaultCRT reads and writes

`<config-dir>` below is the directory from the table above. On Windows, `~` means the user profile directory (`%USERPROFILE%`).

| File / pattern | Linux | Windows | `--config-dir` | Unix permissions | Purpose |
| --- | --- | --- | --- | --- | --- |
| `sessions.toml` | `~/.config/vaultcrt/sessions.toml` | `%APPDATA%\VaultCRT\sessions.toml` | `<config-dir>/sessions.toml` | `0600`, atomic | All saved configuration (see below). Created on the first save; if it does not exist, VaultCRT starts with a built-in sample tree that is not written until something is saved. |
| `.sessions.toml.<pid>.<seq>.tmp` | same directory | same directory | same directory | `0600` | Temporary sibling file used while saving `sessions.toml`; fsynced and renamed over `sessions.toml`. Removed if the write fails; may be left behind only if the process is killed mid-save. |
| `vault.enc` | `~/.config/vaultcrt/vault.enc` | `%APPDATA%\VaultCRT\vault.enc` | `<config-dir>/vault.enc` (CLI: `--vault <path>` selects any file) | `0600`, atomic | Local encrypted credential vault (Argon2id + XChaCha20-Poly1305). Used when OpenBao is not configured and the OS keyring is unavailable or the user chose **Local Encrypted Vault**. Created when the vault is first created in the GUI, or by the first `vaultcrt vault set` if the file does not exist yet. See [Offline Vault Access (CLI)](#offline-vault-access-cli). |
| `.vault.enc.<pid>.<seq>.tmp` | same directory | same directory | same directory | `0600` | Temporary sibling file used while saving `vault.enc`. |
| `known_hosts` | `~/.config/vaultcrt/known_hosts` | `%APPDATA%\VaultCRT\known_hosts` | `<config-dir>/known_hosts` | `0600` | VaultCRT's own OpenSSH-format host-key file. Read on every SSH2 connection; written when you choose **Accept & Save** for an unknown or changed host key (entries previously written by VaultCRT for the same host are replaced). |
| `known_hosts.tmp` | same directory | same directory | same directory | `0600` | Temporary file used while rewriting `known_hosts`, then renamed into place. |
| `logs/%S-%Y%M%D-%h%m%s.log` | `~/.config/vaultcrt/logs/` | `%APPDATA%\VaultCRT\logs\` | `<config-dir>/logs/` | `0600` | Default session log location and filename when no log path template is configured. Parent directories are created as needed. A configured template can place logs anywhere (see tokens below). |
| `logs/%Y%M%D-%h%m%s-%S.cast` | `~/.config/vaultcrt/logs/` | `%APPDATA%\VaultCRT\logs\` | `<config-dir>/logs/` | `0600` | Default asciinema v2 (`.cast`) recording location and filename when no `logging.cast_file_template` is configured. Written when a session has **Record .cast on connect** enabled or when you choose **Start .cast Recording** (File or Session menu). Each start creates (or truncates) the file; parent directories are created as needed. A configured template uses the same tokens and sanitizing as session logs and can place recordings anywhere. Recordings always contain the raw terminal stream, including escape sequences. |
| `ui_state.toml` | `~/.config/vaultcrt/ui_state.toml` | `%APPDATA%\VaultCRT\ui_state.toml` | `<config-dir>/ui_state.toml` | `0600`, atomic | Local window and layout state: `window_width`, `window_height`, `window_pos_x`, `window_pos_y`, `window_maximized`, `show_session_manager`, `show_button_bar`, `show_command_window`, and `session_manager_width`. Kept separate from `sessions.toml` so session configuration stays portable. Loaded at startup; saved (debounced by about 0.75 s) when it changes and on exit. A missing or corrupt file falls back to defaults; sizes below 400x300 are raised to 400x300, and invalid sizes or positions are ignored. While maximized, the last non-maximized size and position are kept. Safe to delete while VaultCRT is closed. |
| `.ui_state.toml.<pid>.<seq>.tmp` | same directory | same directory | same directory | `0600` | Temporary sibling file used while saving `ui_state.toml`; fsynced and renamed over `ui_state.toml`. |
| `~/.ssh/known_hosts` | `~/.ssh/known_hosts` | `%USERPROFILE%\.ssh\known_hosts` | not affected | read-only | Your OpenSSH known_hosts file, consulted read-only in addition to VaultCRT's own `known_hosts`. VaultCRT never writes to it. |
| `~/.ssh/config` | `~/.ssh/config` | `%USERPROFILE%\.ssh\config` | not affected | read-only | Read at SSH2 connect time to find `CertificateFile` for the host, and, only when `preferences.resolve_inline_jumps_via_ssh_config` is `true` (default `false`), to resolve inline `ProxyJump` aliases and a destination's `ProxyJump`; relative `Include` paths are resolved under `~/.ssh`. Also the default source suggested by **File → Import Profiles...** for the OpenSSH importer. |
| SSH private keys | path set per session (`IdentityFile`) | same | same | read-only | Only the key file configured on the session (or on a jump hop / imported `IdentityFile`) is read, with a leading `~` expanded. VaultCRT does not scan for default keys such as `~/.ssh/id_ed25519`. |
| SSH user certificates (`<key>-cert.pub`, `CertificateFile`, `certificate_file`) | next to the key, `~/.ssh/config`, or the session's `certificate_file` | same | same | read-only | When authenticating with a key file, VaultCRT looks for a user certificate in this order: the session's explicit `certificate_file`, `CertificateFile` from `~/.ssh/config` for that host, then a sibling `<key>-cert.pub`. The certificate is offered first; if the server rejects it, the plain key is tried. Certificates that are not user certificates or do not belong to the key are ignored. Jump hops use their own key and certificate. `ssh-dss` certificates are only offered when legacy SSH algorithms are enabled. |
| `vaultcrt_ssh_config` | `~/vaultcrt_ssh_config` | `%USERPROFILE%\vaultcrt_ssh_config` | not affected | default umask | Default save path pre-filled in **File → Export Profiles...** (OpenSSH `ssh_config` export). You can change it before saving; an existing file is only replaced after overwrite confirmation. |
| `.<name>.<pid>.tmp` | next to the export file | next to the export file | next to the export file | default umask | Temporary file used while saving an export, then renamed into place. |
| SFTP downloads | OS download directory (`XDG_DOWNLOAD_DIR`, usually `~/Downloads`), else `~` | Windows Downloads known folder | not affected | default umask | Default local download directory in the SFTP panel; editable per panel. Downloaded files keep the remote file name, which is rejected if it is not a safe single file name. Not persisted. |

Import sources are only read, never written: the SecureCRT importer reads a `Config/Sessions` folder tree (session `.ini` files, `Default.ini`, `__FolderData__.ini`) or a SecureCRT `.xml` export, and has no default path. The OpenSSH importer defaults to `~/.ssh/config`.

Not stored: `eframe` is built without its `persistence` feature and `persist_window` is `false`; window geometry and panel visibility are instead saved by VaultCRT itself in `ui_state.toml` (see above). Diagnostic logs go to stderr only.

### What `sessions.toml` contains

- `[default_session]` and the session tree (`roots`): folders and sessions, with `Default → folder → session` inheritance, including per-session port forwards, logon actions (hidden steps store only a `send_secret_ref` key), logging options, credential references (`credential_ref`), `environment.set`, `environment.send`, `ssh_algorithms` and `allow_legacy_ssh_algorithms`. Imports can add a top-level `Imported jump hosts` folder of jump-host sessions.
- `[preferences]`: app-wide preferences such as middle-click tab close, close confirmation, the credential storage backend, `osc52_clipboard_policy`, `vault_auto_lock_minutes`, `confirm_multiline_paste`, `middle_click_paste`, `copy_selection_to_clipboard`, `clipboard_max_mib`, `paste_control_chars`, and `resolve_inline_jumps_via_ssh_config`.
- `[[color_schemes]]`: custom terminal color schemes.
- `[[highlight_sets]]`: named keyword highlight sets.
- `[button_bar]`: Button Bar groups and buttons.
- `[[command_groups]]`: Command Manager folders and saved commands.
- `[keymap]`: keyboard shortcut overrides.

Hidden Logon Action payloads and SOCKS5 (`-D`) authentication passwords are never written to `sessions.toml`; only their secret keys are.

SSH security options (Session Properties → SSH security; inheritable `Default → folder → session`, stored as `allow_legacy_ssh_algorithms` and `reuse_auth_on_jump_hosts`):

- `allow_legacy_ssh_algorithms` (default `false`): SSH connections offer only modern algorithms (AEAD/CTR ciphers, ML-KEM/Curve25519/ECDH/SHA-2 Diffie-Hellman key exchange, Ed25519/ECDSA/RSA-SHA2 host keys, SHA-2 MACs). Set `true` only for legacy switches or appliances that require CBC ciphers, DSA (`ssh-dss`), `ssh-rsa` (SHA-1), SHA-1 key exchange, or HMAC-SHA1. A session-referenced jump host uses its own setting.
- `reuse_auth_on_jump_hosts` (default `false`): each ProxyJump hop authenticates with its own credentials (a saved jump session's own stored password, key, or SSH agent; a raw `user@host` hop's `~/.ssh/config` `IdentityFile` or SSH agent). A hop with no saved or working credentials asks for them in a prompt labeled with the hop order (for example `Jump hop 1/2: user@bastion:22`), then the destination is asked last if its password or key passphrase is not saved. The destination's password is never sent to a jump host unless this option is `true`, which is intended only for same-environment AD/LDAP setups where the bastion and target share a login.

Remote clipboard policy (Options -> Global Options -> General -> Remote clipboard (OSC 52); stored as `preferences.osc52_clipboard_policy`):

- `osc52_clipboard_policy` (`disabled`, `prompt`, or `allow`; default `disabled`): controls what happens when a program in a session sends an OSC 52 request to write the system clipboard. `disabled` ignores the request. `allow` copies it to the system clipboard. `prompt` shows a confirmation dialog with the session name, the byte length, and a short preview, with Allow and Deny buttons. Approved writes go to the clipboard only, never to the PRIMARY selection; OSC 52 writes aimed at PRIMARY are ignored. Remote clipboard reads (OSC 52 queries) are never answered.

Session log contents (Session Properties -> Logging options -> Strip ANSI; inheritable Default -> folder -> session, stored as `logging.strip_ansi_from_logs`):

- `strip_ansi_from_logs` (default `true`): plain-text session logs have ANSI / CSI / OSC / other ESC escape sequences removed, including sequences split across reads. Set `false` to record the raw bytes, escape sequences included. Session log files are created with 0600 permissions on Unix, and an existing log opened for appending is tightened to 0600.

Asciinema recording (Session Properties -> Logging options -> Asciinema recording; inheritable Default -> folder -> session, stored as `logging.record_cast` and `logging.cast_file_template`):

- `record_cast` (default `false`): starts an asciinema v2 `.cast` recording automatically when the session opens.
- `cast_file_template` (default unset, which uses `<config-dir>/logs/%Y%M%D-%h%m%s-%S.cast`): recording path template with the same tokens as the log file template.
- **File -> Start .cast Recording** / **Stop .cast Recording** (also in the **Session** menu) toggles recording for the active tab at any time. While a tab is recording, the status bar shows a red **REC** indicator; hovering it shows the recording path.
- A recording starts with the header line `{"version":2,"width":<cols>,"height":<rows>,"timestamp":<unix seconds>,"title":"<session name>"}`, followed by output events `[<elapsed seconds>,"o",<data>]` and a resize event `[<elapsed seconds>,"r","<cols>x<rows>"]` whenever the terminal size changes. Recordings always keep the raw stream, even when **Strip ANSI** is on for plain-text logs. Replay with `asciinema play <file>.cast`. Recording files are created with `0600` permissions on Unix.

SSH connection options (Session Properties -> SSH security; inheritable `Default → folder → session`):

- `certificate_file` (default unset): optional explicit OpenSSH user certificate path used with the session's key file. Empty inherits; when unset everywhere, `CertificateFile` from `~/.ssh/config` or a sibling `<key>-cert.pub` is used if present.
- `ssh_connect_timeout_secs` (default `15`): seconds allowed for the TCP connect, SSH handshake, and authentication network time of each SSH connection, including each ProxyJump hop. Time spent waiting in host-key, credential, or keyboard-interactive prompts is not counted. `0` disables the timeout.
- `auto_reconnect` (default `false`): when `true`, an SSH session that drops unexpectedly is reconnected automatically with exponential backoff (1 s, 2 s, 4 s, ... capped at 30 s). Automatic reconnect never starts after an authentication failure, a host-key rejection, a cancelled prompt, or an intentional disconnect (**Session -> Disconnect Active**). The reconnect status is shown in the tab, with a **Cancel reconnect** button. Pressing Enter in an ended session still reconnects manually.
- `auto_reconnect_max_attempts` (default `5`): maximum automatic reconnect attempts after a drop.
- `forward_agent` (default `false`): when `true`, VaultCRT requests SSH agent forwarding on the destination session and relays `auth-agent` channels opened by the server to the local SSH agent (`SSH_AUTH_SOCK` on Linux; the OpenSSH named pipe or Pageant on Windows). Incoming agent channels are rejected when disabled. The agent is never forwarded to intermediate jump hosts. Warning: the remote host can use the forwarded agent while the session is open.

Keyboard-interactive login: sessions whose authentication method is **Keyboard-Interactive**, and password logins that the server rejects while offering `keyboard-interactive`, show the server's name, instructions, and prompts in a dialog labeled with the hop order. Prompts whose echo flag is false are masked. A single hidden password prompt may be answered once with the password already entered. If a key is accepted but the server requires further authentication (partial success), keyboard-interactive continues. At most 10 rounds are accepted per hop; Cancel aborts the connection. Responses are zeroized and never logged. Each jump hop is handled in connection order.

**Options -> Host Key Manager...** lists the entries in VaultCRT's own `known_hosts` (marker such as `@cert-authority` or `@revoked`, host patterns, key type, SHA-256 fingerprint). **Remove** deletes an entry after confirmation, rewriting the file atomically with `0600` permissions on Unix. **Add CA** appends an `@cert-authority <host pattern> <key type> <base64 key>` line after validating the host pattern and the CA public key. Entries from `~/.ssh/known_hosts` are shown read-only.

SFTP transfers (SFTP panel):

- The **Upload** field accepts a local file or folder (folders are uploaded recursively), and local files and folders can be dropped onto the SFTP panel to upload them into the current remote directory. Click, Ctrl+click, and Shift+click select several remote entries; **Download** (or the right-click **Download**) downloads every selected file or folder recursively into the **Download to** folder.
- Transfers run as a queue with a progress bar showing bytes transferred, total bytes, and files completed, plus a **Cancel** button that stops the current file and the rest of the queue.
- Each file is written to a hidden temporary sibling named `.NAME.vaultcrt-part-XXXXXXXXXXXX` (12 random hex digits) in the destination folder, locally or on the server, and moved into place only when complete. When that name would be longer than 255 bytes, `NAME` is shortened (on a character boundary) so the temporary name still fits; the `.vaultcrt-part-XXXXXXXXXXXX` suffix is always kept. Cancelling or a failed transfer removes the temporary file, and an existing destination file is left unchanged until the new copy is complete. A temporary file can remain only if VaultCRT or the connection is killed mid-transfer.
- If a destination file already exists, the panel asks **Overwrite**, **Skip**, or **Cancel**, with an **Apply to all** checkbox for the rest of the queue. An approved overwrite never deletes the existing file first. Locally, the finished temporary file replaces the destination with a single rename, which replaces the destination itself (including a symlink, never the file it points to) and keeps the permissions of an existing regular file; if the rename fails, the original stays and the temporary file is removed. On the server, the existing file or symlink is moved aside to a hidden sibling named `.NAME.ternaryshell-old-XXXXXXXXXXXX` (12 random hex digits; `NAME` is shortened the same way when needed), the temporary file is renamed into place, and only then is the backup deleted. If the new file cannot be put in place, the backup is moved back; if it cannot be moved aside at all, the upload fails and the original is left unchanged. If restoring the backup also fails, the original remains under the `.NAME.ternaryshell-old-XXXXXXXXXXXX` name and the error says so.
- Symbolic links are not followed during recursive transfers: they are skipped and reported in the status line. A symbolic link selected directly (not found inside a folder) that points to a regular file is transferred as that file's contents, saved under the link's own name, as single-file transfers did before. A directly selected symbolic link that points to a folder, or whose target cannot be read, is skipped with a note. Folder recursion stops at 32 levels. Every downloaded entry, including entries inside folders, must be a single safe file name (`safe_local_download_path`); names containing path separators, `..`, or a Windows drive prefix are refused. Windows OpenSSH drive roots (`C:`, `D:`, ...) can still be browsed from the virtual root `/`, but a drive root itself is not downloaded as a folder because `C:` is not a safe local folder name.

Multi-line paste confirmation (Options -> Global Options -> General -> Paste; stored as `preferences.confirm_multiline_paste`):

- `confirm_multiline_paste` (default `true`): when pasted text contains more than one line, VaultCRT shows a confirmation with the line count and a preview before sending it, with **Paste** and **Cancel** buttons. A single trailing line break does not count as a second line. The confirmation applies to every terminal paste: keyboard shortcuts, middle-click, and the Edit and right-click menus. Confirmed pastes are sent with the same encoding as any other paste: newlines normalized to CR, bracketed-paste markers when the remote application enabled bracketed paste, and control characters handled by `paste_control_chars`. Set `false` to paste multiple lines immediately. Input sent programmatically (for example by the MCP test server) does not go through the paste path and is not affected.

Mouse and clipboard (Options -> Global Options -> General -> Mouse & Clipboard, also in Options -> Global Settings...; stored under `[preferences]`):

- `middle_click_paste` (`primary`, `clipboard`, or `disabled`; default `primary`): what middle-clicking inside a terminal pastes. `primary` is the X11/Wayland PRIMARY selection. On Windows, which has no PRIMARY, it is VaultCRT's own in-memory selection buffer. While a program in the session is using the mouse, the click goes to that program unless Shift is held. Middle-clicking a tab title is separate and follows `middle_click_close_tab`.
- `copy_selection_to_clipboard` (default `true`): when `true`, finishing a mouse selection copies it to both PRIMARY and the clipboard. Set `false` so that selecting only fills PRIMARY. Copy (Ctrl+Shift+C, Ctrl+Insert, the menus, and Ctrl+C on Windows with a selection) always fills both PRIMARY and the clipboard.
- `clipboard_max_mib` (default `64`, range `1` to `1024`): the largest copy or paste in MiB. A larger copy or paste is refused whole, with a status message, instead of being cut off. Each tab's queued input is held to about the same size.
- `paste_control_chars` (`exact`, `warn`, or `strip`; default `warn`): how control characters other than CR, LF and Tab in pasted text are handled. `warn` shows a confirmation, even for a single line, that lists the control characters and shows them in the preview in caret notation (such as `^[` for ESC), with **Send** and **Cancel** buttons; Send pastes the text unchanged. `exact` sends them unchanged without asking. `strip` removes them. In every mode, when the remote application has enabled bracketed paste, embedded bracketed-paste markers (`ESC [200~` and `ESC [201~`) are removed from the pasted text.
- Shortcuts live in Global Options -> Keyboard: Copy Selection (`copy`, Ctrl+Shift+C), Copy Selection (alternate) (`copy_alternate`, Ctrl+Insert), Paste (`paste`, Ctrl+Shift+V), and Paste Selection (Primary) (`paste_primary`, Shift+Insert). On Windows, `paste_primary` pastes the clipboard. Shift-click extends a selection.
- Clipboard and selection contents are kept in memory only and are never written to disk by VaultCRT.

Terminal bell alerts (Options -> Global Options -> General -> Terminal bell; stored as `preferences.bell_alerts`):

- `bell_alerts` (default `true`): when a program rings the terminal bell (BEL) in the active terminal, the terminal flashes briefly (about 300 ms). A bell in a background tab adds a `●` marker to that tab's title, which clears when the tab becomes active. Set `false` to ignore bells visually. Bell alerts do not play a sound, and VaultCRT does not keep repainting while idle after a flash ends.

Anti-idle for Telnet and Raw TCP (Session Properties -> Anti-idle (Telnet / Raw TCP); inheritable `Default → folder → session`):

- `anti_idle` (default `false`): when `true`, a Telnet or Raw TCP session sends `anti_idle_string` after `anti_idle_interval_secs` seconds without user input, and again after each further idle interval. Any user input (typing, paste, Button Bar, Command Window) restarts the timer. Nothing is sent after the session ends or disconnects. The setting has no effect on SSH or local shell sessions.
- `anti_idle_interval_secs` (default `60`): idle time in seconds before the string is sent. `0` disables sending.
- `anti_idle_string` (default empty): the string to send. Button Bar send-string escapes are decoded (`\r`, `\n`, `\t`, `\e`, `\0`, `\\`, `\xHH`). On Telnet, literal `0xFF` (IAC) bytes are doubled per RFC 854. An empty string sends nothing.
- `anti_idle_string` is stored in plain text in `sessions.toml`. Do not put a password or other secret in it.

Inline jump hosts (Options -> Global Options -> General; stored as `preferences.resolve_inline_jumps_via_ssh_config`):

- `resolve_inline_jumps_via_ssh_config` (default `false`): when `false`, an inline jump host (`[user@]host[:port]` that is not a saved session) connects to the host name exactly as written, and a session without jump hosts does not pick up `ProxyJump` from `~/.ssh/config`. When `true`, inline hops are looked up as aliases in `~/.ssh/config` as before, and the destination's `ProxyJump` there applies. While it is `false`, imports turn unmatched inline hops into sessions in the top-level `Imported jump hosts` folder of `sessions.toml`.

Optional SSH environment and custom algorithm settings (inheritable, omitted when empty):

- `[...environment.set]` (default empty): `NAME = "value"` pairs sent as SSH `env` requests before the remote shell starts. The server only accepts names allowed by its `AcceptEnv`. Values are stored in plain text in `sessions.toml`; names that look like secrets are accepted with a warning.
- `[...environment.send]` (default empty): names or `*`/`?` patterns of local environment variables (`SendEnv`) forwarded to the SSH server with their local values when the connection opens, alongside `environment.set` (`set` wins on conflicts). Nothing is forwarded unless listed; there is no built-in list. Only the names and patterns are stored in `sessions.toml`; forwarded values are never saved or logged. The server must allow each name in `AcceptEnv`. Edited in Session Properties → Environment → **Forward local variables (names or patterns)**.
- `[...ssh_algorithms]` (default empty): custom `ciphers`, `macs`, `kex`, `host_key` and `pubkey` (`PubkeyAcceptedAlgorithms`) lists in OpenSSH syntax (`a,b`, `+a`, `-a`, `^a`). Legacy algorithms are accepted only when `allow_legacy_ssh_algorithms` is on. An invalid list makes the connection fail.

Changing the vault passphrase in the app (Options -> Global Options -> General -> Local Vault Locking -> **Change Vault Passphrase...**):

- The dialog asks for the current master passphrase and the new passphrase twice. It performs the same checks as `vaultcrt vault passwd`: the current passphrase must open `vault.enc`, the new passphrase must not be empty, both new entries must match, and the new passphrase must differ from the current one. Errors are shown in the dialog. On success `vault.enc` is re-encrypted with a fresh Argon2id salt and XChaCha20-Poly1305 nonce through the same atomic `0600` temporary file (`.vault.enc.<pid>.<seq>.tmp`). The Argon2id work runs on a background thread so the window stays responsive, and the entered passphrases are zeroized when the dialog finishes or closes. If the vault is unlocked in the app, it stays unlocked under the new passphrase.

### SSH host key verification

VaultCRT verifies SSH host keys against its own `known_hosts` file in the config directory and against your `~/.ssh/known_hosts` (read-only). Both raw host keys and OpenSSH host certificates are supported.

- **Raw host keys:** an exact match is accepted; an unknown host shows the trust-on-first-use prompt; a different recorded key shows the changed-key warning. `@revoked` keys are refused.
- **Host certificates (`@cert-authority`):** As OpenSSH does, VaultCRT advertises the `*-cert-v01@openssh.com` host key algorithms for a connection only when its own `known_hosts` or `~/.ssh/known_hosts` contains an `@cert-authority` entry whose host patterns match that host and port. Each ProxyJump hop is decided independently for its own host. When no such entry matches, no certificate algorithms are offered, so a server configured with a host certificate presents its plain host key and the raw-key verification above applies (including an already trusted plain key). When a matching entry exists, the server may present its certificate, which is accepted without a prompt only when all of the following hold:
  - it is a host certificate;
  - its signature verifies against the CA key embedded in it, and that CA key matches an `@cert-authority <patterns> <key-type> <base64-key>` line whose host patterns match the host (patterns support `*`, `?`, comma-separated lists, `!` negation, hashed `|1|` entries, and `[host]:port` for non-default ports);
  - the current time is within the certificate's validity period (`valid_after <= now < valid_before`);
  - the certificate's principal list is empty (valid for any host) or contains the host name (case-insensitive);
  - it carries no critical options (none are defined for host certificates);
  - neither the certified host key nor the signing CA is listed in an `@revoked` entry.

  A certificate that fails any check is rejected and the connection is refused with the reason; VaultCRT does not fall back to a trust-on-first-use prompt or to the raw key inside the certificate, and never records certificates in `known_hosts`. `@cert-authority` and `@revoked` lines are read from both `known_hosts` files; VaultCRT itself only writes plain host-key entries (on **Accept & Save**).

### Session log template tokens

Log path templates are set per session, folder, or `Default` (Session Properties) and support SecureCRT-style tokens. A leading `~/` is expanded to the home directory. `%H` and `%S` are sanitized: `/ \ : * ? " < > |` and control characters are replaced with `_`, and an empty result, `.`, `..`, or any all-dots result becomes `session`, so a host or session name can never turn a log path component into a directory traversal.

| Token | Meaning | Format |
| --- | --- | --- |
| `%Y` | Year | 4 digits |
| `%M` | Month | 2 digits |
| `%D` | Day | 2 digits |
| `%h` | Hour (local time) | 2 digits |
| `%m` | Minute | 2 digits |
| `%s` | Second | 2 digits |
| `%H` | Host | sanitized |
| `%S` | Session name (tab title) | sanitized |
| `%%` | Literal `%` | |

Default when no template is set: `<config-dir>/logs/%S-%Y%M%D-%h%m%s.log`. Session Properties has a button for each token and a live preview of the resulting path.

### Secret key patterns

Secrets live in the OS keyring under the service name `vaultcrt` or in `vault.enc`, depending on the Credential Storage setting. The same key names are used in both.

| Key pattern | Meaning |
| --- | --- |
| `<session-uuid>/password`, `<session-uuid>/passphrase`, `<session-uuid>/private_key` | Canonical per-session credential key names. A session's `credential_ref` is looked up as a key (a `local://` prefix is stripped); `openbao://` references are reserved for the planned OpenBao backend. |
| `<owner-uuid>/logon_action/<uuid>` | Hidden (`hide_echo`) Logon Action payload defined on a session or folder. `<owner-uuid>` is that session's or folder's UUID; the last part is a UUID generated when the secret is first stored. |
| `default/logon_action/<uuid>` | Hidden Logon Action payload defined on the root `Default` session. |
| `<owner-uuid>/socks_forward/<uuid>` | RFC 1929 SOCKS5 password for a `-D` forward defined on a session or folder. |
| `default/socks_forward/<uuid>` | RFC 1929 SOCKS5 password for a `-D` forward defined on the root `Default` session. |

The key actually used is recorded in `sessions.toml` (`send_secret_ref` or `socks_password_secret_ref`), so use `vaultcrt vault list` to see the exact keys.

## Offline Vault Access (CLI)

Hidden Logon Action secrets (and other local credentials) are never written in plaintext to `sessions.toml`. Under **Options → Global Options → General → Credential Storage**, you can choose:

- **Auto** *(default)*: uses the OS Keyring (Secret Service on Linux, Credential Manager on Windows) when available, and automatically falls back to the local encrypted vault (`vault.enc`) when no OS keyring daemon is running.
- **Local Encrypted Vault**: explicitly opts out of the OS keyring/keystore and always stores secrets in `vault.enc`.
- **OS Keyring only**: uses the OS Keyring only (falling back to session-only memory if unavailable).

The local vault file is `<config-dir>/vault.enc` (see [Configuration, Stored Files & Filename Patterns](#configuration-stored-files--filename-patterns) for the exact Linux, Windows, and `--config-dir` paths, and `--vault <path>` to point the CLI at another file). Secret key names are listed in [Secret key patterns](#secret-key-patterns).

It is encrypted with **Argon2id** (key derivation) + **XChaCha20-Poly1305** (authenticated encryption) and written atomically with `0600` permissions on Unix.

You can inspect, back up, or recover secrets offline outside the GUI (no X11/Wayland display required) with the `vaultcrt vault` CLI subcommand:

```sh
# List all stored secret keys (prompts interactively for the master passphrase on a TTY)
vaultcrt vault list

# Read one secret value to stdout
vaultcrt vault get <key>

# Store or update a secret (reads value from stdin when piped, or prompts without echo on a TTY)
printf '%s\n' 'my-secret-value' | vaultcrt vault set <key>

# Delete a secret key
vaultcrt vault delete <key>

# Change the master passphrase (verifies the current one, then asks for the new one twice)
vaultcrt vault passwd

# Target a specific vault file (e.g., a backup copy)
vaultcrt vault list --vault /path/to/backup/vault.enc

# Non-interactive / script usage via environment variable (passphrases are never accepted as CLI flags)
VAULTCRT_VAULT_PASSPHRASE='...' vaultcrt vault get <key>

# Non-interactive passphrase change (current passphrase + new passphrase)
VAULTCRT_VAULT_PASSPHRASE='...' VAULTCRT_NEW_VAULT_PASSPHRASE='...' vaultcrt vault passwd
```

`vaultcrt vault passwd` decrypts `vault.enc` with the current master passphrase, then re-encrypts every entry under the new passphrase with a fresh random Argon2id salt and a fresh random XChaCha20-Poly1305 nonce. The file is replaced atomically (`0600` on Unix), and passphrase buffers are zeroized. On a TTY the new passphrase is requested twice for confirmation; without a TTY, set `VAULTCRT_NEW_VAULT_PASSPHRASE`. If the current passphrase is wrong, the vault is left unchanged.

Locking the local vault in the GUI:

- **Options → Lock Vault** (shown while the local encrypted vault is unlocked), or **Lock Vault** under **Options → Global Options → General → Local Vault Locking**, locks it immediately. The in-memory master passphrase and decrypted entries are wiped, and the next use of a saved secret asks for the master passphrase again.
- `preferences.vault_auto_lock_minutes` (Global Options → General → Local Vault Locking; default `0` = off) locks an unlocked local vault automatically after that many minutes without keyboard or mouse activity in VaultCRT. The setting has no effect when the OS keyring backend is in use.

## MCP UI testing

The MCP automation server is only compiled into builds with the `mcp-test` Cargo feature (`cargo build -p vaultcrt-app --features mcp-test`). Default and release builds do not include it; passing `--mcp-listen` to such a build does not start a server.

Start the app with the loopback MCP server on an ephemeral port:

```sh
vaultcrt --mock --mcp-listen 127.0.0.1:0 --config-dir /tmp/vaultcrt-test
```

Once the server is listening, VaultCRT prints `VAULTCRT_MCP_READY=127.0.0.1:<port>` and `VAULTCRT_MCP_TOKEN=<64 hex chars>` to stdout and stderr. The token is 32 random bytes generated on every launch. Test harnesses connect to that address and speak newline-delimited JSON-RPC 2.0, and every request must carry the token as a top-level `"auth"` field (or `"authorization": "Bearer <token>"`, or the same keys inside `params`). A request without a valid token gets a `-32001` error and the connection is closed. Request lines longer than 1 MiB are rejected with a `-32600` error and the connection is closed. They can use `term_list_tabs`, `term_get_grid`, `term_get_scrollback`, `term_inject_bytes` and `term_send_input`, plus the `ui_*` inspection tools (`ui_widget_tree`, `ui_click`, `ui_type_text`, `ui_screenshot`, ...). On headless Linux, run under `xvfb-run -a` with `LIBGL_ALWAYS_SOFTWARE=1`. `crates/app/tests/mcp_e2e.rs` does exactly this.

## License

MIT, Copyright (c) 2026 Robert Goley. See [LICENSE](LICENSE). Third-party code and its licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
