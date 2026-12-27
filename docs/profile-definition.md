# VaultCRT Profile Definition

**Purpose.** This is the living reference for VaultCRT's native session/profile model: what `sessions.toml` stores today, how `Default` and folder inheritance resolve it, and how the SecureCRT and OpenSSH `ssh_config` importers and the `ssh_config` exporter map onto it. It then lists the imported concepts that have no native field yet, recommends schema additions, and describes the shorthand configuration UI elements.

**Status.** Descriptive for the current schema on `main` (released as `v0.1.0-alpha.16`). The [Shorthand configuration UI](#6-shorthand-configuration-ui-implemented) is implemented. The [recommended schema additions](#5-gaps-and-recommended-schema-additions) are proposals except `environment` and `ssh_algorithms`, which are implemented.

**See also.** [securecrt-import-definition.md](securecrt-import-definition.md) and [ssh_config-import-definition.md](ssh_config-import-definition.md), the format specs for the two importers (backlog #7). [conditional-rules-design.md](conditional-rules-design.md) is a proposal (not implemented) for runtime conditional rules and native checks, planned with the alpha.17 `ssh_config` work.

**Maintenance.** When a session field is added, renamed or given new inheritance behavior, or when an importer or exporter starts or stops mapping a key, update the field tables, the mapping columns and the gap list, and add a line to the revision history in the same commit.

## Revision history

| Date | Revision | Summary |
|---|---|---|
| 2026-12-27 | 0.1 | Initial version. Documents the `sessions.toml` schema at `e8906db`, import/export mappings, the gap list, recommended schema additions, and shorthand UI candidates pending Robert's choice. |
| 2026-12-27 | 0.1.1 | Corrected the SecureCRT protocol and ssh_config jump-host mapping notes against the code, and pointed to §19 of the companion import definitions now on `main`. |
| 2026-12-27 | 0.1.2 | Added the mouse and clipboard preferences (`middle_click_paste`, `copy_selection_to_clipboard`, `clipboard_max_mib`). |
| 2026-12-27 | 0.1.3 | Added the `paste_control_chars` preference. |
| 2026-12-27 | 0.1.4 | `copy_selection_to_clipboard` now defaults to `true`. |
| 2026-12-27 | 0.2 | Implemented all 11 shorthand UI elements and recorded their locations. Added the `environment` and `ssh_algorithms` fields. |
| 2026-12-27 | 0.3 | Alpha.15 importer fixes: updated the mapping columns and gap list for keepalive, certificate, agent forwarding, connect timeout, color scheme, auth method, jump hosts and forwards. |
| 2026-12-27 | 0.4 | Alpha.15: importers and exporter map `environment` and `ssh_algorithms`; unmatched inline jump hops become sessions in `Imported jump hosts`; secret-looking environment names warn instead of being refused; added `preferences.resolve_inline_jumps_via_ssh_config`. |
| 2026-12-27 | 0.5 | Alpha.15 released (`v0.1.0-alpha.15`). Recorded that imported legacy algorithm lists turn on `allow_legacy_ssh_algorithms`, corrected the jump-host mapping for unmatched inline hops, noted `-o SendEnv=` in the pasted ssh command, and fixed the `environment.send` example. |
| 2026-12-27 | 0.6 | Linked the proposed [conditional rules design](conditional-rules-design.md) (not implemented). |
| 2026-12-27 | 0.7 | Alpha.16 released (`v0.1.0-alpha.16`). Added `ssh_algorithms.pubkey` (`PubkeyAcceptedAlgorithms`). |

## Contents

1. [Storage and file layout](#1-storage-and-file-layout)
2. [Inheritance model](#2-inheritance-model)
3. [Current session fields](#3-current-session-fields)
4. [Other top-level tables](#4-other-top-level-tables)
5. [Gaps and recommended schema additions](#5-gaps-and-recommended-schema-additions)
6. [Shorthand configuration UI (implemented)](#6-shorthand-configuration-ui-implemented)
7. [Compatibility and secret rules](#7-compatibility-and-secret-rules)
8. [Open questions](#8-open-questions)

---

## 1. Storage and file layout

All saved sessions live in `sessions.toml` in the VaultCRT config directory (overridable with `--config-dir`). The model is in `crates/core/src/config.rs`; the root type is `SessionTree`. The file is written atomically (sibling temp file, fsync, rename) with `0600` permissions on Unix. Window geometry and panel layout are kept separately in `ui_state.toml`.

There is **no schema version field** today. Every struct uses `#[serde(default)]`, so missing keys take built-in defaults, and unknown keys are ignored when reading (and therefore dropped the next time an older build saves the file).

Top-level layout:

```toml
[default_session]          # SessionConfig: concrete values, the root of inheritance
# ... all session fields ...

[[roots]]                  # SessionNode, kind = "session" or "folder", in display order
kind = "session"
id = "6f1c…"               # stable UUID
name = "Local Shell"
[roots.overrides]          # SessionOverride: only the fields this node sets
protocol = "local-shell"

[[roots]]
kind = "folder"
id = "0b7e…"
name = "Lab"
[roots.defaults]           # SessionOverride applied to everything inside the folder
username = "admin"

[[roots.children]]         # nested nodes; folders may nest to any depth
kind = "session"
id = "9a2d…"
name = "lab-router-01 (SSH)"
[roots.children.overrides]
protocol = "ssh2"
host = "10.0.0.1"

[button_bar]               # Button Bar groups
[preferences]              # application-wide UI preferences
[[highlight_sets]]         # named keyword highlight sets
[[command_groups]]         # Command Manager
[[color_schemes]]          # custom color schemes
[keymap]                   # keyboard shortcut overrides
```

Node identity: every folder and session has a UUID `id` and a display `name`. Jump-host references point at `id`, so renaming or moving a session keeps its references valid. Session names are not required to be unique.

## 2. Inheritance model

Resolution order for a session (`SessionTree::resolve_session`):

1. Start from `default_session` (a full `SessionConfig`).
2. Apply the `defaults` of each ancestor folder, outermost folder first.
3. Apply the session's own `overrides`.

Each override field is `Option<T>`. `None` (the key is absent) means **inherit**; `Some(value)` means **replace**. Rules that differ from plain replacement:

| Field | Override behavior |
|---|---|
| `protocol` | Setting the protocol also resets `port` to that protocol's default port (SSH2 22, Telnet 23, Raw 23, others 0) unless the same override also sets `port`. |
| `font_family`, `certificate_file`, `highlight_set` | `Some("")` (or whitespace) **clears** the value back to unset / no highlight set, instead of inheriting. |
| `foreground_color`, `background_color` | `Some("")` clears back to the color scheme's color. Invalid colors are normalized away. |
| `font_size` | Clamped to 8.0–32.0. |
| `logging` | Field-wise merge: each `Some` sub-field of `SessionLogOverride` replaces that one logging setting. |
| `log_file` | Legacy. If set and `logging.file_template` is still unset, it also becomes the log file template. |
| `forwards`, `jump_hosts`, `logon_actions` | Whole-list replacement. `Some([])` clears an inherited list. |
| `identity_file`, `credential_ref`, `proxy_jump`, `host`, `username` | Plain replacement when present. An empty string is stored as-is by the model; the Session Edit dialog writes `None` (inherit) when the field is left blank, so there is no UI way to override an inherited value with "empty". |

Imported sessions are stored as overrides under the chosen target folder, so they inherit that folder's defaults and `default_session` for anything the source did not set. The SecureCRT importer fills defaults from `Default.ini` per key when a session leaves a key unset; it does not rewrite `default_session`.

## 3. Current session fields

Types: `SessionConfig` holds concrete values; `SessionOverride` holds the same fields as options. "Default" is the built-in value in `SessionConfig::default()`. Enum values are written in kebab-case (`local-shell`, `public-key`, `xterm256-color`).

Mapping columns describe **what the current code does** as of alpha.15: "SecureCRT import" = `crates/core/src/import/securecrt.rs`, "ssh_config import" = `crates/core/src/import/ssh_config.rs`, "ssh_config export" = `crates/core/src/export/ssh_config.rs`. "—" means not mapped.

### 3.1 Connection

| Field | Type | Default | Inheritance | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|---|
| `protocol` | `ssh2`, `telnet`, `raw`, `local-shell`, `mock`, `serial` (stub) | `ssh2` | Replace; also resets port to protocol default unless port is set too | `Protocol Name`: SSH2; SSH1 → SSH2 with warning; `Telnet`/`telnets` → Telnet; Raw; Local Shell/Local; anything else (including `Telnet/SSL`, Serial, RDP) → SSH2 with warning | Always `ssh2` | Only SSH2 sessions are exported; others are skipped and listed |
| `host` | string | `""` | Replace | `Hostname` | `HostName` (`%h` → alias), else the alias | `HostName` (omitted when equal to the alias) |
| `port` | u16 | 22 | Replace | `[SSH2] Port`, `[TELNET] Port`, `[RAW] Port`; else protocol default for non-SSH2 | `Port`, else 22 | `Port` when not 22 |
| `username` | string | `""` | Replace | `Username` | `User` | `User` when non-empty |

### 3.2 Authentication

| Field | Type | Default | Inheritance | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|---|
| `auth_method` | `auto`, `password`, `public-key`, `agent`, `keyboard-interactive`, `kerberos-gssapi` (stub), `pkcs11` (stub) | `auto` | Replace | `public-key` when `Use Identity File` ≠ 0 and an identity file is set; otherwise inherit | From `PreferredAuthentications` or `PasswordAuthentication no`; otherwise inherit. `auto` with an `identity_file` tries the key first, then falls back | — |
| `identity_file` | optional string (path) | unset | Replace | `Identity Filename V2`, else `Identity Filename` | First `IdentityFile` only (`none` → unset) | `IdentityFile` |
| `certificate_file` | optional string (path to `*-cert.pub`) | unset | Replace; `""` clears | — | First `CertificateFile` (connect-time `~/.ssh/config` lookup applies when unset) | — |
| `credential_ref` | optional string: key in the credential store, `local://<key>`, or `openbao://…` (stub) | unset | Replace | — (saved `Password` / `Password V2` blobs are never imported; warning) | — | Never written |
| `allow_legacy_ssh_algorithms` | bool | `false` | Replace | Set to `true` when an imported algorithm list names a legacy algorithm | Set to `true` when an imported algorithm list names a legacy algorithm | Not written; re-importing an exported list that names legacy algorithms turns it on again |
| `forward_agent` | bool | `false` | Replace | — (`Enable Agent Forwarding` not read) | `ForwardAgent yes`/`no` | — |

Passwords and key passphrases are never stored in `sessions.toml`. `credential_ref` only names an entry in the OS keyring or the encrypted `vault.enc`.

### 3.3 Jump hosts

| Field | Type | Default | Inheritance | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|---|
| `jump_hosts` | list of `{ kind = "session", session_id = "…" }` or `{ kind = "spec", spec = "[user@]host[:port]" }`, outermost hop first | `[]` | Whole-list replace | `Firewall Name` = `Session:<path>` with `Use Firewall` ≠ 0 → `session` reference resolved after insertion; named firewalls → warning | `ProxyJump` hops: an imported alias whose user and port are unset or equal → `session`; otherwise, unless `preferences.resolve_inline_jumps_via_ssh_config` is on, a `session` link to a jump-host session in the top-level `Imported jump hosts` folder (host as written, plus port and user if given; one session per unique user, host and port, reused on re-import). With that preference on, the hop stays an inline `spec` | `ProxyJump`, session references written as their exported alias |
| `proxy_jump` | optional string, legacy comma-separated specs | unset | Replace | — | — | Used only when `jump_hosts` is empty (legacy fallback) |
| `reuse_auth_on_jump_hosts` | bool | `false` | Replace | — | — | — |

`SessionTree::effective_jump_entries` uses `jump_hosts` when non-empty, otherwise splits legacy `proxy_jump` on commas into `spec` entries (`none` ignored). `resolve_jump_chain` expands `session` references recursively (a jump session's own jumps come first), and rejects cycles, missing sessions, non-SSH2 jump sessions and jump sessions without a host. Each hop authenticates with its own credentials unless `reuse_auth_on_jump_hosts` is set.

### 3.4 Port forwarding

`forwards` is a list of `PortForward` tables. Whole-list replacement; default `[]`.

| Field | Type | Default | Notes |
|---|---|---|---|
| `kind` | `local`, `remote`, `dynamic` | `dynamic` | `-L`, `-R`, `-D` |
| `bind_host` | string, may be a comma-separated list of addresses | `127.0.0.1` | Local bind for `-L`/`-D`, remote bind for `-R`; brackets around IPv6 are stripped |
| `bind_port` | u16 | 1080 | |
| `target_host` | string | `""` | Unused for `dynamic` |
| `target_port` | u16 | 0 | Unused for `dynamic` |
| `enabled` | bool | `true` | |
| `allow_non_loopback` | bool | `false` | Required before a `-L`/`-D` listener may bind a non-loopback address |
| `socks_username` | optional string | unset | RFC 1929 username for a `-D` listener |
| `socks_password_secret_ref` | optional string | unset | Credential-store key for the SOCKS5 password; the password itself is never written |

Import/export mapping (the SecureCRT forward parser has suspected layout bugs; see §19.5 of the SecureCRT definition):

| Source | Behavior |
|---|---|
| SecureCRT `Port Forward Table V2`/`V3`, `Reverse Forward Table V2`/`V3` | Parsed per the documented layouts; `socks,` targets become `dynamic`, reverse tables become `remote`. Malformed entries are skipped with a warning. |
| ssh_config `LocalForward`, `RemoteForward`, `DynamicForward` | TCP forms mapped; `*` bind → `0.0.0.0`; Unix-socket forms dropped silently. |
| Export | One line per bind address; SOCKS5 auth settings produce a warning and are not written. |

### 3.5 Keepalive, timeouts and reconnect

| Field | Type | Default | Inheritance | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|---|
| `keepalive_secs` | u64 seconds | 30 | Replace | `Idle NO-OP Timeout` when `Idle NO-OP Check` is on (SSH2); otherwise inherit | `ServerAliveInterval` (0 = off) | `ServerAliveInterval`, including 0 |
| `ssh_connect_timeout_secs` | u64 seconds, 0 disables | 15 | Replace | — | `ConnectTimeout` | — |
| `auto_reconnect` | bool | `false` | Replace | — | — | — |
| `auto_reconnect_max_attempts` | u32 | 5 | Replace | — | — | — |
| `anti_idle` | bool (Telnet/Raw only) | `false` | Replace | — | — | — |
| `anti_idle_interval_secs` | u64 seconds | 60 | Replace | — | — | — |
| `anti_idle_string` | string with send-string escapes; must not be a secret | `""` | Replace | — | — | — |

### 3.6 Terminal and appearance

| Field | Type | Default | Inheritance | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|---|
| `emulation` | `vt100`, `vt220`, `linux`, `xterm`, `xterm256-color` | `xterm256-color` | Replace | `Emulation` (VT100, VT220, Linux, Xterm, Xterm-256color); others → warning, inherit | — | — |
| `color_scheme` | string (scheme name) | `"TernaryShell Dark"` | Replace | `Color Scheme` when it names a built-in scheme | — | — |
| `font_family` | optional string (family or `.ttf`/`.otf` path) | unset (built-in font) | Replace; `""` clears | `Font Name` | — | — |
| `font_size` | f32, 8.0–32.0 | 14.0 | Replace, clamped | `Font Size` (absolute value, accepted if 6–96) | — | — |
| `foreground_color` | optional HTML color | unset (scheme) | Replace; `""` clears | — | — | — |
| `background_color` | optional HTML color | unset (scheme) | Replace; `""` clears | — | — | — |
| `scrollback_lines` | usize | 10 000 | Replace | `Scrollback` | — | — |
| `highlight_set` | optional string naming a `[[highlight_sets]]` entry | unset | Replace; `""` clears | — | — | — |

### 3.7 Logging and recording

`logging` is a `SessionLogConfig` table (override type `SessionLogOverride`, merged field by field).

| Field | Type | Default | SecureCRT import | ssh_config import | ssh_config export |
|---|---|---|---|---|---|
| `logging.file_template` | optional string; tokens `%Y %M %D %h %m %s %H %S %%` | unset | `Log Filename V2`, else `Log Filename` (SecureCRT `${VDS_*}` placeholders are not translated) | — | — |
| `logging.auto_start` | bool | `false` | `Start Log Upon Connect` ≠ 0 | — | — |
| `logging.append` | bool | `true` | `Log Mode` ≠ 0 | — | — |
| `logging.timestamp_lines` | bool | `false` | Always `false` (`Log Timestamp Each Line` not read) | — | — |
| `logging.strip_ansi_from_logs` | bool | `true` | Inherit | — | — |
| `logging.record_cast` | bool | `false` | Inherit | — | — |
| `logging.cast_file_template` | optional string | unset (`<config-dir>/logs/%Y%M%D-%h%m%s-%S.cast`) | Inherit | — | — |
| `log_file` | optional string, legacy | unset | — | — | — |

### 3.8 Logon actions

`logon_actions` is an ordered list of `LogonAction` tables, run after connect. Whole-list replacement; default `[]`. Neither importer fills it (SecureCRT login scripts produce a warning).

| Field | Type | Default | Notes |
|---|---|---|---|
| `expect` | string | `""` | Empty = send immediately; literal or regex |
| `send` | string with escapes `\r \n \t \xHH \\` | `""` | Kept empty on disk when `hide_echo = true` |
| `send_secret_ref` | optional string | unset | Credential-store key holding a hidden `send` payload |
| `is_regex` | bool | `false` | |
| `hide_echo` | bool | `false` | Secret step: stored in the credential store, never logged, masked if echoed |
| `timeout_ms` | u64 | 10 000 | 0 = no timeout |
| `enabled` | bool | `true` | |

### 3.9 Environment and custom algorithms

Both are optional tables, omitted from `sessions.toml` when empty, and replaced as a whole by an override. Since alpha.15 both importers fill them when the source specifies them, and the ssh_config exporter writes them back (see §19 of each import definition). A name that looks like a secret (`PASSWORD`, `TOKEN`, `API_KEY`, …) is accepted with a non-blocking warning, because the value is stored in plain text and sent to the server.

| Field | Type | Default | Notes |
|---|---|---|---|
| `environment.set` | map of `NAME` to value | empty | Sent as SSH `env` requests on the destination shell channel. The server must allow the name in `AcceptEnv`. Plain text; must not hold secrets. |
| `environment.send` | list of names or `*`/`?` patterns | empty | `SendEnv`: at connect time, each local process environment variable whose name matches an entry is sent with its local value. `environment.set` wins on a name conflict. No built-in list: empty forwards nothing. Only names and patterns are stored, never the forwarded values. Entries use letters, digits, `_`, `*` and `?` (up to 128 characters); secret-looking entries get a non-blocking warning. The whole `environment` table is inherited or replaced as one unit. |
| `ssh_algorithms.ciphers` | string | `""` | OpenSSH-style list: `a,b`, `+a`, `-a` or `^a`. Empty keeps the preset list. |
| `ssh_algorithms.macs` | string | `""` | Same syntax. |
| `ssh_algorithms.kex` | string | `""` | Same syntax. Key-exchange extension markers are always kept. |
| `ssh_algorithms.host_key` | string | `""` | Same syntax. |
| `ssh_algorithms.pubkey` | string | `""` | Same syntax (`PubkeyAcceptedAlgorithms`). Filters and orders signature algorithms offered for public-key, certificate and SSH-agent authentication. Empty keeps VaultCRT's default behavior. |

Custom lists are validated on save and again at connect; an invalid list fails the connection. A saved jump session uses its own lists, and a raw jump spec uses the destination's.

## 4. Other top-level tables

These are not per-session profile fields, but they are stored in the same file and referenced by sessions:

| Table | Contents |
|---|---|
| `button_bar` | `active_group`, `groups` (name → buttons), `group_order` |
| `command_groups` | Command Manager saved commands |
| `highlight_sets` | `name` + `rules` (`pattern`, `is_regex`, `case_sensitive`, `bold`, `foreground`, `background`, `enabled`); referenced by `highlight_set` |
| `color_schemes` | Custom schemes; referenced by `color_scheme` |
| `keymap` | Shortcut overrides |
| `preferences` | `middle_click_close_tab` (false), `confirm_app_close` (true), `credential_backend` (`auto`/`local-vault`/`os-keyring`), `osc52_clipboard_policy` (`disabled`/`prompt`/`allow`), `vault_auto_lock_minutes` (0), `confirm_multiline_paste` (true), `bell_alerts` (true), `middle_click_paste` (`primary`/`clipboard`/`disabled`, default `primary`), `copy_selection_to_clipboard` (true), `clipboard_max_mib` (64), `paste_control_chars` (`exact`/`warn`/`strip`, default `warn`), `resolve_inline_jumps_via_ssh_config` (false) |

## 5. Gaps and recommended schema additions

### 5.1 Imported concepts with no native field today

| Concept | Source | Today |
|---|---|---|
| Multiple identity files | ssh_config `IdentityFile` (accumulates) | Only the first is imported |
| `IdentitiesOnly`, `IdentityAgent` | ssh_config | Dropped |
| Auth method order | SecureCRT `SSH2 Authentications V2`; ssh_config `PreferredAuthentications` and the `*Authentication` switches | Only one method is stored; `PreferredAuthentications` and `PasswordAuthentication no` pick it |
| Global public key | SecureCRT `Use Global Public Key` + `SSH2.ini` | Not read |
| Agent forwarding | SecureCRT `Enable Agent Forwarding`; ssh_config `ForwardAgent` | Mapped from ssh_config; SecureCRT's key is not read |
| Client certificate | ssh_config `CertificateFile` | Mapped (first entry) |
| Keepalive | SecureCRT `Idle NO-OP *`; ssh_config `ServerAliveInterval`, `ServerAliveCountMax` | Mapped; no count-max field |
| Connect timeout | ssh_config `ConnectTimeout` | Mapped |
| Reverse forwards | SecureCRT `Reverse Forward Table V2`/`V3` | Mapped |
| Newer forward tables | SecureCRT `Port Forward Table V3` | Mapped |
| Unix-socket forwards, remote dynamic (`-R port` SOCKS) | ssh_config | Dropped silently |
| `ClearAllForwardings`, `GatewayPorts`, `ExitOnForwardFailure` | ssh_config | Ignored |
| `ProxyCommand` | ssh_config | Ignored |
| `Match` blocks | ssh_config | Ignored (no warning) |
| Environment | ssh_config `SetEnv`, `SendEnv` | `SetEnv` maps to `environment.set` and `SendEnv` maps to `environment.send` (alpha.15) |
| Remote command / no TTY | ssh_config `RemoteCommand`, `RequestTTY` | No field |
| Crypto lists | ssh_config `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` | The first four map to `ssh_algorithms` (alpha.15), resolved to explicit lists; legacy algorithms are kept and turn on the session's `allow_legacy_ssh_algorithms`; no `PubkeyAcceptedAlgorithms` field |
| Compression | ssh_config `Compression` | No field |
| Host key policy | ssh_config `StrictHostKeyChecking`, `UserKnownHostsFile`, `HostKeyAlias` | No per-session field |
| Address family / bind | ssh_config `AddressFamily`, `BindAddress` | No field |
| Color scheme | SecureCRT `Color Scheme` | Mapped to built-in schemes only |
| Log timestamps | SecureCRT `Log Timestamp Each Line` | Native field exists; importer does not map it |
| Description / notes | SecureCRT `Description` | No field |
| Character encoding | SecureCRT `Output Transformer Name` | No field (terminal is UTF-8) |
| Login scripts | SecureCRT `Login Script*` | Warning only; native `logon_actions` exist but scripts are encrypted and not imported |

Implementation differences and suspected importer bugs are listed in §19 of each companion definition. Some rows are **importer gaps, not schema gaps**: `logging.timestamp_lines` and SecureCRT's `Enable Agent Forwarding` already have native fields. Mapping them needs no schema change. `environment.set` and `ssh_algorithms` are mapped by both importers since alpha.15; `environment.send` is mapped from ssh_config `SendEnv`.

### 5.2 Recommended additions

Principles: additive only; every new field is optional with `#[serde(default)]` so existing files load unchanged; new fields follow the same `None` = inherit rule in `SessionOverride`; secrets are stored only as credential-store references; nothing imported is ever executed (`ProxyCommand`, `LocalCommand`, `Match exec`, `KnownHostsCommand`).

Proposed additions, roughly in priority order:

1. **Multiple identity files.** Keep `identity_file` as the first key for compatibility and add a list.
   ```toml
   identity_files = ["~/.ssh/id_ed25519", "~/.ssh/id_rsa"]
   identities_only = true
   identity_agent = "/run/user/1000/keyring/ssh"   # or "none"
   ```
2. **Authentication order.**
   ```toml
   auth_order = ["public-key", "keyboard-interactive", "password"]
   ```
3. **Keepalive failure count.**
   ```toml
   keepalive_count_max = 3
   ```
4. **Description / notes.**
   ```toml
   description = "Core router, rack 4"
   ```
5. **Environment variables.** Implemented as `environment.set` and `environment.send` (alpha.15).
   ```toml
   [overrides.environment]
   set = { LANG = "en_US.UTF-8" }
   send = ["LC_*", "TZ"]
   ```
6. **Remote command.**
   ```toml
   remote_command = "tmux attach"
   request_tty = "auto"        # no | yes | force | auto
   ```
7. **Forward extensions.** Add fields to each `PortForward`:
   ```toml
   [[overrides.forwards]]
   kind = "local"
   bind_host = "127.0.0.1"
   bind_port = 0
   listen_socket = "/tmp/app.sock"     # Unix-socket listener (Linux; Windows AF_UNIX where supported)
   target_socket = ""                  # Unix-socket target
   remote_socks = false                # -R port with no target (remote dynamic)
   ```
   Plus session-level `exit_on_forward_failure = false`.
8. **Proxy command** (stored and shown, run only after explicit per-session opt-in, never from an import without confirmation).
   ```toml
   proxy_command = "ssh -W %h:%p bastion"
   ```
   Prefer converting `ssh -W %h:%p <jump>` forms into `jump_hosts`.
9. **Crypto lists** (advanced; legacy opt-in stays as is). Implemented without `pubkey_accepted`.
   ```toml
   [overrides.ssh_algorithms]
   ciphers = "-aes128-cbc"
   macs = ""
   kex = ""
   host_key = ""
   pubkey_accepted = ""
   ```
10. **Connection options.**
    ```toml
    compression = false
    address_family = "any"     # any | inet | inet6
    bind_address = ""
    ```
11. **Host key policy.**
    ```toml
    strict_host_key_checking = "ask"   # ask | accept-new | yes
    host_key_alias = ""
    ```
    Never import `no`/`off` as a silent bypass; warn instead.
12. **Preserved unmapped options**, so export can round-trip what VaultCRT does not model.
    ```toml
    [overrides.imported_options]
    source = "ssh_config"              # or "securecrt"
    "IPQoS" = "lowdelay"
    "ControlMaster" = "auto"
    ```
    Values are plain strings, never secrets, and are never executed.
13. **Schema version**, to make future migrations explicit.
    ```toml
    schema_version = 2
    ```
    Absent means version 1 (today's format).

Not recommended: storing `Match` blocks natively. Resolve statically decidable `Match` criteria at import time into per-session values and warn about the rest.

## 6. Shorthand configuration UI (implemented)

All 11 shorthand elements are implemented for v0.1.0-alpha.14. Parsers live in `crates/core/src/shorthand.rs` and the shared widgets in `crates/app/src/shorthand_ui.rs`. Each one fills the normal structured fields, shows the parsed result or an error before it is applied, and never accepts or displays a secret.

Session Properties (the New/Edit Session dialog) is one scrolling form with sections rather than separate pages, so the "pages" below are those sections. The dialog now has two tabs: **Settings** and **Effective values**.

Common input rules: single-line inputs are limited to 4096 bytes and reject line breaks, control characters and invisible or bidirectional formatting characters. Hostnames allow only letters, digits, `.`, `-` and `_`. Hosts and usernames cannot start with `-`. `user:password@host` is refused. Ports must be 1–65535. The resulting values are safe for `ssh_config` export.

1. **One-line target.** `[user@]host[:port]` with bracketed IPv6 (`ops@[2001:db8::1]:2222`). Fills host, and username and port when given. **Where:** top of Quick Connect, and **Quick target** above Hostname in Session Properties.
2. **Forward shorthand.** `L [bind:]port:host:hostport`, `R …`, `D [bind:]port` (`-L` also accepted), bracketed IPv6. The bind defaults to `127.0.0.1`; `*` or an empty bind means `0.0.0.0`. `allow_non_loopback` is never set by the shorthand, so a non-loopback `-L`/`-D` still needs the existing opt-in. Unix-socket forwards are refused. **Where:** above the Port Forwarding table in Session Properties, and at the top of the Forwarding Manager, which adds a stopped forward to a chosen live SSH tab.
3. **Jump chain.** Comma-separated hops, outermost first, at most 16. A hop that matches a saved session path or a unique session name becomes a `session` reference; anything else must be `[user@]host[:port]`. Ambiguous names, repeats, cycles and non-SSH2 sessions are errors. `none` clears the chain. Credentials stay per hop. **Where:** the JumpHosts (ProxyJump) section of Session Properties, with **Edit as text** to load the current chain.
4. **Paste an ssh command line.** Supports the destination (including `ssh://` URIs), `-p`, `-l`, `-i` (first key only, sets public-key auth), `-J`, `-L`/`-R`/`-D`, `-A`/`-a`, and `-o` `HostName`, `Port`, `User`, `IdentityFile`, `CertificateFile`, `ProxyJump`, `ForwardAgent`, `LocalForward`, `RemoteForward`, `DynamicForward`, `ServerAliveInterval`, `ConnectTimeout`, `SetEnv`, `SendEnv`, `Ciphers`, `MACs`, `KexAlgorithms` and `HostKeyAlgorithms` (modern names only; a list with legacy or unsupported names is not applied). Other options and any remote command are listed as not applied. The command is never run. `-A` only shows an unchecked **Enable agent forwarding for this session** box. **Where:** Quick Connect (**Paste ssh command**, or paste the command into the target field), and **New session from ssh command...** in the File menu and the Session Manager root, folder and session context menus, which continues into a prefilled New Session dialog.
5. **Presets.** "Network device (SSH)" and "Network device (Telnet)" set the protocol, VT100 and `anti_idle` on. "Legacy device" sets SSH2 and `allow_legacy_ssh_algorithms` on, with a warning. Telnet also shows a warning. **Where:** the top of the New Session dialog, and **Apply preset...** on a session or folder in the Session Manager (a folder's defaults are changed).
6. **Bulk create from a host list.** One `target` or `name,target` per line; `#` comments and blank lines are skipped; at most 500. Only `host` and any given `username` and `port` are stored, so everything else inherits from the folder. Duplicate names are refused. **Where:** **New sessions from list...** on a Session Manager folder.
7. **Logon action one-liner.** `expect => send` with `\r \n \t \e \0 \xHH \\` escapes. `secret:` creates a hidden step with an empty send; the secret is then typed into that step's masked Send field and stored in the credential store. Text typed after `secret:` is discarded. A plain send after a password-like prompt shows a warning. **Where:** above the step list in the Logon Actions editor.
8. **Environment shorthand.** Space-separated `NAME=VALUE` pairs (quote values with spaces), stored in `environment.set` and sent as SSH `env` requests before the shell starts. Names that look like secrets (`PASSWORD`, `TOKEN`, `API_KEY`, …) are accepted with a non-blocking warning (changed in alpha.15; previously refused). The same warning appears for `-o SetEnv=` in a pasted ssh command and in import reports. **Where:** the new **Environment** section under SSH security in Session Properties.
9. **Algorithm preset selector.** Inherit, Modern (default), Legacy allowed, or Custom list, replacing the bare legacy-algorithms control. Custom lists are stored in `ssh_algorithms` and validated against the algorithms VaultCRT offers through russh. Legacy names need `allow_legacy_ssh_algorithms`, which stays off by default. **Where:** SSH security in Session Properties.
10. **Log file template builder.** Buttons for `%Y %M %D %h %m %s %H %S %%` with a live path preview and a warning for unknown tokens. **Where:** next to the Log file field in Session Properties.
11. **Effective-value viewer.** A read-only table of each setting's resolved value and its source (Default, a folder, or the session), with **Reset to inherited** for session overrides. Logon actions show only a count. Protocol and a required host cannot be reset because the dialog always writes them. **Where:** the **Effective values** tab of Session Properties.

## 7. Compatibility and secret rules

- New fields must be optional with defaults; older files must load unchanged, and a missing `schema_version` means version 1.
- Unknown keys are dropped when an older build re-saves `sessions.toml`. If preserved options (addition 12) matter, document that downgrading loses them.
- Secrets never go in `sessions.toml`: no passwords, key passphrases, SOCKS5 passwords or hidden logon sends. Only references (`credential_ref`, `socks_password_secret_ref`, `send_secret_ref`) are stored. `anti_idle_string` and preserved imported options must not contain secrets.
- Importers never decrypt SecureCRT `Password` / `Password V2` blobs and never execute imported commands.

## 8. Open questions

1. ~~Should the importers and exporter map `environment` and `ssh_algorithms`?~~ Answered: yes, done in alpha.15.
2. Should `identity_file` stay as the primary key alongside a new `identity_files` list, or be migrated?
3. Should preserved unmapped options be exported back to `ssh_config`?
4. Should `proxy_command` be supported at all, given the execution risk?
5. Should imported `Host *` / SecureCRT `Default.ini` values update `default_session` or the target folder's defaults?
