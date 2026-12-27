# OpenSSH ssh_config Import Definition

**Purpose.** This is the living reference for how VaultCRT reads OpenSSH client configuration files (`~/.ssh/config`, `/etc/ssh/ssh_config`, and everything they pull in with `Include`) and converts them into VaultCRT sessions. It is the implementation spec for backlog item **#7 Extensible Profile Import (Type 2 — OpenSSH `ssh_config`)**, and it is the reference the planned exporter (**#8**, Type 1 — OpenSSH `ssh_config`) must stay compatible with. It is meant to be self-contained: an implementer who reads only this file should be able to build the importer.

**See also.** [securecrt-import-definition.md](securecrt-import-definition.md), the companion spec for #7 Type 1 (SecureCRT `.ini` trees and XML exports). [`profile-definition.md`](profile-definition.md) describes the VaultCRT session schema these imports map into.

**Status.** Living reference. The OpenSSH importer and exporter were implemented in alpha.8 (#7, #8); the support-status table and section 3 record what the alpha.16 code actually does. The remaining sections describe the format and the intended behavior. Originally written from the OpenSSH **10.6p2** sources: `ssh_config.5` (`$OpenBSD: ssh_config.5,v 1.432 2026/09/20$`), `readconf.c`, `readconf.h`, `misc.c` (`argv_split`, `strdelim`, percent/dollar expansion), `match.c`, `ssh.c` (config passes and canonicalization) and `pathnames.h`, all at tag `V_10_6_P2`, commit `d449e662b6b8b8cb20e852d8084c269af1c5e8f1` (tagged 2026-11-04). The less obvious rules were checked against `ssh -G` from OpenSSH 10.0p2 on the research machine; those checks are marked *(verified with `ssh -G`)*. OpenSSH is BSD-licensed. Its behavior is described here in our own words, and no OpenSSH code is copied. VaultCRT's `ssh_config` code is described in [section 3](#3-vaultcrts-ssh_config-parsers-current-state).

**Maintenance.** When the importer lands, when a new OpenSSH release adds, changes or removes keywords, or when a feature moves between *Supported*, *Partial*, *Not implemented* and *Skipped*, update the support-status table and add a line to the revision history in the same commit. Record the OpenSSH version the change was checked against.

## Revision history

| Date | Revision | Summary |
|---|---|---|
| 2026-12-22 | 0.1 | Initial version from OpenSSH 10.6p2 (`V_10_6_P2`, commit `d449e66`) and a review of VaultCRT's current parser at `45e874c`. All import features are *Planned*. |
| 2026-12-27 | 0.2 | Alpha.14: support-status table rewritten against the importer and exporter implemented in alpha.8 as of `e8906db`; section 3 replaced with the current state of the importer, exporter and connect-time parser; added section 19 (implementation differences and suspected bugs); marked open questions answered or affected by the implementation; noted session fields added since alpha.7. |
| 2026-12-27 | 0.3 | Alpha.15: `ProxyJump` hops parsed into user/host/port and linked only when they agree; `ServerAliveInterval`, `CertificateFile`, `ForwardAgent` and `ConnectTimeout` imported; `IdentityFile` no longer forces public-key login; connect-time `Host` matching made case-sensitive. Status table, §3, §12 and §19 updated. |
| 2026-12-27 | 0.4 | Alpha.15 released (`v0.1.0-alpha.15`). Status table and §3 now include `SetEnv`, `SendEnv` and the algorithm lists, unmatched inline hops becoming sessions in `Imported jump hosts`, and the opt-in `~/.ssh/config` jump lookup. |
| 2026-12-27 | 0.5 | Alpha.16 released (`v0.1.0-alpha.16`). Status table, §3 and §19 updated for `PubkeyAcceptedAlgorithms` (and deprecated alias `PubkeyAcceptedKeyTypes`) import and export. |

## VaultCRT import support status

Status as of alpha.16. The OpenSSH importer shipped in alpha.8 (#7) as `crates/core/src/import/ssh_config.rs`; the exporter (#8) is `crates/core/src/export/ssh_config.rs`. The older connect-time parser `crates/net/src/ssh_config.rs` is still used to resolve `ProxyJump` aliases and `CertificateFile` from `~/.ssh/config` when connecting. [§3](#3-vaultcrts-ssh_config-parsers-current-state) compares all three.

Legend: **Supported** = implemented as specified in this document; **Partial** = implemented, but differently from or less completely than specified; **Not implemented** = not built; the specified behavior is still the target; **Skipped** = deliberately not imported.

| Area | Keyword / feature | Specified behavior | Status in current code |
|---|---|---|---|
| Container | `~/.ssh/config`, any chosen config file | Read the chosen file; follow `Include` | **Supported** for a single file (`SshConfigImporter::import`; default `~/.ssh/config`; leading `~` expanded; files over 1 MiB rejected). A folder cannot be picked (`SourceKind::File`). |
| Container | `Include` (globs, `~`, relative paths, nesting) | Follow per §8 | **Partial.** Followed for a local file, depth < 8, at most 64 included files, only regular files. Relative paths are tried beside the imported file first, then under `~/.ssh` (answers Q3 in practice). Globs only in the last path component. No token or `${VAR}` expansion in paths. `Include` inside a `Match` block is skipped. Missing files produce a warning. The include context rules of §8.3 are only partly kept: the enclosing block is restored after the include, but an included file is read even when the enclosing block would not match. |
| Container | System `/etc/ssh/ssh_config` | Optional, off by default | **Not implemented.** |
| Lexing | Whitespace / `=` separator, quotes, escapes, comments, CRLF | Parse per §4 | **Partial.** Keywords are case-insensitive; whitespace and `=` separators work; double quotes are honored; CRLF works; a leading BOM is stripped silently. Single quotes are kept as literal characters, backslash escapes are not processed, and a trailing `#` comment is not stripped (its words become extra arguments). A keyword-only line is accepted with no arguments and ignored. |
| Semantics | First obtained value wins; accumulating keywords | Apply per §5 | **Partial.** First-wins for `HostName`, `Port`, `User`, `IdentityFile`, `CertificateFile`, `ProxyJump`, `ServerAliveInterval`, `ConnectTimeout`, `ForwardAgent`, `PreferredAuthentications` and `PasswordAuthentication`. Forwards accumulate. `IdentityFile none` is remembered as "seen", so a later `IdentityFile` does not apply (correct). |
| Semantics | `Host` patterns with `*`, `?`, `!` | Case-sensitive matching | **Supported.** Both the importer and the connect-time parser in `crates/net` compare case-sensitively. |
| Semantics | Concrete `Host` aliases → sessions | One session per distinct concrete alias | **Supported**, in order of first appearance, case-sensitive. `Host a b c` gives three sessions. Aliases with invalid characters are not filtered (E56). |
| Semantics | Wildcard-only or negated-only `Host` lines | No session; options still apply | **Supported.** |
| Semantics | `Match` blocks | Evaluate statically decidable criteria; skip and warn otherwise | **Not implemented.** `Match` blocks are recognized and never match (`block_matches` returns false), so their options, including `Match all`, are dropped **silently**, with no warning. |
| Semantics | Canonicalization / `Match final` second pass | Simulate | **Not implemented.** |
| Defaults | Options before the first `Host`, `Host *`, `Match all` | Folder defaults + sparse overrides (§11.3, mode C) | **Partial.** Options before the first `Host` and in matching wildcard blocks are applied to each alias, but every session stores its full effective values (flat, mode A). No folder defaults are created. `Match all` is ignored. |
| Connection | `HostName`, `Port`, `User` | Map to `host`, `port`, `username` | **Partial.** `host` = `HostName` with every `%h` replaced by the alias (`%%` is not handled, so `%%h` is wrong), else the alias. `port` = `Port` or 22; an invalid port silently becomes 22. `username` = `User` if non-empty. Tokens other than `%h` are kept literally. |
| Auth | `IdentityFile` (first entry), `IdentityFile none` | Map first key; `none` report only | **Partial.** The first `IdentityFile` is stored as written (`%d`/`~` not expanded; `~` is expanded later when the key is read). `none` leaves it unset. `auth_method` is left at its default; an Auto session with a key file tries that key first and then falls back to keyboard-interactive or password. |
| Auth | Additional `IdentityFile` entries, `CertificateFile` | `CertificateFile` → `certificate_file`; extra keys report only | **Partial.** The first `CertificateFile` is stored in `certificate_file`. Additional `IdentityFile` and `CertificateFile` entries are ignored silently. At connect time `CertificateFile` from `~/.ssh/config` is still looked up by the connect-time parser when the session has no explicit certificate. |
| Auth | `IdentitiesOnly`, `IdentityAgent`, `AddKeysToAgent` | Report only | **Not implemented** (ignored silently). |
| Auth | `PreferredAuthentications`, `PubkeyAuthentication`, `PasswordAuthentication`, `KbdInteractiveAuthentication` | Assumed mapping to `auth_method` (§12.3) | **Partial.** `PreferredAuthentications` and `PasswordAuthentication no` set `auth_method` per §12.3. `PubkeyAuthentication` and `KbdInteractiveAuthentication` are ignored. |
| Jump hosts | `ProxyJump` (chains, `user@host:port`, URIs, `none`) | `Session` for imported aliases, else `Spec` | **Supported.** Comma-split; `none` → no jumps. Each hop is parsed into user, host and port (`ssh://` URIs normalized). `merge_bundle` links a hop to the imported session whose alias equals the host (case-sensitive) when the hop's user and port are unset or equal to that session's. Otherwise, unless `preferences.resolve_inline_jumps_via_ssh_config` is on (off by default), the hop becomes a jump-host session in the top-level `Imported jump hosts` folder and the importing session links to it; an overriding hop is reported. With the preference on, the hop stays an inline `Spec`. Tested (`proxy_jump_keeps_overriding_port_and_user`). |
| Jump hosts | `ProxyCommand` of the form `ssh -W %h:%p <jump>` | Convert to a jump | **Not implemented.** |
| Jump hosts | Other `ProxyCommand` values | Report only | **Not implemented** (ignored silently; never executed). |
| Forwards | `LocalForward`, `RemoteForward`, `DynamicForward` (TCP) | Map to `forwards` | **Partial.** TCP forwards are mapped; brackets are stripped from IPv6; bind `*` → `0.0.0.0`; omitted bind → `127.0.0.1`. Listen port 0 and target port 0 are rejected. Unparsable forwards are dropped silently. Duplicates are not removed. Non-loopback `-L`/`-D` binds keep `allow_non_loopback = false` and warn. IPv6 round trip with the exporter is tested. |
| Forwards | Unix-socket forwards, remote dynamic (`-R port` SOCKS) | Report only | **Not implemented** (dropped silently). |
| Forwards | `ClearAllForwardings yes` | Drop forwards | **Not implemented.** |
| Forwards | `GatewayPorts yes` | Omitted bind becomes `0.0.0.0` | **Not implemented.** |
| Keepalive | `ServerAliveInterval` | Assumed mapping to `keepalive_secs` | **Supported.** `ServerAliveInterval` → `keepalive_secs`, with 0 meaning off; time suffixes such as `1m` are accepted. Unset inherits. The exporter writes `ServerAliveInterval` for every session, including 0. Round trip tested (`keepalive_round_trips_through_export`). |
| Keepalive | `ServerAliveCountMax`, `TCPKeepAlive`, `ChannelTimeout` | Report only | **Partial.** VaultCRT has no `ServerAliveCountMax` field (fixed at 3); a value other than 3 is reported. `TCPKeepAlive` and `ChannelTimeout` are ignored. |
| Terminal | `RequestTTY`, `RemoteCommand`, `SetEnv`, `SendEnv`, `EscapeChar` | Report only | **Partial.** The first `SetEnv` line maps to `environment.set`; later lines are ignored, as in OpenSSH. `SendEnv` accumulates into `environment.send`, and an argument starting with `-` removes earlier collected entries that match. Invalid entries are skipped with a warning; secret-looking names are imported with a warning. `RequestTTY`, `RemoteCommand` and `EscapeChar` are ignored. |
| Crypto | `Ciphers`, `MACs`, `KexAlgorithms`, … | Report only | **Partial.** `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms` (and its deprecated alias `PubkeyAcceptedKeyTypes`) map to `ssh_algorithms`. First occurrence wins (the alias shares the same slot). `+`, `-` and `^` and `*`/`?` wildcards are resolved against VaultCRT's default lists into explicit lists. Unsupported names are dropped with a warning. Legacy names are kept, and a stored list that names any of them sets the session's `allow_legacy_ssh_algorithms` to true, with a warning. Other algorithm keywords (`CASignatureAlgorithms`, `HostbasedAcceptedAlgorithms`) are not mapped. |
| Host keys | `StrictHostKeyChecking`, `UserKnownHostsFile`, `HostKeyAlias`, `UpdateHostKeys` | Report only | **Not implemented** (ignored). |
| Connection | `ConnectTimeout`, `Compression`, `AddressFamily`, `BindAddress`, `LogLevel` | `ConnectTimeout` → `ssh_connect_timeout_secs`; others report only | **Partial.** `ConnectTimeout` → `ssh_connect_timeout_secs`; `none` inherits. The others are ignored. |
| Connection | `ForwardAgent` | Map to `forward_agent` | **Supported.** `yes`/`no` → `forward_agent`. A socket-path value is reported and not imported. Agent forwarding is only requested on the destination, never on jump hops. |
| Security | `Match exec`, `KnownHostsCommand`, `LocalCommand`, `ProxyCommand` | Never execute | **Supported**: nothing in the configuration is executed. |
| Security | `RefuseConnection` | Import with warning | **Not implemented** (ignored). |
| Legacy | Deprecated/unsupported keywords | Ignore; info entry | **Skipped** in effect: ignored silently. |
| Other | Remaining keywords in §10 | Report only | **Skipped** in effect: ignored silently. Per-session warnings cover invalid keepalive and timeout values, unsupported `ServerAliveCountMax`, `ForwardAgent` and `PreferredAuthentications` values, unrecognized jump hops and non-loopback forwards. |
| Export | #8 OpenSSH export | Round-trip (§17.1) | **Supported** for `HostName`, `Port`, `User`, `IdentityFile`, `ProxyJump` (session references become aliases; jump hosts outside the scope are included), `LocalForward`/`RemoteForward`/`DynamicForward` (IPv6 bracketed, multi-bind expanded), `ServerAliveInterval`, non-empty `ssh_algorithms` lists (`Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`), `environment.set` (`SetEnv`) and `environment.send` (`SendEnv`). Aliases are sanitized to `[A-Za-z0-9._-]`; values with control characters or ` " ` cause the whole session (and sessions jumping through it) to be skipped. Non-SSH2 sessions are skipped. See §17.1. |

**Summary.** Implemented: reading a file, `Include` with limits, case-sensitive `Host` matching, concrete aliases as sessions, wildcard defaults, first-wins, `HostName`/`Port`/`User`, first `IdentityFile` and `CertificateFile`, `ProxyJump` chains with alias linking and sessions in `Imported jump hosts` for unmatched inline hops, TCP forwards, `ServerAliveInterval`, `ConnectTimeout`, `ForwardAgent`, basic authentication keywords, `SetEnv`, `SendEnv` and the `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes`) lists. Not implemented: `Match` blocks (ignored silently), single quotes, escapes and trailing comments, `ProxyCommand`, socket forwards, and general reporting of ignored keywords.

---

## 1. Scope and inputs

The importer accepts one of:

1. **The user's own `~/.ssh/config`.** On Linux and macOS this is `$HOME/.ssh/config`; on Windows it is `%USERPROFILE%\.ssh\config`. This is the default suggestion in the import dialog.
2. **Any other local `ssh_config` file** the user picks, for example a copy from another machine or a dotfiles repository.
3. **A folder** that holds a config file plus the files it includes, for example an exported `~/.ssh` directory. The entry file is `config` in that folder unless the user picks another.
4. **Pasted text.** `Include` is never followed for pasted text, because there is no base directory and pasted text must not make VaultCRT read local files.

Locations OpenSSH itself reads (for reference): the user file `~/.ssh/config`, then the system file `/etc/ssh/ssh_config` (on some systems `/etc/ssh/ssh_config.d/*.conf` is pulled in by an `Include` in the system file). If the user gives `-F <file>`, only that file is read and the system file is skipped. Command-line `-o` options come before all files.

The importer is **read-only** on every source and is pure Rust (per #7). It never executes `Match exec`, `ProxyCommand`, `LocalCommand` or `KnownHostsCommand`.

Output: a list of imported sessions with sparse `SessionOverride`s, proposed jump links, an optional proposed `defaults` override for the target folder, and an import report (counts plus warnings). Nothing is written until the user confirms the preview.

## 2. VaultCRT target model (summary)

From `crates/core/src/config.rs` and `crates/core/src/traits.rs` (at `45e874c`):

- **`SessionConfig`**: the fully resolved settings of one session. Fields: `protocol: ProtocolKind`, `host: String`, `port: u16`, `username: String`, `emulation: Emulation`, `color_scheme: String`, `font_family: Option<String>`, `font_size: f32`, `scrollback_lines: usize` (default 10 000), `auth_method: AuthMethod`, `identity_file: Option<String>`, `proxy_jump: Option<String>` (legacy single spec), `jump_hosts: Vec<JumpHostEntry>`, `keepalive_secs: u64` (default 30), `credential_ref: Option<String>`, `forwards: Vec<PortForward>`, `log_file: Option<String>`, `logging: SessionLogConfig`.
  Defaults: Ssh2, port 22, emulation Xterm256Color, color scheme "TernaryShell Dark".
- **`JumpHostEntry`**: `Session { session_id: Uuid }`, a reference to a saved SSH2 session, or `Spec { spec: String }`, a raw ProxyJump destination (`[user@]host[:port]` or an alias). The chain is ordered outermost hop first. `SessionTree::resolve_jump_chain` expands it at connect time, walks the jumps of referenced sessions recursively, and detects cycles.
- **`SessionTree::effective_jump_entries(cfg)`**: returns `jump_hosts` when it is non-empty. Otherwise it splits the legacy `proxy_jump` string on commas into `Spec` entries. **Consequence:** a session cannot express "no jumps" by storing an empty `jump_hosts` if the inherited `proxy_jump` is set; and an inherited non-empty `jump_hosts` cannot be cancelled by a child, because `SessionOverride.jump_hosts = Some(vec![])` falls back to `proxy_jump`. See §11.3.
- **`PortForward`**: `kind: ForwardKind` (`Local`, `Remote`, `Dynamic`), `bind_host` (default `127.0.0.1`), `bind_port`, `target_host`, `target_port`, `enabled` (default true).
- **`SessionOverride`**: the sparse form of `SessionConfig`, with every field an `Option`. `apply_onto(base)` overlays the `Some` fields. Setting `protocol` without `port` resets the port to that protocol's default. Every `ssh_config` session is SSH2, so importers leave `protocol` unset.
- **`SessionNode`**: `Folder { id, name, defaults: SessionOverride, children }` or `Session { id, name, overrides: SessionOverride }`.
- **`SessionTree`**: `default_session: SessionConfig`, `roots: Vec<SessionNode>` and more. `resolve_session` merges `default_session`, then each ancestor folder's `defaults` from the root down, then the session's own `overrides`.
- **`ProtocolKind`**: `Ssh2`, `Telnet`, `Raw`, `LocalShell`, `Mock`, `Serial` (deferred stub). `ssh_config` describes SSH only.
- **`AuthMethod`**: `Auto`, `Password`, `PublicKey`, `Agent`, `KeyboardInteractive`, `KerberosGssapi` (stub), `Pkcs11` (stub).
- **Keepalive at runtime** (`crates/net/src/ssh/session.rs`): `keepalive_secs > 0` sets russh `keepalive_interval` to that many seconds and `keepalive_max = 3`. `0` disables keepalives. This is an SSH-level keepalive like `ServerAliveInterval`, and the fixed maximum of 3 matches OpenSSH's default `ServerAliveCountMax`.

**Fields VaultCRT does not have** (so the matching keywords can only be reported): multiple identity files, agent socket selection, `IdentitiesOnly`, environment sending, remote commands, TTY requests, algorithm lists, host-key policy, known-hosts file selection, connection timeout, compression, address family, X11/agent forwarding, multiplexing, logging verbosity.

**Fields added since this summary was written** (`crates/core/src/config.rs` at `e8906db`): `certificate_file` (OpenSSH user certificate; at connect time, when unset, `CertificateFile` from `~/.ssh/config` is used), `forward_agent`, `ssh_connect_timeout_secs` (default 15), `auto_reconnect`, `allow_legacy_ssh_algorithms`, `logon_actions`, `highlight_set`, foreground/background colors, and Telnet/Raw anti-idle settings. Since alpha.15 the importer sets `certificate_file`, `forward_agent`, `ssh_connect_timeout_secs`, `allow_legacy_ssh_algorithms` (when an imported list names a legacy algorithm), `environment` and `ssh_algorithms`.

## 3. VaultCRT's ssh_config parsers: current state

As of alpha.15 VaultCRT has three pieces of `ssh_config` code:

- **Importer** `crates/core/src/import/ssh_config.rs` (`SshConfigImporter`, #7, alpha.8): reads a chosen file for **File → Import Profiles...** and creates sessions. This is the "new parser" that revision 0.1 recommended.
- **Exporter** `crates/core/src/export/ssh_config.rs` (`export_ssh_config`, #8, alpha.8): writes sessions as `Host` blocks.
- **Connect-time parser** `crates/net/src/ssh_config.rs` (adapted from TernaryShell, MIT): reads `~/.ssh/config` when an SSH2 session connects (`crates/app/src/app.rs`) to find `CertificateFile` for the destination host, and, only when `preferences.resolve_inline_jumps_via_ssh_config` is true (off by default), to resolve inline `ProxyJump` aliases and a destination's `ProxyJump`. It returns one `SshConfigHost` per concrete alias: `alias`, `hostname`, `port`, `user`, `identity_file` (first only), `proxy_jump`, `identity_agent`, `certificate_file`, `forwards`.

| Behavior | Importer (`core/import`) | Connect-time parser (`net`) | OpenSSH 10.6p2 |
|---|---|---|---|
| Keyword case, whitespace and `=` separators | Yes; a keyword-only line is accepted with no arguments | Yes; a line with no separator is ignored | Yes |
| Quoting | Double quotes only; no escapes | Double quotes only; no escapes | Double and single quotes; `\` escapes |
| Trailing `#` comments | Not stripped | Not stripped | `#` outside quotes ends the arguments |
| `Include` | Yes; depth < 8; at most 64 files; relative to the imported file's folder if it exists there, else `~/.ssh`; glob in last component | Yes (`parse_file`); depth < 8; at most 64 files; relative to `~/.ssh`; `parse_str` ignores `Include` | Depth up to 16; tokens and `${VAR}` expanded in paths since 9.9 |
| `Include` errors | Warning | Silently ignored | — |
| `Host` matching | `*`/`?`, negation, **case-sensitive** | `*`/`?`, negation, **case-sensitive** | Case-sensitive |
| `Match` | Recognized, never matches, **no warning** | Recognized, never matches | Evaluated |
| Options read | `HostName`, `Port`, `User`, `IdentityFile`, `CertificateFile`, `ProxyJump`, the three forwards, `ServerAliveInterval`, `ServerAliveCountMax`, `ConnectTimeout`, `ForwardAgent`, `PreferredAuthentications`, `PasswordAuthentication`, `SetEnv`, `SendEnv`, `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes`) | `HostName`, `Port`, `User`, `IdentityFile`, `ProxyJump`, the three forwards, `IdentityAgent` and `CertificateFile` | ~100 keywords |
| `HostName` tokens | Replaces every `%h`; `%%` untouched | Same | Expands `%%` and `%h` |
| `IdentityFile` | First one only, stored as written; `none` → unset | First one only; `%d` → home; `none` → unset | Accumulates all |
| `ProxyJump` | Comma split; `none` → empty; `ssh://` URIs; alias linking in `merge_bundle` | Comma split; `none` → empty | Comma list, `ssh://` URIs |
| Forwards | TCP only; brackets stripped; `*` → `0.0.0.0`; port 0 rejected | Same | Socket paths, remote SOCKS, remote port 0 |
| Unknown keywords / bad values | Mostly silently ignored; some bad values warn | Silently ignored | Errors |
| BOM | Stripped silently | Not stripped | Fatal error |
| Warnings to the user | Bundle-level and some per-session warnings | None | — |

The importer and the connect-time parser both match `Host` case-sensitively. The importer also resolves `Include` beside the imported file, but both still share the lexing gaps (single quotes, escapes, trailing comments), ignore `Match` silently, and report little of what they drop.

## 4. Lexical rules

### 4.1 Encoding and line endings

- OpenSSH reads bytes; there is no encoding declaration. Treat files as UTF-8. Decode invalid UTF-8 lossily and warn.
- A UTF-8 BOM at the start makes OpenSSH reject the first keyword (`Bad configuration option: \357\273\277host`, *verified with `ssh -G`*). Strip a leading BOM and add a warning "file starts with a BOM; OpenSSH would reject it".
- Lines end with `\n`. A trailing `\r` is whitespace and is ignored, so CRLF works (*verified*).
- There is **no line continuation**. A trailing backslash is an ordinary character (*verified*: `Port\` is an error).
- There is no fixed line-length limit in OpenSSH (lines are read with `getline`). Apply VaultCRT's own safety limit (the current parser refuses files over 1 MiB; keep that per file).

### 4.2 Grammar

```ebnf
file          = [ bom ] , { line } ;
bom           = U+FEFF ;
line          = [ blank ] , ( comment | directive | empty ) , newline ;
newline       = [ "\r" ] , "\n" | end_of_file ;
empty         = [ blank ] ;
comment       = "#" , { character } ;

directive     = keyword , separator , arguments ;
keyword       = bare_keyword | '"' , { character - '"' - newline } , '"' ;
bare_keyword  = character , { character - blank_char - "=" - '"' - newline } ;
separator     = blank | [ blank ] , "=" , [ blank ] ;
blank         = blank_char , { blank_char } ;
blank_char    = " " | "\t" | "\r" ;

arguments     = argument , { blank , argument } , [ blank ] , [ comment ] ;
argument      = piece , { piece } ;
piece         = quoted_dq | quoted_sq | plain_char | escape ;
quoted_dq     = '"' , { dq_char | escape } , '"' ;
quoted_sq     = "'" , { sq_char | escape } , "'" ;
escape        = "\" , ( '"' | "'" | "\" | " " )
              | "\" , other ;               (* unrecognised escape: both characters kept *)
plain_char    = character - blank_char - '"' - "'" - "\" ;
dq_char       = character - '"' - "\" - newline ;
sq_char       = character - "'" - "\" - newline ;
other         = character - '"' - "'" - "\" - " " ;
character     = any character except "\n" ;
```

Notes on the grammar:

- `arguments` for the "rest-of-line" keywords (§4.4) are not split into words; see there.
- `Include` paths may contain glob characters (`*`, `?`, `[...]`), which are ordinary characters to the lexer.

### 4.3 Rules

1. **Keyword extraction.** Skip leading blanks. The keyword ends at the first blank, tab, `\r`, `"` or `=`. If the keyword position starts with `"`, the keyword is the text up to the next `"` (a quoted keyword is accepted, *verified*: `"Host" i`). An unclosed quote in the keyword makes OpenSSH treat the line as empty/ignored.
2. **Keyword case.** Keywords are case-insensitive. Lowercase them (ASCII) before lookup. Argument values are case-sensitive, except enumerated values such as `yes`/`no`, which OpenSSH compares case-insensitively for most flags.
3. **Separator.** After the keyword, skip blanks. If the next character is `=`, skip it and any blanks after it. Only **one** `=` is allowed: `Port= =2400` is an error (*verified*). `Port=22`, `Port = 22`, `Port =22` and `Port 22` are all valid.
4. **Missing argument.** A keyword with no argument is an error in OpenSSH ("no argument after keyword"). `Include` with no path is an error.
5. **Argument splitting (`argv_split`).** Arguments are split on blanks and tabs outside quotes.
   - Both `"` and `'` start a quoted section; the matching quote ends it. Quote characters are removed. Quotes may start in the middle of an argument, and text may follow the closing quote: `"a b"c` → `a bc` (*verified*).
   - Backslash escapes: `\"`, `\'`, `\\` and `\ ` (backslash-space, only **outside** quotes) drop the backslash. Any other `\x` keeps both characters: `~/k\#1` stays `~/k\#1` (*verified*).
   - An unclosed quote is an error ("invalid quotes"), *verified*.
   - A `#` outside quotes ends the argument list (trailing comment). A `#` inside quotes is literal. An empty quoted argument (`""`) is a real, empty argument.
   - `''` and `""` produce an empty argument.
6. **Comments and blank lines.** A line whose first non-blank character is `#` is a comment. Empty lines are ignored.
7. **Trailing garbage.** For keywords that take a fixed number of arguments, extra arguments are an error in OpenSSH ("extra arguments at end of line"). The importer records a warning and uses the arguments the keyword needs.
8. **Errors do not stop the importer.** OpenSSH counts bad options and then exits ("terminating, N bad configuration options"). The importer must keep going: record a warning with file and line, ignore the bad line (or the bad value), and continue.

### 4.4 Rest-of-line keywords

Some keywords take the rest of the line as one string instead of a word list:

| Keyword | Rest of line handling | Trailing `#` comment |
|---|---|---|
| `ProxyCommand` | Everything after the keyword, after skipping blanks and `=` characters (`strspn(str, WHITESPACE "=")`) | **Kept as part of the command** (*verified*) |
| `LocalCommand`, `RemoteCommand`, `KnownHostsCommand` | Same as `ProxyCommand` | **Kept** (*verified* for Local/RemoteCommand) |
| `VersionAddendum` | Everything after blanks (not `=`); `none` → empty string; a `#` anywhere cuts the value | Cut |
| `ProxyJump` | Parsed as a whole; a `#` cuts the value and trailing blanks are trimmed | Cut (*verified*) |

Because comments are **not** removed from `ProxyCommand`/`RemoteCommand`/`LocalCommand`, keep the text exactly as OpenSSH would. When showing such a value in the report, show it verbatim.

For these keywords the `=` form works too (`ProxyCommand=/usr/bin/nc %h %p`). The importer does not need to unquote rest-of-line values: OpenSSH passes them to the shell as written.

## 5. Evaluation model

### 5.1 Order of sources

For a destination, OpenSSH applies: command-line options, then the user file (or the `-F` file), then the system file. Included files are inserted where the `Include` line appears. The importer has no command line, so it models only files.

### 5.2 First obtained value wins

"Unless noted otherwise, for each configuration directive, the first specified value will be used." Implementation view: while scanning in order, each scalar option is stored only if it is still unset (or still at its internal "unset" sentinel such as `-1`). So:

- Later lines for the same keyword are ignored, even in the same block.
- A value in an earlier matching block beats a value in a later matching block, which is why `Host *` defaults belong at the **end** of the file.
- A value set on the first pass is not replaced on the final pass (§7.4).

### 5.3 Active sections

Scanning keeps an **active** flag, initially true (options before the first `Host`/`Match` apply to every destination). Each `Host` or `Match` line sets the flag for the lines that follow, until the next `Host`/`Match`. Options are applied only while active. An `Include` passes the current flag into the included file (§8.3).

### 5.4 Accumulating and special keywords

These keywords do **not** follow plain first-wins. Verified in `readconf.c`:

| Keyword | Rule |
|---|---|
| `IdentityFile` | **Accumulates.** Every `IdentityFile` in every active section is appended, in order, including those in later `Host *` blocks. Exact duplicates are ignored. `IdentityFile none` adds an entry literally named `none`, which is skipped when keys are loaded and also stops the default key list from being added. The default list (`~/.ssh/id_rsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk`, `id_mldsa44_ed25519`) is used only if **no** `IdentityFile` was given. |
| `CertificateFile` | **Accumulates**, like `IdentityFile`; duplicates ignored. |
| `LocalForward`, `DynamicForward` | **Accumulate** into the local-forward list; duplicates ignored. `DynamicForward` is stored as a local forward whose target is `socks`. |
| `RemoteForward` | **Accumulates** into the remote-forward list; duplicates ignored. `RemoteForward <listen>` with no target is a remote dynamic (SOCKS) forward. |
| `SendEnv` | **Accumulates** across directives (the source even notes it "doesn't respect first-match-wins"). An argument starting with `-` removes previously collected names that match the pattern after the `-`. *Verified:* `SendEnv A` then `SendEnv -A` leaves nothing. |
| `SetEnv` | **Not accumulating.** The first active `SetEnv` line wins as a whole; all `NAME=VALUE` arguments on that line are taken; duplicate names on the line are ignored. Later `SetEnv` lines are ignored. |
| `UserKnownHostsFile`, `GlobalKnownHostsFile` | The first active directive wins, but takes **all** its whitespace-separated file names. `none` (alone) means no files. |
| `CanonicalDomains`, `LogVerbose`, `ChannelTimeout`, `PermitRemoteOpen`, `RevokedHostKeys` | First active directive wins, taking all its arguments. |
| `ProxyJump` and `ProxyCommand` | First-wins **across both**: whichever is obtained first blocks later instances of the other. Setting `ProxyJump` also sets `ProxyCommand` to `none`. *Verified:* `ProxyCommand none` in an earlier block blocks a later `ProxyJump`. |
| `RefuseConnection` | Takes effect immediately when encountered in an active section: OpenSSH exits. |
| `ClearAllForwardings` | First-wins flag; if true, all collected forwards are cleared at the end. |

### 5.5 `none` and other special values

- `none` clears or disables: `ProxyJump none`, `ProxyCommand none`, `IdentityFile none`, `IdentityAgent none`, `ControlPath none`, `RemoteCommand none`, `LocalCommand none`, `UserKnownHostsFile none`, `PKCS11Provider none`, `EscapeChar none`, `CanonicalDomains none`, `ChannelTimeout none`, `RevokedHostKeys none`. The comparison is case-insensitive for most of these.
- `IdentityAgent SSH_AUTH_SOCK` means "use the environment variable".

### 5.6 Algorithm list modifiers

`Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms` and `CASignatureAlgorithms` take a comma-separated list. A leading modifier changes the meaning:

| Prefix | Meaning |
|---|---|
| none | Replace the default list |
| `+` | Append to the default list |
| `-` | Remove the listed algorithms (wildcards allowed) from the default list |
| `^` | Put the listed algorithms at the head of the default list (not for `CASignatureAlgorithms`) |

Algorithm lists are first-wins as a whole. VaultCRT has no field for them; keep the string verbatim for the report.

## 6. `Host` patterns

- `Host` takes one or more patterns separated by **whitespace** (not commas; a comma is a literal character).
- `*` matches any string, including empty and including `/`. `?` matches exactly one character. There are no character classes.
- A pattern starting with `!` is negated. If **any** negated pattern matches, the whole `Host` line does not match, whatever the other patterns say.
- A line matches if at least one non-negated pattern matches and no negated pattern matches. So a line with only negated patterns never matches.
- **Matching is case-sensitive** (`match_pattern` without lowercasing). *Verified:* `Host K2` does not apply to destination `k2`.
- The matched string is the destination as given on the command line (`host_arg`), before `HostName` substitution, except on the final pass after canonicalization, where it is the canonical name (§7.4). For the importer, the destination **is** the alias being resolved.
- `Host *` matches everything.

Examples:

| Line | Matches |
|---|---|
| `Host web prod-web` | `web`, `prod-web` |
| `Host *.example.com` | `a.example.com`, but not `example.com` |
| `Host *.lan !nas.lan` | every `x.lan` except `nas.lan` |
| `Host !a !b` | nothing |
| `Host * !bastion` | everything except `bastion` |

## 7. `Match` blocks

### 7.1 Syntax

`Match` takes criteria. All criteria on the line must hold (AND). Criteria other than `all`, `canonical` and `final` take an argument, written either as the next word (`Match host *.example.com`) or joined with `=` (`Match host=*.example.com`). A leading `!` on a criterion negates it (`Match !host bastion`, or `!host=bastion`). `all` must stand alone, or appear right after `canonical` or `final`. At least one criterion is required.

### 7.2 Criteria

| Criterion | Argument | Matches when | Statically decidable by an importer? |
|---|---|---|---|
| `all` | none | Always | Yes |
| `canonical` | none | Only during the re-parse after hostname canonicalization | Only if `CanonicalizeHostname` is enabled for the alias; otherwise never |
| `final` | none | Only during the final pass (also requested by any non-negated `Match final`) | Yes, when simulating the final pass |
| `host` | pattern-list | Target host name **after** `HostName` substitution (or the canonical name on the final pass) | Yes, if the result has no runtime tokens |
| `originalhost` | pattern-list | Host name as typed on the command line (the alias) | Yes |
| `user` | pattern-list | Remote user name (configured `User`, else local user name) | Yes, if `User` is set; otherwise depends on the local account |
| `localuser` | pattern-list | Local user running ssh | Yes, if the local user name is known |
| `tagged` | pattern-list, or `""` for no tag | Tag set by a prior `Tag` directive (or `-P`) | Yes, using the `Tag` resolved so far |
| `version` | pattern-list | Local OpenSSH version string, e.g. `OpenSSH_10.6` (since 10.0) | Only against an assumed version; default: evaluate against `OpenSSH_10.6` and add an info entry |
| `sessiontype` | pattern-list of `shell`, `exec`, `subsystem`, `none` (since 10.0) | Requested session type | No (depends on how the session is used); assume `shell` for interactive VaultCRT sessions and add an info entry |
| `command` | pattern-list, or `""` (since 10.0) | Remote command requested, or subsystem name | No; assume `""` (interactive) and add an info entry |
| `localnetwork` | CIDR list (since 9.4) | Addresses of active local interfaces | No (depends on the network); treat as undecidable |
| `exec` | command | Command exits with status 0 | **Never.** The importer must not run commands |

Pattern-lists here are **comma-separated** lists of patterns with `*`, `?` and `!` negation; a negated match anywhere makes the list fail, and a list of only negations never succeeds. `host` and `originalhost` lists are matched **case-insensitively**; the other lists are case-sensitive.

`Match host` uses the host after `HostName` substitution: with `Host c2` / `HostName c2.example.com`, `Match host c2.example.com` matches and `Match originalhost c2` matches too (*verified*). On the first pass the substituted name is `HostName` with `%h` replaced by the alias.

### 7.3 Recommended importer policy for `Match`

1. Evaluate criteria that are statically known for the alias: `all`, `host`, `originalhost`, `user` (when `User` is known), `localuser`, `tagged`, `final`/`canonical` according to the pass.
2. For `version`, `sessiontype` and `command`, use the assumptions above and add an info entry naming the assumption.
3. If a block contains `exec` or `localnetwork`, treat the block as **undecidable**: do not apply it, and add a warning "Match <criteria> not evaluated". Still read `Include` lines inside an undecidable block, so that aliases declared there are discovered, but treat everything reached that way as conditional: do not apply its options, and list such aliases in the report as conditional. For a non-matching `Match` block, §8.3 applies unchanged.
4. `Match exec` is never executed, even in a preview.

### 7.4 Two passes: canonicalization and `Match final`

- After the first pass, if `CanonicalizeHostname` is `yes`/`always`, or any non-negated `Match final` was seen, OpenSSH parses all configuration files **again** with the final-pass flag.
- On the final pass, `Host` patterns and `Match host` are matched against the **canonical** host name (or, when canonicalization did not change the name, against `HostName`-substituted name). `Match final` and `Match canonical` become true.
- Values already obtained stay; the final pass only fills options still unset, and adds to accumulating lists (duplicates of `IdentityFile` and forwards are ignored, but `SendEnv` entries are appended again, *verified*: `SendEnv AA` appeared twice).
- Importer policy (assumption): run a second evaluation pass for an alias when the first pass saw a non-negated `Match final` or resolved `CanonicalizeHostname` to `yes`/`always`. Since the importer cannot do DNS canonicalization, use the `HostName`-substituted name as the final-pass host name and add an info entry if `CanonicalizeHostname` is enabled (the real canonical name could differ).

## 8. `Include`

### 8.1 Syntax

`Include` takes one or more path arguments. Each may contain:

- glob wildcards (`glob(7)`: `*`, `?`, `[...]`);
- `%` tokens (§9);
- `${VAR}` environment variables (since 9.9);
- `~` or `~user` prefixes, for **user** configuration files only. A `~` path in the system file is an error.

### 8.2 Path resolution

1. Expand tokens and environment variables.
2. If the path is not absolute and does not start with `~`, prefix `~/.ssh/` when included from a user configuration file, or `/etc/ssh/` (the compiled-in `SSHDIR`) when included from the system file. Relative paths are **not** relative to the including file's directory.
3. Expand `~`.
4. Expand globs. Matches are processed in **lexical order** (sorted by name, byte order).
5. A glob that matches nothing is not an error. A named file that does not exist is ignored too.

For an imported folder that is a copy of another machine's `~/.ssh`, relative `Include` paths should resolve against **that folder**, not the local `~/.ssh` (assumption; see Q3).

### 8.3 Context and nesting

- An included file starts in the context of the block that contains the `Include` line. Options at the top of the included file, before its first `Host`/`Match`, apply under the enclosing block's condition (*verified*).
- If the enclosing block is **inactive** for the destination, the included file is still parsed, but with a "never match" flag: `Host` and `Match` lines inside it cannot activate anything (*verified*: an `Include` inside a non-matching `Match` did not apply `Host q3` from the included file; likewise, `Host other` declared in a file included from inside `Host y` did not apply to `other`).
- After each included file, the active state of the including file is **restored** to what it was at the `Include` line. A `Host` line inside an included file does not change the block that follows the `Include` in the including file.
- Nesting: an included file may `Include` more files. OpenSSH allows depth up to **16** (`READCONF_MAX_DEPTH`) and aborts beyond that. VaultCRT's current parser stops at depth 8 and 64 files.
- Include loops terminate because of the depth limit. The importer must also keep a total file budget (for example 256 files) and skip non-regular files.

### 8.4 Security

- Never follow `Include` from pasted text.
- When importing a picked file, follow `Include` only if the user leaves "Follow Include directives" enabled (default on for local files).
- Resolve symlinks and refuse to read device files or FIFOs.
- `Match exec` inside included files is still never executed.

### 8.5 System configuration

OpenSSH reads `/etc/ssh/ssh_config` after the user file, so system settings only fill values the user file leaves unset. Distributions often ship `Include /etc/ssh/ssh_config.d/*.conf` there. Default importer policy (assumption): do **not** read the system file, because its values are machine-specific and often duplicate compiled-in defaults. Offer a checkbox "Also apply system ssh_config". When enabled, read it after the user file, resolve its relative includes against `/etc/ssh`, and do not turn `Host` aliases that appear **only** in system files into sessions.

## 9. Tokens, environment variables and `~`

### 9.1 Tokens

| Token | Meaning |
|---|---|
| `%%` | A literal `%` |
| `%C` | Hash of `%l%h%p%r%j` |
| `%d` | Local user's home directory |
| `%h` | Remote host name |
| `%i` | Local user ID |
| `%j` | Contents of `ProxyJump`, or empty (since 9.6) |
| `%k` | Host key alias, otherwise the original remote host name |
| `%L` | Local host name (short) |
| `%l` | Local host name including domain |
| `%n` | Original remote host name, as typed |
| `%p` | Remote port |
| `%r` | Remote user name |
| `%T` | Local tun/tap interface, or `NONE` |
| `%u` | Local user name |
| `%f`, `%H`, `%I`, `%K`, `%t` | Host-key details, only for `KnownHostsCommand` |

Which keywords accept which tokens:

| Keywords | Tokens |
|---|---|
| `CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `KnownHostsCommand`, `LocalForward`, `Match exec`, `RemoteCommand`, `RemoteForward`, `RevokedHostKeys`, `UserKnownHostsFile`, `VersionAddendum` | `%% %C %d %h %i %j %k %L %l %n %p %r %u` |
| `Hostname` | `%%` and `%h` only |
| `LocalCommand` | All tokens |
| `ProxyCommand`, `ProxyJump` | `%% %h %n %p %r` |
| `User` | Tokens **except** `%r` and `%C`, plus `${VAR}` |
| `SetEnv` values | Tokens, plus `${VAR}` |

An unknown token is an error at expansion time. Tokens are expanded at connection time, except in `Include` paths and `Match exec`, which are expanded while parsing.

Importer handling:

- `HostName`: expand `%%` → `%` and `%h` → alias at import time. Any other `%x` is kept verbatim with a warning.
- Other values: keep tokens as written, because VaultCRT stores paths and specs as text. Add an info entry "contains OpenSSH token %x". VaultCRT does not expand OpenSSH tokens at connect time (it only expands `~`), so convert `%d` to `~` in path fields (`%d/.ssh/id` → `~/.ssh/id`).

### 9.2 Environment variables

`${NAME}` is replaced by the environment variable. A missing variable is an error and the setting is ignored. Supported by `CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `KnownHostsCommand`, `UserKnownHostsFile`, `User`, `SetEnv`, and by `LocalForward`/`RemoteForward` only for Unix socket paths. `IdentityAgent` and `SecurityKeyProvider` also accept the legacy `$VAR` form.

Importer handling: keep `${NAME}` as written and add an info entry. Do not expand variables from the importer's own environment, which may differ from the user's.

### 9.3 Tilde

`~` and `~/` refer to the local user's home directory; `~user/` refers to another user's home. OpenSSH expands them when the file is used, for `CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `RevokedHostKeys` and `UserKnownHostsFile`. Keep `~/` in imported paths: VaultCRT expands `~/` when connecting and when opening logs.

## 10. Keyword catalog

Columns: **Type** (kind of value), **Default** (OpenSSH default), **Accum.** (accumulates across lines, §5.4), **Expand** (T = `%` tokens, E = `${VAR}`, ~ = tilde), **Mapping** (VaultCRT): **Mapped** = stored in a VaultCRT field; **Assumed** = stored through an assumed mapping that needs confirmation; **Report** = listed in the import report only; **Skip** = ignored.

### 10.1 Structure

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `Host` | patterns | — | — | — | Structure (§6, §11.1) |
| `Match` | criteria | — | — | — | Structure (§7) |
| `Include` | paths | — | — | T E ~ | Structure (§8) |
| `Tag` | string | unset | no | — | Used to evaluate `Match tagged` |
| `IgnoreUnknown` | pattern-list | unset | no | — | Honor when classifying unknown keywords |

### 10.2 Connection

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `HostName` | string | the alias | no | T (`%%`, `%h`) | **Mapped** → `host` |
| `Port` | 1–65535 | 22 | no | — | **Mapped** → `port` |
| `User` | string | local user name | no | T (not `%r`/`%C`) E | **Mapped** → `username` |
| `AddressFamily` | `any`/`inet`/`inet6` | `any` | no | — | Report |
| `BindAddress` | address | unset | no | — | Report |
| `BindInterface` | interface | unset | no | — | Report |
| `ConnectTimeout` | seconds or time format, `none` | system TCP timeout | no | — | **Mapped** → `ssh_connect_timeout_secs` |
| `ConnectionAttempts` | integer | 1 | no | — | Report |
| `IPQoS` | DSCP [DSCP] | `ef` / `none` | no | — | Report |
| `RefuseConnection` | message (since 10.1) | unset | no | — | Report + warning |

### 10.3 Authentication and identities

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `IdentityFile` | path or `none` | six default keys (§5.4) | **yes** | T ~ (E per man page) | **Mapped** (first entry) → `identity_file`; others Report |
| `CertificateFile` | path | none (implicit `<identity>-cert.pub`) | **yes** | T E ~ | **Mapped** (first entry) → `certificate_file` |
| `IdentitiesOnly` | yes/no | no | no | — | Report |
| `IdentityAgent` | path, `SSH_AUTH_SOCK`, `$VAR`, `none` | `SSH_AUTH_SOCK` | no | T E ~ | Report |
| `AddKeysToAgent` | no/yes/ask/confirm [time] | no | no | — | Report |
| `PreferredAuthentications` | comma list | `gssapi-with-mic,hostbased,publickey,keyboard-interactive,password` | no | — | **Assumed** → `auth_method` (§12.3) |
| `PubkeyAuthentication` | yes/no/unbound/host-bound | yes | no | — | **Assumed** → `auth_method` |
| `PasswordAuthentication` | yes/no | yes | no | — | **Assumed** → `auth_method` |
| `KbdInteractiveAuthentication` | yes/no | yes | no | — | **Assumed** → `auth_method` |
| `ChallengeResponseAuthentication`, `SKeyAuthentication`, `TISAuthentication` | aliases of `KbdInteractiveAuthentication` | — | no | — | As above |
| `DSAAuthentication` | alias of `PubkeyAuthentication` | — | no | — | As above |
| `KbdInteractiveDevices` | list | server list | no | — | Report |
| `NumberOfPasswordPrompts` | integer | 3 | no | — | Report |
| `HostbasedAuthentication` | yes/no | no | no | — | Report |
| `EnableSSHKeysign` | yes/no | no | no | — | Skip (system file only) |
| `GSSAPIAuthentication`, `GSSAPIDelegateCredentials` | yes/no | no | no | — | Report (Kerberos stub) |
| `PKCS11Provider` | path/`none` | none | no | — | Report (PKCS#11 stub) |
| `SmartcardDevice` | alias of `PKCS11Provider` | — | no | — | Report |
| `SecurityKeyProvider` | path/`$VAR` | internal | no | — | Report |
| `RequiredRSASize` | bits | 1024 | no | — | Report |
| `BatchMode` | yes/no | no | no | — | Report |
| `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes` obsolete alias) | algorithm list | OpenSSH default | no | — | `ssh_algorithms.pubkey` |
| `HostbasedAcceptedAlgorithms` (`HostbasedKeyTypes` obsolete alias) | algorithm list | OpenSSH default | no | — | Report |

### 10.4 Jump hosts and proxies

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `ProxyJump` | comma list of `[user@]host[:port]` or `ssh://` URIs, or `none` | none | competes with `ProxyCommand` | T | **Mapped** → `jump_hosts` (§12.4) |
| `ProxyCommand` | command or `none` | none | competes with `ProxyJump` | T | **Assumed** for `ssh -W` forms; otherwise Report (§12.5) |
| `ProxyUseFdpass` | yes/no | no | no | — | Report |

### 10.5 Port forwarding

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `LocalForward` | listen target | — | **yes** | T (socket paths: T E) | **Mapped** → `forwards` (TCP) |
| `RemoteForward` | listen [target] | — | **yes** | T (socket paths: T E) | **Mapped** → `forwards` (TCP with target) |
| `DynamicForward` | listen | — | **yes** (local list) | — | **Mapped** → `forwards` (TCP) |
| `ClearAllForwardings` | yes/no | no | no | — | **Mapped**: clears `forwards` |
| `GatewayPorts` | yes/no | no | no | — | **Assumed** (bind address) |
| `ExitOnForwardFailure` | yes/no | no | no | — | Report |
| `PermitRemoteOpen` | destinations / `any` / `none` | — | first line wins | — | Report |
| `StreamLocalBindMask` | octal | 0177 | no | — | Report |
| `StreamLocalBindUnlink` | yes/no | no | no | — | Report |

### 10.6 Keepalive and timeouts

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `ServerAliveInterval` | seconds | 0 | no | — | **Mapped** → `keepalive_secs` |
| `ServerAliveCountMax` | integer | 3 | no | — | Report |
| `TCPKeepAlive` (`KeepAlive` obsolete alias) | transport/yes/all/no | transport | no | — | Report |
| `ChannelTimeout` | `type=interval` list or `none` (since 9.6) | none | first line wins | — | Report |

### 10.7 Host key checking

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `StrictHostKeyChecking` | yes/accept-new/no/off/ask | ask | no | — | Report |
| `UserKnownHostsFile` | paths or `none` | `~/.ssh/known_hosts ~/.ssh/known_hosts2` | first line wins | T E ~ | Report |
| `GlobalKnownHostsFile` | paths or `none` | `/etc/ssh/ssh_known_hosts{,2}` | first line wins | — | Report |
| `HostKeyAlias` | string | unset | no | — | Report |
| `CheckHostIP` | yes/no | no | no | — | Report |
| `HashKnownHosts` | yes/no | no | no | — | Report |
| `NoHostAuthenticationForLocalhost` | yes/no | no | no | — | Report |
| `KnownHostsCommand` | command | none | no | T E | Skip (never execute) |
| `RevokedHostKeys` | paths | none | first line wins | T E ~ | Report |
| `UpdateHostKeys` | yes/no/ask | yes if default user known-hosts file | no | — | Report |
| `VerifyHostKeyDNS` | yes/no/ask | no | no | — | Report |
| `FingerprintHash` | md5/sha256 | sha256 | no | — | Report |
| `VisualHostKey` | yes/no | no | no | — | Report |
| `HostKeyAlgorithms` | algorithm list | OpenSSH default | no | — | Report |
| `CASignatureAlgorithms` | algorithm list | OpenSSH default | no | — | Report |

### 10.8 Session, terminal and environment

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `RequestTTY` | no/yes/force/auto | auto | no | — | Report |
| `RemoteCommand` | command or `none` | none | no | T | Report |
| `SessionType` | none/subsystem/default | default | no | — | Report |
| `SetEnv` | `NAME=VALUE` … | none | first line wins | T E | Report |
| `SendEnv` | names/patterns, `-pattern` removes | none | **yes** | — | Report |
| `EscapeChar` | char, `^X`, `none` | `~` | no | — | Report |
| `EnableEscapeCommandline` | yes/no (since 9.2) | no | no | — | Report |
| `LocalCommand` | command | none | no | T (all) | Skip (never execute) |
| `PermitLocalCommand` | yes/no | no | no | — | Report |
| `StdinNull` | yes/no | no | no | — | Report |
| `ForkAfterAuthentication` | yes/no | no | no | — | Report |
| `ObscureKeystrokeTiming` | yes/no/`interval:N` (since 9.5) | yes (20 ms) | no | — | Report |
| `LogLevel` | QUIET…DEBUG3 | INFO | no | — | Report |
| `LogVerbose` | patterns | none | first line wins | — | Report |
| `SyslogFacility` | facility | USER | no | — | Skip |
| `VersionAddendum` | text/`none` | none | no | T | Report |

### 10.9 Cryptography

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `Ciphers` | algorithm list | OpenSSH default | no | — | Report |
| `MACs` | algorithm list | OpenSSH default | no | — | Report |
| `KexAlgorithms` | algorithm list | OpenSSH default | no | — | Report |
| `RekeyLimit` | size [time] | cipher default, no time limit | no | — | Report |
| `Compression` | yes/no | no | no | — | Report |
| `WarnWeakCrypto` | yes/no/`no-pq-kex` (since 10.1) | yes | no | — | Report |

### 10.10 Multiplexing, X11, tunnels, canonicalization

| Keyword | Type | Default | Accum. | Expand | Mapping |
|---|---|---|---|---|---|
| `ControlMaster` | yes/ask/no/auto/autoask | no | no | — | Report |
| `ControlPath` | path/`none` | none | no | T E ~ | Report |
| `ControlPersist` | no/yes/time | no | no | — | Report |
| `ForwardAgent` | yes/no/path/`$VAR` | no | no | — | Report |
| `ForwardX11` | yes/no | no | no | — | Report |
| `ForwardX11Timeout` | time | 1200 s | no | — | Report |
| `ForwardX11Trusted` | yes/no | no | no | — | Report |
| `XAuthLocation` | path | `/usr/X11R6/bin/xauth` | no | — | Skip |
| `Tunnel` | yes/point-to-point/ethernet/no | no | no | — | Report |
| `TunnelDevice` | `local[:remote]` | any:any | no | — | Report |
| `CanonicalizeHostname` | yes/no/always | no | no | — | Report; triggers final pass (§7.4) |
| `CanonicalDomains` | domains | none | first line wins | — | Report |
| `CanonicalizeFallbackLocal` | yes/no | yes | no | — | Report |
| `CanonicalizeMaxDots` | integer | 1 | no | — | Report |
| `CanonicalizePermittedCNAMEs` | rules/`none` | none | no | — | Report |

### 10.11 Deprecated, unsupported and ignored keywords

| Keyword | OpenSSH behavior | Mapping |
|---|---|---|
| `Protocol` | Silently ignored | Skip |
| `Cipher`, `FallBackToRsh`, `GlobalKnownHostsFile2`, `RhostsAuthentication`, `UserKnownHostsFile2`, `UseRoaming`, `UseRsh`, `UsePrivilegedPort` | Deprecated; debug message, ignored | Skip (info) |
| `AFSTokenPassing`, `KerberosAuthentication`, `KerberosTGTPassing`, `RSAAuthentication`, `RhostsRSAAuthentication`, `CompressionLevel` | Unsupported; error message, but not fatal | Skip (info) |
| `IdentityFile2` | Obsolete alias of `IdentityFile` | As `IdentityFile` |
| `GSSAPIAuthentication`, `PKCS11Provider` etc. in builds without support | Unsupported | Report |

Any keyword not in `readconf.c`'s table is a "Bad configuration option" (fatal in OpenSSH) unless `IgnoreUnknown` matches it. The importer warns and ignores it.

### 10.12 Recent changes by release

| Release | Change |
|---|---|
| 7.3 | `Include`, `ProxyJump` |
| 8.7 | `SessionType`, `StdinNull`, `ForkAfterAuthentication` |
| 9.2 | `EnableEscapeCommandline` |
| 9.4 | `Tag`, `Match tagged`, `Match localnetwork` |
| 9.5 | `ObscureKeystrokeTiming` |
| 9.6 | Client `ChannelTimeout`, `%j` token |
| 9.7 | `ChannelTimeout` type `global` |
| 9.9 | `Include` expands environment variables and tokens |
| 10.0 | `Match version`, `Match sessiontype`, `Match command`; empty `tagged`/`command` allowed |
| 10.1 | `RefuseConnection` (client), `WarnWeakCrypto`; `Match !final` no longer triggers a second pass |
| 10.6 | Fractional seconds in `ChannelTimeout` |

## 11. Which `Host` blocks become sessions

### 11.1 Alias selection

1. Collect every pattern that appears on a `Host` line in the entry file and in every file reached through `Include`. Then keep only aliases for which the declaring `Host` line can be active: a `Host` line inside an included file is active for an alias only if the block that contained the `Include` is active for that alias (§8.3). An alias whose only declarations sit in never-active includes is still listed in the report as "declared but unreachable" and not imported.
2. A pattern is **concrete** if it contains none of `*`, `?` and does not start with `!`. Only concrete patterns become sessions.
3. Each distinct concrete alias becomes exactly one session, even if it appears on several `Host` lines (*verified*: repeated `Host k1` blocks merge with first-wins). Comparison is case-sensitive, like OpenSSH matching, so `Web` and `web` are two different aliases and two sessions.
4. `Host a b c` with several concrete aliases creates three sessions, `a`, `b` and `c`, each resolved separately. They share the block's options, but later wildcard blocks may give them different values.
5. Wildcard patterns (`*.example.com`, `web?`, `*`) and negated patterns never become sessions. Their options still apply to concrete aliases that match them.
6. Aliases that OpenSSH would reject as destinations are skipped with a warning: those starting with `-`, those containing whitespace or control characters, and those containing any of the characters `'` `"` `$` `\` `;&<>|(){},`. `ssh` refuses such host names ("hostname contains invalid characters").
7. Aliases are kept in order of first appearance.
8. `Match` blocks never create sessions, because they do not name an alias.

Session name = the alias, exactly as written.

### 11.2 Resolving one alias

For each selected alias `A`, compute the effective configuration the way `ssh A` would, using §4–§9:

1. Start with an empty result.
2. Walk the entry file, following `Include` in place. Track the active flag: true at the start; set by each `Host` line (does any pattern list match `A`, §6) or `Match` line (§7).
3. For each option line in an active section, apply §5: first-wins for scalars, accumulation for accumulating keywords.
4. If a final pass is needed (§7.4), walk everything again with final-pass rules.
5. Fill OpenSSH defaults only where the mapping needs them (§12).

The result is the **effective** configuration of `A`. It already includes everything from `Host *`, earlier global lines, wildcard blocks and `Match all`.

### 11.3 `Host *` and global defaults versus VaultCRT's `Default`

Options before the first `Host`/`Match`, `Host *` blocks and `Match all` blocks act as defaults for every alias, much like SecureCRT's `Default` session. There are three possible mappings:

| Option | Behavior | Assessment |
|---|---|---|
| A. Flatten | Store each session's full effective values as its own overrides | Simple and faithful; sessions are independent of later Default edits; duplicates values |
| B. Import globals into `SessionTree.default_session` | Change the tree-wide Default | **Not recommended by default**: it changes every existing VaultCRT session |
| C. Folder defaults + sparse overrides (recommended) | Put imported sessions in a target folder (default name `ssh_config`). Compute the effective values of the global defaults (resolve a name that matches only global blocks, e.g. a generated alias that matches no concrete or wildcard block). Store those as the folder's `defaults`. Each session stores only the values where its effective configuration differs from the folder defaults | Mirrors SecureCRT-style inheritance; keeps sessions readable |

Recommended: **C**, with these rules:

- Compare effective values, not source lines. A session that sets `User ops` while `Host *` also sets `User ops` stores nothing for `username`.
- `host` is always stored per session (it defaults to the alias, which differs per session).
- Lists (`forwards`, `jump_hosts`) are compared as whole lists. If a session's effective list equals the folder default list, leave it unset. If it differs, store the session's full effective list.
- **Cancelling inherited values.** If global defaults set a jump and one alias says `ProxyJump none`, the session must end up with no jumps. Because of the `effective_jump_entries` fallback (§2), store `jump_hosts = [Spec { spec: "none" }]` for that session: the list is non-empty, so no fallback happens, and `resolve_jump_chain` ignores `none` specs. Do not rely on an empty list. The same applies to `forwards`: an explicit empty list works, because `SessionOverride.forwards = Some(vec![])` replaces the inherited list with an empty one.
- If the target folder already has `defaults`, do not overwrite them; fall back to A for that import and add an info entry.
- Offer "Flatten imported sessions" in the preview for users who prefer A.

## 12. Field mapping algorithms

### 12.1 Host, port, user

- `host` = `HostName` after `%%`/`%h` expansion (§9.1). If `HostName` is unset, `host` = the alias.
- `port` = `Port` if set, else 22. An invalid port is a warning in OpenSSH (fatal); the importer warns and treats it as unset.
- `username` = `User` if set, else leave unset so VaultCRT uses the local user name at connect time (same as OpenSSH's default). Tokens in `User` are kept with an info entry.

### 12.2 Identity files

1. Collect the accumulated `IdentityFile` list for the alias.
2. If the list is empty: leave `identity_file` unset (OpenSSH tries its default keys, and VaultCRT tries its own defaults/agent).
3. Otherwise take the first entry that is not `none`. Convert a leading `%d/` to `~/`. Store it in `identity_file`.
4. If the first entry is `none`, leave `identity_file` unset and add an info entry "IdentityFile none".
5. If more than one entry exists, add an info entry listing the extra paths (report only).
6. The first `CertificateFile` → `certificate_file`. `IdentitiesOnly`, `IdentityAgent`, `AddKeysToAgent`: report only.
7. If the path ends in `.pub`, keep it (OpenSSH accepts public key files to select agent keys) and add an info entry.

### 12.3 Authentication method

`IdentityFile` alone never changes `auth_method`. The method is left unset (inherit, normally `Auto`); an Auto session with a key file tries that key first, then keyboard-interactive if the server offers it, then a password.

Only `PreferredAuthentications` and `PasswordAuthentication no` change it:

- `PreferredAuthentications`: take the supported methods in list order (`publickey`, `keyboard-interactive`, `password`), dropping `password` when `PasswordAuthentication no`. The first one decides: `publickey` → `PublicKey` with an identity file, otherwise `Agent`; `keyboard-interactive` → `KeyboardInteractive`; `password` → `Password`. When that is `PublicKey` and `password` also appears, the method is left unset, because Auto already does key-then-password. A list with no supported method warns and leaves it unset.
- `PasswordAuthentication no` without `PreferredAuthentications` → `PublicKey` with an identity file, otherwise `Agent`.
- `PubkeyAuthentication`, `KbdInteractiveAuthentication` and `IdentitiesOnly` do not change the method.

### 12.4 `ProxyJump`

Syntax of one hop: `[user@]host[:port]`, or `[user@][ipv6]:port` with brackets, or an `ssh://[user@]host[:port]` URI. Multiple hops are separated by commas, **without spaces** (*verified*: `a, b` is "Invalid ProxyJump"). The hops are visited left to right, so the list is already outermost first.

Algorithm, for the effective `ProxyJump` value of alias `A`:

1. If `ProxyCommand` was obtained before any `ProxyJump`, ignore `ProxyJump` (§5.4) and go to §12.5.
2. If unset, or `none` (case-insensitive): no jumps. Apply the cancelling rule of §11.3 if the folder defaults have jumps.
3. Split on commas. For each hop:
   1. Strip an `ssh://` prefix; drop a trailing `/` if present.
   2. Parse user, host and port.
   3. If the host equals (case-sensitively) the alias of an imported session and the hop's user and port are each unset or equal to that session's, emit `JumpHostEntry::Session { session_id }` of that session.
   4. Otherwise emit `JumpHostEntry::Spec { spec }` with the hop normalized to `[user@]host[:port]`. If the host names an imported alias but the hop overrides user or port, use `Spec`, because a `Session` reference cannot carry overrides, and add a warning. At connect time a `Spec` is resolved against `~/.ssh/config`, not against the imported session. **Current behavior (alpha.15):** unless `preferences.resolve_inline_jumps_via_ssh_config` is on (off by default), step 4 does not keep an inline `Spec`. The hop becomes a jump-host session in the top-level `Imported jump hosts` folder, and the importing session links to it (see §19.1 item 14). While that preference is off, connect time also does not apply a destination's `ProxyJump` from `~/.ssh/config`.
   5. If the host names an alias that exists but was not imported (for example skipped), use `Spec` and add an info entry.
4. Store the list in `jump_hosts`. Do not set the legacy `proxy_jump`.
5. Do **not** flatten: if the referenced jump session has its own `ProxyJump`, VaultCRT follows it at connect time through `resolve_jump_chain`, which matches OpenSSH (the jump host's own config applies when connecting to it).
6. Cycles (A → B → A, A → A): import all sessions; keep the links; add a warning "jump cycle". VaultCRT reports the cycle at connect time. Optionally drop the link that closes the cycle (Q6).

Note: OpenSSH does not apply the destination's other options to jump hosts; each jump uses its own alias configuration. `Session` references behave the same way.

### 12.5 `ProxyCommand`

`ProxyCommand` runs an arbitrary command. The importer never runs it. Conversion rules:

1. `ProxyCommand none`: no proxy and no jump (it also blocks later `ProxyJump`).
2. Recognize jump-equivalent forms, after collapsing runs of blanks:
   - `ssh -W %h:%p <jump>`, `ssh -W [%h]:%p <jump>`, `ssh -W %h:%p -- <jump>`
   - the same with an absolute path to ssh (`/usr/bin/ssh`)
   - extra ssh options that do not change the destination are allowed only if they are harmless (`-q`); anything else → not convertible.
   - `<jump>` may be `[user@]host` and may be followed by `-p <port>`.
   Treat a convertible command as `ProxyJump <jump>` and apply §12.4. Add an info entry "ProxyCommand converted to jump".
3. `nc %h %p` or `ncat %h %p` (direct connection) → no jump; info entry.
4. Any other command (for example `nc -X connect -x proxy:8080 %h %p`) → import without jump; warning "ProxyCommand not imported: <command>".

### 12.6 Port forwards

OpenSSH takes **two whitespace-separated arguments** for `LocalForward`/`RemoteForward` (listen, target) and one for `DynamicForward`. Internally it joins the two with `:` and splits the result into colon-separated fields, where a field in `[...]` is literal (used for IPv6). A field containing `/` is a Unix socket path.

Field layouts (listen, target):

| Keyword | Form | Meaning |
|---|---|---|
| `LocalForward` | `port host:hostport` | bind loopback:`port` (or all interfaces if `GatewayPorts yes`) → `host:hostport` from the remote side |
| `LocalForward` | `bind:port host:hostport` | bind `bind:port` |
| `LocalForward` | `[::1]:port [2001:db8::1]:hostport` | IPv6 in brackets |
| `LocalForward` | `port /path/sock` | forward to a remote Unix socket (report only) |
| `LocalForward` | `/path/sock host:hostport` or `/path/sock /path2` | local Unix socket listener (report only) |
| `RemoteForward` | `port host:hostport` | remote loopback:`port` → `host:hostport` from the local side |
| `RemoteForward` | `bind:port host:hostport` | remote bind `bind:port` |
| `RemoteForward` | `port` (no target) | remote dynamic (SOCKS) forward (report only) |
| `RemoteForward` | `0 host:hostport` | server allocates the port (store `bind_port = 0` with an info entry, or report only; Q7) |
| `DynamicForward` | `port` or `bind:port` | local SOCKS proxy |
| `DynamicForward` | `/path/sock` | Unix socket SOCKS listener (report only) |

Conversion:

1. Parse listen and target as above. Strip brackets from IPv6 addresses.
2. If any part is a Unix socket path → report only, warning "Unix socket forward not imported".
3. Bind address omitted → `127.0.0.1`, unless `GatewayPorts yes` applies (local and dynamic forwards only) → `0.0.0.0` (assumed). Bind `*` or empty → `0.0.0.0`. `localhost` stays `localhost`.
4. Ports must be 0–65535; local and dynamic listen ports must not be 0.
5. `enabled = true`. `ssh_config` has no way to disable a single forward.
6. Keep the order in which forwards were collected: local and dynamic forwards in their shared order, then... OpenSSH keeps two lists (local+dynamic, and remote). Store in collection order across all three keywords, which preserves the file order.
7. Remove exact duplicates (OpenSSH does).
8. If `ClearAllForwardings yes` is effective → `forwards = []` (explicit empty list if folder defaults have forwards).

Current parser gaps to avoid repeating: `forward()` in `crates/net/src/ssh_config.rs` takes the listen port from the text after the last `:`, so it cannot tell a socket path from a port reliably, drops `RemoteForward port` without a target silently, and maps `*` to `0.0.0.0` (fine) but keeps bracket handling only for the outer brackets.

### 12.7 Keepalive

- `ServerAliveInterval N` → `keepalive_secs = N`. `0` → `0` (disabled).
- Not set → inherit (VaultCRT default 30; OpenSSH default 0). This difference means an imported session with no `ServerAliveInterval` gets VaultCRT's 30 s keepalive rather than none (Q4).
- `ServerAliveCountMax` other than 3 → report only (VaultCRT fixes the maximum at 3).
- `TCPKeepAlive` → report only (socket-level keepalive, different mechanism).

### 12.8 Everything else

Keywords marked Report in §10 are listed in the import report per session, as "not imported: Keyword value". Group identical messages. Deprecated/unsupported keywords produce one info entry per file, not per session.

## 13. Warnings, skips and report

Severity levels: **error** (input unreadable), **warning** (data lost or changed), **info** (harmless note).

| Condition | Level | Behavior |
|---|---|---|
| Entry file does not exist or is unreadable | error | Abort with a message |
| Entry file larger than the size limit | error | Abort |
| Leading BOM | warning | Strip; note OpenSSH would reject it |
| Invalid UTF-8 | warning | Decode lossily |
| Unclosed quote, missing argument, bad value, extra arguments | warning | Ignore the line or value; continue |
| Unknown keyword | warning | Ignore; mention `IgnoreUnknown` if relevant |
| Deprecated/unsupported keyword | info | Ignore |
| Included file missing (named explicitly) | info | Skip |
| Include depth or file budget exceeded | warning | Stop following further includes |
| Include skipped (pasted text or disabled) | info | Note that included files were not read |
| `Match exec` / `localnetwork` block | warning | Not evaluated |
| Assumed `Match` criteria (`version`, `sessiontype`, `command`) | info | State the assumption |
| `CanonicalizeHostname` enabled | info | Final pass simulated without DNS |
| Alias with invalid characters | warning | Skip alias |
| Wildcard-only `Host` lines | info | Count; no sessions |
| Extra `IdentityFile` entries, `CertificateFile` | info | Report only |
| `ProxyCommand` not convertible | warning | Import without jump |
| Jump cycle | warning | Keep links (or drop, Q6) |
| Unix socket forward, remote dynamic forward | warning | Report only |
| `RefuseConnection` effective | warning | Session imported; OpenSSH would refuse |
| Report-only keywords present | info | Grouped list |

The report lists: entry file, files read through `Include`, counts of aliases found, sessions imported, sessions skipped, `Session` jump links, `Spec` jumps, forwards imported, and all messages with file, line and session name.

**Merge policy:** import is non-destructive, as in the SecureCRT importer. Imported nodes go into the chosen target folder. If a session with the same name already exists there, keep both by suffixing ` (imported)`, or follow the framework's conflict policy from #7. Jump links to aliases whose names got a suffix still point to the imported session by UUID.

## 14. Worked examples

> Constructed examples. Host names use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32) and `example.com`.

### 14.1 Multi-file input

`~/.ssh/config`:

```sshconfig
# global before any Host
ServerAliveInterval 60

Include conf.d/*.conf

Host bastion
    HostName bastion.example.com
    User ops
    IdentityFile ~/.ssh/id_bastion
    IdentityFile ~/.ssh/id_backup

Host web
    HostName 10.0.0.10
    User deploy
    Port 2222
    ProxyJump bastion
    LocalForward 8080 localhost:80
    LocalForward 127.0.0.1:5433 [2001:db8::5]:5432

Host db
    HostName 10.0.1.20
    ProxyJump ops@bastion:2200,web
    DynamicForward 1080
    RemoteForward 9000 localhost:3000

Host *.internal
    User internal

Match host db
    ServerAliveInterval 15

Host * !bastion
    ProxyJump none

Host *
    User defaultuser
    IdentityFile ~/.ssh/id_default
```

`~/.ssh/conf.d/legacy.conf`:

```sshconfig
Host legacy
    HostName 192.0.2.50
    ProxyCommand ssh -W %h:%p bastion
    Compression yes
```

### 14.2 Resolution

- Aliases: `bastion`, `web`, `db`, `legacy`. `*.internal` is wildcard-only; `Host * !bastion` and `Host *` create no sessions.
- Included file is read at the `Include` line, before `Host bastion`.
- `bastion`: `Host * !bastion` does not match; `Host *` gives `User defaultuser`, but `User ops` came first. Identity files: `id_bastion`, `id_backup`, `id_default` (accumulated). No jump.
- `web`: `ProxyJump bastion` in `Host web` is obtained first, so the later `ProxyJump none` in `Host * !bastion` is ignored. The jump stays `bastion`. `ServerAliveInterval 60` from the top.
- `db`: `ProxyJump ops@bastion:2200,web`. `Match host db` would set `ServerAliveInterval 15`, but the global `ServerAliveInterval 60` at the top comes first, so it stays 60.
- `legacy`: `ProxyCommand` converts to jump `bastion`; `Host * !bastion` sets `ProxyJump none` later, but `ProxyCommand` was obtained first and blocks later `ProxyJump`, so the jump stays.

### 14.3 Result (folder defaults mode C)

Target folder `ssh_config`. Global defaults (an alias matching only global blocks): `username = defaultuser`, `keepalive_secs = 60`, no jumps (`Host * !bastion` → `ProxyJump none` applies to such a name unless it is `bastion`), identity `~/.ssh/id_default` (from `Host *`). Folder `defaults`: { username: defaultuser, keepalive_secs: 60, identity_file: ~/.ssh/id_default }.

- Session `bastion`: overrides { host: bastion.example.com, username: ops, identity_file: ~/.ssh/id_bastion }. Info: additional IdentityFile ~/.ssh/id_backup, ~/.ssh/id_default.
- Session `web`: overrides { host: 10.0.0.10, username: deploy, port: 2222, jump_hosts: [ Session { bastion } ], forwards: [ Local 127.0.0.1:8080 → localhost:80, Local 127.0.0.1:5433 → 2001:db8::5:5432 ] }.
- Session `db`: overrides { host: 10.0.1.20, jump_hosts: [ Spec { "ops@bastion:2200" } (info: alias bastion with user/port override), Session { web } ], forwards: [ Dynamic 127.0.0.1:1080, Remote 127.0.0.1:9000 → localhost:3000 ] }. Username inherits `defaultuser`.
- Session `legacy`: overrides { host: 192.0.2.50, jump_hosts: [ Session { bastion } ] }. Info: ProxyCommand converted to jump; Compression yes not imported.

Flattened chain at connect time for `db`: `web`'s own jump `bastion` is followed first, so the full path is `ops@bastion:2200` → bastion → web → db.

### 14.4 Match example

```sshconfig
Host app
    HostName app.example.com

Match originalhost app
    User appuser

Match exec "test -f ~/.on-vpn"
    User vpnuser

Match final
    Port 2200
```

Result: `app` gets `username = appuser` (statically true). The `Match exec` block is not evaluated; warning. `Match final` triggers the final pass, and `Port 2200` is still unset after the first pass, so `port = 2200`.

## 15. Edge cases and expected behavior

| # | Case | Expected |
|---|---|---|
| E1 | `Port=2222`, `Port = 2222`, `Port= 2222` | All set port 2222 |
| E2 | `Port= =2222` | Warning; value ignored |
| E3 | Keyword in mixed case (`hOsTnAmE`) | Recognized |
| E4 | `"Host" web` (quoted keyword) | Treated as `Host web` |
| E5 | Single-quoted value `User 'a b'` | `a b` |
| E6 | `"a b"c` | `a bc` |
| E7 | Backslash escapes `a\ b`, `\"` | Space kept; quote kept |
| E8 | Unrecognized escape `k\#1` | Both characters kept |
| E9 | Unclosed quote | Warning; line ignored |
| E10 | Trailing comment `Port 22 # main` | Comment ignored |
| E11 | `#` inside quotes | Literal |
| E12 | `ProxyCommand ssh -W %h:%p j # note` | Comment kept as part of the command |
| E13 | `ProxyJump j # note` | Comment cut |
| E14 | CRLF line endings | Parsed normally |
| E15 | UTF-8 BOM | Stripped with warning |
| E16 | Trailing backslash at end of line | Not a continuation; argument error |
| E17 | `Host Web` and alias `web` | Different; `Host Web` does not apply to `web` |
| E18 | `Host a b c` | Three sessions |
| E19 | Same alias on several `Host` lines | One session; first-wins per keyword |
| E20 | `Host !a !b` | Never matches; no sessions |
| E21 | `Host *.example.com` only | No session |
| E22 | Options before any `Host` | Apply to all aliases |
| E23 | `IdentityFile` in alias block and in later `Host *` | Both accumulated; first stored, second reported |
| E24 | `IdentityFile none` first | `identity_file` unset; info |
| E25 | `SendEnv -X` after `SendEnv X` | Removed (report only) |
| E26 | Second `SetEnv` line | Ignored (first line wins) |
| E27 | `ProxyCommand none` before later `ProxyJump` | No jump |
| E28 | `ProxyJump a, b` (space after comma) | Invalid; warning; no jump |
| E29 | `ProxyJump ssh://ops@j:2200` | Normalized to `ops@j:2200`; `Spec` |
| E30 | `ProxyJump` to imported alias with `user@` | `Spec`, info |
| E31 | `ProxyJump none` while folder defaults have jumps | `jump_hosts = [Spec { "none" }]` |
| E32 | Jump cycle | Warning |
| E33 | `LocalForward 8080 localhost:80` | Local 127.0.0.1:8080 → localhost:80 |
| E34 | `LocalForward [::1]:8080 [2001:db8::1]:80` | bind ::1, target 2001:db8::1 |
| E35 | `LocalForward /tmp/a.sock /tmp/b.sock` | Report only; warning |
| E36 | `RemoteForward 9000` | Remote dynamic; report only |
| E37 | `RemoteForward 0 localhost:22` | bind_port 0 (Q7) |
| E38 | `DynamicForward /tmp/s.sock` | Report only |
| E39 | `ClearAllForwardings yes` | No forwards |
| E40 | Duplicate forward lines | Stored once |
| E41 | `Include conf.d/*.conf` | Files read in lexical order |
| E42 | Relative `Include` | Relative to `~/.ssh` (or the imported folder, Q3) |
| E43 | `Include` loop | Stopped by depth limit; warning |
| E44 | `Include` inside `Host web` with leading options in the included file | Options apply only to `web` |
| E45 | `Include` inside a non-matching block, included file declares `Host x` | `x` not activated through that include |
| E46 | Options after `Include` in the including file | Still in the block that held the `Include` |
| E47 | `Match all` | Applied to all aliases |
| E48 | `Match host` against `HostName` value | Uses substituted host name |
| E49 | `Match exec` | Never executed; warning |
| E50 | `Match final` | Final pass simulated |
| E51 | `HostName %h.example.com` | host = alias + `.example.com` |
| E52 | `HostName %%h` | host = `%h` |
| E53 | Unknown keyword | Warning; ignored |
| E54 | `UseRoaming yes` | info; ignored |
| E55 | `RefuseConnection "msg"` | Session imported; warning |
| E56 | Alias starting with `-` or containing `,` | Skipped with warning |
| E57 | Pasted text with `Include` | Include not followed; info |
| E58 | Name collision in target folder | Keep both (` (imported)` suffix) |

## 16. Fixture list (for tests)

Create synthetic fixtures under `crates/core/tests/fixtures/ssh_config/`. Do not commit real users' configs.

| Fixture | Contents | Expected outcome |
|---|---|---|
| `basic.conf` | Three concrete aliases, `HostName`/`Port`/`User` | 3 sessions with mapped fields |
| `separators.conf` | `=` forms, mixed case, quoted keyword | Parsed as §4.3 |
| `quotes.conf` | Double and single quotes, escapes, escaped spaces | Values per §4.3 |
| `comments.conf` | Trailing comments, `#` in quotes, comments on rest-of-line keywords | Per §4.3 and §4.4 |
| `crlf-bom.conf` | CRLF and BOM | Parsed; BOM warning |
| `errors.conf` | Unclosed quote, bad port, unknown keyword, extra args | Warnings; other lines imported |
| `first-wins.conf` | Repeated keywords, repeated `Host` blocks | First value wins; one session per alias |
| `multi-alias.conf` | `Host a b c` | 3 sessions sharing options |
| `wildcards.conf` | `*.x`, `web?`, `!neg`, `* !neg` | No sessions from wildcards; options applied |
| `case.conf` | `Host Web` and `Host web` | Two sessions; case-sensitive matching |
| `globals.conf` | Options before first Host, `Host *` at end | Folder defaults + sparse overrides (§11.3) |
| `identity-multi.conf` | Several `IdentityFile`, `none`, `%d` paths, `CertificateFile` | First stored; others reported |
| `jump-alias.conf` | `ProxyJump` to imported alias | `JumpHostEntry::Session` |
| `jump-chain.conf` | `ProxyJump a,b`, nested jumps | Ordered entries; not flattened |
| `jump-spec.conf` | `user@host:port`, IPv6 brackets, `ssh://` URI | `Spec` entries |
| `jump-none.conf` | `ProxyJump none` after global jump | Cancelling entry (§11.3) |
| `jump-cycle.conf` | A ↔ B | Warning |
| `proxycommand.conf` | `ssh -W %h:%p j`, `nc -X connect ...`, `none` | Converted / warning / no jump |
| `forwards.conf` | Local, remote, dynamic, IPv6, bind `*`, duplicates | Mapped per §12.6 |
| `forwards-socket.conf` | Unix socket forwards, `RemoteForward port` | Report only, warnings |
| `forwards-clear.conf` | `ClearAllForwardings yes` | No forwards |
| `include/` | Entry file + `conf.d/*.conf`, nested include | All aliases; lexical order |
| `include-context/` | Include inside `Host` and inside non-matching block | Context rules §8.3 |
| `include-loop/` | Files including each other | Bounded; warning |
| `match.conf` | `Match all`, `host`, `originalhost`, `user`, `exec`, `final` | Per §7.3–§7.4 |
| `tokens.conf` | `HostName %h...`, `%%`, tokens in paths, `${VAR}` | Per §9 |
| `keepalive.conf` | `ServerAliveInterval`, `ServerAliveCountMax` | §12.7 |
| `legacy.conf` | `Protocol`, `UseRoaming`, `RhostsRSAAuthentication` | info; ignored |
| `report-only.conf` | `RemoteCommand`, `SetEnv`, `Ciphers +...`, `StrictHostKeyChecking` | Report entries, nothing stored |

## 17. Implementation notes

- Suggested layout: `import::ssh_config::lex` (lines → directives), `import::ssh_config::tree` (files + Include → ordered directive stream with block conditions), `import::ssh_config::resolve` (per-alias evaluation, §11.2), `import::ssh_config::map` (effective config → `SessionOverride`, jumps, forwards), `import::report`.
- Keep file access abstract (map of path → bytes plus a directory listing callback) so tests and pasted text do not touch the real filesystem.
- Passes: (1) read all files and build the directive stream, collecting concrete aliases; (2) create session nodes with UUIDs and an alias → UUID index; (3) resolve each alias; (4) link jumps; (5) compute folder defaults and sparse overrides.
- Where `ssh -G` is available, differential tests can compare the importer's effective values with `ssh -G -F <fixture> <alias>` for the mapped keywords. Do not require `ssh` for the test suite.
- Preview first: compute the full result and report without modifying `SessionTree`.
- Never execute commands found in the configuration.

### 17.1 Round-trip with the exporter (#8)

- The exporter writes one `Host <alias>` block per SSH2 session, using the session name as alias. Names that are not valid aliases (spaces, wildcards, leading `-`) must be sanitized deterministically; record the mapping in the export summary.
- Imported sessions whose overrides were sparse should export only their effective non-default values, or export folder defaults as a leading `Host *` block. Either way, re-import must give the same effective configuration.
- `JumpHostEntry::Session` exports as `ProxyJump <alias of the referenced session>`; `Spec` exports as written. Re-import converts alias references back to `Session` links if the referenced alias is exported too.
- Forwards export as `LocalForward [bind:]port host:port` etc. Use brackets for IPv6.
- `keepalive_secs` always exports as `ServerAliveInterval`, including `0`, so a disabled keepalive round-trips.
- The #8 acceptance test re-parses the export with `vaultcrt_net::ssh_config`, whose limits are listed in §3. Keep exported syntax within: double quotes only, no trailing comments on value lines, `Include` not needed, no `Match`.
- Round-trip is **not** lossless for report-only keywords: they are not stored, so they cannot be exported. Document that in the export summary if the original file is kept.

## 18. Open questions

- **Q1.** Should `Match version` be evaluated against `OpenSSH_10.6`, against the local `ssh -V`, or treated as undecidable? *Implementation note:* still open. `Match` blocks are not evaluated at all today (section 19.1).
- **Q2.** Should `Match sessiontype`/`Match command` assume interactive `shell` sessions, or be treated as undecidable? *Implementation note:* still open; same as Q1.
- **Q3.** For an imported folder copied from another machine, should relative `Include` paths resolve against that folder instead of the local `~/.ssh`? *Implementation note:* partly answered by the implementation: relative `Include` paths are resolved against the imported file's own folder when the target exists there, otherwise against `~/.ssh`. A folder cannot be chosen as the source, only a file.
- **Q4.** Keepalive: map `ServerAliveInterval` to `keepalive_secs`, and should an absent `ServerAliveInterval` import as `0` (OpenSSH default) instead of inheriting VaultCRT's 30 s? *Implementation note:* answered in alpha.15. `ServerAliveInterval` maps to `keepalive_secs`, and an absent value inherits.
- **Q5.** Adopt the assumed `auth_method` mapping (§12.3) or always report authentication keywords? *Implementation note:* answered in alpha.15. Only `PreferredAuthentications` and `PasswordAuthentication no` change `auth_method` (§12.3).
- **Q6.** Jump cycles: keep links and let connect-time resolution fail, or drop the closing link at import? *Implementation note:* the implementation keeps the links; cycles are reported after merge as `jump host chain problem` warnings.
- **Q7.** `RemoteForward 0 ...` (server-allocated port): store `bind_port = 0` or report only? *Implementation note:* the importer rejects listen port 0, so `RemoteForward 0 ...` is dropped silently.
- **Q8.** Should report-only keywords be preserved somewhere (for example a per-session "unmapped options" list) so a later export can restore them?
- **Q9.** Folder defaults mode C versus flattening: which should be the default in the import dialog? *Implementation note:* the implementation flattens (mode A); the dialog has no flatten/folder-defaults option.
- **Q10.** Should system `/etc/ssh/ssh_config` ever be applied by default on systems where it sets non-default values?

## 19. Current implementation: differences and suspected bugs

How `crates/core/src/import/ssh_config.rs`, `crates/core/src/import/mod.rs` and `crates/core/src/export/ssh_config.rs` differ from §4–§13 and §17.1. Items marked **Fixed (alpha.15)** were resolved in alpha.15.

### 19.1 Import

1. **`Match` blocks are ignored silently.** Their options, including `Match all`, never apply, and no warning is produced. §7.3 asks for evaluation of static criteria or a warning.
2. **Ignored keywords are mostly not reported.** A few per-session warnings exist since alpha.15, but most dropped keywords (`ProxyCommand`, `Match`, socket forwards, unknown keywords) disappear without a trace. §12.8 and §13 ask for report entries.
3. **Lexing gaps remain:** single quotes, backslash escapes and trailing `#` comments are not handled (§4.3). A trailing comment on `Host` adds its words as patterns.
4. `HostName`: every `%h` is replaced, and `%%` is not handled (`%%h` is wrong, E52).
5. **Fixed (alpha.15).** `IdentityFile` no longer sets `auth_method`; Auto tries the stored key first and falls back to keyboard-interactive or password.
6. **Fixed (alpha.15) — jump hops.** Hops are parsed into user, host and port. `bastion:2222` keeps its port as an inline hop when it differs, and `user@bastion` links to the imported `bastion` when the user matches.
7. **Fixed (alpha.15).** `ProxyJump` alias lookup at merge is case-sensitive.
8. **Fixed (alpha.15).** `ssh://` ProxyJump URIs are normalized.
9. `Include`: depth limit 8 rather than 16; no token expansion; an `Include` inside a block that does not match is still read, and aliases declared there become sessions (§8.3, E45).
10. Values are stored flat on each session (mode A); no folder defaults (mode C, §11.3).
11. **Partly fixed (alpha.15).** `ServerAliveInterval`, `CertificateFile`, `ForwardAgent`, `ConnectTimeout`, `PreferredAuthentications` and `PasswordAuthentication` are imported. Still not imported: `ProxyCommand`, `ClearAllForwardings`, `GatewayPorts` and the other authentication keywords.
12. **Fixed (alpha.15) — algorithms.** `Ciphers`, `MACs`, `KexAlgorithms` and `HostKeyAlgorithms` map to `ssh_algorithms`. First occurrence wins, including `Host *` defaults. A plain list replaces the defaults. `+`, `-` and `^` are applied to VaultCRT's modern default list and the result is stored as an explicit list. `*` and `?` wildcards expand to the matching supported algorithms, legacy ones included, in VaultCRT's order. Unsupported names are dropped with a warning. Legacy names (`aes*-cbc`, `hmac-sha1*`, SHA-1 Diffie-Hellman, `ssh-rsa`, `ssh-dss`) are kept (changed later in alpha.15; they were dropped at first); when a stored list names any, the session's per-session `allow_legacy_ssh_algorithms` is set to true and one warning names the legacy algorithms kept; if nothing usable remains, or a modifier changes nothing, the list stays inherited. `PubkeyAcceptedAlgorithms` (and its deprecated alias `PubkeyAcceptedKeyTypes`) was added in alpha.16 and maps to `ssh_algorithms.pubkey` with the same rules; `CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms` remain unmapped.
13. **Fixed (alpha.15) — `SetEnv`.** The first `SetEnv` line maps to `environment.set`; later lines are ignored, as in OpenSSH. Invalid names or values are skipped with a warning. Secret-looking names are imported with a warning. `SendEnv` maps to `environment.send` (see item 21).
14. **Changed (alpha.15) — unmatched inline hops.** A hop that links to no imported session now becomes a jump-host session in the top-level `Imported jump hosts` folder, with the host as written and the hop's port (22 if omitted) and user if given, and the importing session links to it. One session per unique user, host and port, shared by every session that uses it and reused on re-import. This includes hops that name an imported alias but override its user or port. If the preference `resolve_inline_jumps_via_ssh_config` is on (off by default), the hop stays an inline spec and is resolved through `~/.ssh/config` at connect time, as before.

### 19.2 Export and round trip

12. **Fixed (alpha.15) — keepalive on round trip.** The importer reads `ServerAliveInterval`, and the exporter writes it even when it is 0.
13. **Fixed (alpha.15).** Export → import no longer forces `auth_method = PublicKey`. Other explicit methods are not exported, so they come back as the default.
17. The exporter does not write `CertificateFile`, `ForwardAgent`, `ConnectTimeout`, emulation, logging or logon actions; these have no `ssh_config` equivalent or are not mapped.
18. Dynamic forwards with SOCKS5 username/password are exported without credentials, with a warning.
19. Sessions whose values contain control characters or a double quote are skipped, together with sessions that jump through them, and listed in `skipped`.
20. **Added (alpha.15).** The exporter writes non-empty `ssh_algorithms` lists as `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms` (added in alpha.16), and `environment.set` as one `SetEnv` line (values with spaces are quoted). Export, import and compare round-trips in a unit test. `allow_legacy_ssh_algorithms` itself is not exported, but it does not need to be: re-importing a list that names legacy algorithms turns the setting on again, so legacy lists round-trip (unit tested).
21. **Added (alpha.15) — `SendEnv`.** `SendEnv` arguments accumulate across matching lines in order into `environment.send`. An argument starting with `-` removes earlier collected entries that match the pattern after the `-` (entries are matched as written, so `-LC_*` removes `LC_*` and `LC_ALL`). Invalid entries are skipped with a warning, and secret-looking entries are kept with a warning. The exporter writes `environment.send` as one `SendEnv` line; round trip is unit tested.

## Appendix A. Sources

OpenSSH is BSD-licensed (see `LICENCE` in the source tree). Behavior is described in our own words; no code is copied.

Version used: **OpenSSH 10.6p2**, tag [`V_10_6_P2`](https://github.com/openssh/openssh-portable/tree/d449e662b6b8b8cb20e852d8084c269af1c5e8f1), commit `d449e662b6b8b8cb20e852d8084c269af1c5e8f1` (tag date 2026-11-04). It was the newest tag in `openssh/openssh-portable` when this document was written.

| File | Permalink | Used for |
|---|---|---|
| `ssh_config.5` | [ssh_config.5](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/ssh_config.5) | Keyword meanings, defaults, PATTERNS, TOKENS, ENVIRONMENT VARIABLES, FILES |
| `readconf.c` | [readconf.c](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/readconf.c) | Keyword table and aliases, line parsing, first-wins and accumulation, `Host`/`Match` evaluation, `Include`, forwards, `ProxyJump`, defaults |
| `readconf.h` | [readconf.h](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/readconf.h) | Flags and limits |
| `misc.c` | [misc.c](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/misc.c) | `argv_split` quoting/escapes, `strdelim` separator handling, percent/dollar expansion |
| `match.c` | [match.c](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/match.c) | `*`/`?` matching, pattern lists, negation, case handling |
| `ssh.c` | [ssh.c](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/ssh.c) | Order of config files, final pass and canonicalization, `IdentityFile none` |
| `pathnames.h` | [pathnames.h](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/pathnames.h) | Default key file names and config paths |
| Release notes | [openssh.com/releasenotes](https://www.openssh.com/releasenotes.html) | Release in which keywords and `Match` criteria were added (§10.12) |

VaultCRT sources consulted at `45e874c`: `crates/core/src/config.rs`, `crates/core/src/traits.rs`, `crates/net/src/ssh_config.rs`, `crates/net/src/ssh/session.rs`, `crates/app/src/app.rs`, `FEATURES_IN_PROGRESS.md` (#7, #8).

Behavioral checks were run with `ssh -G` from OpenSSH 10.0p2 (Debian). Rules that changed after 10.0 (for example client `RefuseConnection`, added in 10.1) were taken from the 10.6p2 sources only.
