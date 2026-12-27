# SecureCRT Import Definition

**Purpose.** This is the living reference for how VaultCRT reads and converts SecureCRT session data: the `Config/Sessions` `.ini` folder tree (plus `Default.ini`, `Global.ini`, `SSH2.ini`) and the single-file XML produced by SecureCRT's *Tools → Export Settings*. It is the implementation spec for backlog item **#7 Extensible Profile Import (Type 1 — SecureCRT Profiles)**. It is meant to be self-contained: an implementer who reads only this file should be able to build the importer.

**Status.** Living reference. The SecureCRT importer was implemented in alpha.8 (#7); the support-status table below records what the alpha.15 importer actually does. Sections 1–17 describe the format and the intended behavior; where the implementation differs, the status table says so. Originally written from a review of MIT-licensed open-source SecureCRT parsers, importers and converters, plus real SecureCRT `.ini`/`.xml` files found in public repos that were used only as format evidence. Source repos and reviewed commits are in [Appendix A](#appendix-a-sources). Code from those projects is **not** copied here; behavior is described in our own words. Nothing in this document authorizes decrypting saved passwords.

**See also.** [ssh_config-import-definition.md](ssh_config-import-definition.md), the companion spec for #7 Type 2 (OpenSSH `ssh_config`). [`profile-definition.md`](profile-definition.md) describes the VaultCRT session schema these imports map into.

**Maintenance.** When the importer lands, when a new SecureCRT version or a real sample changes what we know, or when a feature moves between *Supported*, *Partial*, *Not implemented* and *Skipped*, update the support-status table and add a line to the revision history in the same commit.

## Revision history

| Date | Revision | Summary |
|---|---|---|
| 2026-12-22 | 0.1 | Initial version from the MIT-licensed source review (25 MIT repos) and format evidence from real SecureCRT 7.x–9.6.x exports. All import features are *Planned*. |
| 2026-12-22 | 0.1.1 | Added a "See also" link to the new `ssh_config` import definition. No content changes. |
| 2026-12-27 | 0.2 | Alpha.14: support-status table rewritten against the importer implemented in alpha.8 (`crates/core/src/import/securecrt.rs`, `mod.rs`) as of `e8906db`; added §19 (implementation differences and suspected bugs); marked open questions the implementation touches. |
| 2026-12-27 | 0.3 | Alpha.15: XML `<dword>` read as decimal; `Z:` lists and XML `<array>` parsed; V2/V3 local and reverse forward tables imported; top-level `Default_*` templates skipped; keepalive and color scheme mapped. Status table and §19 updated. |
| 2026-12-27 | 0.4 | Alpha.15 released (`v0.1.0-alpha.15`). Status table now lists the algorithm lists and environment variables imported since alpha.15, and says that a disabled `Idle NO-OP Check` inherits VaultCRT's 30 s keepalive. |

## VaultCRT import support status

Status as of alpha.15. The SecureCRT importer shipped in alpha.8 (#7) as `crates/core/src/import/securecrt.rs`, with the shared merge logic in `crates/core/src/import/mod.rs` and the dialog `crates/app/src/import_dialog.rs`.

Legend: **Supported** = implemented as specified in this document (tests noted where they exist); **Partial** = implemented, but differently from or less completely than this document specifies; **Not implemented** = not built; the specified behavior is still the target; **Skipped** = deliberately not imported.

| Area | Key / feature | Specified behavior | Status in current code |
|---|---|---|---|
| Container | `Sessions/` `.ini` tree | Walk recursively; folders become VaultCRT folders | **Supported.** `read_dir_nodes` walks recursively (depth limit 32), keeps nested folders, and lists folders before sessions, each sorted by file name. A single session `.ini` file can also be imported; it uses a `Default.ini` beside it, if present. Symlinked folders are followed once per canonical path, so loops end with a warning. Files over 1 MiB are skipped (single files: error). Tested (`imports_folder_tree_with_defaults_jumps_and_password_warning`, `symlink_loops_in_folder_import_terminate`, `oversized_ini_and_xml_files_are_rejected`). |
| Container | XML export (`<VanDyke version="3.0">`) | Read the `Sessions` key | **Supported.** `parse_xml_export` finds the `Sessions` key and rebuilds the folder tree; `__FolderData__` keys are ignored. Files over 10 MiB are rejected. `<dword>` values are parsed as decimal only (no hex fallback); invalid values are treated as absent. `<array>` elements are read as lists of their `<string>` children. Tested (`imports_xml_export`, `xml_arrays_empty_single_and_multi`). |
| Container | `.zip` of either format | Accept | **Not implemented.** Only folders, `.ini` files and `.xml` files are accepted. |
| Encoding | UTF-8 BOM, CRLF | Strip BOM; accept CRLF/LF; tolerate UTF-16 | **Partial.** UTF-8 BOM stripped; CRLF/LF accepted; UTF-16**LE** (BOM `FF FE`) decoded. UTF-16BE (BOM `FE FF`) is not detected. Invalid UTF-8 is decoded lossily without a warning. |
| Encoding | `S:` / `D:` / `Z:` / `B:` typed lines | Parse per §4.2 | **Partial.** `parse_ini` reads `S:`, `D:` (hex) and also `A:`. `Z:` is read per §4.2: a hex count followed by that many item lines, stopping early at the next typed line. `Z:` and XML `<array>` share `IniMap::list`. Tested (`ini_z_lists_empty_single_and_multi`). `B:` blobs keep only the header text. Key names are matched case-sensitively; a duplicate key: last wins. |
| Structure | `__FolderData__.ini` | Ignore as a session | **Supported** (case-insensitive). Ordering lists are not used. |
| Structure | Top-level `Default.ini` | Becomes `SessionTree.default_session` overrides (diff mode, §8) | **Partial.** `Default.ini` (or XML `Sessions/Default`) is used only as a fallback for keys a session does not define; its values are copied into each session's overrides (flat). `SessionTree.default_session` is never changed, and no diff against it is made. |
| Structure | `Default_*` templates | Not sessions; skip | **Supported.** Top-level `Default_*.ini` files and top-level XML `Default_*` session keys are skipped and listed in the import summary's skipped items. A nested `Default_x` is imported as a session. A `Default_*.ini` picked directly as a single file is still imported. Tested (`skips_top_level_protocol_templates_only`). |
| Structure | `Is Session` = 0 | Not a session; skip | **Not implemented.** The key is not read. |
| Structure | Nested folders, `Default.ini` inside a subfolder | Preserve; subfolder `Default.ini` is a real session | **Supported** for `.ini` trees. In XML, a top-level `Default` is skipped, as intended. |
| Names | Filename escape tokens (`[SLASH]`, `[PIPE]`, …) | Decode for display (§4.4) | **Not implemented.** The file stem is used as the session name unchanged. |
| Protocol | `Protocol Name` = SSH2 / Telnet / Raw / Local Shell | Map to Ssh2 / Telnet / Raw / LocalShell | **Supported** for these four (plus `telnets` → Telnet and `local` → LocalShell). Missing → SSH2. |
| Protocol | Serial | Skip with warning until serial support lands | **Partial.** Not recognized; imported as SSH2 with the warning `protocol "serial" is not supported; imported as SSH2`. |
| Protocol | SSH1, RLogin, RDP, TAPI, Telnet/SSL | Skip session with warning | **Partial.** The session is **not** skipped: SSH1 and every other unknown protocol are imported as SSH2 with a warning. |
| Connection | `Hostname`, `Username` | Map to `host`, `username` | **Supported.** Empty values are left unset. |
| Connection | `[SSH2] Port`, Telnet/Raw `Port` | Map to `port` with protocol default fallback | **Partial.** SSH2 reads `[SSH2] Port`. Telnet reads `[TELNET] Port` and Raw reads `[RAW] Port`; a plain `Port` key is not read. Missing/invalid → protocol default for Telnet/Raw (23), inherited for SSH2. Ports above 65535 are ignored. |
| Auth | `Identity Filename V2` / `Identity Filename` | Map to `identity_file` after placeholder/suffix handling (§9.4) | **Partial.** V2, else the older name, stored exactly as written. `::rawkey`/`::rawcert` suffixes, `.pub`, `capi::` and `${VDS_*}` placeholders are not handled. |
| Auth | `Use Global Public Key` + `SSH2.ini` global key | Use the global key | **Not implemented.** `SSH2.ini` and the XML `SSH2` key are not read. |
| Auth | `SSH2 Authentications V2` | Map to `auth_method` (§9.5) | **Partial.** Not read. `auth_method` = `PublicKey` when `Use Identity File` ≠ 0 and an identity file is set; otherwise inherited. |
| Auth | `Credential Title` | Report only | **Skipped** in effect: ignored silently. |
| Secrets | `Password`, `Password V2`, `Session Password Saved` | Never decrypt; warn | **Supported** for `Password V2`, `Password` and `Password V2 Encrypted` (warning, value never used). `Session Password Saved` is not checked. Tested. |
| Jump hosts | `Firewall Name` = `Session:<path>` | Resolve to `JumpHostEntry::Session` (§10) | **Partial.** Only used when `Use Firewall` ≠ 0. The `Session:` prefix is matched **case-sensitively**. `merge_bundle` resolves the path case-insensitively, falls back to a unique leaf name, then to an existing session with that leaf name. Differences from §10.1: a missing target is kept as a raw `Spec` with a warning (not dropped); the target's protocol is not checked; cycles are kept and only reported after merge (`jump host chain problem`). |
| Jump hosts | `Firewall Name` = named firewall/proxy | Warn; import without jump | **Supported** when `Use Firewall` ≠ 0 (warning `firewall "<name>" is not a session jump host; not imported`). |
| Forwards | `Port Forward Table V2`/`V3` | Local and dynamic forwards (§11) | **Supported.** V3 is used when it has entries, otherwise V2. Each key uses its own layout (§11.1, §11.2); a V3 entry must start with a numeric flag. Entries are split on `\|` before the listen field's comma is handled. IPv6 brackets are removed. Malformed entries are skipped with a warning. Non-loopback `-L`/`-D` binds keep `allow_non_loopback = false` and warn. Tested (`imports_v2_local_dynamic_and_reverse_forwards`, `imports_v3_forwards_and_skips_malformed_entries`). |
| Forwards | `Reverse Forward Table V2`/`V3` | Remote forwards | **Supported.** Imported as Remote forwards after the local table, with the same layout rules. `socks` entries in a reverse table are skipped with a warning. |
| Terminal | `Emulation`, `Enable Xterm-256color` | Map to `Emulation` (§12.1) | **Partial.** `vt100`, `vt220`, `linux`, `xterm`, `xterm-256color`/`xterm256` map directly; others warn and inherit. `VT102`, `ANSI`, `VT320` are not mapped. `Enable Xterm-256color` is not read. |
| Terminal | `Normal Font v2` / `Mac Normal Font v2` | Decode family and point size (§12.2) | **Not implemented** (blobs not decoded). Instead, plain `Font Name` and `Font Size` keys are read if present; size is the absolute value, accepted for 6–96 and clamped. |
| Terminal | `Scrollback` | Map to `scrollback_lines` | **Supported.** |
| Terminal | `Color Scheme` | Map by name | **Supported** for built-in schemes: matched case-insensitively; `<None>`, `System Color Scheme` and empty inherit; unknown names warn and inherit. Custom schemes in `sessions.toml` are not matched. |
| Keepalive | `Idle NO-OP Check`, `Idle NO-OP Timeout` | Map to `keepalive_secs` | **Partial.** For SSH2 sessions, `Idle NO-OP Check` = 1 sets `keepalive_secs` to `Idle NO-OP Timeout` (60 if missing or 0). `Idle NO-OP Check` = 0, SecureCRT's default, inherits VaultCRT's keepalive (30 s unless a parent sets another value) instead of disabling it. Other protocols are left unchanged. |
| Algorithms | `Cipher List`, `MAC List`, `Key Exchange Algorithms`, `Host Key Algorithms` | Map to `ssh_algorithms` | **Supported** for SSH2 sessions, keeping SecureCRT's order. `Host Key Algorithms` is imported only when `Use Global Host Key Algorithms` is 0. Unsupported names are dropped with a warning. Legacy names are kept, and a stored list that names any of them sets the session's `allow_legacy_ssh_algorithms` to true, with a warning. If nothing usable remains, the list stays inherited. See §19.3 item 19. |
| Environment | `Environment Variables`, `SSH2 Environment Variables` | Map to `environment.set` | **Partial.** SecureCRT stores SSH environment variables globally in `Global.ini`, which a Sessions export does not include. A session or `Default.ini` list with either name is imported when present; secret-looking names are imported with a warning. `environment.send` is not set. See §19.3 item 20. |
| Logging | `Log Filename V2` / `Log Filename`, `Start Log Upon Connect`, `Log Timestamp Each Line` | Map to `logging` (§12.4) | **Partial.** Template copied as written (no `${VDS_*}` expansion or token translation). `auto_start` from `Start Log Upon Connect`. `append` = false only when `Log Mode` = 0. `timestamp_lines` is always false; `Log Timestamp Each Line` is not read. |
| Logon | Login scripts | Warn when enabled | **Partial.** Warns `login script skipped` only when a key containing "login script" exists **and** `Login Script V3` is non-empty. `Use Login Script` and V4 are not checked. VaultCRT now has `logon_actions`, but nothing is converted into them. |
| Extras | `Description` | Report only | **Skipped** in effect: ignored silently. |
| Extras | Keymaps, button bars, printing, SFTP tab dirs, X11, `Enable Agent Forwarding` | Out of scope | **Skipped** in effect: ignored silently. `forward_agent` now exists on sessions but is not imported. |
| Extras | XML `Files` key | Report count | **Skipped** in effect: ignored silently; nothing written. |
| Merge | Duplicates in the target folder | Non-destructive | **Supported.** `DuplicatePolicy`: Skip (default), Rename (`name (2)`, `name (3)`), Overwrite (keeps the id). Folders with the same name are reused. Preview checkboxes deselect sessions. |

**Summary.** Implemented: container walking, XML structure and decimal dwords, `Z:` and `<array>` lists, encoding basics, `Default_*` template skipping, protocol/host/port/user, identity file path, password skipping, session jump hosts, V2/V3 local and reverse forwards, scrollback, color scheme and merge policies. Partial: `Default.ini` handling, unsupported protocols (imported as SSH2 instead of skipped), jump resolution details and keepalive. Not implemented: `.zip`, filename escape tokens, global public key and font blobs.

---

## 1. Scope and inputs

The importer accepts one of:

1. **A SecureCRT configuration folder.** Either the `Config` folder or its `Sessions` subfolder. Typical locations:
   - Windows: `%APPDATA%\VanDyke\Config\Sessions\`; older versions use `%APPDATA%\VanDyke\SecureCRT\Config\Sessions\`. The location can be overridden by the registry value `HKCU\Software\VanDyke\SecureCRT` → `Config Path`.
   - macOS: `~/Library/Application Support/VanDyke/SecureCRT/Config/Sessions/`.
   - Linux: `~/.vandyke/SecureCRT/Config/Sessions/`.
   - Portable installs: `<install>\Data\Settings\VanDyke\Config\Sessions\`.
   Beside `Sessions` sit `Global.ini`, `SSH2.ini` and usually a `Firewalls` folder.
2. **A single XML export** from *Tools → Export Settings* (Windows) or the equivalent on other platforms.
3. **A `.zip`** containing either of the above. Some exporters and sync tools ship zipped configs.

The importer is **read-only** on all sources, never decrypts secrets, and is pure Rust (per #7).

Output: a list of imported nodes (folders and sessions with sparse `SessionOverride`s), proposed changes to `SessionTree.default_session`, and an import report (counts plus warnings). Nothing is written until the user confirms the preview.

## 2. VaultCRT target model (summary)

From `crates/core/src/config.rs` and `crates/core/src/traits.rs`:

- **`SessionConfig`**: the fully resolved settings of one session. Fields: `protocol: ProtocolKind`, `host: String`, `port: u16`, `username: String`, `emulation: Emulation`, `color_scheme: String`, `font_family: Option<String>`, `font_size: f32`, `scrollback_lines: usize` (default 10 000), `auth_method: AuthMethod`, `identity_file: Option<String>`, `proxy_jump: Option<String>` (legacy single spec), `jump_hosts: Vec<JumpHostEntry>`, `keepalive_secs: u64` (default 30), `credential_ref: Option<String>`, `forwards: Vec<PortForward>`, `log_file: Option<String>`, `logging: SessionLogConfig`.
  Defaults: Ssh2, port 22, emulation Xterm256Color, color scheme "TernaryShell Dark".
- **`JumpHostEntry`**: `Session { session_id: Uuid }`, a reference to a saved SSH2 session, or `Spec { spec: String }`, a raw ProxyJump destination. The chain is ordered outermost hop first. `SessionTree::resolve_jump_chain` expands it at connect time and detects cycles.
- **`PortForward`**: `kind: ForwardKind` (`Local`, `Remote`, `Dynamic`), `bind_host` (default `127.0.0.1`), `bind_port`, `target_host`, `target_port`, `enabled` (default true).
- **`SessionLogConfig`**: `file_template: Option<String>`, `auto_start`, `append` (default true), `timestamp_lines`. VaultCRT template tokens: `%Y %M %D %h %m %s`, `%H` = host, `%S` = session name.
- **`SessionOverride`**: the sparse form of `SessionConfig`, with every field an `Option`. `apply_onto(base)` overlays the `Some` fields. Note: setting `protocol` without `port` resets the port to that protocol's default, so an importer that overrides the protocol and wants a non-default port must set both.
- **`SessionNode`**: `Folder { id, name, defaults: SessionOverride, children }` or `Session { id, name, overrides: SessionOverride }`.
- **`SessionTree`**: `default_session: SessionConfig`, `roots: Vec<SessionNode>` and more. `resolve_session` merges `default_session`, then each ancestor folder's `defaults` from the root down, then the session's own `overrides`.
- **`ProtocolKind`**: `Ssh2`, `Telnet`, `Raw`, `LocalShell`, `Mock`, `Serial` (deferred stub).
- **`Emulation`**: `Vt100`, `Vt220`, `Linux`, `Xterm`, `Xterm256Color`.
- **`AuthMethod`**: `Auto`, `Password`, `PublicKey`, `Agent`, `KeyboardInteractive`, `KerberosGssapi` (stub), `Pkcs11` (stub).
- **Fields added after this summary was written** (still in `crates/core/src/config.rs`): `foreground_color`, `background_color`, `highlight_set`, `logon_actions` (expect/send automation), `allow_legacy_ssh_algorithms`, `reuse_auth_on_jump_hosts`, `certificate_file` (OpenSSH user certificate), `ssh_connect_timeout_secs`, `auto_reconnect` / `auto_reconnect_max_attempts`, `forward_agent`, and Telnet/Raw `anti_idle` settings. `PortForward` also has `allow_non_loopback` and optional SOCKS5 username/password fields; `SessionLogConfig` also has `strip_ansi_from_logs` and `.cast` recording settings. The SecureCRT importer sets none of these; imported sessions inherit them.

## 3. Conceptual model of SecureCRT storage

- Every session is one `.ini` file. Its path relative to `Sessions`, without the `.ini` extension, is the session's **path**, for example `Production/web01`. VanDyke's own scripts name sessions this way, with `/` separators.
- Folders are directories. A folder may contain `__FolderData__.ini`, which holds UI state: `Is Expanded`, `Folder List` and `Session List`. The lists are colon-separated names in display order, for example `S:"Session List"=192.168.10.143:Default:192.168.10.145:`. It holds **no** session settings.
- **Session files are full copies, not sparse overrides.** When SecureCRT creates a session it copies the current `Default.ini` lines and then applies the user's changes. A real session file therefore contains ~300 settings, most identical to `Default.ini`. Inheritance is "copy at creation time": editing `Default.ini` later does not change existing sessions. Folder-level defaults were **not observed** in any sample or MIT source.
- `Sessions/Default.ini` is the default-session template. `Default_RDP.ini`, `Default_LocalShell.ini` and `Default_Serial.ini` are per-protocol templates. Only these **top-level** names are templates. A file named `Default.ini` inside a subfolder is a normal session (the user named it "Default").
- `Firewall Name` is how SecureCRT expresses a jump host (a "dependent session firewall") or a proxy. See §10.
- The XML export flattens the same data into nested `<key>` elements. Folders become `<key>` elements that contain only other `<key>` elements. Sessions become `<key>` elements that contain setting elements and `<dword name="Is Session">1</dword>`.

## 4. `.ini` format

### 4.1 Encoding and line endings

- Files are UTF-8 and normally start with the BOM `EF BB BF`. Every real sample examined had it. Strip a leading BOM.
- Lines end with CRLF. Accept LF and a missing final newline too.
- Some MIT importers also accept UTF-16LE/BE input (detected by BOM `FF FE` / `FE FF`) and decode it to text before parsing. Treat that as optional tolerance. If UTF-16 is not supported, reject the file with an "unsupported encoding" error for that file and continue.
- Invalid UTF-8: decode lossily (replacement character) and warn. Do not abort the import.

### 4.2 Grammar

Line-oriented. Key names are double-quoted and may contain spaces, brackets and punctuation, for example `[SSH2] Port`, `Identity Filename V2`, `Port Forward Table V3`.

```ebnf
file          = [ bom ] , { line } ;
bom           = U+FEFF ;
line          = typed_line | continuation | blank | unknown ;
newline       = "\r\n" | "\n" ;

typed_line    = string_line | dword_line | array_header | binary_header ;
string_line   = 'S:"' , key , '"=' , text , newline ;
dword_line    = 'D:"' , key , '"=' , hex8 , newline ;
array_header  = 'Z:"' , key , '"=' , hex_count , newline , { array_item } ;
array_item    = " " , text , newline ;            (* exactly `count` items *)
binary_header = 'B:"' , key , '"=' , hex_size , newline , { binary_line } ;
binary_line   = " " , { hex_byte , " " } , newline ;   (* bytes until `size` bytes read *)

continuation  = " " , text , newline ;           (* belongs to the preceding Z:/B: header *)
blank         = [ "\r" ] , "\n" ;
key           = { character - '"' } ;
text          = { character - ( "\r" | "\n" ) } ;  (* may be empty *)
hex8          = 8 * hex_digit ;
hex_count     = 1..8 * hex_digit ;              (* normally 8 *)
hex_size      = 1..8 * hex_digit ;              (* byte size, normally 8 *)
hex_digit     = "0".."9" | "a".."f" | "A".."F" ;
hex_byte      = 2 * hex_digit ;
```

Rules:

1. **`S:`** is a string. The value is everything after the first `=` that follows the closing quote, so values may contain `=`, `:` and `|`. The value may be empty (`S:"Hostname"=`).
2. **`D:`** is a 32-bit unsigned integer written as **hexadecimal**, usually 8 digits, for example `D:"[SSH2] Port"=00000016` = 22 and `D:"Scrollback"=0000c350` = 50 000. Parse it as hex. If it is not valid hex, warn and treat the key as absent.
3. **`Z:`** is a list of strings. The header value is the **hex** item count. The next `count` lines are items, and each starts with exactly one leading space, which is removed. For example:
   ```
   Z:"Login Script V4"=00000002
    03:8d63...
    03:8d63...
   ```
   `Z:"Port Forward Table V3"=00000000` has no items. An item may itself be empty (a line with only a space).
4. **`B:`** is a binary blob. The header value is the **hex byte size** (for example `B:"Normal Font v2"=00000060` = 96 bytes). The following lines start with one space and hold space-separated hex bytes, wrapped at about 32 bytes per line. Concatenate bytes until `size` bytes have been read. Stop early, with a warning, at the next typed line or at end of file.
5. **Unknown or malformed lines** (no type prefix, a missing `:"`, or a continuation with no header) are ignored with a debug-level note. They never abort the file.
6. Keys are matched **case-insensitively** and stored under a normalized lowercase name. If a key appears twice, the later occurrence wins.
7. Some older files use different key names for the same setting (`Identity Filename` vs `Identity Filename V2`, `Log Filename` vs `Log Filename V2`). Prefer the `V2` name when both exist.
8. A few MIT parsers wrongly read `D:` values as decimal, or accept a `0x` prefix. No real file uses decimal or `0x` in `D:`. Do not add decimal fallback for `.ini` files.

### 4.3 Session vs template vs metadata files

For each `.ini` file found while walking `Sessions`:

| File | Rule |
|---|---|
| `__FolderData__.ini` (any folder, case-insensitive) | Metadata. Not a session. Optionally read `Session List`/`Folder List` for ordering. |
| `Default.ini` directly in `Sessions/` | Default template → basis for `SessionTree.default_session`. Not a session node. |
| `Default_*.ini` directly in `Sessions/` (`Default_RDP`, `Default_LocalShell`, `Default_Serial`) | Protocol template. Skip. |
| `Default.ini` in a subfolder | Real session named `Default`. |
| Any other `*.ini` | Session. |
| Non-`.ini` files | Ignore. |

If a file has `D:"Is Session"=00000000`, treat it as not a session and skip it. Most session files carry `D:"Is Session"=00000001`, but some minimal files omit it. Absence does not mean "not a session".

### 4.4 Session and folder names (filename escaping)

Session names may contain characters that are illegal in file names. VanDyke's own sample scripts escape them in file names as follows:

| Character | File-name token |
|---|---|
| `:` | `-` |
| `/` | `[SLASH]` |
| `\` | `[BKSLASH]` |
| `*` | `[STAR]` |
| `?` | `[QUESTION]` |
| `"` | `[QUOTE]` |
| `<` | `[LT]` |
| `>` | `[GT]` |
| `\|` | `[PIPE]` |

Recommended behavior: use the file stem as the node name. Replace the bracket tokens with their characters for display. **Do not** reverse the `:` → `-` substitution, because a real `-` is indistinguishable. In XML exports the `<key name>` attribute carries the name as displayed. Whether XML keeps the bracket tokens is unverified (open question Q4).

Windows file systems are case-insensitive, so two sessions cannot differ only by case within one folder.

## 5. XML export format

### 5.1 Structure

- The root is `<VanDyke version="3.0">`, optionally preceded by an XML declaration and a UTF-8 BOM. Real exports are indented with tabs. Line endings may be CRLF.
- An optional `<string name="Product Version">Version 9.6.3 (x64 build 3599) ...</string>` sits at the top. Record it in the report.
- Top-level keys seen: `Security` (passphrase settings), `Global`, `Sessions`, `Commands`, `SCRTMenuToolbarV3`, `SSH2` (global SSH settings, equivalent to `SSH2.ini`), `FileTypes`, `Files`, `License`. There may also be a `Credentials` key for shared credentials. Only `Sessions` and `SSH2` matter for import.
- `<key name="Sessions">` contains one `<key>` per top-level session or folder. Nesting follows the folder tree.
- A **session key** contains setting elements and normally `<dword name="Is Session">1</dword>`. A **folder key** contains only child `<key>` elements, and may include `<key name="__FolderData__">`.
- `Default` and `Default_*` appear as session keys directly under `Sessions`, for example `<key name="Default">`, `<key name="Default_LocalShell">`, `<key name="Default_RDP">`. Apply the §4.3 rules to them.
- `<key name="Files">` holds `File 0`, `File 1`, … entries, each with a `Path` string (often `${VDS_CONFIG_PATH}\...`) and a `Contents` binary. These are known-host and key files. Do not write them anywhere.

### 5.2 Setting elements

| XML element | `.ini` equivalent | Value encoding |
|---|---|---|
| `<string name="K">text</string>` or `<string name="K"/>` | `S:"K"=text` | Text. XML entities (`&amp; &lt; &gt; &quot; &apos;`) must be unescaped. Empty when self-closing. |
| `<dword name="K">22</dword>` | `D:"K"=00000016` | **Decimal** in real exports (for example `6000`, `38400`, `4294967293` = 0xFFFFFFFD). See rule below. |
| `<array name="K"><string>item</string>…</array>` or `<array name="K"/>` | `Z:"K"=count` + items | Each child `string` is one list item. |
| `<binary name="K">f2 ff ff …</binary>` | `B:"K"=size` + hex lines | Space-separated hex bytes. |

**DWORD base.** Two MIT projects parse XML `<dword>` as hexadecimal, and at least one accepts either. Real SecureCRT 9.x exports use decimal: values such as `6000` (XServer Port) and `4294967293` cannot be hex-only readings of the same setting, and `22` for `[SSH2] Port` would be 34 if read as hex. **Rule:** parse XML dwords as decimal only. If the text is not a valid decimal `u32`, treat the key as absent. Hex is used only for `.ini` `D:` lines.

### 5.3 Common intermediate representation

Parse both formats into the same structure: a tree of nodes, where each node is a folder or a session, and each session holds a map of lowercase key → value (`Str`, `Int(u32)`, `List(Vec<String>)`, `Bin(Vec<u8>)`). Every later section operates on this representation and does not care which format it came from.

## 6. Key catalog

Type letters refer to the `.ini` type. "Raw example" shows the `.ini` form. The XML form uses the element from §5.2 with a decimal dword.

### 6.1 Identity, protocol and connection

| Key | Type | Meaning / values | Raw example | VaultCRT field |
|---|---|---|---|---|
| `Is Session` | D | 1 = session | `D:"Is Session"=00000001` | classification |
| `Protocol Name` | S | `SSH2`, `SSH1`, `Telnet`, `Telnet/SSL`, `RLogin`, `Raw`, `Serial`, `Local Shell`, `RDP`, `TAPI` | `S:"Protocol Name"=SSH2` | `protocol` |
| `Hostname` | S | Host or IP. Empty = prompt | `S:"Hostname"=web01.example.com` | `host` |
| `Username` | S | Login user | `S:"Username"=deploy` | `username` |
| `[SSH2] Port` | D | SSH2 port (hex in ini) | `D:"[SSH2] Port"=000008ae` (2222) | `port` for SSH2 |
| `[SSH1] Port` | D | SSH1 port | — | n/a (SSH1 skipped) |
| `Port` | D | Port for Telnet, Raw, RDP and others | `D:"Port"=00000017` | `port` for Telnet/Raw |
| `[Telnet] Port` | D | Mentioned by one MIT converter and in a sample description line. Not present in any file examined | — | Telnet port if present (Q5) |
| `Firewall Name` | S | `None`, `Session:<path>`, or a named firewall | `S:"Firewall Name"=Session:bastion` | `jump_hosts` |
| `Prompt For Hostname` | D | 1 = quick-connect style | `D:"Prompt For Hostname"=00000000` | info only |

### 6.2 Authentication and identity

| Key | Type | Meaning | Raw example | VaultCRT field |
|---|---|---|---|---|
| `Identity Filename V2` | S | Private or public key path. May end in `::rawkey` or `::rawcert`. May be `capi::…` (Windows cert store). May contain `${VDS_*}` placeholders | `S:"Identity Filename V2"=C:\Users\alice\.ssh\id_rsa::rawkey` | `identity_file` |
| `Identity Filename` | S | Older name for the same | `S:"Identity Filename"=` | fallback |
| `Use Global Public Key` | D | 1 = use the global key from `SSH2.ini` / the XML `SSH2` key | `D:"Use Global Public Key"=00000001` | selects identity source |
| `SSH2 Authentications V2` | S | Ordered comma list: `publickey`, `keyboard-interactive`, `password`, `gssapi` | `S:"SSH2 Authentications V2"=publickey,keyboard-interactive,password,gssapi` | `auth_method` |
| `Credential Title` | S | Name of a shared credential | `<string name="Credential Title"/>` | none (report) |
| `Password V2` | S | Encrypted (`02:`/`03:` + hex) | — | never import |
| `Password` | S | Legacy obfuscated hex, sometimes with a leading `u` | `S:"Password"=u228e…` | never import |
| `Session Password Saved` | D | 1 = a password is stored | `D:"Session Password Saved"=00000001` | warning trigger |
| `Enable Agent Forwarding` | D | 0/1; 2 = use global | `<dword name="Enable Agent Forwarding">2</dword>` | no field (report) |

Global key: `SSH2.ini` (beside `Sessions`) or the XML `<key name="SSH2">` holds `S:"Identity Filename V2"=…`.

### 6.3 Port forwarding

| Key | Type | Meaning |
|---|---|---|
| `Port Forward Table V2` | Z | Local and dynamic forwards, older format (§11.1) |
| `Port Forward Table V3` | Z | Local and dynamic forwards, newer format. Seen in SecureCRT 9.x files and exports (§11.2) |
| `Reverse Forward Table V2` / `Reverse Forward Table V3` | Z | Remote (`-R`) forwards, same entry layout as the matching local table |
| `Port Forward Filter`, `Reverse Forward Filter` | S | Access filters such as `allow,127.0.0.0/255.0.0.0,0 deny,0.0.0.0/0.0.0.0,0`. Not imported |

If both V2 and V3 exist, use V3 when it is non-empty, otherwise V2.

### 6.4 Terminal, appearance, keepalive, logging

| Key | Type | Meaning | Raw example | VaultCRT field |
|---|---|---|---|---|
| `Emulation` | S | `VT100`, `VT102`, `VT220`, `Linux`, `Xterm`, `ANSI`, `SCOANSI`, `Wyse…`, `VShell` | `S:"Emulation"=Xterm` | `emulation` |
| `Enable Xterm-256color` | D | 1 = advertise 256 colors | `<dword name="Enable Xterm-256color">1</dword>` | `emulation` |
| `Scrollback` | D | Lines | `D:"Scrollback"=0000c350` (50000) | `scrollback_lines` |
| `Color Scheme` | S | Scheme name, `<None>` or `System Color Scheme` | `S:"Color Scheme"=Espresso` | `color_scheme` |
| `Normal Font v2` | B | Windows LOGFONTW, 96 bytes | `B:"Normal Font v2"=00000060` | `font_family`, `font_size` |
| `Mac Normal Font v2` | B | macOS font blob, 160 bytes | XML `<binary name="Mac Normal Font v2">f1 ff …` | `font_family`, `font_size` |
| `Idle NO-OP Check` | D | 1 = send periodic NO-OP | `D:"Idle NO-OP Check"=00000001` | `keepalive_secs` |
| `Idle NO-OP Timeout` | D | Seconds between NO-OPs | `D:"Idle NO-OP Timeout"=00000078` (120) | `keepalive_secs` |
| `Log Filename V2` / `Log Filename` | S | Log path template | `S:"Log Filename V2"=${VDS_USER_DATA_PATH}\OlympLog\%S_%Y-%M-%D_%h-%m-%s.log` | `logging.file_template` |
| `Start Log Upon Connect` | D | 1 = start logging on connect | `D:"Start Log Upon Connect"=00000001` | `logging.auto_start` |
| `Log Timestamp Each Line` | D | 1 = timestamp lines | `D:"Log Timestamp Each Line"=00000001` | `logging.timestamp_lines` |
| `Description` | Z (array) | Free text lines | `Z:"Description"=00000001` / ` R2 router stub…` | none |
| `Use Login Script`, `Login Script V4` | D, Z | Logon script. The V4 lines are encrypted `03:` blobs | `Z:"Login Script V4"=00000002` | none (warn if enabled) |
| `Output Transformer Name` | S | Character encoding, for example `UTF-8`, `Default` | `S:"Output Transformer Name"=UTF-8` | none yet |

## 7. Protocol mapping

| SecureCRT `Protocol Name` (case-insensitive) | VaultCRT | Default port | Action |
|---|---|---|---|
| `SSH2` (or missing/empty) | `Ssh2` | 22 | Import |
| `Telnet` | `Telnet` | 23 | Import |
| `Raw` | `Raw` | none defined; keep the SecureCRT port, else 23 | Import |
| `Local Shell` | `LocalShell` | — | Import (host/port ignored) |
| `Serial` | `Serial` | — | Skip with warning "serial not yet supported" until the Serial transport ships. After that, import host = `Com Port`, plus line settings |
| `SSH1` | — | 22 | Skip with warning |
| `RLogin` | — | 513 | Skip with warning |
| `RDP` | — | 3389 | Skip with warning |
| `TAPI` | — | — | Skip silently or with info (modem dial entry) |
| `Telnet/SSL` | — | 992 | Skip with warning (no TLS Telnet) |
| anything else | — | — | Skip with warning naming the protocol |

Port selection:
- SSH2: `[SSH2] Port`. If absent or 0, use 22.
- Telnet: `[Telnet] Port` if present, else `Port`. If absent or 0, use 23.
- Raw: `Port`. If absent, use 23.
- A port above 65535 is invalid: use the protocol default and warn.

## 8. Inheritance and merge order

SecureCRT session files are full snapshots (§3), while VaultCRT stores sparse overrides. Two modes are possible. **Recommended: diff mode**, which reproduces SecureCRT's visible settings while keeping VaultCRT's inheritance.

### 8.1 Building the baseline

1. Let `V0` be VaultCRT's built-in `SessionConfig::default()`.
2. If `Sessions/Default.ini` (or XML `Sessions/Default`) exists, map it with §9–§12 into a full `SessionConfig` `C_default`. Otherwise `C_default = V0`.
3. The imported `SessionTree.default_session` is `C_default`, **except** for connection-specific fields, which must not leak into the global default: `host`, `username`, `identity_file`, `jump_hosts`, `forwards`, `credential_ref`. Keep VaultCRT's values for those. If the existing tree's `default_session` was customized by the user, do not overwrite it. Instead, compute session overrides against the existing default.
4. Imported folders get empty `defaults` (`SessionOverride::default()`), because SecureCRT has no folder defaults.

### 8.2 Per-session override (diff mode)

For each session:
1. Map the session file into a full `SessionConfig` `C_s` (§9–§12).
2. Let `B` be the resolved baseline for the target location: the imported `default_session`, then ancestor folder defaults. For a plain import into a new folder, `B` = imported `default_session`.
3. Emit `overrides` containing, for each field, `Some(C_s.field)` if `C_s.field != B.field`, otherwise `None`.
4. Always set `host`, `username` and `protocol` explicitly when they are non-empty or differ from the protocol default, so a later change to the default cannot silently move a session.
5. `identity_file`, `jump_hosts` and `forwards` are set explicitly per session when non-empty. An empty list that differs from a non-empty baseline is written as `Some(vec![])`, so it clears the inherited value.
6. Protocol override pitfall: if `overrides.protocol` is `Some` and the port equals the protocol default, `port` may stay `None`. Otherwise set `port` explicitly (see §2).

Check: `resolve_session(imported node)` must equal `C_s` for every field VaultCRT supports, except connection fields that were deliberately excluded from the default.

### 8.3 Flat mode (option)

Store every mapped field explicitly in each session's overrides and leave `default_session` untouched. This is simpler, and it is immune to later default edits. Offer it as an import option if the UI allows.

### 8.4 Missing keys

If a session file lacks a key, SecureCRT's effective value is its built-in default, **not** the current `Default.ini`. In practice session files contain all keys. If a mapped key is missing, use the value from `Default.ini` when present, otherwise VaultCRT's default, and do not warn.

## 9. Field mapping algorithms

### 9.1 Host and user
- `host` = trimmed `Hostname`. Empty stays empty.
- `username` = `Username` as stored. Empty stays empty. Do not substitute the OS user.

### 9.2 Placeholders
Paths may contain VanDyke variables. Expand them as follows, or keep them literally if the target platform is unknown:

| Placeholder | Meaning |
|---|---|
| `${VDS_CONFIG_PATH}` | The SecureCRT `Config` folder (the parent of `Sessions`) |
| `${VDS_USER_DATA_PATH}` | The user's documents folder (`Documents` on Windows, `~/Documents` elsewhere) |
| `${VDS_SSH_DATA_PATH}` | The user's `.ssh` folder |
| `${VDS_INSTALL_PATH}` | The SecureCRT install folder |

Recommended: expand `${VDS_CONFIG_PATH}` to the imported config's location when known. Leave the others as-is and add an info entry, because they depend on the source machine. Also accept the Windows-style `%USERPROFILE%\` unchanged.

### 9.3 Path separators
Keep paths as stored. VaultCRT runs on Linux, where `C:\…\` paths from a Windows export are not usable. Keep them and add a warning "identity path is a Windows path; verify", so the user can fix it. Convert `\` to `/` only when the path is not a drive-letter or UNC path.

### 9.4 Identity file
Applies only to SSH2 sessions.
1. If `Use Global Public Key` = 1, take `Identity Filename V2` from `SSH2.ini` / XML `SSH2`. If that is empty or unavailable, leave `identity_file` unset and add an info entry.
2. Otherwise take the session's `Identity Filename V2`, falling back to `Identity Filename`.
3. If `SSH2 Authentications V2` exists and does not list `publickey`, ignore the identity file (info only).
4. If the value ends with `::rawkey` or `::rawcert`, strip that suffix.
5. If the value ends with `.pub` (case-insensitive), use the path without `.pub` when that file exists next to the source. Otherwise keep the `.pub` path and add an info entry. SecureCRT stores the public half's name in some setups.
6. If the value starts with `capi::`, leave `identity_file` unset and warn "Windows certificate store key not imported".
7. Expand placeholders (§9.2). An empty result means unset.

### 9.5 Auth method
From the ordered list in `SSH2 Authentications V2`:
- If the list is missing, or contains more than one usable method → `Auto`.
- Exactly one usable method: `publickey` → `PublicKey`, `password` → `Password`, `keyboard-interactive` → `KeyboardInteractive`, `gssapi` → `Auto` plus an info entry (Kerberos is a stub).
- Never set `credential_ref`. Passwords are not imported.

### 9.6 Keepalive
- `Idle NO-OP Check` = 1 → `keepalive_secs` = `Idle NO-OP Timeout` (default 60 if missing).
- `Idle NO-OP Check` = 0 → inherit. This is SecureCRT's default, so mapping it to 0 would turn off VaultCRT's keepalive on almost every imported session.
- Missing → inherit.

## 10. Jump hosts (`Firewall Name`)

`Firewall Name` values:

| Value | Meaning | Import |
|---|---|---|
| missing, empty, or `None` (case-insensitive) | Direct connection | `jump_hosts` empty |
| `Session:<path>` | Connect through another saved session (a "dependent session firewall") | `JumpHostEntry::Session { session_id }` of the referenced imported session |
| any other name | A named firewall/proxy record in `Firewalls/<name>.ini` (SOCKS4/5, HTTP proxy) | Import the session without a jump. Warn "uses firewall '<name>' (proxy); not imported" |

### 10.1 Resolving `Session:<path>`
1. Take the text after the `Session:` prefix. Trim whitespace.
2. Normalize separators: replace `\` with `/`. Strip a leading `/` and a trailing `.ini`.
3. Look the path up in the **index of imported sessions**, keyed by session path relative to `Sessions`, compared **case-insensitively**. Examples: `bastion` → `Sessions/bastion.ini`; `Production/bastion` or `Production\bastion` → `Sessions/Production/bastion.ini`.
4. If there is no exact path match and the reference has no `/`, search for a session whose **leaf name** equals the reference. If exactly one matches, use it. If several match, treat it as ambiguous: no jump, and warn.
5. The referenced session must be SSH2 and must itself be imported. Otherwise: no jump, and warn.
6. Assign the referenced session a stable UUID when its node is created. Jumps are linked in a **second pass**, after all sessions exist, so forward references work.
7. **Chains:** if the jump session itself has a `Session:` firewall, do not flatten it. Each session keeps only its own direct jump. VaultCRT's `resolve_jump_chain` walks the references at connect time.
8. **Cycles** (A → B → A, or A → A): import the sessions, drop the jump that closes the cycle, and warn. Detect with a DFS over direct jumps.
9. **Not found:** import the session without a jump and warn "jump session '<path>' not found". Do not create a `Spec`.
10. Do not set the legacy `proxy_jump` field.

The `Session:` prefix is matched case-insensitively. Some MIT importers skip firewalled sessions entirely; VaultCRT should import them, because the session itself is still useful.

## 11. Port forwards

### 11.1 V2 entry layout
Each `Z:` item (or XML array item) is pipe-separated:

```
Name | [ListenHost,]ListenPort | HostFlag | TargetHost | TargetPort | | 
```

Fields, by index after splitting on `|`:
- 0: the entry name (label). Not stored in VaultCRT.
- 1: the listen endpoint. `host,port` or just `port`. No host means the default bind address.
- 2: `1` if field 3 names a target host, `0` if the target is the SSH server itself.
- 3: the target host. For dynamic forwards this is `socks,`.
- 4: the target port.
- 5 and later: empty or unused.

Examples from VanDyke's own KiTTY-import sample script:
- `test1|1.1.1.1,22|1|remote|2222||` → local forward, bind 1.1.1.1:22 → remote:2222
- `test2|22|1|remote|2222||` → local forward, default bind :22 → remote:2222
- `test3|22|0||2222||` → local forward, default bind :22 → the SSH server itself, port 2222
- `DynName|ListenHost,ListenPort|0|socks,|TargetPort||` → dynamic (SOCKS) forward on ListenHost:ListenPort

### 11.2 V3 entry layout
V3 adds a leading flag field, as documented by one MIT importer together with a synthetic fixture:

```
Flag | Name | [ListenHost,]ListenPort | HostFlag | TargetHost | TargetPort | …
```

- `0|web|8080|1|intranet|80|` → local forward, default bind :8080 → intranet:80
- `0|mail|127.0.0.1,2525|0||25|` → local forward, bind 127.0.0.1:2525 → the SSH server itself, port 25

The meaning of `Flag` is unverified. It is probably "disabled" or an entry type. Import the entry as enabled and add an info entry when `Flag` is not `0` (Q2).

Detection: the key name decides the layout. A V3 table always uses the V3 layout and requires a numeric leading `Flag`; a V2 table always uses V2.

### 11.3 Conversion
For each item of the **local** table (`Port Forward Table …`):
1. Split on `|` and trim each field.
2. Locate the fields per §11.1/§11.2.
3. Parse the listen endpoint: if it contains `,`, split into bind host and bind port; otherwise the bind host is empty and the value is the bind port. An empty bind host → `127.0.0.1`. Accept bracketed IPv6 such as `[::1],8080`.
4. If the target is `socks` or starts with `socks,` (case-insensitive), the kind is `Dynamic`. `target_host` and `target_port` stay empty/0.
5. Otherwise the kind is `Local`. If `HostFlag` = 0 or the target host is empty, `target_host` = `127.0.0.1`, which means "the SSH server itself". Otherwise `target_host` = the target field.
6. Ports must be 1–65535. Skip the entry with a warning if not.

For each item of the **reverse** table (`Reverse Forward Table …`): same layout, but the kind is `Remote`. The listen endpoint is the bind on the remote side, and the target is local to the client. An empty remote bind host → `127.0.0.1` (VaultCRT's default).

Order: local/dynamic entries in table order, then reverse entries in table order.

One MIT project's synthetic fixture uses a different V2 layout (`3306|127.0.0.1|3306|db|0`). It conflicts with VanDyke's documentation and is treated as wrong (Q1).

## 12. Terminal, font, color, logging

### 12.1 Emulation
| `Emulation` | `Enable Xterm-256color` | VaultCRT `Emulation` |
|---|---|---|
| `Xterm` | 1 | `Xterm256Color` |
| `Xterm` | 0 or missing | `Xterm` |
| `VT100`, `VT102`, `ANSI` | — | `Vt100` |
| `VT220`, `VT320` | — | `Vt220` |
| `Linux` | — | `Linux` |
| other (`SCOANSI`, `Wyse…`, `VShell`) | — | inherit, plus an info entry |
| missing | — | inherit |

### 12.2 Fonts
**Windows `Normal Font v2`** (96 bytes, a Win32 `LOGFONTW`):
- Bytes 0–3: `lfHeight` as a little-endian `i32`. Negative means character height.
- Bytes 28–91: `lfFaceName`, up to 32 UTF-16LE code units, NUL-terminated.
- Bytes 92–95: a little-endian `u32` = point size × 10. For example `6e 00 00 00` = 110 → 11 pt, and `64 00 00 00` = 100 → 10 pt.

Algorithm: family = the face name up to the first NUL. Size = trailing u32 / 10 if it is between 10 and 1000. Otherwise size = |lfHeight| × 72 / 96 as a fallback. Clamp to VaultCRT's font-size limits. If the blob is not 96 bytes, skip the font.

Example (real file): `f2 ff ff ff …` (lfHeight −14), face `43 00 61 00 73 00 63 00 61 00 64 00 69 00 61 00 20 00 43 00 6f 00 64 00 65 00` = "Cascadia Code", trailing `6e 00 00 00` → 11 pt.

**macOS `Mac Normal Font v2`** (160 bytes): bytes 0–3 hold a little-endian size (negative), bytes 28 onward hold the face name in UTF-32LE (for example `4d 00 00 00 65 00 00 00 6e 00 00 00 6c 00 00 00 6f 00 00 00` = "Menlo"), and the last 4 bytes hold a little-endian value (`70 00 00 00` = 112). Whether that trailing value is point size × 10 is unverified (Q6). Use it / 10 when it is plausible; otherwise fall back to the size in bytes 0–3.

Prefer `Normal Font v2`. Use `Mac Normal Font v2` when the Windows blob is absent.

### 12.3 Color scheme
- `<None>`, `System Color Scheme` or empty → inherit.
- Otherwise, if VaultCRT has a scheme with the same name (case-insensitive), use it. If not, inherit and add an info entry "color scheme '<name>' not available". Do not import SecureCRT color definitions (`Global.ini` `Color Schemes`) in #7.

### 12.4 Logging
- Template = `Log Filename V2`, else `Log Filename`. Empty → leave `file_template` unset.
- Expand `${VDS_*}` per §9.2. Translate tokens:
  - `%H` (host), `%S` (session name), `%Y`, `%M`, `%D`, `%h`, `%m`, `%s`: same meaning in VaultCRT, keep them.
  - `%P` (port), `%t` (milliseconds): not supported by VaultCRT. Replace `%P` with the literal port and drop `%t`, with an info entry.
  - `%%` → `%`.
  - `%ENVVAR%` environment references: leave them and add an info entry.
- `auto_start` = `Start Log Upon Connect` = 1.
- `timestamp_lines` = `Log Timestamp Each Line` = 1.
- `append`: SecureCRT has per-session append options that were not mapped. Keep the VaultCRT default (true).
- `log_file` (legacy field): leave unset.

## 13. Warnings, skips and report

Severity levels: **error** (input unreadable), **warning** (data lost or changed), **info** (harmless note).

| Condition | Level | Behavior |
|---|---|---|
| Input path does not exist or is not a SecureCRT config/export | error | Abort with a message |
| XML is malformed | error | Abort |
| One `.ini` file unreadable or undecodable | warning | Skip that file, continue |
| `Password`/`Password V2` non-empty or `Session Password Saved` = 1 | warning | "Saved password not imported" (never show or decrypt the value) |
| `Use Login Script` = 1 | warning | "Login script not imported" |
| Unsupported protocol | warning | Skip session |
| Named firewall/proxy | warning | Import without jump |
| Jump target missing, ambiguous, not SSH2, or cyclic | warning | Import without that jump |
| Invalid forward entry | warning | Skip entry |
| Windows path in identity/log | warning | Keep as-is |
| Unknown emulation, missing color scheme, unsupported log token | info | Inherit or translate |
| `Credential Title` set | info | Not imported |
| `Description` set | info | Not imported |
| XML `Files` entries present | info | Count only, nothing written |

The report lists: source type and product version, counts of folders, sessions imported, sessions skipped, jumps linked, forwards imported, and all messages with the session path.

**Merge policy:** import is non-destructive. Imported nodes go into the chosen target folder. If a session with the same name already exists there, keep both by suffixing ` (imported)`, or follow the framework's conflict policy from #7.

**Security:** never follow symlinks out of the chosen source folder. Limit file size (for example 10 MB per file) and depth (for example 64). Treat all names as untrusted text.

## 14. Worked examples

> The examples below are **constructed** from the key layouts observed in real files and MIT fixtures. Host names use documentation ranges. They are not copied from any user's configuration.

### 14.1 `.ini` tree input

```
Config/
  SSH2.ini
  Sessions/
    Default.ini
    __FolderData__.ini
    bastion.ini
    db.ini
    router.ini
    Production/
      __FolderData__.ini
      web01.ini
```

`Config/SSH2.ini` (excerpt):
```
S:"Identity Filename V2"=${VDS_SSH_DATA_PATH}/id_ed25519
```

`Sessions/Default.ini` (excerpt):
```
D:"Is Session"=00000001
S:"Protocol Name"=SSH2
S:"Hostname"=
S:"Username"=
D:"[SSH2] Port"=00000016
S:"Firewall Name"=None
D:"Use Global Public Key"=00000001
S:"SSH2 Authentications V2"=publickey,keyboard-interactive,password,gssapi
S:"Emulation"=Xterm
D:"Scrollback"=000001f4
D:"Idle NO-OP Check"=00000000
D:"Idle NO-OP Timeout"=0000003c
```

`Sessions/bastion.ini` (excerpt):
```
S:"Protocol Name"=SSH2
S:"Hostname"=bastion.example.com
S:"Username"=ops
D:"[SSH2] Port"=00000016
S:"Firewall Name"=None
```

`Sessions/Production/web01.ini` (excerpt):
```
S:"Username"=deploy
S:"Hostname"=web01.example.com
S:"Firewall Name"=Session:bastion
S:"Protocol Name"=SSH2
D:"[SSH2] Port"=000008ae
S:"Identity Filename V2"=${VDS_SSH_DATA_PATH}/id_rsa::rawkey
D:"Use Global Public Key"=00000000
S:"Emulation"=Xterm
D:"Enable Xterm-256color"=00000001
D:"Scrollback"=0000c350
Z:"Port Forward Table V3"=00000002
 0|web|8080|1|intranet|80|
 0|mail|127.0.0.1,2525|0||25|
Z:"Reverse Forward Table V3"=00000001
 0|rev|9000|1|localhost|3000|
```

`Sessions/db.ini` (excerpt):
```
S:"Protocol Name"=SSH2
S:"Hostname"=db.example.com
S:"Username"=dba
S:"Firewall Name"=Session:Production/web01
Z:"Port Forward Table V2"=00000001
 socks1|127.0.0.1,1080|0|socks,|0||
```

`Sessions/router.ini` (excerpt):
```
S:"Protocol Name"=Telnet
S:"Hostname"=192.0.2.1
S:"Username"=admin
S:"Firewall Name"=CorpProxy
D:"Port"=00000017
```

### 14.2 Result

Assuming import into a new folder `SecureCRT` with empty `defaults`, in diff mode, and with `default_session` taken from `Default.ini`:

- `default_session`: protocol Ssh2, port 22, emulation Xterm, scrollback 500, keepalive inherited (`Idle NO-OP Check`=0 leaves `keepalive_secs` unset, so VaultCRT's 30 s default applies). Host, username, identity, jumps and forwards stay at VaultCRT defaults.
- Folder `SecureCRT`:
  - Session `bastion`: overrides { host: bastion.example.com, username: ops }. Everything else is inherited.
  - Folder `Production`:
    - Session `web01`: overrides { host: web01.example.com, username: deploy, port: 2222, identity_file: `${VDS_SSH_DATA_PATH}/id_rsa` (suffix stripped, placeholder kept with an info entry), emulation: Xterm256Color, scrollback_lines: 50000, jump_hosts: [ Session { bastion's UUID } ], forwards: [ Local bind 127.0.0.1:8080 → intranet:80, Local bind 127.0.0.1:2525 → 127.0.0.1:25 (HostFlag 0 = server itself), Remote bind 127.0.0.1:9000 → localhost:3000 ] }
  - Session `db`: overrides { host: db.example.com, username: dba, jump_hosts: [ Session { web01's UUID } ], forwards: [ Dynamic bind 127.0.0.1:1080 ] }. At connect time the chain resolves to bastion → web01 → db.
  - Session `router`: overrides { protocol: Telnet, port: 23, host: 192.0.2.1, username: admin }. Warning: uses firewall 'CorpProxy' (proxy); not imported.
- `__FolderData__.ini` files are ignored.

### 14.3 Equivalent XML (excerpt)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
	<string name="Product Version">Version 9.6.3 (x64 build 3599)</string>
	<key name="Sessions">
		<key name="Default">
			<dword name="Is Session">1</dword>
			<string name="Protocol Name">SSH2</string>
			<dword name="[SSH2] Port">22</dword>
			<string name="Firewall Name">None</string>
			<dword name="Use Global Public Key">1</dword>
			<string name="Emulation">Xterm</string>
			<dword name="Scrollback">500</dword>
		</key>
		<key name="Production">
			<key name="web01">
				<dword name="Is Session">1</dword>
				<string name="Protocol Name">SSH2</string>
				<string name="Hostname">web01.example.com</string>
				<string name="Username">deploy</string>
				<dword name="[SSH2] Port">2222</dword>
				<string name="Firewall Name">Session:bastion</string>
				<string name="Identity Filename V2">${VDS_SSH_DATA_PATH}/id_rsa::rawkey</string>
				<dword name="Use Global Public Key">0</dword>
				<string name="Emulation">Xterm</string>
				<dword name="Enable Xterm-256color">1</dword>
				<dword name="Scrollback">50000</dword>
				<array name="Port Forward Table V3">
					<string>0|web|8080|1|intranet|80|</string>
					<string>0|mail|127.0.0.1,2525|0||25|</string>
				</array>
				<array name="Reverse Forward Table V3">
					<string>0|rev|9000|1|localhost|3000|</string>
				</array>
			</key>
		</key>
		<key name="bastion">
			<dword name="Is Session">1</dword>
			<string name="Protocol Name">SSH2</string>
			<string name="Hostname">bastion.example.com</string>
			<string name="Username">ops</string>
			<dword name="[SSH2] Port">22</dword>
			<string name="Firewall Name">None</string>
		</key>
	</key>
	<key name="SSH2">
		<string name="Identity Filename V2">${VDS_SSH_DATA_PATH}/id_ed25519</string>
	</key>
</VanDyke>
```

The result is the same as §14.2 for the nodes present. Note that `[SSH2] Port` is `000008ae` in the `.ini` and `2222` in the XML: the same number in different bases.

## 15. Edge cases and expected behavior

| # | Case | Expected |
|---|---|---|
| E1 | File without BOM | Parse normally |
| E2 | LF-only line endings | Parse normally |
| E3 | UTF-16 file | Decode if supported, otherwise skip file with warning |
| E4 | `Z:` count larger than the remaining lines | Take the available items until the next typed line; warn |
| E5 | `Z:` count 0 | Empty list |
| E6 | `B:` truncated | Use the bytes read; warn; skip font if incomplete |
| E7 | `D:` value not hex | Key absent; warning |
| E8 | Duplicate key | Last wins |
| E9 | `Default.ini` in a subfolder | Import as session "Default" |
| E10 | `Default_RDP.ini`, `Default_LocalShell.ini`, `Default_Serial.ini` at top level | Skip (templates) |
| E11 | `__FolderData__.ini` anywhere | Not a session |
| E12 | Empty folder | Create an empty VaultCRT folder |
| E13 | Session named with escaped characters (`a[SLASH]b.ini`) | Display name `a/b` |
| E14 | `Firewall Name`=`session:Bastion` (case differs) | Resolves to `bastion` |
| E15 | `Firewall Name`=`Session:Production\web01` | Resolves with backslash separator |
| E16 | Jump to a Telnet session | No jump; warning |
| E17 | Jump cycle | Drop the closing jump; warning |
| E18 | Jump reference to missing session | No jump; warning |
| E19 | Forward with invalid port (0, >65535, non-numeric) | Skip entry; warning |
| E20 | Dynamic forward | `ForwardKind::Dynamic`, target empty |
| E21 | Both V2 and V3 forward tables present | Prefer non-empty V3 |
| E22 | XML dword `4294967293` | 4294967293 (decimal), not an error |
| E23 | XML entities in a string (`a &amp; b`) | `a & b` |
| E24 | XML folder containing `__FolderData__` key | Folder; ignore that child |
| E25 | XML with no `Sessions` key | Error "no sessions found" |
| E26 | Protocol missing | Treat as SSH2 |
| E27 | `Use Global Public Key`=1 but no `SSH2.ini` | identity unset; info |
| E28 | Identity `x.pub` | Use `x` if present; else keep and info |
| E29 | Session with saved password | Import session; warning; no secret copied |
| E30 | Name collision in target folder | Keep both (` (imported)` suffix) |

## 16. Fixture list (for tests)

Create these synthetic fixtures under `crates/core/tests/fixtures/securecrt/`. Do not commit real users' configs.

| Fixture | Contents | Expected outcome |
|---|---|---|
| `ini-basic/` | Default.ini + 2 SSH2 sessions, BOM + CRLF | 2 sessions; diff-mode overrides only for host/user |
| `ini-nested/` | Folders 3 levels deep, `__FolderData__.ini` in each | Folder tree preserved; metadata ignored |
| `ini-subfolder-default/` | `Production/Default.ini` | Imported as session "Default" |
| `ini-templates/` | `Default_RDP.ini`, `Default_LocalShell.ini` | Skipped |
| `ini-jump-chain/` | bastion ← web01 ← db with `Session:` | Two `JumpHostEntry::Session` links; chain resolves |
| `ini-jump-backslash/` | `Session:Production\web01` | Resolved |
| `ini-jump-missing/` | `Session:nope` | Warning; no jump |
| `ini-jump-cycle/` | A↔B | Warning; cycle broken |
| `ini-firewall-proxy/` | `Firewall Name`=CorpProxy + `Firewalls/CorpProxy.ini` | Warning; imported without jump |
| `ini-forwards-v2/` | V2 local, dynamic and reverse entries | Local/Dynamic/Remote mapped per §11.1 |
| `ini-forwards-v3/` | V3 entries as in §11.2 | Mapped per §11.2 |
| `ini-forwards-bad/` | Port 70000, malformed item | Entries skipped with warnings |
| `ini-identity/` | `::rawkey`, `.pub`, `capi::`, placeholders, global key | Per §9.4 |
| `ini-telnet-raw/` | Telnet and Raw sessions | Protocol and port per §7 |
| `ini-unsupported/` | SSH1, RDP, Serial, TAPI | Skipped with warnings |
| `ini-secrets/` | `Password V2`=`03:…`, `Login Script V4` | Warnings; no secret in output or logs |
| `ini-font/` | 96-byte `Normal Font v2` | Family and size decoded |
| `ini-logging/` | `Log Filename V2` with tokens | Template translated |
| `ini-escaped-names/` | `a[SLASH]b.ini`, `q[PIPE]r.ini` | Display names `a/b`, `q\|r` |
| `ini-malformed/` | Bad `D:`, truncated `Z:` | Warnings; import continues |
| `xml-basic.xml` | Windows 9.x export with decimal dwords | Same result as equivalent ini |
| `xml-macos.xml` | `Mac Normal Font v2` | Font decoded |
| `xml-entities.xml` | `&amp;` in names/values | Unescaped |
| `xml-files-key.xml` | `Files` key present | Info count; nothing written |
| `zip-export.zip` | Zipped Sessions tree | Same as unzipped |

## 17. Implementation notes

- Suggested module layout: `securecrt::ini` (parser → IR), `securecrt::xml` (parser → IR), `securecrt::map` (IR → overrides, jumps, forwards), `securecrt::report`. Both parsers feed the IR from §5.3.
- Two passes: (1) create folders and sessions and assign UUIDs, building the path index; (2) resolve jumps and detect cycles.
- Use an XML crate that handles entities. Reject DTDs/external entities.
- Keep parsing independent of the filesystem where possible (accept a map of relative path → bytes), which makes zip input and tests easy.
- Preview first: compute the full result and report without modifying `SessionTree`.

## 18. Open questions (need real SecureCRT samples)

- **Q1.** V2 forward layout: confirm with a real non-empty `Port Forward Table V2`. VanDyke's documentation is used here; one MIT fixture disagrees. *Implementation note:* still open. Since alpha.15 the importer uses the documented V2 layout (§11.1).
- **Q2.** V3 layout: meaning of the leading flag, how disabled entries and dynamic (`socks,`) entries are encoded in V3, and any trailing fields. *Implementation note:* still open. Since alpha.15 V3 tables are read with the §11.2 layout, and a non-zero flag is imported as enabled with a warning.
- **Q3.** Whether `Session:` jump paths can be relative to the current folder or use other prefixes.
- **Q4.** Whether XML key names keep filename escape tokens (`[SLASH]` etc.) or show the real characters, and how names containing `:` appear.
- **Q5.** Telnet port key: `Port` vs `[Telnet] Port` across versions. *Implementation note:* still open. The importer reads `[TELNET] Port` and `[RAW] Port`, not the plain `Port` key.
- **Q6.** `Mac Normal Font v2` layout and whether its trailing value is point size × 10.
- **Q7.** Whether any SecureCRT version supports folder-level defaults (none observed).
- **Q8.** Whether XML exports can contain the `Credentials` section, and its layout (shared credentials are skipped anyway).
- **Q9.** Login Script V2/V4 plaintext layout. It is encrypted in real files, so it stays skipped.
- **Q10.** Linux builds' font key name (`Normal Font v2` or another). *Implementation note:* still open. The importer reads plain `Font Name` / `Font Size` keys instead of font blobs.

## 19. Current implementation: differences and suspected bugs

This section records how `crates/core/src/import/securecrt.rs` and `crates/core/src/import/mod.rs` differ from the intended behavior in §4–§13. Items marked **Fixed (alpha.15)** were resolved in alpha.15.

### 19.1 Parsing

1. **Fixed (alpha.15) — XML `<dword>` base.** XML dwords are parsed as decimal; only `.ini` `D:` lines are hex. The XML fixture uses decimal values and checks that 2222 imports as 2222.
2. **Fixed (alpha.15) — `Z:` values.** `Z:` is read as a hex count followed by that many item lines.
3. **Fixed (alpha.15) — XML `<array>`.** `<array>` elements are read as lists of `<string>` children and share list handling with `Z:`.
4. `B:` blobs are not assembled, so font blobs are unavailable (§12.2).
5. Key lookup is case-sensitive; §4.2 rule 6 asks for case-insensitive matching.
6. UTF-16BE is not detected; invalid UTF-8 is replaced silently.

### 19.2 Structure and names

7. **Fixed (alpha.15).** Top-level `Default_*.ini` templates and XML `Default_*` keys are skipped and listed as skipped.
8. `Is Session` = 0 is not honored.
9. Filename escape tokens such as `[SLASH]` are not decoded (E13).
10. `.zip` input is not accepted.
11. `Default.ini` is a fallback for missing keys only. Its values are copied into session overrides; `SessionTree.default_session` is not modified (flat behavior, §8.3, rather than diff mode, §8.2). This is a valid design choice, but it differs from the recommended mode.

### 19.3 Field mapping

12. **Unsupported protocols are imported, not skipped.** SSH1, Serial, RDP, RLogin, TAPI and unknown names become SSH2 sessions with a warning. `Telnet/SSL` becomes SSH2 (it is not `telnets`).
13. Telnet reads `[TELNET] Port` and Raw reads `[RAW] Port`; the plain `Port` key named in §7 is not read, so Telnet/Raw sessions that store `Port` get the default 23.
14. The identity file is stored verbatim: `::rawkey`/`::rawcert`, `.pub`, `capi::` and `${VDS_*}` are not handled (§9.4). `Use Global Public Key` / `SSH2.ini` are ignored.
15. `auth_method` is set to `PublicKey` only when `Use Identity File` ≠ 0 and an identity file exists; `SSH2 Authentications V2` is ignored (§9.5).
16. Fonts come from plain `Font Name` / `Font Size` keys, not from `Normal Font v2`.
17. Logging: `Log Timestamp Each Line` is ignored (`timestamp_lines` = false); `append` follows `Log Mode`; templates are not translated.
18. **Partly fixed (alpha.15).** `Color Scheme` and an enabled `Idle NO-OP Check`/`Idle NO-OP Timeout` are mapped. Still not mapped: `Enable Xterm-256color`, `Enable Agent Forwarding` (VaultCRT now has `forward_agent`).
19. **Added (alpha.15) — algorithms.** For SSH2 sessions, `Cipher List` → `ssh_algorithms.ciphers`, `MAC List` → `macs`, `Key Exchange Algorithms` → `kex`, and `Host Key Algorithms` → `host_key`, keeping SecureCRT's order. These are comma-separated ordered lists of the enabled algorithms (replacement lists). `Host Key Algorithms` is imported only when `Use Global Host Key Algorithms` is 0; otherwise SecureCRT uses its global list, which is not part of the import. Missing keys fall back to `Default.ini` like other keys. Unsupported names (for example `twofish-cbc`, `arcfour`, `hmac-md5`, `gss-*`, `x509v3-*`, certificate host keys, `null`) are dropped with a warning. Legacy names (`aes*-cbc`, `hmac-sha1*`, SHA-1 Diffie-Hellman, `ssh-rsa`, `ssh-dss`) are kept in SecureCRT's order (changed later in alpha.15; they were dropped at first). When a stored list names any legacy algorithm, the session's per-session `allow_legacy_ssh_algorithms` is set to true so the list can negotiate, and one warning names the legacy algorithms kept. Because SecureCRT writes its default lists, which include CBC ciphers, into most sessions, many imported SecureCRT sessions get legacy algorithms turned on. If nothing usable remains, the list stays inherited.
20. **Environment.** SecureCRT's SSH environment variables are a global option (Global Options → Environment, stored in `Global.ini`), which a Sessions folder or XML Sessions export does not include, and no per-session key is documented. The importer reads a session (or `Default.ini`) list named `Environment Variables` or `SSH2 Environment Variables` of `NAME=VALUE` items if one is present; otherwise nothing is imported. Secret-looking names are imported with a warning. SecureCRT has no per-session equivalent of ssh_config `SendEnv`, so `environment.send` is not set by this importer.

### 19.4 Jump hosts

19. `Firewall Name` is used only when `Use Firewall` ≠ 0.
20. The `Session:` prefix is case-sensitive, so `session:Bastion` (E14) is treated as a named firewall and not imported.
21. A `Session:` target that cannot be found is kept as `JumpHostEntry::Spec` holding the path, with a warning. §10.1 step 9 says to drop it.
22. The referenced session's protocol is not checked (E16).
23. Cycles are not broken at import; after merge, `resolve_jump_chain` failures are reported as `jump host chain problem` warnings, and the links stay.

### 19.5 Port forwards

24. **Fixed (alpha.15) — entry splitting.** Each list item is one entry, split on `|` before any comma is handled.
25. **Fixed (alpha.15) — field layout.** Entries follow the documented V2 and V3 layouts.
26. **Fixed (alpha.15).** `Port Forward Table V3` and both `Reverse Forward Table` keys are read.
27. **Fixed (alpha.15).** Forward tables have fixture tests for local, dynamic, remote, bound-address, IPv6 and malformed entries.

### 19.6 Report

28. There are no info-level messages; unmapped keys are ignored silently. Warnings exist for passwords, login scripts (only `Login Script V3`), unsupported protocols/emulations, named firewalls, unresolved jumps, unrecognized forward entries, non-loopback forward binds, non-zero V3 flags and unavailable color schemes.

## Appendix A. Sources

All sources below were verified as MIT-licensed (`gh api repos/OWNER/REPO --jq .license.spdx_id`, plus the LICENSE file where needed). Commit SHAs are the reviewed revisions. Permalinks follow the pattern `https://github.com/<owner>/<repo>/tree/<commit>`.

| Repo | Commit | What it contributed |
|---|---|---|
| [scarletkc/Hatoba](https://github.com/scarletkc/Hatoba/tree/f614902) | f614902 | Richest importer: ini + XML, case-insensitive `Session:` jumps, global key from SSH2.ini, VDS placeholders, Files key |
| [waukeerules/SuperXTerminal](https://github.com/waukeerules/SuperXTerminal/tree/77fe721) | 77fe721 | V3 forward layout, TAPI skip, `Default_*` templates, Session List |
| [tonhe/linecon](https://github.com/tonhe/linecon/tree/c7dfa45) | c7dfa45 | ini + XML, Credentials section, UTF-16 BOM, `::` key suffix |
| [playok/playterm](https://github.com/playok/playterm/tree/a9f6df7) | a9f6df7 | Serial mapping, config locations incl. macOS/Linux, subfolder Default.ini is a session |
| [gliff13/securecrt2asbru](https://github.com/gliff13/securecrt2asbru/tree/c42fc27) | c42fc27 | UTF-16 handling, protocol-specific port keys |
| [Hello-CTF/NexTerm](https://github.com/Hello-CTF/NexTerm/tree/58774eb) | 58774eb | Fixtures with `Session:bastion`, `::rawkey` identity |
| [nhridoy/shetu-client](https://github.com/nhridoy/shetu-client/tree/2fc80a5) | 2fc80a5 | XML dword decimal; firewalled sessions imported with warning |
| [mtgmz14/vytty](https://github.com/mtgmz14/vytty/tree/34c44fb) | 34c44fb | XML import |
| [AnixOps/AnixOps-ssh](https://github.com/AnixOps/AnixOps-ssh/tree/79214cd) | 79214cd | XML only; reads dwords as hex (incorrect) |
| [maxname/elti](https://github.com/maxname/elti/tree/a6e2534) | a6e2534 | XML hex dwords (incorrect); "Dependent Session" jumps |
| [aitechnerd/sshore](https://github.com/aitechnerd/sshore/tree/c151494) | c151494 | Hex-or-decimal dword parsing |
| [nihmir08/Glowport](https://github.com/nihmir08/Glowport/tree/24b2916) | 24b2916 | ini + XML |
| [NijG/bananaconn](https://github.com/NijG/bananaconn/tree/9467075) | 9467075 | Log settings, keepalive via Idle NO-OP, jump linking, Files key, config location |
| [gregorybarille/ssix](https://github.com/gregorybarille/ssix/tree/ae2268b) | ae2268b | Skips firewalled sessions; references VanDyke scripts |
| [FarisHrvat/weave](https://github.com/FarisHrvat/weave/tree/5af91ef) | 5af91ef | XML port heuristic (unreliable) |
| [dheer629/DSyncGPT](https://github.com/dheer629/DSyncGPT/tree/23e3c66) | 23e3c66 | Zip support, Raw/Local Shell |
| [wesmar/sftp](https://github.com/wesmar/sftp/tree/5602cf5) | 5602cf5 | `Firewalls/<name>.ini` records and firewall types |
| [jysk-oss/netbox-securecrt-inventory](https://github.com/jysk-oss/netbox-securecrt-inventory/tree/de46bbe) | de46bbe | Session creation from Default.ini (shows sessions are full copies) |
| [kaiys202212/kshell](https://github.com/kaiys202212/kshell/tree/7a0265a) | 7a0265a | Parses ini port as decimal (bug) |
| [sichkarmg/vaultcrab](https://github.com/sichkarmg/vaultcrab/tree/bf62bbe) | bf62bbe | Password handling tool (decryption deliberately not used) |
| [cober2019/Network-Automation](https://github.com/cober2019/Network-Automation/tree/574b753) | 574b753 | SecureCRT-side script writing `Firewall Name` = `Session:` + jump host |
| [ixmu/Note](https://github.com/ixmu/Note/tree/71bb082) | 71bb082 | Sample newer Default.ini with V3 tables, Login Script V4, Global.ini |
| [zcmaye/course](https://github.com/zcmaye/course/tree/1960629) | 1960629 | Real SecureCRT ~7 portable config, `__FolderData__` lists |
| [Cale-Torino/MDVR](https://github.com/Cale-Torino/MDVR/tree/468418b) | 468418b | Serial sessions, SSH2.ini, Global.ini |
| [erica-morton/securecrt-config-sync](https://github.com/erica-morton/securecrt-config-sync/tree/d8d636c) | d8d636c | Config locations / shared config |

VanDyke's public sample scripts (vendor documentation, not open-source code under review) were used for file-name escaping, `Session:` firewall syntax and the V2 forward layout: `puttyimport.vbs`, `ImportArbitraryDataFromFileToSecureCRTSessions.py`, `IterateOverAllSessionsRecursively_ConfFileOutputFormat.vbs`, and the KiTTY import script.

Format evidence from real SecureCRT files in non-MIT public repos (wxss-0823/TempFiles XML export 9.6.3, cisco-asp/asp-srv6-lab macOS-style XML, bum035/net `.ini`) was used only to confirm encodings. None of their content was copied.

## Appendix B. Repos skipped by license

| Repo | License |
|---|---|
| t8y2/motty | Apache-2.0 |
| rodrigoprazim/przmterm | Apache-2.0 |
| 2shiraz/tyrminal | Apache-2.0 |
| manuutr/netaira | Apache-2.0 |
| adramelech/MyXterm | Apache-2.0 |
| qzartec/quasar | Apache-2.0 |
| transit-community/transit | Apache-2.0 |
| rasty94/FrikiTerm | Apache-2.0 |
| Mano-Liaoyan/rmx | Apache-2.0 |
| andreafunicelli/Handrail | Apache-2.0 |
| aimdotsh/pshell | Apache-2.0 |
| CANYOUFINDIT/viron | Apache-2.0 |
| rty813/nexterm | Apache-2.0 |
| quick-open/ssh-deck | Apache-2.0 |
| moophat/tsb-tui | Apache-2.0 |
| FloSch62/muxus | Apache-2.0 |
| Licoy/sshyard | AGPL-3.0 |
| wilsonglasser/oryxis | AGPL-3.0 |
| termoso/termoso | AGPL-3.0 |
| VoltiusApp/voltius | AGPL-3.0 |
| INotSleep/Detour | AGPL-3.0 |
| DavidNiessen/termwire | GPL-3.0 |
| totoshko88/RustConn | GPL-3.0 |
| since2006/shell-rs | GPL-3.0 |
| hivepaas/shellwing | GPL-3.0 |
| KKloudTarus/tauminus | GPL-3.0 |
| acebear17/Shellglow | GPL-3.0 |
| cppakko/Miaominal | GPL-3.0 |
| znc15/MewoSSH | GPL-3.0 |
| depau/shcrt | GPL-3.0 |
| bpbp-boop/resesh | GPL-2.0 |
| WZQ1397/automatic-repo | LGPL-3.0 |
| tifish/JeekRemoteManager | none detected (C#) |
| korvect/nauterm | NOASSERTION — MIT with Commons Clause (not MIT) |
| TooonyChen/finallyshell | NOASSERTION — PolyForm |
| Fengoffer/Stacio | NOASSERTION — source-available, non-commercial |
| chaterm/Chaterm | NOASSERTION — GPL-3.0 per LICENSE |
| pchoward/sshx | no license |
| SpringHgui/onecrt | no license |
| feigeCode/navop-extensions | no license |
| sarakplaystore/sushi | no license |
| engcapa/taomni | no license |
| yiltoncent/secureCRT-config | no license |
| TrungKhanhNguyen/HighLevelExport | no license |
| freedyc/SecureCRT | no license |
| wedo99/myconf | no license |
| jeffkitay/SecurtCRTInstaller | no license |

Other candidates from the search (BSD, LGPL, UPL, Cisco Sample Code license, and similar) were also skipped as non-MIT.
