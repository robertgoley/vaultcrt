# VaultCRT Conditional Rules and Native Checks (Design Proposal)

**Status: proposal, not implemented.** Nothing in this document exists in VaultCRT code as of `main` at `1875aa4` (`v0.1.0-alpha.15`). Field names, defaults and limits below are proposals for the planned alpha.17 `ssh_config` work and may change before implementation. Existing field names are used where they already exist (`jump_hosts`, `username`, `host`, `port`, `ssh_connect_timeout_secs`, `auto_reconnect`, and so on).

**Purpose.** Describe runtime *conditional rules* for sessions: settings that depend on the local machine or on the moment of connection, such as whether a jump host is needed or whether the laptop is on a VPN. It covers where rules live, the built-in *native checks* that decide them, when they run, an optional warning dialog when a remote host check fails, how imported `Match` blocks and `Match exec` map onto them, security limits, and open questions.

**See also.** [profile-definition.md](profile-definition.md) (session schema and inheritance) and [ssh_config-import-definition.md](ssh_config-import-definition.md) (§7 `Match` semantics, §7.3 current importer policy).

## Revision history

| Date | Revision | Summary |
|---|---|---|
| 2026-12-27 | 0.1 | Initial proposal for conditional rules, native checks and the optional failed-check warning dialog. |
| 2026-12-27 | 0.2 | Recorded Robert's decision to leave rule precedence and rule list inheritance as written for now. Marked open questions 1 and 2 resolved. |

## Contents

1. [Background and decisions so far](#1-background-and-decisions-so-far)
2. [Where rules live and how they resolve](#2-where-rules-live-and-how-they-resolve)
3. [Native condition types](#3-native-condition-types)
4. [Worked examples](#4-worked-examples)
5. [Evaluation timing, timeouts, caching and logging](#5-evaluation-timing-timeouts-caching-and-logging)
6. [Optional warning dialog for a failed remote host check](#6-optional-warning-dialog-for-a-failed-remote-host-check)
7. [Relationship to imported `Match` blocks and `Match exec`](#7-relationship-to-imported-match-blocks-and-match-exec)
8. [Security](#8-security)
9. [Open questions](#9-open-questions)

---

## 1. Background and decisions so far

OpenSSH `ssh_config` can make settings conditional with `Match` blocks. Some criteria can be decided when a file is imported; others depend on the machine or the moment of connection. The decisions recorded for the planned alpha.17 `ssh_config` import work are:

- **Decidable at import:** `Match` blocks whose criteria are `host`, `originalhost`, `user` and `all` are evaluated during import and merged into the resulting profiles.
- **Runtime rules:** blocks that depend on the local machine or connect time (`localuser`, `localnetwork`, `sessiontype`, `exec`) are stored as rules and applied when a session connects.
- **`Match version`:** the `version` criterion is ignored for now, and the block's settings are evaluated as if the criterion were not there. If a config has separate blocks for old and new OpenSSH versions, the first one in the file wins wherever they overlap (first-value-wins).
- **`Match exec`:** these rules are kept, because the functionality is useful. **Proposal (not yet decided):** running an imported command stays opt-in and off by default, because an imported config from someone else could otherwise run any command on the machine.
- **Native checks:** built-in checks are the safer alternative for the common reasons people write `Match exec`, such as "is the destination reachable directly", "am I on the VPN" or "is this port open". They run no external commands.
- **Unmapped options:** options VaultCRT does not support yet are kept until it supports them, including options inside stored rules.

Native checks can also be written directly in VaultCRT sessions, without any import.

## 2. Where rules live and how they resolve

### 2.1 Storage

A rule list is proposed as a new optional field, `rules`, that can appear at any inheritance level, in the same places as other session fields:

| Level | Location in `sessions.toml` |
|---|---|
| Global | `default_session.rules` (the root `Default` session) |
| Folder | `defaults.rules` of a folder node (applies to everything inside it) |
| Session | `overrides.rules` of a session node |

Each rule is a table with:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | `""` | Label shown in logs, the warning dialog and the UI. |
| `enabled` | bool | `true` | Disabled rules are kept but never evaluated. |
| `when` | condition table | required | The condition (see §3). A rule with no condition is invalid. |
| `set` | session override table | required | Settings applied when the condition is true. Uses the same field names as `SessionOverride`. |
| `timeout_ms` | integer | unset (uses the global check timeout, proposed 2000 ms) | Time limit for each remote check in this rule. |
| `warn_on_check_failure` | bool | `false` | Show the warning dialog when a remote host check in this rule fails (§6). |
| `on_check_error` | `condition-false`, `skip-rule`, `fail-connect` | `condition-false` | What to do when a check cannot be completed for a reason other than "not reachable" (§5.4). |
| `source` | table | unset | For imported rules: the source file, line and original `Match` criteria, kept for the report and export. |

`set` may contain any inheritable session field except `rules` itself (no nested rules). The fields expected to be most useful are `jump_hosts`, `username`, `host`, `port`, `identity_file` and `forwards`.

### 2.2 Inheritance of rule lists

**Decided for now (Robert, 2026-12-27):** leave inheritance as written.

Unlike most list fields, `rules` is proposed to **accumulate** rather than replace: the effective rule list is the `Default` rules, then each ancestor folder's rules from outermost to innermost, then the session's own rules. A level that wants to drop inherited rules sets `rules_inherit = false`, which discards rules from less specific levels. This keeps a folder-wide "use the bastion off the VPN" rule working for sessions that add rules of their own.

### 2.3 Precedence: recommended behavior

**Decided for now (Robert, 2026-12-27):** "Leave inheritance as is for now. That only matters when imports are more of the profile than created profiles." The precedence below stays as written. One consequence: a flattened imported session that stores a value on the session itself will not pick up a folder-level rule for that field. This may be revisited if imported profiles come to dominate over profiles created in VaultCRT.

VaultCRT inheritance is "most specific level wins" (session over folder over `Default`). OpenSSH is "first obtained value wins" in file order. The recommendation combines them:

1. Resolve the session statically as today: `default_session`, then ancestor folder `defaults`, then the session's `overrides`. Call this the **baseline**.
2. At connect time, evaluate rules **level by level, most specific first**: session rules, then the innermost folder's rules, then outer folders, then `Default` rules.
3. **Within one level**, rules are evaluated in stored order, which for imported rules is the order of the source file. For each field, the **first matching rule that sets the field wins** (OpenSSH first-value-wins). Later matching rules at the same level can still set other fields.
4. **A runtime rule never overrides a value stored at a more specific level than the rule.** In particular, a value stored in the session's own `overrides` wins over rules inherited from folders or `Default`. A rule stored on the session itself may override the session's own stored value, because the user put both on the same session and the rule is the conditional form of that setting.
5. A field that no applicable rule sets keeps its baseline value.

In short: **session rules, then the session's stored values, then innermost folder rules, then that folder's defaults, and so on up to `Default`.** This matches how VaultCRT users already think about inheritance, and it means adding a folder rule cannot silently change a session that explicitly sets the same field.

Example: a folder rule sets `jump_hosts` when the destination is unreachable. Session A inherits `jump_hosts`, so the rule applies to A. Session B stores its own `jump_hosts` in its overrides, so the folder rule does not change B's jump hosts. If B should follow the folder rule, B leaves `jump_hosts` inherited, or gets its own copy of the rule.

**Clearing jumps.** Because of the legacy `proxy_jump` fallback (`SessionTree::effective_jump_entries` uses `proxy_jump` when `jump_hosts` is empty), a rule that means "connect directly" should set `jump_hosts = [{ kind = "spec", spec = "none" }]`, the same convention the `ssh_config` importer uses for `ProxyJump none`.

## 3. Native condition types

A `when` table holds exactly one condition, or one combining form. Every condition accepts `negate = true` to invert its result.

| Condition | Fields | True when | Remote? |
|---|---|---|---|
| `tcp_reachable` | `host` (default: the session's resolved `host`), `port` (default: the session's resolved `port`) | A TCP connection to `host:port` is established within the timeout. | Yes |
| `host_reachable` | `host` (default: the session's `host`), `ports` (default: the session's `port`) | A TCP connection to any listed port succeeds within the timeout. | Yes |
| `dns_resolves` | `name` (default: the session's `host`) | The name resolves to at least one address with the system resolver. An IP literal is always true. | Yes (DNS query) |
| `local_network` | `cidrs` (list of IPv4/IPv6 networks) | At least one address of an active local interface is inside one of the networks. Same meaning as `Match localnetwork`. | No |
| `interface_up` | `name` (exact name or a trailing `*` prefix pattern, e.g. `tun*`) | A network interface with that name exists and is up. Detects VPN interfaces such as `wg0`, `tun0`, `tap0` or `tailscale0`. | No |
| `local_user` | `names` (list) | The local user running VaultCRT is in the list. Same meaning as `Match localuser`. | No |
| `session_type` | `types` (list of `shell`, `sftp`) | The connection is being opened for that purpose. `sftp` means an SFTP-only connection or the SFTP panel opening its own connection; `shell` means an interactive terminal session. | No |
| `env_present` | `name`, optional `value` | The local process environment variable `name` is set (and, if `value` is given, equals it). | No |

Combining forms:

- `all = [ ... ]`: true when every nested condition is true (logical AND).
- `any = [ ... ]`: true when at least one nested condition is true (logical OR).
- `not = { ... }`: true when the nested condition is false.

Combining forms may nest, up to a proposed depth limit of 4. `negate = true` on a single condition and `not` around a group are equivalent in effect; `not` is for groups.

### 3.1 Why `host_reachable` uses a TCP probe, not ICMP

- **Privileges and portability.** ICMP echo normally needs raw sockets or a ping helper. Raw sockets need elevated privileges on many systems, and the helper's options and output differ between Linux and Windows, which conflicts with the cross-platform requirement.
- **It answers the wrong question.** The question for a jump-host decision is "can this machine open an SSH connection to the destination", not "does the host answer ping". Many servers and firewalls drop ICMP while allowing SSH, and some allow ICMP while blocking SSH. A TCP probe to the SSH port tests the path that the real connection will use.
- **Consistent failure modes.** A TCP probe gives the same outcomes as the later SSH connection attempt (connected, refused, timed out, unreachable, name not resolved), which makes logs and the warning dialog easier to understand.

A refused connection (TCP RST) means the host answered but nothing listens on that port. For `tcp_reachable` and `host_reachable`, refused counts as **not reachable** on that port, because an SSH connection to it would fail too. Whether refused should instead count as "host is up" is listed in §9.

### 3.2 Notes on specific conditions

- **Defaults.** `tcp_reachable` and `host_reachable` with no `host` or `port` use the session's resolved `host` and `port` from the baseline, before any rule changes them, so rules cannot depend on each other's results through these defaults.
- **Interface names.** `interface_up` matches operating-system interface names. Names differ by platform and VPN client (for example `wg0` on Linux WireGuard, a numbered `tun`/`tap` adapter, or an adapter name on Windows), so a prefix pattern such as `tun*` is allowed. Whether an interface being "up" also requires an assigned address is an open question (§9).
- **Local networks.** `local_network` only looks at local interface addresses; it sends nothing.
- **Environment variables.** `env_present` reads only the variable named in the rule. Values are never logged. Rules must not test variables whose names look like secrets.

## 4. Worked examples

The examples use the `sessions.toml` layout from [profile-definition.md](profile-definition.md) §1. UUIDs are shortened for readability.

### 4.1 Use a jump host only when the destination is not directly reachable

The folder rule probes the destination's own SSH port. When the probe fails, the bastion is used; when it succeeds, the session connects directly.

```toml
[[roots]]
kind = "folder"
id = "0b7e…"
name = "Datacenter"

[[roots.defaults.rules]]
name = "Bastion when not directly reachable"
warn_on_check_failure = false          # a failed probe is the expected reason to use the bastion

[roots.defaults.rules.when]
tcp_reachable = { negate = true }      # no host/port: the session's own host and port

[[roots.defaults.rules.set.jump_hosts]]
kind = "session"
session_id = "5d1a…"                   # saved session "bastion.example.com"

[[roots.children]]
kind = "session"
id = "9a2d…"
name = "db-01"
[roots.children.overrides]
protocol = "ssh2"
host = "10.20.0.11"
```

`db-01` stores no `jump_hosts`, so the folder rule applies. On the office network the probe to `10.20.0.11:22` succeeds, the condition is false, and `db-01` connects directly. From outside, the probe times out, the condition is true, and `db-01` connects through the bastion.

### 4.2 Connect directly when a particular VPN is up

```toml
[[roots.children.overrides.rules]]
name = "Direct over WireGuard"

[roots.children.overrides.rules.when]
any = [
  { interface_up = { name = "wg0" } },
  { local_network = { cidrs = ["10.8.0.0/24"] } },
]

[[roots.children.overrides.rules.set.jump_hosts]]
kind = "spec"
spec = "none"                          # connect directly
```

This session-level rule overrides the session's own stored jump hosts while `wg0` is up or a local address is in `10.8.0.0/24`. Otherwise the stored jump hosts are used.

### 4.3 Different jump hosts or usernames per network

```toml
[[roots.defaults.rules]]
name = "Office network: office bastion, ops login"

[roots.defaults.rules.when]
local_network = { cidrs = ["192.168.10.0/24", "2001:db8:10::/48"] }

[roots.defaults.rules.set]
username = "ops"
jump_hosts = [{ kind = "spec", spec = "office-bastion.example.com" }]

[[roots.defaults.rules]]
name = "Elsewhere: external bastion"

[roots.defaults.rules.when]
local_network = { cidrs = ["192.168.10.0/24", "2001:db8:10::/48"], negate = true }

[roots.defaults.rules.set]
username = "ext-ops"
jump_hosts = [{ kind = "spec", spec = "jump-ext.example.net:2222" }]
```

Both rules are at the same level, and their conditions cannot both be true, so order does not matter here. If two rules at one level could both match and set the same field, the first one stored wins.

### 4.4 Combined conditions with a stored `Match exec`

```toml
[[roots.children.overrides.rules]]
name = "Imported Match exec rule"
enabled = true

[roots.children.overrides.rules.when]
all = [
  { interface_up = { name = "tailscale0" } },
  { session_type = { types = ["shell"] } },
]

[roots.children.overrides.rules.set]
port = 2200

[roots.children.overrides.rules.source]
format = "ssh_config"
file = "~/.ssh/config"
line = 42
criteria = "exec \"test -f ~/.on-vpn\" host *.lab"
exec_command = "test -f ~/.on-vpn"     # kept, not run (see §7)
```

Here the user converted the imported `Match exec` into a native `interface_up` check. The original command is kept in `source` for reference and export.

## 5. Evaluation timing, timeouts, caching and logging

### 5.1 When rules are evaluated

- Rules are evaluated **at connect time**, after the baseline is resolved and before the first TCP connection of the SSH connection (including jump hops) is opened. The jump chain is resolved from the `jump_hosts` that result.
- Static conditions (`local_network`, `interface_up`, `local_user`, `session_type`, `env_present`) are evaluated first, because they are local and cheap. A rule whose result is already decided by its static conditions does not run its remote checks.
- Remote checks run asynchronously and never block the UI thread. The tab shows a "Checking connection rules…" state with a Cancel option.
- Rules are **not** re-evaluated while a session is connected. A VPN going up or down mid-session does not change the route of an open connection.
- Jump-host sessions can have rules of their own. They are evaluated when that hop's settings are resolved, against the hop's own host and port. Rules may not add jumps that create a cycle; the existing cycle check in `resolve_jump_chain` still applies.

### 5.2 Timeouts

- Each remote check has a short timeout: the rule's `timeout_ms`, otherwise a global preference (proposed `preferences.rule_check_timeout_ms`, default 2000 ms, allowed range 250–10000 ms).
- The check timeout is separate from `ssh_connect_timeout_secs` (default 15), so an unreachable host does not hold up the connection for the full SSH timeout.
- A check that exceeds its timeout counts as failed (not reachable / not resolved).
- The whole rule evaluation for one connection attempt has a proposed overall budget of 10 seconds. Checks still pending when the budget runs out count as failed.

### 5.3 Caching

- Within **one connection attempt**, identical checks run once and share the result. Two rules that both probe `db-01:22` cause one probe. Checks are identical when type, target host, port list and timeout match.
- Results are not cached between connection attempts, so a later connect sees the current network.
- DNS results used by a check are the system resolver's; VaultCRT adds no DNS cache of its own.

### 5.4 Check errors

A remote check can fail to complete for reasons other than the host being unreachable, for example an invalid host name in the rule or a local resolver failure. `on_check_error` controls this per rule:

- `condition-false` (default): the condition is treated as false, so the rule does not apply.
- `skip-rule`: same outcome as `condition-false`, but logged as a warning.
- `fail-connect`: the connection attempt stops with an error naming the rule and check.

A timeout or refused connection is a normal negative result, not an error.

### 5.5 Auto-reconnect

When `auto_reconnect` is on and a session drops, each reconnect attempt evaluates the rules again, because the network may have changed (for example the laptop moved off the VPN). Cached results from the original connection are not reused. The warning dialog (§6) is not shown during automatic reconnect attempts; failures are logged instead, so reconnects never stall waiting for an answer. A manual reconnect is treated like a new connection.

### 5.6 Logging

Each connection attempt writes one log entry per evaluated rule to the application log, and a short summary is available in the session's connection details. Each entry names:

- the rule name and the level it came from (`Default`, a folder path, or the session);
- each condition and its result (true, false, timed out, error);
- whether the rule applied, and which fields it set;
- rules that matched but were ignored because a more specific level had already set the field, or because an earlier rule at the same level had set it.

Environment variable values, and anything that looks like a secret, are never logged. The final route (direct or through which jump hosts) is logged as it is today.

## 6. Optional warning dialog for a failed remote host check

A failed remote host check is often the **expected** reason to use a jump host, so the dialog is **off by default** and enabled per rule with `warn_on_check_failure = true`. It applies only to remote checks (`tcp_reachable`, `host_reachable`, `dns_resolves`).

The dialog appears when a remote check in such a rule fails (timed out, refused, unreachable, or name not resolved), whether or not that failure makes the rule apply. It is shown once per connection attempt per rule, even if several checks in the rule fail.

**What it shows:**

- the session name, and the rule name and level;
- the check: type, target host and port;
- the failure: timed out (and after how long), connection refused, network or host unreachable, or name not resolved;
- the outcome if the connection continues: which rule applies and what it changes, for example "Connect through bastion.example.com" or "Connect directly", plus the resulting username if a rule changes it.

**Choices:**

- **Continue:** proceed with the rule outcome as evaluated.
- **Cancel:** stop this connection attempt. Nothing is connected.

There is no "remember my choice" option in this proposal, so the dialog cannot silently turn itself off. Closing the dialog with Escape or the window close button is the same as **Cancel**.

**Non-interactive paths** (automatic reconnect attempts, headless or CLI use, and automated tests) never block on the dialog. They log the failed check and the outcome, and continue with the rule outcome.

## 7. Relationship to imported `Match` blocks and `Match exec`

- `Match` blocks decidable at import (`host`, `originalhost`, `user`, `all`) are merged into profiles and do not become rules.
- `Match localuser`, `Match localnetwork` and `Match sessiontype` become rules with the matching native conditions (`local_user`, `local_network`, `session_type`). OpenSSH `sessiontype` values `exec`, `subsystem` and `none` have no direct VaultCRT equivalent; `subsystem` for `sftp` maps to `sftp`, and other values are kept in `source` and reported.
- `Match version` is ignored as a criterion; the block's other criteria and settings are kept and evaluated.
- `Match exec` rules are **kept**: the command text, the other criteria of the same `Match` line, and the block's settings are stored in the rule and its `source`. **Proposal:** imported commands are not executed unless the user opts in, per rule or globally, and execution is off by default. A kept `exec` rule whose execution is not enabled does not apply, and the connection log says so.
- **Optional conversion.** When a kept `Match exec` command is a recognizable simple probe, the import preview can offer to convert it into a native check. The original command is kept either way. Recognizable forms include:
  - `nc -z [-w N] HOST PORT` or `nc -zw N HOST PORT` → `tcp_reachable = { host = "HOST", port = PORT }`
  - `ping -c 1 HOST` → `host_reachable = { host = "HOST" }` (TCP probe, see §3.1)
  - `ip link show IFACE` / `ip addr show IFACE` / `test -d /sys/class/net/IFACE` → `interface_up = { name = "IFACE" }`
  - `getent hosts NAME` → `dns_resolves = { name = "NAME" }`
  - a leading `!` or a trailing `|| exit 1` style negation → `negate = true`

  Conversion is only a suggestion; commands with pipes, substitutions, redirections or several commands are not converted. `%h`, `%p` and similar tokens in the command are mapped to the session defaults where they mean the destination host and port.
- Importers never execute `Match exec`, including during conversion or preview.

## 8. Security

- **Probes are minimal.** `tcp_reachable` and `host_reachable` open a TCP connection and close it immediately. They send no data, no SSH banner and no credentials, and they do not check host keys, because no SSH handshake takes place. `dns_resolves` performs a normal system name lookup.
- **No shell execution for native checks.** Native checks are implemented in VaultCRT itself and never start a shell or another program. Running imported `Match exec` commands, if enabled at all, is a separate opt-in path (proposal: off by default).
- **Validation.** Hosts must be valid host names or IP literals (letters, digits, `-`, `.`, `_`, and `:` for IPv6), with no whitespace, control characters or shell metacharacters. Ports are 1–65535. CIDRs must parse as networks with a valid prefix length. Interface patterns allow only a trailing `*`. Environment variable names follow the same character rules as `environment.send`. Invalid rules are reported and skipped, never guessed.
- **Limits.** Proposed limits per connection attempt: at most 64 rules after inheritance, at most 16 distinct remote checks, at most 4 nested combining levels, and the overall time budget in §5.2. Rules cannot probe address ranges or port ranges.
- **Network visibility.** A probe reveals to the target, and to anything on the path, that this machine tried to connect. Rules should probe hosts the user intends to reach anyway.
- **Imported rules.** Rules that came from an import are shown in the import report with their conditions. Native checks from imports are allowed to run because they execute nothing; imported `exec` commands follow the opt-in proposal above.
- **Export.** `ssh_config` cannot express native checks. When exporting to `ssh_config`, sessions with native-check rules export their **baseline** settings, and the export warns and lists each rule that was omitted. Writing an equivalent `Match exec` command is not proposed, because it would turn a safe check into a command. A VaultCRT-to-VaultCRT copy keeps rules unchanged. Older VaultCRT builds ignore the unknown `rules` key and would drop it on the next save, as with any unknown key.

## 9. Open questions

1. ~~**Precedence across levels.** This proposal recommends "more specific level wins, and a stored session value beats inherited rules". The alternative is strict OpenSSH order (global rules first, first value wins overall). Which should alpha.17 use?~~ Resolved for now (2026-12-27): leave the precedence in §2.3 as written. Flattened imported sessions that store values will not pick up folder-level rules for those fields, so this may be revisited if imported profiles dominate.
2. ~~**Rule list inheritance.** Should `rules` accumulate across levels with a `rules_inherit = false` opt-out (proposed), or replace like other lists?~~ Resolved for now (2026-12-27): leave the rule list inheritance in §2.2 as written.
3. **`Match exec` execution.** Confirm the proposal that running imported `exec` commands is opt-in and off by default, and decide whether user-written `exec` rules, if allowed at all, follow the same switch.
4. **Refused connections.** Should a refused TCP connection count as "not reachable" (proposed) or as "host is up"?
5. **Interface state.** Should `interface_up` require the interface to be up only, or also to have an assigned non-link-local address, which better matches "VPN connected"?
6. **Defaults for timeouts and limits.** Are 2000 ms per check, a 10 second overall budget, 64 rules and 16 remote checks per attempt reasonable?
7. **Warning dialog scope.** Should the dialog also be available as a per-session or global default, or only per rule?
8. **Export.** Is exporting baseline settings with a warning acceptable, or should export write the rules as comments?
9. **Other protocols.** Should rules apply to Telnet and Raw TCP sessions, or only to SSH2 and SFTP?
10. **UI.** Where should rules be edited (a Rules tab in Session Properties?) and should the Effective values tab show which rules applied on the last connection?
