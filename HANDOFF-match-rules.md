# Handoff: wip/match-rules (v0.1.0-alpha.18)

## Completed so far
- `crates/core/src/rules.rs`: Conditional rules & native checks data model (`ConditionalRule`, `RuleCondition`, `RuleLevel`, `OnCheckError`, `RuleSessionType`, `RuleSource`, `UnmappedSshOption`), §2.3 precedence resolver, pure-Rust IPv4/IPv6 CIDR matching, secret env-name guard, and simple `Match exec` -> native check suggestion helper.
- `crates/core/src/config.rs`: Added `rules`, `rules_inherit`, `unmapped_ssh_options` to `SessionConfig` / `SessionOverride`, `rule_check_timeout_ms` & `allow_match_exec` to `AppPreferences`, and `SessionTree::collect_rule_levels`.
- `crates/net/src/rules.rs`: Async connect-time rule evaluator with static-first short-circuiting, per-attempt deduplication cache, timeouts, 10s budget, 64-rule / 16-remote-check limits, cross-platform local interface/network enumeration (Linux `ip`/sysfs, Windows `ipconfig`), opt-in `Match exec` with timeout, and `warn_on_check_failure` tracking.
- `crates/core/src/import/ssh_config.rs` & `import/mod.rs`: Full `Match` parsing (static `host`/`originalhost`/`user`/`all` merged in file order; `version` ignored; runtime `localuser`/`localnetwork`/`sessiontype`/`exec`/`canonical`/`final` stored as rules), unmapped options, folder import, relative `Include` resolution, jump cycle tracking in `ImportReport::jump_cycle_sessions`, `RemoteForward 0`, `extract_folder_defaults` mode, and `/etc/ssh/ssh_config` opt-in.
- `crates/core/src/export/ssh_config.rs`: Export `Match`-expressible rules as `Match originalhost <alias> ...` blocks, export unmapped options with injection protections, warn on non-expressible native checks, and export `RemoteForward 0`.

## Next steps
- `crates/app`: Connect-time async rule evaluation & `warn_on_check_failure` Continue/Cancel modal, Rules editor UI & read-only unmapped options in Session Properties / Folder Defaults, Global Options preferences, Import Dialog folder-defaults & system-config checkboxes + jump cycle summary, Forwarding Manager assigned-port display for `RemoteForward 0`, and layout stability tests.
- Full verification suite (`fmt`, `check`, `clippy`, `test`, `mcp-test`), docs updates, merge to `main`, tag & release `v0.1.0-alpha.18`.
