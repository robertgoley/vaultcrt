# HANDOFF: cargo audit / cargo deny CI (alpha.16)

## Goal
Add cargo audit and cargo deny (advisories, licenses, bans, sources) to VaultCRT CI for alpha.16. Do not tag a release.

## Done
- Cloned /workspace/vaultcrt-audit at 1875aa4.
- Installed cargo-audit 0.23.0 and cargo-deny 0.22.3 (cargo install --locked).
- cargo audit baseline: 1 vulnerability, 4 unmaintained warnings (below).
- deny.toml drafted; `cargo deny check advisories licenses bans sources` passes (advisories ok, bans ok, licenses ok, sources ok) with duplicate-version warnings and two "license not encountered" warnings (BSD-1-Clause, Unicode-DFS-2016).

## Advisories found
- RUSTSEC-2026-0724, zbus 5.19.0, medium (CVSS 5.5), DoS via unknown D-Bus header field. Linux only. Via eframe -> accesskit_unix (AT-SPI) and keyring -> secret-service. Fix zbus >= 6.9.0 (major); dependents require zbus ^5; eframe 0.38.1 / keyring 4.2.0 are latest stable. `cargo update -p zbus` changes nothing. Currently ignored in deny.toml pending Robert's decision.
- RUSTSEC-2024-0436, paste 1.0.15, unmaintained (via egui_dock).
- RUSTSEC-2026-0371, zbus_names 4.3.5, unmaintained.
- RUSTSEC-2026-0370, zvariant 5.15.1, unmaintained.
- RUSTSEC-2026-0372, zvariant_derive 5.15.1, unmaintained.
- No yanked crates, no unsound advisories.

## Licenses found
MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, 0BSD, BSL-1.0, Unlicense, MPL-2.0 (option-ext), OFL-1.1 and Ubuntu-font-1.0 (epaint_default_fonts). GPL-2.0-only (self_cell) and LGPL-2.1-or-later (r-efi) only as OR alternatives; not allowed outright.

## Done since last WIP
- .cargo/audit.toml ignores RUSTSEC-2026-0724 with reason; cargo audit exits 0 with 4 unmaintained warnings.
- .github/workflows/audit.yml added (push main, PRs, daily 06:17 UTC; taiki-e/install-action pinned, cargo-audit 0.23.0, cargo-deny 0.22.3). actionlint and zizmor clean.
- README: "Dependency audit" subsection under Build and test.
- FEATURES_IN_PROGRESS.md: alpha.16 bullet.
- THIRD_PARTY_NOTICES.md: added section 5 for crate dependency licenses (it previously listed only adapted source repositories).

## Next steps
- Run full local checks (fmt, check, clippy, test, mcp-test variants).
- Full checks, rebase onto origin/main, merge to main without this file, watch CI.

## Open decisions
- Whether to keep ignoring RUSTSEC-2026-0724.
