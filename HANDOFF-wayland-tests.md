# Handoff: headless sway Wayland tests (alpha.16, not for main)

## Goal
Basic Wayland testing for VaultCRT with headless sway: local harness script, Wayland MCP e2e tests
(startup as native Wayland client, Local Shell echo, copy fills CLIPBOARD+PRIMARY checked with wl-paste,
paste from CLIPBOARD, middle-click pastes PRIMARY, multi-line paste confirmation), a Linux CI job,
docs. Do not tag a release. Merge to main only when all checks pass; drop this file from main.

## Done
- Installed sway 1.10.1, wl-clipboard 2.2.1, wtype, wlrctl on the box (Debian 13).
- scripts/wayland-test.sh: private XDG_RUNTIME_DIR, WLR_BACKENDS=headless, WLR_RENDERER=pixman,
  WLR_LIBINPUT_NO_DEVICES=1, minimal config (HEADLESS-1 1280x800, xwayland disable), keeps a virtual
  keyboard alive with `wtype -s 86400000`, sets VAULTCRT_WAYLAND_E2E=1, unsets DISPLAY.
- crates/app/tests/wayland_e2e.rs (feature mcp-test, Linux only, skipped unless VAULTCRT_WAYLAND_E2E=1).
- Manual exploration confirmed: copy (Select All + context menu Copy, or triple click) fills both
  CLIPBOARD and PRIMARY; Ctrl+Shift+V pastes CLIPBOARD; middle click pastes PRIMARY; multi-line paste
  shows "Paste multiple lines?".

## Findings
- Headless sway has no input devices: seat capabilities 0. egui's Wayland clipboard
  (smithay-clipboard) binds wl_data_device only while the seat has a keyboard, and releases it when the
  keyboard disappears. Without a persistent virtual keyboard, copies silently never reach the
  compositor. Not a VaultCRT bug as such, but worth noting: a Wayland seat without a keyboard
  (e.g. some headless/remote setups) would lose clipboard support.
- /proc/<pid>/net/unix shows no path for the client's connected Wayland socket (unnamed peer end),
  so socket-path matching fails; use the WaylandWindowHandle log line instead.

## Next steps
1. Fix copy test (fails: CLIPBOARD stays at seed after Select All + Copy) and the socket check.
2. Run full check suite; add CI job; docs.
3. Push WIP here; merge to main after checks + CI green.

## How to run
    scripts/wayland-test.sh            # runs the wayland_e2e tests
    scripts/wayland-test.sh <command>  # runs any command inside headless sway
Use rustup toolchain (Rust 1.100.1), not /usr cargo.

## Open issues
- wayland_copy_fills_clipboard_and_primary fails in the automated test although the same steps worked
  manually.
