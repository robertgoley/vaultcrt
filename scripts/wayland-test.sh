#!/usr/bin/env bash
# Run a command with VaultCRT on a native Wayland display provided by a headless sway
# compositor, the Wayland counterpart of `xvfb-run -a`.
#
#   scripts/wayland-test.sh cargo test -p vaultcrt-app --features mcp-test --test wayland_e2e
#
# With no command, runs the Wayland end-to-end tests above.
#
# Requirements: sway, wl-clipboard, wtype, and Mesa software rendering (llvmpipe) for the
# app's glow/EGL context. The compositor itself uses the pixman renderer when available.
#
# The script starts sway with the headless backend, a private XDG_RUNTIME_DIR and a minimal
# config (one 1280x800 headless output, XWayland disabled), then runs the command with
# WAYLAND_DISPLAY set, DISPLAY and WINIT_UNIX_BACKEND unset, and VAULTCRT_WAYLAND_E2E=1.
#
# Headless sway has no input devices, so its seat starts with no keyboard capability. egui's
# Wayland clipboard (smithay-clipboard) only binds the clipboard when the seat has a keyboard
# and drops it again when the keyboard goes away, so the script keeps a virtual keyboard
# (wtype) connected for the whole run. Without it, copies never reach CLIPBOARD or PRIMARY.
set -euo pipefail

for tool in sway swaymsg wl-paste wl-copy wtype; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "wayland-test.sh: $tool is not installed (need sway, wl-clipboard, wtype)" >&2
    exit 1
  fi
done

if [ "$#" -eq 0 ]; then
  set -- cargo test -p vaultcrt-app --features mcp-test --test wayland_e2e
fi

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vaultcrt-wayland.XXXXXX")"
chmod 700 "$RUN_DIR"
SWAY_PID=""
WTYPE_PID=""
cleanup() {
  [ -n "$WTYPE_PID" ] && kill "$WTYPE_PID" 2>/dev/null || true
  [ -n "$SWAY_PID" ] && kill "$SWAY_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [ -n "${WAYLAND_TEST_KEEP_LOGS:-}" ]; then
    echo "wayland-test.sh: logs kept in $RUN_DIR" >&2
  else
    rm -rf "$RUN_DIR"
  fi
}
trap cleanup EXIT

cat > "$RUN_DIR/sway.conf" <<'EOF'
# Minimal headless config for VaultCRT Wayland tests.
output HEADLESS-1 resolution 1280x800
xwayland disable
default_border none
EOF

export XDG_RUNTIME_DIR="$RUN_DIR"
export WLR_BACKENDS=headless
export WLR_LIBINPUT_NO_DEVICES=1
export WLR_RENDERER="${WLR_RENDERER:-pixman}"
unset WAYLAND_DISPLAY DISPLAY SWAYSOCK WAYLAND_DEBUG

sway -c "$RUN_DIR/sway.conf" > "$RUN_DIR/sway.log" 2>&1 &
SWAY_PID=$!

for _ in $(seq 1 100); do
  SOCK="$(find "$RUN_DIR" -maxdepth 1 -name 'wayland-*' ! -name '*.lock' -print -quit)"
  if [ -n "$SOCK" ] && [ -n "$(find "$RUN_DIR" -maxdepth 1 -name 'sway-ipc.*.sock' -print -quit)" ]; then
    break
  fi
  if ! kill -0 "$SWAY_PID" 2>/dev/null; then
    echo "wayland-test.sh: sway exited during startup" >&2
    cat "$RUN_DIR/sway.log" >&2
    exit 1
  fi
  sleep 0.1
done
if [ -z "${SOCK:-}" ]; then
  echo "wayland-test.sh: sway did not create a Wayland socket" >&2
  cat "$RUN_DIR/sway.log" >&2
  exit 1
fi
export WAYLAND_DISPLAY="$(basename "$SOCK")"
export SWAYSOCK="$(find "$RUN_DIR" -maxdepth 1 -name 'sway-ipc.*.sock' -print -quit)"

# Make sure the headless output exists (sway creates HEADLESS-1 itself with this backend).
if ! swaymsg -t get_outputs | grep -q '"name": "HEADLESS-1"'; then
  swaymsg create_output >/dev/null
fi

# Keep a virtual keyboard connected so the seat keeps its keyboard capability.
wtype -s 86400000 > "$RUN_DIR/wtype.log" 2>&1 &
WTYPE_PID=$!
for _ in $(seq 1 50); do
  if swaymsg -t get_seats | grep -q '"capabilities": [1-9]'; then
    break
  fi
  sleep 0.1
done
if ! swaymsg -t get_seats | grep -q '"capabilities": [1-9]'; then
  echo "wayland-test.sh: virtual keyboard did not add seat capabilities" >&2
  cat "$RUN_DIR/wtype.log" >&2
  exit 1
fi

echo "wayland-test.sh: sway headless on WAYLAND_DISPLAY=$WAYLAND_DISPLAY (renderer $WLR_RENDERER), DISPLAY unset" >&2

export VAULTCRT_WAYLAND_E2E=1
export LIBGL_ALWAYS_SOFTWARE=1
unset WINIT_UNIX_BACKEND

set +e
"$@"
STATUS=$?
set -e
if [ "$STATUS" -ne 0 ]; then
  echo "wayland-test.sh: command failed with status $STATUS; sway log tail:" >&2
  tail -n 40 "$RUN_DIR/sway.log" >&2
fi
exit "$STATUS"
