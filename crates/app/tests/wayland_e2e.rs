#![cfg(all(feature = "mcp-test", target_os = "linux"))]
//! Wayland end-to-end tests: launch the real vaultcrt GUI as a native Wayland client under a
//! headless sway compositor (see scripts/wayland-test.sh) and drive it over the loopback MCP
//! server. Clipboard checks go through the compositor with wl-clipboard (wl-copy / wl-paste),
//! so they observe what other Wayland clients see on CLIPBOARD and PRIMARY.
//!
//! Every test is skipped unless VAULTCRT_WAYLAND_E2E=1, WAYLAND_DISPLAY is set and DISPLAY is
//! unset, so the normal Xvfb test runs are unaffected.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The tests share one compositor and its CLIPBOARD/PRIMARY selections, so run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn wayland_env_present() -> bool {
    let enabled = std::env::var("VAULTCRT_WAYLAND_E2E").is_ok_and(|v| v == "1");
    let wayland = std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty());
    let no_x11 = std::env::var("DISPLAY").map_or(true, |v| v.is_empty());
    if !(enabled && wayland && no_x11) {
        eprintln!(
            "skipping Wayland e2e test: run it with scripts/wayland-test.sh \
             (needs VAULTCRT_WAYLAND_E2E=1, WAYLAND_DISPLAY set, DISPLAY unset)"
        );
        return false;
    }
    true
}

struct App {
    child: Child,
    mcp: Mcp,
    logs: Arc<Mutex<String>>,
    _cfg: tempfile::TempDir,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Mcp {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next_id: u64,
    token: String,
}

impl Mcp {
    fn connect(addr: SocketAddr, token: String) -> Self {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match TcpStream::connect(addr) {
                Ok(s) => {
                    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                    return Self {
                        reader: BufReader::new(s.try_clone().unwrap()),
                        writer: s,
                        next_id: 1,
                        token,
                    };
                }
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("connect MCP {addr}: {e}"),
            }
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params, "auth": self.token });
        writeln!(self.writer, "{req}").unwrap();
        loop {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).expect("read MCP response");
            assert!(n > 0, "MCP connection closed");
            let v: Value = serde_json::from_str(line.trim()).expect("JSON response");
            if v.get("id").and_then(Value::as_u64) == Some(id) {
                assert!(v.get("error").is_none(), "{method} error: {v}");
                return v["result"].clone();
            }
        }
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let res = self.request("tools/call", json!({ "name": name, "arguments": args }));
        assert_ne!(res["isError"], true, "{name} failed: {res}");
        res
    }

    /// Custom term_* tools return their JSON payload as text content.
    fn call_term(&mut self, name: &str, args: Value) -> Value {
        let res = self.call(name, args);
        let text = res["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {res}"));
        serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
    }

    fn ui_text(&mut self, name: &str, args: Value) -> String {
        let res = self.call(name, args);
        res["content"]
            .as_array()
            .map(|c| {
                c.iter()
                    .filter_map(|c| c["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }
}

fn grid_text(grid: &Value) -> String {
    grid["lines"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

impl App {
    /// Launches VaultCRT directly (no xvfb-run, no --mock) so it opens a Local Shell tab.
    fn launch() -> Self {
        let bin = env!("CARGO_BIN_EXE_vaultcrt");
        let cfg = tempfile::tempdir().unwrap();
        let mut child = Command::new(bin)
            .args(["--mcp-listen", "127.0.0.1:0", "--config-dir"])
            .arg(cfg.path())
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .env("RUST_LOG", "debug")
            .env_remove("DISPLAY")
            .env_remove("WINIT_UNIX_BACKEND")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vaultcrt");
        let logs = Arc::new(Mutex::new(String::new()));
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        for pipe in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
        ] {
            let logs = logs.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if let Some(rest) = line.trim().strip_prefix("VAULTCRT_MCP_READY=") {
                        let _ = tx.send(rest.to_string());
                    }
                    if let Some(rest) = line.trim().strip_prefix("VAULTCRT_MCP_TOKEN=") {
                        let _ = tx.send(format!("token:{rest}"));
                    }
                    logs.lock().unwrap().push_str(&line);
                    logs.lock().unwrap().push('\n');
                }
            });
        }
        let mut app = App {
            child,
            mcp: Mcp {
                reader: BufReader::new(TcpStream::connect("127.0.0.1:9").unwrap_or_else(|_| {
                    // Placeholder replaced below; never used before then.
                    std::net::TcpListener::bind("127.0.0.1:0")
                        .and_then(|l| TcpStream::connect(l.local_addr().unwrap()))
                        .unwrap()
                })),
                writer: TcpStream::connect("127.0.0.1:9").unwrap_or_else(|_| {
                    std::net::TcpListener::bind("127.0.0.1:0")
                        .and_then(|l| TcpStream::connect(l.local_addr().unwrap()))
                        .unwrap()
                }),
                next_id: 1,
                token: String::new(),
            },
            logs,
            _cfg: cfg,
        };
        let mut addr = None;
        let mut token = None;
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline && (addr.is_none() || token.is_none()) {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(v) => {
                    if let Some(t) = v.strip_prefix("token:") {
                        token.get_or_insert(t.to_string());
                    } else {
                        addr.get_or_insert(v);
                    }
                }
                Err(_) => break,
            }
        }
        let (Some(addr), Some(token)) = (addr, token) else {
            let status = app.child.try_wait().ok().flatten();
            panic!(
                "no VAULTCRT_MCP_READY/TOKEN line; exit={status:?}\n{}",
                app.logs.lock().unwrap()
            );
        };
        let addr: SocketAddr = addr.parse().expect("ready address");
        assert!(addr.ip().is_loopback());
        app.mcp = Mcp::connect(addr, token);
        app.mcp.request("initialize", json!({}));

        // Wait for the startup Local Shell tab.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let tabs = app.mcp.call_term("term_list_tabs", json!({}));
            if tabs.as_array().is_some_and(|t| !t.is_empty()) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no tab appeared\n{}",
                app.logs.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(500));
        app
    }

    fn grid(&mut self) -> String {
        grid_text(&self.mcp.call_term("term_get_grid", json!({})))
    }

    fn send(&mut self, text: &str) {
        self.mcp
            .call_term("term_send_input", json!({ "text": text }));
    }

    fn wait_grid_contains(&mut self, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let g = self.grid();
            if g.contains(needle) || Instant::now() >= deadline {
                return g;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn ui_contains(&mut self, text: &str) -> bool {
        self.mcp
            .ui_text("ui_widget_tree", json!({ "content_contains": text }))
            .contains(text)
    }

    fn click_button(&mut self, label: &str) {
        self.mcp.call(
            "ui_click",
            json!({ "label_contains": label, "role": "Button" }),
        );
    }

    /// Clears the shell's current input line (Ctrl+U) and focuses the terminal pane.
    fn reset_input_line(&mut self) {
        self.send("\u{15}");
        self.mcp
            .call("ui_click", json!({ "pos": { "x": 700, "y": 400 } }));
        std::thread::sleep(Duration::from_millis(300));
    }

    /// Selects the whole terminal with the context menu's Select All, then copies it with Copy.
    fn select_all_and_copy(&mut self) {
        self.mcp.call(
            "ui_click",
            json!({ "pos": { "x": 700, "y": 400 }, "button": "secondary" }),
        );
        std::thread::sleep(Duration::from_millis(400));
        self.click_button("Select All");
        std::thread::sleep(Duration::from_millis(300));
        self.mcp.call(
            "ui_click",
            json!({ "pos": { "x": 700, "y": 400 }, "button": "secondary" }),
        );
        std::thread::sleep(Duration::from_millis(400));
        self.click_button("Copy");
        std::thread::sleep(Duration::from_millis(500));
    }

    fn paste_clipboard(&mut self) {
        self.mcp.call(
            "ui_press_key",
            json!({ "key": "V", "modifiers": { "ctrl": true, "shift": true } }),
        );
    }
}

/// Reads CLIPBOARD (primary = false) or PRIMARY (primary = true) through the compositor.
fn read_selection(primary: bool) -> Option<String> {
    let mut cmd = Command::new("wl-paste");
    cmd.arg("--no-newline");
    if primary {
        cmd.arg("--primary");
    }
    let out = cmd.stderr(Stdio::null()).output().expect("run wl-paste");
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn wait_selection(primary: bool, needle: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let got = read_selection(primary);
        if got.as_deref().is_some_and(|s| s.contains(needle)) || Instant::now() >= deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

/// Seeds CLIPBOARD or PRIMARY with wl-copy, which keeps owning the selection in the background.
fn seed_selection(primary: bool, text: &str) {
    let mut cmd = Command::new("wl-copy");
    if primary {
        cmd.arg("--primary");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .expect("run wl-copy (wl-clipboard installed?)");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "wl-copy failed: {status}");
    let got = wait_selection(primary, text.trim_end(), Duration::from_secs(5));
    assert_eq!(
        got.as_deref().map(str::trim_end),
        Some(text.trim_end()),
        "wl-copy did not seed the selection"
    );
}

/// Socket paths the process holds open, from /proc/<pid>/fd.
fn open_sockets(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return out;
    };
    let links: Vec<String> = fds
        .filter_map(|e| e.ok())
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let unix = std::fs::read_to_string(format!("/proc/{pid}/net/unix")).unwrap_or_default();
    for link in &links {
        if let Some(inode) = link
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            for line in unix.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                // Num RefCount Protocol Flags Type St Inode Path
                if cols.len() >= 8 && cols[6] == inode {
                    out.push(cols[7].to_string());
                }
            }
        } else {
            out.push(link.clone());
        }
    }
    out
}

#[test]
fn wayland_app_starts_as_native_wayland_client_and_mcp_is_ready() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    let logs = app.logs.lock().unwrap().clone();
    assert!(
        logs.contains("WaylandWindowHandle"),
        "eframe did not create a Wayland GL surface:\n{logs}"
    );
    assert!(
        logs.contains("not an X11 session"),
        "scale policy did not detect Wayland:\n{logs}"
    );
    let sockets = open_sockets(app.child.id());
    assert!(
        !sockets.iter().any(|s| s.contains("X11-unix")),
        "process is connected to an X server: {sockets:?}"
    );
    // Verify sway sees our process as a native Wayland window (not XWayland).
    // (/proc/<pid>/net/unix leaves the peer path empty on client-side Unix sockets.)
    let tree_out = Command::new("swaymsg")
        .args(["-t", "get_tree"])
        .output()
        .expect("run swaymsg -t get_tree");
    assert!(tree_out.status.success(), "swaymsg get_tree failed");
    let sway_tree = String::from_utf8_lossy(&tree_out.stdout);
    let pid_needle = format!(r#""pid": {}"#, app.child.id());
    assert!(
        sway_tree.contains(&pid_needle),
        "sway tree does not list VaultCRT pid {}: {sway_tree}",
        app.child.id()
    );

    let tabs = app.mcp.call_term("term_list_tabs", json!({}));
    assert_eq!(tabs[0]["protocol"], "local-shell", "{tabs}");
    let tree = app.mcp.ui_text("ui_widget_tree", json!({}));
    assert!(tree.contains("Session"), "widget tree: {tree}");
}

#[test]
fn wayland_local_shell_echoes_text() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    app.send("echo WL-ECHO-MARKER-42\r");
    let grid = app.wait_grid_contains("WL-ECHO-MARKER-42", Duration::from_secs(10));
    assert!(
        grid.matches("WL-ECHO-MARKER-42").count() >= 2,
        "typed command and its output should both be visible:\n{grid}"
    );
}

#[test]
fn wayland_copy_fills_clipboard_and_primary() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    seed_selection(false, "SEED-CLIPBOARD-BEFORE-COPY");
    seed_selection(true, "SEED-PRIMARY-BEFORE-COPY");
    app.send("echo WL-COPY-MARKER-77\r");
    let grid = app.wait_grid_contains("WL-COPY-MARKER-77", Duration::from_secs(10));
    assert!(grid.contains("WL-COPY-MARKER-77"), "{grid}");
    std::thread::sleep(Duration::from_millis(300));

    // Deliver a real Wayland key event so the client holds a valid input serial:
    // synthetic MCP clicks do not generate compositor serials, and smithay-clipboard's
    // last serial after wl_keyboard.enter is wl_keyboard.modifiers, which wlroots
    // rejects for set_selection.
    let status = Command::new("wtype")
        .args(["-k", "F24"])
        .status()
        .expect("run wtype -k F24");
    assert!(status.success(), "wtype failed: {status}");
    std::thread::sleep(Duration::from_millis(100));

    app.select_all_and_copy();

    let clip = wait_selection(false, "WL-COPY-MARKER-77", Duration::from_secs(5));
    let prim = wait_selection(true, "WL-COPY-MARKER-77", Duration::from_secs(5));
    assert!(
        clip.as_deref()
            .is_some_and(|s| s.contains("WL-COPY-MARKER-77")),
        "CLIPBOARD after Copy: {clip:?}"
    );
    assert!(
        prim.as_deref()
            .is_some_and(|s| s.contains("WL-COPY-MARKER-77")),
        "PRIMARY after Copy: {prim:?}"
    );
}

#[test]
fn wayland_paste_reads_clipboard() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    app.reset_input_line();
    seed_selection(false, "WL-PASTE-CLIP-31");
    seed_selection(true, "WL-PASTE-PRIM-OTHER");
    app.paste_clipboard();
    let grid = app.wait_grid_contains("WL-PASTE-CLIP-31", Duration::from_secs(10));
    assert!(
        grid.contains("WL-PASTE-CLIP-31"),
        "Ctrl+Shift+V did not paste CLIPBOARD:\n{grid}"
    );
    assert!(
        !grid.contains("WL-PASTE-PRIM-OTHER"),
        "Ctrl+Shift+V pasted PRIMARY instead of CLIPBOARD:\n{grid}"
    );
}

#[test]
fn wayland_middle_click_pastes_primary() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    app.reset_input_line();
    seed_selection(false, "WL-MIDDLE-CLIP-OTHER");
    seed_selection(true, "WL-MIDDLE-PRIM-58");
    app.mcp.call(
        "ui_click",
        json!({ "pos": { "x": 700, "y": 400 }, "button": "middle" }),
    );
    let grid = app.wait_grid_contains("WL-MIDDLE-PRIM-58", Duration::from_secs(10));
    assert!(
        grid.contains("WL-MIDDLE-PRIM-58"),
        "middle click did not paste PRIMARY:\n{grid}"
    );
    assert!(
        !grid.contains("WL-MIDDLE-CLIP-OTHER"),
        "middle click pasted CLIPBOARD instead of PRIMARY:\n{grid}"
    );
}

#[test]
fn wayland_multiline_paste_asks_for_confirmation() {
    let _guard = serial();
    if !wayland_env_present() {
        return;
    }
    let mut app = App::launch();
    app.reset_input_line();
    seed_selection(false, "WL-MULTI-ONE\nWL-MULTI-TWO\n");
    app.paste_clipboard();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !app.ui_contains("Paste multiple lines?") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(
        app.ui_contains("Paste multiple lines?"),
        "multi-line paste confirmation did not appear"
    );
    let grid = app.grid();
    assert!(
        !grid.contains("WL-MULTI-ONE"),
        "multi-line paste reached the shell before confirmation:\n{grid}"
    );
    app.click_button("Cancel");
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !app.ui_contains("Paste multiple lines?"),
        "Cancel did not close the confirmation"
    );
    let grid = app.grid();
    assert!(
        !grid.contains("WL-MULTI-ONE"),
        "cancelled paste reached the shell:\n{grid}"
    );
}
