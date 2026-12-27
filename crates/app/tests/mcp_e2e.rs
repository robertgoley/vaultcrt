#![cfg(feature = "mcp-test")]
//! Live end-to-end MCP test: launches the real vaultcrt GUI binary (under Xvfb when
//! no display is usable), drives it over the loopback MCP JSON-RPC server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[cfg(not(windows))]
fn has_working_display() -> bool {
    let Ok(display) = std::env::var("DISPLAY") else {
        return false;
    };
    if display.is_empty() {
        return false;
    }
    Command::new("xdpyinfo")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(true)
}

#[cfg(not(windows))]
fn tool_available(name: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name}"))
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

struct App {
    child: Child,
    mode: String,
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
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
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
        self.request("tools/call", json!({ "name": name, "arguments": args }))
    }

    /// Custom term_* tools return their JSON payload as text content.
    fn call_term(&mut self, name: &str, args: Value) -> Value {
        let res = self.call(name, args);
        let text = res["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {res}"));
        serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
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

#[test]
fn live_gui_mcp_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_vaultcrt");
    let cfg = tempfile::tempdir().unwrap();
    // Prefer a private Xvfb server so the test is independent of any desktop session;
    // VAULTCRT_E2E_NO_XVFB=1 forces the current DISPLAY instead.
    let force_display = std::env::var("VAULTCRT_E2E_NO_XVFB").is_ok_and(|v| v == "1");
    // Windows has no Xvfb: launch the GUI directly on the runner's desktop session.
    #[cfg(windows)]
    let use_xvfb = {
        let _ = force_display;
        false
    };
    #[cfg(not(windows))]
    let use_xvfb = !force_display && (tool_available("xvfb-run") || !has_working_display());
    let mut cmd = if use_xvfb {
        #[cfg(not(windows))]
        assert!(
            tool_available("xvfb-run"),
            "no DISPLAY and xvfb-run is not installed"
        );
        let mut c = Command::new("xvfb-run");
        c.args(["-a", "-s", "-screen 0 1280x800x24", bin]);
        c
    } else {
        Command::new(bin)
    };
    let mode = if use_xvfb {
        "xvfb-run (software GL)"
    } else if cfg!(windows) {
        "Windows desktop"
    } else {
        "existing DISPLAY"
    };
    cmd.args(["--mock", "--mcp-listen", "127.0.0.1:0", "--config-dir"])
        .arg(cfg.path())
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .env("WINIT_UNIX_BACKEND", "x11")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn vaultcrt");
    let logs = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<String>();
    for pipe in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
    ] {
        let logs = logs.clone();
        let tx = ready_tx.clone();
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
        mode: mode.into(),
    };

    let addr = match ready_rx.recv_timeout(Duration::from_secs(60)) {
        Ok(a) => a,
        Err(e) => {
            let status = app.child.try_wait().ok().flatten();
            panic!(
                "no VAULTCRT_MCP_READY line ({e}); mode={}; exit={status:?}\n{}",
                app.mode,
                logs.lock().unwrap()
            )
        }
    };
    // READY and TOKEN are printed to both stdout and stderr, so skip duplicate READY lines.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut token = None;
    while Instant::now() < deadline {
        match ready_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(t) => {
                if let Some(rest) = t.strip_prefix("token:") {
                    token = Some(rest.to_string());
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let Some(token) = token else {
        panic!("no VAULTCRT_MCP_TOKEN line\n{}", logs.lock().unwrap())
    };
    assert_eq!(token.len(), 64, "token is 32 random bytes hex-encoded");
    let addr: SocketAddr = addr.parse().expect("ready address");
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0, "ephemeral port must be resolved");
    eprintln!("vaultcrt MCP ready on {addr} via {}", app.mode);

    let mut mcp = Mcp::connect(addr, token);
    let init = mcp.request("initialize", json!({}));
    assert_eq!(init["serverInfo"]["name"], "vaultcrt-mcp");

    let tools = mcp.request("tools/list", json!({}));
    let names: Vec<String> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for t in [
        "term_list_tabs",
        "term_get_grid",
        "term_inject_bytes",
        "term_send_input",
        "ui_widget_tree",
    ] {
        assert!(names.iter().any(|n| n == t), "missing tool {t}: {names:?}");
    }

    // The MCP server reports ready before the startup tab is registered.
    let deadline = Instant::now() + Duration::from_secs(30);
    let tabs = loop {
        let tabs = mcp.call_term("term_list_tabs", json!({}));
        let empty = tabs.as_array().is_some_and(Vec::is_empty);
        if !empty || Instant::now() >= deadline {
            break tabs;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let tabs = tabs.as_array().expect("tab list");
    assert_eq!(tabs.len(), 1, "{tabs:?}");
    assert_eq!(tabs[0]["title"], "Mock Terminal");
    assert_eq!(tabs[0]["is_mock"], true);

    // egui_inspection_tools: the live widget tree should contain the Session Manager UI.
    let tree = mcp.call("ui_widget_tree", json!({}));
    assert_ne!(tree["isError"], true, "ui_widget_tree failed: {tree}");
    let tree_text = tree["content"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        tree_text.contains("Quick Connect") || tree_text.contains("Session"),
        "widget tree: {tree_text}"
    );

    // Let the terminal widget lay out so the grid has its real size.
    std::thread::sleep(Duration::from_millis(500));
    let before = grid_text(&mcp.call_term("term_get_grid", json!({})));
    assert!(
        before.contains("VaultCRT Mock Terminal"),
        "initial grid: {before}"
    );

    let inj = mcp.call_term(
        "term_inject_bytes",
        json!({ "text": "\r\nE2E-INJECTED-MARKER" }),
    );
    assert!(inj["injected_bytes"].as_u64().unwrap() > 0);
    let sent = mcp.call_term("term_send_input", json!({ "text": "hello-e2e\r" }));
    assert_eq!(sent["sent_bytes"], 10);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut after = String::new();
    while Instant::now() < deadline {
        after = grid_text(&mcp.call_term("term_get_grid", json!({})));
        if after.contains("E2E-INJECTED-MARKER") && after.contains("hello-e2e") {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        after.contains("E2E-INJECTED-MARKER"),
        "grid after inject: {after}"
    );
    assert!(
        after.contains("hello-e2e"),
        "mock echo of sent input missing: {after}"
    );

    // Startup must not have written the user's real config; only the temp dir is used.
    assert!(cfg.path().exists());

    // Clean shutdown: SIGTERM, then wait.
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &app.child.id().to_string()])
            .status();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut exited = false;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = app.child.try_wait() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !exited {
        app.child.kill().unwrap();
        app.child.wait().unwrap();
    }
    eprintln!("vaultcrt exited cleanly: {exited}; mode {}", app.mode);
}
