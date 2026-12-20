//! Main SecureCRT-style application shell built on `eframe` / `egui` 0.38 and `egui_dock` 0.23.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText};
use egui_dock::{DockArea, DockState, Style, TabViewer};
use parking_lot::Mutex;
use termbot_core::config::SessionTree;
use termbot_core::traits::{Emulation, ProtocolKind, Transport};
use termbot_mcp::{McpServerHandle, TabHandle, TerminalRegistry};
use termbot_net::local_pty::LocalPtyTransport;
use termbot_net::mock::MockTransport;
use termbot_term::core::{CursorPref, Feeder, GridSize, QueryPalette, SharedTerm, new_terminal, term_config};
use termbot_term::scheme::SCHEMES;
use uuid::Uuid;

use crate::button_bar::show_button_bar;
use crate::command_window::CommandWindowState;
use crate::session_manager::{SessionManagerAction, SessionManagerState};
use crate::terminal_widget::{self, Action, RepaintThrottler, SplitDir, TermStyle, TermView};

struct SessionTab {
    title: String,
    protocol: ProtocolKind,
    emulation: Emulation,
    shared: SharedTerm,
    _feeder: Arc<Mutex<Feeder>>,
    transport: Arc<dyn Transport>,
    _mock: Option<Arc<MockTransport>>,
    view: TermView,
}

/// Startup configuration passed from `main.rs`.
pub struct AppOptions {
    pub start_mock: bool,
    pub mcp_addr: Option<SocketAddr>,
    pub runtime: Arc<tokio::runtime::Runtime>,
}

pub struct TermBotApp {
    ctx: egui::Context,
    tree: SessionTree,
    session_manager: SessionManagerState,
    command_window: CommandWindowState,
    dock_state: DockState<Uuid>,
    tabs: HashMap<Uuid, SessionTab>,
    active_tab: Option<Uuid>,
    registry: TerminalRegistry,
    _mcp_server: Option<McpServerHandle>,
    mcp_bound_addr: Option<SocketAddr>,
    show_session_manager: bool,
    show_button_bar: bool,
    show_command_window: bool,
    scheme_index: usize,
    font_size: f32,
    status_notice: Option<String>,
}

impl TermBotApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: AppOptions) -> Self {
        let ctx = cc.egui_ctx.clone();
        let registry = TerminalRegistry::new();

        // Start loopback-only MCP server if explicitly opted in at runtime.
        let (mcp_server, mcp_bound_addr, status_notice) = if let Some(addr) = opts.mcp_addr {
            let handler = termbot_mcp::McpHandler::new(registry.clone());
            match opts
                .runtime
                .block_on(termbot_mcp::server::serve_loopback(addr, handler))
            {
                Ok(handle) => {
                    let bound = handle.local_addr;
                    (
                        Some(handle),
                        Some(bound),
                        Some(format!("MCP test server listening on {bound}")),
                    )
                }
                Err(err) => (None, None, Some(format!("MCP start failed: {err}"))),
            }
        } else {
            (None, None, None)
        };

        let mut app = Self {
            ctx,
            tree: SessionTree::sample(),
            session_manager: SessionManagerState::default(),
            command_window: CommandWindowState::new(),
            dock_state: DockState::new(Vec::new()),
            tabs: HashMap::new(),
            active_tab: None,
            registry,
            _mcp_server: mcp_server,
            mcp_bound_addr,
            show_session_manager: true,
            show_button_bar: true,
            show_command_window: true,
            scheme_index: 0,
            font_size: 13.0,
            status_notice,
        };

        // Launch cleanly into a working Local Shell (or Mock Terminal if --mock was passed).
        if opts.start_mock {
            app.open_mock_tab("Mock Terminal");
        } else if let Err(e) = app.open_local_shell_tab("Local Shell") {
            app.status_notice = Some(format!("Local shell unavailable ({e}); opened Mock tab"));
            app.open_mock_tab("Mock Terminal");
        }

        app
    }

    fn make_terminal(&self) -> (SharedTerm, Arc<Mutex<Feeder>>) {
        let scheme = &SCHEMES[self.scheme_index];
        let (shared, rx) = new_terminal(
            term_config(10_000, CursorPref::Block, false),
            GridSize { cols: 80, rows: 24 },
            QueryPalette::from(scheme),
        );
        let feeder = Arc::new(Mutex::new(Feeder::new(shared.clone(), rx)));
        (shared, feeder)
    }

    fn open_local_shell_tab(&mut self, title: &str) -> anyhow::Result<Uuid> {
        let (shared, feeder) = self.make_terminal();
        let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
        let feeder_sink = feeder.clone();
        let sink: termbot_net::OutputSink = Arc::new(move |bytes| {
            let _ = feeder_sink.lock().feed(bytes);
            throttler.request_repaint();
        });
        let emulation = Emulation::Xterm256Color;
        let transport: Arc<dyn Transport> =
            Arc::new(LocalPtyTransport::spawn(80, 24, emulation.term_env(), None, sink)?);

        Ok(self.insert_tab(title, ProtocolKind::LocalShell, emulation, shared, feeder, transport, None))
    }

    fn open_mock_tab(&mut self, title: &str) -> Uuid {
        let (shared, feeder) = self.make_terminal();
        let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
        let feeder_sink = feeder.clone();
        let sink: termbot_net::OutputSink = Arc::new(move |bytes| {
            let _ = feeder_sink.lock().feed(bytes);
            throttler.request_repaint();
        });
        let mock = MockTransport::new(sink, true);
        mock.inject_output(
            b"\x1b[1;36mTermBot Mock Terminal\x1b[0m (deterministic MCP test transport)\r\nmock> ",
        );
        self.insert_tab(
            title,
            ProtocolKind::Mock,
            Emulation::Xterm256Color,
            shared,
            feeder,
            mock.clone(),
            Some(mock),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_tab(
        &mut self,
        title: &str,
        protocol: ProtocolKind,
        emulation: Emulation,
        shared: SharedTerm,
        feeder: Arc<Mutex<Feeder>>,
        transport: Arc<dyn Transport>,
        mock: Option<Arc<MockTransport>>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let view = TermView::new(egui::Id::NULL.with(("termbot-tab", id)));
        self.registry.register(TabHandle {
            id,
            title: title.to_string(),
            protocol,
            terminal: shared.clone(),
            transport: transport.clone(),
            mock: mock.clone(),
        });
        self.tabs.insert(
            id,
            SessionTab {
                title: title.to_string(),
                protocol,
                emulation,
                shared,
                _feeder: feeder,
                transport,
                _mock: mock,
                view,
            },
        );
        self.dock_state.push_to_focused_leaf(id);
        self.active_tab = Some(id);
        self.registry.set_active(id);
        id
    }

    fn open_configured_session(&mut self, session_id: Uuid) {
        let Some((name, cfg)) = self.tree.resolve_session(session_id) else {
            return;
        };
        match cfg.protocol {
            ProtocolKind::LocalShell => {
                if let Err(e) = self.open_local_shell_tab(&name) {
                    self.status_notice = Some(format!("Failed to open {name}: {e}"));
                }
            }
            ProtocolKind::Mock => {
                self.open_mock_tab(&name);
            }
            ProtocolKind::Telnet => {
                let (shared, feeder) = self.make_terminal();
                let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
                let feeder_sink = feeder.clone();
                let sink: termbot_net::OutputSink = Arc::new(move |bytes| {
                    let _ = feeder_sink.lock().feed(bytes);
                    throttler.request_repaint();
                });
                match termbot_net::telnet::TelnetTransport::connect(
                    &cfg.host,
                    cfg.port,
                    80,
                    24,
                    cfg.emulation.term_env(),
                    sink,
                ) {
                    Ok(t) => {
                        self.insert_tab(&name, ProtocolKind::Telnet, cfg.emulation, shared, feeder, Arc::new(t), None);
                    }
                    Err(e) => self.status_notice = Some(format!("Telnet {name} failed: {e}")),
                }
            }
            ProtocolKind::Raw => {
                let (shared, feeder) = self.make_terminal();
                let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
                let feeder_sink = feeder.clone();
                let sink: termbot_net::OutputSink = Arc::new(move |bytes| {
                    let _ = feeder_sink.lock().feed(bytes);
                    throttler.request_repaint();
                });
                match termbot_net::telnet::RawTcpTransport::connect(&cfg.host, cfg.port, sink) {
                    Ok(t) => {
                        self.insert_tab(&name, ProtocolKind::Raw, cfg.emulation, shared, feeder, Arc::new(t), None);
                    }
                    Err(e) => self.status_notice = Some(format!("Raw TCP {name} failed: {e}")),
                }
            }
            ProtocolKind::Ssh2 => {
                self.status_notice = Some(format!(
                    "SSH2 session '{name}' ({}:{}) ready — wire credential prompt in next milestone",
                    cfg.host, cfg.port
                ));
            }
            ProtocolKind::Serial => {
                self.status_notice = Some("Serial transport is deferred (stubbed in termbot-core)".into());
            }
        }
    }

    fn send_to_targets(&self, bytes: &[u8], broadcast: bool) {
        if broadcast {
            for tab in self.tabs.values() {
                let _ = tab.transport.send_bytes(bytes);
            }
        } else if let Some(active) = self.active_tab
            && let Some(tab) = self.tabs.get(&active)
        {
            let _ = tab.transport.send_bytes(bytes);
        }
    }

    fn show_menu_bar(&mut self, ui: &mut egui::Ui) {
                egui::Panel::top("menu_bar").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("New Local Shell").clicked() {
                        let _ = self.open_local_shell_tab("Local Shell");
                        ui.close();
                    }
                    if ui.button("New Mock Terminal").clicked() {
                        self.open_mock_tab("Mock Terminal");
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                ui.menu_button("Edit", |ui| {
                    if ui.button("Copy").clicked() {
                        if let Some(id) = self.active_tab
                            && let Some(tab) = self.tabs.get(&id)
                        {
                            terminal_widget::copy_selection(&self.ctx, &tab.shared);
                        }
                        ui.close();
                    }
                    if ui.button("Clear Scrollback").clicked() {
                        if let Some(id) = self.active_tab
                            && let Some(tab) = self.tabs.get(&id)
                        {
                            terminal_widget::clear_scrollback(&tab.shared);
                        }
                        ui.close();
                    }
                });

                ui.menu_button("View", |ui| {
                    ui.checkbox(&mut self.show_session_manager, "Session Manager");
                    ui.checkbox(&mut self.show_button_bar, "Button Bar");
                    ui.checkbox(&mut self.show_command_window, "Command Window");
                    ui.separator();
                    ui.menu_button("Color Scheme", |ui| {
                        for (idx, scheme) in SCHEMES.iter().enumerate() {
                            if ui
                                .selectable_value(&mut self.scheme_index, idx, scheme.name)
                                .clicked()
                            {
                                ui.close();
                            }
                        }
                    });
                });

                ui.menu_button("Session", |ui| {
                    ui.checkbox(&mut self.command_window.broadcast, "Broadcast to All Tabs");
                    if ui.button("Disconnect Active").clicked() {
                        if let Some(id) = self.active_tab
                            && let Some(tab) = self.tabs.get(&id)
                        {
                            let _ = tab.transport.close();
                        }
                        ui.close();
                    }
                });

                ui.menu_button("Help", |ui| {
                    if ui.button("About TermBot").clicked() {
                        self.status_notice = Some(
                            "TermBot v0.1.0 — Rust egui 0.38 + russh 0.66 SecureCRT-style client (MIT)"
                                .into(),
                        );
                        ui.close();
                    }
                });
            });
        });
    }

    fn show_status_bar(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(id) = self.active_tab
                    && let Some(tab) = self.tabs.get(&id)
                {
                    let status = if tab.transport.is_connected() {
                        RichText::new("CONNECTED").color(Color32::from_rgb(90, 200, 120))
                    } else {
                        RichText::new("DISCONNECTED").color(Color32::from_rgb(220, 100, 100))
                    };
                    ui.label(status);
                    ui.separator();
                    ui.label(tab.protocol.label());
                    ui.separator();
                    ui.label(tab.emulation.label());
                    if let Some(grid) = tab.view.grid {
                        ui.separator();
                        ui.label(format!("{}x{}", grid.cols, grid.rows));
                    }
                } else {
                    ui.label("No active session");
                }

                if self.command_window.broadcast {
                    ui.separator();
                    ui.label(
                        RichText::new("BROADCAST ON")
                            .color(Color32::from_rgb(235, 110, 60))
                            .strong(),
                    );
                }

                if let Some(addr) = self.mcp_bound_addr {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("MCP: {addr}"))
                            .color(Color32::from_rgb(100, 180, 240)),
                    );
                }

                if let Some(ref notice) = self.status_notice {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(notice).small());
                    });
                }
            });
        });
    }
}

struct TermTabViewer<'a> {
    tabs: &'a mut HashMap<Uuid, SessionTab>,
    active_tab: &'a mut Option<Uuid>,
    registry: &'a TerminalRegistry,
    scheme_index: usize,
    font_size: &'a mut f32,
    pending_close: Vec<Uuid>,
    pending_split: Option<(Uuid, SplitDir)>,
    pending_new_tab: bool,
}

impl TabViewer for TermTabViewer<'_> {
    type Tab = Uuid;

    fn id(&mut self, tab: &mut Self::Tab) -> egui::Id {
        egui::Id::NULL.with(("dock-tab", *tab))
    }

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        self.tabs
            .get(tab)
            .map(|t| t.title.clone())
            .unwrap_or_else(|| "Terminal".into())
            .into()
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab_id: &mut Self::Tab) {
        let Some(tab) = self.tabs.get_mut(tab_id) else {
            return;
        };
        let is_active = *self.active_tab == Some(*tab_id);
        let scheme = &SCHEMES[self.scheme_index];
        let cell = terminal_widget::cell_size(ui.ctx(), *self.font_size);
        let style = TermStyle {
            font_size: *self.font_size,
            cell,
            scheme,
            real_bold: false,
            real_italic: false,
            option_as_meta: false,
            copy_on_select: false,
            cursor_blink: false,
        };

        let rect = ui.available_rect_before_wrap();
        let alive = tab.transport.is_connected();
        let resp = terminal_widget::show(
            ui,
            rect,
            &mut tab.view,
            &tab.shared,
            &style,
            is_active,
            true,
            alive,
        );

        if resp.activated {
            *self.active_tab = Some(*tab_id);
            self.registry.set_active(*tab_id);
        }
        if !resp.input.is_empty() {
            let _ = tab.transport.send_bytes(&resp.input);
        }
        if let Some((grid, _cw, _ch)) = resp.resized {
            let _ = tab.transport.resize(grid.cols as u16, grid.rows as u16);
        }
        if let Some(dir) = resp.split {
            self.pending_split = Some((*tab_id, dir));
        }
        if let Some(act) = resp.action {
            match act {
                Action::FontBigger => *self.font_size = (*self.font_size + 1.0).min(28.0),
                Action::FontSmaller => *self.font_size = (*self.font_size - 1.0).max(8.0),
                Action::SaveQuickCommand(_) | Action::OpenFilesAt(_) => {}
            }
        }
    }

    fn on_close(&mut self, tab: &mut Self::Tab) -> egui_dock::tab_viewer::OnCloseResponse {
        self.pending_close.push(*tab);
        egui_dock::tab_viewer::OnCloseResponse::Close
    }

    fn on_add(&mut self, _path: egui_dock::NodePath) {
        self.pending_new_tab = true;
    }
}

impl eframe::App for TermBotApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show_menu_bar(ui);
        self.show_status_bar(ui);

        if self.show_command_window {
            egui::Panel::bottom("command_window")
                .resizable(false)
                .show(ui, |ui| {
                    if let Some((bytes, broadcast)) = self.command_window.show(ui) {
                        self.send_to_targets(&bytes, broadcast);
                    }
                });
        }

        if self.show_button_bar {
            egui::Panel::bottom("button_bar")
                .resizable(false)
                .show(ui, |ui| {
                    if let Some(cmd) = show_button_bar(ui, &mut self.tree.button_bar) {
                        self.send_to_targets(&cmd.bytes, self.command_window.broadcast);
                    }
                });
        }

        if self.show_session_manager {
            egui::Panel::left("session_manager")
                .default_size(220.0)
                .resizable(true)
                .show(ui, |ui| {
                    if let Some(act) = self.session_manager.show(ui, &self.tree) {
                        match act {
                            SessionManagerAction::OpenSession(id) => {
                                self.open_configured_session(id);
                            }
                            SessionManagerAction::NewLocalShell => {
                                let _ = self.open_local_shell_tab("Local Shell");
                            }
                            SessionManagerAction::NewMockTerminal => {
                                self.open_mock_tab("Mock Terminal");
                            }
                        }
                    }
                });
        }

        let mut pending_close = Vec::new();
        let mut pending_new_tab = false;
        let mut pending_split = None;

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                let mut viewer = TermTabViewer {
                    tabs: &mut self.tabs,
                    active_tab: &mut self.active_tab,
                    registry: &self.registry,
                    scheme_index: self.scheme_index,
                    font_size: &mut self.font_size,
                    pending_close: Vec::new(),
                    pending_split: None,
                    pending_new_tab: false,
                };
                DockArea::new(&mut self.dock_state)
                    .style(Style::from_egui(ui.style().as_ref()))
                    .show_add_buttons(true)
                    .show_inside(ui, &mut viewer);
                pending_close = viewer.pending_close;
                pending_new_tab = viewer.pending_new_tab;
                pending_split = viewer.pending_split;
            });

        for id in pending_close {
            if let Some(tab) = self.tabs.remove(&id) {
                let _ = tab.transport.close();
            }
            self.registry.unregister(id);
            if self.active_tab == Some(id) {
                self.active_tab = self.tabs.keys().next().copied();
            }
        }
        if pending_new_tab {
            let _ = self.open_local_shell_tab("Local Shell");
        }
        if let Some((_src, _dir)) = pending_split {
            let _ = self.open_local_shell_tab("Local Shell");
        }
    }
}
