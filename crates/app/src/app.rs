//! Main SecureCRT-style application shell built on eframe / egui 0.38 and egui_dock 0.23.

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui::{self, Color32, RichText};
use egui_dock::{DockArea, DockState, Style, TabViewer};
use parking_lot::Mutex;
use tokio::sync::oneshot;
use uuid::Uuid;
use vaultcrt_core::config::{
    PortForward, SessionConfig, SessionLogConfig, SessionNode, SessionOverride, SessionTree,
    expand_log_template,
};
use vaultcrt_core::secrets::OsKeyringStore;
use vaultcrt_core::traits::{CredentialStore, Emulation, ProtocolKind, Transport};
use vaultcrt_mcp::{McpServerHandle, TabHandle, TerminalRegistry};
use vaultcrt_net::local_pty::LocalPtyTransport;
use vaultcrt_net::mock::MockTransport;
use vaultcrt_net::recording::SessionLogSlot;
use vaultcrt_net::ssh::session::{
    HostKeyChallenge, HostKeyDecision, HostKeyPrompt, RunningForward, SshAuth, SshClient,
    SshConnectParams,
};
use vaultcrt_net::switchable::SwitchableTransport;
use vaultcrt_term::core::{
    CursorPref, Feeder, GridSize, QueryPalette, SharedTerm, new_terminal, term_config,
};
use vaultcrt_term::scheme::SCHEMES;

use crate::button_bar::show_button_bar;
use crate::command_window::CommandWindowState;
use crate::find_bar::FindBarState;
use crate::forwarding_manager::{ForwardAction, ForwardState, ForwardingManagerState};
use crate::host_key_dialog::{
    PendingCredential, PendingHostKey, PromptKind, show_credential_modal, show_host_key_modal,
};
use crate::quick_connect::{ConnectRequest, QuickConnectState};
use crate::session_dialogs::{DialogOutcome, SessionDialog, SessionForm, show_dialog};
use crate::session_manager::{SessionManagerAction, SessionManagerState};
use crate::sftp_panel::{SftpAction, SftpPanelState};
use crate::terminal_widget::{self, Action, RepaintThrottler, SplitDir, TermStyle, TermView};

struct SessionTab {
    title: String,
    host: String,
    protocol: ProtocolKind,
    emulation: Emulation,
    log_config: SessionLogConfig,
    log: Arc<SessionLogSlot>,
    shared: SharedTerm,
    _feeder: Arc<Mutex<Feeder>>,
    transport: Arc<dyn Transport>,
    switchable: Option<Arc<SwitchableTransport>>,
    mock: Option<Arc<MockTransport>>,
    ssh_client: Option<SshClient>,
    status: String,
    view: TermView,
}

/// Parameters for a background connection attempt.
#[derive(Clone, Debug)]
pub struct ConnectSpec {
    pub title: String,
    pub cfg: SessionConfig,
    pub password: Option<String>,
    pub passphrase: Option<String>,
}

enum ConnEvent {
    HostKey {
        tab_id: Uuid,
        challenge: HostKeyChallenge,
        reply: std::sync::mpsc::Sender<HostKeyDecision>,
    },
    NeedCredential {
        tab_id: Uuid,
        kind: PromptKind,
        reply: oneshot::Sender<Option<String>>,
    },
    Connected {
        tab_id: Uuid,
        transport: Arc<dyn Transport>,
        ssh_client: Option<SshClient>,
        configured_forwards: Vec<PortForward>,
    },
    ForwardStarted {
        forward_id: Uuid,
        tab_id: Uuid,
        running: RunningForward,
    },
    ForwardFailed {
        forward_id: Uuid,
        tab_id: Uuid,
        error: String,
    },
    SftpOpened {
        tab_id: Uuid,
        session: Arc<russh_sftp::client::SftpSession>,
        path: String,
        entries: Vec<vaultcrt_net::sftp::entry::FileEntry>,
        initial_error: Option<String>,
    },
    SftpListed {
        path: String,
        entries: Vec<vaultcrt_net::sftp::entry::FileEntry>,
    },
    SftpStatus(String),
    SftpError(String),
    Failed {
        tab_id: Uuid,
        message: String,
    },
    Status {
        tab_id: Uuid,
        message: String,
    },
}

/// Startup configuration passed from main.rs.
pub struct AppOptions {
    pub start_mock: bool,
    pub mcp_addr: Option<SocketAddr>,
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub config_dir: PathBuf,
}

pub struct VaultCRTApp {
    ctx: egui::Context,
    tree: SessionTree,
    config_path: PathBuf,
    config_dir: PathBuf,
    runtime: Arc<tokio::runtime::Runtime>,
    credentials: Arc<dyn CredentialStore>,
    session_manager: SessionManagerState,
    command_window: CommandWindowState,
    quick_connect: QuickConnectState,
    dialog: Option<SessionDialog>,
    dock_state: DockState<Uuid>,
    tabs: HashMap<Uuid, SessionTab>,
    active_tab: Option<Uuid>,
    registry: TerminalRegistry,
    _mcp_server: Option<McpServerHandle>,
    mcp_bound_addr: Option<SocketAddr>,
    show_session_manager: bool,
    show_button_bar: bool,
    show_command_window: bool,
    show_forwarding_manager: bool,
    show_sftp_panel: bool,
    find_bar: FindBarState,
    sftp_panel: SftpPanelState,
    forwarding_manager: ForwardingManagerState,
    running_forwards: HashMap<Uuid, RunningForward>,
    allow_mock: bool,
    scheme_index: usize,
    font_size: f32,
    status_notice: Option<String>,
    events_tx: Sender<ConnEvent>,
    events_rx: Receiver<ConnEvent>,
    host_key_queue: VecDeque<PendingHostKey>,
    credential_queue: VecDeque<PendingCredential>,
}

fn known_hosts_path(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join("known_hosts")
}

impl VaultCRTApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: AppOptions) -> Self {
        let ctx = cc.egui_ctx.clone();
        let registry = TerminalRegistry::new();
        let (events_tx, events_rx) = channel();

        let config_path = opts.config_dir.join("sessions.toml");
        let (tree, load_notice) = match SessionTree::load_or_sample(&config_path) {
            Ok(t) => {
                let notice = if config_path.exists() {
                    format!("Loaded {}", config_path.display())
                } else {
                    format!("New configuration: {}", config_path.display())
                };
                (t, Some(notice))
            }
            Err(e) => (
                SessionTree::sample(),
                Some(format!("Could not load {}: {e:#}", config_path.display())),
            ),
        };

        // Start loopback-only MCP server if explicitly opted in at runtime.
        let (mcp_server, mcp_bound_addr, mcp_notice) = if let Some(addr) = opts.mcp_addr {
            #[allow(unused_mut)]
            let mut handler = vaultcrt_mcp::McpHandler::new(registry.clone());
            #[cfg(feature = "mcp-test")]
            {
                cc.egui_ctx
                    .add_plugin(egui_inspection::InspectionPlugin::new(Some(
                        "VaultCRT".into(),
                    )));
                handler = handler.with_ui(ctx.clone());
            }
            match opts
                .runtime
                .block_on(vaultcrt_mcp::server::serve_loopback(addr, handler))
            {
                Ok(handle) => {
                    let bound = handle.local_addr;
                    let line = format!("VAULTCRT_MCP_READY={bound}");
                    println!("{line}");
                    std::io::stdout().flush().ok();
                    eprintln!("{line}");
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
            tree,
            config_path,
            config_dir: opts.config_dir,
            runtime: opts.runtime,
            credentials: Arc::new(OsKeyringStore::default_service()),
            session_manager: SessionManagerState::default(),
            command_window: CommandWindowState::new(),
            quick_connect: QuickConnectState::default(),
            dialog: None,
            dock_state: DockState::new(Vec::new()),
            tabs: HashMap::new(),
            active_tab: None,
            registry,
            _mcp_server: mcp_server,
            mcp_bound_addr,
            show_session_manager: true,
            show_button_bar: true,
            show_command_window: true,
            show_forwarding_manager: false,
            show_sftp_panel: false,
            find_bar: FindBarState::default(),
            sftp_panel: SftpPanelState::default(),
            forwarding_manager: ForwardingManagerState::default(),
            running_forwards: HashMap::new(),
            allow_mock: opts.start_mock,
            scheme_index: 0,
            font_size: 13.0,
            status_notice: mcp_notice.or(load_notice),
            events_tx,
            events_rx,
            host_key_queue: VecDeque::new(),
            credential_queue: VecDeque::new(),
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

    fn persist(&mut self, notice: String) {
        match self.tree.save_to_toml_atomic(&self.config_path) {
            Ok(()) => {
                self.status_notice =
                    Some(format!("{notice} (saved {})", self.config_path.display()))
            }
            Err(e) => self.status_notice = Some(format!("{notice}, but saving failed: {e:#}")),
        }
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

    /// Output sink that feeds the terminal, writes to any active session log, and sends terminal replies back.
    fn make_sink(
        &self,
        feeder: Arc<Mutex<Feeder>>,
        reply_to: Arc<SwitchableTransport>,
        log: Arc<SessionLogSlot>,
    ) -> vaultcrt_net::OutputSink {
        let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
        Arc::new(move |bytes| {
            log.write(bytes);
            let (replies, _) = feeder.lock().feed(bytes);
            if !replies.is_empty() {
                let _ = reply_to.send_bytes(&replies);
            }
            throttler.request_repaint();
        })
    }

    fn open_local_shell_tab(&mut self, title: &str) -> anyhow::Result<Uuid> {
        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(ProtocolKind::LocalShell);
        let log = Arc::new(SessionLogSlot::new());
        let sink = self.make_sink(feeder.clone(), sw.clone(), log.clone());
        let emulation = Emulation::Xterm256Color;
        let local = Arc::new(LocalPtyTransport::spawn(
            80,
            24,
            emulation.term_env(),
            None,
            sink,
        )?);
        sw.attach(local);
        let transport: Arc<dyn Transport> = sw.clone();
        let log_cfg = self.tree.default_session.logging.clone();
        let id = self.insert_tab(
            title,
            "localhost",
            ProtocolKind::LocalShell,
            emulation,
            shared,
            feeder,
            transport,
            None,
            log_cfg,
            log,
        );
        self.maybe_autostart_log(id);
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.switchable = Some(sw);
            tab.status = "Connected".into();
        }
        Ok(id)
    }

    fn open_mock_tab(&mut self, title: &str) -> Uuid {
        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(ProtocolKind::Mock);
        let log = Arc::new(SessionLogSlot::new());
        let sink = self.make_sink(feeder.clone(), sw.clone(), log.clone());
        let mock = MockTransport::new(sink, true);
        sw.attach(mock.clone());
        mock.inject_output(
            b"\x1b[1;36mVaultCRT Mock Terminal\x1b[0m (deterministic MCP test transport)\r\nmock> ",
        );
        let log_cfg = self.tree.default_session.logging.clone();
        let id = self.insert_tab(
            title,
            "mock",
            ProtocolKind::Mock,
            Emulation::Xterm256Color,
            shared,
            feeder,
            sw.clone(),
            Some(mock.clone()),
            log_cfg,
            log,
        );
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.switchable = Some(sw);
            tab.mock = Some(mock);
            tab.status = "Connected".into();
        }
        // Keep registry pointing at the mock so term_inject_bytes works.
        if let Some(tab) = self.tabs.get(&id) {
            self.registry.register(TabHandle {
                id,
                title: tab.title.clone(),
                protocol: ProtocolKind::Mock,
                terminal: tab.shared.clone(),
                transport: tab.transport.clone(),
                mock: tab.mock.clone(),
            });
        }
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_tab(
        &mut self,
        title: &str,
        host: &str,
        protocol: ProtocolKind,
        emulation: Emulation,
        shared: SharedTerm,
        feeder: Arc<Mutex<Feeder>>,
        transport: Arc<dyn Transport>,
        mock: Option<Arc<MockTransport>>,
        log_config: SessionLogConfig,
        log: Arc<SessionLogSlot>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let view = TermView::new(egui::Id::NULL.with(("vaultcrt-tab", id)));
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
                host: host.to_string(),
                protocol,
                emulation,
                log_config,
                log,
                shared,
                _feeder: feeder,
                transport,
                switchable: None,
                mock,
                ssh_client: None,
                status: String::new(),
                view,
            },
        );
        self.dock_state.push_to_focused_leaf(id);
        self.active_tab = Some(id);
        self.registry.set_active(id);
        id
    }

    /// Opens a tab immediately (status "Connecting...") and starts the transport in the background.
    fn start_connection(&mut self, spec: ConnectSpec) {
        let protocol = spec.cfg.protocol;
        match protocol {
            ProtocolKind::LocalShell => {
                if let Err(e) = self.open_local_shell_tab(&spec.title) {
                    self.status_notice = Some(format!("Failed to open {}: {e}", spec.title));
                }
                return;
            }
            ProtocolKind::Mock => {
                self.open_mock_tab(&spec.title);
                return;
            }
            ProtocolKind::Serial => {
                self.status_notice =
                    Some("Serial transport is deferred (stubbed in vaultcrt-core)".into());
                return;
            }
            _ => {}
        }

        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(protocol);
        let log = Arc::new(SessionLogSlot::new());
        let sink = self.make_sink(feeder.clone(), sw.clone(), log.clone());
        let transport: Arc<dyn Transport> = sw.clone();
        let id = self.insert_tab(
            &spec.title,
            &spec.cfg.host,
            protocol,
            spec.cfg.emulation,
            shared,
            feeder,
            transport,
            None,
            spec.cfg.logging.clone(),
            log,
        );
        self.maybe_autostart_log(id);
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.switchable = Some(sw);
            tab.status = format!("Connecting to {}:{}...", spec.cfg.host, spec.cfg.port);
        }
        write_tab_status(
            &self.tabs,
            id,
            &format!(
                "Connecting to {}:{} ({})...\r\n",
                spec.cfg.host,
                spec.cfg.port,
                protocol.label()
            ),
        );

        let tx = self.events_tx.clone();
        let ctx = self.ctx.clone();
        let config_dir = self.config_dir.clone();
        let credentials = self.credentials.clone();
        self.runtime.spawn(async move {
            let send = |ev: ConnEvent| {
                let _ = tx.send(ev);
                ctx.request_repaint();
            };
            let result =
                connect_in_background(id, spec, sink, &tx, &ctx, &config_dir, credentials).await;
            match result {
                Ok((transport, ssh_client, configured_forwards)) => send(ConnEvent::Connected {
                    tab_id: id,
                    transport,
                    ssh_client,
                    configured_forwards,
                }),
                Err(e) => send(ConnEvent::Failed {
                    tab_id: id,
                    message: format!("{e:#}"),
                }),
            }
        });
    }

    fn open_configured_session(&mut self, session_id: Uuid) {
        let Some((name, cfg)) = self.tree.resolve_session(session_id) else {
            return;
        };
        // Resolve stored credential reference, if any.
        let mut password = None;
        if let Some(r) = &cfg.credential_ref {
            if r.starts_with("openbao://") {
                self.status_notice = Some(
                    "OpenBao credential backend is stubbed; enter the password when prompted"
                        .into(),
                );
            } else {
                let key = r.strip_prefix("local://").unwrap_or(r);
                password = self.credentials.get(key).ok().flatten();
            }
        }
        self.start_connection(ConnectSpec {
            title: name,
            cfg,
            password,
            passphrase: None,
        });
    }

    fn handle_quick_connect(&mut self, req: ConnectRequest) {
        let mut cfg = self.tree.default_session.clone();
        cfg.protocol = req.protocol;
        cfg.host = req.host.clone();
        if req.port != 0 {
            cfg.port = req.port;
        } else {
            cfg.port = req.protocol.default_port();
        }
        cfg.username = req.username.clone();
        cfg.auth_method = req.auth_method;
        if let Some(k) = &req.key_file {
            cfg.identity_file = Some(k.clone());
        }
        if let Some(r) = &req.credential_ref {
            cfg.credential_ref = Some(r.clone());
        }
        let title = if req.host.is_empty() {
            req.protocol.label().to_string()
        } else if req.username.is_empty() {
            format!("{}:{}", req.host, cfg.port)
        } else {
            format!("{}@{}", req.username, req.host)
        };

        let mut password = req.password.clone();
        if password.is_none()
            && let Some(r) = &req.credential_ref
            && !r.starts_with("openbao://")
        {
            let key = r.strip_prefix("local://").unwrap_or(r);
            password = self.credentials.get(key).ok().flatten();
        }

        if let Some((name, folder)) = req.save_as {
            let overrides = SessionOverride {
                protocol: Some(cfg.protocol),
                host: (!cfg.host.is_empty()).then(|| cfg.host.clone()),
                port: Some(cfg.port),
                username: (!cfg.username.is_empty()).then(|| cfg.username.clone()),
                auth_method: Some(cfg.auth_method),
                identity_file: cfg.identity_file.clone(),
                credential_ref: cfg.credential_ref.clone(),
                ..Default::default()
            };
            self.tree.insert_node(
                folder,
                SessionNode::Session {
                    id: Uuid::new_v4(),
                    name: name.clone(),
                    overrides,
                },
            );
            self.persist(format!("Saved session {name}"));
        }

        self.start_connection(ConnectSpec {
            title,
            cfg,
            password,
            passphrase: req.passphrase,
        });
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.events_rx.try_recv() {
            match ev {
                ConnEvent::HostKey {
                    tab_id,
                    challenge,
                    reply,
                } => {
                    self.host_key_queue.push_back(PendingHostKey {
                        tab_id,
                        challenge,
                        reply,
                    });
                }
                ConnEvent::NeedCredential {
                    tab_id,
                    kind,
                    reply,
                } => {
                    let title = self
                        .tabs
                        .get(&tab_id)
                        .map(|t| t.title.clone())
                        .unwrap_or_default();
                    self.credential_queue.push_back(PendingCredential {
                        tab_id,
                        title,
                        kind,
                        input: String::new(),
                        reply,
                    });
                }
                ConnEvent::Connected {
                    tab_id,
                    transport,
                    ssh_client,
                    configured_forwards,
                } => {
                    let mut to_start = Vec::new();
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        if let Some(sw) = &tab.switchable {
                            sw.attach(transport);
                        }
                        tab.ssh_client = ssh_client;
                        tab.status = "Connected".into();
                        if tab.ssh_client.is_some() && !configured_forwards.is_empty() {
                            let assigned = self.forwarding_manager.register_tab_forwards(
                                tab_id,
                                &tab.title,
                                &configured_forwards,
                            );
                            for (fid, rule) in assigned {
                                if rule.enabled {
                                    to_start.push(fid);
                                }
                            }
                        }
                    }
                    for fid in to_start {
                        self.start_managed_forward(fid);
                    }
                    if self.show_sftp_panel
                        && self.sftp_panel.session.is_none()
                        && !self.sftp_panel.busy
                        && self
                            .tabs
                            .get(&tab_id)
                            .is_some_and(|t| t.ssh_client.is_some())
                    {
                        self.open_sftp_for_tab(tab_id);
                    }
                }
                ConnEvent::ForwardStarted {
                    forward_id,
                    tab_id,
                    running,
                } => {
                    let info = running.bound_summary();
                    self.running_forwards.insert(forward_id, running);
                    self.forwarding_manager
                        .set_state(forward_id, ForwardState::Running(info.clone()));
                    if let Some(entry) = self.forwarding_manager.get(forward_id)
                        && let Some(tab) = self.tabs.get_mut(&tab_id)
                    {
                        tab.status = format!("{} {info}", entry.rule.describe());
                    }
                }
                ConnEvent::ForwardFailed {
                    forward_id,
                    tab_id,
                    error,
                } => {
                    self.forwarding_manager
                        .set_state(forward_id, ForwardState::Error(error.clone()));
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        tab.status = format!("Forward failed: {error}");
                    }
                }
                ConnEvent::Failed { tab_id, message } => {
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        tab.status = format!("Failed: {message}");
                    }
                    write_tab_status(
                        &self.tabs,
                        tab_id,
                        &format!("\r\n\x1b[31mConnection failed:\x1b[0m {message}\r\n"),
                    );
                    self.status_notice = Some(format!("Connection failed: {message}"));
                }
                ConnEvent::Status { tab_id, message } => {
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        tab.status = message;
                    }
                }
                ConnEvent::SftpOpened {
                    tab_id,
                    session,
                    path,
                    entries,
                    initial_error,
                } => {
                    if self.sftp_panel.tab_id == Some(tab_id) {
                        if let Some(err) = initial_error {
                            self.sftp_panel.set_session_with_error(session, path, err);
                        } else {
                            self.sftp_panel.session = Some(session);
                            self.sftp_panel.set_listing(path, entries);
                        }
                    }
                }
                ConnEvent::SftpListed { path, entries } => {
                    self.sftp_panel.set_listing(path, entries);
                }
                ConnEvent::SftpStatus(msg) => {
                    self.sftp_panel.set_action_status(msg);
                    self.refresh_sftp_listing();
                }
                ConnEvent::SftpError(err) => {
                    self.sftp_panel.set_error(err);
                }
            }
        }
    }

    fn show_modals(&mut self, ctx: &egui::Context) {
        if let Some(pending) = self.host_key_queue.front()
            && let Some(decision) = show_host_key_modal(ctx, pending)
        {
            if let Some(p) = self.host_key_queue.pop_front() {
                p.answer(decision);
                let _ = self.events_tx.send(ConnEvent::Status {
                    tab_id: p.tab_id,
                    message: match decision {
                        HostKeyDecision::Reject => "Host key rejected".into(),
                        HostKeyDecision::AcceptOnce => "Host key accepted once".into(),
                        HostKeyDecision::AcceptAndSave => "Host key accepted and saved".into(),
                    },
                });
            }
            return;
        }
        if let Some(pending) = self.credential_queue.front_mut()
            && let Some(answer) = show_credential_modal(ctx, pending)
            && let Some(p) = self.credential_queue.pop_front()
        {
            let _ = p.reply.send(answer);
        }
        if self.host_key_queue.is_empty()
            && self.credential_queue.is_empty()
            && let Some(req) = self.quick_connect.show(ctx, &self.tree, self.allow_mock)
        {
            self.handle_quick_connect(req);
        }
        if let Some(dialog) = self.dialog.as_mut() {
            match show_dialog(ctx, dialog, &mut self.tree) {
                DialogOutcome::None => {}
                DialogOutcome::Closed => self.dialog = None,
                DialogOutcome::Changed(msg) => {
                    self.dialog = None;
                    self.persist(msg);
                }
            }
        }
    }

    fn handle_session_manager_action(&mut self, act: SessionManagerAction) {
        match act {
            SessionManagerAction::OpenSession(id) | SessionManagerAction::Connect(id) => {
                self.open_configured_session(id);
            }
            SessionManagerAction::NewLocalShell => {
                let _ = self.open_local_shell_tab("Local Shell");
            }
            SessionManagerAction::NewMockTerminal => {
                self.open_mock_tab("Mock Terminal");
            }
            SessionManagerAction::NewFolder { parent } => {
                self.dialog = Some(SessionDialog::NewFolder {
                    parent,
                    name: String::new(),
                    error: None,
                });
            }
            SessionManagerAction::NewSession { parent } => {
                self.dialog = Some(SessionDialog::NewSession {
                    parent,
                    form: Box::new(SessionForm::default()),
                    error: None,
                });
            }
            SessionManagerAction::Edit(id) => match self.tree.find_node(id) {
                Some(SessionNode::Folder { name, .. }) => {
                    self.dialog = Some(SessionDialog::EditFolder {
                        id,
                        name: name.clone(),
                        error: None,
                    });
                }
                Some(SessionNode::Session {
                    name, overrides, ..
                }) => {
                    let parent = self.tree.parent_of(id).flatten();
                    self.dialog = Some(SessionDialog::EditSession {
                        id,
                        parent,
                        form: Box::new(SessionForm::from_session(name, overrides)),
                        base: Box::new(overrides.clone()),
                        error: None,
                    });
                }
                None => {}
            },
            SessionManagerAction::Delete(id) => {
                self.dialog = Some(SessionDialog::ConfirmDelete { id });
            }
        }
    }

    fn connected_ssh_tabs(&self) -> Vec<(Uuid, String)> {
        let mut out: Vec<(Uuid, String)> = self
            .tabs
            .iter()
            .filter(|(_, t)| t.ssh_client.is_some())
            .map(|(id, t)| (*id, t.title.clone()))
            .collect();
        out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    fn open_sftp_for_best_tab(&mut self) {
        if let Some(tab_id) = self.active_tab
            && self
                .tabs
                .get(&tab_id)
                .is_some_and(|t| t.ssh_client.is_some())
        {
            self.open_sftp_for_tab(tab_id);
            return;
        }
        if let Some((tab_id, _)) = self.connected_ssh_tabs().into_iter().next() {
            self.open_sftp_for_tab(tab_id);
        }
    }

    fn open_sftp_for_active_tab(&mut self) {
        let Some(tab_id) = self.active_tab else {
            self.status_notice = Some("No active SSH2 tab to open SFTP for".into());
            return;
        };
        if self
            .tabs
            .get(&tab_id)
            .is_none_or(|t| t.ssh_client.is_none())
        {
            self.status_notice = Some("SFTP is only available on connected SSH2 tabs".into());
            return;
        }
        self.open_sftp_for_tab(tab_id);
    }

    fn open_sftp_for_tab(&mut self, tab_id: Uuid) {
        let Some(tab) = self.tabs.get(&tab_id) else {
            return;
        };
        let Some(client) = tab.ssh_client.clone() else {
            self.status_notice = Some("SFTP is only available on connected SSH2 tabs".into());
            return;
        };
        self.show_sftp_panel = true;
        self.sftp_panel.begin_connect(tab_id, &tab.title);
        let tx = self.events_tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            match client.open_sftp().await {
                Ok(sftp) => {
                    let path = vaultcrt_net::sftp::remote::home(&sftp)
                        .await
                        .unwrap_or_else(|_| "/".to_string());
                    match vaultcrt_net::sftp::remote::list(&sftp, &path).await {
                        Ok(entries) => {
                            let _ = tx.send(ConnEvent::SftpOpened {
                                tab_id,
                                session: sftp,
                                path,
                                entries,
                                initial_error: None,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpOpened {
                                tab_id,
                                session: sftp,
                                path,
                                entries: Vec::new(),
                                initial_error: Some(e),
                            });
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(ConnEvent::SftpError(format!("{e:#}")));
                }
            }
            ctx.request_repaint();
        });
    }

    fn refresh_sftp_listing(&mut self) {
        let path = self.sftp_panel.current_path.clone();
        self.handle_sftp_action(SftpAction::Navigate(path));
    }

    fn handle_sftp_action(&mut self, action: SftpAction) {
        match action {
            SftpAction::Close => {
                self.show_sftp_panel = false;
                return;
            }
            SftpAction::ConnectTab(tab_id) => {
                self.open_sftp_for_tab(tab_id);
                return;
            }
            _ => {}
        }
        let Some(sftp) = self.sftp_panel.session.clone() else {
            return;
        };
        self.sftp_panel.busy = true;
        self.sftp_panel.error = None;
        let tx = self.events_tx.clone();
        let ctx = self.ctx.clone();
        let current = self.sftp_panel.current_path.clone();
        self.runtime.spawn(async move {
            match action {
                SftpAction::ConnectTab(_) | SftpAction::Close => {}
                SftpAction::Home => {
                    let path = vaultcrt_net::sftp::remote::home(&sftp)
                        .await
                        .unwrap_or_else(|_| "/".to_string());
                    match vaultcrt_net::sftp::remote::list(&sftp, &path).await {
                        Ok(entries) => {
                            let _ = tx.send(ConnEvent::SftpListed { path, entries });
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Navigate(target) => {
                    let resolved = vaultcrt_net::sftp::remote::canonicalize(&sftp, &target)
                        .await
                        .unwrap_or(target);
                    match vaultcrt_net::sftp::remote::list(&sftp, &resolved).await {
                        Ok(entries) => {
                            let _ = tx.send(ConnEvent::SftpListed {
                                path: resolved,
                                entries,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Refresh => {
                    match vaultcrt_net::sftp::remote::list(&sftp, &current).await {
                        Ok(entries) => {
                            let _ = tx.send(ConnEvent::SftpListed {
                                path: current,
                                entries,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Upload {
                    local_path,
                    remote_path,
                } => {
                    match vaultcrt_net::sftp::remote::upload_file(&sftp, &local_path, &remote_path)
                        .await
                    {
                        Ok(n) => {
                            let _ = tx.send(ConnEvent::SftpStatus(format!(
                                "Uploaded {} ({})",
                                remote_path,
                                vaultcrt_net::sftp::entry::human_size(n)
                            )));
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Download {
                    remote_path,
                    local_path,
                } => {
                    match vaultcrt_net::sftp::remote::download_file(
                        &sftp,
                        &remote_path,
                        &local_path,
                    )
                    .await
                    {
                        Ok(n) => {
                            let _ = tx.send(ConnEvent::SftpStatus(format!(
                                "Downloaded to {} ({})",
                                local_path.display(),
                                vaultcrt_net::sftp::entry::human_size(n)
                            )));
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Mkdir(path) => {
                    match vaultcrt_net::sftp::remote::mkdir(&sftp, &path).await {
                        Ok(()) => {
                            let _ = tx.send(ConnEvent::SftpStatus(format!("Created {path}")));
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Rename { from, to } => {
                    match vaultcrt_net::sftp::remote::rename(&sftp, &from, &to).await {
                        Ok(()) => {
                            let _ = tx.send(ConnEvent::SftpStatus(format!("Renamed to {to}")));
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
                SftpAction::Delete(path) => {
                    match vaultcrt_net::sftp::remote::remove(&sftp, &path).await {
                        Ok(()) => {
                            let _ = tx.send(ConnEvent::SftpStatus(format!("Deleted {path}")));
                        }
                        Err(e) => {
                            let _ = tx.send(ConnEvent::SftpError(e));
                        }
                    }
                }
            }
            ctx.request_repaint();
        });
    }
    fn start_managed_forward(&mut self, forward_id: Uuid) {
        let Some(entry) = self.forwarding_manager.get(forward_id).cloned() else {
            return;
        };
        let Some(client) = self
            .tabs
            .get(&entry.tab_id)
            .and_then(|t| t.ssh_client.clone())
        else {
            self.forwarding_manager.set_state(
                forward_id,
                ForwardState::Error("SSH session is not connected".into()),
            );
            return;
        };
        let tx = self.events_tx.clone();
        let ctx = self.ctx.clone();
        let tab_id = entry.tab_id;
        let rule = entry.rule;
        self.runtime.spawn(async move {
            match client.start_one_forward(&rule).await {
                Ok(running) => {
                    let _ = tx.send(ConnEvent::ForwardStarted {
                        forward_id,
                        tab_id,
                        running,
                    });
                }
                Err(e) => {
                    let _ = tx.send(ConnEvent::ForwardFailed {
                        forward_id,
                        tab_id,
                        error: format!("{e:#}"),
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    fn stop_managed_forward(&mut self, forward_id: Uuid) {
        let tab_id = self.forwarding_manager.get(forward_id).map(|e| e.tab_id);
        if let Some(running) = self.running_forwards.remove(&forward_id)
            && let Some(tid) = tab_id
            && let Some(client) = self.tabs.get(&tid).and_then(|t| t.ssh_client.clone())
        {
            self.runtime.spawn(async move {
                let _ = client.stop_forward(running).await;
            });
        }
        self.forwarding_manager
            .set_state(forward_id, ForwardState::Stopped);
    }
    fn resolve_log_path(&self, tab: &SessionTab) -> PathBuf {
        let template = tab
            .log_config
            .file_template
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                self.config_dir
                    .join("logs")
                    .join("%S-%Y%M%D-%h%m%s.log")
                    .to_string_lossy()
                    .to_string()
            });
        expand_log_template(&template, &tab.host, &tab.title)
    }

    fn maybe_autostart_log(&mut self, tab_id: Uuid) {
        let auto = self
            .tabs
            .get(&tab_id)
            .is_some_and(|t| t.log_config.auto_start);
        if auto {
            self.start_tab_logging(tab_id);
        }
    }

    fn start_tab_logging(&mut self, tab_id: Uuid) {
        let Some(tab) = self.tabs.get(&tab_id) else {
            return;
        };
        let path = self.resolve_log_path(tab);
        match tab
            .log
            .start(&path, tab.log_config.append, tab.log_config.timestamp_lines)
        {
            Ok(p) => self.status_notice = Some(format!("Logging to {}", p.display())),
            Err(e) => self.status_notice = Some(format!("Could not start log: {e:#}")),
        }
    }

    fn stop_tab_logging(&mut self, tab_id: Uuid) {
        if let Some(tab) = self.tabs.get(&tab_id)
            && let Some(p) = tab.log.stop()
        {
            self.status_notice = Some(format!("Stopped logging {}", p.display()));
        }
    }

    fn toggle_active_logging(&mut self) {
        let Some(id) = self.active_tab else {
            return;
        };
        let active = self.tabs.get(&id).is_some_and(|t| t.log.is_active());
        if active {
            self.stop_tab_logging(id);
        } else {
            self.start_tab_logging(id);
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
                    if ui
                        .button("Quick Connect...\tAlt+Q")
                        .clicked()
                    {
                        self.quick_connect.open_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("New Local Shell").clicked() {
                        let _ = self.open_local_shell_tab("Local Shell");
                        ui.close();
                    }
                    if ui.button("New Mock Terminal").clicked() {
                        self.open_mock_tab("Mock Terminal");
                        ui.close();
                    }
                    ui.separator();
                    let logging_active = self
                        .active_tab
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(|t| t.log.is_active());
                    let log_label = if logging_active {
                        "Stop Logging"
                    } else {
                        "Log Session"
                    };
                    if ui
                        .add_enabled(self.active_tab.is_some(), egui::Button::new(log_label))
                        .clicked()
                    {
                        self.toggle_active_logging();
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
                    if ui.button("Find...\tCtrl+Shift+F").clicked() {
                        self.find_bar.open_bar();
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
                    ui.checkbox(&mut self.show_forwarding_manager, "Forwarding Manager");
                    if ui
                        .checkbox(&mut self.show_sftp_panel, "SFTP Panel")
                        .changed()
                        && self.show_sftp_panel
                        && self.sftp_panel.session.is_none()
                        && !self.sftp_panel.busy
                    {
                        self.open_sftp_for_best_tab();
                    }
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
                    let has_ssh = self
                        .active_tab
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(|t| t.ssh_client.is_some());
                    if ui
                        .add_enabled(has_ssh, egui::Button::new("Open SFTP Panel"))
                        .clicked()
                    {
                        self.open_sftp_for_active_tab();
                        ui.close();
                    }
                    ui.separator();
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
                    if ui.button("About VaultCRT").clicked() {
                        self.status_notice = Some(
                            "VaultCRT v0.1.0 - Rust egui 0.38 + russh 0.66 SecureCRT-style client (MIT)"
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
                    let connected = tab.transport.is_connected();
                    let connecting = !connected && tab.status.starts_with("Connecting");
                    let status = if connected {
                        RichText::new("CONNECTED").color(Color32::from_rgb(90, 200, 120))
                    } else if connecting {
                        RichText::new("CONNECTING").color(Color32::from_rgb(230, 190, 80))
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
                    if let Some(log_path) = tab.log.active_path() {
                        ui.separator();
                        ui.label(
                            RichText::new("LOG")
                                .color(Color32::from_rgb(235, 190, 70))
                                .strong(),
                        )
                        .on_hover_text(format!("Logging to {}", log_path.display()));
                    }
                    if !tab.status.is_empty() {
                        ui.separator();
                        ui.label(RichText::new(&tab.status).small());
                    }
                } else {
                    ui.label("No active session");
                }

                let active_fwds = self.forwarding_manager.running_count();
                if active_fwds > 0 {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("FWD: {active_fwds}"))
                            .color(Color32::from_rgb(90, 200, 120))
                            .strong(),
                    );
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

fn write_tab_status(tabs: &HashMap<Uuid, SessionTab>, id: Uuid, text: &str) {
    if let Some(tab) = tabs.get(&id) {
        // Feed directly into the terminal grid (not through the transport).
        // Use the feeder so parser state stays consistent.
        let _ = tab._feeder.lock().feed(text.as_bytes());
    }
}

async fn ask_credential(
    tab_id: Uuid,
    kind: PromptKind,
    tx: &Sender<ConnEvent>,
    ctx: &egui::Context,
) -> anyhow::Result<String> {
    let (reply, rx) = oneshot::channel();
    let _ = tx.send(ConnEvent::NeedCredential {
        tab_id,
        kind,
        reply,
    });
    ctx.request_repaint();
    match rx.await {
        Ok(Some(secret)) => Ok(secret),
        _ => anyhow::bail!("cancelled by user"),
    }
}

async fn connect_in_background(
    tab_id: Uuid,
    spec: ConnectSpec,
    sink: vaultcrt_net::OutputSink,
    tx: &Sender<ConnEvent>,
    ctx: &egui::Context,
    config_dir: &std::path::Path,
    _credentials: Arc<dyn CredentialStore>,
) -> anyhow::Result<(Arc<dyn Transport>, Option<SshClient>, Vec<PortForward>)> {
    let cfg = &spec.cfg;
    match cfg.protocol {
        ProtocolKind::Telnet => {
            let t = vaultcrt_net::telnet::TelnetTransport::connect(
                &cfg.host,
                cfg.port,
                80,
                24,
                cfg.emulation.term_env(),
                sink,
            )?;
            Ok((Arc::new(t), None, Vec::new()))
        }
        ProtocolKind::Raw => {
            let t = vaultcrt_net::telnet::RawTcpTransport::connect(&cfg.host, cfg.port, sink)?;
            Ok((Arc::new(t), None, Vec::new()))
        }
        ProtocolKind::Ssh2 => {
            use vaultcrt_core::traits::AuthMethod;
            let auth = match cfg.auth_method {
                AuthMethod::PublicKey => {
                    let path = cfg
                        .identity_file
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("no key file configured"))?;
                    let path = vaultcrt_net::ssh::expand_tilde_pub(&path);
                    let mut passphrase = spec.passphrase.clone();
                    if passphrase.is_none()
                        && let Ok(text) = vaultcrt_net::ssh::keys::read_key_file(&path)
                        && vaultcrt_net::ssh::keys::is_encrypted(&text)
                    {
                        passphrase =
                            Some(ask_credential(tab_id, PromptKind::KeyPassphrase, tx, ctx).await?);
                    }
                    SshAuth::KeyFile { path, passphrase }
                }
                AuthMethod::Agent => SshAuth::Agent,
                AuthMethod::Password | AuthMethod::Auto | AuthMethod::KeyboardInteractive => {
                    let pw = match spec.password.clone() {
                        Some(p) => p,
                        None => ask_credential(tab_id, PromptKind::Password, tx, ctx).await?,
                    };
                    SshAuth::Password(pw)
                }
                AuthMethod::KerberosGssapi | AuthMethod::Pkcs11 => {
                    anyhow::bail!(
                        "{:?} authentication is stubbed and not implemented yet",
                        cfg.auth_method
                    )
                }
            };

            let prompt_tx = tx.clone();
            let prompt_ctx = ctx.clone();
            let prompt: HostKeyPrompt = Arc::new(move |challenge: HostKeyChallenge| {
                let prompt_tx = prompt_tx.clone();
                let prompt_ctx = prompt_ctx.clone();
                Box::pin(async move {
                    let (reply, rx) = std::sync::mpsc::channel();
                    let _ = prompt_tx.send(ConnEvent::HostKey {
                        tab_id,
                        challenge,
                        reply,
                    });
                    prompt_ctx.request_repaint();
                    tokio::task::spawn_blocking(move || {
                        rx.recv().unwrap_or(HostKeyDecision::Reject)
                    })
                    .await
                    .unwrap_or(HostKeyDecision::Reject)
                })
            });

            let home = vaultcrt_net::ssh::home_dir_pub();
            let user_known_hosts = home.join(".ssh/known_hosts");
            let ssh_cfg_hosts =
                vaultcrt_net::ssh_config::parse_file(&home.join(".ssh/config")).unwrap_or_default();
            let jump_hops = vaultcrt_net::ssh_config::resolve_proxy_jumps(
                &cfg.host,
                cfg.proxy_jump.as_deref(),
                &ssh_cfg_hosts,
            );
            let params = SshConnectParams {
                host: cfg.host.clone(),
                port: cfg.port,
                username: if cfg.username.is_empty() {
                    std::env::var("USER").unwrap_or_default()
                } else {
                    cfg.username.clone()
                },
                auth,
                term_env: cfg.emulation.term_env().to_string(),
                cols: 80,
                rows: 24,
                keepalive_secs: cfg.keepalive_secs,
                host_key_policy: vaultcrt_net::ssh::session::HostKeyPolicy::Strict,
                known_hosts_path: Some(known_hosts_path(config_dir)),
                user_known_hosts: Some(user_known_hosts),
                host_key_prompt: Some(prompt),
                jump_hops,
            };
            let client = SshClient::connect(&params).await?;
            let shell = client
                .open_shell(cfg.emulation.term_env(), 80, 24, sink)
                .await?;
            // Keep the client handle alive as long as the shell transport lives.
            let transport: Arc<dyn Transport> = Arc::new(SshShellWithClient {
                shell,
                _client: client.clone(),
            });
            Ok((transport, Some(client), cfg.forwards.clone()))
        }
        other => anyhow::bail!("{} connections are not supported here", other.label()),
    }
}

/// Keeps the SSH client handle alive while its shell channel is open.
struct SshShellWithClient {
    shell: vaultcrt_net::ssh::session::SshShellTransport,
    _client: SshClient,
}

impl Transport for SshShellWithClient {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Ssh2
    }
    fn send_bytes(&self, data: &[u8]) -> vaultcrt_core::traits::CoreResult<()> {
        self.shell.send_bytes(data)
    }
    fn resize(&self, cols: u16, rows: u16) -> vaultcrt_core::traits::CoreResult<()> {
        self.shell.resize(cols, rows)
    }
    fn close(&self) -> vaultcrt_core::traits::CoreResult<()> {
        self.shell.close()
    }
    fn is_connected(&self) -> bool {
        self.shell.is_connected()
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
    find_bar: &'a FindBarState,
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
        let alive = tab.transport.is_connected() || tab.status.starts_with("Connecting");
        let find = self.find_bar.highlights_for(*tab_id);
        let resp = terminal_widget::show(
            ui,
            rect,
            &mut tab.view,
            &tab.shared,
            &style,
            is_active,
            true,
            alive,
            find.as_ref(),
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

impl eframe::App for VaultCRTApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_events();

        let find_mods = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
        if ui.input_mut(|i| {
            i.consume_key(find_mods, egui::Key::F)
                || i.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::F)
        }) {
            self.find_bar.open_bar();
        }

        if ui.input_mut(|i| i.consume_key(egui::Modifiers::ALT, egui::Key::Q)) {
            self.quick_connect.open_dialog();
        }

        self.show_menu_bar(ui);
        self.show_status_bar(ui);

        if self.show_forwarding_manager {
            egui::Panel::bottom("forwarding_manager")
                .default_size(150.0)
                .resizable(true)
                .show(ui, |ui| {
                    if let Some(act) = self.forwarding_manager.show(ui) {
                        match act {
                            ForwardAction::Start(fid) => self.start_managed_forward(fid),
                            ForwardAction::Stop(fid) => self.stop_managed_forward(fid),
                        }
                    }
                });
        }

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

        if self.show_sftp_panel {
            let ssh_tabs = self.connected_ssh_tabs();
            let active_tab = self.active_tab;
            egui::Panel::right("sftp_panel")
                .default_size(460.0)
                .resizable(true)
                .show(ui, |ui| {
                    if let Some(act) = self.sftp_panel.show(ui, &ssh_tabs, active_tab) {
                        self.handle_sftp_action(act);
                    }
                });
        }

        if self.show_session_manager {
            egui::Panel::left("session_manager")
                .default_size(240.0)
                .resizable(true)
                .show(ui, |ui| {
                    if let Some(act) = self.session_manager.show(ui, &self.tree) {
                        self.handle_session_manager_action(act);
                    }
                });
        }

        if self.find_bar.open {
            let target = self
                .active_tab
                .and_then(|id| self.tabs.get(&id).map(|t| (id, t.shared.clone())));
            egui::Panel::top("find_bar").show(ui, |ui| {
                self.find_bar.show(ui, target);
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
                    find_bar: &self.find_bar,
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
            self.sftp_panel.disconnect_if_tab(id);
            let fwd_ids = self.forwarding_manager.remove_tab(id);
            if let Some(tab) = self.tabs.remove(&id) {
                for fid in fwd_ids {
                    if let Some(running) = self.running_forwards.remove(&fid)
                        && let Some(client) = tab.ssh_client.clone()
                    {
                        self.runtime.spawn(async move {
                            let _ = client.stop_forward(running).await;
                        });
                    }
                }
                tab.log.stop();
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

        let ctx = ui.ctx().clone();
        self.show_modals(&ctx);
    }
}
