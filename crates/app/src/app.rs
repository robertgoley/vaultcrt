//! Main SecureCRT-style application shell built on eframe / egui 0.38 and egui_dock 0.23.

use std::collections::{BTreeSet, HashMap, VecDeque};
#[cfg(feature = "mcp-test")]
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
use vaultcrt_core::color::format_html_color;
use vaultcrt_core::config::{
    CredentialBackend, LogonAction, MAX_FONT_SIZE, MIN_FONT_SIZE, Osc52ClipboardPolicy,
    Osc52Decision, PortForward, ResolvedJumpStep, SessionConfig, SessionLogConfig, SessionNode,
    SessionOverride, SessionTree, clamp_font_size, color_setting_rgb, expand_log_template,
    osc52_decision,
};

/// A remote OSC 52 clipboard write waiting for the user's Allow / Deny decision.
struct PendingOsc52 {
    session: String,
    text: String,
}

/// A paste held for confirmation. The summary is computed once, so a large paste is not
/// rescanned or copied on every frame.
struct PendingPaste {
    tab: Uuid,
    text: crate::clipboard::ClipText,
    lines: usize,
    multiline: bool,
    /// Number of control characters and their visible names, when warning about them.
    controls: Option<(usize, String)>,
    preview: zeroize::Zeroizing<String>,
}

impl PendingPaste {
    fn new(tab: Uuid, text: crate::clipboard::ClipText, warn_controls: bool) -> Self {
        let controls = warn_controls
            .then(|| terminal_widget::paste_control_summary(&text))
            .filter(|(n, _)| *n > 0);
        Self {
            tab,
            lines: terminal_widget::paste_line_count(&text),
            multiline: terminal_widget::is_multiline_paste(&text),
            controls,
            preview: zeroize::Zeroizing::new(terminal_widget::paste_preview(&text, 12, 2000)),
            text,
        }
    }
}

/// What happens to pasted text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PasteDecision {
    Send,
    Confirm,
    TooLarge,
}

/// The single gate every terminal paste goes through.
fn paste_decision(
    text: &str,
    confirm_multiline: bool,
    controls: vaultcrt_core::config::PasteControlChars,
    limit: usize,
) -> PasteDecision {
    if text.len() > limit {
        PasteDecision::TooLarge
    } else if (confirm_multiline && terminal_widget::is_multiline_paste(text))
        || (controls == vaultcrt_core::config::PasteControlChars::Warn
            && vaultcrt_term::input::has_paste_controls(text))
    {
        PasteDecision::Confirm
    } else {
        PasteDecision::Send
    }
}

fn limit_mib() -> usize {
    crate::clipboard::limit() / (1024 * 1024)
}

fn copy_too_large_notice() -> String {
    format!(
        "Selection not copied: it is larger than the {} MiB clipboard limit",
        limit_mib()
    )
}

fn paste_too_large_notice() -> String {
    format!(
        "Paste not sent: it is larger than the {} MiB clipboard limit or the session's input queue is full",
        limit_mib()
    )
}

/// Maximum characters of an OSC 52 payload shown in the confirmation prompt.
const OSC52_PREVIEW_CHARS: usize = 120;

/// Short, single-line, control-character-free preview of a remote clipboard payload.
pub fn osc52_preview(text: &str) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == OSC52_PREVIEW_CHARS {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.push_str(&c.escape_default().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// Decides whether an `egui_dock` tab close request should actually close the tab.
///
/// `egui_dock` 0.23 has no option to disable its built-in middle-click-to-close
/// behaviour, but both the middle-click path and the tab `x` button / tab context-menu
/// "Close" path funnel through [`TabViewer::on_close`]. `on_tab_button` runs just before
/// the middle-click check for the same tab, so we record there whether *this* tab title
/// received a middle click this frame and consult that record in `on_close`.
///
/// A middle click on the tab closes it only when the user opted in via
/// `preferences.middle_click_close_tab`; any other close (the `x` button, the tab
/// context menu) always proceeds.
pub fn dock_tab_close_allowed(middle_click_close_tab: bool, closed_by_middle_click: bool) -> bool {
    !closed_by_middle_click || middle_click_close_tab
}
use vaultcrt_core::secrets::{
    MemoryCredentialStore, OsKeyringStore, actions_need_credential_store,
    cleanup_removed_logon_secrets, collect_secret_refs, externalize_logon_secrets,
    externalize_socks_secrets, resolve_logon_actions, resolve_socks_auth,
    tree_has_pending_logon_secrets, tree_has_pending_socks_secrets,
};
use vaultcrt_core::traits::{
    CredentialStore, Emulation, EncryptedFileCredentialStore, ProtocolKind, Transport,
    default_vault_path,
};
use vaultcrt_mcp::{McpServerHandle, TabHandle, TerminalRegistry};
use vaultcrt_net::local_pty::LocalPtyTransport;
use vaultcrt_net::mock::MockTransport;
use vaultcrt_net::recording::{CastRecorderSlot, SessionLogSlot};
use vaultcrt_net::ssh::session::{
    HostKeyChallenge, HostKeyDecision, HostKeyPrompt, RunningForward, SshAuth, SshClient,
    SshConnectParams,
};
use vaultcrt_net::switchable::SwitchableTransport;
use vaultcrt_term::core::{
    CursorPref, Feeder, GridSize, QueryPalette, SharedTerm, new_terminal, term_config,
};
use vaultcrt_term::scheme::{Scheme, all_schemes};
use zeroize::{Zeroize, Zeroizing};

use crate::button_bar::{ButtonBarEvent, show_button_bar};
use crate::command_window::CommandWindowState;
use crate::find_bar::FindBarState;
use crate::fonts::{BUILTIN_FONT_LABEL, FontManager};
use crate::forwarding_manager::{ForwardAction, ForwardState, ForwardingManagerState};
use crate::host_key_dialog::{
    PendingHopAuth, PendingHostKey, show_hop_auth_modal, show_host_key_modal,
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
    font_family: Option<String>,
    font_size: f32,
    /// Configured default terminal foreground (HTML color string); `None` uses the scheme.
    foreground_color: Option<String>,
    /// Configured default terminal background (HTML color string); `None` uses the scheme.
    background_color: Option<String>,
    /// Saved session this tab was opened from (`None` for local shells, mock, Quick Connect).
    session_id: Option<Uuid>,
    /// Resolved keyword highlight set name for this tab.
    highlight_set: Option<String>,
    /// Resolved color scheme name for this tab (Default -> folder -> session).
    color_scheme: String,
    /// Runtime scheme chosen from View -> Color Scheme for this tab (not persisted).
    scheme_override: Option<String>,
    log_config: SessionLogConfig,
    log: Arc<SessionLogSlot>,
    /// Active asciinema `.cast` recording for this tab, if any.
    cast: Arc<CastRecorderSlot>,
    shared: SharedTerm,
    _feeder: Arc<Mutex<Feeder>>,
    transport: Arc<dyn Transport>,
    switchable: Option<Arc<SwitchableTransport>>,
    mock: Option<Arc<MockTransport>>,
    ssh_client: Option<SshClient>,
    status: String,
    view: TermView,
    /// Logon Actions runner for this tab.
    logon: Arc<vaultcrt_net::logon_actions::LogonSlot>,
    /// Set once the tab has been observed connected (to abort logon actions on disconnect).
    was_connected: bool,
    /// Connection parameters, kept for reconnecting this tab.
    connect_spec: Option<ConnectSpec>,
    /// Output sink feeding this tab's terminal, reused when reconnecting.
    sink: Option<vaultcrt_net::OutputSink>,
    /// Reconnect bookkeeping.
    reconnect: ReconnectState,
    /// Last `bell_at` observed by the UI.
    bell_seen: Option<std::time::Instant>,
    /// A bell rang while this tab was in the background; cleared when it becomes active.
    bell_marker: bool,
    /// Until when the active terminal shows the bell flash.
    bell_flash_until: Option<std::time::Instant>,
    /// Last user input sent to this tab (anti-idle timer).
    last_user_input: std::time::Instant,
    /// Background writer: keeps blocking transport writes (large pastes) off the UI thread.
    writer: crate::output_queue::OutputQueue,
    /// Paste requested by this pane, waiting for its clipboard read.
    paste_request: Option<crate::clipboard::PasteSource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BellAlert {
    None,
    Flash,
    Mark,
}

/// What to do when the UI observes a tab's `bell_at`.
fn bell_alert(
    bell: Option<std::time::Instant>,
    seen: Option<std::time::Instant>,
    is_active: bool,
    enabled: bool,
) -> BellAlert {
    if !enabled || bell.is_none() || bell == seen {
        return BellAlert::None;
    }
    if is_active {
        BellAlert::Flash
    } else {
        BellAlert::Mark
    }
}

/// Anti-idle decision for a Telnet / Raw TCP tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AntiIdleAction {
    /// Not applicable or not due; `check_in` is when to look again, if ever.
    Wait(Option<std::time::Duration>),
    Send,
}

/// Whether an anti-idle string should be sent now.
///
/// Only Telnet and Raw TCP sessions with anti-idle enabled, a non-zero interval, a non-empty
/// string, and a live connection qualify. The string is sent once the session has had no user
/// input for `interval_secs`, and again after each further idle interval.
pub fn anti_idle_action(
    protocol: ProtocolKind,
    enabled: bool,
    interval_secs: u64,
    string_empty: bool,
    connected: bool,
    idle: std::time::Duration,
) -> AntiIdleAction {
    if !enabled
        || interval_secs == 0
        || string_empty
        || !connected
        || !matches!(protocol, ProtocolKind::Telnet | ProtocolKind::Raw)
    {
        return AntiIdleAction::Wait(None);
    }
    let interval = std::time::Duration::from_secs(interval_secs);
    if idle >= interval {
        AntiIdleAction::Send
    } else {
        AntiIdleAction::Wait(Some(interval - idle))
    }
}

/// How long the visual bell flash lasts.
const BELL_FLASH: std::time::Duration = std::time::Duration::from_millis(300);

/// Per-tab reconnect state.
#[derive(Default)]
struct ReconnectState {
    /// The user disconnected intentionally (Disconnect menu) or closed the tab.
    intentional: bool,
    /// Automatic reconnect attempts started since the last successful connection.
    attempts: u32,
    /// When the next automatic attempt is due.
    next_at: Option<std::time::Instant>,
    /// A reconnect attempt is running.
    in_progress: bool,
    /// The user cancelled automatic reconnect for this drop.
    cancelled: bool,
    /// Automatic reconnect stopped (gave up or non-retryable failure).
    stopped: bool,
    /// Generation counter; results from older attempts are ignored.
    generation: u64,
}

/// Exponential backoff before automatic reconnect attempt `attempt` (1-based):
/// 1 s, 2 s, 4 s, ... capped at 30 s.
pub fn reconnect_backoff(attempt: u32) -> std::time::Duration {
    let secs = 1u64 << attempt.saturating_sub(1).min(5);
    std::time::Duration::from_secs(secs.min(30))
}

/// Whether a failed connection attempt may be retried automatically.
pub fn reconnect_allowed_after(kind: vaultcrt_net::ssh::session::ConnectFailure) -> bool {
    use vaultcrt_net::ssh::session::ConnectFailure as F;
    matches!(kind, F::Timeout | F::Other)
}

/// Parameters for a background connection attempt.
#[derive(Clone, Debug)]
pub struct ConnectSpec {
    pub title: String,
    pub cfg: SessionConfig,
    pub resolved_jumps: Vec<ResolvedJumpStep>,
    pub password: Option<String>,
    pub passphrase: Option<String>,
    /// Saved credentials of session-referenced jump hosts, keyed by jump session id.
    pub jump_session_auth: std::collections::HashMap<Uuid, JumpSessionAuth>,
    /// Resolve inline jump hops and the destination's `~/.ssh/config` ProxyJump through
    /// `~/.ssh/config` (preference `resolve_inline_jumps_via_ssh_config`, off by default).
    pub resolve_inline_jumps_via_ssh_config: bool,
}

/// What a session-referenced jump host authenticates with: its own saved settings.
#[derive(Clone, Debug, Default)]
pub struct JumpSessionAuth {
    /// The jump session's own credentials, or None when it has none saved (prompt).
    pub auth: Option<SshAuth>,
    pub allow_legacy_ssh_algorithms: bool,
    pub ssh_algorithms: vaultcrt_core::shorthand::SshAlgorithms,
}

enum ConnEvent {
    HostKey {
        tab_id: Uuid,
        challenge: HostKeyChallenge,
        reply: std::sync::mpsc::Sender<HostKeyDecision>,
    },
    HopAuth {
        tab_id: Uuid,
        challenge: vaultcrt_net::ssh::session::HopAuthChallenge,
        reply: oneshot::Sender<Option<String>>,
    },
    KbdInteractive {
        tab_id: Uuid,
        challenge: vaultcrt_net::ssh::session::KbdInteractiveChallenge,
        reply: oneshot::Sender<Option<Vec<String>>>,
    },
    Connected {
        tab_id: Uuid,
        transport: Arc<dyn Transport>,
        ssh_client: Option<SshClient>,
        configured_forwards: Vec<PortForward>,
        generation: u64,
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
    SftpTransferStarted(vaultcrt_net::sftp::transfer::SharedTransfer),
    Failed {
        tab_id: Uuid,
        message: String,
        kind: vaultcrt_net::ssh::session::ConnectFailure,
        generation: u64,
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
    /// UI state loaded from `<config-dir>/ui_state.toml` before the window was created.
    pub ui_state: vaultcrt_core::ui_state::UiState,
}

enum PendingVaultAction {
    Persist(String),
    StartLogon {
        tab_id: Uuid,
        actions: Vec<LogonAction>,
    },
    StartForward(Uuid),
}

#[derive(Default)]
struct VaultChangeState {
    open: bool,
    current: String,
    new_passphrase: String,
    confirm: String,
    error: Option<String>,
    busy: bool,
    done: Option<String>,
    rx: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
}

impl VaultChangeState {
    fn clear_secrets(&mut self) {
        self.current.zeroize();
        self.new_passphrase.zeroize();
        self.confirm.zeroize();
    }
}

#[derive(Default)]
struct VaultUnlockState {
    open: bool,
    is_new_vault: bool,
    passphrase: String,
    confirm_passphrase: String,
    error: Option<String>,
    pending: Option<PendingVaultAction>,
}

impl VaultUnlockState {
    fn clear_secrets(&mut self) {
        self.passphrase.zeroize();
        self.confirm_passphrase.zeroize();
        self.error = None;
    }
}

pub struct VaultCRTApp {
    ctx: egui::Context,
    tree: SessionTree,
    config_path: PathBuf,
    config_dir: PathBuf,
    runtime: Arc<tokio::runtime::Runtime>,
    credentials: Arc<dyn CredentialStore>,
    /// True when Local Encrypted Vault (`vault.enc`) is selected/fallback and not yet unlocked.
    vault_locked: bool,
    /// Tracks `CredentialBackend` so we detect changes in Global Options.
    active_credential_pref: CredentialBackend,
    /// Known `LogonAction.send_secret_ref` keys so removed refs are cleaned up on save/delete.
    known_logon_refs: BTreeSet<String>,
    vault_unlock: VaultUnlockState,
    vault_change: VaultChangeState,
    /// Handle to the unlocked local encrypted vault, so it can be locked explicitly.
    local_vault: Option<Arc<EncryptedFileCredentialStore>>,
    /// Last keyboard/mouse activity (or vault unlock), used for idle auto-lock.
    vault_last_activity: std::time::Instant,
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
    show_command_manager: bool,
    button_editor: crate::button_editor::ButtonBarEditorState,
    command_manager: crate::command_manager::CommandManagerState,
    show_command_window: bool,
    /// Last known Session Manager sidebar width (persisted in ui_state.toml).
    session_manager_width: Option<f32>,
    /// Apply the saved sidebar width on the first frame the panel is shown.
    apply_saved_sidebar_width: bool,
    /// Last saved UI state, to skip redundant writes.
    ui_state_saved: vaultcrt_core::ui_state::UiState,
    /// UI state observed last frame, for debouncing writes.
    ui_state_pending: vaultcrt_core::ui_state::UiState,
    ui_state_changed_at: Option<std::time::Instant>,
    /// Last window geometry seen while not maximized (restored size/position).
    ui_window_geometry: (Option<f32>, Option<f32>, Option<f32>, Option<f32>),
    show_forwarding_manager: bool,
    show_sftp_panel: bool,
    find_bar: FindBarState,
    sftp_panel: SftpPanelState,
    pending_sftp_tab: Option<Uuid>,
    forwarding_manager: ForwardingManagerState,
    running_forwards: HashMap<Uuid, RunningForward>,
    allow_mock: bool,
    font_family: Option<String>,
    font_size: f32,
    font_manager: FontManager,
    show_font_dialog: bool,
    highlight_editor: crate::highlight_editor::HighlightEditorState,
    /// Keyword highlight sets compiled once per config change (never per frame).
    highlight_cache: HashMap<String, Arc<vaultcrt_term::keywords::CompiledHighlights>>,
    highlight_cache_source: Vec<vaultcrt_core::config::HighlightSet>,
    font_dialog_family: String,
    font_dialog_size: f32,
    font_dialog_fg: String,
    font_dialog_bg: String,
    show_global_settings: bool,
    options_dialog: crate::options_dialog::OptionsDialogState,
    import_dialog: crate::import_dialog::ImportDialogState,
    export_dialog: crate::export_dialog::ExportDialogState,
    status_notice: Option<String>,
    events_tx: Sender<ConnEvent>,
    events_rx: Receiver<ConnEvent>,
    host_key_queue: VecDeque<PendingHostKey>,
    /// Remote OSC 52 clipboard writes awaiting user confirmation (Prompt policy).
    osc52_queue: VecDeque<PendingOsc52>,
    /// Multi-line paste waiting for confirmation.
    pending_paste: Option<PendingPaste>,
    hop_auth_queue: VecDeque<PendingHopAuth>,
    /// Keyboard-interactive challenges awaiting the user's responses.
    kbd_queue: VecDeque<crate::host_key_dialog::PendingKbdInteractive>,
    host_key_manager: crate::host_key_manager::HostKeyManagerState,
    close_confirm: crate::close_confirm::CloseConfirmState,
}

fn known_hosts_path(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join("known_hosts")
}

impl VaultCRTApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: AppOptions) -> Self {
        let ctx = cc.egui_ctx.clone();
        crate::clipboard::init(cc);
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

        // Start loopback-only MCP server if explicitly opted in at runtime. Only builds
        // compiled with the mcp-test feature include the MCP automation server.
        #[cfg(not(feature = "mcp-test"))]
        let (mcp_server, mcp_bound_addr, mcp_notice) = if opts.mcp_addr.is_some() {
            (
                None,
                None,
                Some("MCP test server is not included in this build (compile with --features mcp-test)".to_string()),
            )
        } else {
            (None, None, None)
        };
        #[cfg(feature = "mcp-test")]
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
                    let token_line = format!("VAULTCRT_MCP_TOKEN={}", handle.token);
                    println!("{line}\n{token_line}");
                    std::io::stdout().flush().ok();
                    eprintln!("{line}\n{token_line}");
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

        let active_credential_pref = tree.preferences.credential_backend;
        let known_logon_refs = collect_secret_refs(&tree);
        let (credentials, vault_locked, cred_notice): (
            Arc<dyn CredentialStore>,
            bool,
            Option<String>,
        ) = match active_credential_pref {
            CredentialBackend::LocalVault => (Arc::new(MemoryCredentialStore::new()), true, None),
            CredentialBackend::OsKeyring => {
                let keyring = OsKeyringStore::default_service();
                if keyring.probe_available() {
                    (Arc::new(keyring), false, None)
                } else {
                    (
                        Arc::new(MemoryCredentialStore::new()),
                        false,
                        Some(
                            "OS Keyring unavailable; secrets will be kept in memory for this session only."
                                .into(),
                        ),
                    )
                }
            }
            CredentialBackend::Auto => {
                let keyring = OsKeyringStore::default_service();
                if keyring.probe_available() {
                    (Arc::new(keyring), false, None)
                } else {
                    // Fall back to Local Encrypted Vault (unlocked lazily on first secret use).
                    (Arc::new(MemoryCredentialStore::new()), true, None)
                }
            }
        };

        let default_font_family = tree.default_session.font_family.clone();
        let default_font_size = clamp_font_size(tree.default_session.font_size);
        let mut app = Self {
            ctx,
            tree,
            config_path,
            config_dir: opts.config_dir,
            runtime: opts.runtime,
            credentials,
            vault_locked,
            active_credential_pref,
            known_logon_refs,
            vault_unlock: VaultUnlockState::default(),
            vault_change: VaultChangeState::default(),
            local_vault: None,
            vault_last_activity: std::time::Instant::now(),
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
            show_session_manager: opts.ui_state.show_session_manager,
            show_button_bar: opts.ui_state.show_button_bar,
            show_command_manager: false,
            button_editor: crate::button_editor::ButtonBarEditorState::default(),
            command_manager: crate::command_manager::CommandManagerState::default(),
            show_command_window: opts.ui_state.show_command_window,
            session_manager_width: opts.ui_state.session_manager_width,
            apply_saved_sidebar_width: opts.ui_state.session_manager_width.is_some(),
            ui_window_geometry: (
                opts.ui_state.window_width,
                opts.ui_state.window_height,
                opts.ui_state.window_pos_x,
                opts.ui_state.window_pos_y,
            ),
            ui_state_saved: opts.ui_state.clone(),
            ui_state_pending: opts.ui_state.clone(),
            ui_state_changed_at: None,
            show_forwarding_manager: false,
            show_sftp_panel: false,
            find_bar: FindBarState::default(),
            sftp_panel: SftpPanelState::default(),
            pending_sftp_tab: None,
            forwarding_manager: ForwardingManagerState::default(),
            running_forwards: HashMap::new(),
            allow_mock: opts.start_mock,
            font_family: default_font_family.clone(),
            font_size: default_font_size,
            font_manager: FontManager::new(),
            show_font_dialog: false,
            highlight_editor: crate::highlight_editor::HighlightEditorState::default(),
            highlight_cache: HashMap::new(),
            highlight_cache_source: Vec::new(),
            font_dialog_family: default_font_family.unwrap_or_default(),
            font_dialog_size: default_font_size,
            font_dialog_fg: String::new(),
            font_dialog_bg: String::new(),
            show_global_settings: false,
            options_dialog: crate::options_dialog::OptionsDialogState::default(),
            import_dialog: crate::import_dialog::ImportDialogState::default(),
            export_dialog: crate::export_dialog::ExportDialogState::default(),
            status_notice: mcp_notice.or(load_notice).or(cred_notice),
            events_tx,
            events_rx,
            host_key_queue: VecDeque::new(),
            osc52_queue: VecDeque::new(),
            pending_paste: None,
            hop_auth_queue: VecDeque::new(),
            kbd_queue: VecDeque::new(),
            host_key_manager: crate::host_key_manager::HostKeyManagerState::default(),
            close_confirm: crate::close_confirm::CloseConfirmState::default(),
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

    /// Recompiles keyword highlight sets only when they changed since the last compile.
    fn refresh_highlight_cache(&mut self) {
        if self.highlight_cache_source == self.tree.highlight_sets
            && (!self.highlight_cache.is_empty() || self.tree.highlight_sets.is_empty())
        {
            return;
        }
        self.highlight_cache = self
            .tree
            .highlight_sets
            .iter()
            .map(|set| {
                (
                    set.name.clone(),
                    Arc::new(vaultcrt_term::keywords::CompiledHighlights::compile(
                        &set.name, &set.rules,
                    )),
                )
            })
            .collect();
        self.highlight_cache_source = self.tree.highlight_sets.clone();
    }

    /// Updates each tab's resolved highlight set (Default -> folder -> session).
    fn refresh_tab_highlight_sets(&mut self) {
        for tab in self.tabs.values_mut() {
            let resolved = match tab.session_id {
                Some(id) => self
                    .tree
                    .resolve_session(id)
                    .map(|(_, cfg)| cfg.highlight_set)
                    .unwrap_or_else(|| self.tree.default_session.highlight_set.clone()),
                None => self.tree.default_session.highlight_set.clone(),
            };
            let resolved = resolved.filter(|s| !s.trim().is_empty());
            if tab.highlight_set != resolved {
                tab.highlight_set = resolved;
            }
        }
    }

    /// Re-resolves each tab's color scheme (Default -> folder -> session) after config edits
    /// and keeps the terminal's OSC color-query palette in sync with the rendered scheme.
    /// Handles configurable keyboard shortcuts (Global Options -> Keyboard).
    ///
    /// Runs before the panels are drawn and consumes matched key presses so the terminal
    /// does not also send them to the remote program.
    fn dispatch_keymap_shortcuts(&mut self, ui: &mut egui::Ui) {
        use vaultcrt_core::keymap::{Chord, KeyAction};
        if self.options_dialog.open && self.options_dialog.is_capturing() {
            return;
        }
        let keymap = self.tree.keymap.clone();
        let presses: Vec<(Chord, usize, bool)> = ui.input(|i| {
            i.events
                .iter()
                .enumerate()
                .filter_map(|(idx, e)| match e {
                    egui::Event::Key {
                        key,
                        pressed: true,
                        repeat,
                        modifiers,
                        ..
                    } => {
                        let name = vaultcrt_core::keymap::canonical_key_name(key.name())?;
                        Some((
                            Chord {
                                ctrl: modifiers.ctrl,
                                shift: modifiers.shift,
                                alt: modifiers.alt,
                                cmd: cfg!(target_os = "macos") && modifiers.mac_cmd,
                                key: name,
                            },
                            idx,
                            *repeat,
                        ))
                    }
                    _ => None,
                })
                .collect()
        });
        let terminal_focused = self.terminal_has_focus(ui.ctx());
        let mut actions = Vec::new();
        let mut consumed = Vec::new();
        for (chord, idx, repeat) in presses {
            // Ctrl++ (Shift+=) also triggers the Ctrl+= zoom-in binding.
            let mut candidates = vec![chord.clone()];
            if chord.key == "Plus" {
                let mut alt = chord.clone();
                alt.key = "Equals".into();
                candidates.push(alt);
            }
            let matched = candidates.iter().find_map(|c| keymap.action_for(c));
            if let Some(action) = matched {
                if action.is_clipboard() && !terminal_focused {
                    continue;
                }
                if action.is_clipboard() && repeat {
                    consumed.push(idx);
                    continue;
                }
                actions.push(action);
                consumed.push(idx);
            }
        }
        if !consumed.is_empty() {
            ui.input_mut(|i| {
                let mut idx = 0;
                i.events.retain(|_| {
                    let keep = !consumed.contains(&idx);
                    idx += 1;
                    keep
                });
            });
        }
        // Bindings that egui turns into clipboard events instead of key presses.
        if terminal_focused {
            let mods = ui.input(|i| i.modifiers);
            for action in KeyAction::ALL.into_iter().filter(|a| a.is_clipboard()) {
                let Some(c) = keymap.chord(action) else {
                    continue;
                };
                let Some(kind) = egui_clipboard_event(&c) else {
                    continue;
                };
                if mods.ctrl != c.ctrl || mods.shift != c.shift || mods.alt != c.alt {
                    continue;
                }
                let hit = ui.input_mut(|i| {
                    let mut hit = false;
                    i.events.retain(|e| {
                        let is = matches!(
                            (kind, e),
                            (true, egui::Event::Copy) | (false, egui::Event::Paste(_))
                        );
                        hit |= is;
                        !is
                    });
                    hit
                });
                if hit {
                    actions.push(action);
                }
            }
        }
        for action in actions {
            self.run_key_action(action);
        }
    }

    /// Whether clipboard shortcuts should act on the active terminal: it has keyboard focus,
    /// or nothing else does, and no paste confirmation is open.
    fn terminal_has_focus(&self, ctx: &egui::Context) -> bool {
        if self.pending_paste.is_some() || ctx.memory(|m| m.top_modal_layer().is_some()) {
            return false;
        }
        let Some(tab) = self.active_tab.and_then(|id| self.tabs.get(&id)) else {
            return false;
        };
        match ctx.memory(|m| m.focused()) {
            None => true,
            Some(f) => tab.view.id == Some(f),
        }
    }

    fn run_key_action(&mut self, action: vaultcrt_core::keymap::KeyAction) {
        use vaultcrt_core::keymap::KeyAction;
        match action {
            KeyAction::QuickConnect => self.quick_connect.open_dialog(),
            KeyAction::NewLocalShell => {
                let _ = self.open_local_shell_tab("Local Shell");
            }
            KeyAction::CloseTab => {
                if let Some(id) = self.active_tab {
                    self.close_tab_by_id(id);
                }
            }
            KeyAction::NextTab => self.cycle_tab(true),
            KeyAction::PreviousTab => self.cycle_tab(false),
            KeyAction::Find => self.find_bar.open_bar(),
            KeyAction::Copy | KeyAction::CopyAlternate => self.copy_active_selection(),
            KeyAction::Paste => self.request_active_paste(crate::clipboard::PasteSource::Clipboard),
            KeyAction::PastePrimary => {
                self.request_active_paste(crate::clipboard::SHIFT_INSERT_SOURCE);
            }
            KeyAction::ToggleBroadcast => {
                self.command_window.broadcast = !self.command_window.broadcast;
            }
            KeyAction::ToggleSessionManager => {
                self.show_session_manager = !self.show_session_manager;
            }
            KeyAction::ToggleButtonBar => self.show_button_bar = !self.show_button_bar,
            KeyAction::ToggleCommandManager => {
                self.show_command_manager = !self.show_command_manager;
            }
            KeyAction::ToggleCommandWindow => {
                self.show_command_window = !self.show_command_window;
            }
            KeyAction::ToggleForwardingManager => {
                self.show_forwarding_manager = !self.show_forwarding_manager;
            }
            KeyAction::ToggleSftpPanel => {
                self.show_sftp_panel = !self.show_sftp_panel;
                if self.show_sftp_panel
                    && self.sftp_panel.session.is_none()
                    && !self.sftp_panel.busy
                {
                    self.open_sftp_for_best_tab();
                }
            }
            KeyAction::FontZoomIn => self.adjust_active_font_size(1.0),
            KeyAction::FontZoomOut => self.adjust_active_font_size(-1.0),
            KeyAction::FontZoomReset => self.reset_active_font_size(),
            KeyAction::GlobalOptions => self
                .options_dialog
                .open_section(&self.tree, crate::options_dialog::OptionsSection::General),
        }
    }

    /// Closes a tab and releases its transport, log, and forwarding resources.
    fn close_tab_by_id(&mut self, id: Uuid) {
        if let Some(path) = self.dock_state.find_tab(&id) {
            self.dock_state.remove_tab(path);
        }
        self.sftp_panel.disconnect_if_tab(id);
        let fwd_ids = self.forwarding_manager.remove_tab(id);
        if let Some(tab) = self.tabs.remove(&id) {
            tab.logon.abort();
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

    /// Activates the next or previous tab in dock order.
    fn cycle_tab(&mut self, forward: bool) {
        let order: Vec<(egui_dock::TabPath, Uuid)> = self
            .dock_state
            .iter_all_tabs()
            .map(|(path, id)| (path, *id))
            .collect();
        if order.len() < 2 {
            return;
        }
        let current = self
            .active_tab
            .and_then(|a| order.iter().position(|(_, id)| *id == a))
            .unwrap_or(0);
        let next = if forward {
            (current + 1) % order.len()
        } else {
            (current + order.len() - 1) % order.len()
        };
        let (path, id) = order[next];
        let _ = self.dock_state.set_active_tab(path);
        self.active_tab = Some(id);
        self.registry.set_active(id);
    }

    fn refresh_tab_color_schemes(&mut self) {
        let schemes = all_schemes(&self.tree.color_schemes);
        for tab in self.tabs.values_mut() {
            let resolved = match tab.session_id {
                Some(id) => self
                    .tree
                    .resolve_session(id)
                    .map(|(_, cfg)| cfg.color_scheme)
                    .unwrap_or_else(|| self.tree.default_session.color_scheme.clone()),
                None => self.tree.default_session.color_scheme.clone(),
            };
            if tab.color_scheme != resolved {
                tab.color_scheme = resolved;
                tab.scheme_override = None;
            }
            let name = tab
                .scheme_override
                .as_deref()
                .unwrap_or(tab.color_scheme.as_str());
            let scheme = schemes
                .iter()
                .find(|s| s.name.trim().eq_ignore_ascii_case(name.trim()))
                .unwrap_or(&schemes[0]);
            let palette = QueryPalette::from(scheme);
            let mut slot = tab.shared.palette.lock();
            if slot.ansi != palette.ansi
                || slot.fg != palette.fg
                || slot.bg != palette.bg
                || slot.cursor != palette.cursor
            {
                *slot = palette;
            }
        }
    }

    /// True when the local encrypted vault (`vault.enc`) is currently unlocked in memory.
    fn local_vault_unlocked(&self) -> bool {
        self.local_vault
            .as_ref()
            .is_some_and(|vault| !vault.is_locked())
    }

    /// Locks the local encrypted vault now: wipes its in-memory passphrase and decrypted
    /// entries, and drops it from the credential store so later secret use prompts again.
    fn lock_local_vault(&mut self, notice: &str) {
        let Some(vault) = self.local_vault.take() else {
            return;
        };
        vault.lock();
        self.credentials = Arc::new(MemoryCredentialStore::new());
        self.vault_locked = true;
        self.vault_unlock.clear_secrets();
        self.status_notice = Some(notice.to_string());
    }

    /// Tracks user activity and auto-locks an idle unlocked local vault.
    fn poll_vault_auto_lock(&mut self, ctx: &egui::Context) {
        if !self.local_vault_unlocked() {
            return;
        }
        let active = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { .. }
                        | egui::Event::PointerButton { .. }
                        | egui::Event::PointerMoved(_)
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::Text(_)
                        | egui::Event::Paste(_)
                        | egui::Event::Copy
                        | egui::Event::Cut
                        | egui::Event::Touch { .. }
                        | egui::Event::Ime(_)
                )
            })
        });
        let now = std::time::Instant::now();
        if active {
            self.vault_last_activity = now;
        }
        let minutes = self.tree.preferences.vault_auto_lock_minutes;
        let idle = now.saturating_duration_since(self.vault_last_activity);
        if vaultcrt_core::config::vault_auto_lock_due(minutes, idle) {
            self.lock_local_vault(&format!(
                "Locked the local encrypted vault after {minutes} minute(s) of inactivity"
            ));
            ctx.request_repaint();
        } else if let Some(remaining) =
            vaultcrt_core::config::vault_auto_lock_remaining(minutes, idle)
        {
            ctx.request_repaint_after(remaining + std::time::Duration::from_millis(250));
        }
    }

    fn open_vault_unlock_modal(&mut self, pending: Option<PendingVaultAction>) {
        let vault_path = default_vault_path(&self.config_dir);
        self.vault_unlock.clear_secrets();
        self.vault_unlock.is_new_vault = !vault_path.exists();
        self.vault_unlock.pending = pending;
        self.vault_unlock.open = true;
    }

    fn apply_credential_backend_preference(&mut self) {
        let pref = self.tree.preferences.credential_backend;
        if pref == self.active_credential_pref {
            return;
        }
        self.active_credential_pref = pref;
        if let Some(vault) = self.local_vault.take() {
            vault.lock();
        }
        match pref {
            CredentialBackend::LocalVault => {
                self.credentials = Arc::new(MemoryCredentialStore::new());
                self.vault_locked = true;
                self.open_vault_unlock_modal(None);
            }
            CredentialBackend::OsKeyring => {
                let keyring = OsKeyringStore::default_service();
                if keyring.probe_available() {
                    self.credentials = Arc::new(keyring);
                    self.vault_locked = false;
                } else {
                    self.credentials = Arc::new(MemoryCredentialStore::new());
                    self.vault_locked = false;
                    self.status_notice = Some(
                        "OS Keyring unavailable; secrets will be kept in memory for this session."
                            .into(),
                    );
                }
            }
            CredentialBackend::Auto => {
                let keyring = OsKeyringStore::default_service();
                if keyring.probe_available() {
                    self.credentials = Arc::new(keyring);
                    self.vault_locked = false;
                } else {
                    self.credentials = Arc::new(MemoryCredentialStore::new());
                    self.vault_locked = true;
                }
            }
        }
    }

    /// Starts Logon Actions for a tab and sends any immediate-step output, resolving any
    /// hidden `send_secret_ref` payloads through `CredentialStore`.
    fn start_logon_actions(
        &mut self,
        tab_id: Uuid,
        actions: &[vaultcrt_core::config::LogonAction],
    ) {
        if self.vault_locked && actions_need_credential_store(actions) {
            self.open_vault_unlock_modal(Some(PendingVaultAction::StartLogon {
                tab_id,
                actions: actions.to_vec(),
            }));
            return;
        }
        self.start_logon_actions_now(tab_id, actions);
    }

    fn start_logon_actions_now(
        &mut self,
        tab_id: Uuid,
        actions: &[vaultcrt_core::config::LogonAction],
    ) {
        let (mut resolved, warnings) = resolve_logon_actions(actions, self.credentials.as_ref());
        if !warnings.is_empty() {
            self.status_notice = Some(warnings.join("; "));
        }
        if let Some(tab) = self.tabs.get(&tab_id) {
            tab.logon.start(&resolved, std::time::Instant::now());
            for mut bytes in tab.logon.take_pending() {
                let _ = tab.transport.send_bytes(&bytes);
                bytes.zeroize();
            }
        }
        for action in &mut resolved {
            if action.hide_echo {
                action.send.zeroize();
            }
        }
    }

    /// Polls Logon Action timeouts and aborts runners whose tab disconnected.
    fn poll_logon_actions(&mut self) {
        let now = std::time::Instant::now();
        let mut next_wake: Option<std::time::Duration> = None;
        for tab in self.tabs.values_mut() {
            let connected = tab.transport.is_connected();
            if connected {
                tab.was_connected = true;
            } else if tab.was_connected && tab.logon.is_running() {
                tab.logon.abort();
            }
            if tab.logon.is_running() {
                tab.logon.poll(now);
                if let Some(d) = tab.logon.time_to_timeout(now) {
                    next_wake = Some(next_wake.map_or(d, |n| n.min(d)));
                }
            }
        }
        if let Some(d) = next_wake {
            self.ctx
                .request_repaint_after(d + std::time::Duration::from_millis(20));
        }
    }

    fn persist(&mut self, notice: String) {
        if self.vault_locked
            && (tree_has_pending_logon_secrets(&self.tree)
                || tree_has_pending_socks_secrets(&self.tree))
        {
            self.open_vault_unlock_modal(Some(PendingVaultAction::Persist(notice)));
            return;
        }
        self.persist_now(notice, false);
    }

    fn persist_now(&mut self, notice: String, fallback_memory_warning: bool) {
        let mut extra_warn: Option<String> = if fallback_memory_warning {
            Some(
                "Local vault locked — secrets kept in memory for this session only (not written as plaintext to sessions.toml)."
                    .into(),
            )
        } else {
            None
        };
        if let Err(e) = externalize_logon_secrets(&mut self.tree, self.credentials.as_ref()) {
            // Never allow plaintext hidden logon secrets to be written to sessions.toml;
            // fall back to ephemeral in-memory storage and warn the user.
            let mem = Arc::new(MemoryCredentialStore::new());
            let _ = externalize_logon_secrets(&mut self.tree, mem.as_ref());
            self.credentials = mem;
            extra_warn = Some(format!(
                "Credential store write failed ({e}); secrets kept in memory for this session only."
            ));
        }
        if let Err(e) = externalize_socks_secrets(&mut self.tree, self.credentials.as_ref()) {
            // Transient SOCKS5 passwords are never serialized, so nothing leaks to disk;
            // they stay in memory for this session only.
            extra_warn = Some(format!(
                "Credential store write failed ({e}); SOCKS5 passwords kept in memory for this session only."
            ));
        }
        let after_refs = collect_secret_refs(&self.tree);
        cleanup_removed_logon_secrets(
            &self.known_logon_refs,
            &after_refs,
            self.credentials.as_ref(),
        );
        self.known_logon_refs = after_refs;

        match self.tree.save_to_toml_atomic(&self.config_path) {
            Ok(()) => {
                let saved_msg = format!("{notice} (saved {})", self.config_path.display());
                self.status_notice = Some(match extra_warn {
                    Some(w) => format!("{saved_msg} — {w}"),
                    None => saved_msg,
                });
            }
            Err(e) => self.status_notice = Some(format!("{notice}, but saving failed: {e:#}")),
        }
    }

    fn make_terminal(&self) -> (SharedTerm, Arc<Mutex<Feeder>>) {
        let scheme = vaultcrt_term::scheme::resolve_scheme(
            &self.tree.default_session.color_scheme,
            &self.tree.color_schemes,
        );
        let (shared, rx) = new_terminal(
            term_config(10_000, CursorPref::Block, false),
            GridSize { cols: 80, rows: 24 },
            QueryPalette::from(&scheme),
        );
        let feeder = Arc::new(Mutex::new(Feeder::new(shared.clone(), rx)));
        (shared, feeder)
    }

    /// Output sink that feeds the terminal, writes to any active session log, runs Logon
    /// Actions (expect/send) against incoming output, and sends terminal replies back.
    fn make_sink(
        &self,
        feeder: Arc<Mutex<Feeder>>,
        reply_to: Arc<SwitchableTransport>,
        log: Arc<SessionLogSlot>,
        cast: Arc<CastRecorderSlot>,
        logon: Arc<vaultcrt_net::logon_actions::LogonSlot>,
    ) -> vaultcrt_net::OutputSink {
        let throttler = RepaintThrottler::new(self.ctx.clone(), 16);
        Arc::new(move |bytes| {
            let result = logon.on_output(bytes, std::time::Instant::now());
            let bytes: &[u8] = &result.display;
            if !bytes.is_empty() {
                log.write(bytes);
                // .cast recordings always store the raw stream (never ANSI-stripped).
                cast.write(bytes);
                let (replies, _) = feeder.lock().feed(bytes);
                if !replies.is_empty() {
                    let _ = reply_to.send_bytes(&replies);
                }
            }
            for send in &result.sends {
                let _ = reply_to.send_bytes(send);
            }
            throttler.request_repaint();
        })
    }

    fn open_local_shell_tab(&mut self, title: &str) -> anyhow::Result<Uuid> {
        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(ProtocolKind::LocalShell);
        let log = Arc::new(SessionLogSlot::new());
        let cast = Arc::new(CastRecorderSlot::new());
        let logon = Arc::new(vaultcrt_net::logon_actions::LogonSlot::default());
        let sink = self.make_sink(
            feeder.clone(),
            sw.clone(),
            log.clone(),
            cast.clone(),
            logon.clone(),
        );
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
            cast,
            logon.clone(),
        );
        self.maybe_autostart_log(id);
        self.maybe_autostart_cast(id);
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.writer = crate::output_queue::OutputQueue::for_switchable(sw.clone());
            tab.switchable = Some(sw);
            tab.status = "Connected".into();
        }
        let actions = self.tree.default_session.logon_actions.clone();
        self.start_logon_actions(id, &actions);
        Ok(id)
    }

    fn open_mock_tab(&mut self, title: &str) -> Uuid {
        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(ProtocolKind::Mock);
        let log = Arc::new(SessionLogSlot::new());
        let cast = Arc::new(CastRecorderSlot::new());
        let logon = Arc::new(vaultcrt_net::logon_actions::LogonSlot::default());
        let sink = self.make_sink(
            feeder.clone(),
            sw.clone(),
            log.clone(),
            cast.clone(),
            logon.clone(),
        );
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
            cast,
            logon.clone(),
        );
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.writer = crate::output_queue::OutputQueue::for_switchable(sw.clone());
            tab.switchable = Some(sw);
            tab.mock = Some(mock);
            tab.status = "Connected".into();
        }
        self.maybe_autostart_cast(id);
        let actions = self.tree.default_session.logon_actions.clone();
        self.start_logon_actions(id, &actions);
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
        cast: Arc<CastRecorderSlot>,
        logon: Arc<vaultcrt_net::logon_actions::LogonSlot>,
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
                font_family: self.font_family.clone(),
                font_size: self.font_size,
                foreground_color: self.tree.default_session.foreground_color.clone(),
                background_color: self.tree.default_session.background_color.clone(),
                log_config,
                log,
                cast,
                shared,
                _feeder: feeder,
                writer: crate::output_queue::OutputQueue::new(transport.clone()),
                paste_request: None,
                transport,
                switchable: None,
                mock,
                ssh_client: None,
                status: String::new(),
                view,
                session_id: None,
                color_scheme: self.tree.default_session.color_scheme.clone(),
                scheme_override: None,
                highlight_set: self.tree.default_session.highlight_set.clone(),
                logon,
                was_connected: false,
                connect_spec: None,
                sink: None,
                reconnect: ReconnectState::default(),
                bell_seen: None,
                bell_marker: false,
                bell_flash_until: None,
                last_user_input: std::time::Instant::now(),
            },
        );
        self.dock_state.push_to_focused_leaf(id);
        self.active_tab = Some(id);
        self.registry.set_active(id);
        id
    }

    /// Opens a tab immediately (status "Connecting...") and starts the transport in the background.
    fn start_connection(&mut self, spec: ConnectSpec) -> Option<Uuid> {
        let protocol = spec.cfg.protocol;
        match protocol {
            ProtocolKind::LocalShell => match self.open_local_shell_tab(&spec.title) {
                Ok(id) => return Some(id),
                Err(e) => {
                    self.status_notice = Some(format!("Failed to open {}: {e}", spec.title));
                    return None;
                }
            },
            ProtocolKind::Mock => {
                return Some(self.open_mock_tab(&spec.title));
            }
            ProtocolKind::Serial => {
                self.status_notice =
                    Some("Serial transport is deferred (stubbed in vaultcrt-core)".into());
                return None;
            }
            _ => {}
        }

        let (shared, feeder) = self.make_terminal();
        let sw = SwitchableTransport::new(protocol);
        let log = Arc::new(SessionLogSlot::new());
        let cast = Arc::new(CastRecorderSlot::new());
        let logon = Arc::new(vaultcrt_net::logon_actions::LogonSlot::default());
        let sink = self.make_sink(
            feeder.clone(),
            sw.clone(),
            log.clone(),
            cast.clone(),
            logon.clone(),
        );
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
            cast,
            logon.clone(),
        );
        self.maybe_autostart_log(id);
        self.maybe_autostart_cast(id);
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.writer = crate::output_queue::OutputQueue::for_switchable(sw.clone());
        }
        // Start expect/send automation before the transport attaches so early prompts
        // (e.g. a login banner) are not missed; sends are buffered until attached.
        self.start_logon_actions(id, &spec.cfg.logon_actions);
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.connect_spec = Some(spec.clone());
            tab.sink = Some(sink.clone());
            tab.font_family = spec.cfg.font_family.clone();
            tab.font_size = clamp_font_size(spec.cfg.font_size);
            tab.foreground_color = spec.cfg.foreground_color.clone();
            tab.background_color = spec.cfg.background_color.clone();
            tab.color_scheme = spec.cfg.color_scheme.clone();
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
                    generation: 0,
                }),
                Err(e) => send(ConnEvent::Failed {
                    tab_id: id,
                    message: format!("{e:#}"),
                    kind: vaultcrt_net::ssh::session::classify_connect_error(&e),
                    generation: 0,
                }),
            }
        });
        Some(id)
    }

    /// Starts a reconnect attempt for `tab_id` (manual Enter or automatic).
    fn reconnect_tab(&mut self, tab_id: Uuid, automatic: bool) {
        let Some(tab) = self.tabs.get_mut(&tab_id) else {
            return;
        };
        if tab.reconnect.in_progress || tab.transport.is_connected() {
            return;
        }
        let (Some(spec), Some(sink)) = (tab.connect_spec.clone(), tab.sink.clone()) else {
            return;
        };
        tab.writer.discard();
        tab.reconnect.in_progress = true;
        tab.reconnect.next_at = None;
        tab.reconnect.generation += 1;
        if !automatic {
            // A manual reconnect re-enables automatic reconnect afterwards.
            tab.reconnect.cancelled = false;
            tab.reconnect.stopped = false;
            tab.reconnect.intentional = false;
        }
        let generation = tab.reconnect.generation;
        let attempt = tab.reconnect.attempts;
        let msg = if automatic {
            format!("Reconnecting (attempt {attempt})...")
        } else {
            "Reconnecting...".to_string()
        };
        tab.status = msg.clone();
        write_tab_status(&self.tabs, tab_id, &format!("\r\n{msg}\r\n"));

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
                connect_in_background(tab_id, spec, sink, &tx, &ctx, &config_dir, credentials)
                    .await;
            match result {
                Ok((transport, ssh_client, configured_forwards)) => send(ConnEvent::Connected {
                    tab_id,
                    transport,
                    ssh_client,
                    configured_forwards,
                    generation,
                }),
                Err(e) => send(ConnEvent::Failed {
                    tab_id,
                    message: format!("{e:#}"),
                    kind: vaultcrt_net::ssh::session::classify_connect_error(&e),
                    generation,
                }),
            }
        });
    }

    /// Handles a failed reconnect attempt: schedules the next automatic attempt with
    /// exponential backoff unless the failure is non-retryable or attempts are exhausted.
    fn on_reconnect_failed(
        &mut self,
        tab_id: Uuid,
        generation: u64,
        kind: vaultcrt_net::ssh::session::ConnectFailure,
        message: &str,
    ) {
        let Some(tab) = self.tabs.get_mut(&tab_id) else {
            return;
        };
        if generation != tab.reconnect.generation {
            return;
        }
        tab.reconnect.in_progress = false;
        let auto = tab
            .connect_spec
            .as_ref()
            .is_some_and(|s| s.cfg.auto_reconnect);
        let max = tab
            .connect_spec
            .as_ref()
            .map(|s| s.cfg.auto_reconnect_max_attempts)
            .unwrap_or(0);
        let retry = auto
            && !tab.reconnect.cancelled
            && reconnect_allowed_after(kind)
            && tab.reconnect.attempts < max;
        let text = if retry {
            let delay = reconnect_backoff(tab.reconnect.attempts + 1);
            tab.reconnect.next_at = Some(std::time::Instant::now() + delay);
            format!(
                "Reconnect failed: {message}. Retrying in {} s (attempt {}/{max}). Press Cancel to stop.",
                delay.as_secs(),
                tab.reconnect.attempts + 1
            )
        } else {
            tab.reconnect.stopped = true;
            tab.reconnect.next_at = None;
            format!("Reconnect failed: {message}. Press Enter to reconnect.")
        };
        tab.status = text.clone();
        write_tab_status(
            &self.tabs,
            tab_id,
            &format!("\r\n\x1b[31m{text}\x1b[0m\r\n"),
        );
    }

    /// Detects dropped SSH sessions and drives automatic reconnect timers.
    fn poll_reconnects(&mut self) {
        let now = std::time::Instant::now();
        let mut start = Vec::new();
        let mut dropped = Vec::new();
        for (id, tab) in self.tabs.iter_mut() {
            if tab.protocol != ProtocolKind::Ssh2 {
                continue;
            }
            let connected = tab.transport.is_connected();
            if tab.was_connected
                && !connected
                && !tab.reconnect.in_progress
                && tab.reconnect.next_at.is_none()
                && !tab.status.starts_with("Disconnected")
                && !tab.status.starts_with("Reconnecting")
                && !tab.status.starts_with("Reconnect")
            {
                dropped.push(*id);
            }
            if let Some(at) = tab.reconnect.next_at
                && now >= at
                && !tab.reconnect.in_progress
                && !tab.reconnect.cancelled
            {
                start.push(*id);
            }
            if tab.reconnect.next_at.is_some() {
                self.ctx
                    .request_repaint_after(std::time::Duration::from_millis(250));
            }
        }
        for id in dropped {
            let Some(tab) = self.tabs.get_mut(&id) else {
                continue;
            };
            let auto = tab
                .connect_spec
                .as_ref()
                .is_some_and(|s| s.cfg.auto_reconnect);
            let intentional = tab.reconnect.intentional;
            tab.was_connected = false;
            if auto && !intentional {
                tab.reconnect.attempts = 0;
                tab.reconnect.cancelled = false;
                tab.reconnect.stopped = false;
                let delay = reconnect_backoff(1);
                tab.reconnect.next_at = Some(now + delay);
                let text = format!(
                    "Disconnected. Reconnecting in {} s (attempt 1).",
                    delay.as_secs()
                );
                tab.status = format!("Disconnected: {text}");
                write_tab_status(
                    &self.tabs,
                    id,
                    &format!("\r\n\x1b[33m{text}\x1b[0m Press Enter to reconnect now.\r\n"),
                );
            } else {
                let text = "Disconnected.";
                tab.status = format!("Disconnected: {text}");
                write_tab_status(
                    &self.tabs,
                    id,
                    &format!("\r\n\x1b[33m{text}\x1b[0m Press Enter to reconnect.\r\n"),
                );
            }
        }
        for id in start {
            if let Some(tab) = self.tabs.get_mut(&id) {
                tab.reconnect.attempts += 1;
            }
            self.reconnect_tab(id, true);
        }
    }

    /// Cancels pending automatic reconnects for a tab.
    fn cancel_reconnect(&mut self, tab_id: Uuid) {
        if let Some(tab) = self.tabs.get_mut(&tab_id) {
            tab.reconnect.cancelled = true;
            tab.reconnect.next_at = None;
            tab.reconnect.generation += 1;
            tab.reconnect.in_progress = false;
            tab.status = "Disconnected: reconnect cancelled".into();
        }
        write_tab_status(
            &self.tabs,
            tab_id,
            "\r\nReconnect cancelled. Press Enter to reconnect.\r\n",
        );
    }

    /// Shows a small Cancel button while automatic reconnect is pending or running.
    fn show_reconnect_cancel(&mut self, ctx: &egui::Context) {
        let pending: Vec<(Uuid, String)> = self
            .tabs
            .iter()
            .filter(|(_, t)| {
                t.protocol == ProtocolKind::Ssh2
                    && !t.reconnect.cancelled
                    && (t.reconnect.next_at.is_some()
                        || (t.reconnect.in_progress && t.reconnect.attempts > 0))
            })
            .map(|(id, t)| (*id, format!("{}: {}", t.title, t.status)))
            .collect();
        let mut cancel = None;
        for (i, (id, text)) in pending.into_iter().enumerate() {
            egui::Window::new(format!("Reconnect##{id}"))
                .id(egui::Id::NULL.with(("reconnect_status", id)))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -40.0 - 60.0 * i as f32])
                .show(ctx, |ui| {
                    ui.label(text);
                    if ui.button("Cancel reconnect").clicked() {
                        cancel = Some(id);
                    }
                });
        }
        if let Some(id) = cancel {
            self.cancel_reconnect(id);
        }
    }

    fn open_configured_session(&mut self, session_id: Uuid) -> Option<Uuid> {
        let (name, cfg) = self.tree.resolve_session(session_id)?;
        let resolved_jumps = match self.tree.resolve_jump_chain(Some(session_id), &cfg) {
            Ok(steps) => steps,
            Err(e) => {
                self.status_notice = Some(format!("Cannot connect {name}: {e}"));
                return None;
            }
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
        let jump_session_auth =
            resolve_jump_session_auth(&self.tree, self.credentials.as_ref(), &resolved_jumps);
        let tab_id = self.start_connection(ConnectSpec {
            title: name,
            cfg,
            resolved_jumps,
            password,
            passphrase: None,
            jump_session_auth,
            resolve_inline_jumps_via_ssh_config: self
                .tree
                .preferences
                .resolve_inline_jumps_via_ssh_config,
        });
        if let Some(id) = tab_id
            && let Some(tab) = self.tabs.get_mut(&id)
        {
            tab.session_id = Some(session_id);
        }
        self.refresh_tab_highlight_sets();
        tab_id
    }

    fn handle_quick_connect(&mut self, req: ConnectRequest) {
        let extras = req.extras.as_deref().cloned().unwrap_or_default();
        let mut cfg = extras.apply_onto(self.tree.default_session.clone());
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
                ..extras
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

        let resolved_jumps = self.tree.resolve_jump_chain(None, &cfg).unwrap_or_default();
        let jump_session_auth =
            resolve_jump_session_auth(&self.tree, self.credentials.as_ref(), &resolved_jumps);
        self.start_connection(ConnectSpec {
            title,
            cfg,
            resolved_jumps,
            password,
            passphrase: req.passphrase,
            jump_session_auth,
            resolve_inline_jumps_via_ssh_config: self
                .tree
                .preferences
                .resolve_inline_jumps_via_ssh_config,
        });
    }

    fn poll_events(&mut self) {
        self.poll_logon_actions();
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
                ConnEvent::HopAuth {
                    tab_id,
                    challenge,
                    reply,
                } => {
                    self.hop_auth_queue.push_back(PendingHopAuth {
                        tab_id,
                        challenge,
                        input: String::new(),
                        reply,
                    });
                }
                ConnEvent::KbdInteractive {
                    tab_id,
                    challenge,
                    reply,
                } => {
                    let inputs = vec![String::new(); challenge.prompts.len()];
                    self.kbd_queue
                        .push_back(crate::host_key_dialog::PendingKbdInteractive {
                            tab_id,
                            challenge,
                            inputs,
                            reply,
                        });
                }
                ConnEvent::Connected {
                    tab_id,
                    transport,
                    ssh_client,
                    configured_forwards,
                    generation,
                } => {
                    let mut reconnected = false;
                    let stale = self.tabs.get(&tab_id).is_none_or(|t| {
                        generation != t.reconnect.generation
                            || (t.reconnect.cancelled && generation > 0)
                    });
                    if stale {
                        // Tab closed, or a cancelled/superseded reconnect finished late.
                        let _ = transport.close();
                        continue;
                    }
                    let mut to_start = Vec::new();
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        if generation > 0 {
                            tab.writer.discard();
                        }
                        if let Some(sw) = &tab.switchable {
                            sw.attach(transport);
                        }
                        tab.writer.wake();
                        tab.ssh_client = ssh_client;
                        tab.status = "Connected".into();
                        tab.reconnect.attempts = 0;
                        tab.reconnect.next_at = None;
                        tab.reconnect.in_progress = false;
                        tab.reconnect.cancelled = false;
                        tab.reconnect.stopped = false;
                        tab.reconnect.intentional = false;
                        reconnected = generation > 0;
                        if tab.ssh_client.is_some() && configured_forwards.is_empty() {
                            self.forwarding_manager.register_tab(tab_id, &tab.title);
                        }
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
                    let wants_sftp = self.pending_sftp_tab == Some(tab_id)
                        || (self.show_sftp_panel
                            && self.sftp_panel.session.is_none()
                            && !self.sftp_panel.busy);
                    if wants_sftp
                        && self
                            .tabs
                            .get(&tab_id)
                            .is_some_and(|t| t.ssh_client.is_some())
                    {
                        if self.pending_sftp_tab == Some(tab_id) {
                            self.pending_sftp_tab = None;
                        }
                        self.open_sftp_for_tab(tab_id);
                    }
                    if reconnected {
                        write_tab_status(
                            &self.tabs,
                            tab_id,
                            "
[32mReconnected.[0m
",
                        );
                    }
                }
                ConnEvent::ForwardStarted {
                    forward_id,
                    tab_id,
                    running,
                } => {
                    let info = running.bound_summary();
                    self.forwarding_manager
                        .set_active_counter(forward_id, running.active_counter());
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
                ConnEvent::Failed {
                    tab_id,
                    message,
                    kind,
                    generation,
                } => {
                    if generation > 0 {
                        self.on_reconnect_failed(tab_id, generation, kind, &message);
                        continue;
                    }
                    if let Some(tab) = self.tabs.get_mut(&tab_id) {
                        tab.status = format!("Failed: {message}");
                        tab.writer.discard();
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
                ConnEvent::SftpTransferStarted(control) => {
                    self.sftp_panel.transfer = Some(control);
                    self.sftp_panel.overwrite_apply_all = false;
                }
                ConnEvent::SftpStatus(msg) => {
                    self.sftp_panel.transfer = None;
                    self.sftp_panel.set_action_status(msg);
                    self.refresh_sftp_listing();
                }
                ConnEvent::SftpError(err) => {
                    self.sftp_panel.transfer = None;
                    self.sftp_panel.set_error(err);
                }
            }
        }
    }

    /// Sends anti-idle strings on idle Telnet / Raw TCP sessions.
    fn poll_anti_idle(&mut self, ctx: &egui::Context) {
        let now = std::time::Instant::now();
        let mut next_check: Option<std::time::Duration> = None;
        for tab in self.tabs.values_mut() {
            let Some(spec) = tab.connect_spec.as_ref() else {
                continue;
            };
            let cfg = &spec.cfg;
            let (enabled, interval, empty) = (
                cfg.anti_idle,
                cfg.anti_idle_interval_secs,
                cfg.anti_idle_string.is_empty(),
            );
            let idle = now.saturating_duration_since(tab.last_user_input);
            match anti_idle_action(
                tab.protocol,
                enabled,
                interval,
                empty,
                tab.transport.is_connected(),
                idle,
            ) {
                AntiIdleAction::Send => {
                    // Telnet transports double IAC (0xFF) bytes per RFC 854.
                    let bytes = vaultcrt_core::buttons::parse_send_escapes(&cfg.anti_idle_string);
                    if tab.writer.pending_bytes() == 0 {
                        tab.writer.send(&bytes);
                    }
                    tab.last_user_input = now;
                    let wait = std::time::Duration::from_secs(interval);
                    next_check = Some(next_check.map_or(wait, |n| n.min(wait)));
                }
                AntiIdleAction::Wait(Some(wait)) => {
                    next_check = Some(next_check.map_or(wait, |n| n.min(wait)));
                }
                AntiIdleAction::Wait(None) => {}
            }
        }
        if let Some(wait) = next_check {
            ctx.request_repaint_after(wait.max(std::time::Duration::from_millis(250)));
        }
    }

    /// Detects new terminal bells. A bell on the active tab starts a brief flash; a bell on a
    /// background tab marks its title until the tab is focused.
    fn poll_bells(&mut self, ctx: &egui::Context) {
        let enabled = self.tree.preferences.bell_alerts;
        let active = self.active_tab;
        let now = std::time::Instant::now();
        for (id, tab) in self.tabs.iter_mut() {
            let bell = tab.shared.notes.lock().bell_at;
            let is_active = active == Some(*id);
            if is_active {
                tab.bell_marker = false;
            }
            match bell_alert(bell, tab.bell_seen, is_active, enabled) {
                BellAlert::None => {}
                BellAlert::Flash => {
                    tab.bell_flash_until = Some(now + BELL_FLASH);
                    ctx.request_repaint();
                }
                BellAlert::Mark => {
                    tab.bell_marker = true;
                    ctx.request_repaint();
                }
            }
            tab.bell_seen = bell;
            if !enabled {
                tab.bell_marker = false;
                tab.bell_flash_until = None;
            }
        }
    }

    /// Collects remote OSC 52 clipboard-store requests from every tab and applies the
    /// global osc52_clipboard_policy: Disabled ignores them, Allow writes them to the
    /// system clipboard, Prompt queues a confirmation modal.
    fn poll_osc52_clipboard(&mut self, ctx: &egui::Context) {
        let policy = self.tree.preferences.osc52_clipboard_policy;
        for tab in self.tabs.values() {
            let pending = tab.shared.notes.lock().clipboard.take();
            let Some(text) = pending else {
                continue;
            };
            match osc52_decision(policy) {
                Osc52Decision::Ignore => {}
                Osc52Decision::Write => crate::clipboard::write_remote_clipboard(ctx, text),
                Osc52Decision::Ask => {
                    // Bound the queue so a flood of requests cannot grow without limit.
                    if self.osc52_queue.len() < 16 {
                        self.osc52_queue.push_back(PendingOsc52 {
                            session: tab.title.clone(),
                            text,
                        });
                    }
                }
            }
        }
        if policy != Osc52ClipboardPolicy::Prompt {
            self.osc52_queue.clear();
        }
    }

    fn show_osc52_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.osc52_queue.front() else {
            return;
        };
        let mut allow = false;
        let mut deny = false;
        egui::Modal::new(egui::Id::NULL.with("osc52_clipboard_modal")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading("Remote clipboard write request");
            ui.label(format!(
                "Session \"{}\" wants to copy {} bytes to the system clipboard.",
                pending.session,
                pending.text.len()
            ));
            ui.add_space(6.0);
            ui.label(egui::RichText::new(osc52_preview(&pending.text)).monospace());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Allow").clicked() {
                    allow = true;
                }
                if ui.button("Deny").clicked() {
                    deny = true;
                }
            });
        });
        if allow {
            if let Some(p) = self.osc52_queue.pop_front() {
                crate::clipboard::write_remote_clipboard(ctx, p.text);
                self.status_notice = Some("Remote clipboard write allowed".into());
            }
        } else if deny {
            self.osc52_queue.pop_front();
            self.status_notice = Some("Remote clipboard write denied".into());
        }
    }

    fn show_modals(&mut self, ctx: &egui::Context) {
        self.show_osc52_modal(ctx);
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
        if let Some(pending) = self.hop_auth_queue.front_mut()
            && let Some(answer) = show_hop_auth_modal(ctx, pending)
            && let Some(p) = self.hop_auth_queue.pop_front()
        {
            let _ = p.reply.send(answer);
        }
        crate::host_key_manager::show_host_key_manager(ctx, &mut self.host_key_manager);
        if self.host_key_queue.is_empty()
            && self.hop_auth_queue.is_empty()
            && let Some(pending) = self.kbd_queue.front_mut()
            && let Some(answer) = crate::host_key_dialog::show_kbd_interactive_modal(ctx, pending)
            && let Some(p) = self.kbd_queue.pop_front()
        {
            let _ = p.reply.send(answer);
        }
        if self.host_key_queue.is_empty()
            && self.hop_auth_queue.is_empty()
            && self.kbd_queue.is_empty()
            && let Some(req) = self.quick_connect.show(ctx, &self.tree, self.allow_mock)
        {
            self.handle_quick_connect(req);
        }
        if let Some(dialog) = self.dialog.as_mut() {
            let fonts = self.font_manager.discovered_fonts();
            match show_dialog(ctx, dialog, &mut self.tree, fonts) {
                DialogOutcome::None => {}
                DialogOutcome::Closed => self.dialog = None,
                DialogOutcome::Changed(msg) => {
                    self.dialog = None;
                    self.persist(msg);
                }
            }
        }
        if self.show_font_dialog {
            self.show_terminal_font_modal(ctx);
        }
        if self.highlight_editor.open {
            use crate::highlight_editor::HighlightEditorOutcome;
            match crate::highlight_editor::show_highlight_editor(
                ctx,
                &mut self.highlight_editor,
                &mut self.tree,
            ) {
                HighlightEditorOutcome::Save => self.persist("Saved keyword highlighting".into()),
                HighlightEditorOutcome::Reverted | HighlightEditorOutcome::None => {}
            }
        }
        self.refresh_highlight_cache();
        self.refresh_tab_highlight_sets();
        self.refresh_tab_color_schemes();
        if self.options_dialog.open {
            use crate::options_dialog::OptionsOutcome;
            let fonts = self.font_manager.discovered_fonts().to_vec();
            self.options_dialog.vault_unlocked = self.local_vault_unlocked();
            match crate::options_dialog::show_options_dialog(
                ctx,
                &mut self.options_dialog,
                &mut self.tree,
                &fonts,
            ) {
                OptionsOutcome::Save => {
                    for tab in self.tabs.values_mut() {
                        tab.scheme_override = None;
                    }
                    self.apply_credential_backend_preference();
                    self.persist("Saved global options".into());
                }
                OptionsOutcome::Reverted | OptionsOutcome::None => {}
            }
        }
        if self.options_dialog.change_vault_passphrase_requested {
            self.options_dialog.change_vault_passphrase_requested = false;
            self.vault_change.clear_secrets();
            self.vault_change.error = None;
            self.vault_change.done = None;
            self.vault_change.open = true;
        }
        if self.options_dialog.lock_vault_requested {
            self.options_dialog.lock_vault_requested = false;
            self.lock_local_vault("Locked the local encrypted vault");
            self.options_dialog.vault_unlocked = false;
        }
        if self.import_dialog.open
            && let crate::import_dialog::ImportOutcome::Imported(msg) =
                crate::import_dialog::show_import_dialog(
                    ctx,
                    &mut self.import_dialog,
                    &mut self.tree,
                )
        {
            self.persist(msg);
        }

        if self.export_dialog.open {
            crate::export_dialog::show_export_dialog(ctx, &mut self.export_dialog, &self.tree);
        }
        if self.show_global_settings {
            self.show_global_settings_dialog(ctx);
        }
        self.show_vault_unlock_modal(ctx);
        self.show_vault_change_modal(ctx);
        self.show_app_close_confirm(ctx);
        self.show_paste_confirm_modal(ctx);
    }

    /// Applies the configured clipboard limit to the clipboard and every tab's writer.
    fn sync_clipboard_limit(&self) {
        let limit =
            vaultcrt_core::config::clipboard_limit_bytes(self.tree.preferences.clipboard_max_mib);
        crate::clipboard::set_limit(limit);
        for tab in self.tabs.values() {
            // Room for one full-size bracketed paste plus ordinary typing behind it.
            tab.writer.set_limit(limit + 64 * 1024);
        }
    }

    /// Starts clipboard reads for pastes requested by terminal panes this frame.
    fn start_pending_pastes(&mut self) {
        for (id, tab) in self.tabs.iter_mut() {
            if let Some(source) = tab.paste_request.take() {
                crate::clipboard::PasteInbox::request(&self.ctx, *id, source);
            }
        }
    }

    fn request_active_paste(&mut self, source: crate::clipboard::PasteSource) {
        if let Some(tab) = self.active_tab.and_then(|id| self.tabs.get_mut(&id))
            && tab_alive(tab)
        {
            tab.paste_request = Some(source);
        }
    }

    fn copy_active_selection(&mut self) {
        if let Some(tab) = self.active_tab.and_then(|id| self.tabs.get(&id))
            && terminal_widget::copy_selection(&self.ctx, &tab.shared)
                == terminal_widget::CopyOutcome::TooLarge
        {
            self.status_notice = Some(copy_too_large_notice());
        }
    }

    /// Routes finished clipboard reads through the paste gate. Terminal typing is never
    /// broadcast, and neither is terminal paste.
    fn deliver_ready_pastes(&mut self) {
        use crate::clipboard::ReadResult;
        for (id, _source, result) in crate::clipboard::PasteInbox::take_ready() {
            let text = match result {
                ReadResult::Text(text) => text,
                ReadResult::Empty => continue,
                ReadResult::TooLarge(_) => {
                    self.status_notice = Some(paste_too_large_notice());
                    continue;
                }
            };
            // While one paste waits for confirmation, further pastes are ignored.
            if self.pending_paste.is_some() {
                continue;
            }
            if !self.tabs.get(&id).is_some_and(tab_alive) {
                continue;
            }
            let controls = self.tree.preferences.paste_control_chars;
            match paste_decision(
                &text,
                self.tree.preferences.confirm_multiline_paste,
                controls,
                crate::clipboard::limit(),
            ) {
                PasteDecision::TooLarge => self.status_notice = Some(paste_too_large_notice()),
                PasteDecision::Confirm => {
                    let warn = controls == vaultcrt_core::config::PasteControlChars::Warn;
                    self.pending_paste = Some(PendingPaste::new(id, text, warn));
                }
                PasteDecision::Send => self.send_paste(id, &text),
            }
        }
    }

    /// Encodes pasted text for the tab's current bracketed-paste mode and queues it.
    fn send_paste(&mut self, id: Uuid, text: &str) {
        let strip = self.tree.preferences.paste_control_chars
            == vaultcrt_core::config::PasteControlChars::Strip;
        let Some(tab) = self.tabs.get_mut(&id) else {
            return;
        };
        if !tab_alive(tab) {
            return;
        }
        let bytes =
            zeroize::Zeroizing::new(terminal_widget::encode_paste_for(&tab.shared, text, strip));
        if !tab.writer.send_owned(bytes) {
            self.status_notice = Some(paste_too_large_notice());
            return;
        }
        tab.last_user_input = std::time::Instant::now();
        let mut term = tab.shared.term.lock();
        term.scroll_display(alacritty_terminal::grid::Scroll::Bottom);
        term.selection = None;
    }

    /// Confirmation before a multi-line paste, or one containing control characters, is sent.
    fn show_paste_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending_paste.as_ref() else {
            return;
        };
        if !self.tabs.contains_key(&pending.tab) {
            self.pending_paste = None;
            return;
        }
        let mut send = false;
        let mut cancel = false;
        let resp = egui::Modal::new(egui::Id::NULL.with("multiline_paste_modal")).show(ctx, |ui| {
            ui.set_width(460.0);
            if let Some((count, names)) = &pending.controls {
                ui.heading("Paste control characters?");
                ui.label(format!(
                    "The pasted text contains {count} control character(s): {names}. They will be sent unchanged."
                ));
                if pending.multiline {
                    ui.label(format!(
                        "It also has {} lines ({} bytes) and may run commands immediately.",
                        pending.lines,
                        pending.text.len()
                    ));
                }
            } else {
                ui.heading("Paste multiple lines?");
                ui.label(format!(
                    "The pasted text has {} lines ({} bytes). Pasting it may run commands immediately.",
                    pending.lines,
                    pending.text.len()
                ));
            }
            ui.add_space(6.0);
            crate::layout::modal_scroll_area(ui, "multiline_paste_preview", 220.0).show(
                ui,
                |ui| {
                    ui.label(egui::RichText::new(pending.preview.as_str()).monospace());
                },
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let send_label = if pending.controls.is_some() {
                    "Send"
                } else {
                    "Paste"
                };
                if ui.button(send_label).clicked() {
                    send = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if resp.should_close() {
            cancel = true;
        }
        if send {
            if let Some(pending) = self.pending_paste.take() {
                self.send_paste(pending.tab, &pending.text);
            }
        } else if cancel {
            self.pending_paste = None;
        }
    }

    /// Change Vault Passphrase dialog (same checks as `vaultcrt vault passwd`).
    fn show_vault_change_modal(&mut self, ctx: &egui::Context) {
        if let Some(rx) = self.vault_change.rx.as_ref() {
            match rx.try_recv() {
                Ok(result) => {
                    self.vault_change.rx = None;
                    self.vault_change.busy = false;
                    self.vault_change.clear_secrets();
                    match result {
                        Ok(()) => {
                            self.vault_change.done = Some(
                                "Vault passphrase changed. The vault was re-encrypted with a fresh salt and nonce."
                                    .into(),
                            );
                            self.vault_change.error = None;
                        }
                        Err(e) => self.vault_change.error = Some(e),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.vault_change.rx = None;
                    self.vault_change.busy = false;
                    self.vault_change.error =
                        Some("Changing the vault passphrase failed unexpectedly.".into());
                }
            }
        }
        if !self.vault_change.open {
            return;
        }
        let mut submit = false;
        let mut close = false;
        egui::Modal::new(egui::Id::NULL.with("vault_change_modal")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading("Change Vault Passphrase");
            ui.label(
                "Verifies the current master passphrase, then re-encrypts vault.enc with the new one.",
            );
            ui.add_space(6.0);
            let enabled = !self.vault_change.busy && self.vault_change.done.is_none();
            egui::Grid::new("vault_change_grid")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Current passphrase:");
                    ui.add_enabled(
                        enabled,
                        egui::TextEdit::singleline(&mut self.vault_change.current).password(true),
                    );
                    ui.end_row();
                    ui.label("New passphrase:");
                    ui.add_enabled(
                        enabled,
                        egui::TextEdit::singleline(&mut self.vault_change.new_passphrase)
                            .password(true),
                    );
                    ui.end_row();
                    ui.label("Confirm new passphrase:");
                    let r = ui.add_enabled(
                        enabled,
                        egui::TextEdit::singleline(&mut self.vault_change.confirm).password(true),
                    );
                    if enabled
                        && r.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        submit = true;
                    }
                    ui.end_row();
                });
            if let Some(err) = &self.vault_change.error {
                ui.colored_label(egui::Color32::from_rgb(220, 90, 90), err);
            }
            if let Some(done) = &self.vault_change.done {
                ui.colored_label(egui::Color32::from_rgb(110, 200, 130), done);
            }
            if self.vault_change.busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Changing passphrase…");
                });
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(enabled, egui::Button::new("Change Passphrase"))
                    .clicked()
                {
                    submit = true;
                }
                if ui
                    .button(if self.vault_change.done.is_some() {
                        "Close"
                    } else {
                        "Cancel"
                    })
                    .clicked()
                {
                    close = true;
                }
            });
        });
        if submit && !self.vault_change.busy {
            let current = Zeroizing::new(self.vault_change.current.clone());
            let new = Zeroizing::new(self.vault_change.new_passphrase.clone());
            let confirm = Zeroizing::new(self.vault_change.confirm.clone());
            let path = default_vault_path(&self.config_dir);
            let unlocked = self.local_vault.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            self.vault_change.rx = Some(rx);
            self.vault_change.busy = true;
            self.vault_change.error = None;
            let ctx2 = ctx.clone();
            // Argon2id derivation runs off the UI thread.
            std::thread::spawn(move || {
                let result = crate::vault_change::change_vault_passphrase(
                    &path,
                    unlocked.as_ref(),
                    &current,
                    &new,
                    &confirm,
                );
                let _ = tx.send(result);
                ctx2.request_repaint();
            });
        }
        if close {
            self.vault_change.clear_secrets();
            self.vault_change.open = false;
            self.vault_change.error = None;
            self.vault_change.done = None;
        }
    }

    fn show_vault_unlock_modal(&mut self, ctx: &egui::Context) {
        if !self.vault_unlock.open {
            return;
        }
        let vault_path = default_vault_path(&self.config_dir);
        let is_new = self.vault_unlock.is_new_vault;
        let mut submit = false;
        let mut cancel = false;

        let resp = egui::Modal::new(egui::Id::NULL.with("vault_unlock_modal")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(if is_new {
                "Create Local Encrypted Vault"
            } else {
                "Unlock Local Encrypted Vault"
            });
            ui.label(
                RichText::new(format!("Vault file: {}", vault_path.display()))
                    .small()
                    .weak(),
            );
            ui.label(if is_new {
                "Choose a master passphrase to encrypt hidden Logon Action secrets in vault.enc                  (Argon2id + XChaCha20-Poly1305)."
            } else {
                "Enter your master passphrase to unlock saved secrets in vault.enc."
            });
            ui.add_space(6.0);

            egui::Grid::new("vault_unlock_grid")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Master passphrase:");
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.vault_unlock.passphrase)
                            .password(true)
                            .desired_width(240.0),
                    );
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !is_new {
                        submit = true;
                    }
                    ui.end_row();

                    if is_new {
                        ui.label("Confirm passphrase:");
                        let r2 = ui.add(
                            egui::TextEdit::singleline(&mut self.vault_unlock.confirm_passphrase)
                                .password(true)
                                .desired_width(240.0),
                        );
                        if r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        ui.end_row();
                    }
                });

            if let Some(ref err) = self.vault_unlock.error {
                ui.add_space(4.0);
                ui.colored_label(Color32::from_rgb(220, 80, 80), err);
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .button(if is_new { "Create & Unlock" } else { "Unlock" })
                    .clicked()
                {
                    submit = true;
                }
                if ui.button("Cancel (Session-Only Memory)").clicked() {
                    cancel = true;
                }
            });
        });

        if resp.should_close() {
            cancel = true;
        }

        if submit {
            let pass = Zeroizing::new(self.vault_unlock.passphrase.clone());
            if pass.is_empty() {
                self.vault_unlock.error = Some("Passphrase must not be empty.".into());
                return;
            }
            if is_new && pass.as_str() != self.vault_unlock.confirm_passphrase.as_str() {
                self.vault_unlock.error = Some("Passphrases do not match.".into());
                return;
            }
            match EncryptedFileCredentialStore::open(&vault_path, pass.as_str()) {
                Ok(store) => {
                    if let Err(e) = store.ensure_created() {
                        self.vault_unlock.error = Some(format!("Could not create vault: {e}"));
                        return;
                    }
                    let store = Arc::new(store);
                    self.credentials = store.clone();
                    self.local_vault = Some(store);
                    self.vault_last_activity = std::time::Instant::now();
                    self.vault_locked = false;
                    let pending = self.vault_unlock.pending.take();
                    self.vault_unlock.clear_secrets();
                    self.vault_unlock.open = false;
                    self.status_notice = Some(format!(
                        "Unlocked local encrypted vault ({})",
                        vault_path.display()
                    ));
                    if let Some(action) = pending {
                        match action {
                            PendingVaultAction::Persist(msg) => self.persist_now(msg, false),
                            PendingVaultAction::StartLogon { tab_id, actions } => {
                                self.start_logon_actions_now(tab_id, &actions);
                            }
                            PendingVaultAction::StartForward(forward_id) => {
                                self.start_managed_forward(forward_id);
                            }
                        }
                    }
                }
                Err(e) => {
                    self.vault_unlock.error = Some(format!("Unlock failed: {e}"));
                }
            }
        } else if cancel {
            let pending = self.vault_unlock.pending.take();
            self.vault_unlock.clear_secrets();
            self.vault_unlock.open = false;
            if let Some(action) = pending {
                match action {
                    PendingVaultAction::Persist(msg) => self.persist_now(msg, true),
                    PendingVaultAction::StartLogon { tab_id, actions } => {
                        self.status_notice = Some(
                            "Local vault locked — hidden Logon Action secrets could not be loaded."
                                .into(),
                        );
                        self.start_logon_actions_now(tab_id, &actions);
                    }
                    PendingVaultAction::StartForward(forward_id) => {
                        // Fail closed: the listener stays stopped rather than starting
                        // without its configured SOCKS5 authentication.
                        self.forwarding_manager.set_state(
                            forward_id,
                            ForwardState::Error(
                                "Local vault locked — SOCKS5 password could not be loaded; forward not started"
                                    .into(),
                            ),
                        );
                    }
                }
            } else {
                self.status_notice = Some(
                    "Local vault remains locked; secrets are kept in memory for this session only."
                        .into(),
                );
            }
        }
    }

    /// `Options -> Global Settings...`: application-wide UI preferences, saved immediately.
    fn show_global_settings_dialog(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut close_clicked = false;
        let mut changed = None;
        let mut confirm_changed = None;
        let mut clipboard_changed = false;
        egui::Window::new("Global Settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .show(ctx, |ui| {
                ui.heading("Tabs");
                let mut middle_close = self.tree.preferences.middle_click_close_tab;
                if ui
                    .checkbox(
                        &mut middle_close,
                        "Close tab on middle-click (scroll wheel)",
                    )
                    .on_hover_text(
                        "When off (default), middle-clicking a tab title never closes the tab. \
                         The tab's x button, the tab context menu, and Close Tab still work.",
                    )
                    .changed()
                {
                    changed = Some(middle_close);
                }
                ui.label(
                    RichText::new(
                        "Off by default so an accidental scroll-wheel click cannot close a session.",
                    )
                    .small()
                    .weak(),
                );
                ui.separator();
                clipboard_changed = crate::options_dialog::mouse_clipboard_ui(
                    ui,
                    &mut self.tree.preferences,
                );
                ui.separator();
                ui.heading("Closing");
                let mut confirm_close = self.tree.preferences.confirm_app_close;
                if ui
                    .checkbox(&mut confirm_close, "Confirm before closing VaultCRT")
                    .on_hover_text(
                        "When on (default), closing the window, File -> Quit, or Ctrl+Q asks                          for confirmation first and shows how many sessions are connected.",
                    )
                    .changed()
                {
                    confirm_changed = Some(confirm_close);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Close").clicked() {
                        close_clicked = true;
                    }
                });
            });
        if let Some(value) = changed {
            self.tree.preferences.middle_click_close_tab = value;
            self.persist(format!(
                "Middle-click tab close {}",
                if value { "enabled" } else { "disabled" }
            ));
        }
        if let Some(value) = confirm_changed {
            self.tree.preferences.confirm_app_close = value;
            self.persist(format!(
                "Close confirmation {}",
                if value { "enabled" } else { "disabled" }
            ));
        }
        if clipboard_changed {
            self.persist("Mouse & clipboard settings updated".to_string());
        }
        if !open || close_clicked {
            self.show_global_settings = false;
        }
    }

    fn open_font_dialog(&mut self) {
        if let Some(tab) = self.active_tab.and_then(|id| self.tabs.get(&id)) {
            self.font_dialog_family = tab.font_family.clone().unwrap_or_default();
            self.font_dialog_size = tab.font_size;
            self.font_dialog_fg = tab.foreground_color.clone().unwrap_or_default();
            self.font_dialog_bg = tab.background_color.clone().unwrap_or_default();
        } else {
            self.font_dialog_family = self.font_family.clone().unwrap_or_default();
            self.font_dialog_size = self.font_size;
            self.font_dialog_fg = self
                .tree
                .default_session
                .foreground_color
                .clone()
                .unwrap_or_default();
            self.font_dialog_bg = self
                .tree
                .default_session
                .background_color
                .clone()
                .unwrap_or_default();
        }
        self.show_font_dialog = true;
    }

    fn adjust_active_font_size(&mut self, delta: f32) {
        if let Some(id) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(&id)
        {
            tab.font_size = clamp_font_size(tab.font_size + delta);
        } else {
            self.font_size = clamp_font_size(self.font_size + delta);
        }
    }

    fn reset_active_font_size(&mut self) {
        let default_sz = clamp_font_size(self.tree.default_session.font_size);
        if let Some(id) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(&id)
        {
            tab.font_size = default_sz;
        } else {
            self.font_size = default_sz;
        }
    }

    fn show_terminal_font_modal(&mut self, ctx: &egui::Context) {
        let mut close = false;
        let mut apply_active = false;
        let mut apply_default = false;
        let discovered: Vec<String> = self
            .font_manager
            .discovered_fonts()
            .iter()
            .map(|f| f.family.clone())
            .collect();

        let preview_family = {
            let spec = self.font_dialog_family.trim();
            let opt = (!spec.is_empty()).then_some(spec);
            self.font_manager.resolve_family(ctx, opt)
        };
        let load_err = self
            .font_manager
            .last_error_for(&self.font_dialog_family)
            .map(ToOwned::to_owned);

        let resp = egui::Modal::new(egui::Id::NULL.with("terminal_font_modal")).show(ctx, |ui| {
            ui.set_width(430.0);
            ui.heading("Terminal Font & Colors");
            ui.separator();

            egui::Grid::new("terminal_font_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Font family:");
                    let selected_label = if self.font_dialog_family.trim().is_empty() {
                        BUILTIN_FONT_LABEL.to_string()
                    } else {
                        self.font_dialog_family.clone()
                    };
                    egui::ComboBox::from_id_salt("global_font_family_combo")
                        .selected_text(selected_label)
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(
                                    self.font_dialog_family.trim().is_empty(),
                                    BUILTIN_FONT_LABEL,
                                )
                                .clicked()
                            {
                                self.font_dialog_family.clear();
                            }
                            for fam in &discovered {
                                if ui
                                    .selectable_label(
                                        self.font_dialog_family.eq_ignore_ascii_case(fam),
                                        fam,
                                    )
                                    .clicked()
                                {
                                    self.font_dialog_family = fam.clone();
                                    self.font_manager.clear_error(fam);
                                }
                            }
                        });
                    ui.end_row();

                    ui.label("Custom .ttf/.otf:");
                    let path_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.font_dialog_family)
                            .hint_text("optional family name or /path/to/font.ttf")
                            .desired_width(260.0),
                    );
                    if path_resp.changed() {
                        self.font_manager.clear_error(&self.font_dialog_family);
                    }
                    ui.end_row();

                    ui.label("Font size (pt):");
                    ui.horizontal(|ui| {
                        if ui.button("-").clicked() {
                            self.font_dialog_size = clamp_font_size(self.font_dialog_size - 1.0);
                        }
                        ui.add(
                            egui::DragValue::new(&mut self.font_dialog_size)
                                .range(MIN_FONT_SIZE..=MAX_FONT_SIZE)
                                .speed(0.25)
                                .suffix(" pt"),
                        );
                        if ui.button("+").clicked() {
                            self.font_dialog_size = clamp_font_size(self.font_dialog_size + 1.0);
                        }
                        if ui.small_button("Reset").clicked() {
                            self.font_dialog_family.clear();
                            self.font_dialog_size = vaultcrt_core::config::DEFAULT_FONT_SIZE;
                        }
                    });
                    ui.end_row();
                });

            if let Some(err) = load_err {
                ui.colored_label(Color32::from_rgb(220, 90, 90), err);
            }

            ui.separator();
            let scheme = vaultcrt_term::scheme::resolve_scheme(
                &self.tree.default_session.color_scheme,
                &self.tree.color_schemes,
            );
            let scheme_fg = [scheme.foreground.r(), scheme.foreground.g(), scheme.foreground.b()];
            let scheme_bg = [scheme.background.r(), scheme.background.g(), scheme.background.b()];
            egui::Grid::new("terminal_color_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Foreground color:");
                    crate::session_dialogs::html_color_edit(
                        ui,
                        &mut self.font_dialog_fg,
                        scheme_fg,
                        &format!("scheme default ({})", format_html_color(scheme_fg)),
                        "Reset",
                    );
                    ui.end_row();
                    ui.label("Background color:");
                    crate::session_dialogs::html_color_edit(
                        ui,
                        &mut self.font_dialog_bg,
                        scheme_bg,
                        &format!("scheme default ({})", format_html_color(scheme_bg)),
                        "Reset",
                    );
                    ui.end_row();
                });
            ui.label(
                RichText::new(
                    "HTML colors: #RRGGBB, #RGB, or a name such as navy. Programs that set \
                     colors (ls, grep, vim, ...) still override these defaults.",
                )
                .small()
                .weak(),
            );
            let fg_rgb = color_setting_rgb(Some(self.font_dialog_fg.as_str())).unwrap_or(scheme_fg);
            let bg_rgb = color_setting_rgb(Some(self.font_dialog_bg.as_str())).unwrap_or(scheme_bg);
            let colors_valid = crate::session_dialogs::parse_color_field(&self.font_dialog_fg, "fg")
                .is_ok()
                && crate::session_dialogs::parse_color_field(&self.font_dialog_bg, "bg").is_ok();

            ui.separator();
            ui.label(RichText::new("Preview:").small().weak());
            egui::Frame::NONE
                .fill(Color32::from_rgb(bg_rgb[0], bg_rgb[1], bg_rgb[2]))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    let font_id = egui::FontId::new(
                        clamp_font_size(self.font_dialog_size),
                        preview_family.clone(),
                    );
                    ui.label(
                        RichText::new("rgoley@prod-01:~$ ssh -J bastion 10.0.0.42\n0123456789 Il1 O0 {} [] () -> ==")
                            .font(font_id.clone())
                            .color(Color32::from_rgb(fg_rgb[0], fg_rgb[1], fg_rgb[2])),
                    );
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        for (name, c) in [
                            ("dir", scheme.ansi[4]),
                            ("link", scheme.ansi[6]),
                            ("exec", scheme.ansi[2]),
                            ("archive", scheme.ansi[1]),
                        ] {
                            ui.label(RichText::new(name).font(font_id.clone()).color(c));
                        }
                    });
                });

            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(colors_valid, egui::Button::new("Apply to Active Tab"))
                    .clicked()
                {
                    apply_active = true;
                }
                if ui
                    .add_enabled(colors_valid, egui::Button::new("Save as Default"))
                    .clicked()
                {
                    apply_default = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });

        if resp.should_close() {
            close = true;
        }

        if apply_active || apply_default {
            let trimmed = self.font_dialog_family.trim();
            let chosen_family = (!trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case(BUILTIN_FONT_LABEL))
            .then(|| trimmed.to_string());
            let chosen_size = clamp_font_size(self.font_dialog_size);
            let chosen_fg = crate::session_dialogs::parse_color_field(&self.font_dialog_fg, "fg")
                .ok()
                .flatten();
            let chosen_bg = crate::session_dialogs::parse_color_field(&self.font_dialog_bg, "bg")
                .ok()
                .flatten();

            if let Some(id) = self.active_tab
                && let Some(tab) = self.tabs.get_mut(&id)
            {
                tab.font_family = chosen_family.clone();
                tab.font_size = chosen_size;
                tab.foreground_color = chosen_fg.clone();
                tab.background_color = chosen_bg.clone();
            }
            if apply_default {
                self.font_family = chosen_family.clone();
                self.font_size = chosen_size;
                self.tree.default_session.font_family = chosen_family;
                self.tree.default_session.font_size = chosen_size;
                self.tree.default_session.foreground_color = chosen_fg.clone();
                self.tree.default_session.background_color = chosen_bg.clone();
                for tab in self.tabs.values_mut() {
                    tab.font_family = self.font_family.clone();
                    tab.font_size = self.font_size;
                    tab.foreground_color = chosen_fg.clone();
                    tab.background_color = chosen_bg.clone();
                }
                self.persist("Updated default terminal font & colors".into());
            } else {
                self.status_notice = Some(format!(
                    "Applied terminal font ({:.0} pt) & colors to active tab",
                    chosen_size
                ));
            }
            close = true;
        }
        if close {
            self.show_font_dialog = false;
        }
    }

    fn handle_session_manager_action(&mut self, act: SessionManagerAction) {
        match act {
            SessionManagerAction::OpenSession(id) | SessionManagerAction::Connect(id) => {
                let _ = self.open_configured_session(id);
            }
            SessionManagerAction::ConnectAllInFolder(folder_id) => {
                let session_ids = self.tree.sessions_in_folder(folder_id);
                let count = session_ids.len();
                for sid in session_ids {
                    let _ = self.open_configured_session(sid);
                }
                if count > 0 {
                    self.status_notice = Some(format!("Connecting {count} session(s) in folder"));
                }
            }
            SessionManagerAction::OpenSftp(id) => {
                self.show_sftp_panel = true;
                if let Some(tab_id) = self.open_configured_session(id) {
                    self.pending_sftp_tab = Some(tab_id);
                }
            }
            SessionManagerAction::QuickConnect => {
                self.quick_connect.open_dialog();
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
            SessionManagerAction::Duplicate(id) => {
                if let Some((new_id, copy_name)) = self.tree.duplicate_session(id) {
                    self.session_manager.selected = Some(new_id);
                    self.persist(format!("Duplicated session as {copy_name}"));
                }
            }
            SessionManagerAction::Rename(id) => match self.tree.find_node(id) {
                Some(SessionNode::Folder { name, .. }) => {
                    self.dialog = Some(SessionDialog::EditFolder {
                        id,
                        name: name.clone(),
                        error: None,
                    });
                }
                Some(SessionNode::Session { name, .. }) => {
                    self.dialog = Some(SessionDialog::RenameSession {
                        id,
                        name: name.clone(),
                        error: None,
                    });
                }
                None => {}
            },
            SessionManagerAction::MoveToFolder { id, target_folder } => {
                if self.tree.move_node(id, target_folder) {
                    self.persist("Moved session".into());
                }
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
            SessionManagerAction::ExportAll => self.export_dialog.open_for_all(),
            SessionManagerAction::ExportFolder(id) => self.export_dialog.open_for_folder(id),
            SessionManagerAction::ExportSession(id) => self.export_dialog.open_for_session(id),
            SessionManagerAction::NewFromSshCommand { parent } => {
                self.dialog = Some(SessionDialog::FromSshCommand {
                    parent,
                    draft: Default::default(),
                });
            }
            SessionManagerAction::ApplyPreset(id) => {
                self.dialog = Some(SessionDialog::ApplyPreset {
                    id,
                    choice: None,
                    error: None,
                });
            }
            SessionManagerAction::BulkCreate(folder) => {
                self.dialog = Some(SessionDialog::BulkCreate {
                    folder,
                    text: String::new(),
                    error: None,
                });
            }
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
                SftpAction::Transfer(roots) => {
                    let control = vaultcrt_net::sftp::transfer::TransferControl::new();
                    let _ = tx.send(ConnEvent::SftpTransferStarted(control.clone()));
                    let summary =
                        vaultcrt_net::sftp::transfer::run_transfers(&sftp, roots, &control).await;
                    let _ = tx.send(ConnEvent::SftpStatus(summary.message()));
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
        // Resolve RFC 1929 credentials before starting a -D listener; fail closed if the
        // configured password cannot be loaded (never start it unauthenticated).
        if entry.rule.socks_auth_configured() {
            let needs_store = entry
                .rule
                .socks_password
                .as_ref()
                .is_none_or(|p| p.is_empty())
                && entry.rule.socks_password_secret_ref.is_some();
            if needs_store && self.vault_locked {
                self.forwarding_manager.set_state(
                    forward_id,
                    ForwardState::Error(
                        "SOCKS5 password is in the locked local vault; unlock it and start this forward again"
                            .into(),
                    ),
                );
                self.open_vault_unlock_modal(Some(PendingVaultAction::StartForward(forward_id)));
                return;
            }
            match resolve_socks_auth(&entry.rule, self.credentials.as_ref()) {
                Ok(Some((_user, password))) => {
                    if let Some(e) = self
                        .forwarding_manager
                        .entries_mut()
                        .iter_mut()
                        .find(|e| e.id == forward_id)
                    {
                        e.rule.socks_password = Some(password);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    self.forwarding_manager.set_state(
                        forward_id,
                        ForwardState::Error(format!(
                            "refusing to start {}: SOCKS5 authentication is configured but its password could not be loaded ({e})",
                            entry.rule.describe()
                        )),
                    );
                    return;
                }
            }
        }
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
        // Re-read the entry so a SOCKS5 password resolved above is included.
        let rule = self
            .forwarding_manager
            .get(forward_id)
            .map(|e| e.rule.clone())
            .unwrap_or(entry.rule);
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
        match tab.log.start(
            &path,
            tab.log_config.append,
            tab.log_config.timestamp_lines,
            tab.log_config.strip_ansi_from_logs,
        ) {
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

    fn resolve_cast_path(&self, tab: &SessionTab) -> PathBuf {
        let template = tab
            .log_config
            .cast_file_template
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                self.config_dir
                    .join("logs")
                    .join("%Y%M%D-%h%m%s-%S.cast")
                    .to_string_lossy()
                    .to_string()
            });
        expand_log_template(&template, &tab.host, &tab.title)
    }

    fn maybe_autostart_cast(&mut self, tab_id: Uuid) {
        let auto = self
            .tabs
            .get(&tab_id)
            .is_some_and(|t| t.log_config.record_cast);
        if auto {
            self.start_tab_cast(tab_id);
        }
    }

    fn start_tab_cast(&mut self, tab_id: Uuid) {
        let Some(tab) = self.tabs.get(&tab_id) else {
            return;
        };
        let path = self.resolve_cast_path(tab);
        let (cols, rows) = tab.view.grid.map(|g| (g.cols, g.rows)).unwrap_or((80, 24));
        let cols = u16::try_from(cols).unwrap_or(u16::MAX);
        let rows = u16::try_from(rows).unwrap_or(u16::MAX);
        match tab.cast.start(&path, &tab.title, cols, rows) {
            Ok(p) => self.status_notice = Some(format!("Recording to {}", p.display())),
            Err(e) => self.status_notice = Some(format!("Could not start .cast recording: {e:#}")),
        }
    }

    fn stop_tab_cast(&mut self, tab_id: Uuid) {
        if let Some(tab) = self.tabs.get(&tab_id)
            && let Some(p) = tab.cast.stop()
        {
            self.status_notice = Some(format!("Stopped .cast recording {}", p.display()));
        }
    }

    fn toggle_active_cast(&mut self) {
        let Some(id) = self.active_tab else {
            return;
        };
        let active = self.tabs.get(&id).is_some_and(|t| t.cast.is_active());
        if active {
            self.stop_tab_cast(id);
        } else {
            self.start_tab_cast(id);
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
    fn send_to_targets(&mut self, bytes: &[u8], broadcast: bool) {
        let now = std::time::Instant::now();
        if broadcast {
            for tab in self.tabs.values_mut() {
                tab.last_user_input = now;
                tab.writer.send(bytes);
            }
        } else if let Some(active) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(&active)
        {
            tab.last_user_input = now;
            tab.writer.send(bytes);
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
                    if ui.button("New session from ssh command...").clicked() {
                        let parent = match self
                            .session_manager
                            .selected
                            .and_then(|id| self.tree.find_node(id))
                        {
                            Some(SessionNode::Folder { id, .. }) => Some(*id),
                            Some(SessionNode::Session { id, .. }) => {
                                self.tree.parent_of(*id).flatten()
                            }
                            None => None,
                        };
                        self.handle_session_manager_action(
                            SessionManagerAction::NewFromSshCommand { parent },
                        );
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
                    let cast_active = self
                        .active_tab
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(|t| t.cast.is_active());
                    let cast_label = if cast_active {
                        "Stop .cast Recording"
                    } else {
                        "Start .cast Recording"
                    };
                    if ui
                        .add_enabled(self.active_tab.is_some(), egui::Button::new(cast_label))
                        .clicked()
                    {
                        self.toggle_active_cast();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Import Profiles...").clicked() {
                        self.import_dialog.open_dialog();
                        ui.close();
                    }
                    if ui.button("Export Profiles...").clicked() {
                        self.export_dialog.open_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                ui.menu_button("Edit", |ui| {
                    use vaultcrt_core::keymap::KeyAction;
                    let label = |name: &str, action: KeyAction| {
                        let s = self.tree.keymap.shortcut(action);
                        if s.is_empty() {
                            name.to_string()
                        } else {
                            format!("{name}\t{s}")
                        }
                    };
                    let copy_label = label("Copy", KeyAction::Copy);
                    let paste_label = label("Paste", KeyAction::Paste);
                    let primary_label = if cfg!(windows) {
                        "Paste Selection".to_string()
                    } else {
                        label("Paste Selection (Primary)", KeyAction::PastePrimary)
                    };
                    if ui.button(copy_label).clicked() {
                        self.copy_active_selection();
                        ui.close();
                    }
                    let can_paste = self
                        .active_tab
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(tab_alive);
                    if ui
                        .add_enabled(can_paste, egui::Button::new(paste_label))
                        .clicked()
                    {
                        self.request_active_paste(crate::clipboard::PasteSource::Clipboard);
                        ui.close();
                    }
                    if ui
                        .add_enabled(can_paste, egui::Button::new(primary_label))
                        .clicked()
                    {
                        self.request_active_paste(crate::clipboard::PasteSource::Primary);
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
                    ui.checkbox(&mut self.show_command_manager, "Command Manager");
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
                        let schemes = all_schemes(&self.tree.color_schemes);
                        let active = self.active_tab;
                        let current = active
                            .and_then(|id| self.tabs.get(&id))
                            .map(|t| {
                                t.scheme_override
                                    .clone()
                                    .unwrap_or_else(|| t.color_scheme.clone())
                            })
                            .unwrap_or_else(|| self.tree.default_session.color_scheme.clone());
                        for scheme in &schemes {
                            let selected = scheme.name.eq_ignore_ascii_case(current.trim());
                            if ui.selectable_label(selected, scheme.name.as_ref()).clicked() {
                                let name = scheme.name.to_string();
                                match active.and_then(|id| self.tabs.get_mut(&id)) {
                                    Some(tab) => tab.scheme_override = Some(name),
                                    None => {
                                        self.tree.default_session.color_scheme = name;
                                        self.persist("Saved default color scheme".into());
                                    }
                                }
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button("Color Schemes...").clicked() {
                            self.options_dialog
                                .open_section(&self.tree, crate::options_dialog::OptionsSection::ColorSchemes);
                            ui.close();
                        }
                    });
                    ui.menu_button("Font Size", |ui| {
                        if ui.button("Larger	Ctrl++").clicked() {
                            self.adjust_active_font_size(1.0);
                            ui.close();
                        }
                        if ui.button("Smaller	Ctrl+-").clicked() {
                            self.adjust_active_font_size(-1.0);
                            ui.close();
                        }
                        if ui.button("Reset	Ctrl+0").clicked() {
                            self.reset_active_font_size();
                            ui.close();
                        }
                        ui.separator();
                        if ui.button("Terminal Font & Colors...").clicked() {
                            self.open_font_dialog();
                            ui.close();
                        }
                    });
                });

                ui.menu_button("Options", |ui| {
                    if ui.button("Terminal Font & Colors...").clicked() {
                        self.open_font_dialog();
                        ui.close();
                    }
                    if ui.button("Keyword Highlighting...").clicked() {
                        self.highlight_editor.open_editor(&self.tree);
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Global Settings...").clicked() {
                        self.show_global_settings = true;
                        ui.close();
                    }
                    ui.separator();
                    if self.local_vault_unlocked()
                        && ui.button("Lock Vault").clicked()
                    {
                        self.lock_local_vault("Locked the local encrypted vault");
                        ui.close();
                    }
                    if ui.button("Host Key Manager...").clicked() {
                        let own = known_hosts_path(&self.config_dir);
                        let user = vaultcrt_net::ssh::home_dir_pub().join(".ssh/known_hosts");
                        self.host_key_manager.open_manager(own, user);
                        ui.close();
                    }
                    if ui.button("Global Options...").clicked() {
                        self.options_dialog.open_section(
                            &self.tree,
                            crate::options_dialog::OptionsSection::General,
                        );
                        ui.close();
                    }
                    if ui.button("Color Schemes...").clicked() {
                        self.options_dialog.open_section(
                            &self.tree,
                            crate::options_dialog::OptionsSection::ColorSchemes,
                        );
                        ui.close();
                    }
                    if ui.button("Keyboard Shortcuts...").clicked() {
                        self.options_dialog.open_section(
                            &self.tree,
                            crate::options_dialog::OptionsSection::Keyboard,
                        );
                        ui.close();
                    }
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
                    let cast_active = self
                        .active_tab
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(|t| t.cast.is_active());
                    let cast_label = if cast_active {
                        "Stop .cast Recording"
                    } else {
                        "Start .cast Recording"
                    };
                    if ui
                        .add_enabled(self.active_tab.is_some(), egui::Button::new(cast_label))
                        .clicked()
                    {
                        self.toggle_active_cast();
                        ui.close();
                    }
                    ui.separator();
                    ui.checkbox(&mut self.command_window.broadcast, "Broadcast to All Tabs");
                    if ui.button("Disconnect Active").clicked() {
                        if let Some(id) = self.active_tab
                            && let Some(tab) = self.tabs.get_mut(&id)
                        {
                            tab.reconnect.intentional = true;
                            tab.reconnect.next_at = None;
                            tab.writer.discard();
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
                    if let Some(cast_path) = tab.cast.active_path() {
                        ui.separator();
                        ui.label(
                            RichText::new("REC")
                                .color(Color32::from_rgb(235, 80, 80))
                                .strong(),
                        )
                        .on_hover_text(format!(
                            "Recording asciinema .cast to {}\nUse File -> Stop .cast Recording to finish.",
                            cast_path.display()
                        ));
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

/// Whether a tab accepts input: connected, or still connecting.
/// Whether egui reports `chord` as a clipboard event: `Some(true)` for Copy,
/// `Some(false)` for Paste.
fn egui_clipboard_event(chord: &vaultcrt_core::keymap::Chord) -> Option<bool> {
    let plain_ctrl = chord.ctrl && !chord.shift && !chord.alt && !chord.cmd;
    match chord.key.as_str() {
        "C" if plain_ctrl => Some(true),
        "V" if plain_ctrl => Some(false),
        "Insert" if cfg!(windows) && chord.ctrl => Some(true),
        "Insert" if cfg!(windows) && chord.shift => Some(false),
        _ => None,
    }
}

fn tab_alive(tab: &SessionTab) -> bool {
    tab.transport.is_connected() || tab.status.starts_with("Connecting")
}

fn write_tab_status(tabs: &HashMap<Uuid, SessionTab>, id: Uuid, text: &str) {
    if let Some(tab) = tabs.get(&id) {
        // Feed directly into the terminal grid (not through the transport).
        // Use the feeder so parser state stays consistent.
        let _ = tab._feeder.lock().feed(text.as_bytes());
    }
}

/// Resolves the saved credentials of every session-referenced jump host in steps.
fn resolve_jump_session_auth(
    tree: &SessionTree,
    credentials: &dyn CredentialStore,
    steps: &[ResolvedJumpStep],
) -> std::collections::HashMap<Uuid, JumpSessionAuth> {
    use vaultcrt_core::traits::AuthMethod;
    let mut out = std::collections::HashMap::new();
    for step in steps {
        let ResolvedJumpStep::SessionHop { session_id, .. } = step else {
            continue;
        };
        let Some((_, hop_cfg)) = tree.resolve_session(*session_id) else {
            continue;
        };
        let stored = hop_cfg
            .credential_ref
            .as_deref()
            .filter(|r| !r.starts_with("openbao://"))
            .and_then(|r| {
                credentials
                    .get(r.strip_prefix("local://").unwrap_or(r))
                    .ok()
                    .flatten()
            })
            .filter(|p| !p.is_empty());
        let auth = match hop_cfg.auth_method {
            AuthMethod::PublicKey => hop_cfg
                .identity_file
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|p| SshAuth::KeyFile {
                    path: vaultcrt_net::ssh::expand_tilde_pub(p),
                    passphrase: None,
                    certificate: hop_cfg
                        .certificate_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .map(vaultcrt_net::ssh::expand_tilde_pub),
                }),
            AuthMethod::Agent => Some(SshAuth::Agent),
            AuthMethod::KeyboardInteractive => Some(SshAuth::KeyboardInteractive {
                password: stored.map(Zeroizing::new),
            }),
            AuthMethod::Auto if let Some(path) = auto_key_file(&hop_cfg) => {
                Some(SshAuth::KeyFile {
                    path,
                    passphrase: None,
                    certificate: hop_cfg
                        .certificate_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                        .map(vaultcrt_net::ssh::expand_tilde_pub),
                })
            }
            AuthMethod::Password | AuthMethod::Auto => {
                stored.map(|pw| SshAuth::Password(Zeroizing::new(pw)))
            }
            AuthMethod::KerberosGssapi | AuthMethod::Pkcs11 => None,
        };
        out.insert(
            *session_id,
            JumpSessionAuth {
                auth,
                allow_legacy_ssh_algorithms: hop_cfg.allow_legacy_ssh_algorithms,
                ssh_algorithms: hop_cfg.ssh_algorithms.clone(),
            },
        );
    }
    out
}

/// The key file an Auto session tries before falling back to a password.
fn auto_key_file(cfg: &SessionConfig) -> Option<PathBuf> {
    if cfg.auth_method != vaultcrt_core::traits::AuthMethod::Auto {
        return None;
    }
    cfg.identity_file
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(vaultcrt_net::ssh::expand_tilde_pub)
}

/// `CertificateFile` from `~/.ssh/config` for `host` (matched by alias or HostName).
fn ssh_config_certificate_for(
    hosts: &[vaultcrt_net::ssh_config::SshConfigHost],
    host: &str,
) -> Option<PathBuf> {
    hosts
        .iter()
        .find(|h| h.alias == host || h.hostname.as_deref() == Some(host))
        .and_then(|h| h.certificate_file.as_deref())
        .map(vaultcrt_net::ssh::expand_tilde_pub)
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
            // Secrets that are not known yet are asked for by the SSH task in connection
            // order (jump hops first, then the destination) through hop_auth_prompt.
            let mut destination_auth_prompt = false;
            let auth = match cfg.auth_method {
                AuthMethod::PublicKey => {
                    let path = cfg
                        .identity_file
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("no key file configured"))?;
                    let path = vaultcrt_net::ssh::expand_tilde_pub(&path);
                    let passphrase = spec.passphrase.clone();
                    if passphrase.is_none()
                        && let Ok(text) = vaultcrt_net::ssh::keys::read_key_file(&path)
                        && vaultcrt_net::ssh::keys::is_encrypted(&text)
                    {
                        destination_auth_prompt = true;
                    }
                    SshAuth::KeyFile {
                        path,
                        passphrase: passphrase.map(Zeroizing::new),
                        certificate: cfg
                            .certificate_file
                            .as_deref()
                            .map(str::trim)
                            .filter(|c| !c.is_empty())
                            .map(vaultcrt_net::ssh::expand_tilde_pub),
                    }
                }
                AuthMethod::Agent => SshAuth::Agent,
                AuthMethod::KeyboardInteractive => SshAuth::KeyboardInteractive {
                    password: spec.password.clone().map(Zeroizing::new),
                },
                AuthMethod::Password | AuthMethod::Auto => match spec.password.clone() {
                    Some(p) => SshAuth::Password(Zeroizing::new(p)),
                    None => {
                        destination_auth_prompt = true;
                        SshAuth::None
                    }
                },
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

            let hop_tx = tx.clone();
            let hop_ctx = ctx.clone();
            let hop_prompt: vaultcrt_net::ssh::session::HopAuthPrompt = Arc::new(
                move |challenge: vaultcrt_net::ssh::session::HopAuthChallenge| {
                    let hop_tx = hop_tx.clone();
                    let hop_ctx = hop_ctx.clone();
                    Box::pin(async move {
                        let (reply, rx) = oneshot::channel();
                        let _ = hop_tx.send(ConnEvent::HopAuth {
                            tab_id,
                            challenge,
                            reply,
                        });
                        hop_ctx.request_repaint();
                        rx.await.ok().flatten().map(Zeroizing::new)
                    })
                },
            );

            let kbd_tx = tx.clone();
            let kbd_ctx = ctx.clone();
            let kbd_prompt: vaultcrt_net::ssh::session::KbdInteractivePrompt = Arc::new(
                move |challenge: vaultcrt_net::ssh::session::KbdInteractiveChallenge| {
                    let kbd_tx = kbd_tx.clone();
                    let kbd_ctx = kbd_ctx.clone();
                    Box::pin(async move {
                        let (reply, rx) = oneshot::channel();
                        let _ = kbd_tx.send(ConnEvent::KbdInteractive {
                            tab_id,
                            challenge,
                            reply,
                        });
                        kbd_ctx.request_repaint();
                        rx.await
                            .ok()
                            .flatten()
                            .map(|v| v.into_iter().map(Zeroizing::new).collect())
                    })
                },
            );

            let home = vaultcrt_net::ssh::home_dir_pub();
            let user_known_hosts = home.join(".ssh/known_hosts");
            let ssh_cfg_hosts =
                vaultcrt_net::ssh_config::parse_file(&home.join(".ssh/config")).unwrap_or_default();
            let lookup_hosts: &[vaultcrt_net::ssh_config::SshConfigHost] =
                if spec.resolve_inline_jumps_via_ssh_config {
                    &ssh_cfg_hosts
                } else {
                    &[]
                };
            let jump_hops = if spec.resolved_jumps.is_empty() {
                vaultcrt_net::ssh_config::resolve_proxy_jumps(
                    &cfg.host,
                    cfg.proxy_jump.as_deref(),
                    lookup_hosts,
                )
            } else {
                let mut hops = Vec::new();
                for step in &spec.resolved_jumps {
                    match step {
                        ResolvedJumpStep::SessionHop {
                            session_id,
                            label,
                            host,
                            port,
                            username,
                            identity_file,
                        } => {
                            let own = spec.jump_session_auth.get(session_id);
                            hops.push(vaultcrt_net::ssh_config::JumpHop {
                                host: host.clone(),
                                port: *port,
                                username: username.clone(),
                                identity_file: identity_file
                                    .as_deref()
                                    .map(vaultcrt_net::ssh::expand_tilde_pub),
                                // The jump session's own saved credentials; never the
                                // destination's (unless reuse is explicitly enabled).
                                auth: own.and_then(|o| o.auth.clone()),
                                session_name: Some(label.clone()),
                                allow_legacy_ssh_algorithms: own
                                    .map(|o| o.allow_legacy_ssh_algorithms),
                                certificate_file: match own.and_then(|o| o.auth.as_ref()) {
                                    Some(SshAuth::KeyFile { certificate, .. }) => {
                                        certificate.clone()
                                    }
                                    _ => None,
                                },
                                ssh_config_certificate_file: None,
                                ssh_algorithms: own.map(|o| o.ssh_algorithms.clone()),
                            });
                        }
                        ResolvedJumpStep::RawSpec(raw) => {
                            hops.extend(vaultcrt_net::ssh_config::resolve_proxy_jumps(
                                &cfg.host,
                                Some(raw.as_str()),
                                lookup_hosts,
                            ));
                        }
                    }
                }
                hops
            };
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
                allow_legacy_ssh_algorithms: cfg.allow_legacy_ssh_algorithms,
                reuse_auth_on_jump_hosts: cfg.reuse_auth_on_jump_hosts,
                hop_auth_prompt: Some(hop_prompt),
                destination_auth_prompt,
                session_name: Some(spec.title.clone()),
                certificate_file: cfg
                    .certificate_file
                    .as_deref()
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                    .map(vaultcrt_net::ssh::expand_tilde_pub),
                ssh_config_certificate_file: ssh_config_certificate_for(&ssh_cfg_hosts, &cfg.host),
                kbd_interactive_prompt: Some(kbd_prompt),
                connect_timeout_secs: cfg.ssh_connect_timeout_secs,
                forward_agent: cfg.forward_agent,
                ssh_algorithms: cfg.ssh_algorithms.clone(),
                auto_key_file: auto_key_file(cfg),
            };
            let client = SshClient::connect(&params).await?;
            let shell = client
                .open_shell_with_env(cfg.emulation.term_env(), 80, 24, sink, &cfg.environment)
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
    fn queued_output_bytes(&self) -> usize {
        self.shell.queued_output_bytes()
    }
}

struct TermTabViewer<'a> {
    tabs: &'a mut HashMap<Uuid, SessionTab>,
    active_tab: &'a mut Option<Uuid>,
    registry: &'a TerminalRegistry,
    schemes: &'a [Scheme],
    font_manager: &'a mut FontManager,
    pending_close: Vec<Uuid>,
    reconnect_requested: Vec<Uuid>,
    pending_split: Option<(Uuid, SplitDir)>,
    pending_new_tab: bool,
    find_bar: &'a FindBarState,
    highlight_cache: &'a HashMap<String, Arc<vaultcrt_term::keywords::CompiledHighlights>>,
    middle_click_close_tab: bool,
    middle_clicked_tabs: Vec<Uuid>,
    /// Text from a paste event, routed through the app's paste gate.
    pasted_text: Option<(Uuid, String)>,
    copy_too_large: bool,
    middle_click_paste: vaultcrt_core::config::MiddleClickPaste,
    copy_selection_to_clipboard: bool,
    bell_alerts: bool,
}

impl TabViewer for TermTabViewer<'_> {
    type Tab = Uuid;

    fn id(&mut self, tab: &mut Self::Tab) -> egui::Id {
        egui::Id::NULL.with(("dock-tab", *tab))
    }

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        let Some(t) = self.tabs.get(tab) else {
            return "Terminal".into();
        };
        if self.bell_alerts && t.bell_marker && *self.active_tab != Some(*tab) {
            egui::WidgetText::from(
                egui::RichText::new(format!("{} ●", t.title))
                    .color(egui::Color32::from_rgb(240, 180, 60)),
            )
        } else {
            t.title.clone().into()
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab_id: &mut Self::Tab) {
        let Some(tab) = self.tabs.get_mut(tab_id) else {
            return;
        };
        let is_active = *self.active_tab == Some(*tab_id);
        let scheme_name = tab
            .scheme_override
            .as_deref()
            .unwrap_or(tab.color_scheme.as_str());
        let scheme = self
            .schemes
            .iter()
            .find(|s| s.name.trim().eq_ignore_ascii_case(scheme_name.trim()))
            .unwrap_or(&self.schemes[0]);
        let font_family = self
            .font_manager
            .resolve_family(ui.ctx(), tab.font_family.as_deref());
        let font_size = clamp_font_size(tab.font_size);
        let cell = terminal_widget::cell_size_for_family(ui.ctx(), font_size, &font_family);
        let style = TermStyle {
            font_size,
            font_family,
            cell,
            scheme,
            default_fg: color_setting_rgb(tab.foreground_color.as_deref())
                .map(|[r, g, b]| Color32::from_rgb(r, g, b)),
            default_bg: color_setting_rgb(tab.background_color.as_deref())
                .map(|[r, g, b]| Color32::from_rgb(r, g, b)),
            real_bold: false,
            real_italic: false,
            option_as_meta: false,
            copy_on_select: self.copy_selection_to_clipboard,
            middle_click_paste: self.middle_click_paste,
            cursor_blink: false,
        };

        let rect = ui.available_rect_before_wrap();
        let alive = tab_alive(tab);
        let find = self.find_bar.highlights_for(*tab_id);
        let keywords = tab
            .highlight_set
            .as_deref()
            .and_then(|name| self.highlight_cache.get(name))
            .map(|k| k.as_ref());
        // Keep OSC 10/11 color queries (used by vim, etc. to detect dark/light backgrounds)
        // consistent with the configured default colors.
        {
            let mut qp = tab.shared.palette.lock();
            let fg = style.default_fg.unwrap_or(scheme.foreground);
            let bg = style.default_bg.unwrap_or(scheme.background);
            if qp.fg != fg || qp.bg != bg {
                qp.fg = fg;
                qp.bg = bg;
            }
        }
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
            keywords,
        );

        if let Some(until) = tab.bell_flash_until {
            let now = std::time::Instant::now();
            if self.bell_alerts && now < until {
                let left = (until - now).as_secs_f32() / BELL_FLASH.as_secs_f32();
                let alpha = (90.0 * left.clamp(0.0, 1.0)) as u8;
                ui.painter().rect_filled(
                    rect,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(255, 255, 255, alpha),
                );
                ui.ctx().request_repaint_after(until - now);
            } else {
                tab.bell_flash_until = None;
            }
        }
        if resp.activated {
            *self.active_tab = Some(*tab_id);
            self.registry.set_active(*tab_id);
        }
        if !resp.input.is_empty() {
            tab.last_user_input = std::time::Instant::now();
            tab.writer.send_owned(zeroize::Zeroizing::new(resp.input));
        }
        if let Some(source) = resp.paste_request {
            tab.paste_request = Some(source);
        }
        if let Some(text) = resp.paste_text {
            self.pasted_text = Some((*tab_id, text));
        }
        self.copy_too_large |= resp.copy_too_large;
        if resp.reconnect {
            self.reconnect_requested.push(*tab_id);
        }
        if let Some((grid, _cw, _ch)) = resp.resized {
            let _ = tab.transport.resize(grid.cols as u16, grid.rows as u16);
            tab.cast.resize(grid.cols as u16, grid.rows as u16);
        }
        if let Some(dir) = resp.split {
            self.pending_split = Some((*tab_id, dir));
        }
        if let Some(act) = resp.action {
            match act {
                Action::FontBigger => tab.font_size = clamp_font_size(tab.font_size + 1.0),
                Action::FontSmaller => tab.font_size = clamp_font_size(tab.font_size - 1.0),
                Action::SaveQuickCommand(_) | Action::OpenFilesAt(_) => {}
            }
        }
    }

    fn on_tab_button(&mut self, tab: &mut Self::Tab, response: &egui::Response) {
        if response.middle_clicked() && !self.middle_clicked_tabs.contains(tab) {
            self.middle_clicked_tabs.push(*tab);
        }
    }

    fn on_close(&mut self, tab: &mut Self::Tab) -> egui_dock::tab_viewer::OnCloseResponse {
        let closed_by_middle_click = self.middle_clicked_tabs.contains(tab);
        if !dock_tab_close_allowed(self.middle_click_close_tab, closed_by_middle_click) {
            return egui_dock::tab_viewer::OnCloseResponse::Ignore;
        }
        self.pending_close.push(*tab);
        egui_dock::tab_viewer::OnCloseResponse::Close
    }

    fn on_add(&mut self, _path: egui_dock::NodePath) {
        self.pending_new_tab = true;
    }
}

impl VaultCRTApp {
    /// Intercepts a request to close the whole application (window close button / OS
    /// close, `File -> Quit`, or the `Ctrl+Q` quit shortcut) and opens the confirmation
    /// prompt unless confirmation is disabled or the user already confirmed.
    ///
    /// Runs from [`eframe::App::logic`], which eframe calls every frame, including when
    /// the window is minimized or hidden and `ui` is skipped.
    fn handle_app_close_request(&mut self, ctx: &egui::Context) {
        use crate::close_confirm::CloseRequestAction;
        if !ctx.input(|i| i.viewport().close_requested()) {
            return;
        }
        let connected = self
            .tabs
            .values()
            .filter(|t| t.transport.is_connected())
            .count();
        let confirm = self.tree.preferences.confirm_app_close;
        if self.close_confirm.on_close_requested(confirm, connected) == CloseRequestAction::Prompt {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            // Make sure the prompt can be drawn even if the window is hidden/minimized.
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            ctx.request_repaint();
        }
    }

    /// Draws the "Close VaultCRT?" modal while it is open and applies the user's choice.
    fn show_app_close_confirm(&mut self, ctx: &egui::Context) {
        use crate::close_confirm::ClosePromptChoice;
        if !self.close_confirm.is_prompt_open() {
            return;
        }
        match crate::close_confirm::show_close_confirm_modal(ctx, &mut self.close_confirm) {
            Some(ClosePromptChoice::Confirm) => {
                if self.close_confirm.confirm() {
                    self.tree.preferences.confirm_app_close = false;
                    self.persist("Close confirmation disabled".into());
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(ClosePromptChoice::Cancel) => self.close_confirm.cancel(),
            None => {}
        }
    }
}

impl VaultCRTApp {
    /// Snapshots the current window geometry and panel visibility.
    fn current_ui_state(&mut self, ctx: &egui::Context) -> vaultcrt_core::ui_state::UiState {
        let (maximized, inner, outer) = ctx.input(|i| {
            let vp = i.viewport();
            (vp.maximized.unwrap_or(false), vp.inner_rect, vp.outer_rect)
        });
        // Keep the last restored (non-maximized) size/position while maximized or minimized,
        // so un-maximizing after a restart returns to the previous size.
        if !maximized {
            if let Some(r) = inner
                && r.width() > 0.0
                && r.height() > 0.0
            {
                self.ui_window_geometry.0 = Some(r.width());
                self.ui_window_geometry.1 = Some(r.height());
            }
            if let Some(r) = outer {
                self.ui_window_geometry.2 = Some(r.min.x);
                self.ui_window_geometry.3 = Some(r.min.y);
            }
        }
        vaultcrt_core::ui_state::UiState {
            window_width: self.ui_window_geometry.0,
            window_height: self.ui_window_geometry.1,
            window_pos_x: self.ui_window_geometry.2,
            window_pos_y: self.ui_window_geometry.3,
            window_maximized: maximized,
            show_session_manager: self.show_session_manager,
            show_button_bar: self.show_button_bar,
            show_command_window: self.show_command_window,
            session_manager_width: self.session_manager_width,
        }
        .clamped()
    }

    /// Saves `ui_state.toml` when the UI state changed and has been stable for a short
    /// debounce interval (so dragging/resizing the window does not write every frame).
    fn poll_ui_state_save(&mut self, ctx: &egui::Context) {
        const DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(750);
        let current = self.current_ui_state(ctx);
        if current == self.ui_state_saved {
            self.ui_state_changed_at = None;
            self.ui_state_pending = current;
            return;
        }
        if current != self.ui_state_pending || self.ui_state_changed_at.is_none() {
            self.ui_state_pending = current;
            self.ui_state_changed_at = Some(std::time::Instant::now());
            ctx.request_repaint_after(DEBOUNCE);
            return;
        }
        let since = self.ui_state_changed_at.expect("changed_at set above");
        if since.elapsed() >= DEBOUNCE {
            self.save_ui_state(ctx);
        } else {
            ctx.request_repaint_after(DEBOUNCE.saturating_sub(since.elapsed()));
        }
    }

    /// Writes `ui_state.toml` immediately if it differs from the last saved state.
    fn save_ui_state(&mut self, ctx: &egui::Context) {
        let current = self.current_ui_state(ctx);
        if current == self.ui_state_saved {
            return;
        }
        match current.save(&self.config_dir) {
            Ok(()) => {
                self.ui_state_saved = current;
                self.ui_state_changed_at = None;
            }
            Err(e) => tracing::warn!("could not save ui_state.toml: {e}"),
        }
    }
}

impl eframe::App for VaultCRTApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_app_close_request(ctx);
        self.poll_ui_state_save(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let ctx = self.ctx.clone();
        self.save_ui_state(&ctx);
        for tab in self.tabs.values() {
            let _ = tab.cast.stop();
            tab.writer.discard();
        }
        self.pending_paste = None;
        crate::clipboard::shutdown();
    }

    fn output_hook(&mut self, _ctx: &egui::Context, output: &mut egui::FullOutput) {
        crate::clipboard::redirect_egui_writes(&mut output.platform_output.commands);
    }

    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        crate::clipboard::PasteInbox::capture_egui_paste(ctx, &mut raw_input.events);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.poll_vault_auto_lock(ui.ctx());
        self.poll_bells(ui.ctx());
        self.poll_anti_idle(ui.ctx());
        self.poll_osc52_clipboard(ui.ctx());
        self.sync_clipboard_limit();
        self.deliver_ready_pastes();
        let mut button_event: Option<ButtonBarEvent> = None;

        self.dispatch_keymap_shortcuts(ui);

        self.show_menu_bar(ui);
        self.show_status_bar(ui);

        if self.show_forwarding_manager {
            if self.forwarding_manager.has_running() {
                // Keep live "Active: N" connection counts fresh.
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(500));
            }
            egui::Panel::bottom("forwarding_manager")
                .default_size(150.0)
                .resizable(true)
                .show(ui, |ui| {
                    if let Some(act) = self.forwarding_manager.show(ui) {
                        match act {
                            ForwardAction::Start(fid) => self.start_managed_forward(fid),
                            ForwardAction::Stop(fid) => self.stop_managed_forward(fid),
                            // Live-only addition; the new entry is started with its own Start button.
                            ForwardAction::Added { .. } => {}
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
                    if let Some(ev) = show_button_bar(ui, &mut self.tree.button_bar) {
                        button_event = Some(ev);
                    }
                });
        }

        if let Some(ev) = button_event {
            match ev {
                ButtonBarEvent::Send(bytes) => {
                    self.send_to_targets(&bytes, self.command_window.broadcast);
                }
                ButtonBarEvent::ToggleBroadcast => {
                    self.command_window.broadcast = !self.command_window.broadcast;
                }
                ButtonBarEvent::LaunchSession(name) => {
                    match self.tree.find_session_by_name(&name) {
                        Some(id) => {
                            self.open_configured_session(id);
                        }
                        None => {
                            self.status_notice =
                                Some(format!("Button Bar: session \"{name}\" not found"));
                        }
                    }
                }
                ButtonBarEvent::OpenEditor { group, button } => {
                    self.button_editor
                        .open_editor(&self.tree.button_bar, &group, button);
                }
                ButtonBarEvent::Changed => self.persist("Saved Button Bar".into()),
            }
        }
        if self.button_editor.open {
            let sessions = self.tree.all_session_choices();
            match crate::button_editor::show_button_bar_editor(
                ui.ctx(),
                &mut self.button_editor,
                &mut self.tree.button_bar,
                &sessions,
            ) {
                crate::button_editor::ButtonEditorOutcome::Save => {
                    self.persist("Saved Button Bar".into());
                }
                crate::button_editor::ButtonEditorOutcome::Reverted
                | crate::button_editor::ButtonEditorOutcome::None => {}
            }
        }

        if self.show_command_manager {
            let mut cm_action = None;
            egui::Panel::bottom("command_manager")
                .resizable(true)
                .default_size(180.0)
                .show(ui, |ui| {
                    cm_action = self.command_manager.show(ui, &mut self.tree.command_groups);
                });
            match cm_action {
                Some(crate::command_manager::CommandManagerAction::SendActive(bytes)) => {
                    self.send_to_targets(&bytes, false);
                }
                Some(crate::command_manager::CommandManagerAction::SendAll(bytes)) => {
                    let now = std::time::Instant::now();
                    for tab in self.tabs.values_mut() {
                        if tab.transport.is_connected() {
                            tab.last_user_input = now;
                            tab.writer.send(&bytes);
                        }
                    }
                }
                Some(crate::command_manager::CommandManagerAction::Changed) => {
                    self.persist("Saved commands".into());
                }
                None => {}
            }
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
            let mut panel = egui::Panel::left("session_manager")
                .default_size(240.0)
                .resizable(true);
            if self.apply_saved_sidebar_width
                && let Some(w) = self.session_manager_width
            {
                panel = panel.default_size(w);
                self.apply_saved_sidebar_width = false;
            }
            let panel_resp = panel.show(ui, |ui| {
                if let Some(act) = self.session_manager.show(ui, &self.tree) {
                    self.handle_session_manager_action(act);
                }
            });
            let width = panel_resp.response.rect.width();
            if width.is_finite() && width > 0.0 {
                self.session_manager_width = Some(width);
            }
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
        let mut reconnect_requested: Vec<Uuid> = Vec::new();
        let mut pending_new_tab = false;
        let mut pending_split = None;

        let frame_schemes = all_schemes(&self.tree.color_schemes);
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                let mut viewer = TermTabViewer {
                    tabs: &mut self.tabs,
                    active_tab: &mut self.active_tab,
                    registry: &self.registry,
                    schemes: &frame_schemes,
                    font_manager: &mut self.font_manager,
                    pending_close: Vec::new(),
                    reconnect_requested: Vec::new(),
                    pending_split: None,
                    pending_new_tab: false,
                    find_bar: &self.find_bar,
                    highlight_cache: &self.highlight_cache,
                    middle_click_close_tab: self.tree.preferences.middle_click_close_tab,
                    middle_clicked_tabs: Vec::new(),
                    pasted_text: None,
                    copy_too_large: false,
                    middle_click_paste: self.tree.preferences.middle_click_paste,
                    copy_selection_to_clipboard: self.tree.preferences.copy_selection_to_clipboard,
                    bell_alerts: self.tree.preferences.bell_alerts,
                };
                DockArea::new(&mut self.dock_state)
                    .style(Style::from_egui(ui.style().as_ref()))
                    .show_add_buttons(true)
                    .show_inside(ui, &mut viewer);
                pending_close = viewer.pending_close;
                reconnect_requested = viewer.reconnect_requested;
                pending_new_tab = viewer.pending_new_tab;
                if let Some((id, text)) = viewer.pasted_text.take() {
                    crate::clipboard::PasteInbox::deliver(
                        id,
                        crate::clipboard::PasteSource::Clipboard,
                        text,
                    );
                }
                if viewer.copy_too_large {
                    self.status_notice = Some(copy_too_large_notice());
                }
                pending_split = viewer.pending_split;
            });

        for id in reconnect_requested {
            self.reconnect_tab(id, false);
        }
        self.poll_reconnects();
        self.show_reconnect_cancel(ui.ctx());

        for id in pending_close {
            self.sftp_panel.disconnect_if_tab(id);
            let fwd_ids = self.forwarding_manager.remove_tab(id);
            if let Some(tab) = self.tabs.remove(&id) {
                tab.logon.abort();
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

        self.start_pending_pastes();
        self.deliver_ready_pastes();

        let ctx = ui.ctx().clone();
        self.show_modals(&ctx);
    }
}

#[cfg(test)]
mod paste_gate_tests {
    use super::*;
    use crate::clipboard::{PasteInbox, PasteSource, ReadResult, TEST_LOCK, test_set};
    use vaultcrt_core::config::PasteControlChars;

    #[test]
    fn every_paste_source_goes_through_the_gate() {
        let _g = TEST_LOCK.lock();
        let ctx = egui::Context::default();
        let tab = Uuid::new_v4();
        test_set(PasteSource::Primary, "rm -rf a\nrm -rf b");
        test_set(PasteSource::Clipboard, "rm -rf a\nrm -rf b");
        let _ = PasteInbox::take_ready();
        for source in [
            PasteSource::Primary,
            PasteSource::Clipboard,
            crate::clipboard::SHIFT_INSERT_SOURCE,
        ] {
            PasteInbox::request(&ctx, tab, source);
            let mut ready = Vec::new();
            for _ in 0..500 {
                ready = PasteInbox::take_ready();
                if !ready.is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(ready.len(), 1);
            let ReadResult::Text(text) = &ready[0].2 else {
                panic!("expected text");
            };
            assert_eq!(
                paste_decision(
                    text,
                    true,
                    PasteControlChars::Warn,
                    crate::clipboard::limit()
                ),
                PasteDecision::Confirm
            );
            assert_eq!(
                paste_decision(
                    text,
                    false,
                    PasteControlChars::Warn,
                    crate::clipboard::limit()
                ),
                PasteDecision::Send
            );
            assert_eq!(
                paste_decision(text, true, PasteControlChars::Warn, 4),
                PasteDecision::TooLarge
            );
        }
        assert_eq!(
            paste_decision("ls\n", true, PasteControlChars::Warn, 100),
            PasteDecision::Send
        );
    }

    #[test]
    fn control_characters_follow_the_preference() {
        use PasteControlChars::*;
        let macro_text = "ihello\x1b:wq";
        assert_eq!(
            paste_decision(macro_text, true, Warn, 100),
            PasteDecision::Confirm
        );
        assert_eq!(
            paste_decision(macro_text, false, Warn, 100),
            PasteDecision::Confirm
        );
        assert_eq!(
            paste_decision(macro_text, true, Exact, 100),
            PasteDecision::Send
        );
        assert_eq!(
            paste_decision(macro_text, true, Strip, 100),
            PasteDecision::Send
        );
        assert_eq!(
            paste_decision("a\tb\r\n", true, Warn, 100),
            PasteDecision::Send
        );
        assert_eq!(
            paste_decision("a\x1b\nb", true, Exact, 100),
            PasteDecision::Confirm
        );

        let p = PendingPaste::new(
            Uuid::new_v4(),
            zeroize::Zeroizing::new(macro_text.to_string()),
            true,
        );
        assert!(!p.multiline);
        assert_eq!(p.controls, Some((1, "^[".to_string())));
        assert_eq!(p.preview.as_str(), "ihello^[:wq");
    }

    #[test]
    fn pending_paste_summary_is_computed_once() {
        let text = zeroize::Zeroizing::new("line\n".repeat(100_000));
        let p = PendingPaste::new(Uuid::new_v4(), text, true);
        assert!(p.controls.is_none());
        assert_eq!(p.lines, 100_000);
        assert!(p.preview.len() < 3000);
    }

    #[test]
    fn egui_clipboard_chords() {
        use vaultcrt_core::keymap::Chord;
        let c = |s| Chord::parse(s).unwrap();
        assert_eq!(egui_clipboard_event(&c("Ctrl+C")), Some(true));
        assert_eq!(egui_clipboard_event(&c("Ctrl+V")), Some(false));
        assert_eq!(egui_clipboard_event(&c("Ctrl+Shift+C")), None);
        assert_eq!(egui_clipboard_event(&c("Ctrl+Shift+V")), None);
        assert_eq!(
            egui_clipboard_event(&c("Shift+Insert")),
            cfg!(windows).then_some(false)
        );
        assert_eq!(
            egui_clipboard_event(&c("Ctrl+Insert")),
            cfg!(windows).then_some(true)
        );
    }
}

#[cfg(test)]
mod middle_click_close_tests {
    use super::*;
    use egui_dock::tab_viewer::OnCloseResponse;

    #[test]
    fn decision_logic_respects_setting_and_close_source() {
        // Middle click with the setting off (default): do not close.
        assert!(!dock_tab_close_allowed(false, true));
        // Middle click with the setting on: close.
        assert!(dock_tab_close_allowed(true, true));
        // Normal close (x button / tab context menu) always closes.
        assert!(dock_tab_close_allowed(false, false));
        assert!(dock_tab_close_allowed(true, false));
    }

    fn with_viewer<R>(
        middle_click_close_tab: bool,
        f: impl FnOnce(&mut TermTabViewer<'_>) -> R,
    ) -> R {
        let mut tabs: HashMap<Uuid, SessionTab> = HashMap::new();
        let mut active_tab = None;
        let registry = TerminalRegistry::new();
        let mut font_manager = FontManager::new();
        let find_bar = FindBarState::default();
        let mut viewer = TermTabViewer {
            tabs: &mut tabs,
            active_tab: &mut active_tab,
            registry: &registry,
            schemes: vaultcrt_term::scheme::SCHEMES,
            font_manager: &mut font_manager,
            pending_close: Vec::new(),
            reconnect_requested: Vec::new(),
            pending_split: None,
            pending_new_tab: false,
            find_bar: &find_bar,
            highlight_cache: &HashMap::new(),
            middle_click_close_tab,
            middle_clicked_tabs: Vec::new(),
            pasted_text: None,
            copy_too_large: false,
            middle_click_paste: vaultcrt_core::config::MiddleClickPaste::Primary,
            copy_selection_to_clipboard: false,
            bell_alerts: true,
        };
        f(&mut viewer)
    }

    #[test]
    fn on_close_ignores_middle_click_when_disabled_but_honours_button_close() {
        with_viewer(false, |viewer| {
            let middle_tab = Uuid::new_v4();
            let button_tab = Uuid::new_v4();
            viewer.middle_clicked_tabs.push(middle_tab);

            assert!(matches!(
                viewer.on_close(&mut middle_tab.clone()),
                OnCloseResponse::Ignore
            ));
            assert!(viewer.pending_close.is_empty());

            assert!(matches!(
                viewer.on_close(&mut button_tab.clone()),
                OnCloseResponse::Close
            ));
            assert_eq!(viewer.pending_close, vec![button_tab]);
        });
    }

    #[test]
    fn on_close_allows_middle_click_when_enabled() {
        with_viewer(true, |viewer| {
            let tab = Uuid::new_v4();
            viewer.middle_clicked_tabs.push(tab);
            assert!(matches!(
                viewer.on_close(&mut tab.clone()),
                OnCloseResponse::Close
            ));
            assert_eq!(viewer.pending_close, vec![tab]);
        });
    }

    /// End-to-end through a real `egui_dock::DockArea` rendered in a headless egui context:
    /// synthesizes pointer events on the tab title and checks whether the tab survives.
    struct DockHarness {
        ctx: egui::Context,
        dock: DockState<Uuid>,
        tabs: HashMap<Uuid, SessionTab>,
        active: Option<Uuid>,
        registry: TerminalRegistry,
        fonts: FontManager,
        find: FindBarState,
        tab: Uuid,
        middle_click_close_tab: bool,
        time: f64,
    }

    impl DockHarness {
        fn new(middle_click_close_tab: bool) -> Self {
            let tab = Uuid::new_v4();
            Self {
                ctx: egui::Context::default(),
                dock: DockState::new(vec![tab, Uuid::new_v4()]),
                tabs: HashMap::new(),
                active: Some(tab),
                registry: TerminalRegistry::new(),
                fonts: FontManager::new(),
                find: FindBarState::default(),
                tab,
                middle_click_close_tab,
                time: 0.0,
            }
        }

        fn frame(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            self.time += 0.05;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 800.0),
                )),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let Self {
                ctx,
                dock,
                tabs,
                active,
                registry,
                fonts,
                find,
                middle_click_close_tab,
                ..
            } = self;
            let mut out = ctx.run_ui(input, |ui| {
                let mut viewer = TermTabViewer {
                    tabs,
                    active_tab: active,
                    registry,
                    schemes: vaultcrt_term::scheme::SCHEMES,
                    font_manager: fonts,
                    pending_close: Vec::new(),
                    reconnect_requested: Vec::new(),
                    pending_split: None,
                    pending_new_tab: false,
                    find_bar: find,
                    highlight_cache: &HashMap::new(),
                    middle_click_close_tab: *middle_click_close_tab,
                    middle_clicked_tabs: Vec::new(),
                    pasted_text: None,
                    copy_too_large: false,
                    middle_click_paste: vaultcrt_core::config::MiddleClickPaste::Primary,
                    copy_selection_to_clipboard: false,
                    bell_alerts: true,
                };
                DockArea::new(dock)
                    .style(Style::from_egui(ui.style().as_ref()))
                    .show_add_buttons(true)
                    .show_inside(ui, &mut viewer);
            });
            out.textures_delta.clear();
            out
        }

        fn tab_count(&self) -> usize {
            self.dock.iter_all_tabs().count()
        }

        /// Finds the painted text shape for the first tab's title ("Terminal").
        fn first_tab_title_center(&mut self) -> egui::Pos2 {
            let mut found = None;
            for _ in 0..3 {
                let out = self.frame(vec![]);
                for cs in &out.shapes {
                    if let egui::Shape::Text(t) = &cs.shape
                        && t.galley.text() == "Terminal"
                        && found.is_none()
                    {
                        found = Some(t.pos + t.galley.size() / 2.0);
                    }
                }
            }
            found.expect("tab title text painted")
        }

        fn click(&mut self, pos: egui::Pos2, button: egui::PointerButton) {
            self.frame(vec![egui::Event::PointerMoved(pos)]);
            self.frame(vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.frame(vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.frame(vec![]);
        }
    }

    #[test]
    fn dock_middle_click_does_not_close_tab_by_default() {
        let mut h = DockHarness::new(false);
        let pos = h.first_tab_title_center();
        assert_eq!(h.tab_count(), 2);
        h.click(pos, egui::PointerButton::Middle);
        assert_eq!(h.tab_count(), 2, "middle click must not close the tab");
        assert!(h.dock.iter_all_tabs().any(|(_, t)| *t == h.tab));
    }

    #[test]
    fn dock_middle_click_closes_tab_when_enabled() {
        let mut h = DockHarness::new(true);
        let pos = h.first_tab_title_center();
        h.click(pos, egui::PointerButton::Middle);
        assert_eq!(h.tab_count(), 1, "middle click closes when enabled");
        assert!(!h.dock.iter_all_tabs().any(|(_, t)| *t == h.tab));
    }

    #[test]
    fn dock_primary_click_on_close_button_still_closes_when_middle_click_disabled() {
        let mut h = DockHarness::new(false);
        let title = h.first_tab_title_center();
        // The x button sits just to the right of the title; scan rightwards for a spot
        // where a primary click removes the tab.
        let before = h.tab_count();
        let mut closed = false;
        let mut dx = 4.0;
        while dx < 80.0 {
            let pos = title + egui::vec2(dx, 0.0);
            h.click(pos, egui::PointerButton::Primary);
            if h.tab_count() < before {
                closed = true;
                break;
            }
            dx += 2.0;
        }
        assert!(
            closed,
            "primary click on the tab x button must still close the tab"
        );
    }
}

#[cfg(test)]
mod osc52_preview_tests {
    use super::*;

    #[test]
    fn preview_truncates_and_escapes_controls() {
        assert_eq!(osc52_preview("hello"), "hello");
        assert_eq!(osc52_preview("a\nb\tc"), "a\\nb\\tc");
        let long = "x".repeat(500);
        let p = osc52_preview(&long);
        assert_eq!(p.chars().count(), OSC52_PREVIEW_CHARS + 1);
        assert!(p.ends_with('…'));
    }

    #[test]
    fn osc52_policy_gates_remote_clipboard_requests() {
        use vaultcrt_core::config::{Osc52ClipboardPolicy as P, Osc52Decision as D};
        assert_eq!(osc52_decision(P::default()), D::Ignore);
        assert_eq!(osc52_decision(P::Prompt), D::Ask);
        assert_eq!(osc52_decision(P::Allow), D::Write);
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;
    use vaultcrt_net::ssh::session::ConnectFailure;

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(reconnect_backoff(1).as_secs(), 1);
        assert_eq!(reconnect_backoff(2).as_secs(), 2);
        assert_eq!(reconnect_backoff(3).as_secs(), 4);
        assert_eq!(reconnect_backoff(6).as_secs(), 30);
        assert_eq!(reconnect_backoff(50).as_secs(), 30);
    }

    #[test]
    fn no_auto_reconnect_after_auth_hostkey_or_cancel() {
        assert!(!reconnect_allowed_after(ConnectFailure::Authentication));
        assert!(!reconnect_allowed_after(ConnectFailure::HostKey));
        assert!(!reconnect_allowed_after(ConnectFailure::Cancelled));
        assert!(reconnect_allowed_after(ConnectFailure::Timeout));
        assert!(reconnect_allowed_after(ConnectFailure::Other));
    }
}

#[cfg(test)]
mod bell_alert_tests {
    use super::*;

    #[test]
    fn new_bells_flash_active_tab_and_mark_background_tabs() {
        let t0 = std::time::Instant::now();
        let t1 = t0 + std::time::Duration::from_millis(5);
        // No bell yet.
        assert_eq!(bell_alert(None, None, true, true), BellAlert::None);
        // New bell on the active tab flashes; on a background tab it marks the tab.
        assert_eq!(bell_alert(Some(t0), None, true, true), BellAlert::Flash);
        assert_eq!(bell_alert(Some(t0), None, false, true), BellAlert::Mark);
        // Same bell is not reported twice.
        assert_eq!(bell_alert(Some(t0), Some(t0), true, true), BellAlert::None);
        assert_eq!(bell_alert(Some(t1), Some(t0), false, true), BellAlert::Mark);
        // Disabled alerts never flash or mark.
        assert_eq!(bell_alert(Some(t0), None, true, false), BellAlert::None);
        assert_eq!(bell_alert(Some(t0), None, false, false), BellAlert::None);
    }
}

#[cfg(test)]
mod anti_idle_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn anti_idle_sends_only_for_idle_connected_telnet_or_raw() {
        let idle = Duration::from_secs(60);
        assert_eq!(
            anti_idle_action(ProtocolKind::Telnet, true, 60, false, true, idle),
            AntiIdleAction::Send
        );
        assert_eq!(
            anti_idle_action(ProtocolKind::Raw, true, 60, false, true, idle),
            AntiIdleAction::Send
        );
        // Not yet idle: wait for the remainder.
        assert_eq!(
            anti_idle_action(
                ProtocolKind::Telnet,
                true,
                60,
                false,
                true,
                Duration::from_secs(20)
            ),
            AntiIdleAction::Wait(Some(Duration::from_secs(40)))
        );
        for (proto, enabled, interval, empty, connected) in [
            (ProtocolKind::Ssh2, true, 60, false, true),
            (ProtocolKind::Telnet, false, 60, false, true),
            (ProtocolKind::Telnet, true, 0, false, true),
            (ProtocolKind::Telnet, true, 60, true, true),
            (ProtocolKind::Raw, true, 60, false, false),
        ] {
            assert_eq!(
                anti_idle_action(proto, enabled, interval, empty, connected, idle),
                AntiIdleAction::Wait(None),
                "{proto:?}"
            );
        }
    }

    #[test]
    fn anti_idle_string_escapes_are_decoded_and_telnet_iac_is_doubled() {
        let bytes = vaultcrt_core::buttons::parse_send_escapes(r"\r\xff");
        assert_eq!(bytes, vec![b'\r', 0xff]);
        assert_eq!(
            vaultcrt_net::telnet::TelnetCodec::escape_outgoing(&bytes),
            vec![b'\r', 0xff, 0xff]
        );
    }
}
