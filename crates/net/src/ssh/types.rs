//! Adapted from TernaryShell (`src/ssh/types.rs`, commit `ca1c818`, MIT).

//! Connection state shared between the SSH tasks and the UI.

use std::time::Instant;

use tokio::sync::oneshot;


/// Why a connection failed or ended. Every error the user sees names its cause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnError {
    HostNotFound(String),
    Refused,
    Timeout,
    Unreachable(String),
    HostKeyRejected,
    HostKeyChanged,
    /// The server's key is marked `@revoked` in a known_hosts file.
    HostKeyRevoked,
    AuthFailed(String),
    /// The user dismissed a password/passphrase prompt.
    Cancelled,
    KeyFile(String),
    Disconnected(String),
    /// The server stopped answering a connection that looked open (see [`ProbeReason`]).
    NotResponding(ProbeReason),
    /// Something went wrong on the way, at this jump host.
    Jump(String, Box<ConnError>),
    Other(String),
}

/// Why the app asked a quiet connection whether the server is still there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeReason {
    /// The Mac's network changed: a VPN went up or down, another Wi-Fi, waking from sleep.
    /// Connections made before often stay open but carry nothing any more.
    NetworkChanged,
    /// Keys were sent and nothing came back.
    NoReply,
}

impl ConnError {
    pub fn message(&self) -> String {
        match self {
            ConnError::HostNotFound(h) => format!("Host not found: {}", h),
            ConnError::Refused => {
                "Connection refused: nothing is listening on that port.".into()
            }
            ConnError::Timeout => "Connection timed out.".into(),
            ConnError::Unreachable(e) => format!("Network unreachable: {}", e),
            ConnError::HostKeyRejected => "Host key not accepted.".into(),
            ConnError::HostKeyChanged => {
                "The server's host key has changed. Connection refused to protect you.".into()
            }
            ConnError::HostKeyRevoked => {
                "The server's host key is marked as revoked in known_hosts. Connection refused."
                    .into()
            }
            ConnError::AuthFailed(m) => format!("Authentication failed: {}", m),
            ConnError::Cancelled => "Cancelled.".into(),
            ConnError::KeyFile(e) => format!("Private key error: {}", e),
            ConnError::Disconnected(r) => format!("Disconnected: {}", r),
            ConnError::NotResponding(ProbeReason::NetworkChanged) => "The connection was lost when the network changed (for example a VPN was turned on or off). Reconnect to continue.".into(),
            ConnError::NotResponding(ProbeReason::NoReply) => {
                "The server stopped responding. Reconnect to continue.".into()
            }
            ConnError::Jump(host, e) => format!("Jump host {}: {}", host, e.message()),
            ConnError::Other(e) => e.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnState {
    Connecting,
    Authenticating,
    Connected,
    /// Ended; `None` when the user closed it.
    Closed(Option<ConnError>),
}

impl ConnState {
    pub fn is_connected(&self) -> bool {
        matches!(self, ConnState::Connected)
    }

    pub fn is_closed(&self) -> bool {
        matches!(self, ConnState::Closed(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// Never seen before.
    Unknown,
    /// Known with a different key.
    Changed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretPromptKind {
    Password,
    Passphrase,
    /// A keyboard-interactive question from the server.
    Interactive,
}

/// A question the connection task needs answered by the user.
pub enum Prompt {
    HostKey {
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
        status: HostKeyStatus,
        /// For a changed key: the keys recorded before (algorithm and fingerprint).
        known: Vec<String>,
        reply: oneshot::Sender<bool>,
    },
    Secret {
        kind: SecretPromptKind,
        /// Text to show (e.g. the key path, or the server's question).
        message: String,
        /// Echo the answer (keyboard-interactive questions may ask for that).
        echo: bool,
        /// Offer "Save in Keychain".
        can_save: bool,
        /// Previous attempt failed.
        retry: bool,
        reply: oneshot::Sender<Option<SecretAnswer>>,
    },
}

#[derive(Clone)]
pub struct SecretAnswer {
    pub value: String,
    pub save: bool,
}

impl std::fmt::Debug for SecretAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretAnswer")
            .field("value", &"<redacted>")
            .field("save", &self.save)
            .finish()
    }
}

/// What the UI reads to draw a tab's connection status.
pub struct ConnShared {
    pub state: ConnState,
    pub prompt: Option<Prompt>,
    pub connected_at: Option<Instant>,
    /// Server identification and negotiated details, for the status line.
    pub info: String,
    /// Since when the app has been checking whether the server still answers.
    pub checking_since: Option<Instant>,
    /// The jump host being connected to, on the way to the server.
    pub via: Option<String>,
    /// The connection's port forwards and how they are doing.
    pub forwards: Vec<ForwardStatus>,
    /// Round trip to the server (a keepalive with a reply), averaged over the last few.
    pub latency: Option<std::time::Duration>,
}

#[derive(Clone, Debug)]
pub struct ForwardStatus {
    pub forward: termbot_core::config::PortForward,
    pub listening: bool,
    /// True while an initial bind / server request or retry is still in flight.
    pub starting: bool,
    /// Why it isn't listening, or why its last connection failed.
    pub error: Option<String>,
}

impl Default for ConnShared {
    fn default() -> Self {
        Self {
            state: ConnState::Connecting,
            prompt: None,
            connected_at: None,
            info: String::new(),
            checking_since: None,
            via: None,
            forwards: Vec::new(),
            latency: None,
        }
    }
}
