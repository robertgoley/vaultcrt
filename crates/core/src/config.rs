//! SecureCRT-style session & folder-tree configuration model with `Default` inheritance,
//! persisted as human-readable TOML on disk.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::traits::{AuthMethod, Emulation, ProtocolKind};

/// SSH port-forwarding direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// Port-forwarding rule attached to an SSH session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForward {
    pub kind: ForwardKind,
    pub bind_port: u16,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Concrete, fully resolved session configuration (also used as the root `Default` session).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub emulation: Emulation,
    pub color_scheme: String,
    pub font_size: f32,
    pub scrollback_lines: usize,
    pub auth_method: AuthMethod,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: u64,
    pub credential_ref: Option<String>,
    pub forwards: Vec<PortForward>,
    pub log_file: Option<String>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            protocol: ProtocolKind::Ssh2,
            host: String::new(),
            port: 22,
            username: String::new(),
            emulation: Emulation::Xterm256Color,
            color_scheme: "TernaryShell Dark".to_string(),
            font_size: 13.0,
            scrollback_lines: 10_000,
            auth_method: AuthMethod::Auto,
            identity_file: None,
            proxy_jump: None,
            keepalive_secs: 30,
            credential_ref: None,
            forwards: Vec::new(),
            log_file: None,
        }
    }
}

/// Sparse override layer applied on top of `Default` and any parent folder defaults.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOverride {
    pub protocol: Option<ProtocolKind>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub emulation: Option<Emulation>,
    pub color_scheme: Option<String>,
    pub font_size: Option<f32>,
    pub scrollback_lines: Option<usize>,
    pub auth_method: Option<AuthMethod>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: Option<u64>,
    pub credential_ref: Option<String>,
    pub forwards: Option<Vec<PortForward>>,
    pub log_file: Option<String>,
}

impl SessionOverride {
    /// Applies every `Some(...)` field in `self` onto `base`, returning the merged config.
    pub fn apply_onto(&self, mut base: SessionConfig) -> SessionConfig {
        if let Some(v) = self.protocol {
            base.protocol = v;
            if self.port.is_none() {
                base.port = v.default_port();
            }
        }
        if let Some(ref v) = self.host {
            base.host = v.clone();
        }
        if let Some(v) = self.port {
            base.port = v;
        }
        if let Some(ref v) = self.username {
            base.username = v.clone();
        }
        if let Some(v) = self.emulation {
            base.emulation = v;
        }
        if let Some(ref v) = self.color_scheme {
            base.color_scheme = v.clone();
        }
        if let Some(v) = self.font_size {
            base.font_size = v;
        }
        if let Some(v) = self.scrollback_lines {
            base.scrollback_lines = v;
        }
        if let Some(v) = self.auth_method {
            base.auth_method = v;
        }
        if let Some(ref v) = self.identity_file {
            base.identity_file = Some(v.clone());
        }
        if let Some(ref v) = self.proxy_jump {
            base.proxy_jump = Some(v.clone());
        }
        if let Some(v) = self.keepalive_secs {
            base.keepalive_secs = v;
        }
        if let Some(ref v) = self.credential_ref {
            base.credential_ref = Some(v.clone());
        }
        if let Some(ref v) = self.forwards {
            base.forwards = v.clone();
        }
        if let Some(ref v) = self.log_file {
            base.log_file = Some(v.clone());
        }
        base
    }
}

/// Tree node in SecureCRT's Session Manager hierarchy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SessionNode {
    Folder {
        id: Uuid,
        name: String,
        #[serde(default)]
        defaults: SessionOverride,
        #[serde(default)]
        children: Vec<SessionNode>,
    },
    Session {
        id: Uuid,
        name: String,
        #[serde(default)]
        overrides: SessionOverride,
    },
}

impl SessionNode {
    pub fn id(&self) -> Uuid {
        match self {
            SessionNode::Folder { id, .. } | SessionNode::Session { id, .. } => *id,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            SessionNode::Folder { name, .. } | SessionNode::Session { name, .. } => name,
        }
    }
}

/// One clickable button in the SecureCRT-style Button Bar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandButton {
    pub label: String,
    pub command: String,
    #[serde(default = "default_true")]
    pub send_cr: bool,
    #[serde(default)]
    pub tooltip: String,
}

/// Named group of buttons displayed in the Button Bar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonBarConfig {
    pub active_group: String,
    pub groups: std::collections::BTreeMap<String, Vec<CommandButton>>,
}

impl Default for ButtonBarConfig {
    fn default() -> Self {
        let mut groups = std::collections::BTreeMap::new();
        groups.insert(
            "Default".to_string(),
            vec![
                CommandButton {
                    label: "ls -la".into(),
                    command: "ls -la".into(),
                    send_cr: true,
                    tooltip: "List directory contents".into(),
                },
                CommandButton {
                    label: "uname -a".into(),
                    command: "uname -a".into(),
                    send_cr: true,
                    tooltip: "Show OS & kernel info".into(),
                },
                CommandButton {
                    label: "uptime".into(),
                    command: "uptime".into(),
                    send_cr: true,
                    tooltip: "Show host uptime and load".into(),
                },
                CommandButton {
                    label: "df -h".into(),
                    command: "df -h".into(),
                    send_cr: true,
                    tooltip: "Show disk usage".into(),
                },
                CommandButton {
                    label: "clear".into(),
                    command: "clear".into(),
                    send_cr: true,
                    tooltip: "Clear terminal screen".into(),
                },
            ],
        );
        Self {
            active_group: "Default".to_string(),
            groups,
        }
    }
}

/// Root persisted configuration file (`sessions.toml`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionTree {
    pub default_session: SessionConfig,
    pub roots: Vec<SessionNode>,
    pub button_bar: ButtonBarConfig,
}

impl SessionTree {
    /// Creates a starter tree with Local Shell, Mock, and sample Lab/Production folders.
    pub fn sample() -> Self {
        let local_id = Uuid::new_v4();
        let mock_id = Uuid::new_v4();
        let lab_folder_id = Uuid::new_v4();
        let lab_ssh_id = Uuid::new_v4();
        let lab_telnet_id = Uuid::new_v4();

        Self {
            default_session: SessionConfig::default(),
            roots: vec![
                SessionNode::Session {
                    id: local_id,
                    name: "Local Shell".into(),
                    overrides: SessionOverride {
                        protocol: Some(ProtocolKind::LocalShell),
                        ..Default::default()
                    },
                },
                SessionNode::Session {
                    id: mock_id,
                    name: "Mock Terminal (MCP Test)".into(),
                    overrides: SessionOverride {
                        protocol: Some(ProtocolKind::Mock),
                        ..Default::default()
                    },
                },
                SessionNode::Folder {
                    id: lab_folder_id,
                    name: "Lab".into(),
                    defaults: SessionOverride {
                        username: Some("admin".into()),
                        emulation: Some(Emulation::Xterm256Color),
                        ..Default::default()
                    },
                    children: vec![
                        SessionNode::Session {
                            id: lab_ssh_id,
                            name: "lab-router-01 (SSH)".into(),
                            overrides: SessionOverride {
                                protocol: Some(ProtocolKind::Ssh2),
                                host: Some("10.0.0.1".into()),
                                ..Default::default()
                            },
                        },
                        SessionNode::Session {
                            id: lab_telnet_id,
                            name: "lab-switch-01 (Telnet)".into(),
                            overrides: SessionOverride {
                                protocol: Some(ProtocolKind::Telnet),
                                host: Some("10.0.0.2".into()),
                                ..Default::default()
                            },
                        },
                    ],
                },
            ],
            button_bar: ButtonBarConfig::default(),
        }
    }

    /// Resolves a session by ID, merging `default_session` -> ancestor folder defaults -> session overrides.
    pub fn resolve_session(&self, target_id: Uuid) -> Option<(String, SessionConfig)> {
        Self::resolve_in_nodes(&self.roots, target_id, &self.default_session)
    }

    fn resolve_in_nodes(
        nodes: &[SessionNode],
        target_id: Uuid,
        inherited: &SessionConfig,
    ) -> Option<(String, SessionConfig)> {
        for node in nodes {
            match node {
                SessionNode::Session {
                    id,
                    name,
                    overrides,
                } if *id == target_id => {
                    return Some((name.clone(), overrides.apply_onto(inherited.clone())));
                }
                SessionNode::Folder {
                    defaults, children, ..
                } => {
                    let folder_cfg = defaults.apply_onto(inherited.clone());
                    if let Some(found) = Self::resolve_in_nodes(children, target_id, &folder_cfg) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serialize session tree to TOML")
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s).context("parse session tree TOML")
    }

    pub fn save_to_toml(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let body = self.to_toml_string()?;
        std::fs::write(path, body).with_context(|| format!("write {}", path.display()))
    }

    pub fn load_from_toml(path: &Path) -> Result<Self> {
        let body = std::fs::read_to_string(path)
            .with_context(|| format!("read {}", path.display()))?;
        Self::from_toml_str(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_folder_inheritance() {
        let session_id = Uuid::new_v4();
        let tree = SessionTree {
            default_session: SessionConfig {
                username: "default-user".into(),
                font_size: 14.0,
                keepalive_secs: 45,
                ..Default::default()
            },
            roots: vec![SessionNode::Folder {
                id: Uuid::new_v4(),
                name: "Prod".into(),
                defaults: SessionOverride {
                    username: Some("ops".into()),
                    emulation: Some(Emulation::Vt220),
                    proxy_jump: Some("bastion.prod".into()),
                    ..Default::default()
                },
                children: vec![SessionNode::Session {
                    id: session_id,
                    name: "db-01".into(),
                    overrides: SessionOverride {
                        host: Some("db-01.internal".into()),
                        port: Some(2222),
                        ..Default::default()
                    },
                }],
            }],
            button_bar: ButtonBarConfig::default(),
        };

        let (name, resolved) = tree.resolve_session(session_id).unwrap();
        assert_eq!(name, "db-01");
        assert_eq!(resolved.host, "db-01.internal");
        assert_eq!(resolved.port, 2222);
        // Inherited from folder
        assert_eq!(resolved.username, "ops");
        assert_eq!(resolved.emulation, Emulation::Vt220);
        assert_eq!(resolved.proxy_jump.as_deref(), Some("bastion.prod"));
        // Inherited from Default session
        assert_eq!(resolved.font_size, 14.0);
        assert_eq!(resolved.keepalive_secs, 45);
    }

    #[test]
    fn toml_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let sample = SessionTree::sample();
        sample.save_to_toml(&path).unwrap();
        let loaded = SessionTree::load_from_toml(&path).unwrap();
        assert_eq!(sample, loaded);
    }
}
