//! SecureCRT-style Quick Connect dialog (File > Quick Connect, Alt+Q) and its validation.

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_core::config::SessionTree;
use vaultcrt_core::traits::{AuthMethod, ProtocolKind};

/// Editable state of the Quick Connect dialog.
#[derive(Clone, Debug)]
pub struct QuickConnectState {
    pub open: bool,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth_method: AuthMethod,
    pub password: String,
    pub key_file: String,
    pub passphrase: String,
    pub credential_ref: String,
    pub save_session: bool,
    pub session_name: String,
    pub folder: Option<Uuid>,
    pub error: Option<String>,
}

impl Default for QuickConnectState {
    fn default() -> Self {
        Self {
            open: false,
            protocol: ProtocolKind::Ssh2,
            host: String::new(),
            port: "22".into(),
            username: String::new(),
            auth_method: AuthMethod::Password,
            password: String::new(),
            key_file: String::new(),
            passphrase: String::new(),
            credential_ref: String::new(),
            save_session: false,
            session_name: String::new(),
            folder: None,
            error: None,
        }
    }
}

/// A validated connection request produced by the dialog.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectRequest {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: AuthMethod,
    pub password: Option<String>,
    pub key_file: Option<String>,
    pub passphrase: Option<String>,
    pub credential_ref: Option<String>,
    /// (session name, folder) when "Save session" is checked.
    pub save_as: Option<(String, Option<Uuid>)>,
}

/// Protocols offered in the Quick Connect selector.
pub fn protocol_choices(allow_mock: bool) -> Vec<ProtocolKind> {
    let mut v = vec![
        ProtocolKind::Ssh2,
        ProtocolKind::Telnet,
        ProtocolKind::Raw,
        ProtocolKind::LocalShell,
    ];
    if allow_mock {
        v.push(ProtocolKind::Mock);
    }
    v
}

pub const AUTH_CHOICES: [AuthMethod; 4] = [
    AuthMethod::Password,
    AuthMethod::PublicKey,
    AuthMethod::Agent,
    AuthMethod::Auto,
];

pub fn auth_label(a: AuthMethod) -> &'static str {
    match a {
        AuthMethod::Auto => "Auto (agent, then password)",
        AuthMethod::Password => "Password",
        AuthMethod::PublicKey => "Public Key (key file)",
        AuthMethod::Agent => "SSH Agent",
        AuthMethod::KeyboardInteractive => "Keyboard-Interactive",
        AuthMethod::KerberosGssapi => "Kerberos / GSSAPI (stub)",
        AuthMethod::Pkcs11 => "PKCS#11 (stub)",
    }
}

impl QuickConnectState {
    pub fn open_dialog(&mut self) {
        self.open = true;
        self.error = None;
    }

    /// Switches protocol and updates the port when it still holds the previous protocol default.
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let old_default = self.protocol.default_port().to_string();
        if self.port.trim().is_empty() || self.port.trim() == old_default {
            self.port = protocol.default_port().to_string();
        }
        self.protocol = protocol;
    }

    /// Validates the form; on success returns the connection request.
    pub fn validate(&self, allow_mock: bool) -> Result<ConnectRequest, String> {
        if !protocol_choices(allow_mock).contains(&self.protocol) {
            return Err(format!("{} is not available", self.protocol.label()));
        }
        let needs_host = matches!(
            self.protocol,
            ProtocolKind::Ssh2 | ProtocolKind::Telnet | ProtocolKind::Raw
        );
        let host = self.host.trim().to_string();
        if needs_host && host.is_empty() {
            return Err("Hostname is required".into());
        }
        let port = if needs_host {
            match self.port.trim().parse::<u16>() {
                Ok(0) | Err(_) => return Err("Port must be a number between 1 and 65535".into()),
                Ok(p) => p,
            }
        } else {
            0
        };
        if self.protocol == ProtocolKind::Ssh2
            && self.auth_method == AuthMethod::PublicKey
            && self.key_file.trim().is_empty()
        {
            return Err("Key file is required for Public Key authentication".into());
        }
        let save_as = if self.save_session {
            let name = if self.session_name.trim().is_empty() {
                if host.is_empty() {
                    self.protocol.label().to_string()
                } else {
                    host.clone()
                }
            } else {
                self.session_name.trim().to_string()
            };
            Some((name, self.folder))
        } else {
            None
        };
        let opt = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        Ok(ConnectRequest {
            protocol: self.protocol,
            host,
            port,
            username: self.username.trim().to_string(),
            auth_method: self.auth_method,
            password: (!self.password.is_empty()).then(|| self.password.clone()),
            key_file: opt(&self.key_file),
            passphrase: (!self.passphrase.is_empty()).then(|| self.passphrase.clone()),
            credential_ref: opt(&self.credential_ref),
            save_as,
        })
    }

    /// Draws the modal. Returns Some(request) when Connect was pressed with valid input.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        tree: &SessionTree,
        allow_mock: bool,
    ) -> Option<ConnectRequest> {
        if !self.open {
            return None;
        }
        let mut result = None;
        let mut close = false;
        let resp = egui::Modal::new(egui::Id::NULL.with("quick_connect")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading("Quick Connect");
            ui.add_space(6.0);
            egui::Grid::new("quick_connect_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Protocol:");
                    let mut chosen = self.protocol;
                    egui::ComboBox::from_id_salt("qc_protocol")
                        .selected_text(self.protocol.label())
                        .show_ui(ui, |ui| {
                            for p in protocol_choices(allow_mock) {
                                ui.selectable_value(&mut chosen, p, p.label());
                            }
                        });
                    if chosen != self.protocol {
                        self.set_protocol(chosen);
                    }
                    ui.end_row();

                    let needs_host = matches!(
                        self.protocol,
                        ProtocolKind::Ssh2 | ProtocolKind::Telnet | ProtocolKind::Raw
                    );
                    ui.label("Hostname:");
                    ui.add_enabled(
                        needs_host,
                        egui::TextEdit::singleline(&mut self.host).desired_width(280.0),
                    )
                    .labelled_by(egui::Id::NULL.with("qc_host_label"));
                    ui.end_row();

                    ui.label("Port:");
                    ui.add_enabled(
                        needs_host,
                        egui::TextEdit::singleline(&mut self.port).desired_width(80.0),
                    );
                    ui.end_row();

                    if self.protocol == ProtocolKind::Ssh2 {
                        ui.label("Username:");
                        ui.add(egui::TextEdit::singleline(&mut self.username).desired_width(280.0));
                        ui.end_row();

                        ui.label("Authentication:");
                        egui::ComboBox::from_id_salt("qc_auth")
                            .selected_text(auth_label(self.auth_method))
                            .show_ui(ui, |ui| {
                                for a in AUTH_CHOICES {
                                    ui.selectable_value(&mut self.auth_method, a, auth_label(a));
                                }
                            });
                        ui.end_row();

                        match self.auth_method {
                            AuthMethod::Password | AuthMethod::Auto => {
                                ui.label("Password:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.password)
                                        .password(true)
                                        .hint_text("leave empty to be prompted")
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                            }
                            AuthMethod::PublicKey => {
                                ui.label("Key file:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_file)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label("Passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.passphrase)
                                        .password(true)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                            }
                            _ => {}
                        }

                        ui.label("Credential ref:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.credential_ref)
                                .hint_text("optional, e.g. session key in the credential store")
                                .desired_width(280.0),
                        );
                        ui.end_row();
                    }
                });

            ui.add_space(4.0);
            ui.checkbox(&mut self.save_session, "Save session");
            if self.save_session {
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut self.session_name).desired_width(160.0));
                    ui.label("Folder:");
                    let choices = tree.folder_choices();
                    let current = self
                        .folder
                        .and_then(|f| {
                            choices
                                .iter()
                                .find(|(id, _)| *id == f)
                                .map(|(_, l)| l.clone())
                        })
                        .unwrap_or_else(|| "/ (root)".into());
                    egui::ComboBox::from_id_salt("qc_folder")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.folder, None, "/ (root)");
                            for (id, label) in choices {
                                ui.selectable_value(&mut self.folder, Some(id), label);
                            }
                        });
                });
            }

            if let Some(err) = &self.error {
                ui.colored_label(Color32::from_rgb(220, 80, 80), err);
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Connect").strong()).clicked() {
                    match self.validate(allow_mock) {
                        Ok(req) => {
                            result = Some(req);
                            close = true;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if resp.should_close() {
            close = true;
        }
        if close {
            self.open = false;
            self.password.clear();
            self.passphrase.clear();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_defaults_follow_protocol() {
        let mut s = QuickConnectState::default();
        assert_eq!(s.port, "22");
        s.set_protocol(ProtocolKind::Telnet);
        assert_eq!(s.port, "23");
        s.port = "2323".into();
        s.set_protocol(ProtocolKind::Ssh2);
        assert_eq!(s.port, "2323", "custom port is kept");
    }

    #[test]
    fn validation_requires_host_and_valid_port() {
        let mut s = QuickConnectState::default();
        assert!(s.validate(false).unwrap_err().contains("Hostname"));
        s.host = " example.com ".into();
        s.port = "70000".into();
        assert!(s.validate(false).unwrap_err().contains("Port"));
        s.port = "2222".into();
        let req = s.validate(false).unwrap();
        assert_eq!(req.host, "example.com");
        assert_eq!(req.port, 2222);
        assert_eq!(req.save_as, None);
    }

    #[test]
    fn mock_only_when_allowed_and_local_needs_no_host() {
        let mut s = QuickConnectState::default();
        s.set_protocol(ProtocolKind::Mock);
        assert!(s.validate(false).is_err());
        assert!(s.validate(true).is_ok());
        s.set_protocol(ProtocolKind::LocalShell);
        let req = s.validate(false).unwrap();
        assert_eq!(req.port, 0);
    }

    #[test]
    fn save_session_defaults_name_to_host() {
        let mut s = QuickConnectState {
            host: "r1.lab".into(),
            save_session: true,
            ..Default::default()
        };
        s.auth_method = AuthMethod::PublicKey;
        assert!(s.validate(false).unwrap_err().contains("Key file"));
        s.key_file = "~/.ssh/id_ed25519".into();
        let req = s.validate(false).unwrap();
        assert_eq!(req.save_as, Some(("r1.lab".into(), None)));
    }
}
