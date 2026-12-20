//! Host-key TOFU verification modal and credential prompt modal.

use eframe::egui::{self, Color32, RichText};
use vaultcrt_net::ssh::session::{HostKeyChallenge, HostKeyDecision, HostKeyIssue};

/// One pending host-key challenge plus the reply channel that resumes the SSH handshake.
pub struct PendingHostKey {
    pub tab_id: uuid::Uuid,
    pub challenge: HostKeyChallenge,
    pub reply: std::sync::mpsc::Sender<HostKeyDecision>,
}

impl PendingHostKey {
    /// Answer and resume the handshake.
    pub fn answer(&self, decision: HostKeyDecision) {
        let _ = self.reply.send(decision);
    }
}

/// Draws the host-key modal; returns the chosen decision, if any.
pub fn show_host_key_modal(
    ctx: &egui::Context,
    pending: &PendingHostKey,
) -> Option<HostKeyDecision> {
    let c = &pending.challenge;
    let mut decision = None;
    let resp = egui::Modal::new(egui::Id::NULL.with("host_key_prompt")).show(ctx, |ui| {
        ui.set_width(480.0);
        match &c.issue {
            HostKeyIssue::Unknown => {
                ui.heading("Unknown Host Key");
                ui.label(format!(
                    "The authenticity of host {}:{} can't be established.",
                    c.host, c.port
                ));
            }
            HostKeyIssue::Changed { .. } => {
                ui.label(
                    RichText::new("WARNING: HOST KEY HAS CHANGED!")
                        .color(Color32::from_rgb(230, 70, 70))
                        .strong()
                        .size(18.0),
                );
                ui.label(format!(
                    "The host key for {}:{} does not match the key recorded in known_hosts. \
                     This may indicate a man-in-the-middle attack, or the server may have been reinstalled.",
                    c.host, c.port
                ));
            }
        }
        ui.add_space(6.0);
        egui::Grid::new("host_key_details").num_columns(2).show(ui, |ui| {
            ui.label("Host:");
            ui.label(format!("{}:{}", c.host, c.port));
            ui.end_row();
            ui.label("Key algorithm:");
            ui.label(&c.algorithm);
            ui.end_row();
            ui.label("SHA-256 fingerprint:");
            ui.label(RichText::new(&c.fingerprint_sha256).monospace());
            ui.end_row();
            if let HostKeyIssue::Changed { previous } = &c.issue {
                for k in previous {
                    ui.label("Recorded key:");
                    ui.label(RichText::new(format!("{} {}", k.algorithm, k.fingerprint)).monospace());
                    ui.end_row();
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Accept && Save").clicked() {
                decision = Some(HostKeyDecision::AcceptAndSave);
            }
            if ui.button("Accept Once").clicked() {
                decision = Some(HostKeyDecision::AcceptOnce);
            }
            if ui.button("Reject").clicked() {
                decision = Some(HostKeyDecision::Reject);
            }
        });
    });
    if resp.should_close() && decision.is_none() {
        decision = Some(HostKeyDecision::Reject);
    }
    decision
}

/// What secret a credential prompt asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Password,
    KeyPassphrase,
}

/// A connection paused until the user supplies a password / key passphrase.
pub struct PendingCredential {
    pub tab_id: uuid::Uuid,
    pub title: String,
    pub kind: PromptKind,
    pub input: String,
    pub reply: tokio::sync::oneshot::Sender<Option<String>>,
}

/// Draws the credential prompt. Returns Some(Some(secret)) on OK, Some(None) on cancel.
pub fn show_credential_modal(
    ctx: &egui::Context,
    pending: &mut PendingCredential,
) -> Option<Option<String>> {
    let mut result = None;
    let label = match pending.kind {
        PromptKind::Password => "Password",
        PromptKind::KeyPassphrase => "Key passphrase",
    };
    let resp = egui::Modal::new(egui::Id::NULL.with("credential_prompt")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.heading(format!("{label} for {}", pending.title));
        let edit = ui.add(
            egui::TextEdit::singleline(&mut pending.input)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        edit.request_focus();
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.horizontal(|ui| {
            if ui.button("OK").clicked() || enter {
                result = Some(Some(pending.input.clone()));
            }
            if ui.button("Cancel").clicked() {
                result = Some(None);
            }
        });
    });
    if resp.should_close() && result.is_none() {
        result = Some(None);
    }
    result
}
