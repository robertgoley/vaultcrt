//! Host-key TOFU verification modal and per-hop credential prompt modal.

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

/// A jump hop (or destination) paused until the user supplies its password / passphrase.
pub struct PendingHopAuth {
    pub tab_id: uuid::Uuid,
    pub challenge: vaultcrt_net::ssh::session::HopAuthChallenge,
    pub input: String,
    pub reply: tokio::sync::oneshot::Sender<Option<String>>,
}

/// Draws the per-hop credential prompt. Returns Some(Some(secret)) on OK, Some(None) on cancel.
pub fn show_hop_auth_modal(
    ctx: &egui::Context,
    pending: &mut PendingHopAuth,
) -> Option<Option<String>> {
    use vaultcrt_net::ssh::session::HopAuthKind;
    let c = &pending.challenge;
    let mut result = None;
    let label = match c.kind {
        HopAuthKind::Password => "Password",
        HopAuthKind::Passphrase => "Key passphrase",
    };
    let resp = egui::Modal::new(egui::Id::NULL.with("hop_auth_prompt")).show(ctx, |ui| {
        ui.set_width(400.0);
        ui.heading(c.label());
        let target = format!("{}@{}:{}", c.username, c.host, c.port);
        match &c.session_name {
            Some(name) => ui.label(format!("{target}  (session: {name})")),
            None => ui.label(target),
        };
        if c.is_destination {
            ui.label("Enter the credentials for the destination session.");
        } else {
            ui.label("This jump host has no saved credentials of its own.");
        }
        if c.retry {
            ui.colored_label(
                Color32::from_rgb(220, 90, 90),
                "Authentication failed. Try again.",
            );
        }
        ui.label(label);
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
    if result.is_some() {
        use zeroize::Zeroize;
        pending.input.zeroize();
    }
    result
}
