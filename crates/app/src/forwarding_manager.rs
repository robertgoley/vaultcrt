//! Dockable Forwarding Manager panel showing configured & active SSH port forwards
//! (-D SOCKS5, -L Local, -R Remote) across open SSH2 tabs with Start/Stop controls.

use eframe::egui::{self, Color32, RichText, Ui};
use uuid::Uuid;
use vaultcrt_core::config::{ForwardKind, PortForward, is_loopback_bind_host};

use crate::session_dialogs::non_loopback_warning_auth;

/// Live runtime status of a managed port forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardState {
    Running(String),
    Stopped,
    Error(String),
}

/// One port-forwarding entry tied to an open SSH2 tab.
#[derive(Clone, Debug)]
pub struct ManagedForward {
    pub id: Uuid,
    pub tab_id: Uuid,
    pub tab_title: String,
    pub rule: PortForward,
    pub state: ForwardState,
    /// Draft bind address typed into this row's "Add bind" field.
    pub add_bind_draft: String,
    /// Draft RFC 1929 username typed for a `-D` row (applied with "Set auth").
    pub socks_user_draft: String,
    /// Draft RFC 1929 password typed for a `-D` row (masked; blank keeps the current one).
    pub socks_pass_draft: String,
    /// Live connection counter of the running forward (set while running).
    pub active_conns: Option<vaultcrt_net::ssh::forward::ActiveConnCounter>,
}

impl ManagedForward {
    /// Live number of client connections, when this forward is running.
    pub fn active_connection_count(&self) -> Option<usize> {
        if !matches!(self.state, ForwardState::Running(_)) {
            return None;
        }
        self.active_conns.as_ref().map(|c| c.get())
    }
}

/// Action emitted by the Forwarding Manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardAction {
    Start(Uuid),
    Stop(Uuid),
    /// The user added another bind address for an existing forward (live tab only;
    /// saved session rules are edited in Session Properties).
    Added {
        tab_id: Uuid,
        id: Uuid,
    },
}

#[derive(Default)]
pub struct ForwardingManagerState {
    entries: Vec<ManagedForward>,
    /// Last "Add bind address" problem, shown under the table.
    notice: Option<String>,
    /// Connected SSH2 tabs, including those without forwards.
    tabs: Vec<(Uuid, String)>,
    /// Tab the forward shorthand adds to.
    pub add_target: Option<Uuid>,
    /// Draft forward shorthand.
    pub add_draft: String,
}

impl ForwardingManagerState {
    /// Registers all configured port forwards for an SSH2 tab, returning their assigned IDs.
    pub fn register_tab_forwards(
        &mut self,
        tab_id: Uuid,
        tab_title: &str,
        rules: &[PortForward],
    ) -> Vec<(Uuid, PortForward)> {
        self.remove_tab(tab_id);
        self.register_tab(tab_id, tab_title);
        let mut assigned = Vec::with_capacity(rules.len());
        // A comma-separated bind list (e.g. "127.0.0.1, ::1") becomes one managed
        // forward per bind address, so each can be started and stopped separately.
        for rule in rules.iter().flat_map(PortForward::expand_bind_hosts) {
            let id = Uuid::new_v4();
            self.entries.push(ManagedForward {
                id,
                tab_id,
                tab_title: tab_title.to_string(),
                rule: rule.clone(),
                state: ForwardState::Stopped,
                add_bind_draft: String::new(),
                socks_user_draft: rule.socks_username.clone().unwrap_or_default(),
                socks_pass_draft: String::new(),
                active_conns: None,
            });
            assigned.push((id, rule));
        }
        assigned
    }

    /// Records a connected SSH2 tab so forwards can be added to it.
    pub fn register_tab(&mut self, tab_id: Uuid, tab_title: &str) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.0 == tab_id) {
            t.1 = tab_title.to_string();
        } else {
            self.tabs.push((tab_id, tab_title.to_string()));
        }
    }

    /// Adds a stopped forward to a live tab. A non-loopback opt-in is never carried in.
    pub fn add_forward(&mut self, tab_id: Uuid, mut rule: PortForward) -> Result<Uuid, String> {
        let Some((_, title)) = self.tabs.iter().find(|t| t.0 == tab_id) else {
            return Err("choose a connected SSH session".into());
        };
        let title = title.clone();
        let bind = vaultcrt_core::config::normalize_bind_host(rule.bind_host_or_loopback());
        if self.entries.iter().any(|e| {
            e.tab_id == tab_id
                && e.rule.kind == rule.kind
                && e.rule.bind_port == rule.bind_port
                && vaultcrt_core::config::normalize_bind_host(e.rule.bind_host_or_loopback())
                    == bind
        }) {
            return Err("that forward is already listed".into());
        }
        rule.allow_non_loopback = false;
        let id = Uuid::new_v4();
        self.entries.push(ManagedForward {
            id,
            tab_id,
            tab_title: title,
            rule,
            state: ForwardState::Stopped,
            add_bind_draft: String::new(),
            socks_user_draft: String::new(),
            socks_pass_draft: String::new(),
            active_conns: None,
        });
        Ok(id)
    }

    fn add_forward_ui(&mut self, ui: &mut Ui) -> Option<ForwardAction> {
        if self.tabs.is_empty() {
            return None;
        }
        if !self.tabs.iter().any(|t| Some(t.0) == self.add_target) {
            self.add_target = self.tabs.first().map(|t| t.0);
        }
        let current = self
            .tabs
            .iter()
            .find(|t| Some(t.0) == self.add_target)
            .map(|t| t.1.clone())
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.label("Add forward to:");
            egui::ComboBox::from_id_salt("fwd_add_target")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for (id, title) in &self.tabs {
                        ui.selectable_value(&mut self.add_target, Some(*id), title);
                    }
                });
        });
        let rule = crate::shorthand_ui::forward_line(ui, &mut self.add_draft)?;
        let tab_id = self.add_target?;
        match self.add_forward(tab_id, rule) {
            Ok(id) => {
                self.notice = None;
                Some(ForwardAction::Added { tab_id, id })
            }
            Err(e) => {
                self.notice = Some(e);
                None
            }
        }
    }

    pub fn set_state(&mut self, forward_id: Uuid, state: ForwardState) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == forward_id) {
            if !matches!(state, ForwardState::Running(_)) {
                entry.active_conns = None;
            }
            entry.state = state;
        }
    }

    /// Attaches the live connection counter of a forward that just started.
    pub fn set_active_counter(
        &mut self,
        forward_id: Uuid,
        counter: vaultcrt_net::ssh::forward::ActiveConnCounter,
    ) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == forward_id) {
            entry.active_conns = Some(counter);
        }
    }

    /// True when at least one forward is running (used to refresh live counts).
    pub fn has_running(&self) -> bool {
        self.running_count() > 0
    }

    pub fn entries_mut(&mut self) -> &mut [ManagedForward] {
        &mut self.entries
    }

    pub fn get(&self, forward_id: Uuid) -> Option<&ManagedForward> {
        self.entries.iter().find(|e| e.id == forward_id)
    }

    pub fn entries(&self) -> &[ManagedForward] {
        &self.entries
    }

    pub fn running_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.state, ForwardState::Running(_)))
            .count()
    }

    pub fn remove_tab(&mut self, tab_id: Uuid) -> Vec<Uuid> {
        self.tabs.retain(|t| t.0 != tab_id);
        let mut removed = Vec::new();
        self.entries.retain(|e| {
            if e.tab_id == tab_id {
                removed.push(e.id);
                false
            } else {
                true
            }
        });
        removed
    }

    /// True when this entry is a `-L`/`-D` listener on a non-loopback bind address.
    pub fn shows_non_loopback_opt_in(entry: &ManagedForward) -> bool {
        entry.rule.kind != ForwardKind::Remote
            && entry
                .rule
                .bind_hosts()
                .iter()
                .any(|h| !is_loopback_bind_host(h))
    }

    /// Sets the non-loopback opt-in on a stopped/failed entry. Returns true if changed.
    /// Running forwards must be stopped first so the listener is never left exposed
    /// (or silently refused) out of sync with the checkbox.
    pub fn set_allow_non_loopback(&mut self, forward_id: Uuid, allow: bool) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| e.id == forward_id) else {
            return false;
        };
        if matches!(entry.state, ForwardState::Running(_)) {
            return false;
        }
        let changed = entry.rule.allow_non_loopback != allow;
        entry.rule.allow_non_loopback = allow;
        if changed && matches!(entry.state, ForwardState::Error(_)) {
            entry.state = ForwardState::Stopped;
        }
        changed
    }

    /// Adds a copy of forward `forward_id` bound to `bind_host` (one address or a
    /// comma-separated list) on the same tab, port, type and destination.
    ///
    /// The same port on a different bind address is allowed (e.g. `127.0.0.1:1080`
    /// and `::1:1080`); only an identical kind + bind address + port on the same tab
    /// is rejected. New entries start stopped and never inherit a non-loopback opt-in
    /// unless the source had one.
    pub fn add_bind_address(
        &mut self,
        forward_id: Uuid,
        bind_host: &str,
    ) -> Result<Vec<Uuid>, String> {
        let Some(index) = self.entries.iter().position(|e| e.id == forward_id) else {
            return Err("forward not found".into());
        };
        if bind_host.trim().is_empty() {
            return Err("enter a bind address".into());
        }
        let source = self.entries[index].clone();
        let mut added = Vec::new();
        let mut insert_at = index + 1;
        for host in vaultcrt_core::config::split_bind_hosts(bind_host) {
            let duplicate = self.entries.iter().any(|e| {
                e.tab_id == source.tab_id
                    && e.rule.kind == source.rule.kind
                    && e.rule.bind_port == source.rule.bind_port
                    && vaultcrt_core::config::normalize_bind_host(e.rule.bind_host_or_loopback())
                        == vaultcrt_core::config::normalize_bind_host(&host)
            });
            if duplicate {
                continue;
            }
            let mut rule = source.rule.clone();
            rule.bind_host = host.clone();
            if is_loopback_bind_host(&host) {
                rule.allow_non_loopback = false;
            }
            let id = Uuid::new_v4();
            self.entries.insert(
                insert_at,
                ManagedForward {
                    id,
                    tab_id: source.tab_id,
                    tab_title: source.tab_title.clone(),
                    rule,
                    state: ForwardState::Stopped,
                    add_bind_draft: String::new(),
                    socks_user_draft: source.rule.socks_username.clone().unwrap_or_default(),
                    socks_pass_draft: String::new(),
                    active_conns: None,
                },
            );
            insert_at += 1;
            added.push(id);
        }
        if added.is_empty() {
            return Err("that bind address is already listed for this port".into());
        }
        Ok(added)
    }

    /// Applies the RFC 1929 drafts of a stopped `-D` entry to its rule (live tab only).
    ///
    /// A blank username removes authentication. A blank password keeps the current
    /// password (transient or stored reference). Returns an error message on invalid input.
    pub fn apply_socks_auth(&mut self, forward_id: Uuid) -> Result<(), String> {
        let Some(entry) = self.entries.iter_mut().find(|e| e.id == forward_id) else {
            return Err("forward not found".into());
        };
        if entry.rule.kind != ForwardKind::Dynamic {
            return Err("SOCKS5 authentication only applies to -D forwards".into());
        }
        if matches!(entry.state, ForwardState::Running(_)) {
            return Err("stop this forward before changing SOCKS5 authentication".into());
        }
        let user = entry.socks_user_draft.trim().to_string();
        if user.is_empty() {
            entry.rule.clear_socks_auth();
            zeroize::Zeroize::zeroize(&mut entry.socks_pass_draft);
            entry.socks_pass_draft.clear();
            entry.state = ForwardState::Stopped;
            return Ok(());
        }
        if user.len() > 255 || entry.socks_pass_draft.len() > 255 {
            return Err("SOCKS5 username and password must be at most 255 bytes (RFC 1929)".into());
        }
        let has_existing = entry
            .rule
            .socks_password
            .as_ref()
            .is_some_and(|p| !p.is_empty())
            || entry
                .rule
                .socks_password_secret_ref
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
        if entry.socks_pass_draft.is_empty() && !has_existing {
            return Err("enter a SOCKS5 password".into());
        }
        entry.rule.socks_username = Some(user);
        if !entry.socks_pass_draft.is_empty() {
            entry.rule.socks_password =
                Some(zeroize::Zeroizing::new(entry.socks_pass_draft.clone()));
        }
        zeroize::Zeroize::zeroize(&mut entry.socks_pass_draft);
        entry.socks_pass_draft.clear();
        if matches!(entry.state, ForwardState::Error(_)) {
            entry.state = ForwardState::Stopped;
        }
        Ok(())
    }

    /// Renders the dockable Forwarding Manager panel.
    pub fn show(&mut self, ui: &mut Ui) -> Option<ForwardAction> {
        let mut action;
        ui.horizontal(|ui| {
            ui.heading("Forwarding Manager");
            ui.label(
                RichText::new(format!(
                    "({} running / {} total)",
                    self.running_count(),
                    self.entries.len()
                ))
                .small()
                .weak(),
            );
        });
        ui.separator();
        action = self.add_forward_ui(ui);

        if self.entries.is_empty() {
            ui.label(
                RichText::new(
                    "No SSH port forwards configured on open tabs. Add -D SOCKS5, -L, or -R rules in Edit Session.",
                )
                .small()
                .weak(),
            );
            return action;
        }

        let mut pending_add: Option<(Uuid, String)> = None;
        let mut pending_auth: Option<Uuid> = None;
        let mut warnings: Vec<&'static str> = Vec::new();
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("forwarding_manager_grid")
                .num_columns(6)
                .spacing([12.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("Session").strong());
                    ui.label(RichText::new("Rule").strong());
                    ui.label(RichText::new("Status").strong());
                    ui.label(RichText::new("Non-loopback").strong());
                    ui.label(RichText::new("Add bind address").strong());
                    ui.label(RichText::new("Control").strong());
                    ui.end_row();

                    for entry in &mut self.entries {
                        ui.label(&entry.tab_title);
                        ui.horizontal(|ui| {
                            ui.monospace(entry.rule.describe());
                            if entry.rule.socks_auth_configured() {
                                ui.label(RichText::new("Auth").small().weak()).on_hover_text(
                                    "This SOCKS5 listener requires RFC 1929 username/password authentication.",
                                );
                            }
                        });
                        match &entry.state {
                            ForwardState::Running(info) => {
                                let active = entry
                                    .active_conns
                                    .as_ref()
                                    .map(|c| format!("  Active: {}", c.get()))
                                    .unwrap_or_default();
                                ui.label(
                                    RichText::new(format!("Running ({info}){active}"))
                                        .color(Color32::from_rgb(90, 200, 120)),
                                )
                                .on_hover_text(
                                    "Active: client connections currently served by this forward.",
                                );
                            }
                            ForwardState::Stopped => {
                                ui.label(RichText::new("Stopped").weak());
                            }
                            ForwardState::Error(err) => {
                                ui.label(
                                    RichText::new(format!("Error: {err}"))
                                        .color(Color32::from_rgb(220, 90, 90)),
                                );
                            }
                        }
                        let running = matches!(entry.state, ForwardState::Running(_));
                        if Self::shows_non_loopback_opt_in(entry) {
                            let mut allow = entry.rule.allow_non_loopback;
                            let resp = ui
                                .add_enabled(!running, egui::Checkbox::new(&mut allow, "Allow"))
                                .on_hover_text(if running {
                                    "Stop this forward to change the non-loopback opt-in."
                                } else {
                                    "Allow this listener to bind a non-loopback address (off by default)."
                                });
                            if resp.changed() {
                                entry.rule.allow_non_loopback = allow;
                                if matches!(entry.state, ForwardState::Error(_)) {
                                    entry.state = ForwardState::Stopped;
                                }
                            }
                            if allow {
                                let w = non_loopback_warning_auth(
                                    entry.rule.kind,
                                    entry.rule.socks_auth_configured(),
                                );
                                if !warnings.contains(&w) {
                                    warnings.push(w);
                                }
                            }
                        } else {
                            ui.label("");
                        }
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut entry.add_bind_draft)
                                    .desired_width(110.0)
                                    .hint_text("e.g. ::1 or [::1]"),
                            );
                            if ui
                                .small_button("Add")
                                .on_hover_text(
                                    "Add this forward again on another local bind address (same port allowed on a different address). Applies to this live tab; edit Session Properties to save.",
                                )
                                .clicked()
                            {
                                pending_add =
                                    Some((entry.id, std::mem::take(&mut entry.add_bind_draft)));
                            }
                        });
                        match &entry.state {
                            ForwardState::Running(_) => {
                                if ui.small_button("Stop").clicked() {
                                    action = Some(ForwardAction::Stop(entry.id));
                                }
                            }
                            ForwardState::Stopped | ForwardState::Error(_) => {
                                if ui.small_button("Start").clicked() {
                                    action = Some(ForwardAction::Start(entry.id));
                                }
                            }
                        }
                        ui.end_row();
                        if entry.rule.kind == ForwardKind::Dynamic {
                            let running = matches!(entry.state, ForwardState::Running(_));
                            ui.label("");
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("SOCKS5 auth user").small().weak());
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut entry.socks_user_draft)
                                        .desired_width(90.0)
                                        .hint_text("(none)"),
                                );
                            });
                            let stored = entry
                                .rule
                                .socks_password_secret_ref
                                .as_deref()
                                .is_some_and(|r| !r.trim().is_empty())
                                || entry
                                    .rule
                                    .socks_password
                                    .as_ref()
                                    .is_some_and(|p| !p.is_empty());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Password").small().weak());
                                ui.add_enabled(
                                    !running,
                                    egui::TextEdit::singleline(&mut entry.socks_pass_draft)
                                        .password(true)
                                        .desired_width(110.0)
                                        .hint_text(if stored {
                                            "(stored in vault; blank to keep)"
                                        } else {
                                            "(none)"
                                        }),
                                );
                            });
                            if ui
                                .add_enabled(!running, egui::Button::new("Set auth").small())
                                .on_hover_text(if running {
                                    "Stop this forward to change SOCKS5 authentication."
                                } else {
                                    "Require RFC 1929 username/password for this SOCKS5 listener (live tab only; blank username removes authentication). Edit Session Properties to save."
                                })
                                .clicked()
                            {
                                pending_auth = Some(entry.id);
                            }
                            ui.label("");
                            ui.label("");
                            ui.end_row();
                        }
                    }
                });
        });
        for w in warnings {
            ui.label(
                RichText::new(w)
                    .small()
                    .color(Color32::from_rgb(230, 170, 60)),
            );
        }
        if let Some((id, draft)) = pending_add {
            match self.add_bind_address(id, &draft) {
                Ok(ids) => {
                    self.notice = None;
                    if let Some(tab_id) = self.get(id).map(|e| e.tab_id) {
                        action = Some(ForwardAction::Added { tab_id, id: ids[0] });
                    }
                }
                Err(e) => {
                    self.notice = Some(e);
                    if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
                        entry.add_bind_draft = draft;
                    }
                }
            }
        }
        if let Some(id) = pending_auth {
            match self.apply_socks_auth(id) {
                Ok(()) => self.notice = None,
                Err(e) => self.notice = Some(e),
            }
        }
        if let Some(notice) = &self.notice {
            ui.label(
                RichText::new(notice)
                    .small()
                    .color(Color32::from_rgb(220, 90, 90)),
            );
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultcrt_core::config::ForwardKind;

    #[test]
    fn forwarding_manager_tracks_state_transitions_and_tab_cleanup() {
        let mut mgr = ForwardingManagerState::default();
        let tab_a = Uuid::new_v4();
        let tab_b = Uuid::new_v4();
        let rules_a = vec![
            PortForward::default(),
            PortForward {
                kind: ForwardKind::Local,
                bind_host: "127.0.0.1".into(),
                bind_port: 8080,
                target_host: "intranet".into(),
                target_port: 80,
                enabled: true,
                allow_non_loopback: false,
                ..Default::default()
            },
        ];
        let assigned = mgr.register_tab_forwards(tab_a, "prod-jump", &rules_a);
        assert_eq!(assigned.len(), 2);
        assert_eq!(mgr.running_count(), 0);

        mgr.set_state(
            assigned[0].0,
            ForwardState::Running("127.0.0.1:1080".into()),
        );
        mgr.set_state(assigned[1].0, ForwardState::Error("address in use".into()));
        assert_eq!(mgr.running_count(), 1);
        assert!(matches!(
            mgr.get(assigned[1].0).unwrap().state,
            ForwardState::Error(_)
        ));

        mgr.register_tab_forwards(tab_b, "staging", &[PortForward::default()]);
        assert_eq!(mgr.entries().len(), 3);

        let removed = mgr.remove_tab(tab_a);
        assert_eq!(removed.len(), 2);
        assert_eq!(mgr.entries().len(), 1);
        assert_eq!(mgr.running_count(), 0);
    }
}

#[cfg(test)]
mod f04_tests {
    use super::*;
    use crate::session_dialogs::{ForwardRow, forward_row_shows_non_loopback_opt_in};

    fn fwd(kind: ForwardKind, bind: &str, port: u16) -> PortForward {
        PortForward {
            kind,
            bind_host: bind.into(),
            bind_port: port,
            target_host: "localhost".into(),
            target_port: 80,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        }
    }

    #[test]
    fn manager_supports_multiple_bind_ips_and_non_loopback_opt_in() {
        let mut mgr = ForwardingManagerState::default();
        let tab = Uuid::new_v4();
        // A comma-separated list registers one entry per bind address.
        let assigned = mgr.register_tab_forwards(
            tab,
            "jump",
            &[
                fwd(ForwardKind::Dynamic, "127.0.0.1, ::1", 1080),
                fwd(ForwardKind::Local, "127.0.0.1", 8080),
                fwd(ForwardKind::Remote, "127.0.0.1", 9000),
            ],
        );
        assert_eq!(assigned.len(), 4);
        let binds: Vec<_> = mgr
            .entries()
            .iter()
            .map(|e| e.rule.bind_host.clone())
            .collect();
        assert_eq!(binds, vec!["127.0.0.1", "::1", "127.0.0.1", "127.0.0.1"]);

        // Same port on another local IP is allowed.
        let socks_v4 = assigned[0].0;
        let added = mgr.add_bind_address(socks_v4, "127.0.0.2").unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(mgr.entries().len(), 5);
        // Identical kind + bind + port is rejected.
        assert!(mgr.add_bind_address(socks_v4, "::1").is_err());
        // Comma list adds several.
        let local = assigned[2].0;
        assert_eq!(
            mgr.add_bind_address(local, "::1, 127.0.0.5").unwrap().len(),
            2
        );
        // Remote forwards can also get extra bind addresses.
        let remote = assigned[3].0;
        assert_eq!(
            mgr.add_bind_address(remote, "192.168.1.5").unwrap().len(),
            1
        );

        // Non-loopback opt-in toggle.
        let lan = mgr.add_bind_address(socks_v4, "0.0.0.0").unwrap()[0];
        let entry = mgr.get(lan).unwrap().clone();
        assert!(ForwardingManagerState::shows_non_loopback_opt_in(&entry));
        assert!(entry.rule.needs_non_loopback_opt_in());
        assert!(!ForwardingManagerState::shows_non_loopback_opt_in(
            mgr.get(socks_v4).unwrap()
        ));
        mgr.set_state(lan, ForwardState::Error("refused".into()));
        assert!(mgr.set_allow_non_loopback(lan, true));
        let entry = mgr.get(lan).unwrap();
        assert!(entry.rule.allow_non_loopback);
        assert!(!entry.rule.needs_non_loopback_opt_in());
        assert_eq!(entry.state, ForwardState::Stopped);
        // Running forwards cannot change the opt-in underneath the listener.
        mgr.set_state(lan, ForwardState::Running("0.0.0.0:1080".into()));
        assert!(!mgr.set_allow_non_loopback(lan, false));
        assert!(mgr.get(lan).unwrap().rule.allow_non_loopback);

        // Renders without panicking.
        let ctx = egui::Context::default();
        for _ in 0..2 {
            let mut o = ctx.run_ui(Default::default(), |ui| {
                mgr.show(ui);
            });
            o.textures_delta.clear();
        }
    }

    #[test]
    fn session_properties_rows_keep_multi_bind_and_opt_in() {
        let row = ForwardRow {
            bind_host: " 127.0.0.1 , [::1] ".into(),
            bind_port: "1080".into(),
            ..Default::default()
        };
        assert!(!forward_row_shows_non_loopback_opt_in(&row));
        let f = row.to_forward(0).unwrap();
        let expanded = f.expand_bind_hosts();
        assert_eq!(expanded.len(), 2);
        assert_eq!(expanded[1].bind_host, "::1");

        let mut lan = ForwardRow {
            bind_host: "127.0.0.1, 0.0.0.0".into(),
            bind_port: "1080".into(),
            allow_non_loopback: true,
            ..Default::default()
        };
        assert!(forward_row_shows_non_loopback_opt_in(&lan));
        let saved = lan.to_forward(0).unwrap().expand_bind_hosts();
        assert_eq!(saved.len(), 2);
        assert!(saved.iter().all(|f| f.allow_non_loopback));
        // Round-trips through the form row.
        assert!(ForwardRow::from_forward(&saved[1]).allow_non_loopback);

        // The opt-in is dropped when it does not apply (loopback-only or -R).
        lan.bind_host = "127.0.0.1".into();
        assert!(!lan.to_forward(0).unwrap().allow_non_loopback);
        lan.bind_host = "0.0.0.0".into();
        lan.kind = ForwardKind::Remote;
        lan.target_host = "localhost".into();
        lan.target_port = "22".into();
        assert!(!forward_row_shows_non_loopback_opt_in(&lan));
        assert!(!lan.to_forward(0).unwrap().allow_non_loopback);
    }

    #[test]
    fn session_form_saves_comma_bind_list_as_separate_forwards() {
        use crate::session_dialogs::SessionForm;
        use vaultcrt_core::config::SessionOverride;
        let mut f = SessionForm {
            name: "proxy".into(),
            host: "jump.example".into(),
            ..Default::default()
        };
        f.forwards.push(ForwardRow {
            bind_host: "127.0.0.1, ::1".into(),
            bind_port: "1080".into(),
            ..Default::default()
        });
        f.forwards.push(ForwardRow {
            kind: ForwardKind::Local,
            bind_host: "192.168.1.5".into(),
            bind_port: "8080".into(),
            target_host: "intranet".into(),
            target_port: "80".into(),
            allow_non_loopback: true,
            ..Default::default()
        });
        f.forwards.push(ForwardRow {
            kind: ForwardKind::Local,
            bind_host: "192.168.1.6".into(),
            bind_port: "8080".into(),
            target_host: "intranet".into(),
            target_port: "80".into(),
            ..Default::default()
        });
        let (_, o) = f.to_overrides(&SessionOverride::default()).unwrap();
        let fw = o.forwards.clone().unwrap();
        let binds: Vec<_> = fw.iter().map(|r| r.bind_host.as_str()).collect();
        assert_eq!(
            binds,
            vec!["127.0.0.1", "::1", "192.168.1.5", "192.168.1.6"]
        );
        assert!(
            fw.iter()
                .all(|r| r.bind_port == fw[0].bind_port || r.bind_port == 8080)
        );
        assert!(fw[2].allow_non_loopback);
        assert!(!fw[3].allow_non_loopback);
        let text = toml::to_string(&o).unwrap();
        let back: SessionOverride = toml::from_str(&text).unwrap();
        assert_eq!(back.forwards.as_deref(), Some(fw.as_slice()));
    }
}

#[cfg(test)]
mod shorthand_tests {
    use super::*;

    #[test]
    fn live_tab_accepts_shorthand_forward_without_opt_in() {
        let mut mgr = ForwardingManagerState::default();
        let tab = Uuid::new_v4();
        let mut rule = vaultcrt_core::shorthand::parse_forward("D 0.0.0.0:1080").unwrap();
        assert!(mgr.add_forward(tab, rule.clone()).is_err());
        mgr.register_tab(tab, "live");
        rule.allow_non_loopback = true;
        let id = mgr.add_forward(tab, rule.clone()).unwrap();
        let e = mgr.get(id).unwrap();
        assert_eq!(e.state, ForwardState::Stopped);
        assert!(e.rule.needs_non_loopback_opt_in());
        assert!(mgr.add_forward(tab, rule.clone()).is_err());
        mgr.remove_tab(tab);
        assert!(mgr.add_forward(tab, rule).is_err());
    }
}
