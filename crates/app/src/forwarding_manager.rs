//! Dockable Forwarding Manager panel showing configured & active SSH port forwards
//! (-D SOCKS5, -L Local, -R Remote) across open SSH2 tabs with Start/Stop controls.

use eframe::egui::{self, Color32, RichText, Ui};
use uuid::Uuid;
use vaultcrt_core::config::PortForward;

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
}

/// Action emitted when the user clicks Start or Stop in the Forwarding Manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAction {
    Start(Uuid),
    Stop(Uuid),
}

#[derive(Default)]
pub struct ForwardingManagerState {
    entries: Vec<ManagedForward>,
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
        let mut assigned = Vec::with_capacity(rules.len());
        for rule in rules {
            let id = Uuid::new_v4();
            self.entries.push(ManagedForward {
                id,
                tab_id,
                tab_title: tab_title.to_string(),
                rule: rule.clone(),
                state: ForwardState::Stopped,
            });
            assigned.push((id, rule.clone()));
        }
        assigned
    }

    pub fn set_state(&mut self, forward_id: Uuid, state: ForwardState) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == forward_id) {
            entry.state = state;
        }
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

    /// Renders the dockable Forwarding Manager panel.
    pub fn show(&self, ui: &mut Ui) -> Option<ForwardAction> {
        let mut action = None;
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

        if self.entries.is_empty() {
            ui.label(
                RichText::new(
                    "No SSH port forwards configured on open tabs. Add -D SOCKS5, -L, or -R rules in Edit Session.",
                )
                .small()
                .weak(),
            );
            return None;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("forwarding_manager_grid")
                .num_columns(4)
                .spacing([12.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("Session").strong());
                    ui.label(RichText::new("Rule").strong());
                    ui.label(RichText::new("Status").strong());
                    ui.label(RichText::new("Control").strong());
                    ui.end_row();

                    for entry in &self.entries {
                        ui.label(&entry.tab_title);
                        ui.monospace(entry.rule.describe());
                        match &entry.state {
                            ForwardState::Running(info) => {
                                ui.label(
                                    RichText::new(format!("Running ({info})"))
                                        .color(Color32::from_rgb(90, 200, 120)),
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
                    }
                });
        });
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
