//! Shared widgets for the shorthand configuration UI. Parsing lives in
//! `vaultcrt_core::shorthand`; these widgets show a parsed preview or an error and only
//! hand back a value once the user applies it.

use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;
use vaultcrt_core::config::{
    JumpHostEntry, LogonAction, PortForward, SessionConfig, SessionOverride, SessionTree,
    expand_log_template,
};
use vaultcrt_core::shorthand::{
    self as sh, AlgKind, EnvironmentConfig, Preset, SshAlgorithms, SshCommand, Target, ValueSource,
};

const OK: Color32 = Color32::from_rgb(120, 200, 140);
const ERR: Color32 = Color32::from_rgb(220, 90, 90);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);

pub fn ok_label(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).small().color(OK));
}

pub fn err_label(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).small().color(ERR));
}

pub fn warn_label(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).small().color(WARN));
}

/// One-line input with a live preview and an apply button (or Enter). Returns the parsed
/// value and clears the input when applied.
pub fn shorthand_line<T>(
    ui: &mut egui::Ui,
    input: &mut String,
    hint: &str,
    button: &str,
    parse: impl Fn(&str) -> Result<T, String>,
    preview: impl Fn(&mut egui::Ui, &T),
) -> Option<T> {
    let mut clicked = false;
    let mut entered = false;
    let mut parsed = None;
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(input)
                .hint_text(hint)
                .desired_width(260.0),
        );
        entered = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if !input.trim().is_empty() {
            parsed = Some(parse(input));
        }
        let valid = matches!(parsed, Some(Ok(_)));
        clicked = ui.add_enabled(valid, egui::Button::new(button)).clicked();
    });
    match parsed {
        Some(Ok(v)) => {
            preview(ui, &v);
            if clicked || entered {
                input.clear();
                return Some(v);
            }
        }
        Some(Err(e)) => err_label(ui, e),
        None => {}
    }
    None
}

/// 1. `[user@]host[:port]`.
pub fn target_line(ui: &mut egui::Ui, input: &mut String) -> Option<Target> {
    shorthand_line(
        ui,
        input,
        "[user@]host[:port]",
        "Apply target",
        sh::parse_target,
        |ui, t| ok_label(ui, t.preview()),
    )
}

/// 2. Forward shorthand.
pub fn forward_line(ui: &mut egui::Ui, input: &mut String) -> Option<PortForward> {
    shorthand_line(
        ui,
        input,
        "L 8080:intranet:80  |  R 9000:localhost:9001  |  D 1080",
        "Add forward",
        sh::parse_forward,
        |ui, f| {
            if f.needs_non_loopback_opt_in() {
                warn_label(ui, sh::forward_preview(f));
            } else {
                ok_label(ui, sh::forward_preview(f));
            }
        },
    )
}

/// 3. Jump chain.
pub fn jump_chain_line(
    ui: &mut egui::Ui,
    input: &mut String,
    tree: &SessionTree,
    editing_id: Option<Uuid>,
) -> Option<Vec<JumpHostEntry>> {
    shorthand_line(
        ui,
        input,
        "ops@jump1:2222, jump2  (or none)",
        "Set chain",
        |s| sh::parse_jump_chain(s, tree, editing_id),
        |ui, hops| {
            if hops.is_empty() {
                ok_label(ui, "No jump hosts");
            }
            for (i, h) in hops.iter().enumerate() {
                let text = match h {
                    JumpHostEntry::Session { session_id } => format!(
                        "{}. saved session {}",
                        i + 1,
                        tree.node_path(*session_id).unwrap_or_default()
                    ),
                    JumpHostEntry::Spec { spec } => format!("{}. {spec}", i + 1),
                };
                ok_label(ui, text);
            }
            ui.small("Outermost hop first. Each hop uses its own credentials.");
        },
    )
}

/// 7. Logon action one-liner.
pub fn logon_line(ui: &mut egui::Ui, input: &mut String) -> Option<LogonAction> {
    // Never keep a secret typed after secret: on screen.
    if let Some((_, send)) = input.split_once("=>") {
        let s = send.trim();
        if s.len() > 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("secret:") {
            let mut cleaned = input[..input.len() - send.len()].to_string();
            cleaned.push_str(" secret:");
            zeroize::Zeroize::zeroize(input);
            *input = cleaned;
            ui.data_mut(|d| d.insert_temp(egui::Id::NULL.with("logon_secret_stripped"), true));
        }
    }
    let flag = egui::Id::NULL.with("logon_secret_stripped");
    let out = shorthand_line(
        ui,
        input,
        r"expect => send   e.g. login: => admin\r",
        "Add step",
        sh::parse_logon_action,
        |ui, a| {
            let expect = if a.expect.is_empty() {
                "(immediately)"
            } else {
                a.expect.as_str()
            };
            if a.hide_echo {
                ok_label(
                    ui,
                    format!(
                        "Expect {expect}, then a hidden send. Enter the secret in the step's masked Send field; it is stored in the credential store."
                    ),
                );
            } else if sh::logon_looks_secret(a) {
                warn_label(
                    ui,
                    "This looks like a password prompt. Use secret: so the value is not stored in plain text.",
                );
            } else {
                ok_label(ui, format!("Expect {expect}, send {}", a.send));
            }
        },
    );
    if ui.data(|d| d.get_temp::<bool>(flag)).unwrap_or(false) {
        if input.is_empty() {
            ui.data_mut(|d| d.remove::<bool>(flag));
        } else {
            warn_label(
                ui,
                "Text after secret: was discarded. Secrets are entered in the masked Send field.",
            );
        }
    }
    out
}

/// 8. Environment shorthand.
pub fn environment_line(ui: &mut egui::Ui, input: &mut String) -> Option<EnvironmentConfig> {
    shorthand_line(
        ui,
        input,
        "NAME=VALUE OTHER=value",
        "Set variables",
        sh::parse_environment,
        |ui, e| {
            for (k, v) in &e.set {
                ok_label(ui, format!("{k} = {v}"));
            }
            for w in sh::secretish_env_warnings(e) {
                warn_label(ui, w);
            }
        },
    )
}

/// Draft state of the paste-an-ssh-command input.
#[derive(Clone, Debug, Default)]
pub struct SshCommandDraft {
    pub text: String,
    pub enable_forward_agent: bool,
}

/// Preview of a parsed ssh command, with the agent-forwarding opt-in and ignored options.
pub fn ssh_command_preview(
    ui: &mut egui::Ui,
    cmd: &SshCommand,
    tree: &SessionTree,
    enable_forward_agent: &mut bool,
) {
    for line in cmd.preview(tree) {
        ok_label(ui, line);
    }
    if cmd.wants_forward_agent {
        warn_label(
            ui,
            "This command asks for SSH agent forwarding (-A). It stays off unless you enable it here.",
        );
        ui.checkbox(
            enable_forward_agent,
            "Enable agent forwarding for this session",
        );
        if *enable_forward_agent {
            warn_label(
                ui,
                "Warning: the remote host can use your local SSH agent while the session is open.",
            );
        }
    }
    for w in &cmd.warnings {
        warn_label(ui, w);
    }
    if !cmd.ignored.is_empty() {
        warn_label(ui, format!("Not applied: {}", cmd.ignored.join(", ")));
    }
}

/// 4. Paste an ssh command. Returns the overrides when applied.
pub fn ssh_command_ui(
    ui: &mut egui::Ui,
    draft: &mut SshCommandDraft,
    tree: &SessionTree,
    button: &str,
) -> Option<SessionOverride> {
    let resp = ui.add(
        egui::TextEdit::singleline(&mut draft.text)
            .hint_text("ssh -J ops@bastion -p 2222 -i ~/.ssh/id_ed25519 deploy@app")
            .desired_width(f32::INFINITY),
    );
    if resp.changed() {
        draft.enable_forward_agent = false;
    }
    if draft.text.trim().is_empty() {
        return None;
    }
    match sh::parse_ssh_command(&draft.text, tree) {
        Ok(cmd) => {
            ssh_command_preview(ui, &cmd, tree, &mut draft.enable_forward_agent);
            if ui.button(button).clicked() {
                let o = cmd.to_overrides(draft.enable_forward_agent);
                *draft = SshCommandDraft::default();
                return Some(o);
            }
        }
        Err(e) => err_label(ui, e),
    }
    None
}

/// 5. Preset picker with preview and warning.
pub fn preset_picker(ui: &mut egui::Ui, choice: &mut Option<Preset>, salt: &str) {
    ui.horizontal(|ui| {
        ui.label("Preset:");
        egui::ComboBox::from_id_salt(salt)
            .selected_text(choice.map(Preset::label).unwrap_or("(none)"))
            .width(200.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(choice, None, "(none)");
                for p in Preset::ALL {
                    ui.selectable_value(choice, Some(p), p.label());
                }
            });
    });
    if let Some(p) = *choice {
        ok_label(ui, p.description());
        if let Some(w) = p.warning() {
            warn_label(ui, w);
        }
    }
}

/// 9. Algorithm preset choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgPreset {
    Inherit,
    Modern,
    Legacy,
    Custom,
}

pub fn alg_preset(
    legacy: Option<bool>,
    custom: &Option<SshAlgorithms>,
    custom_open: bool,
) -> AlgPreset {
    if custom_open || custom.as_ref().is_some_and(|c| !c.is_empty()) {
        return AlgPreset::Custom;
    }
    match legacy {
        None => AlgPreset::Inherit,
        Some(false) => AlgPreset::Modern,
        Some(true) => AlgPreset::Legacy,
    }
}

fn alg_label(p: AlgPreset) -> &'static str {
    match p {
        AlgPreset::Inherit => "Inherit",
        AlgPreset::Modern => "Modern (default)",
        AlgPreset::Legacy => "Legacy allowed",
        AlgPreset::Custom => "Custom list",
    }
}

/// Selects an algorithm preset on the form fields.
pub fn set_alg_preset(
    p: AlgPreset,
    legacy: &mut Option<bool>,
    custom: &mut Option<SshAlgorithms>,
    inherited: &SessionConfig,
) {
    // An explicit preset must also clear an inherited custom list.
    let clear = || (!inherited.ssh_algorithms.is_empty()).then(SshAlgorithms::default);
    match p {
        AlgPreset::Inherit => {
            *legacy = None;
            *custom = None;
        }
        AlgPreset::Modern => {
            *legacy = Some(false);
            *custom = clear();
        }
        AlgPreset::Legacy => {
            *legacy = Some(true);
            *custom = clear();
        }
        AlgPreset::Custom => {
            let allow = legacy.unwrap_or(inherited.allow_legacy_ssh_algorithms);
            *legacy = Some(allow);
            *custom = Some(SshAlgorithms {
                ciphers: AlgKind::Ciphers
                    .resolve("", allow)
                    .unwrap_or_default()
                    .join(","),
                ..SshAlgorithms::default()
            });
        }
    }
}

pub fn algorithm_ui(
    ui: &mut egui::Ui,
    legacy: &mut Option<bool>,
    custom: &mut Option<SshAlgorithms>,
    custom_open: &mut bool,
    inherited: &SessionConfig,
) {
    let current = alg_preset(*legacy, custom, *custom_open);
    let inh = if !inherited.ssh_algorithms.is_empty() {
        AlgPreset::Custom
    } else if inherited.allow_legacy_ssh_algorithms {
        AlgPreset::Legacy
    } else {
        AlgPreset::Modern
    };
    let label = |p: AlgPreset| {
        if p == AlgPreset::Inherit {
            format!("Inherit ({})", alg_label(inh))
        } else {
            alg_label(p).to_string()
        }
    };
    let mut chosen = current;
    ui.horizontal(|ui| {
        ui.label("SSH algorithms:");
        egui::ComboBox::from_id_salt("sf_alg_preset")
            .selected_text(label(current))
            .width(200.0)
            .show_ui(ui, |ui| {
                for p in [
                    AlgPreset::Inherit,
                    AlgPreset::Modern,
                    AlgPreset::Legacy,
                    AlgPreset::Custom,
                ] {
                    ui.selectable_value(&mut chosen, p, label(p));
                }
            });
    });
    if chosen != current {
        set_alg_preset(chosen, legacy, custom, inherited);
        *custom_open = chosen == AlgPreset::Custom;
    }
    if chosen == AlgPreset::Custom && custom.is_none() {
        *custom = Some(SshAlgorithms::default());
    }
    let effective = if chosen == AlgPreset::Inherit {
        inh
    } else {
        chosen
    };
    if effective == AlgPreset::Legacy {
        warn_label(
            ui,
            "Legacy algorithms (CBC ciphers, DSA, SHA-1) are offered. Use only for old devices that need them.",
        );
    } else {
        ui.label(
            RichText::new("Modern algorithms only by default. Choose Legacy allowed only for legacy switches/appliances that need CBC ciphers, DSA, or SHA-1.")
                .small()
                .weak(),
        );
    }
    if chosen == AlgPreset::Custom
        && let Some(c) = custom.as_mut()
    {
        let mut allow = legacy.unwrap_or(inherited.allow_legacy_ssh_algorithms);
        if ui
            .checkbox(&mut allow, "Allow legacy algorithms in the custom list")
            .changed()
        {
            *legacy = Some(allow);
        }
        ui.small("Comma-separated names. +append, -remove, ^prepend. Empty keeps the preset list.");
        for k in AlgKind::ALL {
            ui.horizontal(|ui| {
                ui.label(format!("{}:", k.label()));
                ui.add(
                    egui::TextEdit::singleline(c.get_mut(k))
                        .hint_text("preset list")
                        .desired_width(280.0),
                )
                .on_hover_text(k.modern().join("\n"));
            });
            if !c.get(k).is_empty() {
                match k.resolve(c.get(k), allow) {
                    Ok(list) => ok_label(ui, list.join(", ")),
                    Err(e) => err_label(ui, e),
                }
            }
        }
    }
}

/// 10. Log filename template builder.
pub fn log_template_builder(
    ui: &mut egui::Ui,
    template: &mut String,
    inherited: Option<&str>,
    host: &str,
    name: &str,
) {
    ui.horizontal_wrapped(|ui| {
        for (tok, desc) in sh::LOG_TOKENS {
            if ui.small_button(tok).on_hover_text(desc).clicked() {
                if template.is_empty()
                    && let Some(i) = inherited
                {
                    *template = i.to_string();
                }
                template.push_str(tok);
            }
        }
    });
    let shown = if template.trim().is_empty() {
        inherited.unwrap_or("")
    } else {
        template.trim()
    };
    if shown.is_empty() {
        ui.small(format!(
            "Default: <config-dir>/logs/{}",
            expand_log_template("%S-%Y%M%D-%h%m%s.log", host, name).display()
        ));
        return;
    }
    let path = expand_log_template(shown, host, name);
    ok_label(ui, format!("Preview: {}", path.display()));
    let unknown = sh::unknown_log_tokens(shown);
    if !unknown.is_empty() {
        warn_label(
            ui,
            format!("Unknown tokens kept as-is: {}", unknown.join(" ")),
        );
    }
}

/// 11. Effective-value viewer. Returns the key to reset to inherited, if clicked.
pub fn effective_values_ui(
    ui: &mut egui::Ui,
    tree: &SessionTree,
    parent: Option<Uuid>,
    own: &SessionOverride,
    can_reset: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    let mut reset = None;
    ui.small("Resolved settings and where each comes from. Reset to inherited applies when you press OK.");
    egui::Grid::new("effective_values_grid")
        .num_columns(4)
        .striped(true)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.strong("Setting");
            ui.strong("Value");
            ui.strong("Source");
            ui.label("");
            ui.end_row();
            for row in sh::effective_values(tree, parent, own) {
                ui.label(row.key);
                ui.scope(|ui| {
                    ui.set_max_width(200.0);
                    ui.add(egui::Label::new(row.value.as_str()).truncate())
                        .on_hover_text(row.value.as_str());
                });
                ui.label(row.source.label());
                if row.source == ValueSource::Session && can_reset(row.key) {
                    if ui.small_button("Reset to inherited").clicked() {
                        reset = Some(row.key);
                    }
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
    reset
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quick_connect::QuickConnectState;
    use crate::session_dialogs::{DialogOutcome, SessionDialog, SessionForm, show_dialog};
    use vaultcrt_core::config::SessionNode;
    use vaultcrt_core::traits::{AuthMethod, Emulation, ProtocolKind};

    fn texts(shape: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
        match shape {
            egui::Shape::Text(t) => out.push((t.galley.text().to_string(), t.pos)),
            egui::Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
            _ => {}
        }
    }

    struct Gui {
        ctx: egui::Context,
        last: Vec<(String, egui::Pos2)>,
    }

    impl Gui {
        fn new() -> Self {
            Self {
                ctx: egui::Context::default(),
                last: Vec::new(),
            }
        }

        fn frame<T>(
            &mut self,
            events: Vec<egui::Event>,
            f: &mut impl FnMut(&mut egui::Ui) -> T,
        ) -> T {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1400.0, 4000.0),
                )),
                events,
                ..Default::default()
            };
            let mut r = None;
            let mut out = self.ctx.run_ui(input, |ui| r = Some(f(ui)));
            self.last.clear();
            for cs in &out.shapes {
                texts(&cs.shape, &mut self.last);
            }
            out.textures_delta.clear();
            r.unwrap()
        }

        fn settle<T>(&mut self, f: &mut impl FnMut(&mut egui::Ui) -> T) {
            for _ in 0..3 {
                self.frame(vec![], f);
            }
        }

        fn has(&self, part: &str) -> bool {
            self.last.iter().any(|(t, _)| t.contains(part))
        }

        fn click<T>(&mut self, label: &str, f: &mut impl FnMut(&mut egui::Ui) -> T) -> Vec<T> {
            self.settle(f);
            let pos = self
                .last
                .iter()
                .find(|(t, _)| t == label)
                .map(|(_, p)| *p + egui::vec2(4.0, 4.0))
                .unwrap_or_else(|| panic!("missing {label}: {:?}", self.last));
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            vec![
                self.frame(vec![egui::Event::PointerMoved(pos)], f),
                self.frame(vec![button(true)], f),
                self.frame(vec![button(false)], f),
                self.frame(vec![], f),
            ]
        }
    }

    fn tree() -> SessionTree {
        let mut t = SessionTree::default();
        t.roots.clear();
        t
    }

    fn form_of(d: &SessionDialog) -> &SessionForm {
        match d {
            SessionDialog::NewSession { form, .. } | SessionDialog::EditSession { form, .. } => {
                form
            }
            other => panic!("{other:?}"),
        }
    }

    fn dialog_click(
        g: &mut Gui,
        d: &mut SessionDialog,
        t: &mut SessionTree,
        label: &str,
    ) -> Vec<DialogOutcome> {
        g.click(label, &mut |ui| show_dialog(ui.ctx(), d, t, &[]))
    }

    #[test]
    fn session_dialog_applies_target_and_preset() {
        let mut t = tree();
        let mut form = SessionForm::default();
        form.shorthand.target = "deploy@web1:2222".into();
        form.shorthand.preset = Some(Preset::LegacyDevice);
        let mut d = SessionDialog::NewSession {
            parent: None,
            form: Box::new(form),
            error: None,
        };
        let mut g = Gui::new();
        dialog_click(&mut g, &mut d, &mut t, "Apply preset");
        assert_eq!(form_of(&d).allow_legacy_ssh_algorithms, Some(true));
        dialog_click(&mut g, &mut d, &mut t, "Apply target");
        let f = form_of(&d);
        assert_eq!(
            (f.username.as_str(), f.host.as_str(), f.port.as_str()),
            ("deploy", "web1", "2222")
        );
        dialog_click(&mut g, &mut d, &mut t, "Effective values");
        assert!(g.has("keepalive_secs"));
        dialog_click(&mut g, &mut d, &mut t, "Reset to inherited");
        assert!(form_of(&d).port.is_empty());
        let out = dialog_click(&mut g, &mut d, &mut t, "OK");
        assert!(out.iter().any(|o| matches!(o, DialogOutcome::Changed(_))));
        assert_eq!(t.roots.len(), 1);
    }

    #[test]
    fn inline_widgets_preview_and_apply() {
        let t = tree();
        let mut g = Gui::new();
        let mut s = "L 0.0.0.0:8080:db:5432".to_string();
        let mut f = |ui: &mut egui::Ui| forward_line(ui, &mut s);
        g.settle(&mut f);
        assert!(g.has("non-loopback"));
        let got = g
            .click("Add forward", &mut f)
            .into_iter()
            .flatten()
            .next()
            .unwrap();
        assert!(!got.allow_non_loopback);
        assert!(s.is_empty());

        let mut s = "ops@jump1:2222, jump2".to_string();
        let got = g
            .click("Set chain", &mut |ui| jump_chain_line(ui, &mut s, &t, None))
            .into_iter()
            .flatten()
            .next()
            .unwrap();
        assert_eq!(got.len(), 2);

        let mut s = "Password: => secret:hunter2".to_string();
        let mut f = |ui: &mut egui::Ui| logon_line(ui, &mut s);
        g.settle(&mut f);
        assert!(!g.has("hunter2"));
        let got = g
            .click("Add step", &mut f)
            .into_iter()
            .flatten()
            .next()
            .unwrap();
        assert!(got.hide_echo && got.send.is_empty());

        let mut s = "LANG=C".to_string();
        let got = g
            .click("Set variables", &mut |ui| environment_line(ui, &mut s))
            .into_iter()
            .flatten()
            .next()
            .unwrap();
        assert_eq!(got.set["LANG"], "C");

        let mut tpl = "logs/".to_string();
        g.click("%S", &mut |ui| {
            log_template_builder(ui, &mut tpl, None, "h", "sw1")
        });
        assert_eq!(tpl, "logs/%S");
        assert!(g.has("Preview: logs/sw1"));

        let mut legacy = None;
        let mut custom = None;
        let mut open = true;
        let inh = SessionConfig::default();
        set_alg_preset(AlgPreset::Custom, &mut legacy, &mut custom, &inh);
        g.settle(&mut |ui| algorithm_ui(ui, &mut legacy, &mut custom, &mut open, &inh));
        assert!(g.has("Ciphers:"));
        assert_eq!(legacy, Some(false));
    }

    #[test]
    fn ssh_command_dialog_opens_prefilled_new_session() {
        let mut t = tree();
        let mut d = SessionDialog::FromSshCommand {
            parent: None,
            draft: SshCommandDraft {
                text:
                    "ssh -A -v -p 2200 -o ServerAliveInterval=9 -J j -D 1080 -o SetEnv=LANG=C u@h"
                        .into(),
                enable_forward_agent: false,
            },
        };
        let mut g = Gui::new();
        g.settle(&mut |ui| show_dialog(ui.ctx(), &mut d, &mut t, &[]));
        assert!(g.has("Not applied: -v"));
        assert!(g.has("agent forwarding"));
        dialog_click(&mut g, &mut d, &mut t, "Continue to New Session");
        let (_, o) = form_of(&d)
            .to_overrides(&SessionOverride::default())
            .unwrap();
        assert_eq!(o.forward_agent, Some(false));
        assert_eq!(o.keepalive_secs, Some(9));
        assert_eq!(o.port, Some(2200));
        assert_eq!(o.jump_hosts.unwrap().len(), 1);
        assert_eq!(o.forwards.unwrap().len(), 1);
        assert_eq!(o.environment.unwrap().set["LANG"], "C");
    }

    #[test]
    fn bulk_and_preset_dialogs_change_the_tree() {
        let mut t = tree();
        let folder = Uuid::new_v4();
        t.roots.push(SessionNode::Folder {
            id: folder,
            name: "Lab".into(),
            defaults: SessionOverride::default(),
            children: vec![],
        });
        let mut g = Gui::new();
        let mut d = SessionDialog::BulkCreate {
            folder,
            text: "a, u@10.0.0.1\n10.0.0.2".into(),
            error: None,
        };
        let out = dialog_click(&mut g, &mut d, &mut t, "Create sessions");
        assert!(out.iter().any(|o| matches!(o, DialogOutcome::Changed(_))));
        assert_eq!(t.sessions_in_folder(folder).len(), 2);
        let mut d = SessionDialog::ApplyPreset {
            id: folder,
            choice: Some(Preset::NetworkDeviceTelnet),
            error: None,
        };
        let out = dialog_click(&mut g, &mut d, &mut t, "Apply");
        assert!(out.iter().any(|o| matches!(o, DialogOutcome::Changed(_))));
        let id = t.sessions_in_folder(folder)[0];
        let c = t.resolve_session(id).unwrap().1;
        assert_eq!(
            (c.protocol, c.emulation),
            (ProtocolKind::Telnet, Emulation::Vt100)
        );
    }

    #[test]
    fn quick_connect_target_and_ssh_command() {
        let t = tree();
        let mut q = QuickConnectState::default();
        q.open_dialog();
        q.target = "ops@[::1]:2200".into();
        let mut g = Gui::new();
        g.click("Apply target", &mut |ui| q.show(ui.ctx(), &t, false));
        assert_eq!((q.host.as_str(), q.port.as_str()), ("::1", "2200"));
        q.target = "ssh -A -i ~/.ssh/k -J j -L 1:h:2 me@app".into();
        g.settle(&mut |ui| q.show(ui.ctx(), &t, false));
        assert!(q.ssh_command_open);
        g.click("Enable agent forwarding for this session", &mut |ui| {
            q.show(ui.ctx(), &t, false)
        });
        g.click("Use ssh command", &mut |ui| q.show(ui.ctx(), &t, false));
        let req = g
            .click("Connect", &mut |ui| q.show(ui.ctx(), &t, false))
            .into_iter()
            .flatten()
            .next()
            .unwrap();
        assert_eq!(req.host, "app");
        assert_eq!(req.auth_method, AuthMethod::PublicKey);
        let x = req.extras.unwrap();
        assert_eq!(x.forward_agent, Some(true));
        assert_eq!(x.jump_hosts.unwrap().len(), 1);
        assert!(q.extras.is_none());
    }

    #[test]
    fn form_round_trips_and_resets_new_fields() {
        let base = SessionOverride {
            host: Some("h".into()),
            keepalive_secs: Some(5),
            forwards: Some(vec![PortForward::default()]),
            environment: Some(sh::parse_environment("LANG=C").unwrap()),
            allow_legacy_ssh_algorithms: Some(false),
            ssh_algorithms: Some(SshAlgorithms {
                ciphers: "aes128-ctr".into(),
                pubkey: "ssh-ed25519,rsa-sha2-256".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut f = SessionForm::from_session("s", &base);
        let (_, o) = f.to_overrides(&base).unwrap();
        assert_eq!(o.environment, base.environment);
        assert_eq!(o.ssh_algorithms, base.ssh_algorithms);
        for k in [
            "keepalive_secs",
            "forwards",
            "environment",
            "allow_legacy_ssh_algorithms",
        ] {
            f.reset_field(k);
        }
        let (_, o) = f.to_overrides(&base).unwrap();
        assert!(o.keepalive_secs.is_none() && o.forwards.is_none());
        assert!(o.environment.is_none() && o.ssh_algorithms.is_none());
        f.allow_legacy_ssh_algorithms = Some(false);
        f.ssh_algorithms = Some(SshAlgorithms {
            ciphers: "aes128-cbc".into(),
            ..Default::default()
        });
        assert!(f.to_overrides(&base).is_err());
    }

    #[test]
    fn forwarding_manager_adds_from_shorthand() {
        let mut m = crate::forwarding_manager::ForwardingManagerState::default();
        let tab = Uuid::new_v4();
        m.register_tab(tab, "live");
        m.add_draft = "D 1080".into();
        let mut g = Gui::new();
        g.click("Add forward", &mut |ui| m.show(ui));
        assert_eq!(m.entries().len(), 1);
        assert_eq!(m.entries()[0].tab_id, tab);
    }
}
