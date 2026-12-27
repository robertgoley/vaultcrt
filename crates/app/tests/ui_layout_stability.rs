//! Multi-frame headless regression tests verifying that VaultCRT's egui modals,
//! windows, and docked panels stabilize in width and height instead of growing
//! on every repaint.

use eframe::egui;
use std::path::PathBuf;
use uuid::Uuid;
use vaultcrt_app::button_bar::show_button_bar;
use vaultcrt_app::button_editor::{ButtonBarEditorState, show_button_bar_editor};
use vaultcrt_app::close_confirm::{CloseConfirmState, show_close_confirm_modal};
use vaultcrt_app::command_manager::CommandManagerState;
use vaultcrt_app::command_window::CommandWindowState;
use vaultcrt_app::export_dialog::{ExportDialogState, show_export_dialog};
use vaultcrt_app::find_bar::FindBarState;
use vaultcrt_app::forwarding_manager::ForwardingManagerState;
use vaultcrt_app::highlight_editor::{HighlightEditorState, show_highlight_editor};
use vaultcrt_app::host_key_dialog::{
    PendingHopAuth, PendingHostKey, PendingKbdInteractive, show_hop_auth_modal,
    show_host_key_modal, show_kbd_interactive_modal,
};
use vaultcrt_app::host_key_manager::{HostKeyManagerState, show_host_key_manager};
use vaultcrt_app::import_dialog::{ImportDialogState, show_import_dialog};
use vaultcrt_app::options_dialog::{OptionsDialogState, OptionsSection, show_options_dialog};
use vaultcrt_app::quick_connect::QuickConnectState;
use vaultcrt_app::session_dialogs::{SessionDialog, SessionForm, show_dialog};
use vaultcrt_app::session_manager::SessionManagerState;
use vaultcrt_app::shorthand_ui::SshCommandDraft;
use vaultcrt_core::buttons::{ButtonBarConfig, CommandButton, CommandGroup, SavedCommand};
use vaultcrt_core::config::{
    ForwardKind, HighlightRule, HighlightSet, PortForward, SessionNode, SessionOverride,
    SessionTree,
};
use vaultcrt_core::shorthand::Preset;
use vaultcrt_net::ssh::session::{
    HopAuthChallenge, HopAuthKind, HostKeyChallenge, HostKeyIssue, KbdInteractiveChallenge,
    KbdInteractivePromptItem,
};

const SCREEN: egui::Vec2 = egui::Vec2::new(1400.0, 900.0);
const SETTLE_FRAME: usize = 2;
const TOTAL_FRAMES: usize = 25;
const EPS: f32 = 0.5;

fn assert_stabilizes(
    name: &str,
    screen: egui::Vec2,
    area_id: Option<egui::Id>,
    mut draw: impl FnMut(&egui::Context, &mut egui::Ui) -> Option<egui::Rect>,
) {
    let ctx = egui::Context::default();
    let mut time = 0.0;
    let mut sizes = Vec::with_capacity(TOTAL_FRAMES);
    for _ in 0..TOTAL_FRAMES {
        time += 0.05;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, screen)),
            time: Some(time),
            ..Default::default()
        };
        let mut captured = None;
        let mut out = ctx.run_ui(input, |ui| {
            captured = draw(&ctx, ui);
            egui::CentralPanel::default().show(ui, |_| {});
        });
        out.textures_delta.clear();
        let rect = captured.or_else(|| {
            if let Some(id) = area_id
                && let Some(r) = ctx.memory(|m| m.area_rect(id))
            {
                return Some(r);
            }
            ctx.memory(|m| {
                m.areas()
                    .visible_layer_ids()
                    .into_iter()
                    .filter(|lid| lid.order != egui::Order::Background)
                    .find_map(|lid| m.area_rect(lid.id))
            })
        });
        let rect = rect.unwrap_or_else(|| panic!("{name}: no rendered area rect found"));
        sizes.push((rect.width(), rect.height()));
    }
    let baseline = sizes[SETTLE_FRAME];
    for (frame, &(w, h)) in sizes.iter().enumerate().skip(SETTLE_FRAME + 1) {
        assert!(
            (w - baseline.0).abs() <= EPS && (h - baseline.1).abs() <= EPS,
            "{name} resized across frames: frame {SETTLE_FRAME}={baseline:?}, frame {frame}=({w:.1}, {h:.1}), final={:?}",
            sizes.last().unwrap()
        );
    }
}

fn populated_tree() -> SessionTree {
    let mut tree = SessionTree::default();
    let folder_id = Uuid::new_v4();
    let mut children = Vec::new();
    for i in 0..20 {
        let ov = SessionOverride {
            host: Some(format!(
                "server-{i:02}.very-long-domain-name.internal.example.com"
            )),
            username: Some("admin".into()),
            ..Default::default()
        };
        children.push(SessionNode::Session {
            id: Uuid::new_v4(),
            name: format!("Very Long Production Session Name Number {i:02}"),
            overrides: ov,
        });
    }
    tree.roots.push(SessionNode::Folder {
        id: folder_id,
        name: "Production Servers With Long Folder Name".into(),
        defaults: SessionOverride::default(),
        children,
    });
    tree.highlight_sets.push(HighlightSet {
        name: "Errors".into(),
        rules: (0..10).map(|_| HighlightRule::default()).collect(),
    });
    tree
}

#[test]
fn button_bar_editor_stabilizes_with_and_without_selection() {
    let sessions = vec![("prod".to_string(), "prod".to_string())];

    let mut cfg = ButtonBarConfig::default();
    let mut st = ButtonBarEditorState::default();
    st.open_editor(&cfg, "Default", None);
    assert_stabilizes(
        "button_bar_editor (no selection)",
        SCREEN,
        Some(egui::Id::NULL.with("button_bar_editor")),
        |ctx, _| {
            show_button_bar_editor(ctx, &mut st, &mut cfg, &sessions);
            None
        },
    );

    let mut cfg = ButtonBarConfig::default();
    if let Some(list) = cfg.groups.get_mut("Default") {
        for i in 0..15 {
            list.push(CommandButton {
                label: format!("Button {i:02}"),
                command: format!("echo {i}"),
                ..Default::default()
            });
        }
    }
    let mut st = ButtonBarEditorState::default();
    st.open_editor(&cfg, "Default", Some(usize::MAX));
    assert_stabilizes(
        "button_bar_editor (populated + selected)",
        SCREEN,
        Some(egui::Id::NULL.with("button_bar_editor")),
        |ctx, _| {
            show_button_bar_editor(ctx, &mut st, &mut cfg, &sessions);
            None
        },
    );
}

#[test]
fn keyword_highlight_editor_stabilizes_empty_and_populated() {
    let mut empty_tree = SessionTree::default();
    let mut st = HighlightEditorState::default();
    st.open_editor(&empty_tree);
    assert_stabilizes(
        "keyword_highlight_editor (empty)",
        SCREEN,
        Some(egui::Id::NULL.with("keyword_highlight_editor")),
        |ctx, _| {
            show_highlight_editor(ctx, &mut st, &mut empty_tree);
            None
        },
    );

    let mut tree = populated_tree();
    let mut st = HighlightEditorState::default();
    st.open_editor(&tree);
    assert_stabilizes(
        "keyword_highlight_editor (populated)",
        SCREEN,
        Some(egui::Id::NULL.with("keyword_highlight_editor")),
        |ctx, _| {
            show_highlight_editor(ctx, &mut st, &mut tree);
            None
        },
    );
}

#[test]
fn session_and_shorthand_dialogs_stabilize() {
    let mut tree = populated_tree();
    let folder_id = tree.roots[0].id();
    let session_id = match &tree.roots[0] {
        SessionNode::Folder { children, .. } => children[0].id(),
        _ => unreachable!(),
    };

    let mut new_sess = SessionDialog::NewSession {
        parent: Some(folder_id),
        form: Box::new(SessionForm::from_session(
            "web",
            &SessionOverride::default(),
        )),
        error: None,
    };
    assert_stabilizes(
        "session_dialog (NewSession)",
        SCREEN,
        Some(egui::Id::NULL.with("session_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut new_sess, &mut tree, &[]);
            None
        },
    );

    let mut alg_form = SessionForm::from_session("web", &SessionOverride::default());
    alg_form.shorthand.custom_algs_open = true;
    let mut alg_sess = SessionDialog::NewSession {
        parent: None,
        form: Box::new(alg_form),
        error: None,
    };
    assert_stabilizes(
        "session_dialog (custom_algs_open)",
        SCREEN,
        Some(egui::Id::NULL.with("session_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut alg_sess, &mut tree, &[]);
            None
        },
    );

    let mut eff_form = SessionForm::from_session("web", &SessionOverride::default());
    eff_form.shorthand.effective_tab = true;
    let mut eff_sess = SessionDialog::NewSession {
        parent: Some(folder_id),
        form: Box::new(eff_form),
        error: None,
    };
    assert_stabilizes(
        "session_dialog (effective_tab)",
        SCREEN,
        Some(egui::Id::NULL.with("session_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut eff_sess, &mut tree, &[]);
            None
        },
    );

    let mut rename = SessionDialog::RenameSession {
        id: session_id,
        name: "web-01".into(),
        error: None,
    };
    assert_stabilizes(
        "rename_session_dialog",
        SCREEN,
        Some(egui::Id::NULL.with("rename_session_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut rename, &mut tree, &[]);
            None
        },
    );

    let mut del = SessionDialog::ConfirmDelete { id: folder_id };
    assert_stabilizes(
        "delete_dialog",
        SCREEN,
        Some(egui::Id::NULL.with("delete_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut del, &mut tree, &[]);
            None
        },
    );

    let mut folder = SessionDialog::NewFolder {
        parent: None,
        name: "Staging".into(),
        error: None,
    };
    assert_stabilizes(
        "folder_dialog",
        SCREEN,
        Some(egui::Id::NULL.with("folder_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut folder, &mut tree, &[]);
            None
        },
    );

    let mut from_ssh = SessionDialog::FromSshCommand {
        parent: None,
        draft: SshCommandDraft {
            text: "ssh -p 2222 -L 8080:127.0.0.1:80 -J bastion.example.com user@example.com".into(),
            ..Default::default()
        },
    };
    assert_stabilizes(
        "shorthand_dialog (FromSshCommand)",
        SCREEN,
        Some(egui::Id::NULL.with("shorthand_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut from_ssh, &mut tree, &[]);
            None
        },
    );

    let mut preset = SessionDialog::ApplyPreset {
        id: session_id,
        choice: Some(Preset::NetworkDeviceSsh),
        error: None,
    };
    assert_stabilizes(
        "shorthand_dialog (ApplyPreset)",
        SCREEN,
        Some(egui::Id::NULL.with("shorthand_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut preset, &mut tree, &[]);
            None
        },
    );

    let mut bulk = SessionDialog::BulkCreate {
        folder: folder_id,
        text: (0..25)
            .map(|i| format!("web-{i:02} admin@10.0.0.{i}"))
            .collect::<Vec<_>>()
            .join("\n"),
        error: None,
    };
    assert_stabilizes(
        "shorthand_dialog (BulkCreate)",
        SCREEN,
        Some(egui::Id::NULL.with("shorthand_dialog")),
        |ctx, _| {
            show_dialog(ctx, &mut bulk, &mut tree, &[]);
            None
        },
    );
}

#[test]
fn options_dialog_stabilizes_across_all_sections_and_long_notice() {
    for section in [
        OptionsSection::General,
        OptionsSection::TerminalDefaults,
        OptionsSection::ColorSchemes,
        OptionsSection::Keyboard,
    ] {
        let mut tree = populated_tree();
        let mut st = OptionsDialogState::default();
        st.open_section(&tree, section);

        assert_stabilizes(
            &format!("options_dialog ({section:?})"),
            SCREEN,
            None,
            |ctx, _| {
                show_options_dialog(ctx, &mut st, &mut tree, &[]);
                None
            },
        );
    }
}

#[test]
fn import_export_host_key_quick_connect_and_close_confirm_stabilize() {
    let mut tree = populated_tree();
    let mut imp = ImportDialogState::default();
    imp.open_dialog();
    assert_stabilizes("import_dialog", SCREEN, None, |ctx, _| {
        show_import_dialog(ctx, &mut imp, &mut tree);
        None
    });

    let mut exp = ExportDialogState::default();
    exp.open_for_all();
    assert_stabilizes("export_dialog", SCREEN, None, |ctx, _| {
        show_export_dialog(ctx, &mut exp, &tree);
        None
    });

    let mut hkm = HostKeyManagerState::default();
    hkm.open_manager(
        PathBuf::from("/tmp/none_own"),
        PathBuf::from("/tmp/none_user"),
    );
    assert_stabilizes("host_key_manager", SCREEN, None, |ctx, _| {
        show_host_key_manager(ctx, &mut hkm);
        None
    });

    let (hk_tx, _hk_rx) = std::sync::mpsc::channel();
    let pending_hk = PendingHostKey {
        tab_id: Uuid::new_v4(),
        challenge: HostKeyChallenge {
            host: "prod.example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:abcdef0123456789abcdef0123456789".into(),
            issue: HostKeyIssue::Unknown,
        },
        reply: hk_tx,
    };
    assert_stabilizes(
        "host_key_prompt",
        SCREEN,
        Some(egui::Id::NULL.with("host_key_prompt")),
        |ctx, _| {
            show_host_key_modal(ctx, &pending_hk);
            None
        },
    );

    let (hop_tx, _hop_rx) = tokio::sync::oneshot::channel();
    let mut pending_hop = PendingHopAuth {
        tab_id: Uuid::new_v4(),
        challenge: HopAuthChallenge {
            index: 1,
            total: 2,
            is_destination: false,
            username: "admin".into(),
            host: "bastion.example.com".into(),
            port: 22,
            session_name: Some("bastion".into()),
            kind: HopAuthKind::Password,
            retry: false,
        },
        input: String::new(),
        reply: hop_tx,
    };
    assert_stabilizes(
        "hop_auth_prompt",
        SCREEN,
        Some(egui::Id::NULL.with("hop_auth_prompt")),
        |ctx, _| {
            show_hop_auth_modal(ctx, &mut pending_hop);
            None
        },
    );

    let (ki_tx, _ki_rx) = tokio::sync::oneshot::channel();
    let mut pending_ki = PendingKbdInteractive {
        tab_id: Uuid::new_v4(),
        challenge: KbdInteractiveChallenge {
            index: 1,
            total: 1,
            is_destination: true,
            username: "admin".into(),
            host: "prod.example.com".into(),
            port: 22,
            name: "2FA".into(),
            instructions: "Enter OTP".into(),
            prompts: vec![KbdInteractivePromptItem {
                prompt: "Verification code:".into(),
                echo: true,
            }],
            round: 1,
        },
        inputs: vec![String::new()],
        reply: ki_tx,
    };
    assert_stabilizes(
        "kbd_interactive_prompt",
        SCREEN,
        Some(egui::Id::NULL.with("kbd_interactive_prompt")),
        |ctx, _| {
            show_kbd_interactive_modal(ctx, &mut pending_ki);
            None
        },
    );

    let mut qc = QuickConnectState::default();
    qc.open_dialog();
    qc.target = "ssh -p 2222 user@example.com".into();
    assert_stabilizes(
        "quick_connect",
        SCREEN,
        Some(egui::Id::NULL.with("quick_connect")),
        |ctx, _| {
            qc.show(ctx, &tree, false);
            None
        },
    );

    let mut cc = CloseConfirmState::default();
    cc.on_close_requested(true, 3);
    assert_stabilizes(
        "close_confirm",
        SCREEN,
        Some(egui::Id::NULL.with("close_app_confirm")),
        |ctx, _| {
            show_close_confirm_modal(ctx, &mut cc);
            None
        },
    );
}

#[test]
fn docked_panels_stabilize() {
    let mut cm = CommandManagerState::default();
    let mut groups = vec![CommandGroup {
        name: "Ops".into(),
        commands: (0..15)
            .map(|i| SavedCommand {
                label: format!("Check Service {i:02}"),
                command: format!("systemctl status service-{i:02}"),
                send_cr: true,
            })
            .collect(),
    }];
    assert_stabilizes("panel: command_manager", SCREEN, None, |_, ui| {
        let r = egui::Panel::bottom("command_manager")
            .resizable(true)
            .default_size(180.0)
            .show(ui, |ui| {
                cm.show(ui, &mut groups);
            });
        Some(r.response.rect)
    });

    let mut fm = ForwardingManagerState::default();
    let rules: Vec<PortForward> = (0..15)
        .map(|i| PortForward {
            kind: ForwardKind::Local,
            bind_host: "127.0.0.1".into(),
            bind_port: 8000 + i,
            target_host: "10.0.0.1".into(),
            target_port: 80 + i,
            ..Default::default()
        })
        .collect();
    fm.register_tab_forwards(Uuid::new_v4(), "prod-server", &rules);
    assert_stabilizes("panel: forwarding_manager", SCREEN, None, |_, ui| {
        let r = egui::Panel::bottom("forwarding_manager")
            .default_size(150.0)
            .resizable(true)
            .show(ui, |ui| {
                fm.show(ui);
            });
        Some(r.response.rect)
    });

    let mut sm = SessionManagerState::default();
    let tree = populated_tree();
    assert_stabilizes("panel: session_manager", SCREEN, None, |_, ui| {
        let r = egui::Panel::left("session_manager")
            .default_size(240.0)
            .resizable(true)
            .show(ui, |ui| {
                sm.show(ui, &tree);
            });
        Some(r.response.rect)
    });

    for (label, screen) in [
        ("panel: command_window (normal)", SCREEN),
        (
            "panel: command_window (narrow)",
            egui::Vec2::new(280.0, 600.0),
        ),
    ] {
        let mut cw = CommandWindowState::new();
        assert_stabilizes(label, screen, None, |_, ui| {
            let r = egui::Panel::bottom("command_window")
                .resizable(false)
                .show(ui, |ui| {
                    cw.show(ui);
                });
            Some(r.response.rect)
        });
    }

    let mut cfg = ButtonBarConfig::default();
    assert_stabilizes("panel: button_bar", SCREEN, None, |_, ui| {
        let r = egui::Panel::bottom("button_bar")
            .resizable(false)
            .show(ui, |ui| {
                show_button_bar(ui, &mut cfg);
            });
        Some(r.response.rect)
    });

    let mut fb = FindBarState::default();
    fb.open_bar();
    assert_stabilizes("panel: find_bar", SCREEN, None, |_, ui| {
        let r = egui::Panel::top("find_bar").show(ui, |ui| {
            fb.show(ui, None);
        });
        Some(r.response.rect)
    });
}
