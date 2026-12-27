//! Unified Global Options dialog (\`Options -> Global Options...\`).
//!
//! Sections:
//! - **General**: UI preferences (close confirmation, middle-click tab close).
//! - **Terminal Defaults**: the root \`Default\` session's terminal settings (font, size,
//!   HTML default foreground/background, scrollback, emulation, color scheme, keepalive,
//!   default log template).
//! - **Color Schemes**: built-in presets plus custom schemes with 16 ANSI colors and
//!   foreground/background/cursor/selection HTML colors, live preview, and assignment.
//! - **Keyboard**: keymap editor with conflict warnings and reset to defaults.
//!
//! Edits apply live to the in-memory tree (and therefore to open tabs) and are saved
//! atomically on **Save** / window close; **Cancel** restores the snapshot taken on open.

use eframe::egui::{self, Color32, RichText};
use vaultcrt_core::color::{format_html_color, parse_html_color};
use vaultcrt_core::config::{
    DEFAULT_FONT_SIZE, MAX_FONT_SIZE, MIN_FONT_SIZE, SessionTree, clamp_font_size,
};
use vaultcrt_core::keymap::{Chord, KeyAction};
use vaultcrt_core::schemes::{
    ANSI_LABELS, ColorSchemeDef, delete_color_scheme, rename_color_scheme, unique_scheme_name,
};
use vaultcrt_term::scheme::{SCHEMES, Scheme, all_schemes};

use crate::fonts::{BUILTIN_FONT_LABEL, DiscoveredFont};
use crate::layout::{ColumnDividers, body_with_footer};

const ERROR_COLOR: Color32 = Color32::from_rgb(220, 90, 90);
const WARN_COLOR: Color32 = Color32::from_rgb(220, 150, 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OptionsSection {
    #[default]
    General,
    TerminalDefaults,
    ColorSchemes,
    Keyboard,
}

impl OptionsSection {
    const ALL: [OptionsSection; 4] = [
        OptionsSection::General,
        OptionsSection::TerminalDefaults,
        OptionsSection::ColorSchemes,
        OptionsSection::Keyboard,
    ];

    fn label(self) -> &'static str {
        match self {
            OptionsSection::General => "General",
            OptionsSection::TerminalDefaults => "Terminal Defaults",
            OptionsSection::ColorSchemes => "Color Schemes",
            OptionsSection::Keyboard => "Keyboard",
        }
    }
}

/// Where a scheme assignment is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignTarget {
    Default,
    Folder(uuid::Uuid),
    Session(uuid::Uuid),
}

pub struct OptionsDialogState {
    pub open: bool,
    section: OptionsSection,
    snapshot: Option<SessionTree>,
    /// Selected scheme name in the Color Schemes list.
    selected_scheme: String,
    rename_buf: String,
    renaming: bool,
    confirm_delete: bool,
    /// Assignment target for the selected scheme.
    assign_target: usize,
    /// Keymap capture: action waiting for the next key press.
    capturing: Option<KeyAction>,
    keymap_filter: String,
    notice: Option<String>,
    scrollback_buf: String,
    keepalive_buf: String,
    font_size_buf: String,
    /// True when the local encrypted vault is currently unlocked (enables "Lock Vault").
    pub vault_unlocked: bool,
    /// Set when the user clicks "Lock Vault"; consumed by the app.
    pub lock_vault_requested: bool,
    /// Set when the user clicks "Change Vault Passphrase..."; consumed by the app.
    pub change_vault_passphrase_requested: bool,
}

impl Default for OptionsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            section: OptionsSection::General,
            snapshot: None,
            selected_scheme: String::new(),
            rename_buf: String::new(),
            renaming: false,
            confirm_delete: false,
            assign_target: 0,
            capturing: None,
            keymap_filter: String::new(),
            notice: None,
            scrollback_buf: String::new(),
            keepalive_buf: String::new(),
            font_size_buf: String::new(),
            vault_unlocked: false,
            lock_vault_requested: false,
            change_vault_passphrase_requested: false,
        }
    }
}

pub enum OptionsOutcome {
    None,
    /// Persist the tree.
    Save,
    /// Tree reverted to the snapshot.
    Reverted,
}

impl OptionsDialogState {
    pub fn open_section(&mut self, tree: &SessionTree, section: OptionsSection) {
        if !self.open {
            self.snapshot = Some(tree.clone());
        }
        self.open = true;
        self.section = section;
        self.capturing = None;
        self.renaming = false;
        self.confirm_delete = false;
        self.notice = None;
        if self.selected_scheme.is_empty() {
            self.selected_scheme = tree.default_session.color_scheme.clone();
        }
        self.scrollback_buf = tree.default_session.scrollback_lines.to_string();
        self.keepalive_buf = tree.default_session.keepalive_secs.to_string();
        self.font_size_buf = format_size(tree.default_session.font_size);
    }

    /// Reverts \`tree\` to the snapshot taken when the dialog opened.
    /// True while the Keyboard section is waiting for a new shortcut key press.
    pub fn is_capturing(&self) -> bool {
        self.capturing.is_some()
    }

    pub fn cancel(&mut self, tree: &mut SessionTree) {
        if let Some(snap) = self.snapshot.take() {
            *tree = snap;
        }
        self.open = false;
        self.capturing = None;
    }
}

fn format_size(size: f32) -> String {
    if (size - size.round()).abs() < 0.05 {
        format!("{}", size.round() as i32)
    } else {
        format!("{size:.1}")
    }
}

/// Draws the dialog. \`fonts\` is the discovered monospace font list.
pub fn show_options_dialog(
    ctx: &egui::Context,
    state: &mut OptionsDialogState,
    tree: &mut SessionTree,
    fonts: &[DiscoveredFont],
) -> OptionsOutcome {
    if !state.open {
        return OptionsOutcome::None;
    }
    let mut outcome = OptionsOutcome::None;
    let mut open = true;
    let mut save_clicked = false;
    let mut cancel_clicked = false;

    egui::Window::new("Global Options")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(760.0)
        .default_height(520.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                for section in OptionsSection::ALL {
                    ui.selectable_value(&mut state.section, section, section.label());
                }
            });
            ui.separator();
            let notice = state.notice.clone();
            body_with_footer(
                ui,
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Save").clicked() {
                            save_clicked = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_clicked = true;
                        }
                        if let Some(n) = &notice {
                            ui.label(RichText::new(n).weak());
                        }
                    });
                    ui.separator();
                },
                |ui, height| {
                    egui::ScrollArea::vertical()
                        .id_salt("global_options_body")
                        .max_height(height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| match state.section {
                            OptionsSection::General => general_ui(ui, state, tree),
                            OptionsSection::TerminalDefaults => {
                                terminal_defaults_ui(ui, state, tree, fonts)
                            }
                            OptionsSection::ColorSchemes => color_schemes_ui(ui, state, tree),
                            OptionsSection::Keyboard => keyboard_ui(ui, state, tree, ctx),
                        });
                },
            );
        });

    if cancel_clicked {
        state.cancel(tree);
        return OptionsOutcome::Reverted;
    }
    if save_clicked || !open {
        state.open = false;
        state.capturing = None;
        state.snapshot = None;
        outcome = OptionsOutcome::Save;
    }
    outcome
}

/// Mouse and clipboard preferences, shared by Global Options and Global Settings.
/// Returns whether anything changed.
pub fn mouse_clipboard_ui(
    ui: &mut egui::Ui,
    prefs: &mut vaultcrt_core::config::AppPreferences,
) -> bool {
    use vaultcrt_core::config::{
        MAX_CLIPBOARD_MAX_MIB, MIN_CLIPBOARD_MAX_MIB, MiddleClickPaste, PasteControlChars,
    };
    let before = (
        prefs.middle_click_paste,
        prefs.copy_selection_to_clipboard,
        prefs.clipboard_max_mib,
        prefs.paste_control_chars,
    );
    ui.heading("Mouse & Clipboard");
    ui.horizontal(|ui| {
        ui.label("Middle-click in terminal pastes:");
        egui::ComboBox::from_id_salt("middle_click_paste")
            .selected_text(prefs.middle_click_paste.label())
            .show_ui(ui, |ui| {
                for option in MiddleClickPaste::ALL {
                    ui.selectable_value(&mut prefs.middle_click_paste, option, option.label());
                }
            })
            .response
            .on_hover_text(
                "Primary selection (default) is the X11/Wayland cut buffer filled by selecting \
                 text. On Windows it is VaultCRT's own selection buffer.",
            );
    });
    ui.checkbox(
        &mut prefs.copy_selection_to_clipboard,
        "Copy selection to clipboard when selection finishes",
    )
    .on_hover_text(
        "On by default: finishing a mouse selection puts the text in both the primary \
         selection and the clipboard. When off, selecting only fills the primary selection. \
         Copy always fills both.",
    );
    ui.horizontal(|ui| {
        ui.label("Clipboard size limit:");
        ui.add(
            egui::DragValue::new(&mut prefs.clipboard_max_mib)
                .range(MIN_CLIPBOARD_MAX_MIB..=MAX_CLIPBOARD_MAX_MIB)
                .suffix(" MiB"),
        )
        .on_hover_text(
            "Largest copy or paste. Larger ones are refused whole instead of being cut off.",
        );
    });
    ui.horizontal(|ui| {
        ui.label("Control characters in pastes:");
        egui::ComboBox::from_id_salt("paste_control_chars")
            .selected_text(prefs.paste_control_chars.label())
            .show_ui(ui, |ui| {
                for option in PasteControlChars::ALL {
                    ui.selectable_value(&mut prefs.paste_control_chars, option, option.label());
                }
            });
    });
    ui.label(
        RichText::new(
            "Warn (default) asks before sending text that contains control characters such as \
             ESC or Ctrl+C. Exact sends them without asking. Strip removes them. Embedded \
             bracketed-paste markers are always removed in bracketed paste mode.",
        )
        .small()
        .weak(),
    );
    ui.label(
        RichText::new(
            "On Linux, other applications can read the primary selection. Hold Shift to \
             select or paste while a program is using the mouse.",
        )
        .small()
        .weak(),
    );
    before
        != (
            prefs.middle_click_paste,
            prefs.copy_selection_to_clipboard,
            prefs.clipboard_max_mib,
            prefs.paste_control_chars,
        )
}

fn general_ui(ui: &mut egui::Ui, state: &mut OptionsDialogState, tree: &mut SessionTree) {
    ui.heading("Closing");
    ui.checkbox(
        &mut tree.preferences.confirm_app_close,
        "Confirm before closing VaultCRT",
    )
    .on_hover_text(
        "When on (default), closing the window, File -> Quit, or Ctrl+Q asks for confirmation \
         first and shows how many sessions are connected.",
    );
    ui.separator();
    ui.heading("Tabs");
    ui.checkbox(
        &mut tree.preferences.middle_click_close_tab,
        "Close tab on middle-click (scroll wheel)",
    )
    .on_hover_text(
        "When off (default), middle-clicking a tab title never closes the tab. The tab's x \
         button, the tab context menu, and Close Tab still work.",
    );
    ui.label(
        RichText::new("Off by default so an accidental scroll-wheel click cannot close a session.")
            .small()
            .weak(),
    );
    ui.separator();
    ui.heading("Paste");
    ui.checkbox(
        &mut tree.preferences.confirm_multiline_paste,
        "Confirm before pasting multiple lines",
    )
    .on_hover_text(
        "When on (default), pasting text that contains more than one line shows the line count          and a preview first, so a paste cannot run several commands by accident.",
    );
    ui.separator();
    mouse_clipboard_ui(ui, &mut tree.preferences);
    ui.separator();
    ui.heading("Terminal bell");
    ui.checkbox(
        &mut tree.preferences.resolve_inline_jumps_via_ssh_config,
        "Resolve inline jump hosts through ~/.ssh/config",
    )
    .on_hover_text(
        "Off by default. When off, an inline jump host ([user@]host[:port]) connects to the host \
         name exactly as written. When on, inline hops are looked up as aliases in ~/.ssh/config, \
         and a destination without jump hosts uses that file's ProxyJump. Imports create sessions \
         in \"Imported jump hosts\" for unmatched inline hops only while this is off.",
    );
    ui.checkbox(&mut tree.preferences.bell_alerts, "Show bell alerts")
        .on_hover_text(
            "When on (default), a bell in the active terminal flashes it briefly, and a bell in a              background tab marks that tab until you focus it.",
        );
    ui.separator();
    ui.heading("Remote clipboard (OSC 52)");
    ui.label("Programs running in a session can ask to write the system clipboard with OSC 52.");
    for policy in vaultcrt_core::config::Osc52ClipboardPolicy::ALL {
        ui.radio_value(
            &mut tree.preferences.osc52_clipboard_policy,
            policy,
            policy.label(),
        );
    }
    ui.label(
        RichText::new(
            "Disabled by default: remote OSC 52 clipboard writes are ignored. Prompt asks              before each write and shows the session, size, and a short preview.",
        )
        .small()
        .weak(),
    );
    ui.separator();
    ui.heading("Credential Storage");
    for backend in vaultcrt_core::config::CredentialBackend::ALL {
        ui.radio_value(
            &mut tree.preferences.credential_backend,
            backend,
            backend.label(),
        );
    }
    ui.label(
        RichText::new(
            "Hidden Logon Action secrets are never written in plaintext to sessions.toml. \
             When Local Encrypted Vault is active, secrets are stored in vault.enc (Argon2id + \
             XChaCha20-Poly1305, 0600 on Unix) and can also be accessed offline via \
             `vaultcrt vault list|get|set|delete|passwd`.",
        )
        .small()
        .weak(),
    );
    ui.separator();
    ui.heading("Local Vault Locking");
    ui.horizontal(|ui| {
        ui.label("Auto-lock local vault after");
        ui.add(
            egui::DragValue::new(&mut tree.preferences.vault_auto_lock_minutes)
                .range(0..=1440)
                .suffix(" min"),
        );
        ui.label("(0 = off)");
    })
    .response
    .on_hover_text(
        "When the local encrypted vault (vault.enc) has been unlocked and there is no keyboard          or mouse activity in VaultCRT for this many minutes, the vault is locked and its          decrypted contents are wiped from memory. 0 disables auto-lock.",
    );
    ui.horizontal(|ui| {
        if ui
            .add_enabled(state.vault_unlocked, egui::Button::new("Lock Vault"))
            .on_hover_text(if state.vault_unlocked {
                "Lock the local encrypted vault now. Saved secrets need the master passphrase again."
            } else {
                "The local encrypted vault is not currently unlocked."
            })
            .clicked()
        {
            state.lock_vault_requested = true;
        }
        ui.horizontal(|ui| {
            if ui
                .button("Change Vault Passphrase...")
                .on_hover_text(
                    "Change the master passphrase of the local encrypted vault (vault.enc). Asks for the current passphrase and the new one twice.",
                )
                .clicked()
            {
                state.change_vault_passphrase_requested = true;
            }
        });
        ui.label(
            RichText::new(if state.vault_unlocked {
                "Local vault is unlocked."
            } else {
                "Local vault is locked or not in use."
            })
            .small()
            .weak(),
        );
    });
}

fn terminal_defaults_ui(
    ui: &mut egui::Ui,
    state: &mut OptionsDialogState,
    tree: &mut SessionTree,
    fonts: &[DiscoveredFont],
) {
    ui.label(
        RichText::new(
            "These are the root Default session settings. Folders and sessions inherit them \
             unless they override a value.",
        )
        .weak(),
    );
    let schemes = all_schemes(&tree.color_schemes);
    let d = &mut tree.default_session;
    egui::Grid::new("global_terminal_defaults")
        .num_columns(2)
        .spacing([10.0, 8.0])
        .show(ui, |ui| {
            ui.label("Terminal font:");
            let current = d
                .font_family
                .clone()
                .filter(|f| !f.trim().is_empty())
                .unwrap_or_else(|| BUILTIN_FONT_LABEL.to_string());
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("go_font_family")
                    .selected_text(current)
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                d.font_family.as_deref().is_none_or(|f| f.trim().is_empty()),
                                BUILTIN_FONT_LABEL,
                            )
                            .clicked()
                        {
                            d.font_family = None;
                        }
                        for f in fonts {
                            if ui
                                .selectable_label(
                                    d.font_family
                                        .as_deref()
                                        .is_some_and(|c| c.eq_ignore_ascii_case(&f.family)),
                                    &f.family,
                                )
                                .clicked()
                            {
                                d.font_family = Some(f.family.clone());
                            }
                        }
                    });
                let mut custom = d.font_family.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut custom)
                            .hint_text("family or .ttf/.otf path")
                            .desired_width(200.0),
                    )
                    .changed()
                {
                    let t = custom.trim();
                    d.font_family = (!t.is_empty()).then(|| t.to_string());
                }
            });
            ui.end_row();

            ui.label("Font size (pt):");
            ui.horizontal(|ui| {
                if ui
                    .add(egui::TextEdit::singleline(&mut state.font_size_buf).desired_width(60.0))
                    .changed()
                    && let Ok(v) = state.font_size_buf.trim().parse::<f32>()
                    && v.is_finite()
                {
                    d.font_size = clamp_font_size(v);
                }
                ui.label(
                    RichText::new(format!(
                        "{}-{} pt (default {})",
                        MIN_FONT_SIZE as u32, MAX_FONT_SIZE as u32, DEFAULT_FONT_SIZE as u32
                    ))
                    .small()
                    .weak(),
                );
            });
            ui.end_row();

            let scheme = schemes
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(d.color_scheme.trim()))
                .unwrap_or(&schemes[0]);
            let scheme_fg = [
                scheme.foreground.r(),
                scheme.foreground.g(),
                scheme.foreground.b(),
            ];
            let scheme_bg = [
                scheme.background.r(),
                scheme.background.g(),
                scheme.background.b(),
            ];

            ui.label("Foreground color:");
            let mut fg = d.foreground_color.clone().unwrap_or_default();
            crate::session_dialogs::html_color_edit(
                ui,
                &mut fg,
                scheme_fg,
                &format!("scheme default ({})", format_html_color(scheme_fg)),
                "Reset",
            );
            if fg != d.foreground_color.clone().unwrap_or_default() {
                d.foreground_color = normalized_opt(&fg);
            }
            ui.end_row();

            ui.label("Background color:");
            let mut bg = d.background_color.clone().unwrap_or_default();
            crate::session_dialogs::html_color_edit(
                ui,
                &mut bg,
                scheme_bg,
                &format!("scheme default ({})", format_html_color(scheme_bg)),
                "Reset",
            );
            if bg != d.background_color.clone().unwrap_or_default() {
                d.background_color = normalized_opt(&bg);
            }
            ui.end_row();

            ui.label("Color scheme:");
            egui::ComboBox::from_id_salt("go_color_scheme")
                .selected_text(d.color_scheme.clone())
                .width(220.0)
                .show_ui(ui, |ui| {
                    for s in &schemes {
                        ui.selectable_value(
                            &mut d.color_scheme,
                            s.name.to_string(),
                            s.name.as_ref(),
                        );
                    }
                });
            ui.end_row();

            ui.label("Emulation:");
            egui::ComboBox::from_id_salt("go_emulation")
                .selected_text(d.emulation.label())
                .show_ui(ui, |ui| {
                    for e in vaultcrt_core::traits::Emulation::ALL {
                        ui.selectable_value(&mut d.emulation, e, e.label());
                    }
                });
            ui.end_row();

            ui.label("Scrollback lines:");
            if ui
                .add(egui::TextEdit::singleline(&mut state.scrollback_buf).desired_width(90.0))
                .changed()
                && let Ok(v) = state.scrollback_buf.trim().parse::<usize>()
            {
                d.scrollback_lines = v.min(1_000_000);
            }
            ui.end_row();

            ui.label("Keepalive (seconds):");
            if ui
                .add(egui::TextEdit::singleline(&mut state.keepalive_buf).desired_width(90.0))
                .changed()
                && let Ok(v) = state.keepalive_buf.trim().parse::<u64>()
            {
                d.keepalive_secs = v;
            }
            ui.end_row();

            ui.label("Default log file:");
            let mut log = d
                .logging
                .file_template
                .clone()
                .or_else(|| d.log_file.clone())
                .unwrap_or_default();
            if ui
                .add(
                    egui::TextEdit::singleline(&mut log)
                        .hint_text("e.g. ~/logs/%S-%Y%M%D-%h%m%s.log")
                        .desired_width(300.0),
                )
                .changed()
            {
                let t = log.trim();
                d.logging.file_template = (!t.is_empty()).then(|| t.to_string());
            }
            ui.end_row();
        });

    ui.separator();
    ui.label("Preview:");
    let scheme = schemes
        .iter()
        .find(|s| {
            s.name
                .eq_ignore_ascii_case(tree.default_session.color_scheme.trim())
        })
        .unwrap_or(&schemes[0])
        .clone();
    scheme_preview(
        ui,
        &scheme,
        tree.default_session.foreground_color.as_deref(),
        tree.default_session.background_color.as_deref(),
    );
}

fn normalized_opt(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    Some(match parse_html_color(t) {
        Ok(rgb) => format_html_color(rgb),
        Err(_) => t.to_string(),
    })
}

/// Live preview of a scheme: default text, the 16 ANSI colors (as \`ls --color\` uses them),
/// cursor and selection. Optional HTML overrides replace the default fg/bg.
pub fn scheme_preview(
    ui: &mut egui::Ui,
    scheme: &Scheme,
    fg_override: Option<&str>,
    bg_override: Option<&str>,
) {
    let fg = fg_override
        .and_then(|s| parse_html_color(s.trim()).ok())
        .map(|[r, g, b]| Color32::from_rgb(r, g, b))
        .unwrap_or(scheme.foreground);
    let bg = bg_override
        .and_then(|s| parse_html_color(s.trim()).ok())
        .map(|[r, g, b]| Color32::from_rgb(r, g, b))
        .unwrap_or(scheme.background);
    egui::Frame::new()
        .fill(bg)
        .inner_margin(8.0)
        .corner_radius(4.0)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width().min(520.0));
            ui.label(
                RichText::new("user@host:~$ ls --color")
                    .monospace()
                    .color(fg),
            );
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let samples = [
                    (1, "error.log"),
                    (2, "bin/"),
                    (3, "archive.tar"),
                    (4, "link"),
                    (5, "image.png"),
                    (6, "socket"),
                    (7, "readme.txt"),
                ];
                for (idx, text) in samples {
                    ui.label(RichText::new(text).monospace().color(scheme.ansi[idx]));
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for (i, c) in scheme.ansi.iter().enumerate() {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(18.0, 14.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, 2.0, *c);
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        i.to_string(),
                        egui::FontId::monospace(9.0),
                        if i == 0 || i == 8 { Color32::GRAY } else { bg },
                    );
                }
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("cursor")
                        .monospace()
                        .color(fg)
                        .background_color(scheme.cursor),
                );
                ui.label(
                    RichText::new("selected text")
                        .monospace()
                        .color(fg)
                        .background_color(scheme.selection),
                );
            });
        });
}

fn selected_def(tree: &SessionTree, name: &str) -> Option<ColorSchemeDef> {
    if let Some(c) = tree
        .color_schemes
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
    {
        return Some(c.clone());
    }
    SCHEMES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
        .map(|s| s.to_def())
}

fn color_field(ui: &mut egui::Ui, text: &mut String, editable: bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                editable,
                egui::TextEdit::singleline(text).desired_width(76.0),
            )
            .changed()
        {
            changed = true;
        }
        let mut rgb = parse_html_color(text.trim()).unwrap_or([0x80, 0x80, 0x80]);
        let before = rgb;
        if ui
            .add_enabled_ui(editable, |ui| ui.color_edit_button_srgb(&mut rgb))
            .inner
            .changed()
            && rgb != before
        {
            *text = format_html_color(rgb);
            changed = true;
        }
        if !text.trim().is_empty() && parse_html_color(text.trim()).is_err() {
            ui.colored_label(ERROR_COLOR, "invalid");
        }
    });
    changed
}

fn color_schemes_ui(ui: &mut egui::Ui, state: &mut OptionsDialogState, tree: &mut SessionTree) {
    let schemes = all_schemes(&tree.color_schemes);
    if !schemes
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case(state.selected_scheme.trim()))
    {
        state.selected_scheme = schemes[0].name.to_string();
    }
    ColumnDividers::show(ui, |ui, cols| {
        ui.vertical(|ui| {
            ui.set_width(190.0);
            ui.label(RichText::new("Schemes").strong());
            egui::ScrollArea::vertical()
                .id_salt("scheme_list")
                .max_height(330.0)
                .show(ui, |ui| {
                    for s in &schemes {
                        let custom = tree
                            .color_schemes
                            .iter()
                            .any(|c| c.name.eq_ignore_ascii_case(s.name.trim()));
                        let label = if custom {
                            format!("{} (custom)", s.name)
                        } else {
                            s.name.to_string()
                        };
                        let selected = s.name.eq_ignore_ascii_case(state.selected_scheme.trim());
                        if ui.selectable_label(selected, label).clicked() {
                            state.selected_scheme = s.name.to_string();
                            state.renaming = false;
                            state.confirm_delete = false;
                        }
                    }
                });
        });
        cols.divider(ui);
        ui.vertical(|ui| {
            scheme_detail_ui(ui, state, tree);
        });
    });
}

fn scheme_detail_ui(ui: &mut egui::Ui, state: &mut OptionsDialogState, tree: &mut SessionTree) {
    let name = state.selected_scheme.clone();
    let custom_idx = tree
        .color_schemes
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case(name.trim()));
    let editable = custom_idx.is_some();
    let Some(mut def) = selected_def(tree, &name) else {
        return;
    };

    ui.horizontal_wrapped(|ui| {
        if ui.button("New").clicked() {
            let taken: Vec<String> = all_schemes(&tree.color_schemes)
                .iter()
                .map(|s| s.name.to_string())
                .collect();
            let new_name = unique_scheme_name(taken.iter().map(String::as_str), "Custom");
            tree.color_schemes.push(ColorSchemeDef {
                name: new_name.clone(),
                ..ColorSchemeDef::default()
            });
            state.selected_scheme = new_name;
        }
        if ui.button("Duplicate").clicked() {
            let taken: Vec<String> = all_schemes(&tree.color_schemes)
                .iter()
                .map(|s| s.name.to_string())
                .collect();
            let new_name = unique_scheme_name(
                taken.iter().map(String::as_str),
                &format!("{} copy", def.name),
            );
            let mut copy = def.clone();
            copy.name = new_name.clone();
            tree.color_schemes.push(copy);
            state.selected_scheme = new_name;
        }
        if ui
            .add_enabled(editable, egui::Button::new("Rename"))
            .clicked()
        {
            state.renaming = true;
            state.rename_buf = name.clone();
        }
        if ui
            .add_enabled(editable, egui::Button::new("Delete"))
            .clicked()
        {
            state.confirm_delete = true;
        }
        if !editable {
            ui.label(
                RichText::new("Built-in scheme: Duplicate it to customize.")
                    .small()
                    .weak(),
            );
        }
    });

    if state.renaming && editable {
        ui.horizontal(|ui| {
            ui.label("New name:");
            ui.add(egui::TextEdit::singleline(&mut state.rename_buf).desired_width(160.0));
            if ui.button("Apply").clicked() {
                let new = state.rename_buf.trim().to_string();
                let clash = all_schemes(&tree.color_schemes).iter().any(|s| {
                    s.name.eq_ignore_ascii_case(&new) && !s.name.eq_ignore_ascii_case(&name)
                });
                if new.is_empty() {
                    state.notice = Some("Scheme name is required".into());
                } else if clash {
                    state.notice = Some(format!("A scheme named \"{new}\" already exists"));
                } else if rename_color_scheme(tree, &name, &new) {
                    state.selected_scheme = new;
                    state.renaming = false;
                    state.notice = None;
                }
            }
            if ui.button("Cancel rename").clicked() {
                state.renaming = false;
            }
        });
        return;
    }
    if state.confirm_delete && editable {
        ui.horizontal(|ui| {
            ui.colored_label(WARN_COLOR, format!("Delete custom scheme \"{name}\"?"));
            if ui.button("Delete").clicked() {
                delete_color_scheme(tree, &name);
                state.confirm_delete = false;
                state.selected_scheme = tree.default_session.color_scheme.clone();
                return;
            }
            if ui.button("Keep").clicked() {
                state.confirm_delete = false;
            }
        });
    }

    let mut changed = false;
    egui::Grid::new("scheme_colors")
        .num_columns(4)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            ui.label("Foreground:");
            changed |= color_field(ui, &mut def.foreground, editable);
            ui.label("Background:");
            changed |= color_field(ui, &mut def.background, editable);
            ui.end_row();
            ui.label("Cursor:");
            changed |= color_field(ui, &mut def.cursor, editable);
            ui.label("Selection:");
            changed |= color_field(ui, &mut def.selection, editable);
            ui.end_row();
            if def.ansi.len() < 16 {
                def.ansi.resize(16, "#000000".into());
            }
            for row in 0..8 {
                for col in 0..2 {
                    let i = col * 8 + row;
                    ui.label(format!("{}:", ANSI_LABELS[i]));
                    changed |= color_field(ui, &mut def.ansi[i], editable);
                }
                ui.end_row();
            }
        });
    if editable {
        ui.checkbox(&mut def.dark, "Dark theme")
            .changed()
            .then(|| changed = true);
    }
    if changed
        && editable
        && let Some(i) = custom_idx
        && let Some(slot) = tree.color_schemes.get_mut(i)
    {
        *slot = def.clone();
    }
    if let Err(e) = def.validate() {
        ui.colored_label(ERROR_COLOR, e);
    }

    ui.separator();
    ui.label("Preview:");
    scheme_preview(ui, &Scheme::from(&def), None, None);

    ui.separator();
    ui.horizontal(|ui| {
        ui.label("Assign to:");
        let mut targets: Vec<(AssignTarget, String)> =
            vec![(AssignTarget::Default, "Default session".into())];
        for (id, label) in tree.folder_choices() {
            targets.push((AssignTarget::Folder(id), format!("Folder: {label}")));
        }
        for (id, label) in session_labels(tree) {
            targets.push((AssignTarget::Session(id), format!("Session: {label}")));
        }
        if state.assign_target >= targets.len() {
            state.assign_target = 0;
        }
        egui::ComboBox::from_id_salt("scheme_assign_target")
            .selected_text(targets[state.assign_target].1.clone())
            .width(240.0)
            .show_ui(ui, |ui| {
                for (i, (_, label)) in targets.iter().enumerate() {
                    ui.selectable_value(&mut state.assign_target, i, label);
                }
            });
        if ui.button("Assign").clicked() {
            let scheme_name = state.selected_scheme.clone();
            match targets[state.assign_target].0 {
                AssignTarget::Default => tree.default_session.color_scheme = scheme_name.clone(),
                AssignTarget::Folder(id) | AssignTarget::Session(id) => {
                    if let Some(node) = tree.find_node_mut(id) {
                        match node {
                            vaultcrt_core::config::SessionNode::Folder { defaults, .. } => {
                                defaults.color_scheme = Some(scheme_name.clone());
                            }
                            vaultcrt_core::config::SessionNode::Session { overrides, .. } => {
                                overrides.color_scheme = Some(scheme_name.clone());
                            }
                        }
                    }
                }
            }
            state.notice = Some(format!(
                "Assigned \"{scheme_name}\" to {}",
                targets[state.assign_target].1
            ));
        }
        if ui
            .button("Clear assignment")
            .on_hover_text("Make the selected folder/session inherit its color scheme again")
            .clicked()
        {
            match targets[state.assign_target].0 {
                AssignTarget::Default => {}
                AssignTarget::Folder(id) | AssignTarget::Session(id) => {
                    if let Some(node) = tree.find_node_mut(id) {
                        match node {
                            vaultcrt_core::config::SessionNode::Folder { defaults, .. } => {
                                defaults.color_scheme = None;
                            }
                            vaultcrt_core::config::SessionNode::Session { overrides, .. } => {
                                overrides.color_scheme = None;
                            }
                        }
                    }
                }
            }
        }
    });
    let current = tree.default_session.color_scheme.clone();
    ui.label(
        RichText::new(format!("Default session scheme: {current}"))
            .small()
            .weak(),
    );
}

fn session_labels(tree: &SessionTree) -> Vec<(uuid::Uuid, String)> {
    fn walk(
        tree: &SessionTree,
        nodes: &[vaultcrt_core::config::SessionNode],
        out: &mut Vec<(uuid::Uuid, String)>,
    ) {
        for n in nodes {
            match n {
                vaultcrt_core::config::SessionNode::Folder { children, .. } => {
                    walk(tree, children, out)
                }
                vaultcrt_core::config::SessionNode::Session { id, .. } => {
                    out.push((
                        *id,
                        tree.node_path(*id).unwrap_or_else(|| n.name().to_string()),
                    ));
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(tree, &tree.roots, &mut out);
    out
}

fn keyboard_ui(
    ui: &mut egui::Ui,
    state: &mut OptionsDialogState,
    tree: &mut SessionTree,
    ctx: &egui::Context,
) {
    // Capture the next key press for the action being edited.
    if let Some(action) = state.capturing {
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => Some((*key, *modifiers)),
                _ => None,
            })
        });
        if let Some((key, mods)) = captured {
            if key == egui::Key::Escape {
                state.capturing = None;
            } else if key == egui::Key::Backspace && !mods.any() {
                let _ = tree.keymap.set(action, "");
                state.capturing = None;
            } else {
                let mut chord = Chord {
                    ctrl: mods.ctrl || (mods.command && !cfg!(target_os = "macos")),
                    shift: mods.shift,
                    alt: mods.alt,
                    cmd: mods.command && cfg!(target_os = "macos"),
                    key: key.name().to_string(),
                };
                if let Some(k) = vaultcrt_core::keymap::canonical_key_name(&chord.key) {
                    chord.key = k;
                }
                let _ = tree.keymap.set(action, &chord.to_string());
                state.capturing = None;
            }
        }
    }

    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(egui::TextEdit::singleline(&mut state.keymap_filter).desired_width(180.0));
        if ui.button("Reset all to defaults").clicked() {
            tree.keymap.reset_all();
            state.capturing = None;
        }
    });
    ui.label(
        RichText::new(
            "Click a shortcut, then press the new keys. Backspace unbinds; Escape cancels. \
             Shortcuts need Ctrl or Alt so they do not swallow normal typing.",
        )
        .small()
        .weak(),
    );
    let filter = state.keymap_filter.trim().to_ascii_lowercase();
    egui::Grid::new("keymap_grid")
        .num_columns(4)
        .spacing([12.0, 4.0])
        .striped(true)
        .show(ui, |ui| {
            ui.label(RichText::new("Action").strong());
            ui.label(RichText::new("Shortcut").strong());
            ui.label("");
            ui.label("");
            ui.end_row();
            for action in KeyAction::ALL {
                if !filter.is_empty() && !action.label().to_ascii_lowercase().contains(&filter) {
                    continue;
                }
                ui.label(action.label());
                let capturing = state.capturing == Some(action);
                let text = if capturing {
                    "Press keys...".to_string()
                } else {
                    let s = tree.keymap.shortcut(action);
                    if s.is_empty() {
                        "(none)".to_string()
                    } else {
                        s
                    }
                };
                if ui
                    .add(egui::Button::new(text).min_size(egui::vec2(130.0, 0.0)))
                    .clicked()
                {
                    state.capturing = if capturing { None } else { Some(action) };
                }
                if ui
                    .add_enabled(!tree.keymap.is_default(action), egui::Button::new("Reset"))
                    .clicked()
                {
                    tree.keymap.reset(action);
                }
                let conflicts = tree.keymap.conflicts_for(action);
                if !conflicts.is_empty() {
                    let names: Vec<&str> = conflicts.iter().map(|c| c.label()).collect();
                    ui.colored_label(WARN_COLOR, format!("Conflicts with {}", names.join(", ")));
                } else if tree
                    .keymap
                    .chord(action)
                    .is_some_and(|c| c.is_plain_typing())
                {
                    ui.colored_label(WARN_COLOR, "No Ctrl/Alt: may block typing");
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_restores_snapshot() {
        let mut tree = SessionTree::default();
        let mut state = OptionsDialogState::default();
        state.open_section(&tree, OptionsSection::Keyboard);
        assert!(state.open);
        tree.preferences.confirm_app_close = false;
        tree.keymap.set(KeyAction::Find, "Ctrl+F3").unwrap();
        tree.default_session.scrollback_lines = 42;
        state.cancel(&mut tree);
        assert!(!state.open);
        assert!(tree.preferences.confirm_app_close);
        assert_eq!(tree.keymap.shortcut(KeyAction::Find), "Ctrl+Shift+F");
        assert_eq!(tree.default_session.scrollback_lines, 10_000);
    }

    #[test]
    fn dialog_renders_every_section_headlessly() {
        let ctx = egui::Context::default();
        let mut tree = SessionTree::sample();
        tree.color_schemes.push(ColorSchemeDef {
            name: "Mine".into(),
            ..Default::default()
        });
        for section in OptionsSection::ALL {
            let mut state = OptionsDialogState::default();
            state.open_section(&tree, section);
            for _ in 0..2 {
                let mut out = ctx.run_ui(Default::default(), |ui| {
                    let outcome = show_options_dialog(ui.ctx(), &mut state, &mut tree, &[]);
                    assert!(matches!(outcome, OptionsOutcome::None));
                });
                out.textures_delta.clear();
            }
            assert!(state.open);
        }
    }

    #[test]
    fn default_session_edits_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let mut tree = SessionTree::default();
        tree.default_session.scrollback_lines = 5000;
        tree.default_session.color_scheme = "Solarized Light".into();
        tree.default_session.foreground_color = Some("#eeeeee".into());
        tree.default_session.keepalive_secs = 15;
        tree.save_to_toml_atomic(&path).unwrap();
        let back = SessionTree::load_from_toml(&path).unwrap();
        assert_eq!(back.default_session, tree.default_session);
    }
}
