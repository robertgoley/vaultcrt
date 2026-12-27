//! Configurable keyboard shortcuts for core app and terminal actions.
//!
//! Shortcuts are stored as strings such as `"Ctrl+Shift+F"` or `"Alt+Q"`. Only overrides of
//! the built-in defaults are persisted (`[keymap]` in `sessions.toml`), so legacy configs keep
//! the default shortcuts and future default changes reach users who never customized them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Actions that can be bound to a keyboard shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyAction {
    QuickConnect,
    NewLocalShell,
    CloseTab,
    NextTab,
    PreviousTab,
    Find,
    Copy,
    CopyAlternate,
    Paste,
    PastePrimary,
    ToggleBroadcast,
    ToggleSessionManager,
    ToggleButtonBar,
    ToggleCommandManager,
    ToggleCommandWindow,
    ToggleForwardingManager,
    ToggleSftpPanel,
    FontZoomIn,
    FontZoomOut,
    FontZoomReset,
    GlobalOptions,
}

impl KeyAction {
    pub const ALL: [KeyAction; 21] = [
        KeyAction::QuickConnect,
        KeyAction::NewLocalShell,
        KeyAction::CloseTab,
        KeyAction::NextTab,
        KeyAction::PreviousTab,
        KeyAction::Find,
        KeyAction::Copy,
        KeyAction::CopyAlternate,
        KeyAction::Paste,
        KeyAction::PastePrimary,
        KeyAction::ToggleBroadcast,
        KeyAction::ToggleSessionManager,
        KeyAction::ToggleButtonBar,
        KeyAction::ToggleCommandManager,
        KeyAction::ToggleCommandWindow,
        KeyAction::ToggleForwardingManager,
        KeyAction::ToggleSftpPanel,
        KeyAction::FontZoomIn,
        KeyAction::FontZoomOut,
        KeyAction::FontZoomReset,
        KeyAction::GlobalOptions,
    ];

    /// Stable identifier used as the TOML key.
    pub const fn id(self) -> &'static str {
        match self {
            KeyAction::QuickConnect => "quick_connect",
            KeyAction::NewLocalShell => "new_local_shell",
            KeyAction::CloseTab => "close_tab",
            KeyAction::NextTab => "next_tab",
            KeyAction::PreviousTab => "previous_tab",
            KeyAction::Find => "find",
            KeyAction::Copy => "copy",
            KeyAction::CopyAlternate => "copy_alternate",
            KeyAction::Paste => "paste",
            KeyAction::PastePrimary => "paste_primary",
            KeyAction::ToggleBroadcast => "toggle_broadcast",
            KeyAction::ToggleSessionManager => "toggle_session_manager",
            KeyAction::ToggleButtonBar => "toggle_button_bar",
            KeyAction::ToggleCommandManager => "toggle_command_manager",
            KeyAction::ToggleCommandWindow => "toggle_command_window",
            KeyAction::ToggleForwardingManager => "toggle_forwarding_manager",
            KeyAction::ToggleSftpPanel => "toggle_sftp_panel",
            KeyAction::FontZoomIn => "font_zoom_in",
            KeyAction::FontZoomOut => "font_zoom_out",
            KeyAction::FontZoomReset => "font_zoom_reset",
            KeyAction::GlobalOptions => "global_options",
        }
    }

    pub fn from_id(id: &str) -> Option<KeyAction> {
        KeyAction::ALL.into_iter().find(|a| a.id() == id)
    }

    /// Human-readable label for the keymap editor.
    pub const fn label(self) -> &'static str {
        match self {
            KeyAction::QuickConnect => "Quick Connect",
            KeyAction::NewLocalShell => "New Local Shell Tab",
            KeyAction::CloseTab => "Close Active Tab",
            KeyAction::NextTab => "Next Tab",
            KeyAction::PreviousTab => "Previous Tab",
            KeyAction::Find => "Find in Scrollback",
            KeyAction::Copy => "Copy Selection",
            KeyAction::CopyAlternate => "Copy Selection (alternate)",
            KeyAction::Paste => "Paste",
            KeyAction::PastePrimary => {
                if cfg!(windows) {
                    "Paste (alternate)"
                } else {
                    "Paste Selection (Primary)"
                }
            }
            KeyAction::ToggleBroadcast => "Toggle Broadcast to All Tabs",
            KeyAction::ToggleSessionManager => "Toggle Session Manager",
            KeyAction::ToggleButtonBar => "Toggle Button Bar",
            KeyAction::ToggleCommandManager => "Toggle Command Manager",
            KeyAction::ToggleCommandWindow => "Toggle Command Window",
            KeyAction::ToggleForwardingManager => "Toggle Forwarding Manager",
            KeyAction::ToggleSftpPanel => "Toggle SFTP Panel",
            KeyAction::FontZoomIn => "Increase Font Size",
            KeyAction::FontZoomOut => "Decrease Font Size",
            KeyAction::FontZoomReset => "Reset Font Size",
            KeyAction::GlobalOptions => "Open Global Options",
        }
    }

    /// Built-in default shortcut (empty = unbound by default).
    pub const fn default_shortcut(self) -> &'static str {
        match self {
            KeyAction::QuickConnect => "Alt+Q",
            KeyAction::NewLocalShell => "Ctrl+Shift+T",
            KeyAction::CloseTab => "Ctrl+Shift+W",
            KeyAction::NextTab => "Ctrl+Tab",
            KeyAction::PreviousTab => "Ctrl+Shift+Tab",
            KeyAction::Find => "Ctrl+Shift+F",
            KeyAction::Copy => "Ctrl+Shift+C",
            KeyAction::CopyAlternate => "Ctrl+Insert",
            KeyAction::Paste => "Ctrl+Shift+V",
            KeyAction::PastePrimary => "Shift+Insert",
            KeyAction::ToggleBroadcast => "",
            KeyAction::ToggleSessionManager => "",
            KeyAction::ToggleButtonBar => "",
            KeyAction::ToggleCommandManager => "",
            KeyAction::ToggleCommandWindow => "",
            KeyAction::ToggleForwardingManager => "",
            KeyAction::ToggleSftpPanel => "",
            KeyAction::FontZoomIn => "Ctrl+=",
            KeyAction::FontZoomOut => "Ctrl+-",
            KeyAction::FontZoomReset => "Ctrl+0",
            KeyAction::GlobalOptions => "",
        }
    }

    /// Copy and paste actions. They act on the focused terminal and are left alone while
    /// another widget (such as a text field) has keyboard focus.
    pub const fn is_clipboard(self) -> bool {
        matches!(
            self,
            KeyAction::Copy | KeyAction::CopyAlternate | KeyAction::Paste | KeyAction::PastePrimary
        )
    }
}

/// Persisted keymap overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeymapConfig {
    /// Action id -> shortcut string. An empty string unbinds the action.
    pub bindings: BTreeMap<String, String>,
}

impl KeymapConfig {
    /// Effective shortcut string for `action` (override or default).
    pub fn shortcut(&self, action: KeyAction) -> String {
        self.bindings
            .get(action.id())
            .cloned()
            .unwrap_or_else(|| action.default_shortcut().to_string())
    }

    /// Parsed effective shortcut, or `None` when unbound or invalid.
    pub fn chord(&self, action: KeyAction) -> Option<Chord> {
        Chord::parse(&self.shortcut(action))
    }

    pub fn is_default(&self, action: KeyAction) -> bool {
        match self.bindings.get(action.id()) {
            None => true,
            Some(v) => normalize_shortcut(v) == normalize_shortcut(action.default_shortcut()),
        }
    }

    /// Sets an override. Storing the default removes the override. Returns an error for an
    /// invalid non-empty shortcut.
    pub fn set(&mut self, action: KeyAction, shortcut: &str) -> Result<(), String> {
        let trimmed = shortcut.trim();
        if trimmed.is_empty() {
            if action.default_shortcut().is_empty() {
                self.bindings.remove(action.id());
            } else {
                self.bindings.insert(action.id().into(), String::new());
            }
            return Ok(());
        }
        let chord =
            Chord::parse(trimmed).ok_or_else(|| format!("Invalid shortcut \"{trimmed}\""))?;
        let canonical = chord.to_string();
        if canonical == normalize_shortcut(action.default_shortcut()) {
            self.bindings.remove(action.id());
        } else {
            self.bindings.insert(action.id().into(), canonical);
        }
        Ok(())
    }

    pub fn reset(&mut self, action: KeyAction) {
        self.bindings.remove(action.id());
    }

    pub fn reset_all(&mut self) {
        self.bindings.clear();
    }

    /// Actions whose effective shortcut equals that of another action.
    pub fn conflicts(&self) -> Vec<(KeyAction, KeyAction)> {
        let mut out = Vec::new();
        let chords: Vec<(KeyAction, Option<Chord>)> =
            KeyAction::ALL.iter().map(|&a| (a, self.chord(a))).collect();
        for (i, (a, ca)) in chords.iter().enumerate() {
            for (b, cb) in chords.iter().skip(i + 1) {
                if let (Some(x), Some(y)) = (ca, cb)
                    && x == y
                {
                    out.push((*a, *b));
                }
            }
        }
        out
    }

    /// Other actions that share `action`'s shortcut.
    pub fn conflicts_for(&self, action: KeyAction) -> Vec<KeyAction> {
        let Some(c) = self.chord(action) else {
            return Vec::new();
        };
        KeyAction::ALL
            .into_iter()
            .filter(|&o| o != action && self.chord(o).as_ref() == Some(&c))
            .collect()
    }

    /// Finds the action bound to `chord`. When several actions share a chord, the first in
    /// `KeyAction::ALL` order wins (deterministic).
    pub fn action_for(&self, chord: &Chord) -> Option<KeyAction> {
        KeyAction::ALL
            .into_iter()
            .find(|&a| self.chord(a).as_ref() == Some(chord))
    }
}

/// Canonical shortcut text (parsed and re-rendered), or the trimmed input if invalid.
pub fn normalize_shortcut(s: &str) -> String {
    Chord::parse(s)
        .map(|c| c.to_string())
        .unwrap_or_else(|| s.trim().to_string())
}

/// A parsed keyboard shortcut: modifiers plus a key name (egui `Key::name` style).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Chord {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    /// Command on macOS / Windows key elsewhere.
    pub cmd: bool,
    pub key: String,
}

/// Normalizes key names to egui's `Key::name()` spelling.
pub fn canonical_key_name(name: &str) -> Option<String> {
    let n = name.trim();
    if n.is_empty() {
        return None;
    }
    let lower = n.to_ascii_lowercase();
    let fixed = match lower.as_str() {
        "+" | "plus" => "Plus",
        "=" | "equals" => "Equals",
        "-" | "minus" => "Minus",
        "esc" | "escape" => "Escape",
        "return" | "enter" => "Enter",
        "space" | "spacebar" => "Space",
        "del" | "delete" => "Delete",
        "ins" | "insert" => "Insert",
        "pgup" | "pageup" | "page up" => "PageUp",
        "pgdn" | "pagedown" | "page down" => "PageDown",
        "up" | "arrowup" => "ArrowUp",
        "down" | "arrowdown" => "ArrowDown",
        "left" | "arrowleft" => "ArrowLeft",
        "right" | "arrowright" => "ArrowRight",
        "," | "comma" => "Comma",
        "." | "period" => "Period",
        "/" | "slash" => "Slash",
        "\\" | "backslash" => "Backslash",
        ";" | "semicolon" => "Semicolon",
        "'" | "quote" => "Quote",
        "[" | "openbracket" => "OpenBracket",
        "]" | "closebracket" => "CloseBracket",
        "`" | "backtick" | "backquote" => "Backtick",
        "tab" => "Tab",
        "home" => "Home",
        "end" => "End",
        "backspace" => "Backspace",
        _ => "",
    };
    if !fixed.is_empty() {
        return Some(fixed.to_string());
    }
    if lower.len() == 1 {
        let c = lower.chars().next()?;
        if c.is_ascii_alphanumeric() {
            return Some(c.to_ascii_uppercase().to_string());
        }
        return None;
    }
    if let Some(num) = lower.strip_prefix('f')
        && let Ok(n) = num.parse::<u8>()
        && (1..=35).contains(&n)
    {
        return Some(format!("F{n}"));
    }
    None
}

/// Display spelling of a canonical key name.
fn display_key(key: &str) -> &str {
    match key {
        "Plus" => "+",
        "Equals" => "=",
        "Minus" => "-",
        other => other,
    }
}

impl Chord {
    pub fn new(ctrl: bool, shift: bool, alt: bool, key: &str) -> Option<Chord> {
        Some(Chord {
            ctrl,
            shift,
            alt,
            cmd: false,
            key: canonical_key_name(key)?,
        })
    }

    /// Parses `"Ctrl+Shift+F"`, `"alt+q"`, `"Ctrl+="`, `"Ctrl++"`. Modifier names: Ctrl/Control,
    /// Shift, Alt/Option, Cmd/Command/Super/Win/Meta. Returns `None` for invalid input.
    pub fn parse(text: &str) -> Option<Chord> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let mut chord = Chord {
            ctrl: false,
            shift: false,
            alt: false,
            cmd: false,
            key: String::new(),
        };
        // Split on '+', treating a trailing '+' (or "++") as the Plus key.
        let mut parts: Vec<String> = Vec::new();
        let mut cur = String::new();
        let chars: Vec<char> = text.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            if c == '+' && !cur.trim().is_empty() && i + 1 < chars.len() {
                parts.push(cur.trim().to_string());
                cur.clear();
            } else if c == '+' && cur.trim().is_empty() && i + 1 == chars.len() {
                cur.push('+');
            } else if c == '+' && !cur.trim().is_empty() && i + 1 == chars.len() {
                parts.push(cur.trim().to_string());
                cur.clear();
                cur.push('+');
            } else {
                cur.push(c);
            }
        }
        if !cur.trim().is_empty() {
            parts.push(cur.trim().to_string());
        }
        let (key, mods) = parts.split_last()?;
        for m in mods {
            match m.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => chord.ctrl = true,
                "shift" => chord.shift = true,
                "alt" | "option" | "opt" => chord.alt = true,
                "cmd" | "command" | "super" | "win" | "meta" => chord.cmd = true,
                _ => return None,
            }
        }
        chord.key = canonical_key_name(key)?;
        Some(chord)
    }

    /// True when the shortcut has no Ctrl/Alt/Cmd modifier and would therefore swallow
    /// ordinary typing in the terminal.
    pub fn is_plain_typing(&self) -> bool {
        let non_typing = self.key == "Insert"
            || (self.key.len() > 1
                && self.key.starts_with('F')
                && self.key[1..].chars().all(|c| c.is_ascii_digit()));
        !self.ctrl && !self.alt && !self.cmd && !non_typing
    }
}

impl std::fmt::Display for Chord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.ctrl {
            write!(f, "Ctrl+")?;
        }
        if self.alt {
            write!(f, "Alt+")?;
        }
        if self.shift {
            write!(f, "Shift+")?;
        }
        if self.cmd {
            write!(f, "Cmd+")?;
        }
        write!(f, "{}", display_key(&self.key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        let c = Chord::parse("ctrl+shift+f").unwrap();
        assert!(c.ctrl && c.shift && !c.alt);
        assert_eq!(c.key, "F");
        assert_eq!(c.to_string(), "Ctrl+Shift+F");
        assert_eq!(Chord::parse("Alt+Q").unwrap().to_string(), "Alt+Q");
        assert_eq!(Chord::parse("Ctrl+=").unwrap().key, "Equals");
        assert_eq!(Chord::parse("Ctrl+=").unwrap().to_string(), "Ctrl+=");
        assert_eq!(Chord::parse("Ctrl++").unwrap().key, "Plus");
        assert_eq!(Chord::parse("Ctrl++").unwrap().to_string(), "Ctrl++");
        assert_eq!(Chord::parse("Ctrl+-").unwrap().to_string(), "Ctrl+-");
        assert_eq!(Chord::parse("Ctrl+Shift+Tab").unwrap().key, "Tab");
        assert_eq!(Chord::parse("control + f5").unwrap().to_string(), "Ctrl+F5");
        assert!(Chord::parse("").is_none());
        assert!(Chord::parse("Hyper+K").is_none());
        assert!(Chord::parse("Ctrl+NotAKey").is_none());
    }

    #[test]
    fn defaults_and_overrides() {
        let mut k = KeymapConfig::default();
        assert_eq!(k.shortcut(KeyAction::Find), "Ctrl+Shift+F");
        assert!(k.is_default(KeyAction::Find));
        k.set(KeyAction::Find, "ctrl+f3").unwrap();
        assert_eq!(k.shortcut(KeyAction::Find), "Ctrl+F3");
        assert!(!k.is_default(KeyAction::Find));
        k.set(KeyAction::Find, "Ctrl+Shift+F").unwrap();
        assert!(k.is_default(KeyAction::Find));
        assert!(k.bindings.is_empty());
        k.set(KeyAction::QuickConnect, "").unwrap();
        assert_eq!(k.shortcut(KeyAction::QuickConnect), "");
        assert!(k.chord(KeyAction::QuickConnect).is_none());
        assert!(k.set(KeyAction::QuickConnect, "Ctrl+???").is_err());
        k.reset_all();
        assert!(k.bindings.is_empty());
    }

    #[test]
    fn clipboard_bindings_are_in_the_keymap() {
        let k = KeymapConfig::default();
        for (chord, action) in [
            ("Ctrl+Shift+C", KeyAction::Copy),
            ("Ctrl+Insert", KeyAction::CopyAlternate),
            ("Ctrl+Shift+V", KeyAction::Paste),
            ("Shift+Insert", KeyAction::PastePrimary),
        ] {
            let c = Chord::parse(chord).unwrap();
            assert_eq!(k.action_for(&c), Some(action));
            assert!(action.is_clipboard());
            assert!(!c.is_plain_typing());
        }
        assert!(Chord::parse("Shift+A").unwrap().is_plain_typing());
        assert!(Chord::parse("F").unwrap().is_plain_typing());
        assert!(!Chord::parse("F5").unwrap().is_plain_typing());
    }

    #[test]
    fn conflicts_are_detected() {
        let mut k = KeymapConfig::default();
        assert!(k.conflicts().is_empty());
        k.set(KeyAction::CloseTab, "Alt+Q").unwrap();
        assert_eq!(
            k.conflicts(),
            vec![(KeyAction::QuickConnect, KeyAction::CloseTab)]
        );
        assert_eq!(
            k.conflicts_for(KeyAction::CloseTab),
            vec![KeyAction::QuickConnect]
        );
        assert_eq!(
            k.action_for(&Chord::parse("Alt+Q").unwrap()),
            Some(KeyAction::QuickConnect)
        );
        k.reset(KeyAction::CloseTab);
        assert!(k.conflicts().is_empty());
    }

    #[test]
    fn toml_round_trip_and_legacy() {
        let tree =
            crate::config::SessionTree::from_toml_str("[preferences]\nconfirm_app_close = false\n")
                .unwrap();
        assert!(tree.keymap.bindings.is_empty());
        let mut tree = tree;
        tree.keymap.set(KeyAction::Find, "Ctrl+F3").unwrap();
        let text = tree.to_toml_string().unwrap();
        assert!(text.contains("[keymap.bindings]"), "{text}");
        let back = crate::config::SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back.keymap, tree.keymap);
        assert_eq!(back.keymap.shortcut(KeyAction::Find), "Ctrl+F3");
    }
}
