//! Button Bar actions, send-string escape sequences, and saved commands (Command Manager).

use serde::{Deserialize, Serialize};

/// Decodes backslash escape sequences in a Button Bar / saved command send string.
///
/// Supported: `\r` `\n` `\t` `\e` (ESC), `\0`, `\\`, and `\xHH` (one or two hex
/// digits, e.g. `\x03` for Ctrl+C). Any other backslash sequence, a trailing backslash, or an
/// invalid `\x` is kept literally. Safe on arbitrary UTF-8 (non-ASCII text passes through).
pub fn parse_send_escapes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' || i + 1 >= bytes.len() {
            out.push(b);
            i += 1;
            continue;
        }
        let next = bytes[i + 1];
        match next {
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'e' => {
                out.push(0x1b);
                i += 2;
            }
            b'0' => {
                out.push(0);
                i += 2;
            }
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'x' => {
                let mut value: u32 = 0;
                let mut digits = 0;
                let mut j = i + 2;
                while j < bytes.len() && digits < 2 {
                    let Some(d) = (bytes[j] as char).to_digit(16) else {
                        break;
                    };
                    value = value * 16 + d;
                    digits += 1;
                    j += 1;
                }
                if digits == 0 {
                    out.push(b'\\');
                    out.push(b'x');
                    i += 2;
                } else {
                    out.push(value as u8);
                    i = j;
                }
            }
            _ => {
                out.push(b'\\');
                // Copy the next character whole so multi-byte UTF-8 stays intact.
                let ch_len = input[i + 1..].chars().next().map_or(1, char::len_utf8);
                out.extend_from_slice(&bytes[i + 1..i + 1 + ch_len]);
                i += 1 + ch_len;
            }
        }
    }
    out
}

/// What clicking a Button Bar button does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonAction {
    /// Send `command` (with escape sequences decoded) to the target tab(s).
    #[default]
    SendString,
    /// Open/connect the saved session named by `session`.
    LaunchSession,
    /// Toggle "Broadcast to All Tabs".
    ToggleBroadcast,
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
    /// Action type (defaults to sending `command`).
    #[serde(default)]
    pub action: ButtonAction,
    /// Saved session name to connect when `action` is `LaunchSession`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    /// Optional button color as an HTML color (empty = default button style).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub color: String,
}

impl Default for CommandButton {
    fn default() -> Self {
        Self {
            label: "New Button".into(),
            command: String::new(),
            send_cr: true,
            tooltip: String::new(),
            action: ButtonAction::SendString,
            session: String::new(),
            color: String::new(),
        }
    }
}

impl CommandButton {
    /// Bytes this button sends for a Send String action (escapes decoded, CR appended when set).
    pub fn send_bytes(&self) -> Vec<u8> {
        let mut bytes = parse_send_escapes(&self.command);
        if self.send_cr {
            bytes.push(b'\r');
        }
        bytes
    }
}

/// Named group of buttons displayed in the Button Bar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ButtonBarConfig {
    pub active_group: String,
    pub groups: std::collections::BTreeMap<String, Vec<CommandButton>>,
    /// Display order of groups. Names missing here follow in sorted order after listed ones.
    pub group_order: Vec<String>,
}

impl Default for ButtonBarConfig {
    fn default() -> Self {
        let button = |label: &str, tooltip: &str| CommandButton {
            label: label.into(),
            command: label.into(),
            send_cr: true,
            tooltip: tooltip.into(),
            ..Default::default()
        };
        let mut groups = std::collections::BTreeMap::new();
        groups.insert(
            "Default".to_string(),
            vec![
                button("ls -la", "List directory contents"),
                button("uname -a", "Show OS & kernel info"),
                button("uptime", "Show host uptime and load"),
                button("df -h", "Show disk usage"),
                button("clear", "Clear terminal screen"),
            ],
        );
        Self {
            active_group: "Default".to_string(),
            groups,
            group_order: vec!["Default".to_string()],
        }
    }
}

impl ButtonBarConfig {
    /// Group names in display order.
    pub fn ordered_groups(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for name in &self.group_order {
            if self.groups.contains_key(name) && !out.contains(name) {
                out.push(name.clone());
            }
        }
        for name in self.groups.keys() {
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
        out
    }

    /// Active group name, falling back to the first group when the active one is missing.
    pub fn effective_active_group(&self) -> Option<String> {
        if self.groups.contains_key(&self.active_group) {
            Some(self.active_group.clone())
        } else {
            self.ordered_groups().into_iter().next()
        }
    }

    fn unique_group_name(&self, base: &str) -> String {
        if !self.groups.contains_key(base) {
            return base.to_string();
        }
        (2..)
            .map(|n| format!("{base} {n}"))
            .find(|c| !self.groups.contains_key(c))
            .unwrap_or_else(|| base.to_string())
    }

    /// Adds an empty group and returns its (unique) name.
    pub fn add_group(&mut self, base: &str) -> String {
        let base = if base.trim().is_empty() {
            "New Group"
        } else {
            base.trim()
        };
        let name = self.unique_group_name(base);
        self.groups.insert(name.clone(), Vec::new());
        self.group_order = self.ordered_groups();
        self.group_order.retain(|g| g != &name);
        self.group_order.push(name.clone());
        name
    }

    /// Renames a group. Fails on empty/duplicate names or unknown groups.
    pub fn rename_group(&mut self, old: &str, new: &str) -> bool {
        let new = new.trim();
        if new.is_empty() || !self.groups.contains_key(old) {
            return false;
        }
        if old == new {
            return true;
        }
        if self.groups.contains_key(new) {
            return false;
        }
        let buttons = self.groups.remove(old).unwrap_or_default();
        self.groups.insert(new.to_string(), buttons);
        self.group_order = self.ordered_groups();
        for g in &mut self.group_order {
            if g == old {
                *g = new.to_string();
            }
        }
        if self.active_group == old {
            self.active_group = new.to_string();
        }
        true
    }

    /// Deletes a group. The last remaining group cannot be deleted.
    pub fn delete_group(&mut self, name: &str) -> bool {
        if self.groups.len() <= 1 || !self.groups.contains_key(name) {
            return false;
        }
        self.groups.remove(name);
        self.group_order = self.ordered_groups();
        if self.active_group == name {
            self.active_group = self.ordered_groups().into_iter().next().unwrap_or_default();
        }
        true
    }

    /// Moves a group left (-1) or right (+1) in the display order.
    pub fn move_group(&mut self, name: &str, delta: i32) -> bool {
        let mut order = self.ordered_groups();
        let Some(i) = order.iter().position(|g| g == name) else {
            return false;
        };
        let j = i as i32 + delta;
        if j < 0 || j as usize >= order.len() {
            return false;
        }
        order.swap(i, j as usize);
        self.group_order = order;
        true
    }

    /// Moves a button within a group by `delta` positions.
    pub fn move_button(&mut self, group: &str, index: usize, delta: i32) -> bool {
        let Some(buttons) = self.groups.get_mut(group) else {
            return false;
        };
        let j = index as i32 + delta;
        if index >= buttons.len() || j < 0 || j as usize >= buttons.len() {
            return false;
        }
        buttons.swap(index, j as usize);
        true
    }

    /// Duplicates a button, inserting the copy right after it. Returns the copy's index.
    pub fn duplicate_button(&mut self, group: &str, index: usize) -> Option<usize> {
        let buttons = self.groups.get_mut(group)?;
        let mut copy = buttons.get(index)?.clone();
        copy.label = format!("{} copy", copy.label);
        buttons.insert(index + 1, copy);
        Some(index + 1)
    }

    pub fn delete_button(&mut self, group: &str, index: usize) -> bool {
        let Some(buttons) = self.groups.get_mut(group) else {
            return false;
        };
        if index >= buttons.len() {
            return false;
        }
        buttons.remove(index);
        true
    }
}

/// One saved command in the Command Manager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedCommand {
    pub label: String,
    /// Send string; escape sequences (`\r`, `\n`, `\t`, `\xHH`, `\\`) are decoded on send.
    pub command: String,
    pub send_cr: bool,
}

impl Default for SavedCommand {
    fn default() -> Self {
        Self {
            label: String::new(),
            command: String::new(),
            send_cr: true,
        }
    }
}

impl SavedCommand {
    pub fn send_bytes(&self) -> Vec<u8> {
        let mut bytes = parse_send_escapes(&self.command);
        if self.send_cr {
            bytes.push(b'\r');
        }
        bytes
    }

    /// Case-insensitive match against label or command text.
    pub fn matches_filter(&self, filter: &str) -> bool {
        let f = filter.trim().to_lowercase();
        f.is_empty()
            || self.label.to_lowercase().contains(&f)
            || self.command.to_lowercase().contains(&f)
    }
}

/// Named folder/group of saved commands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CommandGroup {
    pub name: String,
    pub commands: Vec<SavedCommand>,
}

/// Command Manager contents persisted in `sessions.toml` under `[[command_groups]]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommandManagerConfig {
    pub groups: Vec<CommandGroup>,
}

impl CommandManagerConfig {
    pub fn add_group(&mut self, base: &str) -> usize {
        let base = if base.trim().is_empty() {
            "New Folder"
        } else {
            base.trim()
        };
        let mut name = base.to_string();
        let mut n = 2;
        while self.groups.iter().any(|g| g.name == name) {
            name = format!("{base} {n}");
            n += 1;
        }
        self.groups.push(CommandGroup {
            name,
            commands: Vec::new(),
        });
        self.groups.len() - 1
    }

    pub fn move_group(&mut self, index: usize, delta: i32) -> bool {
        let j = index as i32 + delta;
        if index >= self.groups.len() || j < 0 || j as usize >= self.groups.len() {
            return false;
        }
        self.groups.swap(index, j as usize);
        true
    }

    pub fn move_command(&mut self, group: usize, index: usize, delta: i32) -> bool {
        let Some(g) = self.groups.get_mut(group) else {
            return false;
        };
        let j = index as i32 + delta;
        if index >= g.commands.len() || j < 0 || j as usize >= g.commands.len() {
            return false;
        }
        g.commands.swap(index, j as usize);
        true
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_are_decoded() {
        assert_eq!(parse_send_escapes(r"a\rb"), b"a\rb");
        assert_eq!(parse_send_escapes(r"a\nb"), b"a\nb");
        assert_eq!(parse_send_escapes(r"a\tb"), b"a\tb");
        assert_eq!(parse_send_escapes(r"\x03"), vec![0x03]);
        assert_eq!(parse_send_escapes(r"\x1b[A"), b"\x1b[A");
        assert_eq!(parse_send_escapes(r"\x4"), vec![0x04]);
        assert_eq!(parse_send_escapes(r"c:\\temp"), b"c:\\temp");
        assert_eq!(parse_send_escapes(r"\e"), vec![0x1b]);
        assert_eq!(parse_send_escapes(r"\0"), vec![0]);
    }

    #[test]
    fn invalid_or_unknown_escapes_are_kept_literally_and_utf8_is_safe() {
        assert_eq!(parse_send_escapes(r"\q"), b"\\q");
        assert_eq!(parse_send_escapes(r"\xZZ"), b"\\xZZ");
        assert_eq!(parse_send_escapes(r"\x"), b"\\x");
        assert_eq!(parse_send_escapes("abc\\"), b"abc\\");
        assert_eq!(parse_send_escapes(r"\u754c"), "\\u754c".as_bytes());
        assert_eq!(
            parse_send_escapes("\\\u{754c}ok"),
            "\\\u{754c}ok".as_bytes()
        );
        assert_eq!(parse_send_escapes("caf\u{e9} \\r"), b"caf\xc3\xa9 \r");
        assert_eq!(parse_send_escapes(""), b"");
    }

    #[test]
    fn send_bytes_appends_cr_when_requested() {
        let mut b = CommandButton {
            command: r"show\tver".into(),
            send_cr: true,
            ..Default::default()
        };
        assert_eq!(b.send_bytes(), b"show\tver\r");
        b.send_cr = false;
        assert_eq!(b.send_bytes(), b"show\tver");
        let c = SavedCommand {
            command: r"\x03".into(),
            send_cr: false,
            ..Default::default()
        };
        assert_eq!(c.send_bytes(), vec![3]);
    }

    #[test]
    fn button_bar_group_and_button_crud() {
        let mut cfg = ButtonBarConfig::default();
        let g = cfg.add_group("Ops");
        assert_eq!(g, "Ops");
        assert_eq!(cfg.add_group("Ops"), "Ops 2");
        assert!(cfg.rename_group("Ops 2", "Net"));
        assert!(!cfg.rename_group("Net", "Ops"));
        assert!(!cfg.rename_group("Net", " "));
        cfg.active_group = "Net".into();
        assert!(cfg.rename_group("Net", "Network"));
        assert_eq!(cfg.active_group, "Network");
        assert_eq!(cfg.ordered_groups(), vec!["Default", "Ops", "Network"]);
        assert!(cfg.move_group("Network", -1));
        assert_eq!(cfg.ordered_groups(), vec!["Default", "Network", "Ops"]);
        assert!(!cfg.move_group("Default", -1));
        assert!(cfg.delete_group("Ops"));
        assert!(!cfg.delete_group("missing"));

        assert!(!cfg.move_button("Default", 0, -1));
        assert!(cfg.move_button("Default", 0, 1));
        assert_eq!(cfg.groups["Default"][0].label, "uname -a");
        assert_eq!(cfg.duplicate_button("Default", 0), Some(1));
        assert_eq!(cfg.groups["Default"][1].label, "uname -a copy");
        assert!(cfg.delete_button("Default", 1));
        assert!(!cfg.delete_button("Default", 99));
        assert!(cfg.delete_group("Network"));
        assert!(!cfg.delete_group("Default"), "last group is kept");
    }

    #[test]
    fn legacy_button_bar_toml_loads_with_defaults() {
        let legacy = r#"
[button_bar]
active_group = "Default"

[[button_bar.groups.Default]]
label = "ls"
command = "ls -la"
"#;
        #[derive(Deserialize)]
        struct Wrap {
            button_bar: ButtonBarConfig,
        }
        let w: Wrap = toml::from_str(legacy).unwrap();
        let b = &w.button_bar.groups["Default"][0];
        assert!(b.send_cr);
        assert_eq!(b.action, ButtonAction::SendString);
        assert!(b.color.is_empty());
        assert_eq!(w.button_bar.ordered_groups(), vec!["Default"]);
        assert_eq!(w.button_bar.ordered_groups(), vec!["Default"]);
    }

    #[test]
    fn command_manager_crud_and_filter() {
        let mut cm = CommandManagerConfig::default();
        let a = cm.add_group("Cisco");
        assert_eq!(cm.add_group("Cisco"), 1);
        assert_eq!(cm.groups[1].name, "Cisco 2");
        cm.groups[a].commands.push(SavedCommand {
            label: "Show version".into(),
            command: "show version".into(),
            send_cr: true,
        });
        cm.groups[a].commands.push(SavedCommand {
            label: "Interfaces".into(),
            command: "show ip interface brief".into(),
            send_cr: true,
        });
        assert!(cm.move_command(a, 1, -1));
        assert_eq!(cm.groups[a].commands[0].label, "Interfaces");
        assert!(cm.move_group(1, -1));
        assert_eq!(cm.groups[0].name, "Cisco 2");
        assert!(cm.groups[1].commands[1].matches_filter("VERSION"));
        assert!(cm.groups[1].commands[0].matches_filter("interface"));
        assert!(!cm.groups[1].commands[0].matches_filter("zzz"));
        assert!(cm.groups[1].commands[0].matches_filter(""));
    }
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use crate::config::SessionTree;

    #[test]
    fn button_bar_actions_and_command_groups_round_trip() {
        let mut tree = SessionTree::default();
        let group = tree.button_bar.add_group("Ops");
        tree.button_bar.groups.get_mut(&group).unwrap().extend([
            CommandButton {
                label: "Interrupt".into(),
                command: r"\x03".into(),
                send_cr: false,
                color: "#336699".into(),
                ..Default::default()
            },
            CommandButton {
                label: "Web".into(),
                action: ButtonAction::LaunchSession,
                session: "Lab/web-1".into(),
                ..Default::default()
            },
            CommandButton {
                label: "Broadcast".into(),
                action: ButtonAction::ToggleBroadcast,
                ..Default::default()
            },
        ]);
        tree.button_bar.move_group(&group, -1);
        let gi = tree.command_groups.len();
        let mut cm = CommandManagerConfig {
            groups: std::mem::take(&mut tree.command_groups),
        };
        cm.add_group("Cisco");
        cm.groups[gi].commands.push(SavedCommand {
            label: "Version".into(),
            command: "show version".into(),
            send_cr: true,
        });
        tree.command_groups = cm.groups;

        let text = tree.to_toml_string().unwrap();
        let back = SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back, tree);
        assert_eq!(back.button_bar.ordered_groups()[0], "Ops");
        let ops = &back.button_bar.groups["Ops"];
        assert_eq!(ops[0].send_bytes(), vec![0x03]);
        assert_eq!(ops[1].action, ButtonAction::LaunchSession);
        assert_eq!(ops[2].action, ButtonAction::ToggleBroadcast);
        assert_eq!(
            back.command_groups[0].commands[0].send_bytes(),
            b"show version\r"
        );

        let legacy = SessionTree::from_toml_str("[default_session]\nport = 22\n").unwrap();
        assert!(legacy.command_groups.is_empty());
    }

    #[test]
    fn find_session_by_name_or_path() {
        let tree = SessionTree::sample();
        let choices = tree.all_session_choices();
        assert!(!choices.is_empty());
        let (name, path) = choices[0].clone();
        let by_path = tree.find_session_by_name(&path).unwrap();
        let by_name = tree.find_session_by_name(&name).unwrap();
        assert_eq!(by_path, by_name);
        assert_eq!(tree.find_session_by_name("no such session"), None);
        assert_eq!(tree.find_session_by_name(""), None);
    }
}
