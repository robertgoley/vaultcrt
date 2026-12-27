//! User-defined terminal color schemes persisted in `sessions.toml` (`[[color_schemes]]`).
//!
//! Built-in schemes live in `vaultcrt_term::scheme`; custom schemes are stored here as HTML
//! color strings (`#rrggbb`) so the core crate stays independent of the GUI.

use serde::{Deserialize, Serialize};

use crate::color::{format_html_color, parse_html_color};
use crate::config::{SessionNode, SessionTree};

fn default_true() -> bool {
    true
}

/// A custom terminal color scheme: default foreground/background, cursor, selection, and the
/// 16 ANSI colors, all as HTML color strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ColorSchemeDef {
    pub name: String,
    /// Whether the scheme is a dark theme (used for UI hints only).
    #[serde(default = "default_true")]
    pub dark: bool,
    pub foreground: String,
    pub background: String,
    pub cursor: String,
    pub selection: String,
    /// ANSI colors 0-15 (normal 0-7, bright 8-15).
    pub ansi: Vec<String>,
}

/// Labels for the 16 ANSI colors, in palette order.
pub const ANSI_LABELS: [&str; 16] = [
    "Black",
    "Red",
    "Green",
    "Yellow",
    "Blue",
    "Magenta",
    "Cyan",
    "White",
    "Bright Black",
    "Bright Red",
    "Bright Green",
    "Bright Yellow",
    "Bright Blue",
    "Bright Magenta",
    "Bright Cyan",
    "Bright White",
];

impl Default for ColorSchemeDef {
    fn default() -> Self {
        Self {
            name: "Custom".into(),
            dark: true,
            foreground: "#dcdee4".into(),
            background: "#151517".into(),
            cursor: "#ededf0".into(),
            selection: "#2b285c".into(),
            ansi: [
                "#28282d", "#f07470", "#7fd19a", "#ebc06a", "#7aa7ff", "#c49bff", "#62ccd8",
                "#c4c6cf", "#72737c", "#f58c88", "#96dfa9", "#f2cf85", "#99bdff", "#d4b5ff",
                "#7edae4", "#ededf0",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }
    }
}

impl ColorSchemeDef {
    /// Builds a scheme definition from RGB values.
    pub fn from_rgb(
        name: &str,
        dark: bool,
        foreground: [u8; 3],
        background: [u8; 3],
        cursor: [u8; 3],
        selection: [u8; 3],
        ansi: [[u8; 3]; 16],
    ) -> Self {
        Self {
            name: name.to_string(),
            dark,
            foreground: format_html_color(foreground),
            background: format_html_color(background),
            cursor: format_html_color(cursor),
            selection: format_html_color(selection),
            ansi: ansi.iter().map(|c| format_html_color(*c)).collect(),
        }
    }

    /// Parsed colors, falling back to the default scheme's color for any invalid entry.
    pub fn rgb(&self) -> SchemeRgb {
        let d = Self::default();
        let p = |s: &str, fallback: &str| {
            parse_html_color(s.trim())
                .or_else(|_| parse_html_color(fallback))
                .unwrap_or([0, 0, 0])
        };
        let mut ansi = [[0u8; 3]; 16];
        for (i, slot) in ansi.iter_mut().enumerate() {
            let v = self.ansi.get(i).map(String::as_str).unwrap_or("");
            *slot = p(v, &d.ansi[i]);
        }
        SchemeRgb {
            foreground: p(&self.foreground, &d.foreground),
            background: p(&self.background, &d.background),
            cursor: p(&self.cursor, &d.cursor),
            selection: p(&self.selection, &d.selection),
            ansi,
        }
    }

    /// Returns an error message for the first invalid or missing color, if any.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Scheme name is required".into());
        }
        let check = |label: &str, v: &str| {
            parse_html_color(v.trim())
                .map(|_| ())
                .map_err(|e| format!("{label}: {e}"))
        };
        check("Foreground", &self.foreground)?;
        check("Background", &self.background)?;
        check("Cursor", &self.cursor)?;
        check("Selection", &self.selection)?;
        if self.ansi.len() != 16 {
            return Err("A scheme needs exactly 16 ANSI colors".into());
        }
        for (i, c) in self.ansi.iter().enumerate() {
            check(ANSI_LABELS[i], c)?;
        }
        Ok(())
    }
}

/// Parsed RGB colors of a scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeRgb {
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    pub cursor: [u8; 3],
    pub selection: [u8; 3],
    pub ansi: [[u8; 3]; 16],
}

/// Names of the built-in color schemes (defined in `vaultcrt-term`).
pub const BUILTIN_SCHEME_NAMES: &[&str] = &[
    "TernaryShell Dark",
    "TernaryShell Light",
    "Solarized Dark",
    "Solarized Light",
    "Dracula",
    "Nord",
    "Gruvbox Dark",
    "Monokai",
    "Tomorrow Night",
    "GitHub Light",
];

/// The canonical name of the built-in scheme called `name` (case-insensitive).
pub fn builtin_scheme_name(name: &str) -> Option<&'static str> {
    BUILTIN_SCHEME_NAMES
        .iter()
        .copied()
        .find(|n| n.eq_ignore_ascii_case(name.trim()))
}

/// Finds a custom scheme by name (case-insensitive).
pub fn find_custom_scheme<'a>(
    schemes: &'a [ColorSchemeDef],
    name: &str,
) -> Option<&'a ColorSchemeDef> {
    schemes
        .iter()
        .find(|s| s.name.trim().eq_ignore_ascii_case(name.trim()))
}

/// Returns `base` or `base (2)`, `base (3)`, ... not used by any name in `taken`.
pub fn unique_scheme_name<'a>(taken: impl IntoIterator<Item = &'a str>, base: &str) -> String {
    let taken: Vec<String> = taken
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let base = if base.trim().is_empty() {
        "Custom"
    } else {
        base.trim()
    };
    if !taken.iter().any(|t| t == &base.to_ascii_lowercase()) {
        return base.to_string();
    }
    let mut n = 2;
    loop {
        let candidate = format!("{base} ({n})");
        if !taken.iter().any(|t| t == &candidate.to_ascii_lowercase()) {
            return candidate;
        }
        n += 1;
    }
}

fn visit_scheme_refs(nodes: &mut [SessionNode], f: &mut dyn FnMut(&mut Option<String>)) {
    for n in nodes {
        match n {
            SessionNode::Folder {
                defaults, children, ..
            } => {
                f(&mut defaults.color_scheme);
                visit_scheme_refs(children, f);
            }
            SessionNode::Session { overrides, .. } => f(&mut overrides.color_scheme),
        }
    }
}

/// Renames a custom scheme and updates every Default / folder / session assignment.
/// Returns false if `new` is empty or unchanged.
pub fn rename_color_scheme(tree: &mut SessionTree, old: &str, new: &str) -> bool {
    let new = new.trim();
    if new.is_empty() || new == old {
        return false;
    }
    let Some(s) = tree.color_schemes.iter_mut().find(|s| s.name == old) else {
        return false;
    };
    s.name = new.to_string();
    let fix = |slot: &mut Option<String>| {
        if slot.as_deref() == Some(old) {
            *slot = Some(new.to_string());
        }
    };
    if tree.default_session.color_scheme == old {
        tree.default_session.color_scheme = new.to_string();
    }
    visit_scheme_refs(&mut tree.roots, &mut |slot| fix(slot));
    true
}

/// Deletes a custom scheme; assignments to it fall back to the inherited / default scheme.
pub fn delete_color_scheme(tree: &mut SessionTree, name: &str) -> bool {
    let before = tree.color_schemes.len();
    tree.color_schemes.retain(|s| s.name != name);
    if tree.color_schemes.len() == before {
        return false;
    }
    if tree.default_session.color_scheme == name {
        tree.default_session.color_scheme = "TernaryShell Dark".into();
    }
    visit_scheme_refs(&mut tree.roots, &mut |slot| {
        if slot.as_deref() == Some(name) {
            *slot = None;
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_parse() {
        let d = ColorSchemeDef::default();
        assert!(d.validate().is_ok());
        let rgb = d.rgb();
        assert_eq!(rgb.background, [0x15, 0x15, 0x17]);
        assert_eq!(rgb.ansi[1], [0xf0, 0x74, 0x70]);
    }

    #[test]
    fn invalid_colors_fall_back_and_validate_reports() {
        let mut d = ColorSchemeDef {
            ansi: vec!["nope".into()],
            foreground: "zzz".into(),
            ..Default::default()
        };
        assert!(d.validate().is_err());
        let rgb = d.rgb();
        assert_eq!(rgb.foreground, [0xdc, 0xde, 0xe4]);
        assert_eq!(rgb.ansi[0], [0x28, 0x28, 0x2d]);
        d.ansi.clear();
        assert!(d.validate().is_err());
    }

    #[test]
    fn unique_names() {
        assert_eq!(unique_scheme_name(["Dracula"], "Mine"), "Mine");
        assert_eq!(unique_scheme_name(["dracula"], "Dracula"), "Dracula (2)");
        assert_eq!(
            unique_scheme_name(["Dracula", "Dracula (2)"], "Dracula"),
            "Dracula (3)"
        );
    }

    #[test]
    fn rename_and_delete_update_assignments() {
        let mut tree = SessionTree::default();
        tree.color_schemes.push(ColorSchemeDef {
            name: "Mine".into(),
            ..Default::default()
        });
        tree.default_session.color_scheme = "Mine".into();
        let fid = uuid::Uuid::new_v4();
        tree.roots.push(SessionNode::Folder {
            id: fid,
            name: "F".into(),
            defaults: crate::config::SessionOverride {
                color_scheme: Some("Mine".into()),
                ..Default::default()
            },
            children: vec![SessionNode::Session {
                id: uuid::Uuid::new_v4(),
                name: "s".into(),
                overrides: crate::config::SessionOverride {
                    color_scheme: Some("Mine".into()),
                    ..Default::default()
                },
            }],
        });
        assert!(!rename_color_scheme(&mut tree, "Mine", "  "));
        assert!(rename_color_scheme(&mut tree, "Mine", "Yours"));
        assert_eq!(tree.default_session.color_scheme, "Yours");
        let SessionNode::Folder {
            defaults, children, ..
        } = &tree.roots[0]
        else {
            panic!("folder");
        };
        assert_eq!(defaults.color_scheme.as_deref(), Some("Yours"));
        let SessionNode::Session { overrides, .. } = &children[0] else {
            panic!("session");
        };
        assert_eq!(overrides.color_scheme.as_deref(), Some("Yours"));

        assert!(delete_color_scheme(&mut tree, "Yours"));
        assert_eq!(tree.default_session.color_scheme, "TernaryShell Dark");
        let SessionNode::Folder {
            defaults, children, ..
        } = &tree.roots[0]
        else {
            panic!("folder");
        };
        assert_eq!(defaults.color_scheme, None);
        let SessionNode::Session { overrides, .. } = &children[0] else {
            panic!("session");
        };
        assert_eq!(overrides.color_scheme, None);
        assert!(!delete_color_scheme(&mut tree, "Yours"));
    }

    #[test]
    fn legacy_tree_without_schemes_loads_and_round_trips() {
        let tree = SessionTree::from_toml_str("[default_session]\ncolor_scheme = \"Dracula\"\n")
            .expect("legacy");
        assert!(tree.color_schemes.is_empty());
        assert_eq!(tree.default_session.color_scheme, "Dracula");
        let mut tree = tree;
        tree.color_schemes.push(ColorSchemeDef::default());
        let text = tree.to_toml_string().unwrap();
        let back = SessionTree::from_toml_str(&text).unwrap();
        assert_eq!(back.color_schemes, tree.color_schemes);
    }
}
