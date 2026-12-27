//! Local UI state (`ui_state.toml`): main window geometry and panel visibility.
//!
//! Kept separate from `sessions.toml` so synced/exported session configuration stays
//! portable and free of machine-specific window placement.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// File name of the UI state file inside the config directory.
pub const UI_STATE_FILE: &str = "ui_state.toml";

/// Minimum sensible restored window size (logical points).
pub const MIN_WINDOW_WIDTH: f32 = 400.0;
pub const MIN_WINDOW_HEIGHT: f32 = 300.0;
/// Upper bound for restored sizes / positions; larger values are treated as corrupt.
const MAX_DIMENSION: f32 = 32_768.0;
const MAX_POSITION: f32 = 32_768.0;
/// Session Manager sidebar width bounds.
pub const MIN_SIDEBAR_WIDTH: f32 = 120.0;
pub const MAX_SIDEBAR_WIDTH: f32 = 1_200.0;

/// Persisted window geometry and panel visibility.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiState {
    /// Inner window width (logical points), when the window is not maximized.
    pub window_width: Option<f32>,
    /// Inner window height (logical points), when the window is not maximized.
    pub window_height: Option<f32>,
    /// Outer window x position (logical points).
    pub window_pos_x: Option<f32>,
    /// Outer window y position (logical points).
    pub window_pos_y: Option<f32>,
    pub window_maximized: bool,
    pub show_session_manager: bool,
    pub show_button_bar: bool,
    pub show_command_window: bool,
    /// Session Manager sidebar width, if known.
    pub session_manager_width: Option<f32>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            window_width: None,
            window_height: None,
            window_pos_x: None,
            window_pos_y: None,
            window_maximized: false,
            show_session_manager: true,
            show_button_bar: true,
            show_command_window: true,
            session_manager_width: None,
        }
    }
}

fn sane(v: f32, min: f32, max: f32) -> Option<f32> {
    (v.is_finite() && v.abs() <= max).then(|| v.max(min))
}

impl UiState {
    /// Returns a copy with invalid values dropped and tiny sizes raised to the minimums,
    /// so a corrupt or hand-edited file can never produce an unusable window.
    pub fn clamped(mut self) -> Self {
        self.window_width = self
            .window_width
            .and_then(|w| sane(w, MIN_WINDOW_WIDTH, MAX_DIMENSION));
        self.window_height = self
            .window_height
            .and_then(|h| sane(h, MIN_WINDOW_HEIGHT, MAX_DIMENSION));
        // A size is only useful as a pair.
        if self.window_width.is_none() || self.window_height.is_none() {
            self.window_width = None;
            self.window_height = None;
        }
        self.window_pos_x = self
            .window_pos_x
            .filter(|x| x.is_finite() && x.abs() <= MAX_POSITION);
        self.window_pos_y = self
            .window_pos_y
            .filter(|y| y.is_finite() && y.abs() <= MAX_POSITION);
        if self.window_pos_x.is_none() || self.window_pos_y.is_none() {
            self.window_pos_x = None;
            self.window_pos_y = None;
        }
        self.session_manager_width = self.session_manager_width.and_then(|w| {
            (w.is_finite() && w > 0.0).then(|| w.clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH))
        });
        self
    }

    /// Parses TOML text, falling back to defaults when it is invalid.
    pub fn from_toml_or_default(text: &str) -> Self {
        toml::from_str::<UiState>(text)
            .unwrap_or_default()
            .clamped()
    }

    /// Loads `<config_dir>/ui_state.toml`. Missing, unreadable, or corrupt files yield defaults.
    pub fn load(config_dir: &Path) -> Self {
        match std::fs::read_to_string(ui_state_path(config_dir)) {
            Ok(text) => Self::from_toml_or_default(&text),
            Err(_) => Self::default(),
        }
    }

    /// Saves atomically to `<config_dir>/ui_state.toml` (`0600` on Unix) via the sibling temp
    /// file `.ui_state.toml.<pid>.<seq>.tmp`.
    pub fn save(&self, config_dir: &Path) -> io::Result<()> {
        let text = toml::to_string_pretty(&self.clone().clamped())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        crate::fs_secure::write_private_file_atomic(&ui_state_path(config_dir), text.as_bytes())
    }
}

/// Path of the UI state file for a config directory.
pub fn ui_state_path(config_dir: &Path) -> PathBuf {
    config_dir.join(UI_STATE_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ui_state_shows_all_panels_and_has_no_geometry() {
        let d = UiState::default();
        assert!(d.show_session_manager && d.show_button_bar && d.show_command_window);
        assert!(!d.window_maximized);
        assert_eq!(d.window_width, None);
        assert_eq!(d.window_pos_x, None);
        assert_eq!(d.session_manager_width, None);
    }

    #[test]
    fn ui_state_round_trips_through_toml_and_atomic_save() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let state = UiState {
            window_width: Some(1024.0),
            window_height: Some(700.5),
            window_pos_x: Some(40.0),
            window_pos_y: Some(-10.0),
            window_maximized: true,
            show_session_manager: false,
            show_button_bar: true,
            show_command_window: false,
            session_manager_width: Some(260.0),
        };
        state.save(&cfg).unwrap();
        assert_eq!(UiState::load(&cfg), state);
        let text = std::fs::read_to_string(ui_state_path(&cfg)).unwrap();
        assert!(text.contains("window_maximized = true"), "{text}");
        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&cfg)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        // Partial files fill missing keys from defaults.
        let partial = UiState::from_toml_or_default("show_button_bar = false\n");
        assert!(!partial.show_button_bar);
        assert!(partial.show_session_manager && partial.show_command_window);
    }

    #[test]
    fn missing_or_corrupt_ui_state_falls_back_to_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(UiState::load(dir.path()), UiState::default());
        std::fs::write(ui_state_path(dir.path()), "window_width = [not toml").unwrap();
        assert_eq!(UiState::load(dir.path()), UiState::default());
        std::fs::write(ui_state_path(dir.path()), "show_button_bar = \"yes\"\n").unwrap();
        assert_eq!(UiState::load(dir.path()), UiState::default());
    }

    #[test]
    fn tiny_or_invalid_dimensions_are_clamped() {
        let s = UiState {
            window_width: Some(50.0),
            window_height: Some(10.0),
            window_pos_x: Some(f32::NAN),
            window_pos_y: Some(5.0),
            session_manager_width: Some(5.0),
            ..Default::default()
        }
        .clamped();
        assert_eq!(s.window_width, Some(MIN_WINDOW_WIDTH));
        assert_eq!(s.window_height, Some(MIN_WINDOW_HEIGHT));
        assert_eq!(s.window_pos_x, None);
        assert_eq!(s.window_pos_y, None, "position is only used as a pair");
        assert_eq!(s.session_manager_width, Some(MIN_SIDEBAR_WIDTH));

        let s = UiState {
            window_width: Some(f32::INFINITY),
            window_height: Some(800.0),
            window_pos_x: Some(1.0e9),
            window_pos_y: Some(1.0),
            session_manager_width: Some(99_999.0),
            ..Default::default()
        }
        .clamped();
        assert_eq!(s.window_width, None);
        assert_eq!(s.window_height, None);
        assert_eq!(s.window_pos_x, None);
        assert_eq!(s.session_manager_width, Some(MAX_SIDEBAR_WIDTH));

        let parsed = UiState::from_toml_or_default(
            "window_width = 100\nwindow_height = 200\nwindow_pos_x = 12\nwindow_pos_y = 34\n",
        );
        assert_eq!(parsed.window_width, Some(400.0));
        assert_eq!(parsed.window_height, Some(300.0));
        assert_eq!(
            (parsed.window_pos_x, parsed.window_pos_y),
            (Some(12.0), Some(34.0))
        );
    }

    #[cfg(unix)]
    #[test]
    fn ui_state_is_saved_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        UiState::default().save(&cfg).unwrap();
        let mode = std::fs::metadata(ui_state_path(&cfg))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
    }
}
