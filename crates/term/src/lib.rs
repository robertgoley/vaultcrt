//! Terminal emulation (`alacritty_terminal` 0.26), xterm key encoding, color schemes,
//! client-side highlighting, and headless replay/snapshot testing utilities.
//!
//! Adapted from TernaryShell (`src/term/*`, commit `ca1c818`, MIT) and
//! NeoTerm (`src/term.rs`, commit `6aab820`, MIT).

pub mod core;
pub mod highlight;
pub mod input;
pub mod keywords;
pub mod replay;
pub mod scheme;
pub mod search;
pub mod selection_text;

pub use core::{CursorPref, GridSize, TermShared};
pub type Terminal = TermShared;
pub use replay::{GridSnapshot, HeadlessTerm, ReplayStep};
pub use scheme::{SCHEMES, Scheme};
