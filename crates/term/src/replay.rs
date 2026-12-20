//! Headless terminal engine, grid snapshot, and scripted `--replay` assertion helper.
//!
//! Adapted from NeoTerm (`src/term.rs`, commit `6aab820`, MIT). Used both in unit tests and
//! by `vaultcrt-mcp` to inspect terminal grid state, scrollback, cursor position, and alt-screen.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::Processor;
use serde::{Deserialize, Serialize};

#[derive(Default)]
struct CaptureState {
    replies: Vec<u8>,
    title: String,
    bells: usize,
}

#[derive(Clone, Default)]
struct CaptureListener(Arc<Mutex<CaptureState>>);

impl EventListener for CaptureListener {
    fn send_event(&self, event: Event) {
        let mut st = self.0.lock().unwrap();
        match event {
            Event::PtyWrite(text) => st.replies.extend_from_slice(text.as_bytes()),
            Event::Title(title) => st.title = title,
            Event::ResetTitle => st.title.clear(),
            Event::Bell => st.bells += 1,
            _ => {}
        }
    }
}

/// Serializable snapshot of a terminal's visible grid & metadata (also returned by MCP tools).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GridSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub alt_screen: bool,
    pub title: String,
    pub lines: Vec<String>,
}

/// One step in a headless `--replay` verification script.
#[derive(Clone, Debug)]
pub enum ReplayStep {
    Feed(Vec<u8>),
    Resize { cols: usize, rows: usize },
}

/// Headless `alacritty_terminal` instance for deterministic VT100/VT220/xterm testing & replay.
pub struct HeadlessTerm {
    term: Term<CaptureListener>,
    processor: Processor,
    listener: CaptureListener,
}

impl HeadlessTerm {
    pub fn new(cols: usize, rows: usize, scrolling_history: usize) -> Self {
        let listener = CaptureListener::default();
        let config = Config {
            scrolling_history,
            ..Config::default()
        };
        let term = Term::new(config, &TermSize::new(cols, rows), listener.clone());
        Self {
            term,
            processor: Processor::new(),
            listener,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.processor.advance(&mut self.term, bytes);
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.term.resize(TermSize::new(cols, rows));
    }

    pub fn replay(&mut self, steps: &[ReplayStep]) -> GridSnapshot {
        for step in steps {
            match step {
                ReplayStep::Feed(bytes) => self.feed(bytes),
                ReplayStep::Resize { cols, rows } => self.resize(*cols, *rows),
            }
        }
        self.snapshot()
    }

    pub fn cols(&self) -> usize {
        self.term.columns()
    }

    pub fn rows(&self) -> usize {
        self.term.screen_lines()
    }

    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    pub fn alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    pub fn cursor_pos(&self) -> (usize, usize) {
        let pt = self.term.grid().cursor.point;
        (pt.column.0, pt.line.0.max(0) as usize)
    }

    pub fn row_text(&self, row: usize) -> String {
        let cols = self.cols();
        let mut out = String::with_capacity(cols);
        let grid = self.term.grid();
        for col in 0..cols {
            let cell = &grid[Line(row as i32)][Column(col)];
            out.push(cell.c);
        }
        out
    }

    pub fn row_text_trimmed(&self, row: usize) -> String {
        self.row_text(row).trim_end().to_string()
    }

    pub fn all_text(&self) -> String {
        (0..self.rows())
            .map(|r| self.row_text_trimmed(r))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn take_replies(&self) -> Vec<u8> {
        let mut st = self.listener.0.lock().unwrap();
        std::mem::take(&mut st.replies)
    }

    pub fn title(&self) -> String {
        self.listener.0.lock().unwrap().title.clone()
    }

    pub fn bells(&self) -> usize {
        self.listener.0.lock().unwrap().bells
    }

    pub fn snapshot(&self) -> GridSnapshot {
        let (cursor_col, cursor_row) = self.cursor_pos();
        let lines = (0..self.rows()).map(|r| self.row_text_trimmed(r)).collect();
        GridSnapshot {
            cols: self.cols(),
            rows: self.rows(),
            cursor_col,
            cursor_row,
            alt_screen: self.alt_screen(),
            title: self.title(),
            lines,
        }
    }

    pub fn window_size(&self) -> WindowSize {
        WindowSize {
            num_lines: self.rows() as u16,
            num_cols: self.cols() as u16,
            cell_width: 8,
            cell_height: 16,
        }
    }
}

/// Extracts a `GridSnapshot` from a live `crate::core::TermShared`.
pub fn snapshot_terminal(terminal: &crate::core::TermShared) -> GridSnapshot {
    let term = terminal.term.lock();
    let cols = term.columns();
    let rows = term.screen_lines();
    let pt = term.grid().cursor.point;
    let alt_screen = term.mode().contains(TermMode::ALT_SCREEN);
    let mut lines = Vec::with_capacity(rows);
    for row in 0..rows {
        let mut s = String::with_capacity(cols);
        for col in 0..cols {
            s.push(term.grid()[Line(row as i32)][Column(col)].c);
        }
        lines.push(s.trim_end().to_string());
    }
    drop(term);
    GridSnapshot {
        cols,
        rows,
        cursor_col: pt.column.0,
        cursor_row: pt.line.0.max(0) as usize,
        alt_screen,
        title: terminal.notes.lock().title.clone().unwrap_or_default(),
        lines,
    }
}

/// Reads the last `max_lines` lines of scrollback history (oldest to newest) from a live `Terminal`.
pub fn read_scrollback(terminal: &crate::core::TermShared, max_lines: usize) -> Vec<String> {
    let term = terminal.term.lock();
    let grid = term.grid();
    let history = grid.history_size();
    let count = history.min(max_lines);
    let cols = term.columns();
    let mut out = Vec::with_capacity(count);
    // Scrollback lines are negative indices: -1 is most recent, -history is oldest.
    for offset in (1..=count).rev() {
        let line_idx = Line(-(offset as i32));
        let mut s = String::with_capacity(cols);
        for col in 0..cols {
            s.push(grid[line_idx][Column(col)].c);
        }
        out.push(s.trim_end().to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_vt100_and_xterm_sequences() {
        let mut ht = HeadlessTerm::new(20, 4, 100);
        let snap = ht.replay(&[
            ReplayStep::Feed(b"\x1b]0;router-01\x07".to_vec()),
            ReplayStep::Feed(b"\x1b[32mOK\x1b[0m ready\r\nline2".to_vec()),
        ]);
        assert_eq!(snap.title, "router-01");
        assert_eq!(snap.lines[0], "OK ready");
        assert_eq!(snap.lines[1], "line2");
        assert_eq!((snap.cursor_col, snap.cursor_row), (5, 1));
        assert!(!snap.alt_screen);
    }

    #[test]
    fn alt_screen_preserves_primary_and_dsr_replies() {
        let mut ht = HeadlessTerm::new(16, 4, 100);
        ht.feed(b"primary\x1b[?1049h\x1b[Hfullscreen");
        assert!(ht.alt_screen());
        assert_eq!(ht.row_text_trimmed(0), "fullscreen");
        ht.feed(b"\x1b[?1049l");
        assert!(!ht.alt_screen());
        assert_eq!(ht.row_text_trimmed(0), "primary");

        // Device status report (cursor position query)
        ht.feed(b"\x1b[1;1H\x1b[6n");
        assert_eq!(ht.take_replies(), b"\x1b[1;1R");
    }

    #[test]
    fn scroll_region_and_resize_reflow() {
        let mut ht = HeadlessTerm::new(5, 4, 50);
        ht.feed(b"1\r\n2\r\n3\r\n4");
        ht.feed(b"\x1b[2;3r\x1b[3;1H\n");
        assert_eq!(ht.row_text_trimmed(0), "1");
        assert_eq!(ht.row_text_trimmed(1), "3");
        assert_eq!(ht.row_text_trimmed(2), "");
        assert_eq!(ht.row_text_trimmed(3), "4");

        let mut reflow = HeadlessTerm::new(5, 3, 50);
        reflow.feed(b"0123456789");
        assert_eq!(reflow.row_text_trimmed(0), "01234");
        assert_eq!(reflow.row_text_trimmed(1), "56789");
        reflow.resize(6, 3);
        assert_eq!(reflow.row_text_trimmed(0), "012345");
        assert_eq!(reflow.row_text_trimmed(1), "6789");
    }
}
