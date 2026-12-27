//! Adapted from TernaryShell (`src/term/core.rs`, commit `ca1c818`, MIT).

//! One terminal: an alacritty `Term` shared between the SSH reader task (which feeds it bytes)
//! and the UI (which draws it and sends input).
//!
//! Events raised by the parser are queued through a channel and handled by the reader right
//! after `advance` (outside the lock): replies such as device attributes, cursor position and
//! colour queries go straight back to the remote even when the window is not repainting.

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Instant;

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::{ClipboardType, Config, Osc52, Term};
use alacritty_terminal::vte::ansi::{CursorShape, CursorStyle, Processor, Rgb};
use egui::Color32;
use parking_lot::Mutex;

use super::scheme::Scheme;

/// User-configurable default cursor shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CursorPref {
    #[default]
    Block,
    Beam,
    Underline,
}

pub const MIN_COLS: usize = 2;
pub const MIN_ROWS: usize = 1;
const MAX_TITLE_CHARS: usize = 512;
const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct Listener(mpsc::Sender<Event>);

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        // Never touch the Term here: `advance` holds its lock while emitting events.
        let _ = self.0.send(event);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridSize {
    pub cols: usize,
    pub rows: usize,
}

impl Dimensions for GridSize {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// State the UI reads that the parser produces (title, bell, OSC 52 copies).
#[derive(Default)]
pub struct UiNotes {
    pub title: Option<String>,
    pub bell_at: Option<Instant>,
    pub clipboard: Option<String>,
    /// Set whenever new output arrived; the UI uses it to mark inactive tabs.
    pub activity: bool,
    /// "Clear Scrollback" was chosen on the alternate screen: clear when it is left.
    pub clear_history_pending: bool,
    /// Why the shell ended ("Session ended."), shown by the UI under the last output while
    /// the pane is ended (see `end_session_hint`).
    pub ended: Option<String>,
}

/// Colours used to answer OSC 4/10/11 queries (kept in sync with the active scheme).
#[derive(Clone)]
pub struct QueryPalette {
    pub ansi: [Color32; 16],
    pub fg: Color32,
    pub bg: Color32,
    pub cursor: Color32,
}

impl From<&Scheme> for QueryPalette {
    fn from(s: &Scheme) -> Self {
        Self {
            ansi: s.ansi,
            fg: s.foreground,
            bg: s.background,
            cursor: s.cursor,
        }
    }
}

pub struct TermShared {
    pub term: FairMutex<Term<Listener>>,
    pub notes: Mutex<UiNotes>,
    /// Cell size in pixels and grid size, for CSI 14 t and the SSH window-change request.
    pub window: Mutex<WindowSize>,
    pub palette: Mutex<QueryPalette>,
}

pub type SharedTerm = Arc<TermShared>;

pub fn term_config(scrollback: usize, cursor: CursorPref, blink: bool) -> Config {
    let shape = match cursor {
        CursorPref::Block => CursorShape::Block,
        CursorPref::Beam => CursorShape::Beam,
        CursorPref::Underline => CursorShape::Underline,
    };
    Config {
        scrolling_history: scrollback,
        // Remote writes are surfaced for the app's OSC 52 policy; reads are never answered.
        osc52: Osc52::OnlyCopy,
        default_cursor_style: CursorStyle {
            shape,
            blinking: blink,
        },
        ..Config::default()
    }
}

/// Creates a terminal and the receiving end of its event queue (owned by the reader).
pub fn new_terminal(
    config: Config,
    size: GridSize,
    palette: QueryPalette,
) -> (SharedTerm, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel();
    let term = Term::new(config, &size, Listener(tx));
    let shared = Arc::new(TermShared {
        term: FairMutex::new(term),
        notes: Mutex::new(UiNotes::default()),
        window: Mutex::new(WindowSize {
            num_lines: size.rows as u16,
            num_cols: size.cols as u16,
            cell_width: 8,
            cell_height: 16,
        }),
        palette: Mutex::new(palette),
    });
    (shared, rx)
}

fn rgb(c: Color32) -> Rgb {
    Rgb {
        r: c.r(),
        g: c.g(),
        b: c.b(),
    }
}

/// Feeds remote output into a terminal and answers the parser's queries.
pub struct Feeder {
    pub shared: SharedTerm,
    parser: Processor,
    events: mpsc::Receiver<Event>,
}

impl Feeder {
    pub fn new(shared: SharedTerm, events: mpsc::Receiver<Event>) -> Self {
        Self {
            shared,
            parser: Processor::new(),
            events,
        }
    }

    /// Parses `bytes`; returns the replies to send to the remote and whether to repaint.
    pub fn feed(&mut self, bytes: &[u8]) -> (Vec<u8>, bool) {
        {
            let mut term = self.shared.term.lock();
            self.parser.advance(&mut *term, bytes);
            if !term
                .mode()
                .contains(alacritty_terminal::term::TermMode::ALT_SCREEN)
            {
                let mut notes = self.shared.notes.lock();
                if std::mem::take(&mut notes.clear_history_pending) {
                    term.grid_mut().clear_history();
                }
            }
        }
        let repaint = self.parser.sync_bytes_count() < bytes.len();
        if repaint {
            self.shared.notes.lock().activity = true;
        }
        (self.drain_events(), repaint)
    }

    /// Deadline of a pending synchronized update (DEC 2026), if any.
    pub fn sync_deadline(&self) -> Option<Instant> {
        self.parser.sync_timeout().sync_timeout()
    }

    /// Flushes a synchronized update whose deadline passed.
    pub fn flush_sync(&mut self) -> Vec<u8> {
        {
            let mut term = self.shared.term.lock();
            self.parser.stop_sync(&mut *term);
        }
        self.drain_events()
    }

    fn drain_events(&mut self) -> Vec<u8> {
        let mut reply = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::PtyWrite(s) => reply.extend_from_slice(s.as_bytes()),
                Event::ColorRequest(index, format) => {
                    let custom = self.shared.term.lock().colors()[index];
                    let color = custom.unwrap_or_else(|| {
                        let p = self.shared.palette.lock();
                        rgb(match index {
                            0..=15 => p.ansi[index],
                            16..=255 => super::scheme::xterm_256(index as u8),
                            256 => p.fg,
                            257 => p.bg,
                            _ => p.cursor,
                        })
                    });
                    reply.extend_from_slice(format(color).as_bytes());
                }
                Event::TextAreaSizeRequest(format) => {
                    let ws = *self.shared.window.lock();
                    reply.extend_from_slice(format(ws).as_bytes());
                }
                Event::Title(t) => {
                    let clean: String = t
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_TITLE_CHARS)
                        .collect();
                    self.shared.notes.lock().title = Some(clean);
                }
                Event::ResetTitle => self.shared.notes.lock().title = None,
                Event::Bell => self.shared.notes.lock().bell_at = Some(Instant::now()),
                Event::ClipboardStore(ClipboardType::Clipboard, text)
                    if text.len() <= MAX_CLIPBOARD_BYTES =>
                {
                    self.shared.notes.lock().clipboard = Some(text);
                }
                // Remote writes to PRIMARY and every remote clipboard read are dropped.
                Event::ClipboardStore(..) | Event::ClipboardLoad(..) => {}
                _ => {}
            }
        }
        reply
    }
}

/// Resizes the grid (clamped to the minimum) and records the pixel size. Returns whether the
/// grid size changed, i.e. the remote must be told.
pub fn resize(shared: &TermShared, size: GridSize, cell_w: f32, cell_h: f32) -> bool {
    let size = GridSize {
        cols: size.cols.max(MIN_COLS),
        rows: size.rows.max(MIN_ROWS),
    };
    let mut window = shared.window.lock();
    window.cell_width = cell_w.round() as u16;
    window.cell_height = cell_h.round() as u16;
    let mut term = shared.term.lock();
    if term.columns() == size.cols && term.screen_lines() == size.rows {
        return false;
    }
    term.resize(size);
    window.num_cols = size.cols as u16;
    window.num_lines = size.rows as u16;
    true
}

/// Writes a local status line (e.g. "connection closed") into the terminal in dim text.
pub fn write_status(feeder: &mut Feeder, text: &str) {
    let clean: String = text
        .chars()
        .filter_map(|c| {
            if c == '\n' {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let line = format!("\r\n\x1b[0;2m{clean}\x1b[0m\r\n");
    let _ = feeder.feed(line.as_bytes());
}

/// Ends a session in this terminal before showing `text`: shows any pending synchronized
/// output, drops half-received escape sequences, and switches off the modes a full-screen
/// program may have left on (alternate screen, mouse and focus reporting, bracketed paste,
/// application cursor keys, hidden cursor, scroll region). The last output stays visible and a
/// reconnect starts from a clean terminal.
pub fn end_session(feeder: &mut Feeder, text: &str) {
    reset_after_session(feeder);
    write_status(feeder, text);
    let _ = feeder.drain_events();
}

/// Whether nothing was ever shown on the main screen: the cursor at the top left and no
/// scrollback (a connection that failed before its shell printed anything).
pub fn is_blank(feeder: &Feeder) -> bool {
    use alacritty_terminal::grid::Dimensions;
    let term = feeder.shared.term.lock();
    let cursor = term.grid().cursor.point;
    cursor.line.0 == 0 && cursor.column.0 == 0 && term.history_size() == 0
}

/// Ends a session like `end_session`, but leaves the message to the UI: `hint` goes to
/// `UiNotes::ended`, and the cursor is left at the start of a line with an empty line under
/// it, where the UI draws the hint.
pub fn end_session_hint(feeder: &mut Feeder, hint: String) {
    reset_after_session(feeder);
    let column = feeder.shared.term.lock().grid().cursor.point.column.0;
    let fresh_line = if column > 0 { "\r\n" } else { "" };
    // Down and back up: scrolls when the cursor is on the last line.
    let _ = feeder.feed(format!("{fresh_line}\n\x1b[A").as_bytes());
    feeder.shared.notes.lock().ended = Some(hint);
    let _ = feeder.drain_events();
}

fn reset_after_session(feeder: &mut Feeder) {
    {
        let mut term = feeder.shared.term.lock();
        feeder.parser.stop_sync(&mut *term);
    }
    feeder.parser = Processor::new();
    // Back on the main screen first: the message goes under its last output.
    let _ = feeder.feed(b"\x1b[?1049l");
    let (line, column) = {
        let term = feeder.shared.term.lock();
        let at = term.grid().cursor.point;
        (at.line.0.max(0) + 1, at.column.0 + 1)
    };
    const RESET: &str = "\x1b[r\x1b[?6l\x1b[4l\x1b(B\x1b[?1l\x1b>\x1b[?25h\x1b[?7h\
        \x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[0m";
    let _ = feeder.feed(RESET.as_bytes());
    // Resetting the scroll region and origin mode moved the cursor to the top: put it back.
    let _ = feeder.feed(format!("\x1b[{line};{column}H").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::SCHEMES;
    use alacritty_terminal::index::{Column, Line};

    fn make() -> Feeder {
        let (shared, rx) = new_terminal(
            Config::default(),
            GridSize { cols: 40, rows: 10 },
            (&SCHEMES[0]).into(),
        );
        Feeder::new(shared, rx)
    }

    fn row_text(f: &Feeder, line: i32) -> String {
        let term = f.shared.term.lock();
        let row = &term.grid()[Line(line)];
        (0..term.columns())
            .map(|c| row[Column(c)].c)
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn feeds_text_and_answers_queries() {
        let mut f = make();
        let (reply, repaint) = f.feed(b"\x1b]0;my title\x07hello\x1b[6n\x1b[c\x1b]11;?\x07");
        assert!(repaint);
        assert_eq!(row_text(&f, 0), "hello");
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.contains("\x1b[1;6R"), "{reply:?}");
        assert!(reply.contains("\x1b[?6c"));
        assert!(reply.contains("\x1b]11;rgb:1515/1515/1717"), "{reply:?}");
        assert_eq!(f.shared.notes.lock().title.as_deref(), Some("my title"));
    }

    #[test]
    fn osc52_reads_and_primary_writes_are_ignored() {
        let cfg = term_config(100, CursorPref::Block, false);
        assert_eq!(cfg.osc52, Osc52::OnlyCopy);
        let mut f = make();
        let (reply, _) =
            f.feed(b"\x1b]52;c;?\x07\x1b]52;p;?\x07\x1b]52;p;aGk=\x07\x1b]52;s;aGk=\x07");
        assert!(reply.is_empty(), "{reply:?}");
        assert!(f.shared.notes.lock().clipboard.is_none());
        let _ = f.feed(b"\x1b]52;c;aGk=\x07");
        assert_eq!(f.shared.notes.lock().clipboard.as_deref(), Some("hi"));

        // Even if the engine were configured to allow reads, the feeder never answers them.
        let (shared, rx) = new_terminal(
            Config {
                osc52: Osc52::CopyPaste,
                ..Config::default()
            },
            GridSize { cols: 40, rows: 10 },
            (&SCHEMES[0]).into(),
        );
        let mut f = Feeder::new(shared, rx);
        let (reply, _) = f.feed(b"\x1b]52;c;?\x07\x1b]52;p;?\x07");
        assert!(reply.is_empty(), "{reply:?}");
    }

    #[test]
    fn resize_and_sync_updates() {
        let mut f = make();
        assert!(resize(&f.shared, GridSize { cols: 20, rows: 5 }, 8.0, 16.0));
        assert!(!resize(
            &f.shared,
            GridSize { cols: 20, rows: 5 },
            8.0,
            16.0
        ));
        let (reply, _) = f.feed(b"\x1b[14t");
        assert_eq!(reply, b"\x1b[4;80;160t");
        f.feed(b"\x1b[?2026h");
        let (_, repaint) = f.feed(b"synced");
        assert!(!repaint, "buffered by a synchronized update");
        assert!(f.sync_deadline().is_some());
        f.flush_sync();
        assert_eq!(row_text(&f, 0), "synced");
    }

    #[test]
    fn end_session_resets_modes() {
        use alacritty_terminal::term::TermMode;
        let mut f = make();
        // A full-screen app with mouse reporting, cut off in the middle of an OSC sequence.
        f.feed(
            b"\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?1004h\x1b[?2004h\x1b[?25l\x1b[?1h\x1b]0;half",
        );
        end_session(&mut f, "closed");
        let mode = *f.shared.term.lock().mode();
        assert!(!mode.contains(TermMode::ALT_SCREEN));
        assert!(!mode.intersects(TermMode::MOUSE_MODE | TermMode::FOCUS_IN_OUT));
        assert!(!mode.contains(TermMode::BRACKETED_PASTE | TermMode::APP_CURSOR));
        assert!(mode.contains(TermMode::SHOW_CURSOR));
        // The status line is not swallowed by the unfinished OSC.
        let term = f.shared.term.lock();
        let text: String = (0..term.screen_lines() as i32)
            .map(|l| {
                let row = &term.grid()[Line(l)];
                (0..term.columns())
                    .map(|c| row[Column(c)].c)
                    .collect::<String>()
            })
            .collect();
        assert!(text.contains("closed"), "{text:?}");
    }

    /// The hint is left to the UI: the cursor goes to a fresh line with room under it.
    #[test]
    fn end_session_hint_leaves_room_under_the_output() {
        let mut f = make();
        for i in 0..9 {
            f.feed(format!("line {i}\r\n").as_bytes());
        }
        f.feed(b"logout");
        end_session_hint(&mut f, "Session ended.".into());
        let term = f.shared.term.lock();
        let cursor = term.grid().cursor.point;
        assert_eq!(cursor.column.0, 0);
        // Ten lines: the output scrolled by one so that a line is left under the cursor.
        assert_eq!(cursor.line.0, 8);
        drop(term);
        assert_eq!(row_text(&f, 7), "logout");
        assert_eq!(row_text(&f, 9), "");
        assert_eq!(
            f.shared.notes.lock().ended.as_deref(),
            Some("Session ended.")
        );
    }

    #[test]
    fn blank_until_something_is_shown() {
        let mut f = make();
        assert!(is_blank(&f));
        f.feed(b"hi");
        assert!(!is_blank(&f));
    }

    /// The message goes under the session's last output, not over the top of the screen.
    #[test]
    fn end_session_writes_below_the_output() {
        let mut f = make();
        f.feed(b"one\r\ntwo\r\nuser@host % ");
        end_session(&mut f, "[closed]");
        assert_eq!(
            (0..4).map(|l| row_text(&f, l)).collect::<Vec<_>>(),
            ["one", "two", "user@host %", "[closed]"]
        );
    }
}
