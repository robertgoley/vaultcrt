//! Terminal renderer widget for `egui` 0.38.
//!
//! Adapted from TernaryShell (`src/ui/terminal.rs`, commit `ca1c818`, MIT) with cell-run merging,
//! pixel-snapped box drawing, selection, IME, scrollback, client-side highlighting, and
//! frame-rate repaint throttling during high-throughput output floods.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Iterates the lines of pasted text, treating CRLF, CR and LF as line breaks, without
/// copying the text.
fn paste_lines(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut pos = Some(0usize);
    std::iter::from_fn(move || {
        let start = pos?;
        let mut i = start;
        while i < bytes.len() {
            match bytes[i] {
                b'\n' => {
                    pos = Some(i + 1);
                    return Some(&text[start..i]);
                }
                b'\r' => {
                    pos = Some(if bytes.get(i + 1) == Some(&b'\n') {
                        i + 2
                    } else {
                        i + 1
                    });
                    return Some(&text[start..i]);
                }
                _ => i += 1,
            }
        }
        pos = None;
        Some(&text[start..])
    })
}

/// True when pasted text has more than one line. A single trailing line break (common when
/// copying one line) does not count as another line.
pub fn is_multiline_paste(text: &str) -> bool {
    text.trim_end_matches(['\r', '\n']).contains(['\r', '\n'])
}

/// Number of lines in pasted text (a single trailing line break is not counted).
pub fn paste_line_count(text: &str) -> usize {
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix(['\r', '\n']))
        .unwrap_or(text);
    paste_lines(trimmed).count()
}

/// Short preview of pasted text for the confirmation dialog: control characters shown as
/// visible escapes, at most `max_lines` lines and `max_chars` characters.
pub fn paste_preview(text: &str, max_lines: usize, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut lines = paste_lines(text);
    for (i, line) in lines.by_ref().take(max_lines).enumerate() {
        if i > 0 {
            out.push('\n');
            count += 1;
        }
        for c in line.chars() {
            if count >= max_chars {
                out.push('…');
                return out;
            }
            if c.is_control() && c != '\t' {
                let esc = control_notation(c);
                count += esc.len();
                out.push_str(&esc);
            } else {
                out.push(c);
                count += 1;
            }
        }
    }
    let more = lines.count();
    if more > 0 {
        out.push_str(&format!("\n… ({more} more lines)"));
    }
    out
}

/// Visible notation for a control character: `^[` for ESC, `^C` for Ctrl+C, `^?` for DEL,
/// and `<9B>` for C1 controls.
pub fn control_notation(c: char) -> String {
    match c as u32 {
        n @ 0..=0x1f => format!("^{}", char::from(b'@' + n as u8)),
        0x7f => "^?".to_string(),
        n => format!("<{n:02X}>"),
    }
}

/// The distinct control characters (other than CR, LF and Tab) in pasted text, in visible
/// notation, and how many there are in total.
pub fn paste_control_summary(text: &str) -> (usize, String) {
    let mut seen = [false; 0xa0];
    let mut total = 0;
    for c in text.chars().filter(|&c| input::is_paste_control(c)) {
        total += 1;
        seen[c as usize] = true;
    }
    let names: Vec<String> = seen
        .iter()
        .enumerate()
        .filter(|(_, s)| **s)
        .filter_map(|(n, _)| char::from_u32(n as u32).map(control_notation))
        .collect();
    (total, names.join(" "))
}

/// Direction for splitting a terminal pane from its context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitDir {
    Horizontal,
    Vertical,
}

/// Context-menu action emitted by the terminal widget.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    FontBigger,
    FontSmaller,
    SaveQuickCommand(String),
    OpenFilesAt(String),
}

/// Frame-rate repaint throttler: coalesces continuous terminal output bursts to ~60 Hz (16 ms)
/// while remaining 0% idle when the session is quiet.
#[derive(Clone)]
pub struct RepaintThrottler {
    ctx: eframe::egui::Context,
    last_repaint_ms: Arc<AtomicU64>,
    min_interval_ms: u64,
}

impl RepaintThrottler {
    pub fn new(ctx: eframe::egui::Context, min_interval_ms: u64) -> Self {
        Self {
            ctx,
            last_repaint_ms: Arc::new(AtomicU64::new(0)),
            min_interval_ms,
        }
    }

    pub fn request_repaint(&self) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let prev = self.last_repaint_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) >= self.min_interval_ms {
            self.last_repaint_ms.store(now_ms, Ordering::Relaxed);
            self.ctx.request_repaint();
        } else {
            let remaining = self.min_interval_ms - now_ms.saturating_sub(prev);
            self.ctx
                .request_repaint_after(std::time::Duration::from_millis(remaining));
        }
    }
}

#[allow(dead_code)]
fn _keep_instant_import(_: Instant) {}

// Terminal widget core implementation (adapted from TernaryShell src/ui/terminal.rs).

use std::time::Duration;

use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{self, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor};
use eframe::egui::emath::GuiRounding as _;
use eframe::egui::{
    self, Color32, CornerRadius, Event, EventFilter, FontFamily, FontId, Id, ImeEvent, Key,
    MouseWheelUnit, PointerButton, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

use vaultcrt_term::core::{self as tcore, GridSize, TermShared};
use vaultcrt_term::highlight;
use vaultcrt_term::input::{self, KeyModes, Mods, MouseAction, MouseButton};
use vaultcrt_term::keywords;
use vaultcrt_term::scheme::{Scheme, xterm_256};

pub const TERM_FILTER: EventFilter = EventFilter {
    tab: true,
    horizontal_arrows: true,
    vertical_arrows: true,
    escape: true,
};
pub const PAD: f32 = 10.0;
const DIM_FACTOR: f32 = 0.66;

pub struct TermStyle<'a> {
    pub font_size: f32,
    pub font_family: FontFamily,
    pub cell: Vec2,
    pub scheme: &'a Scheme,
    pub real_bold: bool,
    pub real_italic: bool,
    pub option_as_meta: bool,
    /// Finishing a mouse selection also copies it to CLIPBOARD (PRIMARY is always filled).
    pub copy_on_select: bool,
    /// What a middle click in the terminal pastes.
    pub middle_click_paste: vaultcrt_core::config::MiddleClickPaste,
    pub cursor_blink: bool,
    /// Configured default text color (HTML color setting). `None` uses `scheme.foreground`.
    /// Only replaces the *default* foreground; explicit ANSI, 256-color and truecolor
    /// foregrounds from the remote still win.
    pub default_fg: Option<Color32>,
    /// Configured default background color (HTML color setting). `None` uses
    /// `scheme.background`. Explicit ANSI, 256-color and truecolor backgrounds still win.
    pub default_bg: Option<Color32>,
}

/// Per-pane widget state that survives between frames.
#[derive(Default)]
pub struct TermView {
    pub id: Option<Id>,
    preedit: String,
    scroll_accum: f32,
    reported_button: Option<MouseButton>,
    last_report_cell: Option<(usize, usize)>,
    pub grid: Option<GridSize>,
    /// Cell size in physical pixels last reported to the remote.
    cell_px: Option<(u32, u32)>,
    blink_epoch: f64,
    was_focused: bool,
    /// The context menu is open (it must keep being shown even in mouse-reporting mode).
    menu_open: bool,
    /// Pointer offset within the scrollbar thumb while dragging it.
    scrollbar_drag: Option<f32>,
    /// PRIMARY text egui read when the middle button was pressed (Wayland).
    middle_primary: Option<crate::clipboard::ClipText>,
}

impl TermView {
    /// Records that this pane no longer has focus (its tab was left): the remote program gets
    /// a focus-out report if it asked for them. Returns the bytes to send.
    #[allow(dead_code)]
    pub fn blur(&mut self, shared: &TermShared, alive: bool) -> Vec<u8> {
        self.preedit.clear();
        if !std::mem::take(&mut self.was_focused) {
            return Vec::new();
        }
        let mut term = shared.term.lock();
        term.is_focused = false;
        if alive && term.mode().contains(TermMode::FOCUS_IN_OUT) {
            b"\x1b[O".to_vec()
        } else {
            Vec::new()
        }
    }
}

impl TermView {
    pub fn new(id: Id) -> Self {
        Self {
            id: Some(id),
            ..Default::default()
        }
    }
}

/// The widget id of a pane's terminal (stable, so focus can be moved to it).
#[allow(dead_code)]
pub fn pane_widget_id(pane: u64) -> Id {
    Id::NULL.with(("terminal", pane))
}

#[derive(Default)]
pub struct TermResponse {
    /// Bytes for the remote (keys, paste, mouse reports, focus events).
    pub input: Vec<u8>,
    /// New grid size and pixel size when the pane was resized.
    pub resized: Option<(GridSize, u32, u32)>,
    pub focused: bool,
    /// The user clicked into the pane (make it the active pane).
    pub activated: bool,
    /// Enter pressed in a pane whose session ended.
    pub reconnect: bool,
    /// Split Right / Split Down chosen in the pane's menu.
    pub split: Option<SplitDir>,
    /// Where the cursor's cell is, when it is on screen (an ended session's hint goes there).
    pub cursor_cell: Option<Rect>,
    /// A command chosen in the pane's menu (text size, save as quick command).
    pub action: Option<Action>,
    /// A paste was requested (middle click, Shift+Insert, or a menu item): the app reads
    /// this source and sends the encoded text to the session.
    pub paste_request: Option<crate::clipboard::PasteSource>,
    /// Text from a paste event (Ctrl+V on Windows, or a paste key), handed to the app so it
    /// goes through the same checks as every other paste.
    pub paste_text: Option<String>,
    /// A copy was refused because the selection is larger than the clipboard limit.
    pub copy_too_large: bool,
}

pub fn cell_size(ctx: &egui::Context, font_size: f32) -> Vec2 {
    cell_size_for_family(ctx, font_size, &FontFamily::Monospace)
}

pub fn cell_size_for_family(ctx: &egui::Context, font_size: f32, font_family: &FontFamily) -> Vec2 {
    let font = FontId::new(font_size, font_family.clone());
    ctx.fonts_mut(|f| vec2(f.glyph_width(&font, 'M'), f.row_height(&font)))
}

fn rgb(c: alacritty_terminal::vte::ansi::Rgb) -> Color32 {
    Color32::from_rgb(c.r, c.g, c.b)
}

fn mul(c: Color32, f: f32) -> Color32 {
    Color32::from_rgb(
        (c.r() as f32 * f) as u8,
        (c.g() as f32 * f) as u8,
        (c.b() as f32 * f) as u8,
    )
}

/// Default foreground/background overrides for one pane (already resolved to RGB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultColors {
    pub fg: Option<Color32>,
    pub bg: Option<Color32>,
}

impl DefaultColors {
    pub fn from_style(style: &TermStyle<'_>) -> Self {
        Self {
            fg: style.default_fg,
            bg: style.default_bg,
        }
    }
}

/// Palette lookup honouring OSC 4/10/11/12 overrides.
///
/// Precedence for the default foreground (256/267) and background (257): an OSC 10/11
/// override from the remote, then the configured HTML default color, then the scheme.
/// ANSI 0-15 and the 256-color cube are never affected by the configured defaults.
fn palette(idx: usize, colors: &Colors, scheme: &Scheme, defaults: DefaultColors) -> Color32 {
    if let Some(c) = colors[idx] {
        return rgb(c);
    }
    match idx {
        0..=15 => scheme.ansi[idx],
        16..=255 => xterm_256(idx as u8),
        256 | 267 => defaults.fg.unwrap_or(scheme.foreground),
        257 => defaults.bg.unwrap_or(scheme.background),
        258 => scheme.cursor,
        259..=266 => mul(palette(idx - 259, colors, scheme, defaults), DIM_FACTOR),
        268 => mul(palette(256, colors, scheme, defaults), DIM_FACTOR),
        _ => defaults.fg.unwrap_or(scheme.foreground),
    }
}

fn resolve_fg(
    color: Color,
    flags: Flags,
    colors: &Colors,
    scheme: &Scheme,
    defaults: DefaultColors,
) -> Color32 {
    let dim = flags.contains(Flags::DIM);
    match color {
        Color::Spec(c) => {
            if dim {
                mul(rgb(c), DIM_FACTOR)
            } else {
                rgb(c)
            }
        }
        Color::Named(n) => palette(
            if dim { n.to_dim() } else { n } as usize,
            colors,
            scheme,
            defaults,
        ),
        Color::Indexed(i) => {
            let i = i as usize;
            let idx = if dim && !flags.contains(Flags::BOLD) {
                match i {
                    0..=7 => NamedColor::DimBlack as usize + i,
                    8..=15 => i - 8,
                    _ => i,
                }
            } else {
                i
            };
            palette(idx, colors, scheme, defaults)
        }
    }
}

/// `None` means the default background (not painted per cell).
fn resolve_bg(
    color: Color,
    colors: &Colors,
    scheme: &Scheme,
    defaults: DefaultColors,
) -> Option<Color32> {
    match color {
        Color::Named(NamedColor::Background) => None,
        Color::Spec(c) => Some(rgb(c)),
        Color::Named(n) => Some(palette(n as usize, colors, scheme, defaults)),
        Color::Indexed(i) => Some(palette(i as usize, colors, scheme, defaults)),
    }
}

/// Resolves a cell's final painted foreground and background (`None` background means the
/// pane's default background), applying `Flags::INVERSE`.
#[cfg(test)]
fn resolve_cell_colors(
    fg: Color,
    bg: Color,
    flags: Flags,
    colors: &Colors,
    scheme: &Scheme,
    defaults: DefaultColors,
) -> (Color32, Option<Color32>) {
    let mut out_fg = resolve_fg(fg, flags, colors, scheme, defaults);
    let mut out_bg = resolve_bg(bg, colors, scheme, defaults);
    if flags.contains(Flags::INVERSE) {
        let default_bg = palette(NamedColor::Background as usize, colors, scheme, defaults);
        let new_fg = out_bg.unwrap_or(default_bg);
        out_bg = Some(out_fg);
        out_fg = new_fg;
    }
    (out_fg, out_bg)
}

#[derive(Clone, Copy, PartialEq)]
struct RunStyle {
    fg: Color32,
    bold: bool,
    italic: bool,
    underline: u8, // 0 none, 1 single, 2 double, 3 curly/dotted/dashed
    underline_color: Option<Color32>,
    strike: bool,
}

struct TextRun {
    col: usize,
    text: String,
    style: RunStyle,
}

/// Box-drawing weights per direction: 0 none, 1 light, 2 heavy, 3 double. (up, right, down, left)
fn box_lines(c: char) -> Option<[u8; 4]> {
    Some(match c {
        '─' => [0, 1, 0, 1],
        '━' => [0, 2, 0, 2],
        '│' => [1, 0, 1, 0],
        '┃' => [2, 0, 2, 0],
        '┌' => [0, 1, 1, 0],
        '┐' => [0, 0, 1, 1],
        '└' => [1, 1, 0, 0],
        '┘' => [1, 0, 0, 1],
        '├' => [1, 1, 1, 0],
        '┤' => [1, 0, 1, 1],
        '┬' => [0, 1, 1, 1],
        '┴' => [1, 1, 0, 1],
        '┼' => [1, 1, 1, 1],
        '┏' => [0, 2, 2, 0],
        '┓' => [0, 0, 2, 2],
        '┗' => [2, 2, 0, 0],
        '┛' => [2, 0, 0, 2],
        '┣' => [2, 2, 2, 0],
        '┫' => [2, 0, 2, 2],
        '┳' => [0, 2, 2, 2],
        '┻' => [2, 2, 0, 2],
        '╋' => [2, 2, 2, 2],
        '═' => [0, 3, 0, 3],
        '║' => [3, 0, 3, 0],
        '╔' => [0, 3, 3, 0],
        '╗' => [0, 0, 3, 3],
        '╚' => [3, 3, 0, 0],
        '╝' => [3, 0, 0, 3],
        '╠' => [3, 3, 3, 0],
        '╣' => [3, 0, 3, 3],
        '╦' => [0, 3, 3, 3],
        '╩' => [3, 3, 0, 3],
        '╬' => [3, 3, 3, 3],
        '╒' => [0, 3, 1, 0],
        '╓' => [0, 1, 3, 0],
        '╕' => [0, 0, 1, 3],
        '╖' => [0, 0, 3, 1],
        '╘' => [1, 3, 0, 0],
        '╙' => [3, 1, 0, 0],
        '╛' => [1, 0, 0, 3],
        '╜' => [3, 0, 0, 1],
        '╞' => [1, 3, 1, 0],
        '╟' => [3, 1, 3, 0],
        '╡' => [1, 0, 1, 3],
        '╢' => [3, 0, 3, 1],
        '╤' => [0, 3, 1, 3],
        '╥' => [0, 1, 3, 1],
        '╧' => [1, 3, 0, 3],
        '╨' => [3, 1, 0, 1],
        '╪' => [1, 3, 1, 3],
        '╫' => [3, 1, 3, 1],
        '╴' => [0, 0, 0, 1],
        '╵' => [1, 0, 0, 0],
        '╶' => [0, 1, 0, 0],
        '╷' => [0, 0, 1, 0],
        _ => return None,
    })
}

/// Draws box-drawing and block characters as shapes so lines join seamlessly across cells.
/// Returns false for characters it does not handle.
fn draw_special(painter: &egui::Painter, c: char, r: Rect, color: Color32, ppp: f32) -> bool {
    let px = 1.0 / ppp;
    let snap = |v: f32| (v * ppp).round() / ppp;
    if let Some((dx, dy)) = match c {
        '╭' => Some((1.0, 1.0)),
        '╮' => Some((-1.0, 1.0)),
        '╰' => Some((1.0, -1.0)),
        '╯' => Some((-1.0, -1.0)),
        _ => None,
    } {
        // Rounded corner: straight to the arc, a quarter circle, straight to the other edge.
        let (cx, cy) = (snap(r.center().x), snap(r.center().y));
        let rad = (r.width().min(r.height()) / 2.0).floor();
        let center = pos2(cx + dx * rad, cy + dy * rad);
        let mut points = vec![pos2(cx, if dy > 0.0 { r.bottom() } else { r.top() })];
        for i in 0..=8 {
            let a = std::f32::consts::FRAC_PI_2 * i as f32 / 8.0;
            points.push(center + vec2(-dx * rad * a.cos(), -dy * rad * a.sin()));
        }
        points.push(pos2(if dx > 0.0 { r.right() } else { r.left() }, cy));
        painter.add(egui::Shape::line(points, Stroke::new(px.max(1.0), color)));
        return true;
    }
    if let Some(lines) = box_lines(c) {
        let cx = snap(r.center().x);
        let cy = snap(r.center().y);
        let light = px.max(1.0);
        // Distance of a double line's strokes from the center line.
        let gap = light * 1.5;
        let width = |wt: u8| if wt == 2 { light * 2.0 } else { light };
        // How far a perpendicular arm's nearest stroke sits from the center, and half its width.
        let near = |wt: u8| if wt == 3 { gap } else { 0.0 };
        let half = |wt: u8| width(wt) / 2.0;
        for (dir, &wt) in lines.iter().enumerate() {
            if wt == 0 {
                continue;
            }
            let opposite = lines[(dir + 2) % 4];
            // The two perpendicular arms: for a vertical arm right (+) then left (-), for a
            // horizontal arm down (+) then up (-).
            let (p_plus, p_minus) = if dir % 2 == 0 {
                (lines[1], lines[3])
            } else {
                (lines[2], lines[0])
            };
            let w = width(wt);
            // Each stroke: offset across the arm, and `t`, where it ends measured from the
            // center toward the arm's edge (negative = past the center).
            let mut strokes: Vec<(f32, f32)> = Vec::new();
            if wt == 3 {
                for (side, p, q) in [(1.0, p_plus, p_minus), (-1.0, p_minus, p_plus)] {
                    let t = if p > 0 {
                        near(p) - half(p) // stop at the perpendicular line on this side
                    } else if opposite > 0 {
                        -light / 2.0 // straight through
                    } else if q > 0 {
                        -(near(q) + half(q)) // outer stroke of a corner: to the far side
                    } else {
                        -light / 2.0
                    };
                    strokes.push((side * gap, t));
                }
            } else {
                let t = if opposite > 0 {
                    -w / 2.0
                } else if p_plus > 0 && p_minus > 0 {
                    near(p_plus).max(near(p_minus)) - half(p_plus).max(half(p_minus))
                } else if p_plus > 0 || p_minus > 0 {
                    let q = p_plus.max(p_minus);
                    -(near(q) + half(q))
                } else {
                    -w / 2.0
                };
                strokes.push((0.0, t));
            }
            for (off, t) in strokes {
                let rect = match dir {
                    0 => Rect::from_min_max(
                        pos2(cx + off - w / 2.0, r.top()),
                        pos2(cx + off + w / 2.0, cy - t),
                    ),
                    1 => Rect::from_min_max(
                        pos2(cx + t, cy + off - w / 2.0),
                        pos2(r.right(), cy + off + w / 2.0),
                    ),
                    2 => Rect::from_min_max(
                        pos2(cx + off - w / 2.0, cy + t),
                        pos2(cx + off + w / 2.0, r.bottom()),
                    ),
                    _ => Rect::from_min_max(
                        pos2(r.left(), cy + off - w / 2.0),
                        pos2(cx - t, cy + off + w / 2.0),
                    ),
                };
                painter.rect_filled(rect, CornerRadius::ZERO, color);
            }
        }
        return true;
    }
    let frac = |f: f32, vertical: bool| -> Rect {
        if vertical {
            Rect::from_min_max(pos2(r.left(), snap(r.bottom() - r.height() * f)), r.max)
        } else {
            Rect::from_min_max(r.min, pos2(snap(r.left() + r.width() * f), r.bottom()))
        }
    };
    let fill = |rect: Rect, col: Color32| {
        painter.rect_filled(rect, CornerRadius::ZERO, col);
    };
    match c {
        '█' => fill(r, color),
        '▀' => fill(
            Rect::from_min_max(r.min, pos2(r.right(), snap(r.center().y))),
            color,
        ),
        '▄' => fill(frac(0.5, true), color),
        '▌' => fill(frac(0.5, false), color),
        '▐' => fill(
            Rect::from_min_max(pos2(snap(r.center().x), r.top()), r.max),
            color,
        ),
        '░' => fill(r, color.gamma_multiply(0.25)),
        '▒' => fill(r, color.gamma_multiply(0.5)),
        '▓' => fill(r, color.gamma_multiply(0.75)),
        '▁'..='▇' => fill(frac((c as u32 - '▁' as u32 + 1) as f32 / 8.0, true), color),
        '▉'..='▏' => fill(
            frac((8 - (c as u32 - '▉' as u32 + 1)) as f32 / 8.0, false),
            color,
        ),
        _ => return false,
    }
    true
}

fn family(base: &FontFamily, _bold: bool, _italic: bool) -> FontFamily {
    base.clone()
}

/// Viewport cell under a screen position, clamped to the grid.
fn cell_at(pos: Pos2, origin: Pos2, cell: Vec2, size: GridSize) -> (usize, usize, Side) {
    let cw = cell.x.max(1.0);
    let ch = cell.y.max(1.0);
    let x = (pos.x - origin.x).max(0.0);
    let y = (pos.y - origin.y).max(0.0);
    let col = ((x / cw) as usize).min(size.cols - 1);
    let row = ((y / ch) as usize).min(size.rows - 1);
    let side = if x - col as f32 * cw > cw / 2.0 {
        Side::Right
    } else {
        Side::Left
    };
    (col, row, side)
}

fn grid_point(offset: usize, col: usize, row: usize) -> Point {
    term::viewport_to_point(offset, Point::new(row, Column(col)))
}

fn mods_of(m: egui::Modifiers) -> Mods {
    Mods {
        shift: m.shift,
        alt: m.alt,
        ctrl: m.ctrl,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    rect: Rect,
    view: &mut TermView,
    shared: &TermShared,
    style: &TermStyle,
    active: bool,
    input_enabled: bool,
    alive: bool,
    find: Option<&FindHighlights>,
    keywords: Option<&keywords::CompiledHighlights>,
) -> TermResponse {
    let mut out = TermResponse::default();
    let id = *view.id.get_or_insert_with(|| {
        ui.make_persistent_id(("terminal", rect.min.x as i64, rect.min.y as i64))
    });
    let ppp = ui.ctx().pixels_per_point();
    let cell = vec2(style.cell.x.max(1.0), style.cell.y.max(1.0));
    let origin = (rect.min + vec2(PAD, PAD)).round_to_pixels(ppp);
    let size = GridSize {
        cols: (((rect.width() - 2.0 * PAD).max(0.0) / cell.x).floor() as usize)
            .max(tcore::MIN_COLS),
        rows: (((rect.height() - 2.0 * PAD).max(0.0) / cell.y).floor() as usize)
            .max(tcore::MIN_ROWS),
    };
    // Pixel sizes go out in physical pixels everywhere (pty request, window-change, CSI 14 t),
    // and are re-sent when only the font changes.
    let cell_px = ((cell.x * ppp).round() as u32, (cell.y * ppp).round() as u32);
    if view.grid != Some(size) || view.cell_px != Some(cell_px) {
        view.grid = Some(size);
        view.cell_px = Some(cell_px);
        tcore::resize(shared, size, cell_px.0 as f32, cell_px.1 as f32);
        out.resized = Some((
            size,
            size.cols as u32 * cell_px.0,
            size.rows as u32 * cell_px.1,
        ));
    }

    // ----- focus -------------------------------------------------------------------------
    // Keys are only taken in a frame that began with this terminal focused: when it takes
    // focus during the frame (e.g. after Enter in the sidebar search released it), that
    // frame's keys were meant for the other widget.
    let had_focus = ui.memory(|m| m.had_focus_last_frame(id));
    if ui.memory(|m| m.has_focus(id)) {
        // Arrows and Tab belong to the remote program, never to egui's focus navigation (which
        // is decided before the focus filter below applies on the first focused frame).
        ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
    }
    let response = ui.interact(rect, id, Sense::click_and_drag());
    if response.clicked_by(PointerButton::Primary)
        || response.drag_started_by(PointerButton::Primary)
        || response.clicked_by(PointerButton::Secondary)
        || response.clicked_by(PointerButton::Middle)
    {
        out.activated = true;
        if input_enabled {
            ui.memory_mut(|m| m.request_focus(id));
            // Taking focus ends any composition (macOS sends nothing for it).
            view.preedit.clear();
        }
    }
    if active && input_enabled && ui.memory(|m| m.focused().is_none()) {
        ui.memory_mut(|m| m.request_focus(id));
    }
    let focused = input_enabled && ui.memory(|m| m.has_focus(id));
    let window_focused = ui.input(|i| i.focused);
    out.focused = focused;
    if focused {
        ui.memory_mut(|m| m.set_focus_lock_filter(id, TERM_FILTER));
    } else {
        // A composition left behind when focus moved away would hide the cursor.
        view.preedit.clear();
    }

    // Scrollback length read before locking the terminal below (scroll_metrics locks it).
    let scrollbar_visible = vaultcrt_term::search::scroll_metrics(shared).0 > 0;
    let mut term = shared.term.lock();
    let mode = *term.mode();
    term.is_focused = focused && window_focused;

    // Focus reporting (DEC 1004).
    let has_focus_now = focused && window_focused;
    if has_focus_now != view.was_focused {
        if mode.contains(TermMode::FOCUS_IN_OUT) && alive {
            out.input
                .extend_from_slice(if has_focus_now { b"\x1b[I" } else { b"\x1b[O" });
        }
        view.was_focused = has_focus_now;
    }

    // ----- keyboard ----------------------------------------------------------------------
    if focused && had_focus {
        let events = ui.input(|i| i.filtered_events(&TERM_FILTER));
        // Option as Meta: text typed with Option held goes out as ESC + the character the
        // layout produces without Option (winit delivers it that way), for any layout.
        let meta = style.option_as_meta && ui.input(|i| i.modifiers.alt && !i.modifiers.ctrl);
        let modes = KeyModes {
            app_cursor: mode.contains(TermMode::APP_CURSOR),
        };
        let mut typed = Vec::new();
        for event in events {
            match event {
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    // ⌘ combinations are the app's (macOS). On Windows and Linux Ctrl goes to the
                    // remote program; the app's own shortcuts were taken out before.
                    if modifiers.mac_cmd {
                        continue;
                    }
                    let mods = mods_of(modifiers);
                    if modifiers.shift && !mode.contains(TermMode::ALT_SCREEN) {
                        let scroll = match key {
                            Key::PageUp => Some(Scroll::PageUp),
                            Key::PageDown => Some(Scroll::PageDown),
                            Key::Home => Some(Scroll::Top),
                            Key::End => Some(Scroll::Bottom),
                            _ => None,
                        };
                        if let Some(s) = scroll {
                            term.scroll_display(s);
                            continue;
                        }
                    }
                    if !alive {
                        if key == Key::Enter {
                            out.reconnect = true;
                        }
                        continue;
                    }
                    if let Some(bytes) = input::encode_key(key, mods, modes) {
                        typed.extend(bytes);
                    }
                }
                Event::Text(text) => {
                    if !alive {
                        continue;
                    }
                    if meta {
                        typed.push(0x1b);
                    }
                    typed.extend_from_slice(text.as_bytes());
                }
                // On Windows and Linux egui turns Ctrl+C, Ctrl+X and Ctrl+V into these events, but
                // in a terminal plain Ctrl+C belongs to the remote program: only Ctrl+Shift+C
                // and Ctrl+Shift+V (and the menu) copy and paste, as in other terminals there.
                // Windows Terminal's habits also work there: Ctrl+C copies while text is
                // selected, and Ctrl+V pastes.
                Event::Paste(text) if alive => {
                    let mods = ui.input(|i| i.modifiers);
                    if cfg!(target_os = "macos") || cfg!(windows) || mods.shift {
                        out.paste_text = Some(text);
                    } else {
                        typed.push(0x16); // Ctrl+V
                    }
                }
                Event::Copy | Event::Cut => {
                    let mods = ui.input(|i| i.modifiers);
                    let has_sel = term.selection.as_ref().is_some_and(|s| !s.is_empty());
                    let copies =
                        cfg!(target_os = "macos") || mods.shift || (cfg!(windows) && has_sel);
                    if copies {
                        if copy_from(ui.ctx(), &term, true, &mut out) && !cfg!(target_os = "macos")
                        {
                            term.selection = None;
                        }
                    } else if alive {
                        typed.push(if event == Event::Copy { 0x03 } else { 0x18 }); // Ctrl+C / Ctrl+X
                    }
                }
                Event::Ime(ImeEvent::Preedit { text, .. }) => view.preedit = text,
                Event::Ime(ImeEvent::Commit(text)) => {
                    view.preedit.clear();
                    if alive {
                        typed.extend_from_slice(text.as_bytes());
                    }
                }
                _ => {}
            }
        }
        if !typed.is_empty() {
            term.scroll_display(Scroll::Bottom);
            term.selection = None;
            view.blink_epoch = ui.input(|i| i.time);
            out.input.extend(typed);
        }
    }

    // ----- mouse -------------------------------------------------------------------------
    let offset = term.grid().display_offset();
    let hover = response.hover_pos();
    let mouse_mode = mode.intersects(TermMode::MOUSE_MODE) && alive;
    let shift_held = ui.input(|i| i.modifiers.shift);
    let sgr = mode.contains(TermMode::SGR_MOUSE);
    // On Wayland egui reads PRIMARY when the middle button goes down; keep it for the click.
    if input_enabled && crate::clipboard::uses_egui_primary() {
        let pressed = ui.input(|i| {
            i.events.iter().find_map(|e| match e {
                Event::MiddleClickPaste { pos, text }
                    if rect.contains(*pos) && text.len() <= crate::clipboard::limit() =>
                {
                    Some(zeroize::Zeroizing::new(text.clone()))
                }
                _ => None,
            })
        });
        if pressed.is_some() {
            view.middle_primary = pressed;
        }
    }
    if mouse_mode && !shift_held && input_enabled {
        let events = ui.input(|i| i.events.clone());
        for event in events {
            match event {
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    modifiers,
                } => {
                    let b = match button {
                        PointerButton::Primary => MouseButton::Left,
                        PointerButton::Middle => MouseButton::Middle,
                        PointerButton::Secondary => MouseButton::Right,
                        _ => continue,
                    };
                    // Only presses that land on the terminal itself, not on a menu, popup or
                    // dialog drawn over it.
                    if pressed && (!rect.contains(pos) || !on_terminal_layer(ui, pos)) {
                        continue;
                    }
                    if !pressed && view.reported_button != Some(b) {
                        continue;
                    }
                    let (col, row, _) = cell_at(pos, origin, cell, size);
                    let action = if pressed {
                        MouseAction::Press
                    } else {
                        MouseAction::Release
                    };
                    view.reported_button = pressed.then_some(b);
                    view.last_report_cell = Some((col, row));
                    if let Some(bytes) =
                        input::encode_mouse(b, action, mods_of(modifiers), col, row, sgr)
                    {
                        out.input.extend(bytes);
                    }
                }
                Event::PointerMoved(pos) => {
                    let report = match view.reported_button {
                        Some(_) => mode.intersects(TermMode::MOUSE_DRAG | TermMode::MOUSE_MOTION),
                        None => {
                            mode.contains(TermMode::MOUSE_MOTION)
                                && rect.contains(pos)
                                && on_terminal_layer(ui, pos)
                        }
                    };
                    if !report {
                        continue;
                    }
                    let (col, row, _) = cell_at(pos, origin, cell, size);
                    if view.last_report_cell == Some((col, row)) {
                        continue;
                    }
                    view.last_report_cell = Some((col, row));
                    let b = view.reported_button.unwrap_or(MouseButton::None);
                    let mods = mods_of(ui.input(|i| i.modifiers));
                    if let Some(bytes) =
                        input::encode_mouse(b, MouseAction::Motion, mods, col, row, sgr)
                    {
                        out.input.extend(bytes);
                    }
                }
                _ => {}
            }
        }
    } else {
        view.reported_button = None;
        view.last_report_cell = None;
        if input_enabled {
            // Drags that start on the scrollback scrollbar scroll instead of selecting.
            let scrollbar_press = scrollbar_visible
                && ui
                    .input(|i| i.pointer.press_origin())
                    .is_some_and(|p| p.x >= rect.right() - SCROLLBAR_W);
            let press_origin = ui.input(|i| i.pointer.press_origin());
            if response.drag_started_by(PointerButton::Primary)
                && !scrollbar_press
                && let Some(p) = press_origin
            {
                let (col, row, side) = cell_at(p, origin, cell, size);
                let ty = if ui.input(|i| i.modifiers.alt) {
                    SelectionType::Block
                } else {
                    SelectionType::Simple
                };
                term.selection = Some(Selection::new(ty, grid_point(offset, col, row), side));
            }
            if response.dragged_by(PointerButton::Primary)
                && !scrollbar_press
                && let Some(p) = response.interact_pointer_pos()
            {
                // Auto-scroll while dragging past the edges.
                if p.y < rect.top() {
                    term.scroll_display(Scroll::Delta(1));
                    ui.ctx().request_repaint_after(Duration::from_millis(30));
                } else if p.y > rect.bottom() {
                    term.scroll_display(Scroll::Delta(-1));
                    ui.ctx().request_repaint_after(Duration::from_millis(30));
                }
                let offset = term.grid().display_offset();
                let (col, row, side) = cell_at(p, origin, cell, size);
                if let Some(sel) = term.selection.as_mut() {
                    sel.update(grid_point(offset, col, row), side);
                }
            }
            // Shift+click extends the existing selection to the clicked cell.
            if shift_held
                && response.clicked_by(PointerButton::Primary)
                && !scrollbar_press
                && term.selection.as_ref().is_some_and(|s| !s.is_empty())
                && let Some(p) = hover
            {
                let (col, row, side) = cell_at(p, origin, cell, size);
                if let Some(sel) = term.selection.as_mut() {
                    sel.update(grid_point(offset, col, row), side);
                }
                copy_from(ui.ctx(), &term, style.copy_on_select, &mut out);
            }
            // A finished selection goes to PRIMARY (and to CLIPBOARD unless turned off).
            if response.drag_stopped_by(PointerButton::Primary) && !scrollbar_press {
                copy_from(ui.ctx(), &term, style.copy_on_select, &mut out);
            }
            if let Some(p) = hover {
                let (col, row, side) = cell_at(p, origin, cell, size);
                if response.triple_clicked() {
                    term.selection = Some(Selection::new(
                        SelectionType::Lines,
                        grid_point(offset, col, row),
                        side,
                    ));
                } else if response.double_clicked() {
                    term.selection = Some(Selection::new(
                        SelectionType::Semantic,
                        grid_point(offset, col, row),
                        side,
                    ));
                } else if response.clicked_by(PointerButton::Primary)
                    && !scrollbar_press
                    && !shift_held
                {
                    term.selection = None;
                }
                if response.double_clicked() || response.triple_clicked() {
                    copy_from(ui.ctx(), &term, style.copy_on_select, &mut out);
                }
                // Middle click pastes (PRIMARY by default). In mouse-reporting mode this
                // branch only runs with Shift held, so the click was not reported.
                if response.clicked_by(PointerButton::Middle)
                    && alive
                    && let crate::clipboard::MiddleClickAction::Paste(source) =
                        crate::clipboard::middle_click_action(
                            mouse_mode,
                            shift_held,
                            style.middle_click_paste,
                        )
                {
                    match view.middle_primary.take() {
                        Some(text) if source == crate::clipboard::PasteSource::Primary => {
                            out.paste_text = Some(text.to_string());
                        }
                        _ => out.paste_request = Some(source),
                    }
                }
            }
        }
    }
    if !ui.input(|i| i.pointer.button_down(PointerButton::Middle)) {
        view.middle_primary = None;
    }

    // Wheel: report, send arrows (alternate screen), or scroll the history.
    if let (Some(hover_pos), true) = (hover, input_enabled) {
        let wheel: f32 = ui.input(|i| {
            i.events
                .iter()
                .map(|e| match e {
                    Event::MouseWheel { unit, delta, .. } => match unit {
                        MouseWheelUnit::Point => delta.y / cell.y,
                        MouseWheelUnit::Line => delta.y,
                        MouseWheelUnit::Page => delta.y * size.rows as f32,
                    },
                    _ => 0.0,
                })
                .sum()
        });
        view.scroll_accum += wheel;
        let lines = view.scroll_accum.trunc() as i32;
        if lines != 0 {
            view.scroll_accum -= lines as f32;
            if mouse_mode && !shift_held {
                let (col, row, _) = cell_at(hover_pos, origin, cell, size);
                let b = if lines > 0 {
                    MouseButton::WheelUp
                } else {
                    MouseButton::WheelDown
                };
                for _ in 0..lines.unsigned_abs().min(10) {
                    if let Some(bytes) =
                        input::encode_mouse(b, MouseAction::Press, Mods::default(), col, row, sgr)
                    {
                        out.input.extend(bytes);
                    }
                }
            } else if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) && alive {
                let seq: &[u8] = if lines > 0 { b"\x1bOA" } else { b"\x1bOB" };
                for _ in 0..lines.unsigned_abs().min(10) {
                    out.input.extend_from_slice(seq);
                }
            } else {
                term.scroll_display(Scroll::Delta(lines));
            }
        }
    }
    if hover.is_some() {
        ui.ctx().set_cursor_icon(if mouse_mode && !shift_held {
            egui::CursorIcon::Default
        } else {
            egui::CursorIcon::Text
        });
    }

    // ----- render ------------------------------------------------------------------------
    let painter = ui.painter_at(rect);
    let scheme = style.scheme;
    let defaults = DefaultColors::from_style(style);
    let find_history = find.map(|_| shared_history(shared));
    let find = find.map(|f| FindHighlightsRef {
        matches: &f.matches,
        active: f.active,
        history: find_history.unwrap_or(0),
    });

    // Client-side smart highlighting for plain unstyled terminal lines (skipped in full-screen
    // TUI apps such as vim, htop, or tmux).
    let row_highlights: Vec<Option<Vec<Option<Color32>>>> = if !mode.contains(TermMode::ALT_SCREEN)
    {
        let grid = term.grid();
        let disp_off = grid.display_offset();
        let mut row_bytes = vec![b' '; size.cols];
        let mut row_plain = vec![false; size.cols];
        (0..size.rows)
            .map(|row| {
                let line = alacritty_terminal::index::Line(row as i32 - disp_off as i32);
                let grid_row = &grid[line];
                for col in 0..size.cols {
                    let c = &grid_row[Column(col)];
                    let is_plain = c.fg == Color::Named(NamedColor::Foreground)
                        && c.bg == Color::Named(NamedColor::Background)
                        && !c.flags.intersects(
                            Flags::INVERSE
                                | Flags::DIM
                                | Flags::HIDDEN
                                | Flags::WIDE_CHAR
                                | Flags::WIDE_CHAR_SPACER,
                        );
                    row_plain[col] = is_plain;
                    row_bytes[col] = if c.c.is_ascii() && !c.c.is_ascii_control() {
                        c.c as u8
                    } else if !c.c.is_control() && !c.c.is_whitespace() {
                        0x80
                    } else {
                        b' '
                    };
                }
                highlight::highlight_row(&row_bytes, &row_plain, scheme)
            })
            .collect()
    } else {
        Vec::new()
    };
    // User-defined keyword highlight sets (compiled once on config change, applied only to
    // plain cells so ANSI / 256-color / truecolor output keeps its own colors).
    let keyword_rows: Vec<Option<Vec<Option<keywords::KeywordStyle>>>> =
        match keywords.filter(|k| !k.is_empty()) {
            Some(kw) if !mode.contains(TermMode::ALT_SCREEN) => {
                let grid = term.grid();
                let disp_off = grid.display_offset();
                (0..size.rows)
                    .map(|row| {
                        let line = alacritty_terminal::index::Line(row as i32 - disp_off as i32);
                        let grid_row = &grid[line];
                        let mut text = String::with_capacity(size.cols);
                        let mut spans: Vec<(usize, usize, usize, usize)> =
                            Vec::with_capacity(size.cols);
                        let mut plain = vec![false; size.cols];
                        let mut col = 0;
                        while col < size.cols {
                            let c = &grid_row[Column(col)];
                            let width = if c.flags.contains(Flags::WIDE_CHAR) {
                                2
                            } else {
                                1
                            };
                            let is_plain = c.fg == Color::Named(NamedColor::Foreground)
                                && c.bg == Color::Named(NamedColor::Background)
                                && !c.flags.intersects(
                                    Flags::INVERSE
                                        | Flags::DIM
                                        | Flags::HIDDEN
                                        | Flags::WIDE_CHAR_SPACER,
                                );
                            for p in plain
                                .iter_mut()
                                .take((col + width).min(size.cols))
                                .skip(col)
                            {
                                *p = is_plain;
                            }
                            let start = text.len();
                            let ch = c.c;
                            if ch == '\t' || ch == '\0' || ch.is_control() {
                                text.push(' ');
                            } else {
                                text.push(ch);
                                if let Some(extra) = c.zerowidth() {
                                    text.extend(extra.iter());
                                }
                            }
                            spans.push((start, text.len(), col, (col + width).min(size.cols)));
                            col += width;
                        }
                        kw.highlight_row(&text, &spans, &plain, size.cols)
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
    let content = term.renderable_content();
    let colors = content.colors;
    let default_bg = palette(257, colors, scheme, defaults);
    let default_fg = palette(NamedColor::Foreground as usize, colors, scheme, defaults);
    painter.rect_filled(rect, CornerRadius::ZERO, default_bg);

    let offset = content.display_offset;
    let selection = content.selection;
    let cursor = content.cursor;
    let snap = |v: f32| (v * ppp).round() / ppp;
    let cell_rect = |col: usize, row: usize, width: usize| {
        let x0 = snap(origin.x + col as f32 * cell.x);
        let x1 = snap(origin.x + (col + width) as f32 * cell.x);
        let y0 = snap(origin.y + row as f32 * cell.y);
        let y1 = snap(origin.y + (row + 1) as f32 * cell.y);
        Rect::from_min_max(pos2(x0, y0), pos2(x1, y1))
    };

    let mut runs: Vec<(usize, TextRun)> = Vec::new();
    let mut singles: Vec<(usize, usize, String, RunStyle, usize)> = Vec::new(); // row, col, text, style, width
    let mut bg_run: Option<(usize, usize, usize, Color32)> = None; // row, start col, end col, color
    let flush_bg = |run: &mut Option<(usize, usize, usize, Color32)>| {
        if let Some((row, start, end, color)) = run.take() {
            let r = cell_rect(start, row, end - start);
            painter.rect_filled(r, CornerRadius::ZERO, color);
        }
    };
    let mut current: Option<(usize, TextRun)> = None;
    let mut cursor_cell: Option<(usize, usize, String, Color32, Color32, bool)> = None;

    for indexed in content.display_iter {
        let Some(vp) = term::point_to_viewport(offset, indexed.point) else {
            continue;
        };
        let (row, col) = (vp.line, vp.column.0);
        if row >= size.rows || col >= size.cols {
            continue;
        }
        let flags = indexed.cell.flags;
        if flags.contains(Flags::WIDE_CHAR_SPACER) {
            continue;
        }
        let mut fg = resolve_fg(indexed.cell.fg, flags, colors, scheme, defaults);
        if let Some(hl) = row_highlights
            .get(row)
            .and_then(|r| r.as_ref())
            .and_then(|cols| cols.get(col))
            .copied()
            .flatten()
        {
            fg = hl;
        }
        let mut bg = resolve_bg(indexed.cell.bg, colors, scheme, defaults);
        let kw_style = keyword_rows
            .get(row)
            .and_then(|r| r.as_ref())
            .and_then(|cols| cols.get(col))
            .copied()
            .flatten();
        if let Some(k) = kw_style {
            if let Some(c) = k.fg {
                fg = c;
            }
            if let Some(c) = k.bg {
                bg = Some(c);
            }
        }
        if flags.contains(Flags::INVERSE) {
            let new_fg = bg.unwrap_or(default_bg);
            bg = Some(fg);
            fg = new_fg;
        }
        if let Some(f) = find {
            let grid_line = (indexed.point.line.0 + f.history as i32).max(0) as usize;
            match f.hit(grid_line, col) {
                Some(true) => {
                    bg = Some(FIND_ACTIVE_BG);
                    fg = Color32::BLACK;
                }
                Some(false) => {
                    bg = Some(FIND_MATCH_BG);
                    fg = Color32::BLACK;
                }
                None => {}
            }
        }
        let selected = selection.is_some_and(|s| s.contains(indexed.point));
        if selected {
            bg = Some(scheme.selection);
        }
        let width = if flags.contains(Flags::WIDE_CHAR) {
            2
        } else {
            1
        };

        // Background runs.
        match (&mut bg_run, bg) {
            (Some((r, _, end, color)), Some(c)) if *r == row && *end == col && *color == c => {
                *end = col + width
            }
            (_, Some(c)) => {
                flush_bg(&mut bg_run);
                bg_run = Some((row, col, col + width, c));
            }
            (_, None) => flush_bg(&mut bg_run),
        }

        let mut ch = indexed.cell.c;
        if ch == '\t' || flags.contains(Flags::LEADING_WIDE_CHAR_SPACER) {
            ch = ' ';
        }
        let hidden = flags.contains(Flags::HIDDEN);
        let underline = if flags.contains(Flags::DOUBLE_UNDERLINE) {
            2
        } else if flags
            .intersects(Flags::UNDERCURL | Flags::DOTTED_UNDERLINE | Flags::DASHED_UNDERLINE)
        {
            3
        } else if flags.contains(Flags::UNDERLINE) {
            1
        } else {
            0
        };
        let run_style = RunStyle {
            fg,
            bold: flags.contains(Flags::BOLD) || kw_style.is_some_and(|k| k.bold),
            italic: flags.contains(Flags::ITALIC),
            underline,
            underline_color: indexed
                .cell
                .underline_color()
                .map(|c| resolve_fg(c, flags, colors, scheme, defaults)),
            strike: flags.contains(Flags::STRIKEOUT),
        };

        let is_cursor = cursor.shape != CursorShape::Hidden
            && cursor.point == indexed.point
            && (cursor.point.line.0 + offset as i32) < size.rows as i32;
        if is_cursor {
            let mut text = ch.to_string();
            if let Some(extra) = indexed.cell.zerowidth() {
                text.extend(extra.iter());
            }
            cursor_cell = Some((row, col, text, fg, bg.unwrap_or(default_bg), width == 2));
        }

        let zerowidth = indexed.cell.zerowidth().is_some_and(|z| !z.is_empty());
        let simple = ch.is_ascii() && width == 1 && !zerowidth;
        let blank = ch == ' ' && underline == 0 && !run_style.strike;
        if hidden || blank {
            if let Some(run) = current.take() {
                runs.push(run);
            }
            continue;
        }
        if simple {
            match &mut current {
                Some((r, run))
                    if *r == row && run.col + run.text.len() == col && run.style == run_style =>
                {
                    run.text.push(ch)
                }
                _ => {
                    if let Some(run) = current.take() {
                        runs.push(run);
                    }
                    current = Some((
                        row,
                        TextRun {
                            col,
                            text: ch.to_string(),
                            style: run_style,
                        },
                    ));
                }
            }
        } else {
            if let Some(run) = current.take() {
                runs.push(run);
            }
            let mut text = ch.to_string();
            if let Some(extra) = indexed.cell.zerowidth() {
                text.extend(extra.iter());
            }
            singles.push((row, col, text, run_style, width));
        }
    }
    flush_bg(&mut bg_run);
    if let Some(run) = current.take() {
        runs.push(run);
    }

    let paint_text =
        |row: usize, col: usize, text: &str, st: &RunStyle, width: usize, color: Color32| {
            let r = cell_rect(col, row, width.max(text.chars().count().min(1)));
            if text.chars().count() == 1
                && draw_special(
                    &painter,
                    text.chars().next().unwrap(),
                    cell_rect(col, row, width),
                    color,
                    ppp,
                )
            {
                return;
            }
            let real_face = (!st.bold || style.real_bold) && (!st.italic || style.real_italic);
            let fam = if real_face {
                family(&style.font_family, st.bold, st.italic)
            } else {
                family(
                    &style.font_family,
                    st.bold && style.real_bold,
                    st.italic && style.real_italic,
                )
            };
            let font = FontId::new(style.font_size, fam);
            let mut job = egui::text::LayoutJob::default();
            job.append(
                text,
                0.0,
                egui::TextFormat {
                    font_id: font,
                    color,
                    italics: st.italic && !style.real_italic,
                    line_height: Some(cell.y),
                    valign: egui::Align::Center,
                    ..Default::default()
                },
            );
            job.wrap = egui::text::TextWrapping::no_max_width();
            let galley = painter.layout_job(job);
            let pos = pos2(r.left(), r.top());
            if st.bold && !style.real_bold {
                painter.galley(
                    pos + vec2(0.5 / ppp.max(1.0) * 2.0 * 0.5, 0.0),
                    galley.clone(),
                    color,
                );
            }
            painter.galley(pos, galley, color);
        };
    let decorate = |row: usize, col: usize, width: usize, st: &RunStyle| {
        let r = cell_rect(col, row, width);
        let thickness = (1.0 / ppp).max(1.0 / ppp * 1.0).max(0.5);
        let ucolor = st.underline_color.unwrap_or(st.fg);
        if st.underline > 0 {
            let y = snap(r.bottom() - thickness * 1.5);
            painter.hline(r.x_range(), y, Stroke::new(thickness.max(1.0), ucolor));
            if st.underline == 2 {
                painter.hline(
                    r.x_range(),
                    y - 2.0,
                    Stroke::new(thickness.max(1.0), ucolor),
                );
            }
        }
        if st.strike {
            painter.hline(
                r.x_range(),
                snap(r.center().y),
                Stroke::new(thickness.max(1.0), st.fg),
            );
        }
    };

    for (row, run) in &runs {
        paint_text(
            *row,
            run.col,
            &run.text,
            &run.style,
            run.text.len(),
            run.style.fg,
        );
        decorate(*row, run.col, run.text.len(), &run.style);
    }
    for (row, col, text, st, width) in &singles {
        paint_text(*row, *col, text, st, *width, st.fg);
        decorate(*row, *col, *width, st);
    }

    // Cursor.
    let blink_on = if style.cursor_blink && has_focus_now && alive {
        let t = ui.input(|i| i.time) - view.blink_epoch;
        let phase = (t / 0.53).floor() as i64;
        let next = (phase + 1) as f64 * 0.53 - t;
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(next.max(0.01)));
        phase % 2 == 0
    } else {
        true
    };
    let cursor_color = colors[NamedColor::Cursor as usize]
        .map(rgb)
        .unwrap_or(scheme.cursor);
    let mut cursor_rect = None;
    if let Some((row, col, text, fg, bg, wide)) = cursor_cell {
        let r = cell_rect(col, row, if wide { 2 } else { 1 });
        cursor_rect = Some(r);
        out.cursor_cell = Some(r);
        if !alive {
            // An ended session has no cursor: the pane draws its hint there instead.
        } else if !view.preedit.is_empty() {
            // Drawn below.
        } else if !has_focus_now {
            painter.rect_stroke(
                r,
                CornerRadius::ZERO,
                Stroke::new(1.0, cursor_color),
                StrokeKind::Inside,
            );
        } else if blink_on {
            match cursor.shape {
                CursorShape::Beam => {
                    painter.rect_filled(
                        Rect::from_min_size(r.min, vec2(2.0f32.max(1.0 / ppp), r.height())),
                        CornerRadius::ZERO,
                        cursor_color,
                    );
                }
                CursorShape::Underline => {
                    painter.rect_filled(
                        Rect::from_min_max(pos2(r.left(), r.bottom() - 2.0), r.max),
                        CornerRadius::ZERO,
                        cursor_color,
                    );
                }
                CursorShape::HollowBlock => {
                    painter.rect_stroke(
                        r,
                        CornerRadius::ZERO,
                        Stroke::new(1.0, cursor_color),
                        StrokeKind::Inside,
                    );
                }
                _ => {
                    painter.rect_filled(r, CornerRadius::ZERO, cursor_color);
                    let text_color = if bg == cursor_color { fg } else { bg };
                    if text.trim() != "" {
                        let st = RunStyle {
                            fg: text_color,
                            bold: false,
                            italic: false,
                            underline: 0,
                            underline_color: None,
                            strike: false,
                        };
                        paint_text(row, col, &text, &st, if wide { 2 } else { 1 }, text_color);
                    }
                }
            }
        }
        let _ = fg;
    }
    drop(term);

    // IME pre-edit text and candidate window position.
    if focused {
        let anchor = cursor_rect.unwrap_or_else(|| Rect::from_min_size(origin, cell));
        if !view.preedit.is_empty() {
            let font = FontId::new(style.font_size, family(&style.font_family, false, false));
            let preedit_fg = default_fg;
            let galley = painter.layout_no_wrap(view.preedit.clone(), font, preedit_fg);
            let r = Rect::from_min_size(anchor.min, vec2(galley.size().x.max(cell.x), cell.y));
            painter.rect_filled(r, CornerRadius::ZERO, default_bg);
            painter.galley(anchor.min, galley, preedit_fg);
            painter.hline(r.x_range(), r.bottom() - 1.0, Stroke::new(1.0, preedit_fg));
        }
        let to_global = ui
            .ctx()
            .layer_transform_to_global(ui.layer_id())
            .unwrap_or_default();
        ui.output_mut(|o| {
            o.ime = Some(egui::output::IMEOutput {
                purpose: egui::IMEPurpose::Terminal,
                rect: to_global * anchor,
                cursor_rect: to_global * anchor,
                should_interrupt_composition: false,
            })
        });
    }

    // Context menu.
    // In mouse-reporting mode the right button belongs to the remote program: Shift+right-click
    // opens the menu, which then stays open after Shift is released.
    if mouse_mode && !shift_held && !view.menu_open {
        return out;
    }
    // ----- scrollbar ---------------------------------------------------------------------
    draw_scrollbar(ui, rect, view, shared, &response);

    let menu = response.context_menu(|ui| {
        ui.set_min_width(180.0);
        let has_sel = shared
            .term
            .lock()
            .selection
            .as_ref()
            .is_some_and(|s| !s.is_empty());
        if ui.add_enabled(has_sel, egui::Button::new("Copy")).clicked() {
            copy_from(ui.ctx(), &shared.term.lock(), true, &mut out);
            ui.close();
        }
        if ui.add_enabled(alive, egui::Button::new("Paste")).clicked() {
            out.paste_request = Some(crate::clipboard::PasteSource::Clipboard);
            ui.close();
        }
        let primary_label = if cfg!(windows) {
            "Paste Selection"
        } else {
            "Paste Selection (Primary)"
        };
        if ui
            .add_enabled(alive, egui::Button::new(primary_label))
            .clicked()
        {
            out.paste_request = Some(crate::clipboard::PasteSource::Primary);
            ui.close();
        }
        if ui.button("Select All").clicked() {
            select_all(shared);
            ui.close();
        }
        ui.separator();
        if ui.button("Split Right").clicked() {
            out.split = Some(SplitDir::Horizontal);
            ui.close();
        }
        if ui.button("Split Down").clicked() {
            out.split = Some(SplitDir::Vertical);
            ui.close();
        }
        ui.separator();
        if ui.button("Bigger Text").clicked() {
            out.action = Some(Action::FontBigger);
            ui.close();
        }
        if ui.button("Smaller Text").clicked() {
            out.action = Some(Action::FontSmaller);
            ui.close();
        }
        ui.separator();
        if ui.button("Clear Scrollback").clicked() {
            clear_scrollback(shared);
            ui.close();
        }
    });
    view.menu_open = menu.is_some();
    out
}

fn on_terminal_layer(ui: &Ui, pos: Pos2) -> bool {
    ui.ctx()
        .layer_id_at(pos)
        .is_none_or(|layer| layer == ui.layer_id())
}

pub fn select_all(shared: &TermShared) {
    let mut term = shared.term.lock();
    let start = Point::new(term.topmost_line(), Column(0));
    let end = Point::new(term.bottommost_line(), term.last_column());
    let mut sel = Selection::new(SelectionType::Simple, start, Side::Left);
    sel.update(end, Side::Right);
    term.selection = Some(sel);
}

/// Clears the scrollback. While a full-screen program has the alternate screen, the history
/// belongs to the normal screen: it is cleared as soon as the program leaves.
pub fn clear_scrollback(shared: &TermShared) {
    let mut term = shared.term.lock();
    if term.mode().contains(TermMode::ALT_SCREEN) {
        shared.notes.lock().clear_history_pending = true;
    } else {
        term.grid_mut().clear_history();
    }
    term.selection = None;
}

/// Outcome of an explicit Copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyOutcome {
    Copied,
    Nothing,
    TooLarge,
}

/// Explicit Copy of a pane's selection to PRIMARY and CLIPBOARD.
pub fn copy_selection(ctx: &egui::Context, shared: &TermShared) -> CopyOutcome {
    let text = limited_selection(&shared.term.lock());
    match text {
        Ok(Some(text)) => {
            if crate::clipboard::copy_terminal_text(ctx, text, true) {
                CopyOutcome::Copied
            } else {
                CopyOutcome::TooLarge
            }
        }
        Ok(None) => CopyOutcome::Nothing,
        Err(_) => CopyOutcome::TooLarge,
    }
}

fn limited_selection(
    term: &alacritty_terminal::term::Term<tcore::Listener>,
) -> Result<Option<String>, vaultcrt_term::selection_text::SelectionTooLarge> {
    vaultcrt_term::selection_text::selection_text_limited(term, crate::clipboard::limit())
        .map(|t| t.filter(|s| !s.is_empty()))
}

/// The selected text (efficient extraction), or `None` when the selection is empty.
#[cfg(test)]
pub fn selection_text(term: &alacritty_terminal::term::Term<tcore::Listener>) -> Option<String> {
    vaultcrt_term::selection_text::selection_text(term).filter(|s| !s.is_empty())
}

/// Copies the selection to PRIMARY (and CLIPBOARD when asked). Returns whether it copied.
fn copy_from(
    ctx: &egui::Context,
    term: &alacritty_terminal::term::Term<tcore::Listener>,
    also_clipboard: bool,
    out: &mut TermResponse,
) -> bool {
    match limited_selection(term) {
        Ok(Some(text)) => crate::clipboard::copy_terminal_text(ctx, text, also_clipboard),
        Ok(None) => false,
        Err(_) => {
            out.copy_too_large = true;
            false
        }
    }
}

/// Encodes pasted text for a terminal: bracketed when the application asked for it, newlines
/// normalized to CR, and control characters removed only when `strip_controls` is set.
pub fn encode_paste_for(shared: &TermShared, text: &str, strip_controls: bool) -> Vec<u8> {
    let bracketed = shared
        .term
        .lock()
        .mode()
        .contains(TermMode::BRACKETED_PASTE);
    input::encode_paste_with(text, bracketed, strip_controls)
}

/// A selection that names a remote path: one line starting with `/` or `~`, without control
/// characters.
#[allow(dead_code)]
fn looks_like_path(text: &str) -> bool {
    !text.is_empty()
        && text.len() < 1024
        && (text.starts_with('/') || text == "~" || text.starts_with("~/"))
        && !text.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod path_tests {
    #[test]
    fn selections_that_are_paths() {
        assert!(super::looks_like_path("/var/log/nginx"));
        assert!(super::looks_like_path("~/app/config.yml"));
        assert!(!super::looks_like_path("ls -lh"));
        assert!(!super::looks_like_path("/a\nb"));
        assert!(!super::looks_like_path(""));
    }
}

/// Background for non-active Find matches.
const FIND_MATCH_BG: Color32 = Color32::from_rgb(196, 160, 48);
/// Background for the active Find match.
const FIND_ACTIVE_BG: Color32 = Color32::from_rgb(255, 140, 32);

#[derive(Clone, Copy)]
struct FindHighlightsRef<'a> {
    matches: &'a [vaultcrt_term::search::SearchMatch],
    active: Option<usize>,
    history: usize,
}

impl FindHighlightsRef<'_> {
    fn hit(&self, grid_line: usize, col: usize) -> Option<bool> {
        let start = self.matches.partition_point(|m| m.grid_line < grid_line);
        let mut found = None;
        for (i, m) in self.matches.iter().enumerate().skip(start) {
            if m.grid_line != grid_line {
                break;
            }
            if col >= m.start_col && col < m.end_col {
                if self.active == Some(i) {
                    return Some(true);
                }
                found = Some(false);
            }
        }
        found
    }
}

fn shared_history(shared: &TermShared) -> usize {
    vaultcrt_term::search::scroll_metrics(shared).0
}

/// Find matches to highlight in one terminal pane.
pub struct FindHighlights {
    /// Matches sorted by (grid_line, start_col).
    pub matches: Vec<vaultcrt_term::search::SearchMatch>,
    /// Index of the active match, if any.
    pub active: Option<usize>,
}

const SCROLLBAR_W: f32 = 10.0;

/// Draws and handles the vertical scrollback scrollbar on the right edge.
fn draw_scrollbar(
    ui: &mut Ui,
    rect: Rect,
    view: &mut TermView,
    shared: &TermShared,
    _response: &egui::Response,
) {
    use alacritty_terminal::grid::Scroll;
    let (history, rows, offset) = vaultcrt_term::search::scroll_metrics(shared);
    if history == 0 {
        view.scrollbar_drag = None;
        return;
    }
    let track = Rect::from_min_max(
        pos2(rect.right() - SCROLLBAR_W, rect.top() + 1.0),
        pos2(rect.right() - 1.0, rect.bottom() - 1.0),
    );
    let id = ui.scope_id().with(("term-scrollbar", view.id));
    let resp = ui.interact(track, id, egui::Sense::click_and_drag());
    let total = (history + rows) as f32;
    let track_h = track.height().max(1.0);
    let thumb_h = (track_h * rows as f32 / total).max(18.0).min(track_h);
    let travel = (track_h - thumb_h).max(0.0);
    // offset == history -> top; offset == 0 -> bottom.
    let frac_from_top = (history - offset) as f32 / history as f32;
    let thumb_top = track.top() + frac_from_top * travel;
    let thumb = Rect::from_min_max(
        pos2(track.left() + 2.0, thumb_top),
        pos2(track.right() - 1.0, thumb_top + thumb_h),
    );

    let offset_for_thumb_top = |top: f32| -> usize {
        if travel <= 0.0 {
            return offset;
        }
        let f = ((top - track.top()) / travel).clamp(0.0, 1.0);
        history - (f * history as f32).round() as usize
    };

    if resp.drag_started()
        && let Some(p) = resp.interact_pointer_pos()
    {
        if thumb.contains(p) {
            view.scrollbar_drag = Some(p.y - thumb.top());
        } else {
            // Jump so the thumb centers on the click, then drag from its middle.
            view.scrollbar_drag = Some(thumb_h / 2.0);
            vaultcrt_term::search::set_display_offset(
                shared,
                offset_for_thumb_top(p.y - thumb_h / 2.0),
            );
        }
    }
    if resp.dragged()
        && let (Some(grab), Some(p)) = (view.scrollbar_drag, resp.interact_pointer_pos())
    {
        vaultcrt_term::search::set_display_offset(shared, offset_for_thumb_top(p.y - grab));
    }
    if resp.drag_stopped() {
        view.scrollbar_drag = None;
    }
    if resp.clicked()
        && let Some(p) = resp.interact_pointer_pos()
        && !thumb.contains(p)
    {
        // Click on the track pages up or down.
        let mut term = shared.term.lock();
        if p.y < thumb.top() {
            term.scroll_display(Scroll::PageUp);
        } else {
            term.scroll_display(Scroll::PageDown);
        }
    }

    let painter = ui.painter_at(track);
    let hovered = resp.hovered() || view.scrollbar_drag.is_some();
    painter.rect_filled(
        track,
        CornerRadius::same(3),
        Color32::from_black_alpha(if hovered { 60 } else { 25 }),
    );
    painter.rect_filled(
        thumb,
        CornerRadius::same(3),
        Color32::from_white_alpha(if hovered { 170 } else { 90 }),
    );
}

#[cfg(test)]
mod font_metric_tests {
    use super::*;

    #[test]
    fn cell_size_scales_with_font_size() {
        let ctx = egui::Context::default();
        let small = cell_size_for_family(&ctx, 10.0, &FontFamily::Monospace);
        let large = cell_size_for_family(&ctx, 22.0, &FontFamily::Monospace);
        assert!(
            large.x > small.x,
            "expected cell width to grow: {small:?} -> {large:?}"
        );
        assert!(
            large.y > small.y,
            "expected cell height to grow: {small:?} -> {large:?}"
        );
    }
}

#[cfg(test)]
mod color_override_tests {
    use super::*;
    use vaultcrt_term::scheme::SCHEMES;

    fn c32([r, g, b]: [u8; 3]) -> Color32 {
        Color32::from_rgb(r, g, b)
    }

    fn custom() -> DefaultColors {
        DefaultColors {
            fg: Some(c32(
                vaultcrt_core::color::parse_html_color("#d8dee9").unwrap()
            )),
            bg: Some(c32(vaultcrt_core::color::parse_html_color("navy").unwrap())),
        }
    }

    const FG: Color = Color::Named(NamedColor::Foreground);
    const BG: Color = Color::Named(NamedColor::Background);

    #[test]
    fn default_cells_use_configured_html_colors() {
        let scheme = &SCHEMES[0];
        let colors = Colors::default();
        let d = custom();
        assert_eq!(
            palette(257, &colors, scheme, d),
            Color32::from_rgb(0, 0, 128)
        );
        let (fg, bg) = resolve_cell_colors(FG, BG, Flags::empty(), &colors, scheme, d);
        assert_eq!(fg, Color32::from_rgb(0xd8, 0xde, 0xe9));
        assert_eq!(bg, None, "default background is the canvas fill");

        // Dim default foreground is scaled from the configured color.
        let dim = resolve_fg(FG, Flags::DIM, &colors, scheme, d);
        assert_eq!(dim, mul(Color32::from_rgb(0xd8, 0xde, 0xe9), DIM_FACTOR));
        // Bright foreground follows the configured default too.
        let bright = resolve_fg(
            Color::Named(NamedColor::BrightForeground),
            Flags::empty(),
            &colors,
            scheme,
            d,
        );
        assert_eq!(bright, Color32::from_rgb(0xd8, 0xde, 0xe9));
    }

    #[test]
    fn unset_defaults_keep_scheme_colors() {
        let scheme = &SCHEMES[0];
        let colors = Colors::default();
        let d = DefaultColors::default();
        assert_eq!(palette(257, &colors, scheme, d), scheme.background);
        let (fg, _) = resolve_cell_colors(FG, BG, Flags::empty(), &colors, scheme, d);
        assert_eq!(fg, scheme.foreground);
    }

    #[test]
    fn explicit_ansi_256_and_truecolor_override_custom_defaults() {
        let scheme = &SCHEMES[0];
        let colors = Colors::default();
        let d = custom();
        let none = Flags::empty();

        // `ls --color` style: green executables, blue directories, bold bright blue.
        let (fg, _) = resolve_cell_colors(
            Color::Named(NamedColor::Green),
            BG,
            none,
            &colors,
            scheme,
            d,
        );
        assert_eq!(fg, scheme.ansi[2]);
        let (fg, _) =
            resolve_cell_colors(Color::Named(NamedColor::Blue), BG, none, &colors, scheme, d);
        assert_eq!(fg, scheme.ansi[4]);
        let (fg, _) = resolve_cell_colors(
            Color::Named(NamedColor::BrightBlue),
            BG,
            Flags::BOLD,
            &colors,
            scheme,
            d,
        );
        assert_eq!(fg, scheme.ansi[12]);

        // Explicit ANSI background (e.g. SGR 41 red background) overrides custom bg.
        let (_, bg) =
            resolve_cell_colors(FG, Color::Named(NamedColor::Red), none, &colors, scheme, d);
        assert_eq!(bg, Some(scheme.ansi[1]));
        let (_, bg) = resolve_cell_colors(
            FG,
            Color::Named(NamedColor::Background),
            none,
            &colors,
            scheme,
            d,
        );
        assert_eq!(bg, None);

        // 256-color.
        let (fg, _) = resolve_cell_colors(Color::Indexed(196), BG, none, &colors, scheme, d);
        assert_eq!(fg, Color32::from_rgb(255, 0, 0));
        let (fg, _) = resolve_cell_colors(Color::Indexed(2), BG, none, &colors, scheme, d);
        assert_eq!(fg, scheme.ansi[2]);
        let (_, bg) = resolve_cell_colors(FG, Color::Indexed(21), none, &colors, scheme, d);
        assert_eq!(bg, Some(xterm_256(21)));

        // 24-bit truecolor.
        let spec = alacritty_terminal::vte::ansi::Rgb { r: 1, g: 2, b: 3 };
        let (fg, _) = resolve_cell_colors(Color::Spec(spec), BG, none, &colors, scheme, d);
        assert_eq!(fg, Color32::from_rgb(1, 2, 3));
        let (_, bg) = resolve_cell_colors(FG, Color::Spec(spec), none, &colors, scheme, d);
        assert_eq!(bg, Some(Color32::from_rgb(1, 2, 3)));
    }

    #[test]
    fn inverse_swaps_custom_default_colors() {
        let scheme = &SCHEMES[0];
        let colors = Colors::default();
        let d = custom();
        let (fg, bg) = resolve_cell_colors(FG, BG, Flags::INVERSE, &colors, scheme, d);
        assert_eq!(fg, Color32::from_rgb(0, 0, 128), "inverse fg = custom bg");
        assert_eq!(
            bg,
            Some(Color32::from_rgb(0xd8, 0xde, 0xe9)),
            "inverse bg = custom fg"
        );

        // Inverse with an explicit ANSI foreground swaps that color into the background.
        let (fg, bg) = resolve_cell_colors(
            Color::Named(NamedColor::Green),
            BG,
            Flags::INVERSE,
            &colors,
            scheme,
            d,
        );
        assert_eq!(fg, Color32::from_rgb(0, 0, 128));
        assert_eq!(bg, Some(scheme.ansi[2]));
    }
}

#[cfg(test)]
mod paste_confirm_tests {
    use super::*;

    #[test]
    fn multiline_detection_ignores_single_trailing_newline() {
        assert!(!is_multiline_paste("ls -la"));
        assert!(!is_multiline_paste("ls -la\n"));
        assert!(!is_multiline_paste("ls -la\r\n"));
        assert!(is_multiline_paste("a\nb"));
        assert!(is_multiline_paste("a\r\nb\r\n"));
        assert!(is_multiline_paste("a\rb"));
        assert_eq!(paste_line_count("a\nb\n"), 2);
        assert_eq!(paste_line_count("a\nb\nc"), 3);
        assert_eq!(paste_line_count("single"), 1);
    }

    #[test]
    fn preview_escapes_controls_and_truncates() {
        assert_eq!(paste_preview("a\x03b\nc", 12, 2000), "a^Cb\nc");
        assert_eq!(
            paste_preview("\x00\x1b[A\x7f\u{9b}", 12, 2000),
            "^@^[[A^?<9B>"
        );
        assert_eq!(
            paste_control_summary("x\x1by\x03z\x1b\n\t"),
            (3, "^C ^[".to_string())
        );
        assert_eq!(paste_control_summary("plain\r\n"), (0, String::new()));
        let p = paste_preview("1\n2\n3\n4", 2, 2000);
        assert!(p.starts_with("1\n2"));
        assert!(p.contains("2 more lines"));
        assert!(paste_preview(&"x".repeat(50), 12, 10).ends_with('…'));
        assert_eq!(paste_preview("a\r\nb\rc", 12, 2000), "a\nb\nc");
        assert_eq!(paste_line_count("a\r\nb\r\n"), 2);
        assert!(!is_multiline_paste("a\n\n"));
        let big = "0123456789\n".repeat(1_000_000);
        assert!(is_multiline_paste(&big));
        assert_eq!(paste_line_count(&big), 1_000_000);
        assert!(paste_preview(&big, 12, 2000).ends_with("(999989 more lines)"));
    }
}

#[cfg(test)]
mod mouse_clipboard_tests {
    use super::*;
    use alacritty_terminal::index::Line;
    use vaultcrt_net::mock::MockTransport;
    use vaultcrt_term::core::{GridSize, new_terminal};
    use vaultcrt_term::scheme::SCHEMES;

    /// These tests share the process-wide PRIMARY buffer and paste inbox.
    use crate::clipboard::TEST_LOCK as SERIAL;

    struct Harness {
        ctx: egui::Context,
        shared: vaultcrt_term::core::SharedTerm,
        _rx: std::sync::mpsc::Receiver<alacritty_terminal::event::Event>,
        view: TermView,
        mock: std::sync::Arc<MockTransport>,
        queue: crate::output_queue::OutputQueue,
        time: f64,
        copy_on_select: bool,
        middle: vaultcrt_core::config::MiddleClickPaste,
        rect: Rect,
    }

    impl Harness {
        fn new(text: &[u8]) -> Self {
            let (shared, rx) = new_terminal(
                alacritty_terminal::term::Config::default(),
                GridSize { cols: 80, rows: 24 },
                (&SCHEMES[0]).into(),
            );
            let mock = MockTransport::new(std::sync::Arc::new(|_| {}), false);
            let queue = crate::output_queue::OutputQueue::new(mock.clone());
            let mut h = Self {
                ctx: egui::Context::default(),
                shared,
                _rx: rx,
                view: TermView::new(Id::NULL.with("test-terminal")),
                mock,
                queue,
                time: 0.0,
                copy_on_select: vaultcrt_core::config::AppPreferences::default()
                    .copy_selection_to_clipboard,
                middle: vaultcrt_core::config::MiddleClickPaste::Primary,
                rect: Rect::NOTHING,
            };
            let mut parser: alacritty_terminal::vte::ansi::Processor = Default::default();
            parser.advance(&mut *h.shared.term.lock(), text);
            for _ in 0..3 {
                h.frame(vec![], egui::Modifiers::NONE);
            }
            h
        }

        fn frame(&mut self, events: Vec<egui::Event>, _modifiers: egui::Modifiers) -> TermResponse {
            self.time += 0.05;
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 600.0))),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let mut result = TermResponse::default();
            let style = TermStyle {
                font_size: 14.0,
                font_family: FontFamily::Monospace,
                cell: vec2(8.0, 16.0),
                scheme: &SCHEMES[0],
                real_bold: false,
                real_italic: false,
                option_as_meta: false,
                default_fg: None,
                default_bg: None,
                copy_on_select: self.copy_on_select,
                middle_click_paste: self.middle,
                cursor_blink: false,
            };
            let Self {
                shared,
                view,
                queue,
                rect,
                ..
            } = self;
            let style = &style;
            let mut out = self.ctx.run_ui(input, |ui| {
                *rect = ui.max_rect();
                let r = show(ui, *rect, view, shared, style, true, true, true, None, None);
                if !r.input.is_empty() {
                    queue.send(&r.input);
                }
                result = r;
            });
            out.textures_delta.clear();
            // Paste requests are handed to the app; emulate the app's delivery synchronously
            // through the inbox.
            if let Some(source) = result.paste_request {
                crate::clipboard::PasteInbox::request(&self.ctx, uuid::Uuid::nil(), source);
            }
            for _ in 0..200 {
                let ready = crate::clipboard::PasteInbox::take_ready();
                if !ready.is_empty() {
                    for (_, _, text) in ready {
                        if let crate::clipboard::ReadResult::Text(t) = text {
                            let bytes = encode_paste_for(&self.shared, &t, false);
                            self.queue.send(&bytes);
                        }
                    }
                    break;
                }
                if result.paste_request.is_none() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result
        }

        fn cell_pos(&self, col: usize, row: usize) -> Pos2 {
            let origin = self.rect.min + vec2(PAD, PAD);
            origin + vec2((col as f32 + 0.5) * 8.0, (row as f32 + 0.5) * 16.0)
        }

        fn button(&mut self, pos: Pos2, button: PointerButton, pressed: bool, m: egui::Modifiers) {
            self.frame(
                vec![
                    egui::Event::ModifiersChanged(m),
                    egui::Event::PointerButton {
                        pos,
                        button,
                        pressed,
                        modifiers: m,
                    },
                ],
                m,
            );
        }

        fn drag(&mut self, from: Pos2, to: Pos2) {
            self.frame(
                vec![
                    egui::Event::ModifiersChanged(egui::Modifiers::NONE),
                    egui::Event::PointerMoved(from),
                ],
                egui::Modifiers::NONE,
            );
            self.button(from, PointerButton::Primary, true, egui::Modifiers::NONE);
            self.frame(vec![egui::Event::PointerMoved(to)], egui::Modifiers::NONE);
            self.button(to, PointerButton::Primary, false, egui::Modifiers::NONE);
            self.frame(vec![], egui::Modifiers::NONE);
        }

        fn click(&mut self, pos: Pos2, button: PointerButton, m: egui::Modifiers) {
            self.frame(
                vec![
                    egui::Event::ModifiersChanged(m),
                    egui::Event::PointerMoved(pos),
                ],
                m,
            );
            self.button(pos, button, true, m);
            self.button(pos, button, false, m);
            self.frame(vec![], m);
        }

        fn sent(&self) -> Vec<u8> {
            for _ in 0..200 {
                if self.queue.pending_bytes() == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            self.mock.sent_input()
        }

        fn selection(&self) -> Option<String> {
            selection_text(&self.shared.term.lock())
        }

        fn line(&self, row: i32) -> String {
            let term = self.shared.term.lock();
            let row = &term.grid()[Line(row)];
            (0..term.grid().columns())
                .map(|c| row[alacritty_terminal::index::Column(c)].c)
                .collect::<String>()
                .trim_end()
                .to_string()
        }
    }

    #[test]
    fn drag_selection_fills_primary_and_middle_click_pastes_it() {
        let _serial = SERIAL.lock();
        crate::clipboard::set_primary(None, "");
        let mut h = Harness::new(b"hello brave world\r\n$ ");
        let from = h.cell_pos(0, 0) - vec2(3.0, 0.0);
        let to = h.cell_pos(4, 0) + vec2(3.0, 0.0);
        h.drag(from, to);
        assert_eq!(h.selection().as_deref(), Some("hello"));

        // Middle click pastes the PRIMARY / cut buffer.
        let p = h.cell_pos(10, 5);
        h.click(p, PointerButton::Middle, egui::Modifiers::NONE);
        assert_eq!(h.sent(), b"hello");
    }

    #[test]
    fn double_click_selects_word_and_triple_click_selects_line() {
        let _serial = SERIAL.lock();
        let mut h = Harness::new(b"alpha beta gamma\r\n");
        let p = h.cell_pos(7, 0);
        h.click(p, PointerButton::Primary, egui::Modifiers::NONE);
        h.click(p, PointerButton::Primary, egui::Modifiers::NONE);
        assert_eq!(h.selection().as_deref(), Some("beta"));
        h.click(p, PointerButton::Primary, egui::Modifiers::NONE);
        assert_eq!(h.selection().as_deref(), Some("alpha beta gamma\n"));
    }

    #[test]
    fn shift_click_extends_selection() {
        let _serial = SERIAL.lock();
        let mut h = Harness::new(b"alpha beta gamma\r\n");
        let from = h.cell_pos(0, 0) - vec2(3.0, 0.0);
        let to = h.cell_pos(4, 0) + vec2(3.0, 0.0);
        h.drag(from, to);
        assert_eq!(h.selection().as_deref(), Some("alpha"));
        let p = h.cell_pos(9, 0) + vec2(3.0, 0.0);
        h.click(p, PointerButton::Primary, egui::Modifiers::SHIFT);
        assert_eq!(h.selection().as_deref(), Some("alpha beta"));
    }

    #[test]
    fn middle_click_disabled_pastes_nothing() {
        let _serial = SERIAL.lock();
        crate::clipboard::set_primary(None, "xyz");
        let mut h = Harness::new(b"$ ");
        h.middle = vaultcrt_core::config::MiddleClickPaste::Disabled;
        let p = h.cell_pos(10, 5);
        h.click(p, PointerButton::Middle, egui::Modifiers::NONE);
        assert!(h.sent().is_empty());
    }

    #[test]
    fn mouse_reporting_gets_middle_click_unless_shift_bypasses() {
        let _serial = SERIAL.lock();
        crate::clipboard::set_primary(None, "primary-text");
        // Enable normal mouse tracking + SGR.
        let mut h = Harness::new(b"\x1b[?1000h\x1b[?1006h$ ");
        let p = h.cell_pos(3, 2);
        h.click(p, PointerButton::Middle, egui::Modifiers::NONE);
        let sent = h.sent();
        assert!(
            sent.starts_with(b"\x1b[<1;"),
            "reported to remote: {sent:?}"
        );
        assert!(!sent.windows(12).any(|w| w == b"primary-text"));

        let mut h = Harness::new(b"\x1b[?1000h\x1b[?1006h$ ");
        let p = h.cell_pos(3, 2);
        h.click(p, PointerButton::Middle, egui::Modifiers::SHIFT);
        let sent = h.sent();
        assert!(!sent.starts_with(b"\x1b[<"), "not reported: {sent:?}");
        assert_eq!(sent, b"primary-text");
    }

    #[test]
    fn selection_fills_clipboard_only_when_enabled() {
        use crate::clipboard::{PasteSource, test_set, test_text};
        let _serial = SERIAL.lock();
        test_set(PasteSource::Clipboard, "untouched");
        let mut h = Harness::new(b"hello world\r\n");
        h.copy_on_select = false;
        let from = h.cell_pos(0, 0) - vec2(3.0, 0.0);
        let to = h.cell_pos(4, 0) + vec2(3.0, 0.0);
        h.drag(from, to);
        assert_eq!(test_text(PasteSource::Primary), "hello");
        assert_eq!(test_text(PasteSource::Clipboard), "untouched");
        assert_eq!(copy_selection(&h.ctx, &h.shared), CopyOutcome::Copied);
        assert_eq!(test_text(PasteSource::Clipboard), "hello");

        test_set(PasteSource::Clipboard, "untouched");
        h.copy_on_select = true;
        h.drag(from, to);
        assert_eq!(test_text(PasteSource::Clipboard), "hello");
        assert_eq!(h.line(0), "hello world");
    }

    #[test]
    fn paste_events_are_handed_to_the_app() {
        let _serial = SERIAL.lock();
        let mut h = Harness::new(b"$ ");
        let r = h.frame(
            vec![
                egui::Event::ModifiersChanged(egui::Modifiers::SHIFT),
                egui::Event::Paste("one\ntwo".into()),
            ],
            egui::Modifiers::SHIFT,
        );
        assert_eq!(r.paste_text.as_deref(), Some("one\ntwo"));
        assert!(r.input.is_empty());
    }

    #[test]
    fn middle_click_clipboard_preference_reads_clipboard() {
        use crate::clipboard::{PasteSource, test_set};
        let _serial = SERIAL.lock();
        test_set(PasteSource::Primary, "primary");
        test_set(PasteSource::Clipboard, "clip");
        let mut h = Harness::new(b"$ ");
        h.middle = vaultcrt_core::config::MiddleClickPaste::Clipboard;
        let p = h.cell_pos(10, 5);
        h.click(p, PointerButton::Middle, egui::Modifiers::NONE);
        assert_eq!(h.sent(), b"clip");
    }
}
