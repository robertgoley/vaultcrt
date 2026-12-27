//! Efficient extraction of the selected terminal text.
//!
//! `alacritty_terminal`'s `Term::selection_to_string` builds one temporary `String` per grid
//! line and appends it with `+=`, which is fine for a few lines but wasteful for a full
//! scrollback selection of hundreds of thousands of lines. [`selection_text`] produces the
//! same text (same rules for wide characters, tabs, wrapped lines and trailing blanks) while
//! writing straight into one pre-sized buffer.
//!
//! One difference: tab characters are recognised by assuming the default tab stops every 8
//! columns (alacritty does not expose tab stops changed by HTS/TBC). A program that moves tab
//! stops can make a copied tab come out as the spaces it occupies, exactly as if it had been
//! printed with spaces.

use std::cmp;
use std::ops::Range;

use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::selection::SelectionType;
use alacritty_terminal::term::Term;
use alacritty_terminal::term::cell::{Cell, Flags, LineLength};

const TAB_STOP: usize = 8;

/// The selected text, or `None` when nothing (or an empty range) is selected.
pub fn selection_text<T>(term: &Term<T>) -> Option<String> {
    selection_text_limited(term, usize::MAX).ok().flatten()
}

/// The selection is larger than the allowed copy size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionTooLarge;

/// Like [`selection_text`], but stops and returns [`SelectionTooLarge`] once the text would
/// exceed `limit` bytes.
pub fn selection_text_limited<T>(
    term: &Term<T>,
    limit: usize,
) -> Result<Option<String>, SelectionTooLarge> {
    let Some(selection) = term.selection.as_ref() else {
        return Ok(None);
    };
    let Some(range) = selection.to_range(term) else {
        return Ok(None);
    };
    let grid = term.grid();
    let start = range.start;
    let end = range.end;
    let lines = (end.line.0 - start.line.0 + 1).max(0) as usize;
    // Pre-size: every cell is at least one byte, plus a newline per line.
    let mut out = String::with_capacity(lines.saturating_mul(grid.columns() + 1).min(limit));

    if range.is_block {
        for line in (start.line.0..end.line.0).map(Line::from) {
            let len = out.len();
            line_to_string(
                grid,
                line,
                start.column..end.column,
                start.column.0 != 0,
                &mut out,
            );
            trim_end_from(&mut out, len);
            out.push('\n');
            if out.len() > limit {
                return Err(SelectionTooLarge);
            }
        }
        let len = out.len();
        line_to_string(grid, end.line, start.column..end.column, true, &mut out);
        trim_end_from(&mut out, len);
        if out.len() > limit {
            return Err(SelectionTooLarge);
        }
        return Ok(Some(out));
    }

    for line in (start.line.0..=end.line.0).map(Line::from) {
        let start_col = if line == start.line {
            start.column
        } else {
            Column(0)
        };
        let end_col = if line == end.line {
            end.column
        } else {
            grid.last_column()
        };
        line_to_string(grid, line, start_col..end_col, line == end.line, &mut out);
        // One trailing newline may still be removed below.
        if out.len() > limit.saturating_add(1) {
            return Err(SelectionTooLarge);
        }
    }
    if out.ends_with('\n') {
        out.pop();
    }
    if matches!(selection.ty, SelectionType::Lines) {
        out.push('\n');
    }
    if out.len() > limit {
        return Err(SelectionTooLarge);
    }
    Ok(Some(out))
}

fn trim_end_from(out: &mut String, from: usize) {
    let trimmed = out[from..].trim_end().len();
    out.truncate(from + trimmed);
}

/// Appends one grid line's selected columns, mirroring `Term::line_to_string`.
fn line_to_string(
    grid: &Grid<Cell>,
    line: Line,
    mut cols: Range<Column>,
    include_wrapped_wide: bool,
    out: &mut String,
) {
    let grid_line = &grid[line];
    let line_length = cmp::min(grid_line.line_length(), cols.end + 1);

    // Include the wide char when only its trailing spacer is selected.
    if cols.start.0 > 0
        && grid_line[cols.start]
            .flags
            .contains(Flags::WIDE_CHAR_SPACER)
    {
        cols.start -= 1;
    }

    let mut tab_mode = false;
    for column in (cols.start.0..line_length.0).map(Column::from) {
        let cell = &grid_line[column];

        // Skip the spaces a tab expanded into, up to the next tab stop.
        if tab_mode {
            if column.0 % TAB_STOP == 0 || cell.c != ' ' {
                tab_mode = false;
            } else {
                continue;
            }
        }

        if cell.c == '\t' {
            tab_mode = true;
        }

        if !cell
            .flags
            .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
        {
            out.push(cell.c);
            if let Some(zero_width) = cell.zerowidth() {
                out.extend(zero_width.iter());
            }
        }
    }

    if cols.end >= grid.last_column()
        && (line_length.0 == 0 || !grid[line][line_length - 1].flags.contains(Flags::WRAPLINE))
    {
        out.push('\n');
    }

    // Wide char wrapped to the next line while its leading spacer is the last selected cell.
    if line_length == grid.columns()
        && line_length.0 >= 2
        && grid_line[line_length - 1]
            .flags
            .contains(Flags::LEADING_WIDE_CHAR_SPACER)
        && include_wrapped_wide
        && line > grid.topmost_line()
    {
        out.push(grid[line - 1i32][Column(0)].c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alacritty_terminal::event::{Event, EventListener};
    use alacritty_terminal::index::{Point, Side};
    use alacritty_terminal::selection::Selection;
    use alacritty_terminal::term::Config;
    use alacritty_terminal::vte::ansi::Processor;
    use std::time::Instant;

    #[derive(Clone)]
    struct Void;
    impl EventListener for Void {
        fn send_event(&self, _: Event) {}
    }

    struct Size {
        cols: usize,
        rows: usize,
    }
    impl Dimensions for Size {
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

    fn term_with(cols: usize, rows: usize, scrollback: usize, bytes: &[u8]) -> Term<Void> {
        let config = Config {
            scrolling_history: scrollback,
            ..Config::default()
        };
        let mut term = Term::new(config, &Size { cols, rows }, Void);
        let mut parser: Processor = Processor::new();
        parser.advance(&mut term, bytes);
        term
    }

    fn select(term: &mut Term<Void>, ty: SelectionType, a: (i32, usize), b: (i32, usize)) {
        let mut sel = Selection::new(ty, Point::new(Line(a.0), Column(a.1)), Side::Left);
        sel.update(Point::new(Line(b.0), Column(b.1)), Side::Right);
        term.selection = Some(sel);
    }

    fn check_same(term: &Term<Void>) -> Option<String> {
        let ours = selection_text(term);
        assert_eq!(ours, term.selection_to_string());
        ours
    }

    #[test]
    fn limited_selection_refuses_oversized_text() {
        let mut term = term_with(20, 4, 10, b"hello\r\nworld");
        select(&mut term, SelectionType::Simple, (0, 0), (1, 4));
        assert_eq!(
            selection_text_limited(&term, 11),
            Ok(Some("hello\nworld".to_string()))
        );
        assert_eq!(selection_text_limited(&term, 10), Err(SelectionTooLarge));
        select(&mut term, SelectionType::Block, (0, 0), (1, 4));
        assert_eq!(selection_text_limited(&term, 3), Err(SelectionTooLarge));
    }

    #[test]
    fn nothing_selected_is_none() {
        let term = term_with(20, 4, 10, b"hello");
        assert_eq!(selection_text(&term), None);
    }

    #[test]
    fn simple_selection_matches_alacritty() {
        let mut term = term_with(20, 4, 10, b"hello world\r\nsecond line\r\nthird");
        select(&mut term, SelectionType::Simple, (0, 6), (1, 5));
        assert_eq!(check_same(&term).as_deref(), Some("world\nsecond"));
    }

    #[test]
    fn trailing_whitespace_is_trimmed_per_line() {
        let mut term = term_with(30, 4, 10, b"abc   \r\ndef\r\n   \r\nxyz");
        select(&mut term, SelectionType::Simple, (0, 0), (3, 2));
        let text = check_same(&term).unwrap();
        assert_eq!(text, "abc\ndef\n\nxyz");
    }

    #[test]
    fn wrapped_lines_are_joined() {
        // 10 columns: "abcdefghijklmno" wraps after 10 chars.
        let mut term = term_with(10, 4, 10, b"abcdefghijklmno\r\nnext");
        select(&mut term, SelectionType::Simple, (0, 0), (2, 3));
        let text = check_same(&term).unwrap();
        assert_eq!(text, "abcdefghijklmno\nnext");
    }

    #[test]
    fn wide_chars_and_combining_marks() {
        let mut term = term_with(20, 4, 10, "漢字ab e\u{301}!\r\n0123456789".as_bytes());
        // Start on the spacer of 漢 (column 1).
        select(&mut term, SelectionType::Simple, (0, 1), (0, 3));
        let text = check_same(&term).unwrap();
        assert!(text.contains('漢'), "{text:?}");
        select(&mut term, SelectionType::Simple, (0, 0), (0, 9));
        let text = check_same(&term).unwrap();
        assert_eq!(text, "漢字ab e\u{301}!");
    }

    #[test]
    fn wide_char_wrapping_at_line_end() {
        // 5 columns: "abcd" + wide char that does not fit, wraps to next line.
        let mut term = term_with(5, 4, 10, "abcd漢字".as_bytes());
        for end in 0..5 {
            select(&mut term, SelectionType::Simple, (0, 0), (1, end));
            check_same(&term);
        }
        select(&mut term, SelectionType::Simple, (1, 0), (1, 3));
        check_same(&term);
    }

    #[test]
    fn tabs_match_alacritty() {
        let mut term = term_with(40, 4, 10, b"a\tb\tc\r\n\tx\ty");
        select(&mut term, SelectionType::Simple, (0, 0), (1, 30));
        let text = check_same(&term).unwrap();
        assert_eq!(text, "a\tb\tc\n\tx\ty");
    }

    #[test]
    fn line_and_block_selections_match_alacritty() {
        let mut term = term_with(
            20,
            6,
            10,
            b"alpha beta\r\n  gamma\r\ndelta epsilon\r\nzeta\r\nline wraps here and continues",
        );
        select(&mut term, SelectionType::Lines, (0, 3), (2, 2));
        let text = check_same(&term).unwrap();
        assert!(text.ends_with('\n'));
        select(&mut term, SelectionType::Block, (0, 2), (3, 6));
        check_same(&term);
        select(&mut term, SelectionType::Block, (1, 0), (3, 6));
        check_same(&term);
        select(&mut term, SelectionType::Semantic, (0, 7), (0, 7));
        check_same(&term);
    }

    #[test]
    fn selection_in_scrollback_matches_alacritty() {
        let mut data = Vec::new();
        for i in 0..200 {
            data.extend_from_slice(format!("line {i:04} content\r\n").as_bytes());
        }
        let mut term = term_with(40, 10, 1000, &data);
        select(&mut term, SelectionType::Simple, (-150, 5), (-100, 8));
        let text = check_same(&term).unwrap();
        assert!(text.starts_with("0041 content"), "{text:?}");
        select(&mut term, SelectionType::Lines, (-150, 5), (-100, 8));
        check_same(&term);
        select(&mut term, SelectionType::Block, (-150, 5), (-100, 8));
        check_same(&term);
    }

    #[test]
    fn large_scrollback_selection_200k_lines_over_10mb() {
        let lines = 200_000usize;
        let mut data = Vec::with_capacity(lines * 64);
        for i in 0..lines {
            data.extend_from_slice(
                format!("{i:07} the quick brown fox jumps over the lazy dog 0123456789\r\n")
                    .as_bytes(),
            );
        }
        let mut term = term_with(80, 24, lines + 10, &data);
        let start = Point::new(term.topmost_line(), Column(0));
        let end = Point::new(term.bottommost_line(), term.last_column());
        let mut sel = Selection::new(SelectionType::Simple, start, Side::Left);
        sel.update(end, Side::Right);
        term.selection = Some(sel);
        let t0 = Instant::now();
        let text = selection_text(&term).unwrap();
        let ours = t0.elapsed();
        assert!(text.len() > 10 * 1024 * 1024, "len {}", text.len());
        assert!(
            text.lines().count() >= lines,
            "lines {}",
            text.lines().count()
        );
        assert!(text.starts_with("0000000 the quick"));
        let t1 = Instant::now();
        let reference = term.selection_to_string().unwrap();
        let theirs = t1.elapsed();
        assert_eq!(text, reference);
        println!(
            "extract {} bytes: ours {ours:?}, alacritty {theirs:?}",
            text.len()
        );
    }
}
