//! Scrollback + grid search for the Find bar.

use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use regex::RegexBuilder;

use crate::core::TermShared;

/// Search options for the Find bar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub case_sensitive: bool,
    pub regex: bool,
}

/// One match: a grid line counted from the top of the scrollback (0 = oldest line),
/// and the half-open column span [start_col, end_col).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SearchMatch {
    pub grid_line: usize,
    pub start_col: usize,
    pub end_col: usize,
}

/// Searches the whole grid including scrollback. Returns matches in top-to-bottom order,
/// or a human-readable error (e.g. an invalid regular expression).
pub fn search(
    shared: &TermShared,
    query: &str,
    opts: SearchOptions,
) -> Result<Vec<SearchMatch>, String> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = if opts.regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    let re = RegexBuilder::new(&pattern)
        .case_insensitive(!opts.case_sensitive)
        .size_limit(4 << 20)
        .build()
        .map_err(|e| {
            let msg = e.to_string();
            let last = msg.lines().last().unwrap_or("invalid regular expression");
            format!("Invalid regex: {}", last.trim())
        })?;

    let term = shared.term.lock();
    let grid = term.grid();
    let history = grid.history_size();
    let cols = grid.columns();
    let total = grid.total_lines();
    let mut out = Vec::new();
    for gl in 0..total {
        let line = Line(gl as i32 - history as i32);
        let mut text = String::with_capacity(cols);
        // Byte offset in the line text -> starting column, plus a sentinel for text.len().
        let mut byte_to_col: Vec<usize> = Vec::with_capacity(cols + 1);
        for col in 0..cols {
            let cell = &grid[Point::new(line, Column(col))];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            let start = text.len();
            text.push(cell.c);
            for _ in start..text.len() {
                byte_to_col.push(col);
            }
        }
        let trimmed = text.trim_end().len();
        text.truncate(trimmed);
        byte_to_col.truncate(text.len());
        // Sentinel: column just past the last character of the trimmed line.
        let end_sentinel = byte_to_col.last().map_or(0, |c| c + 1);
        byte_to_col.push(end_sentinel);
        if text.is_empty() {
            continue;
        }
        for m in re.find_iter(&text) {
            if m.start() == m.end() {
                continue;
            }
            let start_col = byte_to_col.get(m.start()).copied().unwrap_or(cols);
            let mut end_col = byte_to_col.get(m.end()).copied().unwrap_or(cols);
            let last_col = byte_to_col
                .get(m.end().saturating_sub(1))
                .copied()
                .unwrap_or(start_col);
            if end_col <= start_col {
                end_col = start_col + 1;
            }
            let last_cell = &grid[Point::new(line, Column(last_col.min(cols - 1)))];
            if last_cell.flags.contains(Flags::WIDE_CHAR) {
                end_col = end_col.max(last_col + 2);
            }
            out.push(SearchMatch {
                grid_line: gl,
                start_col,
                end_col: end_col.min(cols),
            });
        }
    }
    Ok(out)
}

/// Returns (history_size, screen_lines, display_offset).
pub fn scroll_metrics(shared: &TermShared) -> (usize, usize, usize) {
    let term = shared.term.lock();
    let grid = term.grid();
    (
        grid.history_size(),
        grid.screen_lines(),
        grid.display_offset(),
    )
}

/// Scrolls the viewport so that the given grid line (0 = oldest) is visible, centered
/// when possible.
pub fn scroll_to_grid_line(shared: &TermShared, grid_line: usize) {
    let mut term = shared.term.lock();
    let grid = term.grid();
    let history = grid.history_size();
    let rows = grid.screen_lines();
    let offset = grid.display_offset();
    let top_visible = history.saturating_sub(offset);
    if grid_line >= top_visible && grid_line < top_visible + rows {
        return;
    }
    let desired_top = grid_line.saturating_sub(rows / 2).min(history);
    let desired_offset = history - desired_top;
    let delta = desired_offset as i64 - offset as i64;
    if delta != 0 {
        term.scroll_display(Scroll::Delta(delta as i32));
    }
}

/// Sets the scrollback display offset (0 = bottom/live screen).
pub fn set_display_offset(shared: &TermShared, target: usize) {
    let mut term = shared.term.lock();
    let grid = term.grid();
    let target = target.min(grid.history_size());
    let delta = target as i64 - grid.display_offset() as i64;
    if delta != 0 {
        term.scroll_display(Scroll::Delta(delta as i32));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{CursorPref, Feeder, GridSize, QueryPalette, new_terminal, term_config};
    use crate::scheme::SCHEMES;

    fn term_with(lines: &[&str], rows: usize) -> (crate::core::SharedTerm, Feeder) {
        let (shared, rx) = new_terminal(
            term_config(1000, CursorPref::Block, false),
            GridSize { cols: 40, rows },
            QueryPalette::from(&SCHEMES[0]),
        );
        let mut feeder = Feeder::new(shared.clone(), rx);
        feeder.feed(lines.join("\r\n").as_bytes());
        (shared, feeder)
    }

    #[test]
    fn plain_search_is_case_insensitive_by_default_and_respects_case_toggle() {
        let (shared, _f) = term_with(&["Hello World", "hello again", "nothing"], 5);
        let m = search(&shared, "HELLO", SearchOptions::default()).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].start_col, m[0].end_col), (0, 5));
        assert_eq!(m[1].grid_line, m[0].grid_line + 1);
        let m = search(
            &shared,
            "HELLO",
            SearchOptions {
                case_sensitive: true,
                regex: false,
            },
        )
        .unwrap();
        assert!(m.is_empty());
        let m = search(
            &shared,
            "hello",
            SearchOptions {
                case_sensitive: true,
                regex: false,
            },
        )
        .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].start_col, 0);
    }

    #[test]
    fn plain_search_treats_regex_metacharacters_literally() {
        let (shared, _f) = term_with(&["a.c", "abc"], 4);
        let m = search(&shared, "a.c", SearchOptions::default()).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].start_col, 0);
    }

    #[test]
    fn regex_search_and_invalid_regex_error() {
        let (shared, _f) = term_with(&["err 404", "ok 200", "ERR 500"], 4);
        let opts = SearchOptions {
            case_sensitive: false,
            regex: true,
        };
        let m = search(&shared, "err \\d+", opts).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].start_col, m[0].end_col), (0, 7));
        let err = search(&shared, "(unclosed", opts).unwrap_err();
        assert!(err.starts_with("Invalid regex"), "{err}");
    }

    #[test]
    fn finds_matches_in_scrollback_and_scrolls_to_them() {
        let lines: Vec<String> = (0..60)
            .map(|i| {
                if i == 3 {
                    "needle here".to_string()
                } else {
                    format!("line {i}")
                }
            })
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let (shared, _f) = term_with(&refs, 10);
        let m = search(&shared, "needle", SearchOptions::default()).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].grid_line, 3);
        let (_, rows, off) = scroll_metrics(&shared);
        assert_eq!(off, 0);
        scroll_to_grid_line(&shared, m[0].grid_line);
        let (history, _, off) = scroll_metrics(&shared);
        let top = history - off;
        assert!(
            3 >= top && 3 < top + rows,
            "match not visible: top={top} off={off}"
        );
        set_display_offset(&shared, 0);
        assert_eq!(scroll_metrics(&shared).2, 0);
    }
}
