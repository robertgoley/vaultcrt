//! User-defined keyword highlighting rules (compiled once on config change).
//!
//! Rules only style *plain* cells (default foreground/background, no attributes), so ANSI,
//! 256-color, and truecolor output from programs such as `ls --color` always wins.

use egui::Color32;
use regex::{Regex, RegexBuilder};
use vaultcrt_core::config::{HighlightRule, color_setting_rgb};

/// One compiled keyword rule.
#[derive(Clone, Debug)]
pub struct CompiledRule {
    regex: Option<Regex>,
    pub fg: Option<Color32>,
    pub bg: Option<Color32>,
    pub bold: bool,
}

/// A compiled, ready-to-apply set of keyword rules (in priority order).
#[derive(Clone, Debug, Default)]
pub struct CompiledHighlights {
    pub name: String,
    rules: Vec<CompiledRule>,
}

/// Style applied to one highlighted cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeywordStyle {
    pub fg: Option<Color32>,
    pub bg: Option<Color32>,
    pub bold: bool,
}

fn rgb(value: &str) -> Option<Color32> {
    color_setting_rgb(Some(value)).map(|[r, g, b]| Color32::from_rgb(r, g, b))
}

/// Validates a rule pattern, returning a human-readable error for invalid regexes.
/// Plain-text patterns and disabled rules are always valid. Never panics.
pub fn validate_pattern(pattern: &str, is_regex: bool, case_sensitive: bool) -> Result<(), String> {
    if !is_regex || pattern.is_empty() {
        return Ok(());
    }
    RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .size_limit(1 << 22)
        .build()
        .map(|_| ())
        .map_err(|e| {
            let msg = e.to_string();
            msg.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
}

impl CompiledHighlights {
    /// Compiles enabled, non-empty rules. Invalid regexes are skipped (never panic).
    pub fn compile(name: &str, rules: &[HighlightRule]) -> Self {
        let mut out = Vec::new();
        for rule in rules {
            if !rule.enabled || rule.pattern.is_empty() {
                continue;
            }
            let source = if rule.is_regex {
                rule.pattern.clone()
            } else {
                regex::escape(&rule.pattern)
            };
            let regex = RegexBuilder::new(&source)
                .case_insensitive(!rule.case_sensitive)
                .size_limit(1 << 22)
                .build()
                .ok();
            if regex.is_none() {
                continue;
            }
            out.push(CompiledRule {
                regex,
                fg: rgb(&rule.foreground),
                bg: rgb(&rule.background),
                bold: rule.bold,
            });
        }
        Self {
            name: name.to_string(),
            rules: out,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Computes keyword styles for one row.
    ///
    /// `text` is the row text and `spans[i] = (start_byte, end_byte, col_start, col_end)`
    /// maps each cell's text to its byte range and column range. `plain[col]` marks cells
    /// eligible for client-side highlighting. Earlier rules win on overlapping cells.
    /// Returns `None` when nothing on the row is highlighted.
    pub fn highlight_row(
        &self,
        text: &str,
        spans: &[(usize, usize, usize, usize)],
        plain: &[bool],
        cols: usize,
    ) -> Option<Vec<Option<KeywordStyle>>> {
        if self.rules.is_empty() || text.is_empty() || !plain.iter().any(|&p| p) {
            return None;
        }
        let mut out: Option<Vec<Option<KeywordStyle>>> = None;
        for rule in &self.rules {
            let Some(re) = &rule.regex else { continue };
            for m in re.find_iter(text) {
                if m.start() == m.end() {
                    continue;
                }
                // Cells overlapping the match.
                let mut first_col = usize::MAX;
                let mut last_col = 0;
                let mut touched = false;
                for &(sb, eb, cs, ce) in spans {
                    let overlaps = if sb == eb {
                        sb >= m.start() && sb < m.end()
                    } else {
                        sb < m.end() && eb > m.start()
                    };
                    if overlaps {
                        touched = true;
                        first_col = first_col.min(cs);
                        last_col = last_col.max(ce);
                    }
                }
                if !touched || first_col >= cols {
                    continue;
                }
                let last_col = last_col.min(cols);
                if !(first_col..last_col).all(|c| plain.get(c).copied().unwrap_or(false)) {
                    continue;
                }
                let buf = out.get_or_insert_with(|| vec![None; cols]);
                if buf[first_col..last_col].iter().any(|s| s.is_some()) {
                    continue;
                }
                for slot in &mut buf[first_col..last_col] {
                    *slot = Some(KeywordStyle {
                        fg: rule.fg,
                        bg: rule.bg,
                        bold: rule.bold,
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str) -> HighlightRule {
        HighlightRule {
            pattern: pattern.into(),
            foreground: "#ff0000".into(),
            ..Default::default()
        }
    }

    /// ASCII row helper: one cell per byte.
    type Spans = Vec<(usize, usize, usize, usize)>;
    fn ascii(text: &str) -> (Spans, Vec<bool>) {
        let spans = (0..text.len()).map(|i| (i, i + 1, i, i + 1)).collect();
        (spans, vec![true; text.len()])
    }

    fn marked(out: &Option<Vec<Option<KeywordStyle>>>) -> String {
        match out {
            None => String::new(),
            Some(v) => v
                .iter()
                .map(|s| if s.is_some() { '#' } else { '.' })
                .collect(),
        }
    }

    #[test]
    fn plain_match_is_literal_and_case_insensitive_by_default() {
        let set = CompiledHighlights::compile("s", &[rule("a.c")]);
        let (spans, plain) = ascii("a.c abc A.C");
        assert_eq!(
            marked(&set.highlight_row("a.c abc A.C", &spans, &plain, 11)),
            "###.....###"
        );
    }

    #[test]
    fn case_sensitive_plain_match() {
        let mut r = rule("Error");
        r.case_sensitive = true;
        let set = CompiledHighlights::compile("s", &[r]);
        let text = "Error error";
        let (spans, plain) = ascii(text);
        assert_eq!(
            marked(&set.highlight_row(text, &spans, &plain, text.len())),
            "#####......"
        );
    }

    #[test]
    fn regex_match_spans() {
        let mut r = rule(r"\d{1,3}%");
        r.is_regex = true;
        r.background = "navy".into();
        let set = CompiledHighlights::compile("s", &[r]);
        let text = "cpu 97% mem 5%";
        let (spans, plain) = ascii(text);
        let out = set.highlight_row(text, &spans, &plain, text.len()).unwrap();
        assert_eq!(marked(&Some(out.clone())), "....###.....##");
        assert_eq!(out[4].unwrap().bg, Some(Color32::from_rgb(0, 0, 128)));
        assert_eq!(out[4].unwrap().fg, Some(Color32::from_rgb(255, 0, 0)));
    }

    #[test]
    fn invalid_regex_is_reported_and_skipped() {
        assert!(validate_pattern("(", true, true).is_err());
        assert!(validate_pattern("(", false, true).is_ok());
        assert!(validate_pattern("[a-", true, false).is_err());
        assert!(validate_pattern("[a-z]+", true, false).is_ok());
        let mut bad = rule("(");
        bad.is_regex = true;
        let set = CompiledHighlights::compile("s", &[bad, rule("ok")]);
        assert_eq!(set.rule_count(), 1);
        let text = "( ok";
        let (spans, plain) = ascii(text);
        assert_eq!(marked(&set.highlight_row(text, &spans, &plain, 4)), "..##");
    }

    #[test]
    fn disabled_rules_and_styled_cells_are_skipped() {
        let mut off = rule("aaa");
        off.enabled = false;
        let set = CompiledHighlights::compile("s", &[off, rule("bbb")]);
        let text = "aaa bbb bbb";
        let (spans, mut plain) = ascii(text);
        plain[8] = false; // second "bbb" has an ANSI-styled cell
        assert_eq!(
            marked(&set.highlight_row(text, &spans, &plain, text.len())),
            "....###...."
        );
    }

    #[test]
    fn earlier_rule_wins_and_bold_is_carried() {
        let mut a = rule("warn");
        a.bold = true;
        let mut b = rule("warning");
        b.foreground = "#00ff00".into();
        let set = CompiledHighlights::compile("s", &[a, b]);
        let text = "warning";
        let (spans, plain) = ascii(text);
        let out = set.highlight_row(text, &spans, &plain, text.len()).unwrap();
        assert!(out[0].unwrap().bold);
        assert_eq!(out[0].unwrap().fg, Some(Color32::from_rgb(255, 0, 0)));
        assert!(out[6].is_none());
    }

    #[test]
    fn wide_and_multibyte_cells_map_to_columns() {
        // "ab" + wide CJK char (2 cols) + "X"
        let text = "ab\u{754c}X";
        let spans = vec![(0, 1, 0, 1), (1, 2, 1, 2), (2, 5, 2, 4), (5, 6, 4, 5)];
        let plain = vec![true; 5];
        let mut r = rule("\u{754c}");
        r.is_regex = false;
        let set = CompiledHighlights::compile("s", &[r]);
        assert_eq!(marked(&set.highlight_row(text, &spans, &plain, 5)), "..##.");
        let set = CompiledHighlights::compile("s", &[rule("X")]);
        assert_eq!(marked(&set.highlight_row(text, &spans, &plain, 5)), "....#");
    }

    #[test]
    fn zero_width_regex_does_not_paint() {
        let mut r = rule("x*");
        r.is_regex = true;
        let set = CompiledHighlights::compile("s", &[r]);
        let (spans, plain) = ascii("abc");
        assert!(set.highlight_row("abc", &spans, &plain, 3).is_none());
    }
}
