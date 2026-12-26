//! HTML / CSS color parsing for terminal appearance settings.
//!
//! Accepts `#RRGGBB`, `RRGGBB`, `#RGB`, `RGB` (case-insensitive, surrounding whitespace
//! ignored) and common CSS/HTML named colors. Zero dependencies.

/// Parses an HTML/CSS color into `[r, g, b]`.
///
/// Returns a human-readable error for empty or unrecognized input; never panics.
pub fn parse_html_color(input: &str) -> Result<[u8; 3], String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Color is empty; use #RRGGBB, #RGB, or a color name".to_string());
    }
    let had_hash = trimmed.starts_with('#');
    let body = trimmed.strip_prefix('#').unwrap_or(trimmed);

    if !body.is_empty() && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        match body.len() {
            6 => {
                let v = u32::from_str_radix(body, 16).map_err(|_| invalid(trimmed))?;
                return Ok([(v >> 16) as u8, (v >> 8) as u8, v as u8]);
            }
            3 => {
                let mut out = [0u8; 3];
                for (i, ch) in body.bytes().enumerate() {
                    let d = (ch as char).to_digit(16).unwrap_or(0) as u8;
                    out[i] = d * 17;
                }
                return Ok(out);
            }
            _ => return Err(invalid(trimmed)),
        }
    }

    if !had_hash && let Some(rgb) = named_color(&body.to_ascii_lowercase()) {
        return Ok(rgb);
    }
    Err(invalid(trimmed))
}

fn invalid(value: &str) -> String {
    format!("Invalid color \"{value}\": use #RRGGBB, #RGB, or a color name such as \"navy\"")
}

/// Formats `[r, g, b]` as lowercase `#rrggbb`.
pub fn format_html_color(rgb: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2])
}

/// Common CSS/HTML named colors (lowercase names).
pub fn named_color(name: &str) -> Option<[u8; 3]> {
    Some(match name {
        "black" => [0x00, 0x00, 0x00],
        "white" => [0xff, 0xff, 0xff],
        "red" => [0xff, 0x00, 0x00],
        "green" => [0x00, 0x80, 0x00],
        "blue" => [0x00, 0x00, 0xff],
        "yellow" => [0xff, 0xff, 0x00],
        "cyan" | "aqua" => [0x00, 0xff, 0xff],
        "magenta" | "fuchsia" => [0xff, 0x00, 0xff],
        "gray" | "grey" => [0x80, 0x80, 0x80],
        "silver" => [0xc0, 0xc0, 0xc0],
        "navy" => [0x00, 0x00, 0x80],
        "teal" => [0x00, 0x80, 0x80],
        "lime" => [0x00, 0xff, 0x00],
        "maroon" => [0x80, 0x00, 0x00],
        "olive" => [0x80, 0x80, 0x00],
        "purple" => [0x80, 0x00, 0x80],
        "orange" => [0xff, 0xa5, 0x00],
        "darkgray" | "darkgrey" => [0xa9, 0xa9, 0xa9],
        "lightgray" | "lightgrey" => [0xd3, 0xd3, 0xd3],
        "darkblue" => [0x00, 0x00, 0x8b],
        "darkgreen" => [0x00, 0x64, 0x00],
        "darkred" => [0x8b, 0x00, 0x00],
        "pink" => [0xff, 0xc0, 0xcb],
        "brown" => [0xa5, 0x2a, 0x2a],
        "gold" => [0xff, 0xd7, 0x00],
        "indigo" => [0x4b, 0x00, 0x82],
        "violet" => [0xee, 0x82, 0xee],
        "beige" => [0xf5, 0xf5, 0xdc],
        "ivory" => [0xff, 0xff, 0xf0],
        "khaki" => [0xf0, 0xe6, 0x8c],
        "coral" => [0xff, 0x7f, 0x50],
        "salmon" => [0xfa, 0x80, 0x72],
        "crimson" => [0xdc, 0x14, 0x3c],
        "turquoise" => [0x40, 0xe0, 0xd0],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_six_digit_hex_with_and_without_hash() {
        assert_eq!(parse_html_color("#d8dee9"), Ok([0xd8, 0xde, 0xe9]));
        assert_eq!(parse_html_color("0f1116"), Ok([0x0f, 0x11, 0x16]));
        assert_eq!(parse_html_color("#D8DEE9"), Ok([0xd8, 0xde, 0xe9]));
        assert_eq!(parse_html_color("  #aAbBcC \t"), Ok([0xaa, 0xbb, 0xcc]));
        assert_eq!(parse_html_color("\n #000000 "), Ok([0, 0, 0]));
    }

    #[test]
    fn parses_three_digit_shorthand() {
        assert_eq!(parse_html_color("#0f8"), Ok([0x00, 0xff, 0x88]));
        assert_eq!(parse_html_color("0f8"), Ok([0x00, 0xff, 0x88]));
        assert_eq!(parse_html_color("#FFF"), Ok([0xff, 0xff, 0xff]));
        assert_eq!(parse_html_color(" #abc "), Ok([0xaa, 0xbb, 0xcc]));
    }

    #[test]
    fn parses_named_colors_case_insensitively() {
        assert_eq!(parse_html_color("black"), Ok([0, 0, 0]));
        assert_eq!(parse_html_color("White"), Ok([255, 255, 255]));
        assert_eq!(parse_html_color(" RED "), Ok([255, 0, 0]));
        assert_eq!(parse_html_color("green"), Ok([0, 128, 0]));
        assert_eq!(parse_html_color("blue"), Ok([0, 0, 255]));
        assert_eq!(parse_html_color("yellow"), Ok([255, 255, 0]));
        assert_eq!(parse_html_color("cyan"), Ok([0, 255, 255]));
        assert_eq!(parse_html_color("aqua"), Ok([0, 255, 255]));
        assert_eq!(parse_html_color("magenta"), Ok([255, 0, 255]));
        assert_eq!(parse_html_color("fuchsia"), Ok([255, 0, 255]));
        assert_eq!(parse_html_color("gray"), Ok([128, 128, 128]));
        assert_eq!(parse_html_color("grey"), Ok([128, 128, 128]));
        assert_eq!(parse_html_color("silver"), Ok([192, 192, 192]));
        assert_eq!(parse_html_color("Navy"), Ok([0, 0, 128]));
        assert_eq!(parse_html_color("teal"), Ok([0, 128, 128]));
        assert_eq!(parse_html_color("lime"), Ok([0, 255, 0]));
        assert_eq!(parse_html_color("maroon"), Ok([128, 0, 0]));
        assert_eq!(parse_html_color("olive"), Ok([128, 128, 0]));
        assert_eq!(parse_html_color("purple"), Ok([128, 0, 128]));
        assert_eq!(parse_html_color("orange"), Ok([255, 165, 0]));
    }

    #[test]
    fn rejects_invalid_input_without_panicking() {
        for bad in [
            "",
            "   ",
            "#",
            "#12",
            "#1234",
            "#12345",
            "#1234567",
            "12345g",
            "#gghhii",
            "not-a-color",
            "#red",
            "rgb(1,2,3)",
            "#ff00ff00",
            "\u{1f600}",
            "##fff",
            "-fff",
        ] {
            let err = parse_html_color(bad).expect_err(bad);
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn formats_lowercase_hex() {
        assert_eq!(format_html_color([0x0f, 0x11, 0x16]), "#0f1116");
        assert_eq!(format_html_color([255, 255, 255]), "#ffffff");
        assert_eq!(
            parse_html_color(&format_html_color([1, 2, 3])),
            Ok([1, 2, 3])
        );
    }
}
