//! Adapted from TernaryShell (`src/term/input.rs`, commit `ca1c818`, MIT).

//! xterm input encoding: keys, mouse reports, paste and focus events → bytes for the remote.

use egui::Key;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

impl Mods {
    /// xterm modifier parameter: 1 + shift + 2·alt + 4·ctrl.
    fn param(self) -> u8 {
        1 + self.shift as u8 + 2 * self.alt as u8 + 4 * self.ctrl as u8
    }

    fn any(self) -> bool {
        self.shift || self.alt || self.ctrl
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyModes {
    /// DECCKM: cursor keys send SS3 sequences.
    pub app_cursor: bool,
}

const ESC: u8 = 0x1b;

/// Encodes a key press. Returns `None` for keys that should be handled as text input instead
/// (plain printable characters arrive through text events, which respect the keyboard layout).
pub fn encode_key(key: Key, mods: Mods, modes: KeyModes) -> Option<Vec<u8>> {
    let csi_mod = |final_byte: u8| -> Vec<u8> {
        if mods.any() {
            format!("\x1b[1;{}{}", mods.param(), final_byte as char).into_bytes()
        } else if modes.app_cursor && matches!(final_byte, b'A'..=b'D' | b'H' | b'F') {
            vec![ESC, b'O', final_byte]
        } else {
            vec![ESC, b'[', final_byte]
        }
    };
    let tilde = |code: u8| -> Vec<u8> {
        if mods.any() {
            format!("\x1b[{code};{}~", mods.param()).into_bytes()
        } else {
            format!("\x1b[{code}~").into_bytes()
        }
    };
    let ss3_fn = |final_byte: u8| -> Vec<u8> {
        if mods.any() {
            format!("\x1b[1;{}{}", mods.param(), final_byte as char).into_bytes()
        } else {
            vec![ESC, b'O', final_byte]
        }
    };
    let alt_prefix = |mut bytes: Vec<u8>| -> Vec<u8> {
        if mods.alt {
            bytes.insert(0, ESC);
        }
        bytes
    };

    let out = match key {
        Key::ArrowUp => csi_mod(b'A'),
        Key::ArrowDown => csi_mod(b'B'),
        Key::ArrowRight => csi_mod(b'C'),
        Key::ArrowLeft => csi_mod(b'D'),
        Key::Home => csi_mod(b'H'),
        Key::End => csi_mod(b'F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => ss3_fn(b'P'),
        Key::F2 => ss3_fn(b'Q'),
        Key::F3 => ss3_fn(b'R'),
        Key::F4 => ss3_fn(b'S'),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        Key::Backspace => alt_prefix(vec![if mods.ctrl { 0x08 } else { 0x7f }]),
        Key::Enter => alt_prefix(vec![b'\r']),
        Key::Tab if mods.shift => b"\x1b[Z".to_vec(),
        Key::Tab => alt_prefix(vec![b'\t']),
        Key::Escape => alt_prefix(vec![ESC]),
        Key::Space if mods.ctrl => alt_prefix(vec![0]),
        _ => {
            // Option as Meta for printable keys is applied to the text event instead, so it
            // follows the keyboard layout.
            if mods.ctrl {
                return ctrl_byte(key).map(|b| alt_prefix(vec![b]));
            }
            return None;
        }
    };
    Some(out)
}

/// Ctrl+key control bytes (Ctrl+A = 0x01 … Ctrl+Z = 0x1a, plus the punctuation classics).
fn ctrl_byte(key: Key) -> Option<u8> {
    if let Some(c) = letter(key) {
        return Some(c - b'a' + 1);
    }
    Some(match key {
        Key::Num2 | Key::Space => 0x00,
        Key::OpenBracket | Key::Num3 => 0x1b,
        Key::Backslash | Key::Num4 => 0x1c,
        Key::CloseBracket | Key::Num5 => 0x1d,
        Key::Num6 => 0x1e,
        Key::Minus | Key::Slash | Key::Num7 => 0x1f,
        Key::Num8 => 0x7f,
        _ => return None,
    })
}

fn letter(key: Key) -> Option<u8> {
    use Key::*;
    const LETTERS: [Key; 26] = [
        A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z,
    ];
    LETTERS
        .iter()
        .position(|k| *k == key)
        .map(|i| b'a' + i as u8)
}

/// Whether `c` is a control character other than CR, LF and Tab.
pub fn is_paste_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\r' | '\n' | '\t')
}

/// Whether pasted text contains a control character other than CR, LF and Tab.
pub fn has_paste_controls(text: &str) -> bool {
    text.chars().any(is_paste_control)
}

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// Encodes pasted text for the remote, keeping its content unchanged except that newlines
/// are normalized to CR. See [`encode_paste_with`].
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    encode_paste_with(text, bracketed, false)
}

/// Encodes pasted text for the remote: normalizes newlines to CR and adds bracketed-paste
/// markers when the application asked for them.
///
/// In bracketed mode, embedded bracketed-paste start and end markers (`ESC [200~` and
/// `ESC [201~`) are always removed from the payload, including markers that would form
/// after a removal, so pasted text cannot end bracketed mode early. Other characters are
/// kept unless `strip_controls` is set, which removes every control character other than
/// CR and Tab.
///
/// The output is built in one pass into a single buffer sized up front.
pub fn encode_paste_with(text: &str, bracketed: bool, strip_controls: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + if bracketed { 12 } else { 0 });
    if bracketed {
        out.extend_from_slice(PASTE_START);
    }
    let body = out.len();
    let mut chars = text.chars().peekable();
    let mut buf = [0u8; 4];
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(b'\r');
            }
            '\n' => out.push(b'\r'),
            c if strip_controls && is_paste_control(c) => {}
            c => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        }
        if bracketed && c == '~' && out.len() - body >= PASTE_END.len() {
            let tail = &out[out.len() - PASTE_END.len()..];
            if tail == PASTE_END || tail == PASTE_START {
                out.truncate(out.len() - PASTE_END.len());
            }
        }
    }
    if bracketed {
        out.extend_from_slice(PASTE_END);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    /// Motion with no button held.
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseAction {
    Press,
    Release,
    Motion,
}

/// Encodes a mouse report for a cell (0-based col/row). SGR (1006) encoding when `sgr`,
/// otherwise the legacy X10 form (limited to 223 columns/rows).
pub fn encode_mouse(
    button: MouseButton,
    action: MouseAction,
    mods: Mods,
    col: usize,
    row: usize,
    sgr: bool,
) -> Option<Vec<u8>> {
    let mut code: u32 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
    };
    if action == MouseAction::Motion {
        code += 32;
    }
    if mods.shift {
        code += 4;
    }
    if mods.alt {
        code += 8;
    }
    if mods.ctrl {
        code += 16;
    }
    if sgr {
        let suffix = if action == MouseAction::Release {
            'm'
        } else {
            'M'
        };
        return Some(format!("\x1b[<{code};{};{}{suffix}", col + 1, row + 1).into_bytes());
    }
    if action == MouseAction::Release {
        code = (code & !3) | 3; // X10 can't say which button was released
    }
    if col > 222 || row > 222 {
        return None;
    }
    Some(vec![
        ESC,
        b'[',
        b'M',
        32 + code as u8,
        33 + col as u8,
        33 + row as u8,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Mods = Mods {
        shift: false,
        alt: false,
        ctrl: false,
    };
    const CTRL: Mods = Mods {
        shift: false,
        alt: false,
        ctrl: true,
    };

    fn k(key: Key, mods: Mods) -> Vec<u8> {
        encode_key(key, mods, KeyModes::default()).unwrap()
    }

    #[test]
    fn cursor_keys_and_modes() {
        assert_eq!(k(Key::ArrowUp, NONE), b"\x1b[A");
        let app = KeyModes { app_cursor: true };
        assert_eq!(encode_key(Key::ArrowUp, NONE, app).unwrap(), b"\x1bOA");
        let shift = Mods {
            shift: true,
            ..NONE
        };
        assert_eq!(encode_key(Key::ArrowUp, shift, app).unwrap(), b"\x1b[1;2A");
        assert_eq!(k(Key::ArrowLeft, CTRL), b"\x1b[1;5D");
        assert_eq!(k(Key::Home, NONE), b"\x1b[H");
        assert_eq!(k(Key::Delete, NONE), b"\x1b[3~");
        assert_eq!(k(Key::PageUp, Mods { alt: true, ..NONE }), b"\x1b[5;3~");
        assert_eq!(k(Key::F1, NONE), b"\x1bOP");
        assert_eq!(k(Key::F5, NONE), b"\x1b[15~");
        assert_eq!(k(Key::F12, shift), b"\x1b[24;2~");
    }

    #[test]
    fn control_and_meta() {
        assert_eq!(k(Key::C, CTRL), [0x03]);
        assert_eq!(k(Key::OpenBracket, CTRL), [0x1b]);
        assert_eq!(k(Key::Space, CTRL), [0x00]);
        assert_eq!(k(Key::Backspace, NONE), [0x7f]);
        assert_eq!(
            k(
                Key::Tab,
                Mods {
                    shift: true,
                    ..NONE
                }
            ),
            b"\x1b[Z"
        );
        assert_eq!(k(Key::Enter, NONE), b"\r");
        assert!(
            encode_key(Key::A, NONE, KeyModes::default()).is_none(),
            "plain text goes via text events"
        );
        // Option+letter is text (prefixed with ESC by the terminal in Meta mode); keys that
        // are not text carry the Alt modifier themselves.
        let alt = Mods { alt: true, ..NONE };
        assert!(encode_key(Key::B, alt, KeyModes::default()).is_none());
        assert_eq!(k(Key::Enter, alt), b"\x1b\r");
        assert_eq!(k(Key::ArrowLeft, alt), b"\x1b[1;3D");
    }

    #[test]
    fn paste_and_mouse() {
        assert_eq!(encode_paste("a\nb", false), b"a\rb");
        assert_eq!(
            encode_paste("x\x1b[201~y\x03", true),
            b"\x1b[200~xy\x03\x1b[201~"
        );
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Press, NONE, 0, 0, true).unwrap(),
            b"\x1b[<0;1;1M"
        );
        assert_eq!(
            encode_mouse(MouseButton::Left, MouseAction::Release, NONE, 9, 4, true).unwrap(),
            b"\x1b[<0;10;5m"
        );
        assert_eq!(
            encode_mouse(
                MouseButton::WheelDown,
                MouseAction::Press,
                NONE,
                1,
                1,
                false
            )
            .unwrap(),
            [0x1b, b'[', b'M', 32 + 65, 34, 34]
        );
        assert!(encode_mouse(MouseButton::Left, MouseAction::Press, NONE, 300, 1, false).is_none());
    }

    #[test]
    fn paste_keeps_control_characters_by_default() {
        let raw = "a\r\nb\nc\rd\te\x1b:wq\x1b[A\x03\x04\x00\x7f\u{85}é";
        let body = "a\rb\rc\rd\te\x1b:wq\x1b[A\x03\x04\x00\x7f\u{85}é".as_bytes();
        assert_eq!(encode_paste(raw, false), body);
        let mut wrapped = b"\x1b[200~".to_vec();
        wrapped.extend_from_slice(body);
        wrapped.extend_from_slice(b"\x1b[201~");
        assert_eq!(encode_paste(raw, true), wrapped);
        assert_eq!(encode_paste("\n\r", false), b"\r\r");
        // Outside bracketed mode even the markers are sent unchanged.
        assert_eq!(encode_paste("\x1b[201~", false), b"\x1b[201~");
    }

    #[test]
    fn bracketed_paste_removes_only_embedded_markers() {
        assert_eq!(
            encode_paste("a\x1b[200~b\x1b[201~c\x1b[202~", true),
            b"\x1b[200~abc\x1b[202~\x1b[201~"
        );
        // A marker split around another marker must not reassemble.
        assert_eq!(
            encode_paste("\x1b[20\x1b[201~1~x\x1b\x1b[200~[200~", true),
            b"\x1b[200~x\x1b[201~"
        );
        assert_eq!(encode_paste("~~~~~~", true), b"\x1b[200~~~~~~~\x1b[201~");
    }

    #[test]
    fn strip_mode_removes_control_characters_in_both_modes() {
        let evil = "a\r\nb\nc\rd\te\x1b[201~\u{9b}201~\x03\x04\x00\x7f\u{85}é";
        let body = "a\rb\rc\rd\te[201~201~é".as_bytes();
        assert_eq!(encode_paste_with(evil, false, true), body);
        let mut wrapped = b"\x1b[200~".to_vec();
        wrapped.extend_from_slice(body);
        wrapped.extend_from_slice(b"\x1b[201~");
        assert_eq!(encode_paste_with(evil, true, true), wrapped);
    }

    #[test]
    fn paste_control_detection() {
        assert!(!has_paste_controls("plain\r\n\ttext é"));
        for c in ['\x00', '\x03', '\x1b', '\x7f', '\u{9b}'] {
            assert!(has_paste_controls(&format!("a{c}b")));
        }
    }

    #[test]
    fn large_paste_encoding_is_not_truncated() {
        // 200k lines, > 10 MB.
        let line = "0123456789 abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
        let text = line.repeat(200_000);
        assert!(text.len() > 10 * 1024 * 1024);
        let plain = encode_paste(&text, false);
        assert_eq!(plain.len(), text.len());
        assert!(!plain.contains(&b'\n'));
        assert_eq!(plain.iter().filter(|&&b| b == b'\r').count(), 200_000);

        // Bracketed: markers wrap the whole paste exactly once, an embedded end marker is removed.
        let mut evil = text.clone();
        evil.push_str("\x1b[201~rm -rf\x1b");
        let bracketed = encode_paste(&evil, true);
        assert!(bracketed.starts_with(b"\x1b[200~"));
        assert!(bracketed.ends_with(b"\x1b[201~"));
        let inner = &bracketed[6..bracketed.len() - 6];
        assert!(inner.ends_with(b"rm -rf\x1b"));
        assert_eq!(
            bracketed.windows(6).filter(|w| *w == b"\x1b[201~").count(),
            1,
            "end marker appears once"
        );
        assert_eq!(inner.len(), text.len() + "rm -rf\x1b".len());
    }
}
