//! UI scale selection for Linux/X11.
//!
//! winit derives each X11 monitor's scale factor from, in order:
//! `WINIT_X11_SCALE_FACTOR`, the XSETTINGS `Xft/DPI` value, the `Xft.dpi` X resource, and
//! finally a guess from the monitor's RandR pixel size and EDID physical size (mm).
//! The EDID guess is unreliable: multi-monitor X screens and displays with bogus EDID
//! physical sizes (for example 160mm x 90mm for a 1920x1080 panel) produce scale factors
//! like 1.5x or 3x, which makes the window and UI huge. When the desktop has not
//! configured any explicit scale, VaultCRT pins the X11 scale factor to 1.0 instead.

/// Inclusive range accepted for an explicit `--scale` value.
pub const MIN_SCALE: f64 = 0.25;
pub const MAX_SCALE: f64 = 8.0;

/// Parse a `--scale <factor>` value.
pub fn parse_scale_arg(value: &str) -> Result<f64, String> {
    let parsed: f64 = value
        .trim()
        .parse()
        .map_err(|_| format!("invalid --scale value {value:?}: expected a number"))?;
    if !parsed.is_finite() || !(MIN_SCALE..=MAX_SCALE).contains(&parsed) {
        return Err(format!(
            "invalid --scale value {value:?}: expected a number between {MIN_SCALE} and {MAX_SCALE}"
        ));
    }
    Ok(parsed)
}

fn parse_positive(value: Option<&str>) -> Option<f64> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
}

/// Environment and desktop inputs that influence the X11 scale factor.
#[derive(Debug, Default, Clone)]
pub struct ScaleInputs {
    /// `--scale <factor>` from the command line.
    pub cli_scale: Option<f64>,
    /// `WINIT_X11_SCALE_FACTOR` (a positive float or `randr`).
    pub winit_x11_scale_factor: Option<String>,
    /// Deprecated `WINIT_HIDPI_FACTOR`.
    pub winit_hidpi_factor: Option<String>,
    /// `GDK_SCALE` (integer GTK scale).
    pub gdk_scale: Option<String>,
    /// `GDK_DPI_SCALE` (GTK DPI multiplier).
    pub gdk_dpi_scale: Option<String>,
    /// `QT_SCALE_FACTOR`.
    pub qt_scale_factor: Option<String>,
    /// True when running on Linux/X11 (not Wayland).
    pub is_x11: bool,
    /// `Xft/DPI` from the XSETTINGS manager, as a scale factor (DPI / 96).
    pub xsettings_scale: Option<f64>,
    /// `Xft.dpi` from the X resource database, as a scale factor (DPI / 96).
    pub xft_dpi_scale: Option<f64>,
}

/// What VaultCRT should do about `WINIT_X11_SCALE_FACTOR`.
#[derive(Debug, PartialEq)]
pub struct ScaleDecision {
    /// Value to assign to `WINIT_X11_SCALE_FACTOR`, if any.
    pub set_env: Option<String>,
    /// Human-readable explanation for the startup log.
    pub reason: &'static str,
}

fn fmt_scale(v: f64) -> String {
    let s = format!("{v:.4}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn is_set(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|s| !s.trim().is_empty())
}

/// Decide whether to pin the X11 scale factor.
///
/// Precedence: `--scale` > `WINIT_X11_SCALE_FACTOR` / `WINIT_HIDPI_FACTOR` > `GDK_SCALE` /
/// `QT_SCALE_FACTOR` > desktop XSETTINGS / `Xft.dpi` > default 1.0.
pub fn decide_x11_scale(i: &ScaleInputs) -> ScaleDecision {
    if let Some(cli) = i.cli_scale {
        return ScaleDecision {
            set_env: Some(fmt_scale(cli)),
            reason: "--scale on the command line",
        };
    }
    if !i.is_x11 {
        return ScaleDecision {
            set_env: None,
            reason: "not an X11 session",
        };
    }
    if is_set(&i.winit_x11_scale_factor) || is_set(&i.winit_hidpi_factor) {
        return ScaleDecision {
            set_env: None,
            reason: "WINIT_X11_SCALE_FACTOR set by the user",
        };
    }
    if let Some(gdk) = parse_positive(i.gdk_scale.as_deref()) {
        let dpi = parse_positive(i.gdk_dpi_scale.as_deref()).unwrap_or(1.0);
        return ScaleDecision {
            set_env: Some(fmt_scale(gdk * dpi)),
            reason: "GDK_SCALE",
        };
    }
    if let Some(dpi) = parse_positive(i.gdk_dpi_scale.as_deref()) {
        return ScaleDecision {
            set_env: Some(fmt_scale(dpi)),
            reason: "GDK_DPI_SCALE",
        };
    }
    if let Some(qt) = parse_positive(i.qt_scale_factor.as_deref()) {
        return ScaleDecision {
            set_env: Some(fmt_scale(qt)),
            reason: "QT_SCALE_FACTOR",
        };
    }
    if i.xsettings_scale.is_some() {
        return ScaleDecision {
            set_env: None,
            reason: "desktop XSETTINGS Xft/DPI",
        };
    }
    if i.xft_dpi_scale.is_some() {
        return ScaleDecision {
            set_env: None,
            reason: "Xft.dpi X resource",
        };
    }
    ScaleDecision {
        set_env: Some("1".to_string()),
        reason: "no explicit desktop scale configured; ignoring EDID physical-size DPI guess",
    }
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(target_os = "linux")]
fn env_non_empty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// True when winit will use the X11 backend on Linux.
#[cfg(target_os = "linux")]
fn running_on_x11() -> bool {
    if !env_non_empty("DISPLAY") {
        return false;
    }
    match std::env::var("WINIT_UNIX_BACKEND").ok().as_deref() {
        Some("x11") => true,
        Some("wayland") => false,
        _ => !env_non_empty("WAYLAND_DISPLAY"),
    }
}

/// Read the desktop's explicit DPI settings from XSETTINGS and the X resource database.
#[cfg(target_os = "linux")]
fn desktop_dpi_scales() -> (Option<f64>, Option<f64>) {
    let Ok((conn, screen)) = x11rb::rust_connection::RustConnection::connect(None) else {
        return (None, None);
    };
    (xsettings_scale(&conn, screen), xft_resource_scale(&conn))
}

#[cfg(target_os = "linux")]
fn intern(conn: &x11rb::rust_connection::RustConnection, name: &[u8]) -> Option<u32> {
    use x11rb::protocol::xproto::ConnectionExt;
    let atom = conn.intern_atom(true, name).ok()?.reply().ok()?.atom;
    (atom != 0).then_some(atom)
}

/// `Xft/DPI` published by the XSETTINGS manager owning `_XSETTINGS_S<screen>`.
#[cfg(target_os = "linux")]
fn xsettings_scale(conn: &x11rb::rust_connection::RustConnection, screen: usize) -> Option<f64> {
    use x11rb::protocol::xproto::ConnectionExt;
    let selection = intern(conn, format!("_XSETTINGS_S{screen}").as_bytes())?;
    let owner = conn
        .get_selection_owner(selection)
        .ok()?
        .reply()
        .ok()?
        .owner;
    if owner == 0 {
        return None;
    }
    let settings = intern(conn, b"_XSETTINGS_SETTINGS")?;
    let prop = conn
        .get_property(false, owner, settings, settings, 0, u32::MAX)
        .ok()?
        .reply()
        .ok()?;
    xsettings_dpi(&prop.value).map(|dpi| dpi / 96.0)
}

/// `Xft.dpi` from the X resource database (RESOURCE_MANAGER / .Xresources / .Xdefaults).
#[cfg(target_os = "linux")]
fn xft_resource_scale(conn: &x11rb::rust_connection::RustConnection) -> Option<f64> {
    let db = x11rb::resource_manager::new_from_default(conn).ok()?;
    let dpi: f64 = db.get_string("Xft.dpi", "")?.trim().parse().ok()?;
    (dpi.is_finite() && dpi > 0.0).then_some(dpi / 96.0)
}

/// Extract `Xft/DPI` (returned in DPI units) from an `_XSETTINGS_SETTINGS` property.
#[cfg(target_os = "linux")]
pub fn xsettings_dpi(data: &[u8]) -> Option<f64> {
    struct Reader<'a> {
        bytes: &'a [u8],
        big_endian: bool,
    }
    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            if self.bytes.len() < n {
                return None;
            }
            let (head, tail) = self.bytes.split_at(n);
            self.bytes = tail;
            Some(head)
        }
        fn u8(&mut self) -> Option<u8> {
            self.take(1).map(|b| b[0])
        }
        fn u16(&mut self) -> Option<u16> {
            let b: [u8; 2] = self.take(2)?.try_into().ok()?;
            Some(if self.big_endian {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            })
        }
        fn i32(&mut self) -> Option<i32> {
            let b: [u8; 4] = self.take(4)?.try_into().ok()?;
            Some(if self.big_endian {
                i32::from_be_bytes(b)
            } else {
                i32::from_le_bytes(b)
            })
        }
        fn pad(&mut self, len: usize) -> Option<()> {
            let pad = (4 - (len % 4)) % 4;
            self.take(pad).map(|_| ())
        }
    }

    let (&order, rest) = data.split_first()?;
    let mut r = Reader {
        bytes: rest.get(7..)?,
        big_endian: order == b'B',
    };
    let count = r.i32()?;
    for _ in 0..count.max(0) {
        let ty = r.u8()?;
        r.u8()?; // padding
        let name_len = r.u16()? as usize;
        let name = r.take(name_len)?;
        r.pad(name_len)?;
        r.take(4)?; // serial
        match ty {
            0 => {
                let value = r.i32()?;
                if name == b"Xft/DPI" {
                    let dpi = f64::from(value) / 1024.0;
                    return (dpi > 0.0).then_some(dpi);
                }
            }
            1 => {
                let len = r.i32()?;
                let len = usize::try_from(len).ok()?;
                r.take(len)?;
                r.pad(len)?;
            }
            2 => {
                r.take(8)?;
            }
            _ => return None,
        }
    }
    None
}

/// Apply the X11 scale decision before any window or thread is created.
///
/// Returns the decision for logging (after the tracing subscriber is installed).
pub fn apply_scale_policy(cli_scale: Option<f64>) -> ScaleDecision {
    #[cfg(target_os = "linux")]
    let is_x11 = running_on_x11();
    #[cfg(not(target_os = "linux"))]
    let is_x11 = false;

    #[cfg(target_os = "linux")]
    let (xsettings_scale, xft_dpi_scale) = if is_x11 && cli_scale.is_none() {
        desktop_dpi_scales()
    } else {
        (None, None)
    };
    #[cfg(not(target_os = "linux"))]
    let (xsettings_scale, xft_dpi_scale) = (None, None);

    let inputs = ScaleInputs {
        cli_scale,
        winit_x11_scale_factor: env_string("WINIT_X11_SCALE_FACTOR"),
        winit_hidpi_factor: env_string("WINIT_HIDPI_FACTOR"),
        gdk_scale: env_string("GDK_SCALE"),
        gdk_dpi_scale: env_string("GDK_DPI_SCALE"),
        qt_scale_factor: env_string("QT_SCALE_FACTOR"),
        is_x11,
        xsettings_scale,
        xft_dpi_scale,
    };
    let decision = decide_x11_scale(&inputs);
    if let Some(value) = &decision.set_env {
        // SAFETY: called at the very start of `main`, before the tokio runtime or any other
        // thread exists and before winit/eframe read the environment.
        unsafe {
            std::env::set_var("WINIT_X11_SCALE_FACTOR", value);
        }
    }
    decision
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scale_arguments() {
        assert_eq!(parse_scale_arg("1"), Ok(1.0));
        assert_eq!(parse_scale_arg("1.5"), Ok(1.5));
        assert_eq!(parse_scale_arg(" 2 "), Ok(2.0));
        assert!(parse_scale_arg("0").is_err());
        assert!(parse_scale_arg("-1").is_err());
        assert!(parse_scale_arg("nan").is_err());
        assert!(parse_scale_arg("inf").is_err());
        assert!(parse_scale_arg("abc").is_err());
        assert!(parse_scale_arg("9").is_err());
    }

    fn x11() -> ScaleInputs {
        ScaleInputs {
            is_x11: true,
            ..Default::default()
        }
    }

    #[test]
    fn defaults_to_one_without_explicit_desktop_scale() {
        let d = decide_x11_scale(&x11());
        assert_eq!(d.set_env.as_deref(), Some("1"));
    }

    #[test]
    fn cli_scale_wins_over_everything() {
        let mut i = x11();
        i.cli_scale = Some(1.25);
        i.winit_x11_scale_factor = Some("2".into());
        i.xsettings_scale = Some(1.5);
        assert_eq!(decide_x11_scale(&i).set_env.as_deref(), Some("1.25"));
    }

    #[test]
    fn respects_user_winit_override() {
        let mut i = x11();
        i.winit_x11_scale_factor = Some("randr".into());
        assert_eq!(decide_x11_scale(&i).set_env, None);
        i.winit_x11_scale_factor = Some("2".into());
        assert_eq!(decide_x11_scale(&i).set_env, None);
    }

    #[test]
    fn respects_gdk_and_qt_scale() {
        let mut i = x11();
        i.gdk_scale = Some("2".into());
        assert_eq!(decide_x11_scale(&i).set_env.as_deref(), Some("2"));
        i.gdk_dpi_scale = Some("1.25".into());
        assert_eq!(decide_x11_scale(&i).set_env.as_deref(), Some("2.5"));

        let mut i = x11();
        i.qt_scale_factor = Some("1.5".into());
        assert_eq!(decide_x11_scale(&i).set_env.as_deref(), Some("1.5"));

        // GDK_SCALE=0 is not a valid scale; fall through to the default.
        let mut i = x11();
        i.gdk_scale = Some("0".into());
        assert_eq!(decide_x11_scale(&i).set_env.as_deref(), Some("1"));
    }

    #[test]
    fn respects_desktop_dpi_settings() {
        let mut i = x11();
        i.xsettings_scale = Some(2.0);
        assert_eq!(decide_x11_scale(&i).set_env, None);

        let mut i = x11();
        i.xft_dpi_scale = Some(1.5);
        assert_eq!(decide_x11_scale(&i).set_env, None);
    }

    #[test]
    fn leaves_non_x11_alone_unless_cli_scale() {
        let i = ScaleInputs::default();
        assert_eq!(decide_x11_scale(&i).set_env, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_xsettings_dpi() {
        fn setting_int(out: &mut Vec<u8>, name: &[u8], value: i32) {
            out.push(0);
            out.push(0);
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(name);
            out.extend(std::iter::repeat_n(0, (4 - name.len() % 4) % 4));
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        let mut data = vec![b'l', 0, 0, 0, 0, 0, 0, 0];
        data.extend_from_slice(&2i32.to_le_bytes());
        setting_int(&mut data, b"Xft/Hinting", 1);
        setting_int(&mut data, b"Xft/DPI", 144 * 1024);
        assert_eq!(xsettings_dpi(&data), Some(144.0));

        let mut none = vec![b'l', 0, 0, 0, 0, 0, 0, 0];
        none.extend_from_slice(&1i32.to_le_bytes());
        setting_int(&mut none, b"Xft/Hinting", 1);
        assert_eq!(xsettings_dpi(&none), None);
        assert_eq!(xsettings_dpi(&[]), None);
        assert_eq!(xsettings_dpi(&[b'l', 0, 0]), None);
    }
}
