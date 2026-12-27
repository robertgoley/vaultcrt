//! Asciinema v2 (`.cast`) session recorder.
//!
//! Adapted from Cuty-SSH (`src/terminal/recording.rs`, commit `c554962`, MIT).

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};
use jiff::Timestamp;
use serde::Serialize;

#[derive(Serialize)]
struct CastHeader<'a> {
    version: u8,
    width: u16,
    height: u16,
    timestamp: i64,
    title: &'a str,
}

/// Streams terminal output events to an asciinema v2 `.cast` file.
///
/// Recordings always contain the raw terminal stream (escape sequences included);
/// the plain-text log "Strip ANSI" option never applies to `.cast` files.
pub struct CastRecorder {
    path: PathBuf,
    writer: BufWriter<File>,
    started: Instant,
    last_size: (u16, u16),
}

impl CastRecorder {
    /// Creates (truncates) the recording with owner-only `0600` permissions on Unix and
    /// writes the v2 header line.
    pub fn start(path: impl AsRef<Path>, title: &str, width: u16, height: u16) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create recording directory {}", parent.display()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Recordings contain raw terminal output: owner-only (0600).
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .with_context(|| format!("create recording {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("set 0600 permissions on {}", path.display()))?;
        }
        let mut writer = BufWriter::new(file);
        let header = CastHeader {
            version: 2,
            width: width.max(1),
            height: height.max(1),
            timestamp: Timestamp::now().as_second(),
            title,
        };
        serde_json::to_writer(&mut writer, &header)?;
        writeln!(writer)?;
        writer.flush()?;
        Ok(Self {
            path,
            writer,
            started: Instant::now(),
            last_size: (header.width, header.height),
        })
    }

    fn elapsed(&self) -> f64 {
        // Round to microseconds so event lines stay short and readable.
        (self.started.elapsed().as_secs_f64() * 1_000_000.0).round() / 1_000_000.0
    }

    /// Appends an output event `[elapsed, "o", data]` with the raw bytes (lossy UTF-8).
    pub fn record_output(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let elapsed = self.elapsed();
        let text = String::from_utf8_lossy(bytes);
        let event = (elapsed, "o", text.as_ref());
        serde_json::to_writer(&mut self.writer, &event)?;
        writeln!(self.writer)?;
        self.writer.flush()?;
        Ok(())
    }

    /// Appends a resize event `[elapsed, "r", "COLSxROWS"]` when the size changed.
    pub fn record_resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        let size = (cols.max(1), rows.max(1));
        if size == self.last_size {
            return Ok(());
        }
        self.last_size = size;
        let elapsed = self.elapsed();
        let dims = format!("{}x{}", size.0, size.1);
        let event = (elapsed, "r", dims.as_str());
        serde_json::to_writer(&mut self.writer, &event)?;
        writeln!(self.writer)?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush().map_err(Into::into)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Shared, dynamically toggleable `.cast` recorder slot attached to a terminal tab's
/// output sink. Writes are serialized so output and resize events never interleave.
#[derive(Default)]
pub struct CastRecorderSlot {
    inner: parking_lot::Mutex<Option<CastRecorder>>,
}

impl CastRecorderSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts recording to `path` (stopping any previous recording first).
    pub fn start(
        &self,
        path: impl AsRef<Path>,
        title: &str,
        width: u16,
        height: u16,
    ) -> Result<PathBuf> {
        let recorder = CastRecorder::start(path, title, width, height)?;
        let out = recorder.path().to_path_buf();
        let prev = self.inner.lock().replace(recorder);
        drop(prev);
        Ok(out)
    }

    /// Stops recording, flushing and closing the file. Returns the finished path.
    pub fn stop(&self) -> Option<PathBuf> {
        let mut prev = self.inner.lock().take()?;
        let _ = prev.flush();
        Some(prev.path.clone())
    }

    /// Records raw output bytes when a recording is active.
    pub fn write(&self, bytes: &[u8]) {
        if let Some(rec) = self.inner.lock().as_mut() {
            let _ = rec.record_output(bytes);
        }
    }

    /// Records a terminal resize when a recording is active.
    pub fn resize(&self, cols: u16, rows: u16) {
        if let Some(rec) = self.inner.lock().as_mut() {
            let _ = rec.record_resize(cols, rows);
        }
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().is_some()
    }

    pub fn active_path(&self) -> Option<PathBuf> {
        self.inner.lock().as_ref().map(|r| r.path.clone())
    }
}

use std::fs::OpenOptions;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;

use jiff::ZonedDateTime;
use parking_lot::Mutex;

enum LogCmd {
    Data(Vec<u8>),
    Flush,
    Stop,
}

/// Non-blocking buffered session log writer backed by a dedicated writer thread.
pub struct SessionLogWriter {
    path: PathBuf,
    tx: Sender<LogCmd>,
    thread: Option<JoinHandle<()>>,
}

impl SessionLogWriter {
    pub fn start(
        path: impl AsRef<Path>,
        append: bool,
        timestamp_lines: bool,
        strip_ansi: bool,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create log directory {}", parent.display()))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Session logs can contain sensitive terminal output: owner-only (0600).
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .with_context(|| format!("open session log {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Tighten pre-existing log files that were created with a wider mode.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("set 0600 permissions on {}", path.display()))?;
        }
        let mut writer = BufWriter::new(file);
        let (tx, rx) = mpsc::channel::<LogCmd>();
        let thread = std::thread::Builder::new()
            .name("vaultcrt-session-log".into())
            .spawn(move || {
                let mut at_line_start = true;
                let mut stripper = AnsiStripper::default();
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        LogCmd::Data(bytes) => {
                            let stripped;
                            let bytes: &[u8] = if strip_ansi {
                                stripped = stripper.strip(&bytes);
                                &stripped
                            } else {
                                &bytes
                            };
                            if bytes.is_empty() {
                                continue;
                            }
                            if timestamp_lines {
                                write_timestamped(&mut writer, bytes, &mut at_line_start);
                            } else {
                                let _ = writer.write_all(bytes);
                            }
                            let _ = writer.flush();
                        }
                        LogCmd::Flush => {
                            let _ = writer.flush();
                        }
                        LogCmd::Stop => {
                            let _ = writer.flush();
                            break;
                        }
                    }
                }
                let _ = writer.flush();
            })
            .context("spawn session log writer thread")?;
        Ok(Self {
            path,
            tx,
            thread: Some(thread),
        })
    }

    pub fn write(&self, bytes: &[u8]) {
        if !bytes.is_empty() {
            let _ = self.tx.send(LogCmd::Data(bytes.to_vec()));
        }
    }

    pub fn flush(&self) {
        let _ = self.tx.send(LogCmd::Flush);
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(mut self) {
        let _ = self.tx.send(LogCmd::Stop);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SessionLogWriter {
    fn drop(&mut self) {
        let _ = self.tx.send(LogCmd::Stop);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn write_timestamped(writer: &mut BufWriter<File>, bytes: &[u8], at_line_start: &mut bool) {
    let stamp = ZonedDateTime::now()
        .strftime("[%Y-%m-%d %H:%M:%S] ")
        .to_string();
    for &b in bytes {
        if *at_line_start {
            let _ = writer.write_all(stamp.as_bytes());
            *at_line_start = false;
        }
        let _ = writer.write_all(&[b]);
        if b == b'\n' {
            *at_line_start = true;
        }
    }
}

/// Shared, dynamically toggleable log writer slot attached to a terminal tab's output sink.
#[derive(Default)]
pub struct SessionLogSlot {
    inner: Mutex<Option<SessionLogWriter>>,
}

impl SessionLogSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts logging to path (stopping any previous logger first).
    pub fn start(
        &self,
        path: impl AsRef<Path>,
        append: bool,
        timestamp_lines: bool,
        strip_ansi: bool,
    ) -> Result<PathBuf> {
        let writer = SessionLogWriter::start(path, append, timestamp_lines, strip_ansi)?;
        let out = writer.path().to_path_buf();
        let prev = self.inner.lock().replace(writer);
        drop(prev);
        Ok(out)
    }

    /// Stops logging and flushes/joins the background writer thread.
    pub fn stop(&self) -> Option<PathBuf> {
        let prev = self.inner.lock().take();
        prev.map(|w| {
            let p = w.path().to_path_buf();
            w.stop();
            p
        })
    }

    /// Non-blocking write called from the terminal output sink.
    pub fn write(&self, bytes: &[u8]) {
        if let Some(ref w) = *self.inner.lock() {
            w.write(bytes);
        }
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().is_some()
    }

    pub fn active_path(&self) -> Option<PathBuf> {
        self.inner.lock().as_ref().map(|w| w.path().to_path_buf())
    }
}

/// Streaming ANSI / VT escape-sequence stripper for plain-text session logs.
///
/// Removes CSI sequences (ESC [ ... final, or 8-bit CSI 0x9B), OSC / DCS / SOS / PM / APC
/// strings (terminated by BEL or ST), charset designations (ESC ( B etc.), and other ESC
/// sequences, including sequences split across writes. Keeps printable text, UTF-8 bytes,
/// newlines, carriage returns, tabs, backspaces, and bells.
#[derive(Debug, Default)]
pub struct AnsiStripper {
    state: StripState,
    /// For string sequences: saw ESC, waiting for the backslash of ST.
    string_esc: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StripState {
    #[default]
    Ground,
    Esc,
    EscIntermediate,
    Csi,
    String,
}

impl AnsiStripper {
    pub fn strip(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        for &b in bytes {
            self.step(b, &mut out);
        }
        out
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        use StripState::*;
        self.state = match self.state {
            Ground => match b {
                0x1b => Esc,
                0x9b => Csi,
                0x9d | 0x90 | 0x98 | 0x9e | 0x9f => {
                    self.string_esc = false;
                    String
                }
                _ => {
                    out.push(b);
                    Ground
                }
            },
            Esc => match b {
                b'[' => Csi,
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    self.string_esc = false;
                    String
                }
                0x20..=0x2f => EscIntermediate,
                0x1b => Esc,
                _ => Ground,
            },
            EscIntermediate => match b {
                0x20..=0x2f => EscIntermediate,
                0x1b => Esc,
                _ => Ground,
            },
            Csi => match b {
                0x40..=0x7e => Ground,
                0x1b => Esc,
                _ => Csi,
            },
            String => {
                if self.string_esc {
                    self.string_esc = false;
                    if b == b'\\' {
                        Ground
                    } else if b == 0x1b {
                        self.string_esc = true;
                        String
                    } else {
                        String
                    }
                } else if b == 0x07 || b == 0x9c {
                    Ground
                } else if b == 0x1b {
                    self.string_esc = true;
                    String
                } else {
                    String
                }
            }
        };
    }
}

/// Strips escape sequences from a complete byte slice (stateless convenience).
pub fn strip_ansi(bytes: &[u8]) -> Vec<u8> {
    AnsiStripper::default().strip(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_log_overwrite_append_and_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("sess.log");

        let slot = SessionLogSlot::new();
        assert!(!slot.is_active());
        slot.start(&path, false, false, false).unwrap();
        assert!(slot.is_active());
        slot.write(b"first line\n");
        slot.stop();
        assert!(!slot.is_active());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first line\n");

        // Append mode keeps previous contents and adds timestamps per line across chunks.
        slot.start(&path, true, true, false).unwrap();
        slot.write(b"hello ");
        slot.write(b"world\nsecond\n");
        slot.stop();

        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "got: {text:?}");
        assert_eq!(lines[0], "first line");
        assert!(
            lines[1].starts_with('[') && lines[1].ends_with("] hello world"),
            "line1: {}",
            lines[1]
        );
        assert!(
            lines[2].starts_with('[') && lines[2].ends_with("] second"),
            "line2: {}",
            lines[2]
        );

        // Overwrite mode truncates existing file.
        slot.start(&path, false, false, false).unwrap();
        slot.write(b"fresh\n");
        slot.stop();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "fresh\n");
    }

    #[test]
    fn ansi_stripper_removes_csi_osc_and_esc_sequences() {
        let s = |b: &[u8]| String::from_utf8(strip_ansi(b)).unwrap();
        assert_eq!(s(b"\x1b[31mred\x1b[0m plain\n"), "red plain\n");
        assert_eq!(s(b"\x1b[1;32;40mgreen\x1b[m\r\n"), "green\r\n");
        assert_eq!(s(b"\x1b]0;window title\x07prompt$ "), "prompt$ ");
        assert_eq!(s(b"\x1b]2;title\x1b\\after"), "after");
        assert_eq!(s(b"\x1b(Bascii\x1b)0"), "ascii");
        assert_eq!(s(b"\x1b7saved\x1b8\x1b=\x1bM"), "saved");
        assert_eq!(s(b"\x9b31mred\x9b0m"), "red");
        assert_eq!(s(b"\x1b[?25lhidden cursor\x1b[?25h"), "hidden cursor");
        assert_eq!(s(b"\x1b[2J\x1b[Hclear"), "clear");
        assert_eq!(
            s("\x1b[33mutf8 \u{e9}\u{4e2d}\x1b[0m\n".as_bytes()),
            "utf8 \u{e9}\u{4e2d}\n"
        );
        assert_eq!(
            s(b"tabs\tand\x08back\x07bell\n"),
            "tabs\tand\x08back\x07bell\n"
        );
        assert_eq!(s(b"no escapes at all\n"), "no escapes at all\n");
        // DCS string terminated by ST.
        assert_eq!(s(b"\x1bP1$r0m\x1b\\ok"), "ok");
    }

    #[test]
    fn ansi_stripper_handles_sequences_split_across_chunks() {
        let mut st = AnsiStripper::default();
        let mut out = Vec::new();
        for chunk in [
            &b"a\x1b"[..],
            &b"[3"[..],
            &b"1mred\x1b]0;ti"[..],
            &b"tle\x1b"[..],
            &b"\\b\x1b"[..],
            &b"(B\n"[..],
        ] {
            out.extend(st.strip(chunk));
        }
        assert_eq!(String::from_utf8(out).unwrap(), "aredb\n");
    }

    #[test]
    fn session_log_strips_ansi_when_enabled_and_keeps_raw_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let stripped = dir.path().join("stripped.log");
        let raw = dir.path().join("raw.log");
        let data = b"\x1b[31mred\x1b[0m\n\x1b]0;title\x07line2\n";

        let slot = SessionLogSlot::new();
        slot.start(&stripped, false, true, true).unwrap();
        slot.write(&data[..5]);
        slot.write(&data[5..]);
        slot.stop();
        let text = std::fs::read_to_string(&stripped).unwrap();
        assert!(!text.contains('\x1b'), "{text:?}");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert!(lines[0].ends_with("] red"), "{text:?}");
        assert!(lines[1].ends_with("] line2"), "{text:?}");

        slot.start(&raw, false, false, false).unwrap();
        slot.write(data);
        slot.stop();
        assert_eq!(std::fs::read(&raw).unwrap(), data);
    }

    #[cfg(unix)]
    #[test]
    fn session_log_files_are_created_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("perm.log");
        let slot = SessionLogSlot::new();
        slot.start(&path, false, false, true).unwrap();
        slot.write(b"secret output\n");
        slot.stop();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new session log should be 0600");

        // A pre-existing world-readable log is tightened on open.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        slot.start(&path, true, false, true).unwrap();
        slot.stop();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "existing session log should be tightened to 0600"
        );
    }

    #[test]
    fn cast_recording_writes_valid_v2_header_output_and_resize_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("sess.cast");
        let slot = CastRecorderSlot::new();
        assert!(!slot.is_active());
        slot.start(&path, "Prod \"web\" 01", 100, 30).unwrap();
        assert!(slot.is_active());
        assert_eq!(slot.active_path().as_deref(), Some(path.as_path()));
        slot.write(b"hello\\r\\n");
        slot.write(b"");
        slot.resize(100, 30); // unchanged: no event
        slot.resize(120, 40);
        slot.write("caf\u{e9} \\u{4e2d}\\n".as_bytes());
        assert_eq!(slot.stop().as_deref(), Some(path.as_path()));
        assert!(!slot.is_active());
        assert!(slot.stop().is_none());

        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        let header: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 100);
        assert_eq!(header["height"], 30);
        assert_eq!(header["title"], "Prod \"web\" 01");
        assert!(header["timestamp"].as_i64().unwrap() > 1_600_000_000);

        let mut prev = -1.0;
        let mut events = Vec::new();
        for line in &lines[1..] {
            let ev: serde_json::Value = serde_json::from_str(line).unwrap();
            let arr = ev.as_array().unwrap();
            assert_eq!(arr.len(), 3);
            let t = arr[0].as_f64().unwrap();
            assert!(t >= prev && t >= 0.0, "elapsed times must be monotonic");
            prev = t;
            events.push((
                arr[1].as_str().unwrap().to_string(),
                arr[2].as_str().unwrap().to_string(),
            ));
        }
        assert_eq!(events[0], ("o".into(), "hello\\r\\n".into()));
        assert_eq!(events[1], ("r".into(), "120x40".into()));
        assert_eq!(events[2], ("o".into(), "caf\u{e9} \\u{4e2d}\\n".into()));
    }

    #[test]
    fn cast_recording_keeps_raw_ansi_sequences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raw.cast");
        let data = b"\x1b[31mred\x1b[0m\r\n\x1b]0;title\x07\x1b[2J";
        let slot = CastRecorderSlot::new();
        slot.start(&path, "raw", 80, 24).unwrap();
        slot.write(&data[..4]);
        slot.write(&data[4..]);
        slot.stop();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut joined = String::new();
        for line in text.lines().skip(1) {
            let ev: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(ev[1], "o");
            joined.push_str(ev[2].as_str().unwrap());
        }
        assert_eq!(joined.as_bytes(), data);
        assert!(joined.contains('\x1b'));
    }

    #[cfg(unix)]
    #[test]
    fn cast_recordings_are_created_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("perm.cast");
        let slot = CastRecorderSlot::new();
        slot.start(&path, "perm", 80, 24).unwrap();
        slot.write(b"secret\n");
        slot.stop();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new .cast recording should be 0600");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        slot.start(&path, "perm", 80, 24).unwrap();
        slot.stop();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing .cast should be tightened to 0600");
    }
}
