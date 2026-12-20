//! Asciinema v2 (`.cast`) session recorder.
//!
//! Adapted from Cuty-SSH (`src/terminal/recording.rs`, commit `c554962`, MIT).

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};
use chrono::Utc;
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
pub struct CastRecorder {
    path: PathBuf,
    writer: BufWriter<File>,
    started: Instant,
}

impl CastRecorder {
    pub fn start(path: impl AsRef<Path>, title: &str, width: u16, height: u16) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file =
            File::create(&path).with_context(|| format!("create recording {}", path.display()))?;
        let mut writer = BufWriter::new(file);
        let header = CastHeader {
            version: 2,
            width,
            height,
            timestamp: Utc::now().timestamp(),
            title,
        };
        serde_json::to_writer(&mut writer, &header)?;
        writeln!(writer)?;
        writer.flush()?;
        Ok(Self {
            path,
            writer,
            started: Instant::now(),
        })
    }

    pub fn record_output(&mut self, bytes: &[u8]) -> Result<()> {
        let elapsed = self.started.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(bytes);
        let event = (elapsed, "o", text.as_ref());
        serde_json::to_writer(&mut self.writer, &event)?;
        writeln!(self.writer)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush().map_err(Into::into)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

use std::fs::OpenOptions;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;

use chrono::Local;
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
    pub fn start(path: impl AsRef<Path>, append: bool, timestamp_lines: bool) -> Result<Self> {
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
        let file = opts
            .open(&path)
            .with_context(|| format!("open session log {}", path.display()))?;
        let mut writer = BufWriter::new(file);
        let (tx, rx) = mpsc::channel::<LogCmd>();
        let thread = std::thread::Builder::new()
            .name("vaultcrt-session-log".into())
            .spawn(move || {
                let mut at_line_start = true;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        LogCmd::Data(bytes) => {
                            if timestamp_lines {
                                write_timestamped(&mut writer, &bytes, &mut at_line_start);
                            } else {
                                let _ = writer.write_all(&bytes);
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
    let stamp = Local::now().format("[%Y-%m-%d %H:%M:%S] ").to_string();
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
    ) -> Result<PathBuf> {
        let writer = SessionLogWriter::start(path, append, timestamp_lines)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_log_overwrite_append_and_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("sess.log");

        let slot = SessionLogSlot::new();
        assert!(!slot.is_active());
        slot.start(&path, false, false).unwrap();
        assert!(slot.is_active());
        slot.write(b"first line\n");
        slot.stop();
        assert!(!slot.is_active());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first line\n");

        // Append mode keeps previous contents and adds timestamps per line across chunks.
        slot.start(&path, true, true).unwrap();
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
        slot.start(&path, false, false).unwrap();
        slot.write(b"fresh\n");
        slot.stop();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "fresh\n");
    }
}
