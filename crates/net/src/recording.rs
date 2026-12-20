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
        let file = File::create(&path)
            .with_context(|| format!("create recording {}", path.display()))?;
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
