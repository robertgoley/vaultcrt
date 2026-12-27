//! Queued, cancellable SFTP transfers with progress, recursive folders, and overwrite prompts.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::entry::{remote_join, remote_name};
use super::remote::{describe, is_safe_entry_name, random_suffix};

/// Maximum folder nesting followed by recursive transfers.
pub const MAX_TRANSFER_DEPTH: usize = 32;

const CHUNK: usize = 64 * 1024;

/// Builds the local path for downloading the remote entry `remote_name` into `base_dir`.
///
/// `remote_name` comes from the server, so it must be a single safe filename (see
/// [`super::remote::is_safe_entry_name`]): no `..`, path separators, NUL, or Windows drive
/// prefix, any of which could make `Path::join` escape or replace `base_dir`. As defense in
/// depth the joined path is also checked to be exactly `base_dir` plus one normal component.
pub fn safe_local_download_path(base_dir: &Path, remote_name: &str) -> Result<PathBuf, String> {
    if !is_safe_entry_name(remote_name) {
        return Err(format!(
            "Refusing to download {remote_name:?}: the remote filename is not a safe local file name"
        ));
    }
    let joined = base_dir.join(remote_name);
    let escapes = || {
        format!(
            "Refusing to download {remote_name:?}: the destination would leave {}",
            base_dir.display()
        )
    };
    if joined.parent() != Some(base_dir) {
        return Err(escapes());
    }
    if joined.file_name() != Some(std::ffi::OsStr::new(remote_name)) {
        return Err(escapes());
    }
    let mut rest = joined.components();
    for base in base_dir.components() {
        if rest.next() != Some(base) {
            return Err(escapes());
        }
    }
    match (rest.next(), rest.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(joined),
        _ => Err(escapes()),
    }
}

/// One top-level item to transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferRoot {
    /// Upload a local file or folder into the remote directory, keeping its own name.
    Upload { local: PathBuf, remote_dir: String },
    /// Download a remote file or folder into the local directory, keeping its own name.
    Download { remote: String, local_dir: PathBuf },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

/// The user's answer to an overwrite prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverwriteDecision {
    Overwrite,
    Skip,
    /// Stop the whole transfer (partial file of the current item is removed).
    Cancel,
}

/// An overwrite question waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverwritePrompt {
    pub direction: Direction,
    /// Destination that already exists.
    pub destination: String,
}

/// Live progress of a transfer queue.
#[derive(Clone, Debug, Default)]
pub struct TransferProgress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub current: String,
    pub finished: bool,
}

/// Result of a finished transfer queue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferSummary {
    pub uploaded: usize,
    pub downloaded: usize,
    pub skipped: usize,
    pub cancelled: bool,
    /// Skipped symlinks, unsafe names, depth limits, and per-item errors.
    pub notes: Vec<String>,
}

impl TransferSummary {
    pub fn message(&self) -> String {
        let mut parts = Vec::new();
        if self.uploaded > 0 {
            parts.push(format!("uploaded {}", self.uploaded));
        }
        if self.downloaded > 0 {
            parts.push(format!("downloaded {}", self.downloaded));
        }
        if self.skipped > 0 {
            parts.push(format!("skipped {}", self.skipped));
        }
        let body = if parts.is_empty() {
            "nothing transferred".to_string()
        } else {
            parts.join(", ")
        };
        let mut msg = if self.cancelled {
            format!("Transfer cancelled: {body}")
        } else {
            format!("Transfer finished: {body}")
        };
        if !self.notes.is_empty() {
            let shown: Vec<&str> = self.notes.iter().take(3).map(String::as_str).collect();
            msg.push_str(". ");
            msg.push_str(&shown.join("; "));
            if self.notes.len() > 3 {
                msg.push_str(&format!(" (+{} more)", self.notes.len() - 3));
            }
        }
        msg
    }
}

/// Shared control and progress for one running transfer queue.
#[derive(Default)]
pub struct TransferControl {
    cancel: AtomicBool,
    progress: Mutex<TransferProgress>,
    prompt: Mutex<Option<OverwritePrompt>>,
    decision: Mutex<Option<(OverwriteDecision, bool)>>,
    notify: tokio::sync::Notify,
}

pub type SharedTransfer = Arc<TransferControl>;

impl TransferControl {
    pub fn new() -> SharedTransfer {
        Arc::new(Self::default())
    }

    /// Requests cancellation of the current item and the rest of the queue.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn progress(&self) -> TransferProgress {
        self.progress.lock().clone()
    }

    /// The overwrite question currently waiting for an answer, if any.
    pub fn pending_prompt(&self) -> Option<OverwritePrompt> {
        self.prompt.lock().clone()
    }

    /// Answers the pending overwrite question. `apply_to_all` reuses the answer for later
    /// conflicts in the same queue (not for Cancel).
    pub fn answer(&self, decision: OverwriteDecision, apply_to_all: bool) {
        *self.decision.lock() = Some((decision, apply_to_all));
        self.notify.notify_waiters();
    }

    fn add_done(&self, n: u64) {
        self.progress.lock().bytes_done += n;
    }

    fn set_current(&self, name: &str) {
        self.progress.lock().current = name.to_string();
    }

    fn file_done(&self) {
        self.progress.lock().files_done += 1;
    }
}

#[derive(Debug)]
enum StepError {
    Cancelled,
    Failed(String),
}

impl From<String> for StepError {
    fn from(s: String) -> Self {
        StepError::Failed(s)
    }
}

type StepResult<T> = Result<T, StepError>;

#[derive(Clone, Debug)]
enum Node {
    Dir { local: PathBuf, remote: String },
    File { local: PathBuf, remote: String },
}

struct Planner<'a> {
    sftp: &'a SftpSession,
    direction: Direction,
    nodes: Vec<Node>,
    notes: Vec<String>,
    skipped: usize,
    bytes: u64,
    files: usize,
}

fn local_name(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
}

/// Longest file name component most filesystems accept (bytes on Unix, UTF-16 units on
/// Windows; a UTF-8 name never has more UTF-16 units than bytes).
pub(crate) const MAX_NAME_BYTES: usize = 255;

/// Builds a hidden sibling name `.{name}{marker}{suffix}`, shortening `name` (on a character
/// boundary) when the result would exceed [`MAX_NAME_BYTES`]. The marker and random suffix
/// are always kept, so the name stays recognizable and unique.
pub(crate) fn bounded_sibling_name(name: &str, marker: &str, suffix: &str) -> String {
    let overhead = 1 + marker.len() + suffix.len();
    let budget = MAX_NAME_BYTES.saturating_sub(overhead);
    let mut end = name.len().min(budget);
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    format!(".{}{marker}{suffix}", &name[..end])
}

fn part_name(name: &str) -> String {
    bounded_sibling_name(name, ".vaultcrt-part-", &random_suffix())
}

impl Planner<'_> {
    fn skip(&mut self, note: String) {
        self.skipped += 1;
        self.notes.push(note);
    }

    async fn plan_upload(
        &mut self,
        local: &Path,
        remote_dir: &str,
        depth: usize,
    ) -> StepResult<()> {
        let meta = match tokio::fs::symlink_metadata(local).await {
            Ok(m) => m,
            Err(e) => {
                self.skip(format!("{}: {e}", local.display()));
                return Ok(());
            }
        };
        let mut meta = meta;
        if meta.file_type().is_symlink() {
            // Symlinks inside folders are never followed. A symlink the user selected
            // directly is followed once, like the earlier single-file upload: its target's
            // contents are uploaded under the symlink's own name.
            if depth != 0 {
                self.skip(format!("Skipped symlink {}", local.display()));
                return Ok(());
            }
            meta = match tokio::fs::metadata(local).await {
                Ok(m) => m,
                Err(e) => {
                    self.skip(format!(
                        "Skipped symlink {}: cannot read its target: {e}",
                        local.display()
                    ));
                    return Ok(());
                }
            };
            if meta.is_dir() {
                self.skip(format!(
                    "Skipped symlink {}: it points to a folder",
                    local.display()
                ));
                return Ok(());
            }
        }
        let Some(name) = local_name(local) else {
            self.skip(format!(
                "Skipped {}: the name is not valid UTF-8",
                local.display()
            ));
            return Ok(());
        };
        if name == "." || name == ".." || name.contains(['/', '\0']) {
            self.skip(format!("Skipped {}: unsafe name", local.display()));
            return Ok(());
        }
        let remote = remote_join(remote_dir, &name);
        if meta.is_dir() {
            if depth >= MAX_TRANSFER_DEPTH {
                self.skip(format!(
                    "Skipped {}: deeper than {MAX_TRANSFER_DEPTH} folders",
                    local.display()
                ));
                return Ok(());
            }
            self.nodes.push(Node::Dir {
                local: local.to_path_buf(),
                remote: remote.clone(),
            });
            Box::pin(self.expand_dir(local, &remote, depth)).await?;
        } else if meta.is_file() {
            self.bytes += meta.len();
            self.files += 1;
            self.nodes.push(Node::File {
                local: local.to_path_buf(),
                remote,
            });
        } else {
            self.skip(format!("Skipped {}: not a regular file", local.display()));
        }
        Ok(())
    }

    async fn plan_download(
        &mut self,
        remote: &str,
        local_dir: &Path,
        depth: usize,
    ) -> StepResult<()> {
        let name = remote_name(remote).to_string();
        let local = match safe_local_download_path(local_dir, &name) {
            Ok(p) => p,
            Err(e) => {
                self.skip(e);
                return Ok(());
            }
        };
        let meta = match self.sftp.symlink_metadata(remote).await {
            Ok(m) => m,
            Err(e) => {
                self.skip(format!("{remote}: {}", describe(&e)));
                return Ok(());
            }
        };
        match meta.file_type() {
            FileType::Symlink if depth != 0 => self.skip(format!("Skipped symlink {remote}")),
            FileType::Symlink => {
                // A directly selected symlink is followed, like the earlier single-file
                // download, and saved under the symlink's own name.
                match self.sftp.metadata(remote).await {
                    Ok(target) if target.file_type() == FileType::File => {
                        self.bytes += target.size.unwrap_or(0);
                        self.files += 1;
                        self.nodes.push(Node::File {
                            local,
                            remote: remote.to_string(),
                        });
                    }
                    Ok(target) if target.file_type() == FileType::Dir => {
                        self.skip(format!("Skipped symlink {remote}: it points to a folder"))
                    }
                    Ok(_) => self.skip(format!(
                        "Skipped symlink {remote}: it does not point to a regular file"
                    )),
                    Err(e) => self.skip(format!(
                        "Skipped symlink {remote}: cannot read its target: {}",
                        describe(&e)
                    )),
                }
            }
            FileType::Dir => {
                if depth >= MAX_TRANSFER_DEPTH {
                    self.skip(format!(
                        "Skipped {remote}: deeper than {MAX_TRANSFER_DEPTH} folders"
                    ));
                } else {
                    self.nodes.push(Node::Dir {
                        local: local.clone(),
                        remote: remote.to_string(),
                    });
                    Box::pin(self.expand_dir(&local, remote, depth)).await?;
                }
            }
            FileType::File => {
                let size = meta.size.unwrap_or(0);
                self.bytes += size;
                self.files += 1;
                self.nodes.push(Node::File {
                    local,
                    remote: remote.to_string(),
                });
            }
            _ => self.skip(format!("Skipped {remote}: not a regular file")),
        }
        Ok(())
    }

    /// Expands a planned directory into its children (listed when the directory is reached,
    /// so cancellation during planning of huge trees is still responsive).
    async fn expand_dir(&mut self, local: &Path, remote: &str, depth: usize) -> StepResult<()> {
        match self.direction {
            Direction::Upload => {
                let mut rd = tokio::fs::read_dir(local)
                    .await
                    .map_err(|e| format!("read local {}: {e}", local.display()))?;
                let mut children = Vec::new();
                while let Some(entry) = rd
                    .next_entry()
                    .await
                    .map_err(|e| format!("read local {}: {e}", local.display()))?
                {
                    children.push(entry.path());
                }
                children.sort();
                for child in children {
                    self.plan_upload(&child, remote, depth + 1).await?;
                }
            }
            Direction::Download => {
                let entries = self
                    .sftp
                    .read_dir(remote)
                    .await
                    .map_err(|e| format!("list {remote}: {}", describe(&e)))?;
                let mut names: Vec<String> = entries.map(|e| e.file_name()).collect();
                names.sort();
                for name in names {
                    if name.is_empty() || name == "." || name == ".." {
                        continue;
                    }
                    // Unsafe names (separators, `..`, drive prefixes) are rejected by
                    // safe_local_download_path inside plan_download.
                    let child = remote_join(remote, &name);
                    self.plan_download(&child, local, depth + 1).await?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Existing {
    None,
    File,
    Dir,
    Symlink,
    Other,
}

async fn local_existing(path: &Path) -> Existing {
    match tokio::fs::symlink_metadata(path).await {
        Err(_) => Existing::None,
        Ok(m) if m.file_type().is_symlink() => Existing::Symlink,
        Ok(m) if m.is_dir() => Existing::Dir,
        Ok(m) if m.is_file() => Existing::File,
        Ok(_) => Existing::Other,
    }
}

async fn remote_existing(sftp: &SftpSession, path: &str) -> Existing {
    match sftp.symlink_metadata(path).await {
        Err(_) => Existing::None,
        Ok(m) => match m.file_type() {
            FileType::Symlink => Existing::Symlink,
            FileType::Dir => Existing::Dir,
            FileType::File => Existing::File,
            _ => Existing::Other,
        },
    }
}

struct Runner<'a> {
    sftp: &'a SftpSession,
    control: &'a TransferControl,
    direction: Direction,
    /// Remembered apply-to-all answer.
    all: Option<OverwriteDecision>,
    summary: TransferSummary,
}

/// Moves the finished local temporary file `tmp` onto `dest` with a single rename, which
/// replaces an existing regular file or symlink (the symlink itself, never its target) on
/// Unix and Windows. If the rename fails, `dest` is left as it was and `tmp` is removed.
/// When `dest` is an existing regular file, its permissions are copied to `tmp` first so the
/// replacement keeps them.
async fn place_local_file(tmp: &Path, dest: &Path) -> Result<(), String> {
    if let Ok(meta) = tokio::fs::symlink_metadata(dest).await
        && meta.is_file()
        && let Err(e) = tokio::fs::set_permissions(tmp, meta.permissions()).await
    {
        let _ = tokio::fs::remove_file(tmp).await;
        return Err(format!("keep permissions of local {}: {e}", dest.display()));
    }
    if let Err(e) = tokio::fs::rename(tmp, dest).await {
        let _ = tokio::fs::remove_file(tmp).await;
        return Err(format!("finish download {}: {e}", dest.display()));
    }
    Ok(())
}

impl Runner<'_> {
    fn check_cancel(&self) -> StepResult<()> {
        if self.control.is_cancelled() {
            Err(StepError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Asks the user (through the shared control) whether to overwrite.
    async fn ask_overwrite(&mut self, destination: String) -> StepResult<bool> {
        if let Some(d) = self.all {
            return Ok(d == OverwriteDecision::Overwrite);
        }
        *self.control.prompt.lock() = Some(OverwritePrompt {
            direction: self.direction,
            destination,
        });
        let (decision, all) = loop {
            let notified = self.control.notify.notified();
            if self.control.is_cancelled() {
                *self.control.prompt.lock() = None;
                return Err(StepError::Cancelled);
            }
            if let Some(d) = self.control.decision.lock().take() {
                break d;
            }
            notified.await;
        };
        *self.control.prompt.lock() = None;
        match decision {
            OverwriteDecision::Cancel => {
                self.control.cancel();
                Err(StepError::Cancelled)
            }
            d => {
                if all {
                    self.all = Some(d);
                }
                Ok(d == OverwriteDecision::Overwrite)
            }
        }
    }

    async fn copy_upload(&self, local: &Path, tmp_remote: &str) -> StepResult<u64> {
        let mut src = tokio::fs::File::open(local)
            .await
            .map_err(|e| format!("open local {}: {e}", local.display()))?;
        let mut dst = self
            .sftp
            .create(tmp_remote)
            .await
            .map_err(|e| format!("create remote {tmp_remote}: {}", describe(&e)))?;
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        loop {
            self.check_cancel()?;
            let n = src
                .read(&mut buf)
                .await
                .map_err(|e| format!("read local {}: {e}", local.display()))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .await
                .map_err(|e| format!("upload {tmp_remote}: {e}"))?;
            total += n as u64;
            self.control.add_done(n as u64);
        }
        dst.shutdown()
            .await
            .map_err(|e| format!("close remote {tmp_remote}: {e}"))?;
        Ok(total)
    }

    async fn copy_download(&self, remote: &str, tmp_local: &Path) -> StepResult<u64> {
        let mut src = self
            .sftp
            .open(remote)
            .await
            .map_err(|e| format!("open remote {remote}: {}", describe(&e)))?;
        let mut dst = tokio::fs::File::create(tmp_local)
            .await
            .map_err(|e| format!("create local {}: {e}", tmp_local.display()))?;
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        loop {
            self.check_cancel()?;
            let n = src
                .read(&mut buf)
                .await
                .map_err(|e| format!("download {remote}: {e}"))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .await
                .map_err(|e| format!("write local {}: {e}", tmp_local.display()))?;
            total += n as u64;
            self.control.add_done(n as u64);
        }
        dst.flush()
            .await
            .map_err(|e| format!("flush local {}: {e}", tmp_local.display()))?;
        Ok(total)
    }

    async fn upload_file(&mut self, local: &Path, remote: &str) -> StepResult<()> {
        self.control.set_current(remote);
        let existing = remote_existing(self.sftp, remote).await;
        match existing {
            Existing::Dir => {
                self.summary.skipped += 1;
                self.summary
                    .notes
                    .push(format!("Skipped {}: a folder exists there", remote));
                return Ok(());
            }
            Existing::File | Existing::Symlink | Existing::Other => {
                if !self.ask_overwrite(remote.to_string()).await? {
                    self.summary.skipped += 1;
                    return Ok(());
                }
            }
            Existing::None => {}
        }
        let parent = super::entry::remote_parent(remote);
        let name = remote_name(remote);
        let tmp = remote_join(&parent, &part_name(name));
        let result = self.copy_upload(local, &tmp).await;
        if let Err(e) = result {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(e);
        }
        // Re-check right before replacing, in case the answer took a while.
        if let Err(e) = self.check_cancel() {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(e);
        }
        let placed = match remote_existing(self.sftp, remote).await {
            Existing::None => self
                .sftp
                .rename(&tmp, remote)
                .await
                .map_err(|e| describe(&e)),
            Existing::File | Existing::Symlink | Existing::Other => {
                // The existing file, or the symlink itself, is moved aside and only deleted
                // once the new file is in place; if placing it fails the original is moved
                // back. The original is never deleted first.
                match super::remote::replace_file(self.sftp, &tmp, remote).await {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(format!(
                        "could not move the existing {remote} aside; it was left unchanged"
                    )),
                    Err(e) => Err(e),
                }
            }
            Existing::Dir => Err(format!("{remote} is a folder")),
        };
        if let Err(e) = placed {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(StepError::Failed(format!("finish upload {remote}: {e}")));
        }
        self.summary.uploaded += 1;
        self.control.file_done();
        Ok(())
    }

    async fn download_file(&mut self, remote: &str, local: &Path) -> StepResult<()> {
        self.control.set_current(remote);
        let existing = local_existing(local).await;
        match existing {
            Existing::Dir => {
                self.summary.skipped += 1;
                self.summary.notes.push(format!(
                    "Skipped {remote}: a local folder exists at {}",
                    local.display()
                ));
                return Ok(());
            }
            Existing::File | Existing::Symlink | Existing::Other => {
                if !self.ask_overwrite(local.display().to_string()).await? {
                    self.summary.skipped += 1;
                    return Ok(());
                }
            }
            Existing::None => {}
        }
        let parent = local.parent().unwrap_or(Path::new("."));
        let name = local_name(local).unwrap_or_else(|| "download".into());
        let tmp = parent.join(part_name(&name));
        if let Err(e) = self.copy_download(remote, &tmp).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        if self.control.is_cancelled() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(StepError::Cancelled);
        }
        // Replace the destination itself in one step; rename replaces an existing file or
        // symlink and never follows a destination symlink.
        place_local_file(&tmp, local)
            .await
            .map_err(StepError::Failed)?;
        self.summary.downloaded += 1;
        self.control.file_done();
        Ok(())
    }

    /// Ensures the directory for a planned folder exists. Returns false when skipped.
    async fn ensure_dir(&mut self, local: &Path, remote: &str) -> StepResult<bool> {
        match self.direction {
            Direction::Upload => match remote_existing(self.sftp, remote).await {
                Existing::Dir => Ok(true),
                Existing::None => {
                    self.sftp
                        .create_dir(remote)
                        .await
                        .map_err(|e| format!("create remote folder {remote}: {}", describe(&e)))?;
                    Ok(true)
                }
                _ => {
                    self.summary.skipped += 1;
                    self.summary.notes.push(format!(
                        "Skipped folder {}: a file or symlink exists there",
                        remote
                    ));
                    Ok(false)
                }
            },
            Direction::Download => match local_existing(local).await {
                Existing::Dir => Ok(true),
                Existing::None => {
                    tokio::fs::create_dir(local)
                        .await
                        .map_err(|e| format!("create local folder {}: {e}", local.display()))?;
                    Ok(true)
                }
                _ => {
                    self.summary.skipped += 1;
                    self.summary.notes.push(format!(
                        "Skipped folder {remote}: a local file or symlink exists at {}",
                        local.display()
                    ));
                    Ok(false)
                }
            },
        }
    }
}

/// Runs a transfer queue. Files are written to a hidden temporary sibling
/// (`.NAME.vaultcrt-part-XXXX`) and moved into place only when complete, so cancelling or a
/// failure never leaves a partial destination and never truncates an existing file.
pub async fn run_transfers(
    sftp: &SftpSession,
    roots: Vec<TransferRoot>,
    control: &TransferControl,
) -> TransferSummary {
    let direction = match roots.first() {
        Some(TransferRoot::Download { .. }) => Direction::Download,
        _ => Direction::Upload,
    };
    let mut planner = Planner {
        sftp,
        direction,
        nodes: Vec::new(),
        notes: Vec::new(),
        skipped: 0,
        bytes: 0,
        files: 0,
    };
    let mut cancelled = false;
    for root in &roots {
        if control.is_cancelled() {
            cancelled = true;
            break;
        }
        let r = match root {
            TransferRoot::Upload { local, remote_dir } => {
                planner.plan_upload(local, remote_dir, 0).await
            }
            TransferRoot::Download { remote, local_dir } => {
                planner.plan_download(remote, local_dir, 0).await
            }
        };
        if let Err(StepError::Failed(e)) = r {
            planner.notes.push(e);
        }
    }
    {
        let mut p = control.progress.lock();
        p.bytes_total = planner.bytes;
        p.files_total = planner.files;
    }
    let mut runner = Runner {
        sftp,
        control,
        direction,
        all: None,
        summary: TransferSummary {
            skipped: planner.skipped,
            notes: std::mem::take(&mut planner.notes),
            ..Default::default()
        },
    };
    // The plan lists each folder before its contents, so folders are created first.
    // When a folder is skipped (a file or symlink sits at its destination), everything
    // planned inside it is skipped too.
    let plan: Vec<Node> = std::mem::take(&mut planner.nodes);
    let mut skip_under: Option<String> = None;
    for node in plan {
        if cancelled || control.is_cancelled() {
            cancelled = true;
            break;
        }
        let node_remote = match &node {
            Node::File { remote, .. } | Node::Dir { remote, .. } => remote.clone(),
        };
        if let Some(prefix) = &skip_under {
            if node_remote.starts_with(prefix.as_str()) {
                if matches!(node, Node::File { .. }) {
                    runner.summary.skipped += 1;
                }
                continue;
            }
            skip_under = None;
        }
        let result = match node {
            Node::File { local, remote } => match direction {
                Direction::Upload => runner.upload_file(&local, &remote).await,
                Direction::Download => runner.download_file(&remote, &local).await,
            },
            Node::Dir { local, remote, .. } => match runner.ensure_dir(&local, &remote).await {
                Ok(true) => Ok(()),
                Ok(false) => {
                    skip_under = Some(format!("{}/", remote.trim_end_matches('/')));
                    Ok(())
                }
                Err(e) => Err(e),
            },
        };
        match result {
            Ok(()) => {}
            Err(StepError::Cancelled) => {
                cancelled = true;
                break;
            }
            Err(StepError::Failed(e)) => {
                runner.summary.skipped += 1;
                runner.summary.notes.push(e);
            }
        }
    }
    runner.summary.cancelled = cancelled;
    control.progress.lock().finished = true;
    runner.summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_download_path_rules_hold_in_net_crate() {
        let base = Path::new("/home/user/Downloads");
        assert_eq!(
            safe_local_download_path(base, "a.txt").unwrap(),
            base.join("a.txt")
        );
        for bad in ["..", "../x", "a/b", "a\\b", "C:", "C:x", "", "."] {
            assert!(safe_local_download_path(base, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn summary_message_lists_counts_and_notes() {
        let s = TransferSummary {
            uploaded: 2,
            skipped: 1,
            notes: vec!["Skipped symlink /a".into()],
            ..Default::default()
        };
        let m = s.message();
        assert!(m.contains("uploaded 2"));
        assert!(m.contains("skipped 1"));
        assert!(m.contains("Skipped symlink /a"));
        let c = TransferSummary {
            cancelled: true,
            ..Default::default()
        };
        assert!(c.message().starts_with("Transfer cancelled"));
    }

    #[test]
    fn part_names_are_hidden_siblings() {
        let p = part_name("a.txt");
        assert!(p.starts_with(".a.txt.vaultcrt-part-"));
        assert!(!p.contains('/'));
    }

    #[test]
    fn long_sibling_names_stay_within_name_limits() {
        let short = part_name("a.txt");
        assert!(short.starts_with(".a.txt.vaultcrt-part-"));
        assert_eq!(short.len(), ".a.txt.vaultcrt-part-".len() + 12);

        let long = "n".repeat(250);
        let p = part_name(&long);
        assert!(p.len() <= MAX_NAME_BYTES, "{}", p.len());
        assert!(p.starts_with(".nnn"));
        assert!(p.contains(".vaultcrt-part-"));

        let exact = "x".repeat(MAX_NAME_BYTES);
        assert!(part_name(&exact).len() <= MAX_NAME_BYTES);

        // Multi-byte characters are never split.
        let wide = "é".repeat(200);
        let p = part_name(&wide);
        assert!(p.len() <= MAX_NAME_BYTES);
        assert!(p.trim_start_matches('.').starts_with('é') || p.starts_with(".é"));

        let backup = bounded_sibling_name(&long, ".ternaryshell-old-", "0123456789ab");
        assert!(backup.len() <= MAX_NAME_BYTES);
        assert!(backup.ends_with(".ternaryshell-old-0123456789ab"));
    }

    #[tokio::test]
    async fn local_replace_overwrites_regular_file_and_keeps_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("dest.txt");
        let tmp = dir.path().join(".dest.txt.vaultcrt-part-test");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o640)).unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        place_local_file(&tmp, &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(!tmp.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
    }

    #[tokio::test]
    async fn local_replace_failure_keeps_original_and_removes_temp() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("folder");
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join("inside.txt"), b"keep").unwrap();
        let tmp = dir.path().join(".folder.vaultcrt-part-test");
        std::fs::write(&tmp, b"new").unwrap();
        let err = place_local_file(&tmp, &dest).await.unwrap_err();
        assert!(err.contains("finish download"), "{err}");
        assert!(dest.is_dir());
        assert_eq!(std::fs::read(dest.join("inside.txt")).unwrap(), b"keep");
        assert!(!tmp.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_replace_replaces_symlink_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"victim").unwrap();
        let dest = dir.path().join("dest.txt");
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        let tmp = dir.path().join(".dest.txt.vaultcrt-part-test");
        std::fs::write(&tmp, b"new").unwrap();
        place_local_file(&tmp, &dest).await.unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert!(!dest.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(!tmp.exists());
    }

    #[tokio::test]
    async fn long_local_names_can_be_placed() {
        let dir = tempfile::tempdir().unwrap();
        let name = "L".repeat(240);
        let dest = dir.path().join(&name);
        let tmp = dir.path().join(part_name(&name));
        std::fs::write(&tmp, b"data").unwrap();
        std::fs::write(&dest, b"old").unwrap();
        place_local_file(&tmp, &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"data");
    }
}
