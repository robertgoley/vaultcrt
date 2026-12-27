//! Adapted from TernaryShell (`src/sftp/remote.rs`, commit `ca1c818`, MIT) and upgraded for `russh-sftp` 4.0.

//! Remote file operations over an `SftpSession`.

use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FileType, StatusCode};

use super::entry::{FileEntry, remote_join, remote_name, remote_parent};

pub type Sftp = Arc<SftpSession>;

/// A readable message for an SFTP error.
pub fn describe(e: &SftpError) -> String {
    match e {
        SftpError::Status(st) => {
            let what = match st.status_code {
                StatusCode::NoSuchFile => "no such file or directory",
                StatusCode::PermissionDenied => "permission denied",
                StatusCode::Failure if !st.error_message.is_empty() => st.error_message.as_str(),
                StatusCode::Failure => {
                    "operation failed (the target may already exist or not be empty)"
                }
                StatusCode::OpUnsupported => "not supported by the server",
                StatusCode::NoConnection | StatusCode::ConnectionLost => "connection lost",
                _ => st.error_message.as_str(),
            };
            what.to_string()
        }
        SftpError::Timeout => "the server did not answer in time".into(),
        other => other.to_string(),
    }
}

fn entry_from(
    name: String,
    attrs: &FileAttributes,
    link_target: Option<&FileAttributes>,
    link_path: Option<String>,
) -> FileEntry {
    let is_symlink = attrs.file_type() == FileType::Symlink;
    // A symlink shows (and chmods) what it points to; a broken link has no usable mode.
    let effective = if is_symlink { link_target } else { Some(attrs) };
    let is_dir = effective.is_some_and(|a| a.file_type() == FileType::Dir);
    FileEntry {
        name,
        is_dir,
        is_symlink,
        size: if is_dir {
            0
        } else {
            effective.and_then(|a| a.size).unwrap_or(0)
        },
        modified: attrs.mtime.map(i64::from),
        mode: effective.and_then(|a| a.permissions).map(|p| p & 0o7777),
        link_target: link_path.filter(|_| is_symlink),
    }
}

/// Whether a remote filename is safe to join onto a local destination directory without path
/// traversal, rooted-path replacement, or Windows drive-prefix hijacking.
pub fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || (name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':')
    {
        return false;
    }
    let mut comps = std::path::Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// Lists a remote directory. Symlinks are resolved (several at a time) so linked folders can
/// be opened and show their target's details.
pub async fn list(sftp: &Sftp, path: &str) -> Result<Vec<FileEntry>, String> {
    let entries = sftp.read_dir(path).await.map_err(|e| describe(&e))?;
    let mut raw = Vec::new();
    let mut links = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(16));
    for e in entries {
        let name = e.file_name();
        // Drop names that could never be a single path component before resolving
        // symlinks. Drive-prefix names (`C:`) are kept for now and filtered below,
        // once it is known whether the entry is a directory.
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            continue;
        }
        let attrs = e.metadata();
        if attrs.file_type() == FileType::Symlink {
            let (sftp, limit, full, idx) = (
                sftp.clone(),
                limit.clone(),
                remote_join(path, &name),
                raw.len(),
            );
            links.spawn(async move {
                let _permit = limit.acquire_owned().await;
                // What it points to, and where (both answered in one round trip each, side by
                // side).
                let (meta, path) = tokio::join!(sftp.metadata(full.clone()), sftp.read_link(full));
                (idx, meta.ok(), path.ok())
            });
        }
        raw.push((name, attrs, None, None));
    }
    while let Some(Ok((idx, target, path))) = links.join_next().await {
        raw[idx].2 = target;
        raw[idx].3 = path;
    }
    Ok(raw
        .into_iter()
        .map(|(name, attrs, target, link)| entry_from(name, &attrs, target.as_ref(), link))
        .filter(|entry| is_allowed_list_entry(path, &entry.name, entry.is_dir))
        .collect())
}

/// Whether `path` is the server's virtual root (`/`, `//`, or empty).
pub fn is_virtual_root(path: &str) -> bool {
    let p = path.trim();
    p.is_empty() || p.bytes().all(|b| b == b'/')
}

/// Whether `name` starts with a Windows drive prefix (`C:`, `C:foo`, ...).
fn has_windows_drive_prefix(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Whether `name` is exactly a Windows drive root (`C:`).
fn is_windows_drive_root(name: &str) -> bool {
    name.len() == 2 && has_windows_drive_prefix(name)
}

/// Whether a directory entry named `name` inside `parent_path` may be shown in a listing.
///
/// Names must be a single component: not empty, `.`, or `..`, and without `/`, `\`, or NUL.
/// Windows native OpenSSH lists the drive roots (`C:`, `D:`, ...) as directories in its
/// virtual root `/`; those are allowed only there, and only when they are directories.
/// Any other drive-prefix name (`C:` elsewhere, `C:foo`, a file named `C:`) is rejected.
pub fn is_allowed_list_entry(parent_path: &str, name: &str, is_dir: bool) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return false;
    }
    if has_windows_drive_prefix(name) {
        return is_windows_drive_root(name) && is_dir && is_virtual_root(parent_path);
    }
    true
}

pub async fn home(sftp: &SftpSession) -> Result<String, String> {
    sftp.canonicalize(".").await.map_err(|e| describe(&e))
}

pub async fn canonicalize(sftp: &SftpSession, path: &str) -> Result<String, String> {
    sftp.canonicalize(path).await.map_err(|e| describe(&e))
}

pub async fn is_dir(sftp: &SftpSession, path: &str) -> Result<bool, String> {
    sftp.metadata(path)
        .await
        .map(|m| m.file_type() == FileType::Dir)
        .map_err(|e| describe(&e))
}

pub async fn exists(sftp: &SftpSession, path: &str) -> bool {
    sftp.symlink_metadata(path).await.is_ok()
}

pub async fn mkdir(sftp: &SftpSession, path: &str) -> Result<(), String> {
    sftp.create_dir(path).await.map_err(|e| describe(&e))
}

/// Creates a directory unless it already exists as a directory.
pub async fn ensure_dir(sftp: &SftpSession, path: &str) -> Result<(), String> {
    match sftp.metadata(path).await {
        Ok(m) if m.file_type() == FileType::Dir => Ok(()),
        Ok(_) => Err(format!("{path} exists and is not a folder")),
        Err(_) => mkdir(sftp, path).await,
    }
}

pub async fn rename(sftp: &SftpSession, from: &str, to: &str) -> Result<(), String> {
    sftp.rename(from, to).await.map_err(|e| describe(&e))
}

/// A short random string for temporary names next to a user's files.
pub fn random_suffix() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Puts the finished file `tmp` in the place of the file at `path`. SFTP renames don't replace
/// files, so the original is moved aside first and deleted only once the new file is in place;
/// if that fails, the original is put back. `Ok(false)` when the original can't be moved
/// (nothing was changed).
pub async fn replace_file(sftp: &SftpSession, tmp: &str, path: &str) -> Result<bool, String> {
    let aside = remote_join(
        &remote_parent(path),
        &super::transfer::bounded_sibling_name(
            remote_name(path),
            ".ternaryshell-old-",
            &random_suffix(),
        ),
    );
    if sftp.rename(path, aside.clone()).await.is_err() {
        return Ok(false);
    }
    if let Err(e) = sftp.rename(tmp, path).await {
        if sftp.rename(aside.as_str(), path).await.is_err() {
            return Err(format!(
                "{}; the original file was kept as {aside}",
                describe(&e)
            ));
        }
        return Err(describe(&e));
    }
    let _ = sftp.remove_file(aside).await;
    Ok(true)
}

/// The file a symlink at `path` points to (replacing that keeps the link); `path` itself
/// otherwise.
pub async fn link_target(sftp: &SftpSession, path: &str) -> String {
    let is_link = sftp
        .symlink_metadata(path)
        .await
        .is_ok_and(|m| m.file_type() == FileType::Symlink);
    let to_file = is_link
        && sftp
            .metadata(path)
            .await
            .is_ok_and(|m| m.file_type() == FileType::File);
    if to_file && let Ok(real) = canonicalize(sftp, path).await {
        return real;
    }
    path.to_string()
}

/// Whether a file we just created has the same owner and group as `original` (replacing
/// `original` with it would otherwise change who owns the file).
pub fn same_owner(created: Option<&FileAttributes>, original: &FileAttributes) -> bool {
    match (created, original.uid, original.gid) {
        (Some(c), Some(uid), Some(gid)) => c.uid == Some(uid) && c.gid == Some(gid),
        _ => false,
    }
}

pub async fn chmod(sftp: &SftpSession, path: &str, mode: u32) -> Result<(), String> {
    sftp.set_metadata(
        path,
        FileAttributes {
            permissions: Some(mode),
            ..FileAttributes::empty()
        },
    )
    .await
    .map_err(|e| describe(&e))
}

/// Deletes a file, or a folder with everything in it.
pub async fn remove(sftp: &SftpSession, path: &str) -> Result<(), String> {
    let meta = sftp
        .symlink_metadata(path)
        .await
        .map_err(|e| describe(&e))?;
    if meta.file_type() != FileType::Dir {
        return sftp.remove_file(path).await.map_err(|e| describe(&e));
    }
    // Iterative depth-first delete (async recursion would need boxing).
    let mut stack = vec![(path.to_string(), false)];
    while let Some((dir, visited)) = stack.pop() {
        if visited {
            sftp.remove_dir(&dir)
                .await
                .map_err(|e| format!("{dir}: {}", describe(&e)))?;
            continue;
        }
        stack.push((dir.clone(), true));
        for e in sftp.read_dir(&dir).await.map_err(|e| describe(&e))? {
            let name = e.file_name();
            if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
                continue;
            }
            let child = remote_join(&dir, &name);
            if e.metadata().file_type() == FileType::Dir {
                stack.push((child, false));
            } else {
                sftp.remove_file(&child)
                    .await
                    .map_err(|e| format!("{child}: {}", describe(&e)))?;
            }
        }
    }
    Ok(())
}

/// Streams a local file to `remote_path` over SFTP, returning the number of bytes transferred.
pub async fn upload_file(
    sftp: &SftpSession,
    local_path: &std::path::Path,
    remote_path: &str,
) -> Result<u64, String> {
    let mut src = tokio::fs::File::open(local_path)
        .await
        .map_err(|e| format!("open local {}: {e}", local_path.display()))?;
    let mut dst = sftp
        .create(remote_path)
        .await
        .map_err(|e| format!("create remote {remote_path}: {}", describe(&e)))?;
    let n = tokio::io::copy(&mut src, &mut dst)
        .await
        .map_err(|e| format!("upload {remote_path}: {e}"))?;
    tokio::io::AsyncWriteExt::shutdown(&mut dst)
        .await
        .map_err(|e| format!("close remote {remote_path}: {e}"))?;
    Ok(n)
}

/// Streams a remote file at `remote_path` to `local_path` over SFTP, returning bytes transferred.
pub async fn download_file(
    sftp: &SftpSession,
    remote_path: &str,
    local_path: &std::path::Path,
) -> Result<u64, String> {
    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create local dir {}: {e}", parent.display()))?;
    }
    let mut src = sftp
        .open(remote_path)
        .await
        .map_err(|e| format!("open remote {remote_path}: {}", describe(&e)))?;
    let mut dst = tokio::fs::File::create(local_path)
        .await
        .map_err(|e| format!("create local {}: {e}", local_path.display()))?;
    let n = tokio::io::copy(&mut src, &mut dst)
        .await
        .map_err(|e| format!("download {remote_path}: {e}"))?;
    tokio::io::AsyncWriteExt::flush(&mut dst)
        .await
        .map_err(|e| format!("flush local {}: {e}", local_path.display()))?;
    Ok(n)
}
#[cfg(test)]
mod tests {
    use super::{is_allowed_list_entry, is_safe_entry_name};

    #[test]
    fn rejects_path_traversal_and_unsafe_entry_names() {
        for safe in [
            "hello.txt",
            ".env",
            "a b.tar.gz",
            "..hidden",
            "file-1_2",
            "notes.txt",
            "my file (1).tar.gz",
            // A colon that is not a drive prefix is a legal POSIX filename.
            "foo:bar",
        ] {
            assert!(is_safe_entry_name(safe), "expected safe: {safe:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "../evil",
            "..\\evil",
            "sub\\file",
            "bad\0name",
            "C:\\evil.cmd",
            "C:",
            "c:",
            "C:evil.txt",
            "\\Windows\\win.ini",
        ] {
            assert!(!is_safe_entry_name(bad), "expected unsafe: {bad:?}");
        }
    }

    #[test]
    fn list_entries_allow_windows_drive_roots_only_at_virtual_root() {
        // Windows native OpenSSH virtual root lists drive roots as directories.
        assert!(is_allowed_list_entry("/", "C:", true));
        assert!(is_allowed_list_entry("", "D:", true));
        assert!(is_allowed_list_entry("//", "z:", true));
        // A file named `C:` is not a drive root.
        assert!(!is_allowed_list_entry("/", "C:", false));
        // Drive roots are only meaningful directly under `/`.
        assert!(!is_allowed_list_entry("/C:/Users", "C:", true));
        assert!(!is_allowed_list_entry("/home/user", "C:", true));
        // Drive-relative names are never a single safe component.
        assert!(!is_allowed_list_entry("/", "C:evil.txt", true));
        assert!(!is_allowed_list_entry("/home/user", "C:evil.txt", false));
        assert!(!is_allowed_list_entry("/home/user", "..\\evil.txt", false));
        assert!(!is_allowed_list_entry("/", "..", true));
        assert!(!is_allowed_list_entry("/", ".", true));
        assert!(!is_allowed_list_entry("/", "", true));
        assert!(!is_allowed_list_entry("/", "a/b", false));
        assert!(!is_allowed_list_entry("/", "a\\b", false));
        assert!(!is_allowed_list_entry("/", "bad\0name", false));
        // Ordinary POSIX and Cygwin listings are unaffected.
        assert!(is_allowed_list_entry(
            "/cygdrive/c/Users",
            "notes.txt",
            false
        ));
        assert!(is_allowed_list_entry("/C:/Users", "notes.txt", false));
        assert!(is_allowed_list_entry("/", "home", true));
        assert!(is_allowed_list_entry("/home/user", "foo:bar", false));
    }
}
