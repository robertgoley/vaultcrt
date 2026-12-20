//! SSH2 client, host-key verification, key loading, RSA signing, and port forwarding
//! (`russh` 0.66).
//!
//! Adapted from TernaryShell (`src/ssh/*`, commit `ca1c818`, MIT).

pub mod forward;
pub mod keys;
pub mod known_hosts;
pub mod rsa_sign;
pub mod session;
pub mod types;

pub(crate) fn home_dir() -> std::path::PathBuf {
    dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."))
}

pub(crate) fn expand_tilde(path: &str) -> std::path::PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        home_dir().join(rest)
    } else if path == "~" {
        home_dir()
    } else {
        std::path::PathBuf::from(path)
    }
}

pub(crate) fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Public wrapper for tilde expansion.
pub fn expand_tilde_pub(path: &str) -> std::path::PathBuf {
    expand_tilde(path)
}

/// Public wrapper for the home directory.
pub fn home_dir_pub() -> std::path::PathBuf {
    home_dir()
}
