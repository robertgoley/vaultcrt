//! SFTP remote file operations (upgraded to `russh-sftp` 4.0).
//!
//! Adapted from TernaryShell (`src/sftp/*`, commit `ca1c818`, MIT).

pub mod entry;
pub mod remote;
pub mod transfer;
