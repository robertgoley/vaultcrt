//! Changing the local vault master passphrase from the GUI, reusing the
//! `vaultcrt vault passwd` verification and re-encryption logic.

use std::path::Path;
use std::sync::Arc;

use vaultcrt_core::traits::EncryptedFileCredentialStore;
use zeroize::Zeroizing;

/// Validates and applies a master passphrase change.
///
/// The current passphrase is verified by opening `path` (the same check `vaultcrt vault passwd`
/// performs). When the app already holds the vault unlocked, the change is applied to that
/// instance so later saves use the new passphrase; otherwise the vault opened for verification
/// is re-encrypted and locked again. On success the vault is re-encrypted with a fresh Argon2id
/// salt and nonce.
pub fn change_vault_passphrase(
    path: &Path,
    unlocked: Option<&Arc<EncryptedFileCredentialStore>>,
    current: &Zeroizing<String>,
    new: &Zeroizing<String>,
    confirm: &Zeroizing<String>,
) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("No local vault exists yet at {}.", path.display()));
    }
    if current.is_empty() {
        return Err("Enter the current vault passphrase.".into());
    }
    if new.is_empty() {
        return Err("The new vault passphrase must not be empty.".into());
    }
    if new.as_str() != confirm.as_str() {
        return Err("The new passphrases do not match.".into());
    }
    if new.as_str() == current.as_str() {
        return Err("The new vault passphrase is the same as the current one.".into());
    }
    let verified = EncryptedFileCredentialStore::open(path, current.as_str()).map_err(|e| {
        format!("The current vault passphrase is incorrect or the vault could not be opened: {e}")
    })?;
    let target = match unlocked {
        Some(store) if !store.is_locked() && store.path() == path => store.clone(),
        _ => Arc::new(verified),
    };
    let result = target
        .change_passphrase(new.as_str())
        .map_err(|e| format!("Could not change the vault passphrase: {e}"));
    if unlocked.is_none_or(|s| !Arc::ptr_eq(s, &target)) {
        target.lock();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultcrt_core::traits::CredentialStore;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    fn make_vault(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("vault.enc");
        let store =
            EncryptedFileCredentialStore::open_with_params(&path, "old-pass", Some((1024, 1, 1)))
                .unwrap();
        store.set("k", "secret").unwrap();
        path
    }

    #[test]
    fn changes_passphrase_and_keeps_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let path = make_vault(tmp.path());
        change_vault_passphrase(&path, None, &z("old-pass"), &z("new-pass"), &z("new-pass"))
            .unwrap();
        assert!(EncryptedFileCredentialStore::open(&path, "old-pass").is_err());
        let store = EncryptedFileCredentialStore::open(&path, "new-pass").unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some("secret"));
    }

    #[test]
    fn unlocked_store_keeps_working_after_change() {
        let tmp = tempfile::tempdir().unwrap();
        let path = make_vault(tmp.path());
        let live = Arc::new(EncryptedFileCredentialStore::open(&path, "old-pass").unwrap());
        change_vault_passphrase(
            &path,
            Some(&live),
            &z("old-pass"),
            &z("new-pass"),
            &z("new-pass"),
        )
        .unwrap();
        live.set("k2", "v2").unwrap();
        let store = EncryptedFileCredentialStore::open(&path, "new-pass").unwrap();
        assert_eq!(store.get("k2").unwrap().as_deref(), Some("v2"));
    }

    #[test]
    fn rejects_wrong_current_mismatch_empty_same_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = make_vault(tmp.path());
        let err = change_vault_passphrase(&path, None, &z("wrong"), &z("new-pass"), &z("new-pass"))
            .unwrap_err();
        assert!(
            err.contains("current vault passphrase is incorrect"),
            "{err}"
        );
        assert!(
            change_vault_passphrase(&path, None, &z("old-pass"), &z("a"), &z("b"))
                .unwrap_err()
                .contains("do not match")
        );
        assert!(
            change_vault_passphrase(&path, None, &z("old-pass"), &z(""), &z(""))
                .unwrap_err()
                .contains("must not be empty")
        );
        assert!(
            change_vault_passphrase(&path, None, &z("old-pass"), &z("old-pass"), &z("old-pass"))
                .unwrap_err()
                .contains("same as the current")
        );
        // Wrong current did not change anything.
        assert!(EncryptedFileCredentialStore::open(&path, "old-pass").is_ok());
        let missing = tmp.path().join("none.enc");
        assert!(
            change_vault_passphrase(&missing, None, &z("a"), &z("b"), &z("b"))
                .unwrap_err()
                .contains("No local vault")
        );
    }
}
