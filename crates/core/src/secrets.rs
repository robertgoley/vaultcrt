//! OS keychain & in-memory secret storage.
//!
//! Adapted from TernaryShell (`src/secrets.rs`, commit `ca1c818`, MIT) and decoupled from
//! TernaryShell's bookmark/i18n modules so it implements `vaultcrt_core::traits::CredentialStore`.

use std::collections::BTreeMap;

use parking_lot::RwLock;
use uuid::Uuid;

use crate::traits::{CoreError, CoreResult, CredentialStore};

pub const SERVICE_NAME: &str = "vaultcrt";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretKind {
    Password,
    Passphrase,
    PrivateKey,
}

impl SecretKind {
    pub const ALL: [SecretKind; 3] = [
        SecretKind::Password,
        SecretKind::Passphrase,
        SecretKind::PrivateKey,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::Passphrase => "passphrase",
            SecretKind::PrivateKey => "private_key",
        }
    }
}

/// Formats a canonical key `<session-uuid>/<kind>`.
pub fn secret_key(session_id: Uuid, kind: SecretKind) -> String {
    format!("{session_id}/{}", kind.as_str())
}

/// OS keychain store backed by `keyring` (Secret Service on Linux, Credential Manager on Windows).
pub struct OsKeyringStore {
    service: String,
    known_keys: RwLock<Vec<String>>,
}

impl OsKeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            known_keys: RwLock::new(Vec::new()),
        }
    }

    pub fn default_service() -> Self {
        Self::new(SERVICE_NAME)
    }

    fn entry(&self, key: &str) -> CoreResult<keyring::Entry> {
        keyring::Entry::new(&self.service, key)
            .map_err(|e| CoreError::Storage(format!("keyring entry init: {e}")))
    }
}

impl CredentialStore for OsKeyringStore {
    fn backend_name(&self) -> &'static str {
        "OS Keyring"
    }

    fn get(&self, key: &str) -> CoreResult<Option<String>> {
        let entry = self.entry(key)?;
        match entry.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CoreError::Storage(format!("keyring get: {e}"))),
        }
    }

    fn set(&self, key: &str, value: &str) -> CoreResult<()> {
        let entry = self.entry(key)?;
        entry
            .set_password(value)
            .map_err(|e| CoreError::Storage(format!("keyring set: {e}")))?;
        let mut keys = self.known_keys.write();
        if !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> CoreResult<()> {
        let entry = self.entry(key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {
                self.known_keys.write().retain(|k| k != key);
                Ok(())
            }
            Err(e) => Err(CoreError::Storage(format!("keyring delete: {e}"))),
        }
    }

    fn list_keys(&self) -> CoreResult<Vec<String>> {
        Ok(self.known_keys.read().clone())
    }
}

/// Ephemeral in-memory credential store (used in headless environments and automated tests).
#[derive(Default)]
pub struct MemoryCredentialStore {
    map: RwLock<BTreeMap<String, String>>,
}

impl MemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn backend_name(&self) -> &'static str {
        "In-Memory"
    }

    fn get(&self, key: &str) -> CoreResult<Option<String>> {
        Ok(self.map.read().get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> CoreResult<()> {
        self.map.write().insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete(&self, key: &str) -> CoreResult<()> {
        self.map.write().remove(key);
        Ok(())
    }

    fn list_keys(&self) -> CoreResult<Vec<String>> {
        Ok(self.map.read().keys().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_and_key_format() {
        let id = Uuid::new_v4();
        let key = secret_key(id, SecretKind::Password);
        assert!(key.ends_with("/password"));

        let store = MemoryCredentialStore::new();
        assert_eq!(store.get(&key).unwrap(), None);
        store.set(&key, "s3cr3t").unwrap();
        assert_eq!(store.get(&key).unwrap().as_deref(), Some("s3cr3t"));
        assert_eq!(store.list_keys().unwrap(), vec![key.clone()]);
        store.delete(&key).unwrap();
        assert_eq!(store.get(&key).unwrap(), None);
    }
}
