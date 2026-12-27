//! OS keychain, in-memory secret storage, and LogonAction secret externalization.
//!
//! Adapted from TernaryShell (`src/secrets.rs`, commit `ca1c818`, MIT) and decoupled from
//! TernaryShell's bookmark/i18n modules so it implements `vaultcrt_core::traits::CredentialStore`.

use std::collections::{BTreeMap, BTreeSet};

use parking_lot::RwLock;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{LogonAction, SessionNode, SessionTree};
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

/// Formats a canonical key for a hidden `LogonAction` secret:
/// `<owner-uuid>/logon_action/<action-uuid>` (or `default/logon_action/<action-uuid>` for
/// the root `Default` session).
pub fn logon_action_secret_key(owner_id: Option<Uuid>, action_id: Uuid) -> String {
    match owner_id {
        Some(id) => format!("{id}/logon_action/{action_id}"),
        None => format!("default/logon_action/{action_id}"),
    }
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

    /// Returns `true` if the OS keyring daemon is reachable and responds to a read probe.
    pub fn probe_available(&self) -> bool {
        let Ok(entry) = self.entry("__vaultcrt_probe__") else {
            return false;
        };
        matches!(entry.get_password(), Ok(_) | Err(keyring::Error::NoEntry))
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
    map: RwLock<BTreeMap<String, Zeroizing<String>>>,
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
        Ok(self.map.read().get(key).map(|v| v.as_str().to_string()))
    }

    fn set(&self, key: &str, value: &str) -> CoreResult<()> {
        self.map
            .write()
            .insert(key.to_string(), Zeroizing::new(value.to_string()));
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

fn externalize_slice(
    owner_id: Option<Uuid>,
    actions: &mut [LogonAction],
    store: &dyn CredentialStore,
) -> CoreResult<usize> {
    let mut stored_count = 0usize;
    for action in actions.iter_mut() {
        if action.hide_echo {
            if !action.send.is_empty() {
                let key = match action.send_secret_ref.as_deref() {
                    Some(existing) if !existing.trim().is_empty() => existing.to_string(),
                    _ => logon_action_secret_key(owner_id, Uuid::new_v4()),
                };
                store.set(&key, &action.send)?;
                action.send_secret_ref = Some(key);
                action.send.zeroize();
                stored_count += 1;
            }
        } else {
            // If user unchecked hide_echo, detach any previous secret reference (cleanup happens
            // via `cleanup_removed_logon_secrets` so shared inherited refs are not removed).
            action.send_secret_ref = None;
        }
    }
    Ok(stored_count)
}

fn externalize_nodes(nodes: &mut [SessionNode], store: &dyn CredentialStore) -> CoreResult<usize> {
    let mut count = 0usize;
    for node in nodes.iter_mut() {
        match node {
            SessionNode::Folder {
                id,
                defaults,
                children,
                ..
            } => {
                if let Some(actions) = defaults.logon_actions.as_mut() {
                    count += externalize_slice(Some(*id), actions, store)?;
                }
                count += externalize_nodes(children, store)?;
            }
            SessionNode::Session { id, overrides, .. } => {
                if let Some(actions) = overrides.logon_actions.as_mut() {
                    count += externalize_slice(Some(*id), actions, store)?;
                }
            }
        }
    }
    Ok(count)
}

/// Moves every `hide_echo = true` LogonAction with a non-empty `send` payload into `store`,
/// populating `send_secret_ref` and zeroizing/clearing `send` so no plaintext secret is ever
/// written to `sessions.toml`. Also migrates legacy `sessions.toml` entries seamlessly.
///
/// Returns the number of secret payloads written to `store`.
pub fn externalize_logon_secrets(
    tree: &mut SessionTree,
    store: &dyn CredentialStore,
) -> CoreResult<usize> {
    let mut count = externalize_slice(None, &mut tree.default_session.logon_actions, store)?;
    count += externalize_nodes(&mut tree.roots, store)?;
    Ok(count)
}

fn collect_refs_slice(actions: &[LogonAction], out: &mut BTreeSet<String>) {
    for action in actions {
        if let Some(ref key) = action.send_secret_ref
            && !key.trim().is_empty()
        {
            out.insert(key.clone());
        }
    }
}

fn collect_refs_nodes(nodes: &[SessionNode], out: &mut BTreeSet<String>) {
    for node in nodes {
        match node {
            SessionNode::Folder {
                defaults, children, ..
            } => {
                if let Some(actions) = defaults.logon_actions.as_deref() {
                    collect_refs_slice(actions, out);
                }
                collect_refs_nodes(children, out);
            }
            SessionNode::Session { overrides, .. } => {
                if let Some(actions) = overrides.logon_actions.as_deref() {
                    collect_refs_slice(actions, out);
                }
            }
        }
    }
}

/// Collects every `send_secret_ref` currently referenced anywhere in `tree`.
pub fn collect_logon_secret_refs(tree: &SessionTree) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect_refs_slice(&tree.default_session.logon_actions, &mut out);
    collect_refs_nodes(&tree.roots, &mut out);
    out
}

/// Best-effort deletes any `send_secret_ref` present in `before` that is no longer referenced
/// anywhere in `after`.
pub fn cleanup_removed_logon_secrets(
    before: &BTreeSet<String>,
    after: &BTreeSet<String>,
    store: &dyn CredentialStore,
) {
    for removed in before.difference(after) {
        let _ = store.delete(removed);
    }
}

fn slice_has_pending(actions: &[LogonAction]) -> bool {
    actions.iter().any(|a| a.hide_echo && !a.send.is_empty())
}

fn nodes_have_pending(nodes: &[SessionNode]) -> bool {
    nodes.iter().any(|n| match n {
        SessionNode::Folder {
            defaults, children, ..
        } => {
            defaults
                .logon_actions
                .as_deref()
                .is_some_and(slice_has_pending)
                || nodes_have_pending(children)
        }
        SessionNode::Session { overrides, .. } => overrides
            .logon_actions
            .as_deref()
            .is_some_and(slice_has_pending),
    })
}

/// Returns `true` if any `hide_echo = true` LogonAction in `tree` currently holds a non-empty
/// plaintext `send` payload waiting to be stored/migrated into `CredentialStore`.
pub fn tree_has_pending_logon_secrets(tree: &SessionTree) -> bool {
    slice_has_pending(&tree.default_session.logon_actions) || nodes_have_pending(&tree.roots)
}

/// Returns `true` if any action in `actions` references a secret in `CredentialStore`.
pub fn actions_need_credential_store(actions: &[LogonAction]) -> bool {
    actions
        .iter()
        .any(|a| a.enabled && a.hide_echo && a.send.is_empty() && a.send_secret_ref.is_some())
}

/// Resolves the effective `send` payload for a single `LogonAction` into a `Zeroizing<String>`.
pub fn resolve_logon_action_send(
    action: &LogonAction,
    store: &dyn CredentialStore,
) -> CoreResult<Zeroizing<String>> {
    if !action.send.is_empty() {
        return Ok(Zeroizing::new(action.send.clone()));
    }
    if action.hide_echo
        && let Some(ref key) = action.send_secret_ref
        && !key.trim().is_empty()
    {
        return match store.get(key)? {
            Some(secret) => Ok(Zeroizing::new(secret)),
            None => Err(CoreError::NotFound(key.clone())),
        };
    }
    Ok(Zeroizing::new(String::new()))
}

/// Resolves a slice of `LogonAction`s for execution by looking up any `send_secret_ref` from
/// `store`. Returns the resolved actions along with any non-fatal warning messages.
pub fn resolve_logon_actions(
    actions: &[LogonAction],
    store: &dyn CredentialStore,
) -> (Vec<LogonAction>, Vec<String>) {
    let mut resolved = Vec::with_capacity(actions.len());
    let mut warnings = Vec::new();
    for action in actions {
        let mut copy = action.clone();
        if copy.enabled && copy.hide_echo && copy.send.is_empty() && copy.send_secret_ref.is_some()
        {
            match resolve_logon_action_send(&copy, store) {
                Ok(secret) => {
                    copy.send = secret.as_str().to_string();
                }
                Err(e) => {
                    warnings.push(format!("Could not load hidden Logon Action secret: {e}"));
                }
            }
        }
        resolved.push(copy);
    }
    (resolved, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CredentialBackend, SessionOverride};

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

    #[test]
    fn logon_action_debug_redacts_hidden_send() {
        let secret_action = LogonAction {
            expect: "Password:".into(),
            send: "SuperSecretPass99!\r".into(),
            hide_echo: true,
            ..Default::default()
        };
        let dbg = format!("{secret_action:?}");
        assert!(
            !dbg.contains("SuperSecretPass99!"),
            "hidden LogonAction Debug output leaked secret: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"), "expected [REDACTED] in {dbg}");

        let visible_action = LogonAction {
            expect: "login:".into(),
            send: "admin\r".into(),
            hide_echo: false,
            ..Default::default()
        };
        let vdbg = format!("{visible_action:?}");
        assert!(vdbg.contains("admin"));
    }

    #[test]
    fn hidden_logon_action_externalized_and_legacy_migrated() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("sessions.toml");
        let store = MemoryCredentialStore::new();

        // Simulate a legacy sessions.toml with plaintext secret in hide_echo=true action.
        let session_id = Uuid::new_v4();
        let mut tree = SessionTree::default();
        tree.insert_node(
            None,
            SessionNode::Session {
                id: session_id,
                name: "prod-router".into(),
                overrides: SessionOverride {
                    logon_actions: Some(vec![
                        LogonAction {
                            expect: "login:".into(),
                            send: "netops\r".into(),
                            hide_echo: false,
                            ..Default::default()
                        },
                        LogonAction {
                            expect: "Password:".into(),
                            send: "UltraSecretEnablePw!\r".into(),
                            hide_echo: true,
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                },
            },
        );
        assert!(tree_has_pending_logon_secrets(&tree));

        let migrated = externalize_logon_secrets(&mut tree, &store).unwrap();
        assert_eq!(migrated, 1);
        assert!(!tree_has_pending_logon_secrets(&tree));

        tree.save_to_toml_atomic(&cfg_path).unwrap();
        let raw_toml = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(
            !raw_toml.contains("UltraSecretEnablePw!"),
            "plaintext secret leaked into sessions.toml:\n{raw_toml}"
        );
        assert!(raw_toml.contains("send_secret_ref"));

        // Reload and resolve through CredentialStore.
        let reloaded = SessionTree::load_from_toml(&cfg_path).unwrap();
        let (_, cfg) = reloaded.resolve_session(session_id).unwrap();
        assert!(actions_need_credential_store(&cfg.logon_actions));
        let (resolved, warnings) = resolve_logon_actions(&cfg.logon_actions, &store);
        assert!(warnings.is_empty());
        assert_eq!(resolved[0].send, "netops\r");
        assert_eq!(resolved[1].send, "UltraSecretEnablePw!\r");

        // Cleanup removes deleted refs from CredentialStore.
        let before = collect_logon_secret_refs(&reloaded);
        assert_eq!(before.len(), 1);
        let mut after_tree = reloaded;
        after_tree.remove_node(session_id);
        let after = collect_logon_secret_refs(&after_tree);
        assert!(after.is_empty());
        cleanup_removed_logon_secrets(&before, &after, &store);
        assert!(store.list_keys().unwrap().is_empty());
    }

    #[test]
    fn preference_backward_compat_defaults_to_auto() {
        let legacy =
            SessionTree::from_toml_str("[preferences]\nmiddle_click_close_tab = true\n").unwrap();
        assert_eq!(
            legacy.preferences.credential_backend,
            CredentialBackend::Auto
        );
        assert!(legacy.preferences.middle_click_close_tab);

        let mut custom = SessionTree::default();
        custom.preferences.credential_backend = CredentialBackend::LocalVault;
        let toml = custom.to_toml_string().unwrap();
        assert!(toml.contains("credential_backend = \"local-vault\""));
        let back = SessionTree::from_toml_str(&toml).unwrap();
        assert_eq!(
            back.preferences.credential_backend,
            CredentialBackend::LocalVault
        );
    }

    #[cfg(unix)]
    #[test]
    fn sessions_toml_and_vault_enc_have_0600_permissions() {
        use crate::traits::EncryptedFileCredentialStore;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let sessions_path = cfg_dir.join("sessions.toml");
        let vault_path = crate::traits::default_vault_path(&cfg_dir);

        let tree = SessionTree::default();
        tree.save_to_toml_atomic(&sessions_path).unwrap();

        let vault = EncryptedFileCredentialStore::open_with_params(
            &vault_path,
            "strong-passphrase",
            Some((1024, 1, 1)),
        )
        .unwrap();
        vault
            .set("default/logon_action/test", "secret-val")
            .unwrap();

        let dir_mode = std::fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
        let sessions_mode = std::fs::metadata(&sessions_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let vault_mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;

        assert_eq!(dir_mode, 0o700);
        assert_eq!(sessions_mode, 0o600);
        assert_eq!(vault_mode, 0o600);
    }
}
