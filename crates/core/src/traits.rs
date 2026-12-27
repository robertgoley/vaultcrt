//! Core extension-point traits and deferred-feature stubs.
//!
//! Features intentionally deferred from the initial targeted build (Serial, Kerberos/GSSAPI,
//! PKCS#11, OpenBao REST backend, Zmodem/Kermit, scripting hooks) are represented by clean
//! traits and explicit stub implementations so they can be plugged in without refactoring.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{self, EncryptedBlob};

/// Default filename for the local encrypted credential vault inside the config directory.
pub const VAULT_FILE_NAME: &str = "vault.enc";

/// Returns the default path to the local encrypted vault (`<config_dir>/vault.enc`).
pub fn default_vault_path(config_dir: &Path) -> PathBuf {
    config_dir.join(VAULT_FILE_NAME)
}

/// Standard errors returned by extension traits and stubs.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unsupported or deferred feature: {0}")]
    UnsupportedFeature(String),
    #[error("credential not found: {0}")]
    NotFound(String),
    #[error("invalid credential reference: {0}")]
    InvalidReference(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Supported terminal emulation profiles (targeted VT100/VT220/Linux/xterm family).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Emulation {
    Vt100,
    Vt220,
    Linux,
    Xterm,
    #[default]
    Xterm256Color,
}

impl Emulation {
    pub const ALL: [Emulation; 5] = [
        Emulation::Vt100,
        Emulation::Vt220,
        Emulation::Linux,
        Emulation::Xterm,
        Emulation::Xterm256Color,
    ];

    /// Value reported to remote hosts via `$TERM`.
    pub const fn term_env(self) -> &'static str {
        match self {
            Emulation::Vt100 => "vt100",
            Emulation::Vt220 => "vt220",
            Emulation::Linux => "linux",
            Emulation::Xterm => "xterm",
            Emulation::Xterm256Color => "xterm-256color",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Emulation::Vt100 => "VT100",
            Emulation::Vt220 => "VT220",
            Emulation::Linux => "Linux",
            Emulation::Xterm => "Xterm",
            Emulation::Xterm256Color => "Xterm-256color",
        }
    }
}

impl std::fmt::Display for Emulation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.term_env())
    }
}

/// Session transport protocol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtocolKind {
    #[default]
    Ssh2,
    Telnet,
    Raw,
    LocalShell,
    Mock,
    /// Deferred stub: direct serial port transport.
    Serial,
}

impl ProtocolKind {
    pub const fn label(self) -> &'static str {
        match self {
            ProtocolKind::Ssh2 => "SSH2",
            ProtocolKind::Telnet => "Telnet",
            ProtocolKind::Raw => "Raw TCP",
            ProtocolKind::LocalShell => "Local Shell",
            ProtocolKind::Mock => "Mock",
            ProtocolKind::Serial => "Serial (stub)",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            ProtocolKind::Ssh2 => 22,
            ProtocolKind::Telnet => 23,
            ProtocolKind::Raw => 23,
            ProtocolKind::LocalShell | ProtocolKind::Mock | ProtocolKind::Serial => 0,
        }
    }
}

/// Byte-oriented session transport abstraction (SSH2 shell, Telnet, Raw TCP, Local PTY, Mock).
pub trait Transport: Send + Sync {
    fn protocol(&self) -> ProtocolKind;
    fn send_bytes(&self, data: &[u8]) -> CoreResult<()>;
    fn resize(&self, cols: u16, rows: u16) -> CoreResult<()>;
    fn close(&self) -> CoreResult<()>;
    fn is_connected(&self) -> bool;
    /// Bytes accepted by [`Transport::send_bytes`] that the transport still holds in its own
    /// buffer. Writers use this to apply backpressure to transports that buffer internally.
    fn queued_output_bytes(&self) -> usize {
        0
    }
}

/// Stub for direct Serial port transport (deferred from initial scope).
#[derive(Debug, Default)]
pub struct SerialTransportStub {
    pub port_name: String,
    pub baud_rate: u32,
}

impl SerialTransportStub {
    pub fn new(port_name: impl Into<String>, baud_rate: u32) -> Self {
        Self {
            port_name: port_name.into(),
            baud_rate,
        }
    }
}

impl Transport for SerialTransportStub {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Serial
    }

    fn send_bytes(&self, _data: &[u8]) -> CoreResult<()> {
        Err(CoreError::UnsupportedFeature(format!(
            "Serial transport ({} @ {} baud) is stubbed and not implemented yet",
            self.port_name, self.baud_rate
        )))
    }

    fn resize(&self, _cols: u16, _rows: u16) -> CoreResult<()> {
        Ok(())
    }

    fn close(&self) -> CoreResult<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        false
    }
}

/// Authentication method for SSH2 and other authenticated transports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    #[default]
    Auto,
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
    /// Deferred stub: Kerberos / GSSAPI authentication.
    KerberosGssapi,
    /// Deferred stub: PKCS#11 smart card / hardware token authentication.
    Pkcs11,
}

/// Pluggable authentication provider trait.
pub trait AuthProvider: Send + Sync {
    fn method(&self) -> AuthMethod;
    fn display_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn authenticate(&self, host: &str, username: &str) -> CoreResult<Vec<u8>>;
}

/// Stub for Kerberos / GSSAPI authentication (deferred).
#[derive(Debug, Default)]
pub struct KerberosGssapiStub;

impl AuthProvider for KerberosGssapiStub {
    fn method(&self) -> AuthMethod {
        AuthMethod::KerberosGssapi
    }

    fn display_name(&self) -> &'static str {
        "Kerberos / GSSAPI (stub)"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn authenticate(&self, _host: &str, _username: &str) -> CoreResult<Vec<u8>> {
        Err(CoreError::UnsupportedFeature(
            "Kerberos / GSSAPI authentication is stubbed and not implemented yet".into(),
        ))
    }
}

/// Stub for PKCS#11 smart-card authentication (deferred).
#[derive(Debug, Default)]
pub struct Pkcs11Stub;

impl AuthProvider for Pkcs11Stub {
    fn method(&self) -> AuthMethod {
        AuthMethod::Pkcs11
    }

    fn display_name(&self) -> &'static str {
        "PKCS#11 Smart Card (stub)"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn authenticate(&self, _host: &str, _username: &str) -> CoreResult<Vec<u8>> {
        Err(CoreError::UnsupportedFeature(
            "PKCS#11 authentication is stubbed and not implemented yet".into(),
        ))
    }
}

/// Secret & credential storage abstraction.
///
/// Sessions store opaque references such as `local://<uuid>/password` or
/// `openbao://secret/data/ssh/prod#password`, resolved through this trait.
pub trait CredentialStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn get(&self, key: &str) -> CoreResult<Option<String>>;
    fn set(&self, key: &str, value: &str) -> CoreResult<()>;
    fn delete(&self, key: &str) -> CoreResult<()>;
    fn list_keys(&self) -> CoreResult<Vec<String>>;
}

/// Parsed `openbao://<mount>/<path>[#<field>]` credential reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenBaoRef {
    pub path: String,
    pub field: Option<String>,
}

impl OpenBaoRef {
    pub fn parse(uri: &str) -> CoreResult<Self> {
        let rest = uri.strip_prefix("openbao://").ok_or_else(|| {
            CoreError::InvalidReference(format!("expected openbao:// URI, got {uri}"))
        })?;
        let (path, field) = match rest.split_once('#') {
            Some((p, f)) if !f.is_empty() => (p.to_string(), Some(f.to_string())),
            Some((p, _)) => (p.to_string(), None),
            None => (rest.to_string(), None),
        };
        if path.trim().is_empty() {
            return Err(CoreError::InvalidReference(
                "openbao:// path must not be empty".into(),
            ));
        }
        Ok(Self { path, field })
    }
}

/// Stub for OpenBao KV v2 / SSH CA credential backend.
#[derive(Clone, Debug)]
pub struct OpenBaoCredentialStoreStub {
    pub addr: String,
    pub namespace: Option<String>,
}

impl OpenBaoCredentialStoreStub {
    pub fn new(addr: impl Into<String>, namespace: Option<String>) -> Self {
        Self {
            addr: addr.into(),
            namespace,
        }
    }
}

impl CredentialStore for OpenBaoCredentialStoreStub {
    fn backend_name(&self) -> &'static str {
        "OpenBao (stub)"
    }

    fn get(&self, key: &str) -> CoreResult<Option<String>> {
        let _parsed = OpenBaoRef::parse(key)?;
        Err(CoreError::UnsupportedFeature(format!(
            "OpenBao backend ({}) is stubbed; KV v2 REST client not enabled yet",
            self.addr
        )))
    }

    fn set(&self, key: &str, _value: &str) -> CoreResult<()> {
        let _parsed = OpenBaoRef::parse(key)?;
        Err(CoreError::UnsupportedFeature(format!(
            "OpenBao backend ({}) is stubbed; KV v2 writes not enabled yet",
            self.addr
        )))
    }

    fn delete(&self, key: &str) -> CoreResult<()> {
        let _parsed = OpenBaoRef::parse(key)?;
        Err(CoreError::UnsupportedFeature(format!(
            "OpenBao backend ({}) is stubbed; KV v2 deletes not enabled yet",
            self.addr
        )))
    }

    fn list_keys(&self) -> CoreResult<Vec<String>> {
        Err(CoreError::UnsupportedFeature(format!(
            "OpenBao backend ({}) is stubbed; KV v2 listing not enabled yet",
            self.addr
        )))
    }
}

/// Local encrypted credential store backed by Argon2id + XChaCha20-Poly1305 (`crate::crypto`).
pub struct EncryptedFileCredentialStore {
    path: PathBuf,
    kdf_params: Option<(u32, u32, u32)>,
    state: RwLock<VaultState>,
}

/// In-memory unlocked state. `passphrase` is `None` once the vault has been locked.
struct VaultState {
    passphrase: Option<Zeroizing<String>>,
    cache: BTreeMap<String, Zeroizing<String>>,
}

fn vault_locked_error() -> CoreError {
    CoreError::Storage("The local vault is locked. Unlock it with the master passphrase.".into())
}

impl EncryptedFileCredentialStore {
    /// Opens or initializes an encrypted credential file on disk.
    pub fn open(path: impl AsRef<Path>, passphrase: impl Into<String>) -> CoreResult<Self> {
        Self::open_with_params(path, passphrase, None)
    }

    /// Opens or initializes with explicit Argon2id parameters (useful for fast unit tests).
    pub fn open_with_params(
        path: impl AsRef<Path>,
        passphrase: impl Into<String>,
        kdf_params: Option<(u32, u32, u32)>,
    ) -> CoreResult<Self> {
        let path = path.as_ref().to_path_buf();
        let passphrase = Zeroizing::new(passphrase.into());
        if passphrase.is_empty() {
            return Err(CoreError::Storage(
                "The vault passphrase must not be empty.".into(),
            ));
        }
        let map: BTreeMap<String, Zeroizing<String>> = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let blob: EncryptedBlob = serde_json::from_str(&raw)
                .map_err(|e| CoreError::Storage(format!("parse vault blob: {e}")))?;
            let plain = crypto::decrypt(&passphrase, &blob)
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let parsed: BTreeMap<String, String> = serde_json::from_slice(&plain)
                .map_err(|e| CoreError::Storage(format!("parse vault map: {e}")))?;
            parsed
                .into_iter()
                .map(|(k, v)| (k, Zeroizing::new(v)))
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            kdf_params,
            state: RwLock::new(VaultState {
                passphrase: Some(passphrase),
                cache: map,
            }),
        })
    }

    /// Returns the filesystem path of this vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when [`Self::lock`] has cleared the in-memory passphrase and decrypted entries.
    pub fn is_locked(&self) -> bool {
        self.state.read().passphrase.is_none()
    }

    /// Locks the vault: zeroizes and drops the in-memory master passphrase and every
    /// decrypted entry. Later reads and writes fail until the vault is opened again
    /// with the master passphrase. The file on disk is not modified.
    pub fn lock(&self) {
        let mut state = self.state.write();
        // Dropping the `Zeroizing` passphrase and cached values wipes their buffers.
        state.passphrase = None;
        state.cache = BTreeMap::new();
    }

    /// Changes the master passphrase of an unlocked vault.
    ///
    /// Every entry is re-encrypted under `new_passphrase` with a fresh random Argon2id
    /// salt and a fresh random XChaCha20-Poly1305 nonce, written atomically with `0600`
    /// permissions on Unix. On failure the previous passphrase stays in effect.
    pub fn change_passphrase(&self, new_passphrase: &str) -> CoreResult<()> {
        let new_passphrase = Zeroizing::new(new_passphrase.to_string());
        if new_passphrase.is_empty() {
            return Err(CoreError::Storage(
                "The new vault passphrase must not be empty.".into(),
            ));
        }
        let mut state = self.state.write();
        if state.passphrase.is_none() {
            return Err(vault_locked_error());
        }
        self.write_blob(&state.cache, &new_passphrase)?;
        state.passphrase = Some(new_passphrase);
        Ok(())
    }

    /// Ensures the encrypted vault file exists on disk (writing an empty encrypted map if new).
    pub fn ensure_created(&self) -> CoreResult<()> {
        if !self.path.exists() {
            let state = self.state.read();
            let Some(passphrase) = state.passphrase.as_ref() else {
                return Err(vault_locked_error());
            };
            self.write_blob(&state.cache, passphrase)?;
        }
        Ok(())
    }

    fn flush(&self, state: &VaultState) -> CoreResult<()> {
        let Some(passphrase) = state.passphrase.as_ref() else {
            return Err(vault_locked_error());
        };
        self.write_blob(&state.cache, passphrase)
    }

    fn write_blob(
        &self,
        map: &BTreeMap<String, Zeroizing<String>>,
        passphrase: &str,
    ) -> CoreResult<()> {
        let serializable: BTreeMap<&str, &str> =
            map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let plain = Zeroizing::new(
            serde_json::to_vec(&serializable)
                .map_err(|e| CoreError::Storage(format!("serialize vault map: {e}")))?,
        );
        let blob = match self.kdf_params {
            Some(p) => crypto::encrypt_with(passphrase, &plain, p),
            None => crypto::encrypt(passphrase, &plain),
        }
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        let raw = serde_json::to_string_pretty(&blob)
            .map_err(|e| CoreError::Storage(format!("serialize vault blob: {e}")))?;
        crate::fs_secure::write_private_file_atomic(&self.path, raw.as_bytes())?;
        Ok(())
    }
}

impl CredentialStore for EncryptedFileCredentialStore {
    fn backend_name(&self) -> &'static str {
        "Local Encrypted File (Argon2id + XChaCha20-Poly1305)"
    }

    fn get(&self, key: &str) -> CoreResult<Option<String>> {
        let state = self.state.read();
        if state.passphrase.is_none() {
            return Err(vault_locked_error());
        }
        Ok(state.cache.get(key).map(|v| v.as_str().to_string()))
    }

    fn set(&self, key: &str, value: &str) -> CoreResult<()> {
        let mut state = self.state.write();
        if state.passphrase.is_none() {
            return Err(vault_locked_error());
        }
        state
            .cache
            .insert(key.to_string(), Zeroizing::new(value.to_string()));
        self.flush(&state)
    }

    fn delete(&self, key: &str) -> CoreResult<()> {
        let mut state = self.state.write();
        if state.passphrase.is_none() {
            return Err(vault_locked_error());
        }
        state.cache.remove(key);
        self.flush(&state)
    }

    fn list_keys(&self) -> CoreResult<Vec<String>> {
        let state = self.state.read();
        if state.passphrase.is_none() {
            return Err(vault_locked_error());
        }
        Ok(state.cache.keys().cloned().collect())
    }
}

/// Pluggable in-band file transfer protocol trait (Zmodem / Kermit deferred; SFTP lives in `vaultcrt-net`).
pub trait TransferProtocol: Send + Sync {
    fn name(&self) -> &'static str;
    fn send_file(&self, local_path: &Path) -> CoreResult<()>;
    fn receive_file(&self, dest_dir: &Path) -> CoreResult<PathBuf>;
}

#[derive(Debug, Default)]
pub struct ZmodemStub;

impl TransferProtocol for ZmodemStub {
    fn name(&self) -> &'static str {
        "Zmodem (stub)"
    }

    fn send_file(&self, _local_path: &Path) -> CoreResult<()> {
        Err(CoreError::UnsupportedFeature(
            "Zmodem transfer is stubbed and not implemented yet".into(),
        ))
    }

    fn receive_file(&self, _dest_dir: &Path) -> CoreResult<PathBuf> {
        Err(CoreError::UnsupportedFeature(
            "Zmodem transfer is stubbed and not implemented yet".into(),
        ))
    }
}

#[derive(Debug, Default)]
pub struct KermitStub;

impl TransferProtocol for KermitStub {
    fn name(&self) -> &'static str {
        "Kermit (stub)"
    }

    fn send_file(&self, _local_path: &Path) -> CoreResult<()> {
        Err(CoreError::UnsupportedFeature(
            "Kermit transfer is stubbed and not implemented yet".into(),
        ))
    }

    fn receive_file(&self, _dest_dir: &Path) -> CoreResult<PathBuf> {
        Err(CoreError::UnsupportedFeature(
            "Kermit transfer is stubbed and not implemented yet".into(),
        ))
    }
}

/// Scripting / automation hook trait (deferred; stubbed for future Lua/Python/WASM engines).
pub trait ScriptHook: Send + Sync {
    fn name(&self) -> &'static str;
    fn on_connect(&self, session_name: &str) -> CoreResult<()>;
    fn on_disconnect(&self, session_name: &str) -> CoreResult<()>;
    fn on_output_line(&self, line: &str) -> CoreResult<Option<String>>;
}

#[derive(Debug, Default)]
pub struct NoopScriptHook;

impl ScriptHook for NoopScriptHook {
    fn name(&self) -> &'static str {
        "No-op Script Hook (stub)"
    }

    fn on_connect(&self, _session_name: &str) -> CoreResult<()> {
        Ok(())
    }

    fn on_disconnect(&self, _session_name: &str) -> CoreResult<()> {
        Ok(())
    }

    fn on_output_line(&self, _line: &str) -> CoreResult<Option<String>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openbao_ref_parsing() {
        let r = OpenBaoRef::parse("openbao://secret/data/ssh/prod#password").unwrap();
        assert_eq!(r.path, "secret/data/ssh/prod");
        assert_eq!(r.field.as_deref(), Some("password"));

        let r2 = OpenBaoRef::parse("openbao://ssh/sign/ops").unwrap();
        assert_eq!(r2.path, "ssh/sign/ops");
        assert_eq!(r2.field, None);

        assert!(OpenBaoRef::parse("local://foo").is_err());
        assert!(OpenBaoRef::parse("openbao://").is_err());
    }

    #[test]
    fn encrypted_file_credential_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc.json");

        {
            let store = EncryptedFileCredentialStore::open_with_params(
                &vault_path,
                "master-pw",
                Some((1024, 1, 1)),
            )
            .unwrap();
            store.set("sess-1/password", "hunter2").unwrap();
            store.set("sess-2/passphrase", "correct-horse").unwrap();
            assert_eq!(
                store.get("sess-1/password").unwrap().as_deref(),
                Some("hunter2")
            );
            assert_eq!(store.list_keys().unwrap().len(), 2);
        }

        // Reopen with same passphrase
        let reopened = EncryptedFileCredentialStore::open_with_params(
            &vault_path,
            "master-pw",
            Some((1024, 1, 1)),
        )
        .unwrap();
        assert_eq!(
            reopened.get("sess-1/password").unwrap().as_deref(),
            Some("hunter2")
        );
        reopened.delete("sess-1/password").unwrap();
        assert_eq!(reopened.get("sess-1/password").unwrap(), None);

        // Wrong passphrase must fail
        assert!(
            EncryptedFileCredentialStore::open_with_params(
                &vault_path,
                "wrong-pw",
                Some((1024, 1, 1))
            )
            .is_err()
        );
    }

    #[test]
    fn deferred_stubs_return_unsupported() {
        let serial = SerialTransportStub::new("/dev/ttyUSB0", 115200);
        assert!(matches!(
            serial.send_bytes(b"AT\r"),
            Err(CoreError::UnsupportedFeature(_))
        ));

        let krb = KerberosGssapiStub;
        assert!(!krb.is_available());
        assert!(matches!(
            krb.authenticate("host", "user"),
            Err(CoreError::UnsupportedFeature(_))
        ));

        let bao = OpenBaoCredentialStoreStub::new("https://bao.internal:8200", None);
        assert!(matches!(
            bao.get("openbao://secret/data/ssh#pw"),
            Err(CoreError::UnsupportedFeature(_))
        ));
    }
}

#[cfg(test)]
mod vault_lifecycle_tests {
    use super::*;

    const FAST: Option<(u32, u32, u32)> = Some((1024, 1, 1));

    fn blob_field(path: &Path, field: &str) -> String {
        let raw = std::fs::read_to_string(path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v[field].as_str().unwrap().to_string()
    }

    #[test]
    fn change_passphrase_reencrypts_with_fresh_salt_and_nonce() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.enc");
        let store =
            EncryptedFileCredentialStore::open_with_params(&path, "old-pass", FAST).unwrap();
        store.set("a/password", "secret-a").unwrap();
        store.set("b/passphrase", "secret-b").unwrap();
        let salt_before = blob_field(&path, "salt");
        let nonce_before = blob_field(&path, "nonce");

        store.change_passphrase("new-pass").unwrap();
        assert_ne!(blob_field(&path, "salt"), salt_before, "fresh salt");
        assert_ne!(blob_field(&path, "nonce"), nonce_before, "fresh nonce");
        // Still usable in this process under the new passphrase.
        assert_eq!(
            store.get("a/password").unwrap().as_deref(),
            Some("secret-a")
        );
        store.set("c/password", "secret-c").unwrap();

        assert!(
            EncryptedFileCredentialStore::open_with_params(&path, "old-pass", FAST).is_err(),
            "old passphrase must fail after change"
        );
        let reopened =
            EncryptedFileCredentialStore::open_with_params(&path, "new-pass", FAST).unwrap();
        assert_eq!(
            reopened.get("a/password").unwrap().as_deref(),
            Some("secret-a")
        );
        assert_eq!(
            reopened.get("b/passphrase").unwrap().as_deref(),
            Some("secret-b")
        );
        assert_eq!(
            reopened.get("c/password").unwrap().as_deref(),
            Some("secret-c")
        );
        assert!(store.change_passphrase("").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn lock_clears_state_and_blocks_access_until_reopened() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.enc");
        let store = EncryptedFileCredentialStore::open_with_params(&path, "master", FAST).unwrap();
        store.set("k", "v").unwrap();
        assert!(!store.is_locked());
        let before = std::fs::read(&path).unwrap();

        store.lock();
        assert!(store.is_locked());
        assert!(store.get("k").is_err());
        assert!(store.list_keys().is_err());
        assert!(store.set("k2", "v2").is_err());
        assert!(store.delete("k").is_err());
        assert!(store.change_passphrase("other").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before, "lock never writes");
        store.lock(); // idempotent

        let reopened =
            EncryptedFileCredentialStore::open_with_params(&path, "master", FAST).unwrap();
        assert_eq!(reopened.get("k").unwrap().as_deref(), Some("v"));
        assert_eq!(reopened.get("k2").unwrap(), None);
    }
}
