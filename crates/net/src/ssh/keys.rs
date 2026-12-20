//! Adapted from TernaryShell (`src/ssh/keys.rs`, commit `ca1c818`, MIT).

//! Private key loading with a clear distinction between "needs a passphrase", "wrong
//! passphrase" and unsupported formats; plus our own known_hosts maintenance.

use std::path::Path;

use russh::keys::{self, PrivateKey, ssh_key};


#[derive(Debug, PartialEq, Eq)]
pub enum KeyLoadError {
    NeedsPassphrase,
    WrongPassphrase,
    Unsupported(String),
    Io(String),
}

impl std::fmt::Display for KeyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyLoadError::NeedsPassphrase => {
                f.write_str("the key is encrypted and needs a passphrase")
            }
            KeyLoadError::WrongPassphrase => f.write_str("wrong passphrase"),
            KeyLoadError::Unsupported(e) => f.write_str(&format!("unsupported key format ({})", e)),
            KeyLoadError::Io(e) => f.write_str(e),
        }
    }
}

/// Whether key text is passphrase-protected (OpenSSH, PEM `Proc-Type`, PKCS#8, and PuTTY `.ppk`).
pub fn is_encrypted(text: &str) -> bool {
    if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        return ssh_key::PrivateKey::from_openssh(text)
            .map(|k| k.is_encrypted())
            .unwrap_or(false);
    }
    if text.trim_start().starts_with("PuTTY-User-Key-File-") {
        return text.lines().any(|l| {
            l.trim_start()
                .strip_prefix("Encryption:")
                .is_some_and(|v| !v.trim().eq_ignore_ascii_case("none"))
        });
    }
    text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || text.contains("Proc-Type: 4,ENCRYPTED")
}

/// What pasted key text is, for the connection editor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCheck {
    /// A usable private key of this type ("Ed25519", "ECDSA", "RSA").
    Valid(String),
    /// A passphrase-protected private key (checked when connecting).
    Encrypted,
    /// A public key (`ssh-ed25519 AAAA…`) was pasted instead of the private one.
    PublicKey,
    Invalid,
}

/// Largest key text accepted from the editor (real keys are a few KB).
pub const MAX_KEY_TEXT: usize = 64 * 1024;

/// Cleans up pasted key text: no surrounding blank space or indentation, LF line endings, one
/// final newline. Blank lines inside the key (legacy PEM headers) are kept.
pub fn normalize_key_text(text: &str) -> String {
    let lines: Vec<&str> = text.trim().lines().map(str::trim).collect();
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

pub fn check_key_text(text: &str) -> KeyCheck {
    let text = normalize_key_text(text);
    if text.len() > MAX_KEY_TEXT {
        return KeyCheck::Invalid;
    }
    let first = text.split_whitespace().next().unwrap_or("");
    if first.starts_with("ssh-") || first.starts_with("ecdsa-") || first.starts_with("sk-") {
        return KeyCheck::PublicKey;
    }
    match decode_key(&text, None) {
        Ok(key) => {
            let kind = match key.algorithm() {
                ssh_key::Algorithm::Ed25519 => "Ed25519",
                ssh_key::Algorithm::Ecdsa { .. } => "ECDSA",
                ssh_key::Algorithm::Rsa { .. } => "RSA",
                _ => "SSH",
            };
            KeyCheck::Valid(kind.to_string())
        }
        Err(KeyLoadError::NeedsPassphrase) => KeyCheck::Encrypted,
        Err(_) => KeyCheck::Invalid,
    }
}

pub fn read_key_file(path: &Path) -> Result<String, KeyLoadError> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| KeyLoadError::Io(format!("{}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| KeyLoadError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(KeyLoadError::Io(format!(
            "{}: not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_KEY_TEXT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| KeyLoadError::Io(format!("{}: {e}", path.display())))?;
    if buf.len() > MAX_KEY_TEXT {
        return Err(KeyLoadError::Io(format!(
            "{}: file is too large to be a private key",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| KeyLoadError::Io(format!("{}: file is not valid UTF-8 text", path.display())))
}

/// Decodes private key text (OpenSSH, PEM PKCS#1/SEC1/PKCS#8, PuTTY `.ppk`; RSA, ECDSA, Ed25519).
pub fn decode_key(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyLoadError> {
    let encrypted = is_encrypted(text);
    let passphrase = passphrase.filter(|p| !p.is_empty());
    if encrypted && passphrase.is_none() {
        return Err(KeyLoadError::NeedsPassphrase);
    }
    // Passing a passphrase for an unencrypted PKCS#8 key makes decoding fail, so only pass it
    // when the key needs one.
    let pass = if encrypted { passphrase } else { None };
    if encrypted && text.contains("-----BEGIN EC PRIVATE KEY-----") {
        return Err(KeyLoadError::Unsupported(
            "encrypted legacy PEM EC key; convert it with `ssh-keygen -p -f <key>`".into(),
        ));
    }
    // russh only decrypts legacy PEM keys with DEK-Info: AES-128-CBC; other ciphers (e.g.
    // DES-EDE3-CBC, AES-256-CBC) fall through to raw PKCS#1 parsing and would otherwise be
    // misreported as a wrong passphrase.
    if encrypted && text.contains("Proc-Type: 4,ENCRYPTED") {
        let supported_dek = text.lines().any(|l| {
            let t = l.trim();
            t.starts_with("DEK-Info:") && t.to_ascii_uppercase().contains("AES-128-CBC,")
        });
        if !supported_dek {
            return Err(KeyLoadError::Unsupported(
                "encrypted legacy PEM key uses an unsupported cipher; convert it with `ssh-keygen -p -f <key>`"
                    .into(),
            ));
        }
    }
    match keys::decode_secret_key(text, pass) {
        Ok(k) => Ok(k),
        Err(keys::Error::KeyIsEncrypted) => Err(KeyLoadError::NeedsPassphrase),
        Err(keys::Error::SshKey(ssh_key::Error::Ppk(ref p))) => {
            let dbg = format!("{p:?}");
            if dbg == "Encrypted" {
                Err(KeyLoadError::NeedsPassphrase)
            } else if dbg == "IncorrectMac" {
                Err(KeyLoadError::WrongPassphrase)
            } else {
                Err(KeyLoadError::Unsupported(p.to_string()))
            }
        }
        Err(keys::Error::SshKey(ssh_key::Error::Crypto)) | Err(keys::Error::Unpad(_)) => {
            Err(KeyLoadError::WrongPassphrase)
        }
        Err(e) => {
            let s = format!("{e:?}");
            if encrypted
                && (s.contains("DecryptFailed") || s.contains("Pkcs1(") || s.contains("Der("))
            {
                Err(KeyLoadError::WrongPassphrase)
            } else {
                Err(KeyLoadError::Unsupported(e.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_key_text() {
        let dir = tempfile::tempdir().unwrap();
        let plain = keygen(dir.path(), "plain", "ed25519", "");
        let enc = keygen(dir.path(), "enc", "rsa", "secret");
        // Indented and with CRLF, as pasted from a chat or web page.
        let messy: String = plain.lines().map(|l| format!("   {l}\r\n")).collect();
        assert_eq!(normalize_key_text(&messy), plain);
        assert_eq!(check_key_text(&messy), KeyCheck::Valid("Ed25519".into()));
        assert_eq!(check_key_text(&enc), KeyCheck::Encrypted);
        assert_eq!(
            check_key_text("ssh-ed25519 AAAAC3Nza me@laptop"),
            KeyCheck::PublicKey
        );
        assert_eq!(check_key_text("hello"), KeyCheck::Invalid);

        // The classic PEM format ("BEGIN RSA PRIVATE KEY"), as Electerm and older tools show it.
        let pem_path = dir.path().join("pem");
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f"])
                .arg(&pem_path)
                .status()
                .unwrap()
                .success()
        );
        let pem = std::fs::read_to_string(&pem_path).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        assert_eq!(check_key_text(&pem), KeyCheck::Valid("RSA".into()));
    }

    fn keygen(dir: &Path, name: &str, kind: &str, pass: &str) -> String {
        let path = dir.join(name);
        let ok = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", kind, "-N", pass, "-C", "test", "-f"])
            .arg(&path)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        std::fs::read_to_string(path).unwrap()
    }

    /// About one P-256 key in 256 has a private scalar OpenSSH stores in 31 bytes (no leading
    /// zero); such keys must load too (patched ssh-key, see vendor/ssh-key/TERNARYSHELL-PATCH.md).
    #[test]
    fn ecdsa_key_with_a_short_scalar() {
        const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQF63eDOnWy5LAd1qI1YxPTqWNJ/goj
p4uSW5X/5kykg00lNE1WGFQ0v8N705C02BWk0vi8YILznw2ZVZIWWcGLAAAAuK09AEutPQ
BLAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAXrd4M6dbLksB3W
ojVjE9OpY0n+CiOni5Jblf/mTKSDTSU0TVYYVDS/w3vTkLTYFaTS+LxggvOfDZlVkhZZwY
sAAAAfVxLFmQxOYgK2TXCYjeG6RGUwirpBOBwlt9dO4uhNSgAAAB5pbGhhbUBpbGhhbXMt
TWFjQm9vay1Qcm8ubG9jYWwBAgM=
-----END OPENSSH PRIVATE KEY-----";
        let key = decode_key(KEY, None).unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp256");
    }

    #[test]
    fn decodes_keys_and_classifies_passphrase_errors() {
        let dir = tempfile::tempdir().unwrap();
        let plain = keygen(dir.path(), "ed", "ed25519", "");
        assert!(!is_encrypted(&plain));
        assert_eq!(
            decode_key(&plain, Some("ignored"))
                .unwrap()
                .algorithm()
                .as_str(),
            "ssh-ed25519"
        );

        let ecdsa = keygen(dir.path(), "ec", "ecdsa", "");
        assert!(
            decode_key(&ecdsa, None)
                .unwrap()
                .algorithm()
                .as_str()
                .starts_with("ecdsa-sha2")
        );
        let rsa = keygen(dir.path(), "rsa", "rsa", "");
        assert!(decode_key(&rsa, None).unwrap().algorithm().is_rsa());

        let enc = keygen(dir.path(), "enc", "ed25519", "secret");
        assert!(is_encrypted(&enc));
        assert_eq!(
            decode_key(&enc, None).unwrap_err(),
            KeyLoadError::NeedsPassphrase
        );
        assert_eq!(
            decode_key(&enc, Some("nope")).unwrap_err(),
            KeyLoadError::WrongPassphrase
        );
        assert!(decode_key(&enc, Some("secret")).is_ok());
        assert!(matches!(
            decode_key("garbage", None),
            Err(KeyLoadError::Unsupported(_))
        ));
    }
}
