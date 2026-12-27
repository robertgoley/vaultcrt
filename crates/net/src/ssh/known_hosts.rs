//! Adapted from TernaryShell (`src/ssh/known_hosts.rs`, commit `ca1c818`, MIT).

//! known_hosts handling, written for this app instead of using russh's helper so that:
//! - a malformed line is skipped on its own instead of hiding every line after it,
//! - hashed hosts (`|1|salt|hash`, the default on Debian/Ubuntu), host lists and wildcards match,
//! - `@revoked` keys are refused outright,
//! - a key of a *different type* than the recorded one is reported as a change, not as a new
//!   host (an attacker can simply offer another key type),
//! - entries are replaced by content under a process-wide lock, never by line number.

use std::io;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use russh::keys::{HashAlg, PublicKey};
use sha1::Sha1;

use super::write_private;

/// A key recorded for a host, for display: algorithm and SHA-256 fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownKey {
    pub algorithm: String,
    pub fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    /// The offered key is recorded for this host.
    Known,
    /// The offered key is explicitly revoked.
    Revoked,
    /// Nothing is recorded for this host.
    Unknown,
    /// Different keys are recorded for this host (same or other key type).
    Changed { known: Vec<KnownKey> },
}

/// `host` or `[host]:port`, lowercased, as written in known_hosts.
pub fn host_spec(host: &str, port: u16) -> String {
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

struct Line<'a> {
    marker: Option<&'a str>,
    hosts: &'a str,
    algorithm: &'a str,
    key: &'a str,
}

fn parse_line(line: &str) -> Option<Line<'_>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let mut first = parts.next()?;
    let marker = if first.starts_with('@') {
        let m = first;
        first = parts.next()?;
        Some(m)
    } else {
        None
    };
    let algorithm = parts.next()?;
    let key = parts.next()?;
    Some(Line {
        marker,
        hosts: first,
        algorithm,
        key,
    })
}

fn hashed_matches(pattern: &str, spec: &str) -> bool {
    // |1|base64(salt)|base64(HMAC-SHA1(salt, host))
    let mut it = pattern.trim_start_matches("|1|").splitn(2, '|');
    let (Some(salt), Some(hash)) = (it.next(), it.next()) else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (B64.decode(salt), B64.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(spec.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// `*` / `?` wildcard match without recursion (linear backtracking on the last `*`).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Whether a known_hosts host field (comma-separated patterns, hashes, negations) covers `spec`.
fn hosts_match(field: &str, spec: &str) -> bool {
    let mut matched = false;
    for pattern in field.split(',') {
        if pattern.starts_with("|1|") {
            matched |= hashed_matches(pattern, spec);
        } else if let Some(neg) = pattern.strip_prefix('!') {
            if wildcard_match(neg, spec) {
                return false;
            }
        } else if wildcard_match(pattern, spec) {
            matched = true;
        }
    }
    matched
}

fn display_key(algorithm: &str, key_b64: &str) -> KnownKey {
    let fingerprint = russh::keys::parse_public_key_base64(key_b64)
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "?".into());
    KnownKey {
        algorithm: algorithm.to_string(),
        fingerprint,
    }
}

/// The offered key as (algorithm, base64 blob).
pub fn key_parts(key: &PublicKey) -> (String, String) {
    let openssh = key.to_openssh().unwrap_or_default();
    let mut parts = openssh.split_whitespace();
    let algorithm = parts.next().unwrap_or_default().to_string();
    let blob = parts.next().unwrap_or_default().to_string();
    (algorithm, blob)
}

/// Checks the offered key against the app's own file (errors reading it are fatal) and the
/// user's OpenSSH file (read-only, errors ignored).
pub fn check(
    own: &Path,
    user: Option<&Path>,
    host: &str,
    port: u16,
    key: &PublicKey,
) -> io::Result<Check> {
    let spec = host_spec(host, port);
    let (algorithm, blob) = key_parts(key);
    let own_text = match std::fs::read_to_string(own) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let user_text = user.and_then(|u| std::fs::read_to_string(u).ok());
    // `@revoked` entries apply unconditionally from both files.
    for text in own_text.iter().chain(user_text.iter()) {
        for line in text.lines().filter_map(parse_line) {
            if line.marker == Some("@revoked") && hosts_match(line.hosts, &spec) && line.key == blob
            {
                return Ok(Check::Revoked);
            }
        }
    }
    let mut known = Vec::new();
    let mut found = false;
    let mut own_has_host = false;
    if let Some(text) = &own_text {
        for line in text.lines().filter_map(parse_line) {
            if line.marker.is_some() || !hosts_match(line.hosts, &spec) {
                continue;
            }
            own_has_host = true;
            if line.algorithm == algorithm && line.key == blob {
                found = true;
            } else {
                known.push(display_key(line.algorithm, line.key));
            }
        }
    }
    // Once TernaryShell's own file records a host (e.g. after replacing a changed key),
    // plain entries in the read-only user file no longer vouch for old keys of that host.
    if !own_has_host && let Some(text) = &user_text {
        for line in text.lines().filter_map(parse_line) {
            if line.marker.is_some() || !hosts_match(line.hosts, &spec) {
                continue;
            }
            if line.algorithm == algorithm && line.key == blob {
                found = true;
            } else {
                known.push(display_key(line.algorithm, line.key));
            }
        }
    }
    if found {
        Ok(Check::Known)
    } else if known.is_empty() {
        Ok(Check::Unknown)
    } else {
        known.dedup();
        Ok(Check::Changed { known })
    }
}

/// Key types recorded for a host, so the client can ask the server for one of those first
/// (as OpenSSH does) instead of triggering a "changed key" warning for a new key type.
pub fn known_algorithms(own: &Path, user: Option<&Path>, host: &str, port: u16) -> Vec<String> {
    let spec = host_spec(host, port);
    let mut out = Vec::new();
    for path in std::iter::once(own).chain(user) {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().filter_map(parse_line) {
            if line.marker.is_none()
                && hosts_match(line.hosts, &spec)
                && !out.iter().any(|a| a == line.algorithm)
            {
                out.push(line.algorithm.to_string());
            }
        }
        // Own entries supersede user entries for the same host.
        if !out.is_empty() {
            break;
        }
    }
    out
}

static WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Records `key` for the host in the app's file, replacing any entry this app wrote for the
/// same host (by content, under a lock, so concurrent tabs can't lose each other's entries).
pub fn learn(own: &Path, host: &str, port: u16, key: &PublicKey) -> io::Result<()> {
    let _guard = WRITE_LOCK.lock();
    let spec = host_spec(host, port);
    let (algorithm, blob) = key_parts(key);
    let existing = match std::fs::read_to_string(own) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut out = String::new();
    for raw in existing.lines() {
        let replaced = parse_line(raw)
            .is_some_and(|l| l.marker.is_none() && l.hosts.eq_ignore_ascii_case(&spec));
        if !replaced {
            out.push_str(raw);
            out.push('\n');
        }
    }
    out.push_str(&format!("{spec} {algorithm} {blob}\n"));
    write_private(own, out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keygen(dir: &Path, name: &str, kind: &str) -> PublicKey {
        let path = dir.join(name);
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", kind, "-N", "", "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let text = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        russh::keys::parse_public_key_base64(text.split_whitespace().nth(1).unwrap()).unwrap()
    }

    #[test]
    fn known_unknown_changed_revoked_and_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let ed = keygen(dir.path(), "ed", "ed25519");
        let ed2 = keygen(dir.path(), "ed2", "ed25519");
        let ec = keygen(dir.path(), "ec", "ecdsa");
        let own = dir.path().join("own");
        let user = dir.path().join("user");

        assert_eq!(
            check(&own, None, "Web.Example", 22, &ed).unwrap(),
            Check::Unknown
        );
        learn(&own, "Web.Example", 22, &ed).unwrap();
        assert_eq!(
            check(&own, None, "web.example", 22, &ed).unwrap(),
            Check::Known,
            "case-insensitive"
        );
        assert!(matches!(
            check(&own, None, "web.example", 22, &ed2).unwrap(),
            Check::Changed { .. }
        ));
        // Another key type is a change too, not an unknown host.
        match check(&own, None, "web.example", 22, &ec).unwrap() {
            Check::Changed { known } => assert_eq!(known[0].algorithm, "ssh-ed25519"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            known_algorithms(&own, None, "web.example", 22),
            ["ssh-ed25519"]
        );
        // Re-learning replaces the entry instead of piling up lines.
        learn(&own, "web.example", 22, &ed2).unwrap();
        assert_eq!(std::fs::read_to_string(&own).unwrap().lines().count(), 1);

        // A user file with a broken line, a hashed entry and a revoked key.
        let (alg, blob) = key_parts(&ec);
        let salt = [7u8; 20];
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&salt).unwrap();
        mac.update(b"[db.internal]:2222");
        let hashed = format!(
            "|1|{}|{}",
            B64.encode(salt),
            B64.encode(mac.finalize().into_bytes())
        );
        let (_, ed_blob) = key_parts(&ed);
        std::fs::write(
            &user,
            format!(
                "garbage line\nbroken ssh-ed25519 !!notbase64\n{hashed} {alg} {blob}\n@revoked * ssh-ed25519 {ed_blob}\n"
            ),
        )
        .unwrap();
        assert_eq!(
            check(&own, Some(&user), "db.internal", 2222, &ec).unwrap(),
            Check::Known
        );
        assert_eq!(
            check(&own, Some(&user), "db.internal", 22, &ec).unwrap(),
            Check::Unknown,
            "port matters"
        );
        assert_eq!(
            check(&own, Some(&user), "anything", 22, &ed).unwrap(),
            Check::Revoked
        );
    }

    #[test]
    fn wildcards_without_recursion() {
        assert!(wildcard_match("*.example.com", "a.example.com"));
        assert!(wildcard_match("h?st", "host"));
        assert!(!wildcard_match("*.example.com", "example.com"));
        let long = "*".repeat(100_000);
        assert!(wildcard_match(&long, "x"));
        let evil = format!("{}b", "*a".repeat(30));
        assert!(!wildcard_match(&evil, &"a".repeat(60)));
    }

    #[test]
    fn own_entry_supersedes_user_entry_for_same_host() {
        let dir = tempfile::tempdir().unwrap();
        let old_key = keygen(dir.path(), "old", "ed25519");
        let new_key = keygen(dir.path(), "new", "ed25519");
        let own = dir.path().join("own");
        let user = dir.path().join("user");

        // User's ~/.ssh/known_hosts has the old key; TernaryShell's own file learned the rotated key.
        let (alg, old_blob) = key_parts(&old_key);
        std::fs::write(&user, format!("rotated.example {alg} {old_blob}\n")).unwrap();
        learn(&own, "rotated.example", 22, &new_key).unwrap();

        assert_eq!(
            check(&own, Some(&user), "rotated.example", 22, &new_key).unwrap(),
            Check::Known
        );
        assert!(
            matches!(
                check(&own, Some(&user), "rotated.example", 22, &old_key).unwrap(),
                Check::Changed { .. }
            ),
            "old key in user known_hosts must not bypass the newer key trusted in own known_hosts"
        );
    }
}

/// Outcome of verifying a server host certificate against `@cert-authority` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertCheck {
    /// The certificate is a valid host certificate signed by a trusted CA for this host.
    Trusted {
        /// Key ID of the certificate (informational).
        key_id: String,
    },
    /// The certificate must not be trusted; `reason` explains why.
    Rejected { reason: String },
}

fn read_known_hosts(
    own: &Path,
    user: Option<&Path>,
) -> io::Result<(Option<String>, Option<String>)> {
    let own_text = match std::fs::read_to_string(own) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let user_text = user.and_then(|u| std::fs::read_to_string(u).ok());
    Ok((own_text, user_text))
}

fn blob_of(key: &PublicKey) -> String {
    key_parts(key).1
}

/// Verifies an OpenSSH host certificate presented by `host:port`.
///
/// Accepts only when all of the following hold (mirroring OpenSSH client behavior):
/// - the certificate is a host certificate,
/// - its signature verifies against the CA key embedded in it,
/// - that CA key matches an `@cert-authority` entry (in VaultCRT's `known_hosts` or the
///   user's `~/.ssh/known_hosts`) whose host patterns match `host:port`,
/// - the current time is within `valid_after <= now < valid_before`,
/// - `valid_principals` is empty (any host) or contains the host name,
/// - the certificate has no critical options (none are defined for host certificates),
/// - neither the certified host key nor the CA key is listed in an `@revoked` entry.
pub fn check_certificate(
    own: &Path,
    user: Option<&Path>,
    host: &str,
    port: u16,
    cert: &russh::keys::Certificate,
) -> io::Result<CertCheck> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    check_certificate_at(own, user, host, port, cert, now)
}

/// [`check_certificate`] with an explicit Unix timestamp (for tests).
pub fn check_certificate_at(
    own: &Path,
    user: Option<&Path>,
    host: &str,
    port: u16,
    cert: &russh::keys::Certificate,
    now: u64,
) -> io::Result<CertCheck> {
    let reject = |reason: String| Ok(CertCheck::Rejected { reason });
    if !cert.cert_type().is_host() {
        return reject("certificate is not a host certificate".into());
    }
    let spec = host_spec(host, port);
    let (own_text, user_text) = read_known_hosts(own, user)?;
    let texts: Vec<&String> = own_text.iter().chain(user_text.iter()).collect();

    let ca_key = PublicKey::new(cert.signature_key().clone(), "");
    let inner_key = PublicKey::new(cert.public_key().clone(), "");
    let ca_blob = blob_of(&ca_key);
    let inner_blob = blob_of(&inner_key);
    let cert_blob = cert.to_bytes().map(|b| B64.encode(b)).unwrap_or_default();

    // Revocation applies to the certified host key, the signing CA, or the certificate itself.
    for text in &texts {
        for line in text.lines().filter_map(parse_line) {
            if line.marker == Some("@revoked")
                && hosts_match(line.hosts, &spec)
                && (line.key == inner_blob || line.key == ca_blob || line.key == cert_blob)
            {
                let what = if line.key == ca_blob {
                    "signing CA"
                } else {
                    "host key"
                };
                return reject(format!("the {what} is @revoked"));
            }
        }
    }

    // Find a trusted CA for this host.
    let mut ca_trusted = false;
    'outer: for text in &texts {
        for line in text.lines().filter_map(parse_line) {
            if line.marker == Some("@cert-authority")
                && line.key == ca_blob
                && hosts_match(line.hosts, &spec)
            {
                ca_trusted = true;
                break 'outer;
            }
        }
    }
    if !ca_trusted {
        return reject(format!(
            "no matching @cert-authority entry for the signing CA {}",
            ca_key.fingerprint(HashAlg::Sha256)
        ));
    }

    // Signature by the embedded CA key, CA fingerprint match, and validity window.
    let ca_fingerprint = ca_key.fingerprint(HashAlg::Sha256);
    if cert.validate_at(now, [&ca_fingerprint]).is_err() {
        if !(cert.valid_after() <= now && now < cert.valid_before()) {
            return reject(format!(
                "certificate is not valid at the current time (valid {}..{})",
                cert.valid_after(),
                cert.valid_before()
            ));
        }
        return reject("certificate signature verification failed".into());
    }

    let principals = cert.valid_principals();
    let host_name = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !principals.is_empty()
        && !principals
            .iter()
            .any(|p| p.to_ascii_lowercase() == host_name || p.to_ascii_lowercase() == spec)
    {
        return reject(format!(
            "certificate is not valid for host {host_name} (principals: {})",
            principals.join(", ")
        ));
    }

    if !cert.critical_options().is_empty() {
        let names: Vec<&str> = cert.critical_options().keys().map(String::as_str).collect();
        return reject(format!(
            "certificate has unsupported critical options: {}",
            names.join(", ")
        ));
    }

    Ok(CertCheck::Trusted {
        key_id: cert.key_id().to_string(),
    })
}

#[cfg(test)]
mod cert_tests {
    use super::*;
    use russh::keys::Certificate;
    use std::process::Command;

    fn run_keygen(args: &[&str], path: &Path) {
        let status = Command::new("ssh-keygen")
            .args(args)
            .arg(path)
            .status()
            .expect("run ssh-keygen");
        assert!(status.success(), "ssh-keygen {args:?} failed");
    }

    fn gen_key(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &path);
        path
    }

    /// Signs `subject`.pub with the CA, producing `subject`-cert.pub.
    fn sign_host_cert(ca: &Path, subject: &Path, principals: &str, validity: &str) -> Certificate {
        let status = Command::new("ssh-keygen")
            .args(["-q", "-s"])
            .arg(ca)
            .args(["-I", "test-cert", "-h", "-n", principals, "-V", validity])
            .arg(subject.with_extension("pub"))
            .status()
            .expect("run ssh-keygen -s");
        assert!(status.success());
        russh::keys::load_openssh_certificate(subject.with_file_name(format!(
            "{}-cert.pub",
            subject.file_name().unwrap().to_string_lossy()
        )))
        .unwrap()
    }

    fn pub_line(key_path: &Path) -> String {
        let text = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();
        let mut it = text.split_whitespace();
        format!("{} {}", it.next().unwrap(), it.next().unwrap())
    }

    fn rejected_reason(c: CertCheck) -> String {
        match c {
            CertCheck::Rejected { reason } => reason,
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    use std::path::PathBuf;

    #[test]
    fn valid_host_cert_from_trusted_ca_is_accepted_without_tofu() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let host = gen_key(dir.path(), "host");
        let cert = sign_host_cert(&ca, &host, "web.example,alias.example", "-1d:+1d");
        let own = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        std::fs::write(
            &user,
            format!("@cert-authority *.example {}\n", pub_line(&ca)),
        )
        .unwrap();

        let ok = check_certificate(&own, Some(&user), "web.example", 22, &cert).unwrap();
        assert!(matches!(ok, CertCheck::Trusted { .. }), "{ok:?}");
        // Case-insensitive principal match, non-default port with [host]:port CA pattern.
        std::fs::write(
            &own,
            format!("@cert-authority [WEB.example]:2222 {}\n", pub_line(&ca)),
        )
        .unwrap();
        let ok = check_certificate(&own, None, "WEB.example", 2222, &cert).unwrap();
        assert!(matches!(ok, CertCheck::Trusted { .. }), "{ok:?}");
        // Nothing was learned into known_hosts by verification.
        assert!(!std::fs::read_to_string(&own).unwrap().contains("\nweb"));
    }

    #[test]
    fn cert_with_empty_principals_is_valid_for_any_host() {
        use russh::keys::ssh_key::certificate;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = gen_key(dir.path(), "ca");
        let host_path = gen_key(dir.path(), "host");
        let ca = russh::keys::load_secret_key(&ca_path, None).unwrap();
        let host = russh::keys::load_secret_key(&host_path, None).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut builder = certificate::Builder::new(
            vec![7u8; 32],
            host.public_key().key_data().clone(),
            now - 3600,
            now + 3600,
        )
        .unwrap();
        builder
            .cert_type(certificate::CertType::Host)
            .unwrap()
            .key_id("wildcard")
            .unwrap()
            .all_principals_valid()
            .unwrap();
        let cert = builder.sign(&ca).unwrap();
        assert!(cert.valid_principals().is_empty());

        let own = dir.path().join("known_hosts");
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&ca_path))).unwrap();
        let ok = check_certificate(&own, None, "whatever.example", 22, &cert).unwrap();
        assert!(matches!(ok, CertCheck::Trusted { .. }), "{ok:?}");

        // Critical options on a host certificate are not understood and must be rejected.
        let mut builder = certificate::Builder::new(
            vec![9u8; 32],
            host.public_key().key_data().clone(),
            now - 3600,
            now + 3600,
        )
        .unwrap();
        builder
            .cert_type(certificate::CertType::Host)
            .unwrap()
            .all_principals_valid()
            .unwrap()
            .critical_option("force-command", "/bin/true")
            .unwrap();
        let crit = builder.sign(&ca).unwrap();
        let r = check_certificate(&own, None, "whatever.example", 22, &crit).unwrap();
        assert!(rejected_reason(r).contains("critical options"));
    }

    #[test]
    fn expired_or_not_yet_valid_cert_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let host = gen_key(dir.path(), "host");
        let own = dir.path().join("known_hosts");
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&ca))).unwrap();

        let expired = sign_host_cert(&ca, &host, "web.example", "20200101:20200102");
        let r = check_certificate(&own, None, "web.example", 22, &expired).unwrap();
        assert!(rejected_reason(r).contains("not valid at the current time"));

        let host2 = gen_key(dir.path(), "host2");
        let future = sign_host_cert(&ca, &host2, "web.example", "20990101:20990102");
        let r = check_certificate(&own, None, "web.example", 22, &future).unwrap();
        assert!(rejected_reason(r).contains("not valid at the current time"));

        // Explicit timestamps: inside the window is fine.
        let ok = check_certificate_at(
            &own,
            None,
            "web.example",
            22,
            &expired,
            1_577_854_800 + 3600,
        )
        .unwrap();
        assert!(matches!(ok, CertCheck::Trusted { .. }), "{ok:?}");
    }

    #[test]
    fn wrong_principal_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let host = gen_key(dir.path(), "host");
        let cert = sign_host_cert(&ca, &host, "other.example", "-1d:+1d");
        let own = dir.path().join("known_hosts");
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&ca))).unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("not valid for host"));
    }

    #[test]
    fn untrusted_ca_or_pattern_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let other_ca = gen_key(dir.path(), "other_ca");
        let host = gen_key(dir.path(), "host");
        let cert = sign_host_cert(&ca, &host, "web.example", "-1d:+1d");
        let own = dir.path().join("known_hosts");

        // No entries at all.
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("no matching @cert-authority"));

        // A different CA is trusted.
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&other_ca))).unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("no matching @cert-authority"));

        // The right CA, but its pattern does not cover this host, or is negated.
        std::fs::write(
            &own,
            format!(
                "@cert-authority *.internal {}\n@cert-authority *,!web.example {}\n",
                pub_line(&ca),
                pub_line(&ca)
            ),
        )
        .unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("no matching @cert-authority"));

        // A plain (non-CA) known_hosts entry for the CA key does not make it a CA.
        std::fs::write(&own, format!("* {}\n", pub_line(&ca))).unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("no matching @cert-authority"));
    }

    #[test]
    fn revoked_host_key_or_ca_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let host = gen_key(dir.path(), "host");
        let cert = sign_host_cert(&ca, &host, "web.example", "-1d:+1d");
        let own = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        let ca_line = format!("@cert-authority * {}\n", pub_line(&ca));

        std::fs::write(&own, format!("{ca_line}@revoked * {}\n", pub_line(&host))).unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("@revoked"));

        // CA revoked in the user's file.
        std::fs::write(&own, &ca_line).unwrap();
        std::fs::write(&user, format!("@revoked * {}\n", pub_line(&ca))).unwrap();
        let r = check_certificate(&own, Some(&user), "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("signing CA is @revoked"));
    }

    #[test]
    fn user_cert_presented_as_host_cert_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let user_key = gen_key(dir.path(), "user");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-s"])
            .arg(&ca)
            .args(["-I", "u", "-n", "web.example"])
            .arg(user_key.with_extension("pub"))
            .status()
            .unwrap();
        assert!(status.success());
        let cert = russh::keys::load_openssh_certificate(dir.path().join("user-cert.pub")).unwrap();
        let own = dir.path().join("known_hosts");
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&ca))).unwrap();
        let r = check_certificate(&own, None, "web.example", 22, &cert).unwrap();
        assert!(rejected_reason(r).contains("not a host certificate"));
    }

    #[test]
    fn raw_key_verification_ignores_cert_authority_lines() {
        let dir = tempfile::tempdir().unwrap();
        let ca = gen_key(dir.path(), "ca");
        let host = gen_key(dir.path(), "host");
        let host_pub = russh::keys::parse_public_key_base64(
            pub_line(&host).split_whitespace().nth(1).unwrap(),
        )
        .unwrap();
        let own = dir.path().join("known_hosts");
        // Only a CA entry: the raw host key is still unknown (CA lines are not host keys).
        std::fs::write(&own, format!("@cert-authority * {}\n", pub_line(&ca))).unwrap();
        assert_eq!(
            check(&own, None, "web.example", 22, &host_pub).unwrap(),
            Check::Unknown
        );
        learn(&own, "web.example", 22, &host_pub).unwrap();
        assert_eq!(
            check(&own, None, "web.example", 22, &host_pub).unwrap(),
            Check::Known
        );
        let text = std::fs::read_to_string(&own).unwrap();
        assert!(text.contains("@cert-authority *"), "{text}");
    }
}

/// Whether VaultCRT's `known_hosts` or the user's `~/.ssh/known_hosts` has an
/// `@cert-authority` entry whose host patterns match `host:port`.
///
/// Like OpenSSH, the client advertises host certificate algorithms only when this is true;
/// otherwise the server's plain host key is negotiated and raw-key verification applies.
/// Unreadable files count as having no entry.
pub fn has_cert_authority_for(own: &Path, user: Option<&Path>, host: &str, port: u16) -> bool {
    let spec = host_spec(host, port);
    for path in std::iter::once(own).chain(user) {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        if text
            .lines()
            .filter_map(parse_line)
            .any(|line| line.marker == Some("@cert-authority") && hosts_match(line.hosts, &spec))
        {
            return true;
        }
    }
    false
}

/// One displayable known_hosts entry for the Host Key Manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHostEntry {
    /// 0-based index of the line in the file (used to remove exactly this entry).
    pub line_index: usize,
    /// `@cert-authority`, `@revoked`, or empty.
    pub marker: String,
    /// Host patterns as written (may be hashed `|1|...`).
    pub hosts: String,
    pub algorithm: String,
    /// SHA-256 fingerprint, or `?` if the key blob does not parse.
    pub fingerprint: String,
    /// The original line.
    pub raw: String,
}

/// Lists the entries of a known_hosts file (comments and blank lines skipped).
/// A missing file yields an empty list.
pub fn list_entries(path: &Path) -> io::Result<Vec<KnownHostEntry>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let Some(line) = parse_line(raw) else {
            continue;
        };
        out.push(KnownHostEntry {
            line_index: idx,
            marker: line.marker.unwrap_or_default().to_string(),
            hosts: line.hosts.to_string(),
            algorithm: line.algorithm.to_string(),
            fingerprint: display_key(line.algorithm, line.key).fingerprint,
            raw: raw.to_string(),
        });
    }
    Ok(out)
}

/// Removes the entry at `line_index` from the app's own known_hosts, but only if that
/// line still equals `expected_raw` (so a concurrent change cannot remove the wrong
/// entry). Atomic write, `0600` on Unix. Returns false when the line changed.
pub fn remove_entry(own: &Path, line_index: usize, expected_raw: &str) -> io::Result<bool> {
    let _guard = WRITE_LOCK.lock();
    let text = std::fs::read_to_string(own)?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.get(line_index).map(|l| l.trim_end()) != Some(expected_raw.trim_end()) {
        return Ok(false);
    }
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        if i != line_index {
            out.push_str(l);
            out.push('\n');
        }
    }
    write_private(own, out.as_bytes())?;
    Ok(true)
}

/// Validates a host pattern list for an `@cert-authority` entry.
pub fn validate_host_patterns(patterns: &str) -> Result<(), String> {
    let p = patterns.trim();
    if p.is_empty() {
        return Err("enter a host pattern".into());
    }
    if p.starts_with('@')
        || p.split_whitespace().count() != 1
        || p.contains(',') && p.split(',').any(str::is_empty)
    {
        return Err("host patterns must be a single comma-separated list without spaces".into());
    }
    Ok(())
}

/// Parses a CA public key given as an OpenSSH public key line
/// (`ssh-ed25519 AAAA... comment`) and returns `(algorithm, base64)`.
pub fn parse_ca_public_key(text: &str) -> Result<(String, String), String> {
    let mut parts = text.split_whitespace();
    let first = parts.next().ok_or("paste the CA public key")?;
    let (algorithm, blob) =
        if first.starts_with("ssh-") || first.starts_with("ecdsa-") || first.starts_with("sk-") {
            (first, parts.next().ok_or("missing key data")?)
        } else {
            return Err("expected an OpenSSH public key such as 'ssh-ed25519 AAAA...'".into());
        };
    let key = russh::keys::parse_public_key_base64(blob)
        .map_err(|e| format!("invalid public key: {e}"))?;
    let (actual, blob) = key_parts(&key);
    if actual != algorithm {
        return Err(format!(
            "key type {algorithm} does not match the key data ({actual})"
        ));
    }
    Ok((algorithm.to_string(), blob))
}

/// Appends `@cert-authority <patterns> <algorithm> <key>` to the app's own known_hosts.
/// Atomic write, `0600` on Unix. Duplicate entries are not added twice.
pub fn add_cert_authority(own: &Path, patterns: &str, ca_public_key: &str) -> io::Result<()> {
    validate_host_patterns(patterns).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (algorithm, blob) = parse_ca_public_key(ca_public_key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let _guard = WRITE_LOCK.lock();
    let mut text = match std::fs::read_to_string(own) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let patterns = patterns.trim();
    let duplicate = text
        .lines()
        .filter_map(parse_line)
        .any(|l| l.marker == Some("@cert-authority") && l.hosts == patterns && l.key == blob);
    if duplicate {
        return Ok(());
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("@cert-authority {patterns} {algorithm} {blob}\n"));
    write_private(own, text.as_bytes())
}

#[cfg(test)]
mod manager_tests {
    use super::*;

    #[test]
    fn list_remove_and_add_cert_authority() {
        let dir = tempfile::tempdir().unwrap();
        let ca = keygen(dir.path(), "ca", "ed25519");
        let host = keygen(dir.path(), "host", "ed25519");
        let own = dir.path().join("known_hosts");
        learn(&own, "a.example", 22, &host).unwrap();
        std::fs::write(
            &own,
            format!(
                "{}@revoked * {}\n# comment\n",
                std::fs::read_to_string(&own).unwrap(),
                openssh(&host)
            ),
        )
        .unwrap();
        let entries = list_entries(&own).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hosts, "a.example");
        assert_eq!(entries[0].marker, "");
        assert!(entries[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(entries[1].marker, "@revoked");

        // Stale content is not removed.
        assert!(!remove_entry(&own, 0, "something else").unwrap());
        assert_eq!(list_entries(&own).unwrap().len(), 2);
        assert!(remove_entry(&own, entries[0].line_index, &entries[0].raw).unwrap());
        let left = list_entries(&own).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].marker, "@revoked");

        let ca_text = ca.to_openssh().unwrap();
        add_cert_authority(&own, "*.example.com", &ca_text).unwrap();
        add_cert_authority(&own, "*.example.com", &ca_text).unwrap();
        let all = list_entries(&own).unwrap();
        assert_eq!(
            all.iter().filter(|e| e.marker == "@cert-authority").count(),
            1
        );
        assert!(has_cert_authority_for(&own, None, "x.example.com", 22));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&own).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(add_cert_authority(&own, "bad pattern", &ca_text).is_err());
        assert!(add_cert_authority(&own, "*", "not a key").is_err());
        assert!(parse_ca_public_key("ssh-rsa AAAA").is_err());
    }

    fn keygen(dir: &Path, name: &str, kind: &str) -> PublicKey {
        let path = dir.join(name);
        assert!(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", kind, "-N", "", "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let text = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        russh::keys::parse_public_key_base64(text.split_whitespace().nth(1).unwrap()).unwrap()
    }

    fn openssh(key: &PublicKey) -> String {
        let (a, b) = key_parts(key);
        format!("{a} {b}")
    }
}
