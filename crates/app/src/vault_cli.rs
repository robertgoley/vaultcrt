//! Headless/offline CLI for inspecting and managing VaultCRT's local encrypted vault (`vault.enc`).
//!
//! Invoked via `vaultcrt vault <list|get|set|delete|passwd> [--vault <path>] [--config-dir <dir>]`
//! before GUI/winit initialization so it works completely offline without X11/Wayland.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use vaultcrt_core::traits::{CredentialStore, EncryptedFileCredentialStore, default_vault_path};
use zeroize::Zeroizing;

pub const PASSPHRASE_ENV: &str = "VAULTCRT_VAULT_PASSPHRASE";
/// New master passphrase for `vaultcrt vault passwd` (scripts/automation).
pub const NEW_PASSPHRASE_ENV: &str = "VAULTCRT_NEW_VAULT_PASSPHRASE";

#[derive(Debug, PartialEq, Eq)]
enum VaultCmd {
    Help,
    List,
    Get { key: String },
    Set { key: String },
    Delete { key: String },
    Passwd,
}

#[derive(Debug)]
struct ParsedVaultArgs {
    cmd: VaultCmd,
    vault_path: PathBuf,
}

pub fn usage_text() -> &'static str {
    "VaultCRT Offline Vault CLI (Argon2id + XChaCha20-Poly1305)

USAGE:
  vaultcrt vault list   [--vault <path>] [--config-dir <dir>]
  vaultcrt vault get    <key> [--vault <path>] [--config-dir <dir>]
  vaultcrt vault set    <key> [--vault <path>] [--config-dir <dir>]
  vaultcrt vault delete <key> [--vault <path>] [--config-dir <dir>]
  vaultcrt vault passwd       [--vault <path>] [--config-dir <dir>]

OPTIONS:
  --vault <path>       Explicit path to vault.enc (overrides --config-dir)
  --config-dir <dir>   Config directory containing vault.enc
  -h, --help           Show this help message

PASSPHRASE:
  Set the VAULTCRT_VAULT_PASSPHRASE environment variable (for scripts/automation),
  or omit it to be prompted interactively on a TTY (echo disabled on Unix).
  `vault passwd` changes the master passphrase: it verifies the current one, then reads
  the new one from VAULTCRT_NEW_VAULT_PASSPHRASE or prompts twice (with confirmation)
  on a TTY. The vault is re-encrypted with a fresh Argon2id salt and nonce.
  Passphrases are never accepted as CLI flags so they do not appear in process lists.

DEFAULT VAULT LOCATION:
  Linux:   ~/.config/vaultcrt/vault.enc (or $XDG_CONFIG_HOME/vaultcrt/vault.enc)
  Windows: %APPDATA%\\VaultCRT\\vault.enc
"
}

fn parse_vault_args(
    args: &[String],
    default_config_dir: Option<PathBuf>,
) -> Result<ParsedVaultArgs> {
    let mut vault_override: Option<PathBuf> = None;
    let mut config_dir_override: Option<PathBuf> = default_config_dir;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => {
                let vault_path = resolve_vault_path(vault_override, config_dir_override);
                return Ok(ParsedVaultArgs {
                    cmd: VaultCmd::Help,
                    vault_path,
                });
            }
            "--vault" => {
                i += 1;
                let val = args
                    .get(i)
                    .context("--vault requires a file path (e.g. ~/.config/vaultcrt/vault.enc)")?;
                vault_override = Some(PathBuf::from(val));
            }
            other if other.starts_with("--vault=") => {
                vault_override = Some(PathBuf::from(&other["--vault=".len()..]));
            }
            "--config-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .context("--config-dir requires a directory path")?;
                config_dir_override = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config-dir=") => {
                config_dir_override = Some(PathBuf::from(&other["--config-dir=".len()..]));
            }
            "--passphrase" | "-p" => {
                bail!(
                    "Passing the passphrase as a CLI flag is not allowed (it leaks in process lists).                      Set {PASSPHRASE_ENV} or enter it interactively."
                );
            }
            other if other.starts_with("--passphrase=") => {
                bail!(
                    "Passing the passphrase as a CLI flag is not allowed (it leaks in process lists).                      Set {PASSPHRASE_ENV} or enter it interactively."
                );
            }
            other if other.starts_with('-') => {
                bail!("Unknown option '{other}'. Run 'vaultcrt vault --help' for usage.");
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let vault_path = resolve_vault_path(vault_override, config_dir_override);
    let Some(sub) = positional.first().map(String::as_str) else {
        return Ok(ParsedVaultArgs {
            cmd: VaultCmd::Help,
            vault_path,
        });
    };

    let cmd = match sub {
        "help" => VaultCmd::Help,
        "list" | "ls" => {
            if positional.len() > 1 {
                bail!("'vault list' takes no positional arguments");
            }
            VaultCmd::List
        }
        "get" => {
            let key = positional
                .get(1)
                .filter(|k| !k.trim().is_empty())
                .context("'vault get' requires a <key> argument")?
                .clone();
            if positional.len() > 2 {
                bail!("'vault get' takes only one <key> argument");
            }
            VaultCmd::Get { key }
        }
        "set" => {
            let key = positional
                .get(1)
                .filter(|k| !k.trim().is_empty())
                .context("'vault set' requires a <key> argument")?
                .clone();
            if positional.len() > 2 {
                bail!("'vault set' takes only one <key> argument");
            }
            VaultCmd::Set { key }
        }
        "passwd" | "password" | "change-passphrase" => {
            if positional.len() > 1 {
                bail!("'vault passwd' takes no positional arguments");
            }
            VaultCmd::Passwd
        }
        "delete" | "del" | "rm" => {
            let key = positional
                .get(1)
                .filter(|k| !k.trim().is_empty())
                .context("'vault delete' requires a <key> argument")?
                .clone();
            if positional.len() > 2 {
                bail!("'vault delete' takes only one <key> argument");
            }
            VaultCmd::Delete { key }
        }
        other => {
            bail!("Unknown vault subcommand '{other}'. Expected: list, get, set, delete, passwd.");
        }
    };

    Ok(ParsedVaultArgs { cmd, vault_path })
}

fn resolve_vault_path(vault_override: Option<PathBuf>, config_dir: Option<PathBuf>) -> PathBuf {
    if let Some(p) = vault_override {
        return p;
    }
    let dir = config_dir.unwrap_or_else(vaultcrt_core::config::default_config_dir);
    default_vault_path(&dir)
}

#[cfg(unix)]
struct EchoGuard {
    active: bool,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable() -> Self {
        let ok = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .is_ok_and(|s| s.success());
        Self { active: ok }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::process::Command::new("stty").arg("echo").status();
        }
    }
}

fn read_secret_line_tty(prompt: &str, err: &mut dyn Write) -> Result<Zeroizing<String>> {
    write!(err, "{prompt}")?;
    err.flush()?;
    #[cfg(unix)]
    let _guard = EchoGuard::disable();
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("read from terminal")?;
    #[cfg(unix)]
    {
        drop(_guard);
        writeln!(err)?;
        err.flush()?;
    }
    trim_trailing_newline(&mut line);
    Ok(line)
}

fn trim_trailing_newline(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

fn resolve_passphrase(
    env_override: Option<&str>,
    is_tty: bool,
    err: &mut dyn Write,
) -> Result<Zeroizing<String>> {
    if let Some(val) = env_override {
        if val.is_empty() {
            bail!("{PASSPHRASE_ENV} is set but empty.");
        }
        return Ok(Zeroizing::new(val.to_string()));
    }
    if !is_tty {
        bail!(
            "No interactive TTY available for passphrase prompt. Set {PASSPHRASE_ENV} in the environment."
        );
    }
    let pass = read_secret_line_tty("Vault passphrase: ", err)?;
    if pass.is_empty() {
        bail!("The vault passphrase must not be empty.");
    }
    Ok(pass)
}

fn read_secret_value(
    stdin: &mut dyn Read,
    is_tty: bool,
    err: &mut dyn Write,
) -> Result<Zeroizing<String>> {
    if is_tty {
        return read_secret_line_tty("Secret value: ", err);
    }
    let mut buf = Zeroizing::new(String::new());
    stdin
        .read_to_string(&mut buf)
        .context("read secret value from stdin")?;
    trim_trailing_newline(&mut buf);
    Ok(buf)
}

/// Executes `vaultcrt vault ...` using real process stdio and `VAULTCRT_VAULT_PASSPHRASE`.
pub fn run_from_args(args: &[String], default_config_dir: Option<PathBuf>) -> Result<()> {
    let env_pass = std::env::var(PASSPHRASE_ENV).ok();
    let env_new_pass = std::env::var(NEW_PASSPHRASE_ENV).ok();
    let is_tty = io::stdin().is_terminal();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_with_io(
        args,
        default_config_dir,
        env_pass.as_deref(),
        env_new_pass.as_deref(),
        is_tty,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        None,
    )
}

/// Testable entry point for the offline vault CLI.
#[allow(clippy::too_many_arguments)]
pub fn run_with_io(
    args: &[String],
    default_config_dir: Option<PathBuf>,
    passphrase_env: Option<&str>,
    new_passphrase_env: Option<&str>,
    is_tty: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    kdf_params: Option<(u32, u32, u32)>,
) -> Result<()> {
    let parsed = parse_vault_args(args, default_config_dir)?;
    if parsed.cmd == VaultCmd::Help {
        write!(stdout, "{}", usage_text())?;
        return Ok(());
    }

    let path: &Path = &parsed.vault_path;
    let passphrase = resolve_passphrase(passphrase_env, is_tty, stderr)?;

    match parsed.cmd {
        VaultCmd::Help => unreachable!(),
        VaultCmd::List => {
            if !path.exists() {
                writeln!(stderr, "Vault file does not exist yet: {}", path.display())?;
                return Ok(());
            }
            let store = EncryptedFileCredentialStore::open_with_params(
                path,
                passphrase.as_str(),
                kdf_params,
            )
            .map_err(|e| anyhow!("open vault {}: {e}", path.display()))?;
            for key in store.list_keys()? {
                writeln!(stdout, "{key}")?;
            }
            Ok(())
        }
        VaultCmd::Get { key } => {
            if !path.exists() {
                bail!("Vault file does not exist: {}", path.display());
            }
            let store = EncryptedFileCredentialStore::open_with_params(
                path,
                passphrase.as_str(),
                kdf_params,
            )
            .map_err(|e| anyhow!("open vault {}: {e}", path.display()))?;
            match store.get(&key)? {
                Some(val) => {
                    let val = Zeroizing::new(val);
                    writeln!(stdout, "{}", val.as_str())?;
                    Ok(())
                }
                None => bail!("Key not found in vault: {key}"),
            }
        }
        VaultCmd::Set { key } => {
            let value = read_secret_value(stdin, is_tty, stderr)?;
            let store = EncryptedFileCredentialStore::open_with_params(
                path,
                passphrase.as_str(),
                kdf_params,
            )
            .map_err(|e| anyhow!("open vault {}: {e}", path.display()))?;
            store
                .set(&key, value.as_str())
                .map_err(|e| anyhow!("store key '{key}': {e}"))?;
            writeln!(stderr, "Stored '{key}' in {}", path.display())?;
            Ok(())
        }
        VaultCmd::Delete { key } => {
            if !path.exists() {
                bail!("Vault file does not exist: {}", path.display());
            }
            let store = EncryptedFileCredentialStore::open_with_params(
                path,
                passphrase.as_str(),
                kdf_params,
            )
            .map_err(|e| anyhow!("open vault {}: {e}", path.display()))?;
            if store.get(&key)?.is_none() {
                bail!("Key not found in vault: {key}");
            }
            store
                .delete(&key)
                .map_err(|e| anyhow!("delete key '{key}': {e}"))?;
            writeln!(stderr, "Deleted '{key}' from {}", path.display())?;
            Ok(())
        }
        VaultCmd::Passwd => {
            if !path.exists() {
                bail!("Vault file does not exist: {}", path.display());
            }
            // Verify the current master passphrase by decrypting the vault.
            let store = EncryptedFileCredentialStore::open_with_params(
                path,
                passphrase.as_str(),
                kdf_params,
            )
            .map_err(|e| anyhow!("open vault {}: {e}", path.display()))?;
            let new_pass = resolve_new_passphrase(new_passphrase_env, is_tty, stderr)?;
            if new_pass.as_str() == passphrase.as_str() {
                bail!("The new vault passphrase is the same as the current one.");
            }
            let result = store
                .change_passphrase(new_pass.as_str())
                .map_err(|e| anyhow!("change vault passphrase: {e}"));
            store.lock();
            result?;
            writeln!(
                stderr,
                "Changed the master passphrase of {} (re-encrypted with a fresh salt and nonce)",
                path.display()
            )?;
            Ok(())
        }
    }
}

/// Reads the new master passphrase for `vault passwd`.
fn resolve_new_passphrase(
    env_override: Option<&str>,
    is_tty: bool,
    err: &mut dyn Write,
) -> Result<Zeroizing<String>> {
    if let Some(val) = env_override {
        if val.is_empty() {
            bail!("{NEW_PASSPHRASE_ENV} is set but empty.");
        }
        return Ok(Zeroizing::new(val.to_string()));
    }
    if !is_tty {
        bail!(
            "No interactive TTY available for the new passphrase prompt. Set {NEW_PASSPHRASE_ENV} in the environment."
        );
    }
    let pass = read_secret_line_tty("New vault passphrase: ", err)?;
    if pass.is_empty() {
        bail!("The new vault passphrase must not be empty.");
    }
    let confirm = read_secret_line_tty("Confirm new vault passphrase: ", err)?;
    if pass.as_str() != confirm.as_str() {
        bail!("The new passphrases do not match.");
    }
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn vault_cli_set_list_get_delete_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_path = tmp.path().join("vault.enc");
        let vp = vault_path.to_string_lossy().to_string();
        let fast = Some((1024, 1, 1));

        // 1. set
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = &b"my-super-secret\n"[..];
        run_with_io(
            &s(&["set", "sess-1/logon_action/a1", "--vault", &vp]),
            None,
            Some("test-master-pass"),
            None,
            false,
            &mut input,
            &mut out,
            &mut err,
            fast,
        )
        .unwrap();
        assert!(vault_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. list
        out.clear();
        err.clear();
        let mut empty = &b""[..];
        run_with_io(
            &s(&["list", "--vault", &vp]),
            None,
            Some("test-master-pass"),
            None,
            false,
            &mut empty,
            &mut out,
            &mut err,
            fast,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out.clone()).unwrap().trim(),
            "sess-1/logon_action/a1"
        );

        // 3. get
        out.clear();
        err.clear();
        let mut empty = &b""[..];
        run_with_io(
            &s(&["get", "sess-1/logon_action/a1", "--vault", &vp]),
            None,
            Some("test-master-pass"),
            None,
            false,
            &mut empty,
            &mut out,
            &mut err,
            fast,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out.clone()).unwrap().trim(),
            "my-super-secret"
        );

        // 4. wrong passphrase rejected
        out.clear();
        err.clear();
        let mut empty = &b""[..];
        assert!(
            run_with_io(
                &s(&["get", "sess-1/logon_action/a1", "--vault", &vp]),
                None,
                Some("wrong-pass"),
                None,
                false,
                &mut empty,
                &mut out,
                &mut err,
                fast,
            )
            .is_err()
        );

        // 5. delete
        out.clear();
        err.clear();
        let mut empty = &b""[..];
        run_with_io(
            &s(&["delete", "sess-1/logon_action/a1", "--vault", &vp]),
            None,
            Some("test-master-pass"),
            None,
            false,
            &mut empty,
            &mut out,
            &mut err,
            fast,
        )
        .unwrap();

        // 6. list is now empty
        out.clear();
        err.clear();
        let mut empty = &b""[..];
        run_with_io(
            &s(&["list", "--vault", &vp]),
            None,
            Some("test-master-pass"),
            None,
            false,
            &mut empty,
            &mut out,
            &mut err,
            fast,
        )
        .unwrap();
        assert!(String::from_utf8(out).unwrap().trim().is_empty());
    }

    #[test]
    fn vault_cli_rejects_passphrase_flag() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut empty = &b""[..];
        let res = run_with_io(
            &s(&["list", "--passphrase", "leak"]),
            None,
            None,
            None,
            false,
            &mut empty,
            &mut out,
            &mut err,
            None,
        );
        assert!(res.is_err());
    }
}

#[cfg(test)]
mod passwd_tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        args: &[String],
        pass: Option<&str>,
        new_pass: Option<&str>,
        input: &[u8],
    ) -> Result<(String, String)> {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdin = input;
        run_with_io(
            args,
            None,
            pass,
            new_pass,
            false,
            &mut stdin,
            &mut out,
            &mut err,
            Some((1024, 1, 1)),
        )?;
        Ok((
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        ))
    }

    #[test]
    fn vault_passwd_changes_master_passphrase() {
        let tmp = tempfile::tempdir().unwrap();
        let vp = tmp.path().join("vault.enc").to_string_lossy().to_string();
        run(
            &s(&["set", "k1", "--vault", &vp]),
            Some("old-master"),
            None,
            b"value-1\n",
        )
        .unwrap();

        // Wrong current passphrase is rejected and nothing changes.
        assert!(
            run(
                &s(&["passwd", "--vault", &vp]),
                Some("wrong"),
                Some("new-master"),
                b""
            )
            .is_err()
        );
        // Non-interactive without the new passphrase env var fails.
        assert!(
            run(
                &s(&["passwd", "--vault", &vp]),
                Some("old-master"),
                None,
                b""
            )
            .is_err()
        );

        let (_, err) = run(
            &s(&["passwd", "--vault", &vp]),
            Some("old-master"),
            Some("new-master"),
            b"",
        )
        .unwrap();
        assert!(err.contains("Changed the master passphrase"), "{err}");

        assert!(
            run(
                &s(&["get", "k1", "--vault", &vp]),
                Some("old-master"),
                None,
                b""
            )
            .is_err()
        );
        let (out, _) = run(
            &s(&["get", "k1", "--vault", &vp]),
            Some("new-master"),
            None,
            b"",
        )
        .unwrap();
        assert_eq!(out.trim(), "value-1");
    }

    #[test]
    fn vault_passwd_parses_and_rejects_extra_args() {
        assert!(parse_vault_args(&s(&["passwd", "extra"]), None).is_err());
        assert_eq!(
            parse_vault_args(&s(&["passwd"]), None).unwrap().cmd,
            VaultCmd::Passwd
        );
        assert!(usage_text().contains("vault passwd"));
    }
}
