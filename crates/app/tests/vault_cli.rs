//! End-to-end headless CLI tests for `vaultcrt vault <set|list|get|delete>`.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn vault_subcommand_works_headless_without_display() {
    let bin = env!("CARGO_BIN_EXE_vaultcrt");
    let tmp = tempfile::tempdir().unwrap();
    let vault_path = tmp.path().join("vault.enc");
    let vp = vault_path.to_string_lossy().to_string();

    // 1. set (with DISPLAY unset to prove no X11/Wayland needed)
    let mut child = Command::new(bin)
        .args(["vault", "set", "demo/logon_action/1", "--vault", &vp])
        .env("VAULTCRT_VAULT_PASSPHRASE", "offline-test-pass")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"super-secret-value\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "vault set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault.enc should have 0600 permissions");
    }

    // 2. list
    let list_out = Command::new(bin)
        .args(["vault", "list", "--vault", &vp])
        .env("VAULTCRT_VAULT_PASSPHRASE", "offline-test-pass")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert_eq!(
        String::from_utf8(list_out.stdout).unwrap().trim(),
        "demo/logon_action/1"
    );

    // 3. get
    let get_out = Command::new(bin)
        .args(["vault", "get", "demo/logon_action/1", "--vault", &vp])
        .env("VAULTCRT_VAULT_PASSPHRASE", "offline-test-pass")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(get_out.status.success());
    assert_eq!(
        String::from_utf8(get_out.stdout).unwrap().trim(),
        "super-secret-value"
    );

    // 4. delete
    let del_out = Command::new(bin)
        .args(["vault", "delete", "demo/logon_action/1", "--vault", &vp])
        .env("VAULTCRT_VAULT_PASSPHRASE", "offline-test-pass")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(del_out.status.success());

    // 5. get after delete fails
    let missing_out = Command::new(bin)
        .args(["vault", "get", "demo/logon_action/1", "--vault", &vp])
        .env("VAULTCRT_VAULT_PASSPHRASE", "offline-test-pass")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
}
