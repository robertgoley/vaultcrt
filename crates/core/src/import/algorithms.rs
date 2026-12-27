//! Shared import helpers for SSH algorithm lists and environment variables.
//!
//! Both profile importers turn source algorithm lists into `ssh_algorithms` values that
//! VaultCRT accepts at connect time: names VaultCRT (russh) does not support are dropped with
//! a warning, and OpenSSH `+`/`-`/`^` modifiers and `*`/`?` wildcards are resolved against
//! VaultCRT's default lists into an explicit list. Environment variables are checked with the
//! same rules as the Environment UI. Secret-looking names are imported with a warning.

use crate::shorthand::{AlgKind, EnvironmentConfig, MAX_ENV_VARS};

/// Where an imported algorithm list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListSyntax {
    /// SecureCRT: an ordered list of the enabled algorithms (replacement list, no modifiers).
    SecureCrt,
    /// OpenSSH `ssh_config`: optional leading `+`, `-` or `^`, wildcards allowed.
    OpenSsh,
}

/// Case-sensitive `*`/`?` glob match (OpenSSH algorithm patterns).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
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

fn push_unique(list: &mut Vec<&'static str>, name: &'static str) {
    if !list.contains(&name) {
        list.push(name);
    }
}

/// Converts one source algorithm list into a stored `ssh_algorithms` value.
///
/// Returns the explicit comma-separated list to store, or `None` to leave the list inherited.
/// `allow_legacy` is the session's effective legacy-algorithm setting; legacy names are kept
/// only when it is on. `label` names the source key in warnings.
pub fn import_algorithm_list(
    kind: AlgKind,
    label: &str,
    spec: &str,
    syntax: ListSyntax,
    allow_legacy: bool,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let modern = kind.modern();
    let legacy = kind.legacy();
    let mut universe: Vec<&'static str> = modern.to_vec();
    universe.extend_from_slice(legacy);

    let (mode, body) = match (syntax, spec.as_bytes()[0]) {
        (ListSyntax::OpenSsh, m @ (b'+' | b'-' | b'^')) => (m, &spec[1..]),
        _ => (0, spec),
    };

    let mut dropped: Vec<String> = Vec::new();
    let mut legacy_dropped: Vec<String> = Vec::new();
    let mut names: Vec<&'static str> = Vec::new();
    for raw in body.split(',') {
        let n = raw.trim();
        if n.is_empty() {
            continue;
        }
        if syntax == ListSyntax::OpenSsh && n.contains(['*', '?']) {
            // A wildcard expands to the matching supported algorithms in VaultCRT's order.
            let matched: Vec<&'static str> = universe
                .iter()
                .copied()
                .filter(|u| glob_match(n, u))
                .collect();
            if matched.is_empty() {
                dropped.push(n.to_string());
            }
            for m in matched {
                if legacy.contains(&m) && !allow_legacy && mode != b'-' {
                    legacy_dropped.push(m.to_string());
                } else {
                    push_unique(&mut names, m);
                }
            }
            continue;
        }
        if let Some(m) = modern.iter().find(|m| **m == n) {
            push_unique(&mut names, m);
        } else if let Some(l) = legacy.iter().find(|l| **l == n) {
            if !allow_legacy && mode != b'-' {
                legacy_dropped.push(n.to_string());
            } else {
                push_unique(&mut names, l);
            }
        } else {
            dropped.push(n.to_string());
        }
    }
    if !dropped.is_empty() {
        warnings.push(format!(
            "{label}: algorithm(s) not supported by VaultCRT dropped: {}",
            dropped.join(", ")
        ));
    }
    if !legacy_dropped.is_empty() {
        warnings.push(format!(
            "{label}: legacy algorithm(s) not imported because legacy SSH algorithms are off for this session: {}",
            legacy_dropped.join(", ")
        ));
    }

    // The default list a modifier applies to: modern algorithms, plus legacy when allowed.
    let mut base: Vec<&'static str> = modern.to_vec();
    if allow_legacy {
        base.extend_from_slice(legacy);
    }
    let out: Vec<&'static str> = match mode {
        b'+' => {
            let mut out = base.clone();
            for n in names {
                push_unique(&mut out, n);
            }
            out
        }
        b'-' => base
            .iter()
            .copied()
            .filter(|b| !names.contains(b))
            .collect(),
        b'^' => {
            for b in &base {
                push_unique(&mut names, b);
            }
            names
        }
        _ => names,
    };
    if out.is_empty() {
        warnings.push(format!(
            "{label}: no algorithm supported by VaultCRT remains; left inherited"
        ));
        return None;
    }
    if mode != 0 && out == base {
        // The modifier changed nothing VaultCRT supports; keep the inherited list.
        return None;
    }
    Some(out.join(","))
}

/// Adds imported `NAME=VALUE` pairs to `env`, applying the Environment UI rules.
///
/// Invalid names, invalid values and variables beyond the limit are skipped with a
/// warning. Secret-looking names are imported as written, with a warning. A name already
/// present keeps its first value.
pub fn import_environment<'a>(
    label: &str,
    pairs: impl IntoIterator<Item = &'a str>,
    env: &mut EnvironmentConfig,
    warnings: &mut Vec<String>,
) {
    for pair in pairs {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((name, value)) = pair.split_once('=') else {
            warnings.push(format!(
                "{label}: \"{pair}\" is not NAME=VALUE; not imported"
            ));
            continue;
        };
        let name = name.trim();
        if env.set.contains_key(name) {
            continue;
        }
        if let Err(e) = crate::shorthand::validate_env(name, value) {
            warnings.push(format!("{label}: {name} not imported: {e}"));
            continue;
        }
        if env.set.len() >= MAX_ENV_VARS {
            warnings.push(format!(
                "{label}: {name} not imported: at most {MAX_ENV_VARS} environment variables"
            ));
            continue;
        }
        env.set.insert(name.to_string(), value.to_string());
        if let Some(w) = crate::shorthand::secretish_env_warning(name) {
            warnings.push(format!("{label}: {w}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(kind: AlgKind, spec: &str, syntax: ListSyntax) -> (Option<String>, Vec<String>) {
        let mut w = Vec::new();
        let r = import_algorithm_list(kind, "List", spec, syntax, false, &mut w);
        (r, w)
    }

    #[test]
    fn replacement_lists_keep_order_and_drop_unsupported() {
        let (r, w) = run(
            AlgKind::Ciphers,
            "aes128-ctr, twofish-cbc,aes256-ctr,none",
            ListSyntax::SecureCrt,
        );
        assert_eq!(r.as_deref(), Some("aes128-ctr,aes256-ctr"));
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("twofish-cbc, none"), "{w:?}");
    }

    #[test]
    fn legacy_names_are_dropped_unless_legacy_is_allowed() {
        let (r, w) = run(
            AlgKind::Ciphers,
            "aes256-cbc,aes128-ctr",
            ListSyntax::SecureCrt,
        );
        assert_eq!(r.as_deref(), Some("aes128-ctr"));
        assert!(
            w[0].contains("legacy") && w[0].contains("aes256-cbc"),
            "{w:?}"
        );

        let mut w = Vec::new();
        let r = import_algorithm_list(
            AlgKind::Ciphers,
            "List",
            "aes256-cbc,aes128-ctr",
            ListSyntax::SecureCrt,
            true,
            &mut w,
        );
        assert_eq!(r.as_deref(), Some("aes256-cbc,aes128-ctr"));
        assert!(w.is_empty());
    }

    #[test]
    fn nothing_supported_leaves_the_list_inherited() {
        let (r, w) = run(AlgKind::Macs, "hmac-md5,hmac-md5-96", ListSyntax::SecureCrt);
        assert_eq!(r, None);
        assert!(w.iter().any(|m| m.contains("left inherited")), "{w:?}");
        let (r, w) = run(AlgKind::Macs, "hmac-sha1", ListSyntax::SecureCrt);
        assert_eq!(r, None);
        assert!(w.iter().any(|m| m.contains("legacy")), "{w:?}");
    }

    #[test]
    fn openssh_modifiers_resolve_against_modern_defaults() {
        let (r, _) = run(
            AlgKind::Ciphers,
            "aes128-ctr,aes256-ctr",
            ListSyntax::OpenSsh,
        );
        assert_eq!(r.as_deref(), Some("aes128-ctr,aes256-ctr"));

        // Already in the default list: nothing changes.
        let (r, w) = run(
            AlgKind::Ciphers,
            "+aes256-gcm@openssh.com",
            ListSyntax::OpenSsh,
        );
        assert_eq!(r, None);
        assert!(w.is_empty());

        let (r, _) = run(AlgKind::Macs, "-hmac-sha2-512", ListSyntax::OpenSsh);
        let expect: Vec<&str> = AlgKind::Macs
            .modern()
            .iter()
            .copied()
            .filter(|m| *m != "hmac-sha2-512")
            .collect();
        assert_eq!(r.as_deref(), Some(expect.join(",").as_str()));

        let (r, _) = run(AlgKind::Kex, "^ecdh-sha2-nistp521", ListSyntax::OpenSsh);
        let mut expect = vec!["ecdh-sha2-nistp521"];
        expect.extend(
            AlgKind::Kex
                .modern()
                .iter()
                .copied()
                .filter(|m| *m != "ecdh-sha2-nistp521"),
        );
        assert_eq!(r.as_deref(), Some(expect.join(",").as_str()));
    }

    #[test]
    fn openssh_wildcards_expand_in_vaultcrt_order() {
        let (r, w) = run(AlgKind::Ciphers, "-aes192-*", ListSyntax::OpenSsh);
        let expect: Vec<&str> = AlgKind::Ciphers
            .modern()
            .iter()
            .copied()
            .filter(|m| !m.starts_with("aes192-"))
            .collect();
        assert_eq!(r.as_deref(), Some(expect.join(",").as_str()));
        assert!(w.is_empty(), "{w:?}");

        let (r, _) = run(AlgKind::HostKey, "ecdsa-*", ListSyntax::OpenSsh);
        assert_eq!(
            r.as_deref(),
            Some("ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521")
        );

        let (r, _) = run(
            AlgKind::Macs,
            "+hmac-sha2-???-etm@openssh.com",
            ListSyntax::OpenSsh,
        );
        assert_eq!(r, None);

        // Removing a legacy name from a modern default changes nothing.
        let (r, w) = run(AlgKind::Ciphers, "-*-cbc", ListSyntax::OpenSsh);
        assert_eq!(r, None);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn environment_imports_secret_names_with_a_warning() {
        let mut env = EnvironmentConfig::default();
        let mut w = Vec::new();
        import_environment(
            "SetEnv",
            [
                "LANG=C.UTF-8",
                "DB_PASSWORD=x",
                "API_TOKEN=y",
                "1BAD=z",
                "NOVALUE",
                "LANG=second",
                "EMPTY=",
            ],
            &mut env,
            &mut w,
        );
        assert_eq!(env.set.len(), 4, "{:?}", env.set);
        assert_eq!(env.set["LANG"], "C.UTF-8");
        assert_eq!(env.set["DB_PASSWORD"], "x");
        assert_eq!(env.set["API_TOKEN"], "y");
        assert_eq!(env.set["EMPTY"], "");
        assert_eq!(w.len(), 4, "{w:?}");
        assert!(
            w.iter()
                .any(|m| m.contains("DB_PASSWORD") && m.contains("secret"))
        );
    }
}
