//! SecureCRT profile importer: `Config/Sessions` `.ini` folder trees (plus `Default.ini`
//! inheritance) and single-file XML exports (`Tools -> Export Settings...`).
//!
//! Source files are only read. Proprietary encrypted password blobs (`Password`, `Password V2`)
//! are never decrypted; their presence is reported as a warning.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use crate::config::{ForwardKind, PortForward, SessionLogConfig, SessionOverride};
use crate::traits::{Emulation, ProtocolKind};

use super::{ImportBundle, ImportedNode, ImportedSession, JumpRef, ProfileImporter, SourceKind};

pub struct SecureCrtImporter;

impl ProfileImporter for SecureCrtImporter {
    fn id(&self) -> &'static str {
        "securecrt"
    }

    fn label(&self) -> &'static str {
        "SecureCRT (Sessions folder .ini tree or .xml export)"
    }

    fn source_hint(&self) -> &'static str {
        "Pick the SecureCRT Config/Sessions folder, a single session .ini, or an exported .xml file"
    }

    fn source_kind(&self) -> SourceKind {
        SourceKind::FileOrDirectory
    }

    fn import(&self, path: &Path) -> Result<ImportBundle, String> {
        let mut bundle = ImportBundle {
            format: self.id().into(),
            source: path.display().to_string(),
            ..Default::default()
        };
        if path.is_dir() {
            let defaults = match read_ini(&path.join("Default.ini")) {
                Ok(d) => Some(d),
                Err(e) if path.join("Default.ini").exists() => {
                    bundle.warnings.push(format!("Default.ini skipped: {e}"));
                    None
                }
                Err(_) => None,
            };
            let mut count = 0usize;
            let mut visited = HashSet::new();
            if let Ok(c) = std::fs::canonicalize(path) {
                visited.insert(c);
            }
            bundle.roots = read_dir_nodes(
                path,
                "",
                defaults.as_ref(),
                &mut bundle,
                &mut count,
                0,
                &mut visited,
            )?;
            if count == 0 {
                bundle
                    .warnings
                    .push("No SecureCRT session .ini files found in this folder".into());
            }
        } else if path.is_file() {
            let ext_xml = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("xml"));
            let ext_ini = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ini"));
            // .ini files are capped at 1 MiB; .xml (or extensionless) files at 10 MiB, with
            // extensionless non-XML content re-checked against the .ini cap below.
            let text = read_text_limited(
                path,
                if ext_ini {
                    MAX_INI_BYTES
                } else {
                    MAX_XML_BYTES
                },
            )?;
            let is_xml = ext_xml
                || text
                    .trim_start_matches('\u{feff}')
                    .trim_start()
                    .starts_with('<');
            if is_xml {
                bundle.roots = parse_xml_export(&text, &mut bundle)?;
            } else {
                if !ext_ini && text.len() as u64 > MAX_INI_BYTES {
                    return Err(format!(
                        "{} is larger than the {} MiB SecureCRT .ini import limit",
                        path.display(),
                        MAX_INI_BYTES / (1024 * 1024)
                    ));
                }
                let parent = path.parent().unwrap_or(Path::new("."));
                let defaults = read_ini(&parent.join("Default.ini")).ok();
                let name = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Session".into());
                let ini = parse_ini(&text);
                bundle
                    .roots
                    .push(ImportedNode::Session(Box::new(session_from_ini(
                        &name,
                        &name,
                        &path.display().to_string(),
                        &ini,
                        defaults.as_ref(),
                    ))));
            }
        } else {
            return Err(format!("{} does not exist", path.display()));
        }
        Ok(bundle)
    }
}

/// Maximum SecureCRT session .ini file size accepted by the importer.
pub const MAX_INI_BYTES: u64 = 1024 * 1024;
/// Maximum SecureCRT .xml export size accepted by the importer.
pub const MAX_XML_BYTES: u64 = 10 * 1024 * 1024;

fn read_text(path: &Path) -> Result<String, String> {
    let limit = if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
    {
        MAX_XML_BYTES
    } else {
        MAX_INI_BYTES
    };
    read_text_limited(path, limit)
}

fn read_text_limited(path: &Path, limit: u64) -> Result<String, String> {
    use std::io::Read as _;
    let too_large = || {
        format!(
            "{} is larger than the {} MiB import limit",
            path.display(),
            limit / (1024 * 1024)
        )
    };
    let meta = std::fs::metadata(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if meta.len() > limit {
        return Err(too_large());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    if bytes.starts_with(&[0xff, 0xfe]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(text.trim_start_matches('\u{feff}').to_string())
}

/// Parsed SecureCRT settings from an .ini file or an XML key: option name -> value.
///
/// Dwords are stored as hexadecimal text whichever format they came from. List settings
/// (ini `Z:` lines, XML `<array>`) are kept as separate items and read with
/// [`IniMap::list`]; their text value is the items joined by newlines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IniMap {
    values: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
}

impl std::ops::Deref for IniMap {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl IniMap {
    fn insert(&mut self, name: String, value: String) {
        self.lists.remove(&name);
        self.values.insert(name, value);
    }

    fn insert_list(&mut self, name: String, items: Vec<String>) {
        self.values.insert(name.clone(), items.join("\n"));
        self.lists.insert(name, items);
    }

    /// Items of a list setting. A plain string value counts as one item per line.
    pub fn list(&self, key: &str) -> Option<Vec<String>> {
        if let Some(items) = self.lists.get(key) {
            return Some(items.clone());
        }
        self.values
            .get(key)
            .map(|v| v.lines().map(str::to_string).collect())
    }
}

fn read_ini(path: &Path) -> Result<IniMap, String> {
    Ok(parse_ini(&read_text(path)?))
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Splits a typed ini line `T:"Name"=value` into (type, name, value).
fn typed_line(line: &str) -> Option<(&str, &str, &str)> {
    let (kind, rest) = line.split_once(':')?;
    let kind = kind.trim();
    if !matches!(kind, "S" | "D" | "Z" | "A" | "B") {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('"')?;
    let end = rest.find('"')?;
    let value = rest[end + 1..].trim_start().strip_prefix('=')?;
    Some((kind, &rest[..end], value))
}

/// Parses SecureCRT's typed ini lines: `S:"Name"=value`, `D:"Name"=00000016` (hex) and
/// `Z:"Name"=00000002` followed by that many item lines, each starting with one space.
/// A list ends after its count or at the next typed line.
pub fn parse_ini(text: &str) -> IniMap {
    let mut map = IniMap::default();
    let mut lines = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .peekable();
    while let Some(line) = lines.next() {
        let Some((kind, name, value)) = typed_line(line) else {
            continue;
        };
        if kind == "Z" {
            let count = u32::from_str_radix(value.trim(), 16).unwrap_or(0);
            let mut items = Vec::new();
            while items.len() < count as usize {
                let Some(next) = lines.peek() else {
                    break;
                };
                if next.is_empty() || (!next.starts_with(' ') && typed_line(next).is_some()) {
                    break;
                }
                items.push(next.strip_prefix(' ').unwrap_or(next).to_string());
                lines.next();
            }
            map.insert_list(name.to_string(), items);
            continue;
        }
        map.insert(name.to_string(), value.trim().to_string());
    }
    map
}

fn dword(map: &IniMap, key: &str) -> Option<u32> {
    map.get(key)
        .and_then(|v| u32::from_str_radix(v.trim(), 16).ok())
}

/// Top-level per-protocol templates such as `Default_RDP.ini`.
fn is_protocol_template(name: &str) -> bool {
    name.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("Default_"))
}

fn read_dir_nodes(
    dir: &Path,
    prefix: &str,
    defaults: Option<&IniMap>,
    bundle: &mut ImportBundle,
    count: &mut usize,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
) -> Result<Vec<ImportedNode>, String> {
    if depth > 32 {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("read {}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    let mut folders = Vec::new();
    let mut sessions = Vec::new();
    for p in entries {
        let fname = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if p.is_dir() {
            // Follow symlinked folders only once per canonical directory so symlink
            // loops (or repeated links to the same folder) cannot recurse forever.
            match std::fs::canonicalize(&p) {
                Ok(c) => {
                    if !visited.insert(c) {
                        bundle.warnings.push(format!(
                            "Skipped {fname}: folder already visited (symlink loop or duplicate link)"
                        ));
                        continue;
                    }
                }
                Err(e) => {
                    bundle
                        .skipped
                        .push(format!("{fname}: cannot resolve folder: {e}"));
                    continue;
                }
            }
            let child_prefix = if prefix.is_empty() {
                fname.clone()
            } else {
                format!("{prefix}/{fname}")
            };
            let children = read_dir_nodes(
                &p,
                &child_prefix,
                defaults,
                bundle,
                count,
                depth + 1,
                visited,
            )?;
            folders.push(ImportedNode::Folder {
                defaults: SessionOverride::default(),
                name: fname,
                children,
            });
        } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ini")) {
            if fname.eq_ignore_ascii_case("__FolderData__.ini")
                || (prefix.is_empty() && fname.eq_ignore_ascii_case("Default.ini"))
            {
                continue;
            }
            let name = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if prefix.is_empty() && is_protocol_template(&name) {
                bundle.skipped.push(format!(
                    "{fname}: SecureCRT protocol template, not a session"
                ));
                continue;
            }
            match read_ini(&p) {
                Ok(ini) => {
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    sessions.push(ImportedNode::Session(Box::new(session_from_ini(
                        &name,
                        &path,
                        &p.display().to_string(),
                        &ini,
                        defaults,
                    ))));
                    *count += 1;
                }
                Err(e) => bundle.skipped.push(format!("{fname}: {e}")),
            }
        }
    }
    folders.extend(sessions);
    Ok(folders)
}

/// Maps SecureCRT emulation names onto VaultCRT emulations.
fn map_emulation(name: &str) -> Option<Emulation> {
    let n = name.trim().to_ascii_lowercase();
    Some(match n.as_str() {
        "vt100" => Emulation::Vt100,
        "vt220" => Emulation::Vt220,
        "linux" => Emulation::Linux,
        "xterm" => Emulation::Xterm,
        "xterm-256color" | "xterm256" => Emulation::Xterm256Color,
        _ => return None,
    })
}

/// Layout of a SecureCRT port forward table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwardLayout {
    /// `name|[listen_host,]listen_port|flag|dest_host|dest_port|…`
    V2,
    /// `flag|name|[listen_host,]listen_port|flag|dest_host|dest_port|…`
    V3,
}

fn forward_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok().filter(|p| *p > 0)
}

/// A single host name or address from a forward entry, with IPv6 brackets removed.
fn forward_host(s: &str) -> Option<String> {
    let h = crate::config::normalize_bind_host(s);
    if h.contains(['[', ']', ',']) || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(h)
}

/// Parses one forward entry. Fields are split on `|` first; only the listen field may
/// then be split on its comma.
fn parse_forward_entry(
    entry: &str,
    layout: ForwardLayout,
    reverse: bool,
    warnings: &mut Vec<String>,
) -> Option<PortForward> {
    let mut fields: Vec<&str> = entry.split('|').map(str::trim).collect();
    let mut v3_flag = None;
    if layout == ForwardLayout::V3 {
        let flag = fields.remove(0);
        if flag.is_empty() || !flag.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v3_flag = Some(flag);
    }
    let [_, listen, has_host, dest, dest_port, ..] = fields[..] else {
        return None;
    };
    let (bind, listen_port) = match listen.split_once(',') {
        Some((h, p)) => (forward_host(h)?, p.trim()),
        None => (String::new(), listen),
    };
    let bind_port = forward_port(listen_port)?;
    let names_host = match has_host {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let bind_host = match bind.as_str() {
        "" => "127.0.0.1".to_string(),
        "*" => "0.0.0.0".to_string(),
        _ => bind,
    };
    let socks = dest.to_ascii_lowercase();
    let (kind, target_host, target_port) = if socks == "socks" || socks.starts_with("socks,") {
        if reverse {
            return None;
        }
        (ForwardKind::Dynamic, String::new(), 0)
    } else {
        let host = forward_host(dest)?;
        let host = if names_host && !host.is_empty() {
            host
        } else {
            // The SSH server itself (local) or the client itself (reverse).
            "127.0.0.1".to_string()
        };
        let kind = if reverse {
            ForwardKind::Remote
        } else {
            ForwardKind::Local
        };
        (kind, host, forward_port(dest_port)?)
    };
    let rule = PortForward {
        kind,
        bind_host,
        bind_port,
        target_host,
        target_port,
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    };
    if let Some(flag) = v3_flag.filter(|f| *f != "0") {
        warnings.push(format!(
            "port forward {} has SecureCRT V3 flag {flag}; imported as enabled",
            rule.describe()
        ));
    }
    if rule.needs_non_loopback_opt_in() {
        warnings.push(super::non_loopback_warning(&rule));
    }
    Some(rule)
}

/// Parses a SecureCRT port forward table, one entry per list item. Malformed entries are
/// skipped with a warning.
fn parse_forward_table(
    table: &[String],
    layout: ForwardLayout,
    reverse: bool,
    warnings: &mut Vec<String>,
) -> Vec<PortForward> {
    let mut out = Vec::new();
    for raw in table {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        match parse_forward_entry(entry, layout, reverse, warnings) {
            Some(rule) => out.push(rule),
            None => warnings.push(format!("unrecognized port forward entry \"{entry}\"")),
        }
    }
    out
}

/// The forward table to use for `prefix` ("Port Forward Table" or "Reverse Forward Table"):
/// V3 when it has entries, otherwise V2. A session that defines either key does not
/// inherit the other from `defaults`.
fn forward_table(
    ini: &IniMap,
    defaults: Option<&IniMap>,
    prefix: &str,
) -> Option<(ForwardLayout, Vec<String>)> {
    let v3 = format!("{prefix} V3");
    let v2 = format!("{prefix} V2");
    let source = if ini.contains_key(&v3) || ini.contains_key(&v2) {
        ini
    } else {
        defaults?
    };
    let filled = |key: &str| {
        source
            .list(key)
            .filter(|items| items.iter().any(|i| !i.trim().is_empty()))
    };
    filled(&v3)
        .map(|t| (ForwardLayout::V3, t))
        .or_else(|| filled(&v2).map(|t| (ForwardLayout::V2, t)))
}

/// Builds an imported session from SecureCRT options, using `defaults` (Default.ini) for
/// options the session does not define.
pub fn session_from_ini(
    name: &str,
    path: &str,
    source: &str,
    ini: &IniMap,
    defaults: Option<&IniMap>,
) -> ImportedSession {
    let get = |key: &str| -> Option<String> {
        ini.get(key)
            .or_else(|| defaults.and_then(|d| d.get(key)))
            .map(|s| s.trim().to_string())
    };
    let get_dword = |key: &str| -> Option<u32> {
        dword(ini, key).or_else(|| defaults.and_then(|d| dword(d, key)))
    };
    let mut warnings = Vec::new();
    let mut o = SessionOverride::default();
    let mut jump_refs = Vec::new();

    let protocol_name = get("Protocol Name").unwrap_or_else(|| "SSH2".into());
    let protocol = match protocol_name.to_ascii_lowercase().as_str() {
        "ssh2" => ProtocolKind::Ssh2,
        "ssh1" => {
            warnings.push("SSH1 protocol is not supported; imported as SSH2".into());
            ProtocolKind::Ssh2
        }
        "telnet" | "telnets" => ProtocolKind::Telnet,
        "raw" => ProtocolKind::Raw,
        "local shell" | "local" => ProtocolKind::LocalShell,
        other => {
            warnings.push(format!(
                "protocol \"{other}\" is not supported; imported as SSH2"
            ));
            ProtocolKind::Ssh2
        }
    };
    o.protocol = Some(protocol);

    if let Some(h) = get("Hostname").filter(|s| !s.is_empty()) {
        o.host = Some(h);
    }
    let port_key = match protocol {
        ProtocolKind::Telnet => "[TELNET] Port",
        ProtocolKind::Raw => "[RAW] Port",
        _ => "[SSH2] Port",
    };
    if let Some(p) = get_dword(port_key).filter(|p| *p > 0 && *p <= 65535) {
        o.port = Some(p as u16);
    } else if protocol != ProtocolKind::Ssh2 {
        o.port = Some(protocol.default_port());
    }
    if let Some(u) = get("Username").filter(|s| !s.is_empty()) {
        o.username = Some(u);
    }
    let identity = get("Identity Filename V2")
        .or_else(|| get("Identity Filename"))
        .filter(|s| !s.is_empty());
    if let Some(id) = identity {
        o.identity_file = Some(id);
    }
    if get_dword("Use Identity File").is_some_and(|v| v != 0) && o.identity_file.is_some() {
        o.auth_method = Some(crate::traits::AuthMethod::PublicKey);
    }

    for key in ["Password V2", "Password", "Password V2 Encrypted"] {
        if ini.get(key).is_some_and(|v| !v.trim().is_empty()) {
            warnings.push(format!(
                "saved password ({key}) skipped: encrypted SecureCRT passwords are not imported; use a key/agent or re-enter it"
            ));
            break;
        }
    }

    // Firewall / dependent session jump host.
    if get_dword("Use Firewall").is_some_and(|v| v != 0)
        && let Some(fw) =
            get("Firewall Name").filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
    {
        if let Some(dep) = fw.strip_prefix("Session:") {
            let dep = dep.trim().replace('\\', "/");
            if !dep.is_empty() {
                jump_refs.push(JumpRef::ImportedPath(dep));
            }
        } else {
            warnings.push(format!(
                "firewall \"{fw}\" is not a session jump host; not imported"
            ));
        }
    }

    let mut forwards = Vec::new();
    for (prefix, reverse) in [
        ("Port Forward Table", false),
        ("Reverse Forward Table", true),
    ] {
        if let Some((layout, table)) = forward_table(ini, defaults, prefix) {
            forwards.extend(parse_forward_table(&table, layout, reverse, &mut warnings));
        }
    }
    if !forwards.is_empty() {
        o.forwards = Some(forwards);
    }

    // SecureCRT's "Send protocol NO-OP" anti-idle option is off by default, so only an
    // enabled one overrides VaultCRT's keepalive.
    if protocol == ProtocolKind::Ssh2 && get_dword("Idle NO-OP Check").is_some_and(|v| v != 0) {
        let secs = get_dword("Idle NO-OP Timeout")
            .filter(|s| *s > 0)
            .unwrap_or(60);
        o.keepalive_secs = Some(u64::from(secs));
    }
    if let Some(scheme) = get("Color Scheme").filter(|s| {
        !s.is_empty()
            && !s.eq_ignore_ascii_case("<None>")
            && !s.eq_ignore_ascii_case("System Color Scheme")
    }) {
        match crate::schemes::builtin_scheme_name(&scheme) {
            Some(name) => o.color_scheme = Some(name.to_string()),
            None => warnings.push(format!(
                "color scheme \"{scheme}\" is not available; left inherited"
            )),
        }
    }

    if let Some(e) = get("Emulation") {
        match map_emulation(&e) {
            Some(em) => o.emulation = Some(em),
            None => warnings.push(format!(
                "emulation \"{e}\" is not supported; left inherited"
            )),
        }
    }
    if let Some(sb) = get_dword("Scrollback") {
        o.scrollback_lines = Some(sb as usize);
    }
    if let Some(font) = get("Font Name").filter(|s| !s.is_empty()) {
        o.font_family = Some(font);
    }
    if let Some(size) = get_dword("Font Size") {
        // SecureCRT stores point size; some versions store negative logical heights.
        let pts = (size as i32).unsigned_abs();
        if (6..=96).contains(&pts) {
            o.font_size = Some(crate::config::clamp_font_size(pts as f32));
        }
    }
    if let Some(log) = get("Log Filename V2")
        .or_else(|| get("Log Filename"))
        .filter(|s| !s.is_empty())
    {
        o.logging = Some(
            SessionLogConfig {
                file_template: Some(log),
                auto_start: get_dword("Start Log Upon Connect").is_some_and(|v| v != 0),
                append: !get_dword("Log Mode").is_some_and(|v| v == 0),
                timestamp_lines: false,
                ..Default::default()
            }
            .into_override(),
        );
    }
    // SSH algorithm lists (ordered lists of the enabled algorithms). Only SSH2 sessions
    // negotiate them. Legacy names are kept, and the session's legacy setting is then
    // turned on so they can negotiate.
    if protocol == ProtocolKind::Ssh2 {
        use super::algorithms::{ListSyntax, enable_legacy_if_listed, import_algorithm_list};
        use crate::shorthand::AlgKind;
        let mut algs = crate::shorthand::SshAlgorithms::default();
        for (kind, key) in [
            (AlgKind::Ciphers, "Cipher List"),
            (AlgKind::Macs, "MAC List"),
            (AlgKind::Kex, "Key Exchange Algorithms"),
            (AlgKind::HostKey, "Host Key Algorithms"),
        ] {
            let Some(list) = get(key).filter(|s| !s.is_empty()) else {
                continue;
            };
            if kind == AlgKind::HostKey
                && get_dword("Use Global Host Key Algorithms").is_none_or(|v| v != 0)
            {
                // SecureCRT uses the global host key algorithm list unless the session
                // overrides it; the session's stored list is not in effect.
                continue;
            }
            if let Some(v) =
                import_algorithm_list(kind, key, &list, ListSyntax::SecureCrt, &mut warnings)
            {
                *algs.get_mut(kind) = v;
            }
        }
        if !algs.is_empty() {
            enable_legacy_if_listed(&algs, &mut o.allow_legacy_ssh_algorithms, &mut warnings);
            o.ssh_algorithms = Some(algs);
        }

        // SecureCRT keeps SSH environment variables in its global options (Global.ini),
        // which is not part of a Sessions import. A per-session list is read if present.
        for key in ["Environment Variables", "SSH2 Environment Variables"] {
            if let Some(items) = ini
                .list(key)
                .or_else(|| defaults.and_then(|d| d.list(key)))
                .filter(|items| items.iter().any(|i| !i.trim().is_empty()))
            {
                let mut env = crate::shorthand::EnvironmentConfig::default();
                let pairs: Vec<&str> = items.iter().map(String::as_str).collect();
                super::algorithms::import_environment(key, pairs, &mut env, &mut warnings);
                if !env.is_empty() {
                    o.environment = Some(env);
                }
                break;
            }
        }
    }

    if ini
        .keys()
        .any(|k| k.to_ascii_lowercase().contains("login script"))
        && get("Login Script V3").is_some_and(|s| !s.is_empty())
    {
        warnings.push("login script skipped (not supported yet)".into());
    }

    ImportedSession {
        name: name.to_string(),
        path: path.to_string(),
        source: source.to_string(),
        overrides: o,
        jump_refs,
        warnings,
        selected: true,
    }
}

trait IntoOverride {
    fn into_override(self) -> crate::config::SessionLogOverride;
}

impl IntoOverride for SessionLogConfig {
    fn into_override(self) -> crate::config::SessionLogOverride {
        crate::config::SessionLogOverride {
            file_template: self.file_template,
            auto_start: Some(self.auto_start),
            append: Some(self.append),
            timestamp_lines: Some(self.timestamp_lines),
            // Imported sessions inherit the strip-ANSI default.
            strip_ansi_from_logs: None,
            // Imported sessions inherit the .cast recording settings.
            record_cast: None,
            cast_file_template: None,
        }
    }
}

// ---------------------------------------------------------------- XML export

#[derive(Debug, Default)]
struct XmlKey {
    name: String,
    children: Vec<XmlKey>,
    values: IniMap,
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let pat = format!("{name}=\"");
    let start = tag.find(&pat)? + pat.len();
    let end = tag[start..].find('"')? + start;
    Some(xml_unescape(&tag[start..end]))
}

/// An XML `<dword>` value: decimal, as SecureCRT writes it.
fn xml_dword(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The `<string>` children of an XML `<array>` body.
fn xml_array_items(body: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<string") {
        rest = &rest[start + "<string".len()..];
        let Some(close) = rest.find('>') else {
            break;
        };
        let tag = &rest[..close];
        rest = &rest[close + 1..];
        if !(tag.is_empty() || tag.starts_with('/') || tag.starts_with(char::is_whitespace)) {
            continue;
        }
        if tag.ends_with('/') {
            items.push(String::new());
            continue;
        }
        let Some(end) = rest.find("</string>") else {
            break;
        };
        items.push(xml_unescape(&rest[..end]));
        rest = &rest[end + "</string>".len()..];
    }
    items
}

/// Minimal parser for SecureCRT's XML export: nested `<key name="...">` elements containing
/// `<dword>`, `<string>`, `<array>`, `<binary>` values.
fn parse_xml_tree(text: &str) -> Result<XmlKey, String> {
    let mut root = XmlKey {
        name: String::new(),
        ..Default::default()
    };
    let mut stack: Vec<XmlKey> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(off) = text[i..].find('<') {
        let start = i + off;
        let Some(close) = text[start..].find('>') else {
            break;
        };
        let end = start + close;
        let tag = &text[start + 1..end];
        i = end + 1;
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        if let Some(rest) = tag.strip_prefix('/') {
            if rest.trim() == "key"
                && let Some(done) = stack.pop()
            {
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root.children.push(done),
                }
            }
            continue;
        }
        let self_closing = tag.ends_with('/');
        let tag_body = tag.trim_end_matches('/');
        let element = tag_body.split_whitespace().next().unwrap_or("");
        if element == "key" {
            let node = XmlKey {
                name: attr(tag_body, "name").unwrap_or_default(),
                ..Default::default()
            };
            if self_closing {
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root.children.push(node),
                }
            } else {
                stack.push(node);
            }
            continue;
        }
        if element == "array" {
            let name = attr(tag_body, "name").unwrap_or_default();
            let mut items = Vec::new();
            if !self_closing {
                let Some(len) = text[i..].find("</array>") else {
                    return Err(format!("unterminated <array name=\"{name}\">"));
                };
                items = xml_array_items(&text[i..i + len]);
                i += len + "</array>".len();
            }
            if let Some(parent) = stack.last_mut() {
                parent.values.insert_list(name, items);
            }
            continue;
        }
        if matches!(element, "dword" | "string" | "binary" | "qword") {
            let name = attr(tag_body, "name").unwrap_or_default();
            let value = if self_closing {
                String::new()
            } else {
                let close_tag = format!("</{element}>");
                let Some(vlen) = text[i..].find(&close_tag) else {
                    continue;
                };
                let v = text[i..i + vlen].to_string();
                i += vlen + close_tag.len();
                v
            };
            let value = if element == "binary" {
                hex_decode(value.trim())
                    .map(|b| {
                        String::from_utf8_lossy(&b)
                            .trim_end_matches('\0')
                            .to_string()
                    })
                    .unwrap_or_default()
            } else if element == "dword" {
                // XML dwords are decimal; IniMap stores them as hex like .ini D: lines.
                xml_dword(value.trim())
                    .map(|n| format!("{n:08x}"))
                    .unwrap_or_default()
            } else {
                xml_unescape(value.trim())
            };
            if let Some(parent) = stack.last_mut() {
                parent.values.insert(name, value);
            }
            continue;
        }
        let _ = bytes;
    }
    if root.children.is_empty() && stack.is_empty() {
        return Err("no <key> elements found; not a SecureCRT XML export".into());
    }
    Ok(root)
}

fn find_sessions_key(node: &XmlKey) -> Option<&XmlKey> {
    if node.name == "Sessions" {
        return Some(node);
    }
    node.children.iter().find_map(find_sessions_key)
}

fn xml_nodes(
    key: &XmlKey,
    prefix: &str,
    defaults: Option<&IniMap>,
    bundle: &mut ImportBundle,
) -> Vec<ImportedNode> {
    let mut folders = Vec::new();
    let mut sessions = Vec::new();
    for child in &key.children {
        if child.name == "__FolderData__" {
            continue;
        }
        let path = if prefix.is_empty() {
            child.name.clone()
        } else {
            format!("{prefix}/{}", child.name)
        };
        let looks_like_session = !child.values.is_empty()
            && (child.values.contains_key("Protocol Name")
                || child.values.contains_key("Hostname")
                || child.children.is_empty());
        if looks_like_session {
            if child.name == "Default" && prefix.is_empty() {
                continue;
            }
            if prefix.is_empty() && is_protocol_template(&child.name) {
                bundle.skipped.push(format!(
                    "{}: SecureCRT protocol template, not a session",
                    child.name
                ));
                continue;
            }
            sessions.push(ImportedNode::Session(Box::new(session_from_ini(
                &child.name,
                &path,
                &path,
                &child.values,
                defaults,
            ))));
        } else {
            folders.push(ImportedNode::Folder {
                defaults: SessionOverride::default(),
                name: child.name.clone(),
                children: xml_nodes(child, &path, defaults, bundle),
            });
        }
    }
    folders.extend(sessions);
    folders
}

fn parse_xml_export(text: &str, bundle: &mut ImportBundle) -> Result<Vec<ImportedNode>, String> {
    let root = parse_xml_tree(text)?;
    let Some(sessions) = find_sessions_key(&root) else {
        return Err("XML export does not contain a Sessions section".into());
    };
    let defaults = sessions
        .children
        .iter()
        .find(|c| c.name == "Default")
        .map(|c| c.values.clone());
    Ok(xml_nodes(sessions, "", defaults.as_ref(), bundle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JumpHostEntry, SessionNode, SessionTree};
    use crate::import::{DuplicatePolicy, merge_bundle};

    const WEB: &str = "\u{feff}S:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=web1.example.com\r\nD:\"[SSH2] Port\"=000008ae\r\nS:\"Username\"=deploy\r\nS:\"Password V2\"=02:abcdef\r\nS:\"Identity Filename V2\"=C:\\keys\\id_ed25519\r\nD:\"Use Firewall\"=00000001\r\nS:\"Firewall Name\"=Session:Lab/bastion\r\nS:\"Emulation\"=Xterm\r\nD:\"Scrollback\"=00001388\r\nS:\"Log Filename V2\"=C:\\logs\\%S-%Y%M%D.log\r\n";
    const BASTION: &str = "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=bastion.example.com\nD:\"[SSH2] Port\"=00000016\nS:\"Username\"=ops\n";
    const CONSOLE: &str = "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=console.lab\nD:\"[TELNET] Port\"=00000017\nS:\"Emulation\"=VT220\n";
    const DEFAULT: &str = "S:\"Username\"=defaultuser\nS:\"Emulation\"=VT100\n";

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let s = dir.path();
        std::fs::write(s.join("Default.ini"), DEFAULT).unwrap();
        std::fs::create_dir(s.join("Lab")).unwrap();
        std::fs::write(s.join("Lab").join("__FolderData__.ini"), "").unwrap();
        std::fs::write(s.join("Lab").join("bastion.ini"), BASTION).unwrap();
        std::fs::write(s.join("Lab").join("console.ini"), CONSOLE).unwrap();
        std::fs::create_dir(s.join("Lab").join("Web")).unwrap();
        std::fs::write(s.join("Lab").join("Web").join("web1.ini"), WEB).unwrap();
        dir
    }

    #[test]
    fn parses_typed_ini_lines() {
        let m = parse_ini(WEB);
        assert_eq!(
            m.get("Hostname").map(String::as_str),
            Some("web1.example.com")
        );
        assert_eq!(dword(&m, "[SSH2] Port"), Some(2222));
    }

    #[test]
    fn ini_z_lists_empty_single_and_multi() {
        let m = parse_ini(
            "Z:\"Empty\"=00000000\r\nZ:\"One\"=00000001\r\n first\r\nZ:\"Many\"=00000003\r\n a|b\r\n \r\n  c\r\n extra\r\nZ:\"Short\"=0000000a\r\n x\r\nS:\"Hostname\"=h\r\n",
        );
        assert_eq!(m.list("Empty"), Some(vec![]));
        assert_eq!(m.list("One"), Some(vec!["first".to_string()]));
        assert_eq!(
            m.list("Many"),
            Some(vec!["a|b".to_string(), String::new(), " c".to_string()])
        );
        assert_eq!(m.list("Short"), Some(vec!["x".to_string()]));
        assert_eq!(m.get("Hostname").map(String::as_str), Some("h"));
        assert_eq!(m.list("Missing"), None);
    }

    #[test]
    fn xml_arrays_empty_single_and_multi() {
        let root = parse_xml_tree(
            r#"<VanDyke><key name="s">
<array name="Empty"/>
<array name="One"><string>first</string></array>
<array name="Many">
	<string>a&amp;b</string>
	<string/>
	<string>c</string>
</array>
<string name="Hostname">h</string>
</key></VanDyke>"#,
        )
        .unwrap();
        let m = &root.children[0].values;
        assert_eq!(m.list("Empty"), Some(vec![]));
        assert_eq!(m.list("One"), Some(vec!["first".to_string()]));
        assert_eq!(
            m.list("Many"),
            Some(vec!["a&b".to_string(), String::new(), "c".to_string()])
        );
        assert_eq!(m.get("Hostname").map(String::as_str), Some("h"));
        assert!(!m.contains_key(""));
    }

    #[test]
    fn imports_folder_tree_with_defaults_jumps_and_password_warning() {
        let dir = fixture();
        let bundle = SecureCrtImporter.import(dir.path()).unwrap();
        assert_eq!(bundle.session_count(), 3);
        let sessions = bundle.sessions();
        let web = sessions.iter().find(|s| s.name == "web1").unwrap();
        assert_eq!(web.path, "Lab/Web/web1");
        assert_eq!(web.overrides.host.as_deref(), Some("web1.example.com"));
        assert_eq!(web.overrides.port, Some(2222));
        assert_eq!(web.overrides.username.as_deref(), Some("deploy"));
        assert_eq!(web.overrides.emulation, Some(Emulation::Xterm));
        assert_eq!(web.overrides.scrollback_lines, Some(5000));
        assert_eq!(
            web.jump_refs,
            vec![JumpRef::ImportedPath("Lab/bastion".into())]
        );
        assert!(web.warnings.iter().any(|w| w.contains("Password V2")));
        let bastion = sessions.iter().find(|s| s.name == "bastion").unwrap();
        // Inherited from Default.ini.
        assert_eq!(bastion.overrides.username.as_deref(), Some("ops"));
        assert_eq!(bastion.overrides.emulation, Some(Emulation::Vt100));
        let console = sessions.iter().find(|s| s.name == "console").unwrap();
        assert_eq!(console.overrides.protocol, Some(ProtocolKind::Telnet));
        assert_eq!(console.overrides.port, Some(23));
        assert_eq!(console.overrides.emulation, Some(Emulation::Vt220));

        let mut tree = SessionTree::default();
        let report = merge_bundle(&mut tree, &bundle, None, "Imported", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 3);
        assert_eq!(report.resolved_jumps, 1);
        let imported = tree
            .roots
            .iter()
            .find(|n| n.name() == "Imported")
            .unwrap()
            .id();
        let web_id = tree.find_session_by_name("web1").unwrap();
        let (_, cfg) = tree.resolve_session(web_id).unwrap();
        let chain = tree.resolve_jump_chain(Some(web_id), &cfg).unwrap();
        assert_eq!(chain.len(), 1);
        assert!(matches!(
            cfg.jump_hosts.first(),
            Some(JumpHostEntry::Session { .. })
        ));
        let _ = imported;

        // Re-import with Skip leaves the tree unchanged.
        let report = merge_bundle(&mut tree, &bundle, None, "Imported", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 0);
        assert_eq!(
            report
                .skipped
                .iter()
                .filter(|s| s.contains("already exists"))
                .count(),
            3
        );
        let report = merge_bundle(
            &mut tree,
            &bundle,
            None,
            "Imported",
            DuplicatePolicy::Rename,
        );
        assert_eq!(report.imported, 3);
        assert_eq!(report.renamed, 3);
    }

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
	<key name="Sessions">
		<key name="Default">
			<string name="Username">defuser</string>
		</key>
		<key name="Prod">
			<key name="__FolderData__">
				<dword name="Folder Bitmask">0</dword>
			</key>
			<key name="db1">
				<string name="Protocol Name">SSH2</string>
				<string name="Hostname">db1.prod</string>
				<dword name="[SSH2] Port">2222</dword>
				<array name="Port Forward Table V3">
					<string>0|web|127.0.0.1,8080|1|intranet|80|</string>
				</array>
				<string name="Username">dba</string>
				<dword name="Use Firewall">1</dword>
				<string name="Firewall Name">Session:Prod/gw</string>
				<string name="Password V2">02:1234</string>
			</key>
			<key name="gw">
				<string name="Protocol Name">SSH2</string>
				<string name="Hostname">gw.prod</string>
				<dword name="[SSH2] Port">22</dword>
			</key>
		</key>
	</key>
</VanDyke>
"#;

    #[test]
    fn imports_xml_export() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.xml");
        std::fs::write(&path, XML).unwrap();
        let bundle = SecureCrtImporter.import(&path).unwrap();
        assert_eq!(bundle.session_count(), 2);
        let db = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "db1")
            .unwrap()
            .clone();
        assert_eq!(db.path, "Prod/db1");
        assert_eq!(db.overrides.host.as_deref(), Some("db1.prod"));
        assert_eq!(db.overrides.port, Some(2222));
        let fw = db.overrides.forwards.as_ref().unwrap();
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].describe(), "-L 127.0.0.1:8080:intranet:80");
        assert_eq!(db.jump_refs, vec![JumpRef::ImportedPath("Prod/gw".into())]);
        assert!(db.warnings.iter().any(|w| w.contains("Password V2")));
        let gw = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "gw")
            .unwrap()
            .clone();
        assert_eq!(gw.overrides.username.as_deref(), Some("defuser"));
        assert_eq!(gw.overrides.port, Some(22));
        let mut tree = SessionTree::default();
        let report = merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 2);
        assert_eq!(report.resolved_jumps, 1);
        assert!(matches!(&tree.roots[0], SessionNode::Folder { name, .. } if name == "Prod"));
    }

    fn session(text: &str) -> ImportedSession {
        session_from_ini("s", "s", "s", &parse_ini(text), None)
    }

    fn described(s: &ImportedSession) -> Vec<String> {
        s.overrides
            .forwards
            .iter()
            .flatten()
            .map(PortForward::describe)
            .collect()
    }

    #[test]
    fn imports_v2_local_dynamic_and_reverse_forwards() {
        let s = session(
            "S:\"Protocol Name\"=SSH2\n\
Z:\"Port Forward Table V2\"=00000005\n \
test1|1.1.1.1,22|1|remote|2222||\n \
test2|2222|1|remote|22||\n \
test3|3000|0||2222||\n \
dyn|127.0.0.1,1080|0|socks,|22||\n \
v6|[::1],4000|1|[2001:db8::1]|443||\n\
Z:\"Reverse Forward Table V2\"=00000002\n \
test4|4.4.4.4,9000|1|remote4|2222||\n \
test6|226|0||226||\n",
        );
        assert_eq!(
            described(&s),
            vec![
                "-L 1.1.1.1:22:remote:2222",
                "-L 127.0.0.1:2222:remote:22",
                "-L 127.0.0.1:3000:127.0.0.1:2222",
                "-D 127.0.0.1:1080 (SOCKS5)",
                "-L ::1:4000:2001:db8::1:443",
                "-R 4.4.4.4:9000:remote4:2222",
                "-R 127.0.0.1:226:127.0.0.1:226",
            ]
        );
        let fw = s.overrides.forwards.as_ref().unwrap();
        assert!(fw.iter().all(|f| !f.allow_non_loopback));
        assert!(fw[0].needs_non_loopback_opt_in());
        assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
        assert!(s.warnings[0].contains("non-loopback"), "{:?}", s.warnings);
    }

    #[test]
    fn imports_v3_forwards_and_skips_malformed_entries() {
        let s = session(
            "Z:\"Port Forward Table V3\"=00000006\n \
0|web|8080|1|intranet|80|\n \
0|mail|127.0.0.1,2525|0||25|\n \
0|v6|::1,5000|1|db|5432|\n \
0|bad|70000|1|db|5432|\n \
0|short|80\n \
0|flag|81|x|db|1|\n\
Z:\"Port Forward Table V2\"=00000001\n \
ignored|1|1|old|1||\n\
Z:\"Reverse Forward Table V3\"=00000001\n \
0|rev|[::1],9000|1|localhost|9001|\n",
        );
        assert_eq!(
            described(&s),
            vec![
                "-L 127.0.0.1:8080:intranet:80",
                "-L 127.0.0.1:2525:127.0.0.1:25",
                "-L ::1:5000:db:5432",
                "-R ::1:9000:localhost:9001",
            ]
        );
        assert_eq!(
            s.warnings
                .iter()
                .filter(|w| w.contains("unrecognized port forward"))
                .count(),
            3
        );
        // An empty V3 table falls back to V2.
        let s = session(
            "Z:\"Port Forward Table V3\"=00000000\nZ:\"Port Forward Table V2\"=00000001\n x|10|1|h|20||\n",
        );
        assert_eq!(described(&s), vec!["-L 127.0.0.1:10:h:20"]);
    }

    #[test]
    fn skips_top_level_protocol_templates_only() {
        let dir = fixture();
        for t in [
            "Default_RDP.ini",
            "Default_LocalShell.ini",
            "Default_Serial.ini",
        ] {
            std::fs::write(dir.path().join(t), BASTION).unwrap();
        }
        std::fs::write(dir.path().join("Lab").join("Default_x.ini"), BASTION).unwrap();
        let bundle = SecureCrtImporter.import(dir.path()).unwrap();
        assert_eq!(bundle.session_count(), 4);
        assert!(bundle.sessions().iter().any(|s| s.path == "Lab/Default_x"));
        assert_eq!(bundle.skipped.len(), 3, "{:?}", bundle.skipped);
        assert!(bundle.skipped.iter().any(|s| s.contains("Default_RDP.ini")));

        let xml = r#"<VanDyke><key name="Sessions">
<key name="Default_RDP"><string name="Protocol Name">RDP</string></key>
<key name="F"><key name="Default_x"><string name="Hostname">x</string></key></key>
</key></VanDyke>"#;
        let mut bundle = ImportBundle::default();
        bundle.roots = parse_xml_export(xml, &mut bundle).unwrap();
        assert_eq!(bundle.session_count(), 1);
        assert_eq!(bundle.sessions()[0].path, "F/Default_x");
        assert!(bundle.skipped[0].contains("Default_RDP"));
    }

    #[test]
    fn imports_keepalive_and_known_color_schemes() {
        let s = session(
            "D:\"Idle NO-OP Check\"=00000001\nD:\"Idle NO-OP Timeout\"=00000078\nS:\"Color Scheme\"=solarized dark\n",
        );
        assert_eq!(s.overrides.keepalive_secs, Some(120));
        assert_eq!(s.overrides.color_scheme.as_deref(), Some("Solarized Dark"));
        let s = session("D:\"Idle NO-OP Check\"=00000000\nS:\"Color Scheme\"=Espresso\n");
        assert_eq!(s.overrides.keepalive_secs, None);
        assert_eq!(s.overrides.color_scheme, None);
        assert!(s.warnings.iter().any(|w| w.contains("Espresso")));
        let s = session("S:\"Color Scheme\"=<None>\n");
        assert!(s.warnings.is_empty());
    }

    fn count_sessions(nodes: &[ImportedNode]) -> usize {
        nodes
            .iter()
            .map(|n| match n {
                ImportedNode::Session(_) => 1,
                ImportedNode::Folder { children, .. } => count_sessions(children),
            })
            .sum()
    }

    #[test]
    fn oversized_ini_and_xml_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ini = dir.path().join("big.ini");
        let f = std::fs::File::create(&ini).unwrap();
        f.set_len(MAX_INI_BYTES + 1).unwrap();
        let err = SecureCrtImporter.import(&ini).unwrap_err();
        assert!(err.contains("larger than the 1 MiB import limit"), "{err}");

        let xml = dir.path().join("big.xml");
        let f = std::fs::File::create(&xml).unwrap();
        f.set_len(MAX_XML_BYTES + 1).unwrap();
        let err = SecureCrtImporter.import(&xml).unwrap_err();
        assert!(err.contains("larger than the 10 MiB import limit"), "{err}");

        // An XML export between 1 MiB and 10 MiB is still accepted.
        let xml_ok = dir.path().join("ok.xml");
        let mut body =
            String::from("<?xml version=\"1.0\"?><VanDyke version=\"3.0\"><key name=\"Sessions\">");
        body.push_str("<key name=\"web\"><dword name=\"[SSH2] Port\">22</dword></key>");
        body.push_str("<!--");
        body.push_str(&"x".repeat(2 * 1024 * 1024));
        body.push_str("--></key></VanDyke>");
        std::fs::write(&xml_ok, body).unwrap();
        assert!(SecureCrtImporter.import(&xml_ok).is_ok());

        // Oversized session files inside a folder are skipped with a reason.
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("ok.ini"), BASTION).unwrap();
        let f = std::fs::File::create(tree.join("huge.ini")).unwrap();
        f.set_len(MAX_INI_BYTES + 1).unwrap();
        let bundle = SecureCrtImporter.import(&tree).unwrap();
        assert_eq!(count_sessions(&bundle.roots), 1);
        assert!(
            bundle
                .skipped
                .iter()
                .any(|s| s.contains("huge.ini") && s.contains("larger")),
            "{:?}",
            bundle.skipped
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_loops_in_folder_import_terminate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Sessions");
        let sub = root.join("Prod");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("web.ini"), BASTION).unwrap();
        // Loop back to the root and to the folder itself.
        std::os::unix::fs::symlink(&root, sub.join("loop_root")).unwrap();
        std::os::unix::fs::symlink(&sub, sub.join("loop_self")).unwrap();

        let bundle = SecureCrtImporter.import(&root).unwrap();
        assert_eq!(count_sessions(&bundle.roots), 1, "{:?}", bundle.roots);
        assert!(
            bundle
                .warnings
                .iter()
                .any(|w| w.contains("already visited")),
            "{:?}",
            bundle.warnings
        );
    }

    #[test]
    fn imports_algorithm_lists_in_order_and_drops_unsupported() {
        let s = session(
            "S:\"Protocol Name\"=SSH2\nS:\"Cipher List\"=aes128-ctr,twofish-cbc,aes256-gcm@openssh.com,aes256-cbc\nS:\"MAC List\"=hmac-sha2-256,hmac-md5\nS:\"Key Exchange Algorithms\"=curve25519-sha256,diffie-hellman-group1-sha1,gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==\nD:\"Use Global Host Key Algorithms\"=00000000\nS:\"Host Key Algorithms\"=ssh-ed25519,x509v3-ssh-rsa,rsa-sha2-512\n",
        );
        let a = s.overrides.ssh_algorithms.clone().unwrap();
        assert_eq!(a.ciphers, "aes128-ctr,aes256-gcm@openssh.com,aes256-cbc");
        assert_eq!(a.macs, "hmac-sha2-256");
        assert_eq!(a.kex, "curve25519-sha256,diffie-hellman-group1-sha1");
        assert_eq!(a.host_key, "ssh-ed25519,rsa-sha2-512");
        assert!(s.warnings.iter().any(|w| w.contains("twofish-cbc")));
        assert!(
            s.warnings
                .iter()
                .any(|w| w.contains("legacy algorithm(s) kept")
                    && w.contains("aes256-cbc")
                    && w.contains("diffie-hellman-group1-sha1")),
            "{:?}",
            s.warnings
        );
        assert_eq!(s.overrides.allow_legacy_ssh_algorithms, Some(true));
    }

    #[test]
    fn xml_legacy_algorithms_are_kept_and_enable_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.xml");
        std::fs::write(
            &path,
            "<?xml version=\"1.0\"?>\n<VanDyke version=\"3.0\">\n<key name=\"Sessions\">\n<key name=\"old\">\n<string name=\"Protocol Name\">SSH2</string>\n<string name=\"Hostname\">old</string>\n<dword name=\"Use Global Host Key Algorithms\">0</dword>\n<string name=\"Host Key Algorithms\">ssh-rsa,ssh-dss,ssh-ed25519</string>\n<string name=\"MAC List\">hmac-sha1,hmac-sha2-256</string>\n</key>\n<key name=\"modern\">\n<string name=\"Protocol Name\">SSH2</string>\n<string name=\"Cipher List\">aes128-ctr,blowfish-cbc</string>\n</key>\n</key>\n</VanDyke>\n",
        )
        .unwrap();
        let bundle = SecureCrtImporter.import(&path).unwrap();
        let sessions = bundle.sessions();
        let old = sessions.iter().find(|s| s.name == "old").unwrap();
        let a = old.overrides.ssh_algorithms.clone().unwrap();
        assert_eq!(a.host_key, "ssh-rsa,ssh-dss,ssh-ed25519");
        assert_eq!(a.macs, "hmac-sha1,hmac-sha2-256");
        assert_eq!(old.overrides.allow_legacy_ssh_algorithms, Some(true));
        let modern = sessions.iter().find(|s| s.name == "modern").unwrap();
        assert_eq!(modern.overrides.allow_legacy_ssh_algorithms, None);
        assert!(modern.warnings.iter().any(|w| w.contains("blowfish-cbc")));
    }

    #[test]
    fn global_host_key_algorithms_are_not_imported_from_the_session() {
        let s = session(
            "S:\"Protocol Name\"=SSH2\nD:\"Use Global Host Key Algorithms\"=00000001\nS:\"Host Key Algorithms\"=ssh-ed25519\n",
        );
        assert!(s.overrides.ssh_algorithms.is_none());
        let s = session("S:\"Protocol Name\"=SSH2\nS:\"Host Key Algorithms\"=ssh-ed25519\n");
        assert!(s.overrides.ssh_algorithms.is_none());
    }

    #[test]
    fn imports_xml_algorithm_lists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.xml");
        std::fs::write(
            &path,
            "<?xml version=\"1.0\"?>\n<VanDyke version=\"3.0\">\n<key name=\"Sessions\">\n<key name=\"web\">\n<string name=\"Protocol Name\">SSH2</string>\n<string name=\"Hostname\">web</string>\n<string name=\"Cipher List\">aes256-ctr,arcfour</string>\n<string name=\"MAC List\">hmac-sha2-512</string>\n<dword name=\"Use Global Host Key Algorithms\">0</dword>\n<string name=\"Host Key Algorithms\">rsa-sha2-256</string>\n</key>\n</key>\n</VanDyke>\n",
        )
        .unwrap();
        let bundle = SecureCrtImporter.import(&path).unwrap();
        let s = bundle.sessions()[0];
        let a = s.overrides.ssh_algorithms.clone().unwrap();
        assert_eq!(a.ciphers, "aes256-ctr");
        assert_eq!(a.macs, "hmac-sha2-512");
        assert_eq!(a.host_key, "rsa-sha2-256");
        assert!(
            s.warnings.iter().any(|w| w.contains("arcfour")),
            "{:?}",
            s.warnings
        );
    }

    #[test]
    fn imports_session_environment_and_warns_about_secret_names() {
        let s = session(
            "S:\"Protocol Name\"=SSH2\nZ:\"Environment Variables\"=00000003\n LANG=C.UTF-8\n DB_PASSWORD=hunter2\n APP_MODE=test\n",
        );
        let env = s.overrides.environment.clone().unwrap();
        assert_eq!(env.set.len(), 3, "{:?}", env.set);
        assert_eq!(env.set["LANG"], "C.UTF-8");
        assert_eq!(env.set["DB_PASSWORD"], "hunter2");
        assert!(
            s.warnings
                .iter()
                .any(|w| w.contains("DB_PASSWORD") && w.contains("secret"))
        );
    }
}
