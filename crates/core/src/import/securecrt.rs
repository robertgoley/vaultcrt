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

/// Parsed SecureCRT ini: option name -> value.
pub type IniMap = BTreeMap<String, String>;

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

/// Parses SecureCRT's typed ini lines: `S:"Name"=value`, `D:"Name"=00000016`,
/// `Z:"Name"=00000008,hex...`. Continuation lines (Z values spanning lines) are joined.
pub fn parse_ini(text: &str) -> IniMap {
    let mut map = IniMap::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim_end_matches('\r');
        let Some((kind, rest)) = line.split_once(':') else {
            continue;
        };
        let kind = kind.trim();
        if !matches!(kind, "S" | "D" | "Z" | "A" | "B") {
            continue;
        }
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let name = rest[..end].to_string();
        let Some(value) = rest[end + 1..].trim_start().strip_prefix('=') else {
            continue;
        };
        let mut value = value.to_string();
        if kind == "Z" {
            while let Some(next) = lines.peek() {
                let n = next.trim();
                if n.is_empty()
                    || n.contains(':')
                        && n.contains('=')
                        && n.starts_with(['S', 'D', 'Z', 'A', 'B'])
                        && n.split_once(':')
                            .is_some_and(|(_, r)| r.trim_start().starts_with('"'))
                {
                    break;
                }
                value.push_str(n);
                lines.next();
            }
            let hex = value.split_once(',').map(|(_, h)| h).unwrap_or("");
            value = hex_decode(hex)
                .map(|b| {
                    String::from_utf8_lossy(&b)
                        .trim_end_matches('\0')
                        .to_string()
                })
                .unwrap_or_default();
        }
        map.insert(name, value.trim().to_string());
    }
    map
}

fn dword(map: &IniMap, key: &str) -> Option<u32> {
    map.get(key)
        .and_then(|v| u32::from_str_radix(v.trim(), 16).ok())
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

/// Parses a SecureCRT port forward table. Entries look like
/// `name|bind:port|host:port|app|...` separated by commas/newlines; a leading marker may
/// indicate reverse forwards. Best effort: unparsable entries are reported.
fn parse_forward_table(table: &str, warnings: &mut Vec<String>) -> Vec<PortForward> {
    let mut out = Vec::new();
    for raw in table.split([',', '\n', '\r']) {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let fields: Vec<&str> = entry.split('|').map(str::trim).collect();
        if fields.len() < 3 {
            warnings.push(format!("unrecognized port forward entry \"{entry}\""));
            continue;
        }
        let split_host_port = |s: &str| -> Option<(String, u16)> {
            let (h, p) = s.rsplit_once(':')?;
            let port = p.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
            Some((h.trim().to_string(), port))
        };
        let Some((bind, bind_port)) = split_host_port(fields[1]) else {
            warnings.push(format!("unrecognized port forward entry \"{entry}\""));
            continue;
        };
        let reverse = fields[0].to_ascii_lowercase().starts_with("reverse")
            || fields
                .iter()
                .skip(3)
                .any(|f| f.eq_ignore_ascii_case("reverse"));
        let target = split_host_port(fields[2]);
        let (target_host, target_port) = match target {
            Some(t) => t,
            None if fields[2].is_empty() => (String::new(), 0),
            None => {
                warnings.push(format!("unrecognized port forward entry \"{entry}\""));
                continue;
            }
        };
        let kind = if reverse {
            ForwardKind::Remote
        } else if target_host.is_empty() {
            ForwardKind::Dynamic
        } else {
            ForwardKind::Local
        };
        out.push(PortForward {
            kind,
            bind_host: if bind.is_empty() {
                "127.0.0.1".into()
            } else {
                bind
            },
            bind_port,
            target_host,
            target_port,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        });
    }
    out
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

    if let Some(table) = get("Port Forward Table V2")
        .or_else(|| get("Port Forward Table"))
        .filter(|s| !s.is_empty())
    {
        let forwards = parse_forward_table(&table, &mut warnings);
        if !forwards.is_empty() {
            o.forwards = Some(forwards);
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

/// Minimal parser for SecureCRT's XML export: nested `<key name="...">` elements containing
/// `<dword>`, `<string>`, `<binary>` values.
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
            sessions.push(ImportedNode::Session(Box::new(session_from_ini(
                &child.name,
                &path,
                &path,
                &child.values,
                defaults,
            ))));
        } else {
            folders.push(ImportedNode::Folder {
                name: child.name.clone(),
                children: xml_nodes(child, &path, defaults, bundle),
            });
        }
    }
    let _ = bundle;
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
        let z = parse_ini("Z:\"Port Forward Table V2\"=0000000c,4c3a3830383000\n");
        assert_eq!(
            z.get("Port Forward Table V2").map(String::as_str),
            Some("L:8080")
        );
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
				<dword name="Folder Bitmask">00000000</dword>
			</key>
			<key name="db1">
				<string name="Protocol Name">SSH2</string>
				<string name="Hostname">db1.prod</string>
				<dword name="[SSH2] Port">00000016</dword>
				<string name="Username">dba</string>
				<dword name="Use Firewall">00000001</dword>
				<string name="Firewall Name">Session:Prod/gw</string>
				<string name="Password V2">02:1234</string>
			</key>
			<key name="gw">
				<string name="Protocol Name">SSH2</string>
				<string name="Hostname">gw.prod</string>
				<dword name="[SSH2] Port">00000016</dword>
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
        assert_eq!(db.jump_refs, vec![JumpRef::ImportedPath("Prod/gw".into())]);
        assert!(db.warnings.iter().any(|w| w.contains("Password V2")));
        let gw = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "gw")
            .unwrap()
            .clone();
        assert_eq!(gw.overrides.username.as_deref(), Some("defuser"));
        let mut tree = SessionTree::default();
        let report = merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 2);
        assert_eq!(report.resolved_jumps, 1);
        assert!(matches!(&tree.roots[0], SessionNode::Folder { name, .. } if name == "Prod"));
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
        body.push_str("<key name=\"web\"><dword name=\"[SSH2] Port\">00000016</dword></key>");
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
}
