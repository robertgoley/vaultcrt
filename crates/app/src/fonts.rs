//! Cross-platform pure-Rust monospace font discovery and live egui FontDefinitions management.
//!
//! Scans standard Linux and Windows font directories without adding any native C/system library
//! dependencies, preserving Linux EL9 (glibc 2.34) binary compatibility.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

/// Label shown for VaultCRT's built-in default monospace font.
pub const BUILTIN_FONT_LABEL: &str = "Built-in Monospace";

/// A discovered system monospace font face.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredFont {
    pub family: String,
    pub path: PathBuf,
}

/// Manages discovered system monospace fonts and dynamically registers them in `egui::Context`.
pub struct FontManager {
    discovered: Option<Vec<DiscoveredFont>>,
    base_defs: FontDefinitions,
    current_defs: FontDefinitions,
    loaded: HashMap<String, FontFamily>,
    failed: HashMap<String, String>,
    next_id: usize,
}

impl Default for FontManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FontManager {
    pub fn new() -> Self {
        let base_defs = FontDefinitions::default();
        let current_defs = base_defs.clone();
        Self {
            discovered: None,
            base_defs,
            current_defs,
            loaded: HashMap::new(),
            failed: HashMap::new(),
            next_id: 0,
        }
    }

    pub fn discovered_fonts(&mut self) -> &[DiscoveredFont] {
        self.discovered.get_or_insert_with(discover_monospace_fonts)
    }

    pub fn last_error_for(&self, spec: &str) -> Option<&str> {
        self.failed.get(spec.trim()).map(String::as_str)
    }

    /// Resolves a font specification (empty/None = built-in, family name, or .ttf/.otf path)
    /// into an `egui::FontFamily`, loading and installing it into `ctx` on first use.
    pub fn resolve_family(&mut self, ctx: &egui::Context, spec: Option<&str>) -> FontFamily {
        let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
            return FontFamily::Monospace;
        };
        if raw.eq_ignore_ascii_case(BUILTIN_FONT_LABEL) {
            return FontFamily::Monospace;
        }
        if let Some(fam) = self.loaded.get(raw) {
            return fam.clone();
        }
        if self.failed.contains_key(raw) {
            return FontFamily::Monospace;
        }

        let path = self.resolve_path(raw);
        let Some(path) = path else {
            self.failed
                .insert(raw.to_string(), format!("Font not found: {raw}"));
            return FontFamily::Monospace;
        };

        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                self.failed.insert(
                    raw.to_string(),
                    format!("Could not read {}: {e}", path.display()),
                );
                return FontFamily::Monospace;
            }
        };

        if !looks_like_sfnt(&bytes) {
            self.failed.insert(
                raw.to_string(),
                format!("Not a supported TTF/OTF font: {}", path.display()),
            );
            return FontFamily::Monospace;
        }

        self.next_id += 1;
        let data_key = format!("vaultcrt_term_font_{}", self.next_id);
        let family_name: Arc<str> = Arc::from(data_key.clone());
        let family = FontFamily::Name(family_name);

        self.current_defs
            .font_data
            .insert(data_key.clone(), Arc::new(FontData::from_owned(bytes)));

        // Start with the custom font and fall back to egui's built-in monospace fonts so
        // box-drawing and fallback glyphs remain intact.
        let mut chain = vec![data_key];
        if let Some(builtin) = self.base_defs.families.get(&FontFamily::Monospace) {
            chain.extend(builtin.iter().cloned());
        }
        self.current_defs.families.insert(family.clone(), chain);
        ctx.set_fonts(self.current_defs.clone());

        self.loaded.insert(raw.to_string(), family.clone());
        family
    }

    /// Clears a cached failure so a user editing a custom path can retry immediately.
    pub fn clear_error(&mut self, spec: &str) {
        self.failed.remove(spec.trim());
    }

    fn resolve_path(&mut self, spec: &str) -> Option<PathBuf> {
        if let Some(found) = self
            .discovered_fonts()
            .iter()
            .find(|f| f.family.eq_ignore_ascii_case(spec))
        {
            return Some(found.path.clone());
        }
        let expanded = expand_tilde(spec);
        if expanded.is_file() {
            return Some(expanded);
        }
        None
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

/// Returns standard system font directories for the current OS.
pub fn system_font_dirs() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        dirs_out.push(PathBuf::from("/usr/share/fonts"));
        dirs_out.push(PathBuf::from("/usr/local/share/fonts"));
        if let Some(home) = dirs::home_dir() {
            dirs_out.push(home.join(".local/share/fonts"));
            dirs_out.push(home.join(".fonts"));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(windir) = std::env::var("WINDIR") {
            dirs_out.push(PathBuf::from(windir).join("Fonts"));
        } else {
            dirs_out.push(PathBuf::from(r"C:\Windows\Fonts"));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            dirs_out.push(PathBuf::from(local_app).join(r"Microsoft\Windows\Fonts"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        dirs_out.push(PathBuf::from("/System/Library/Fonts"));
        dirs_out.push(PathBuf::from("/Library/Fonts"));
        if let Some(home) = dirs::home_dir() {
            dirs_out.push(home.join("Library/Fonts"));
        }
    }
    dirs_out
}

/// Scans system font directories for installed monospace `.ttf` / `.otf` fonts,
/// deduplicating by family name and preferring the Regular face.
pub fn discover_monospace_fonts() -> Vec<DiscoveredFont> {
    let mut by_family: BTreeMap<String, (u8, PathBuf)> = BTreeMap::new();
    for dir in system_font_dirs() {
        if dir.is_dir() {
            scan_dir(&dir, 0, &mut by_family);
        }
    }
    by_family
        .into_iter()
        .map(|(family, (_, path))| DiscoveredFont { family, path })
        .collect()
}

fn scan_dir(dir: &Path, depth: usize, out: &mut BTreeMap<String, (u8, PathBuf)>) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            scan_dir(&path, depth + 1, out);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("ttf" | "otf")) {
            continue;
        }
        if fs::metadata(&path).is_ok_and(|m| m.len() > 8 * 1024 * 1024) {
            continue;
        }
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        if let Some(info) = inspect_sfnt(&data)
            && info.is_monospace
        {
            let rank = style_rank(&info.subfamily);
            let replace = match out.get(&info.family) {
                None => true,
                Some((existing_rank, _)) => rank < *existing_rank,
            };
            if replace {
                out.insert(info.family, (rank, path));
            }
        }
    }
}

fn style_rank(subfamily: &str) -> u8 {
    let s = subfamily.to_ascii_lowercase();
    if s.is_empty() || s == "regular" || s == "normal" || s == "book" || s == "roman" {
        0
    } else if s == "medium" {
        1
    } else if !s.contains("bold") && !s.contains("italic") && !s.contains("oblique") {
        2
    } else if s.contains("bold") && !s.contains("italic") && !s.contains("oblique") {
        3
    } else {
        4
    }
}

struct SfntInfo {
    family: String,
    subfamily: String,
    is_monospace: bool,
}

fn looks_like_sfnt(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    let tag = &data[0..4];
    tag == [0x00, 0x01, 0x00, 0x00] || tag == b"OTTO" || tag == b"true"
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Minimal pure-Rust SFNT inspector: extracts family/subfamily names from the `name` table
/// and checks monospace flags in the `post` and `OS/2` tables.
fn inspect_sfnt(data: &[u8]) -> Option<SfntInfo> {
    if !looks_like_sfnt(data) {
        return None;
    }
    let num_tables = read_u16(data, 4)? as usize;
    let mut name_table: Option<(usize, usize)> = None;
    let mut post_table: Option<(usize, usize)> = None;
    let mut os2_table: Option<(usize, usize)> = None;

    for i in 0..num_tables {
        let rec = 12 + i * 16;
        let tag = data.get(rec..rec + 4)?;
        let offset = read_u32(data, rec + 8)? as usize;
        let length = read_u32(data, rec + 12)? as usize;
        if offset.checked_add(length)? > data.len() {
            continue;
        }
        match tag {
            b"name" => name_table = Some((offset, length)),
            b"post" => post_table = Some((offset, length)),
            b"OS/2" => os2_table = Some((offset, length)),
            _ => {}
        }
    }

    let mut is_monospace = false;
    if let Some((off, len)) = post_table
        && len >= 16
        && read_u32(data, off + 12).is_some_and(|v| v != 0)
    {
        is_monospace = true;
    }
    if !is_monospace
        && let Some((off, len)) = os2_table
        && len >= 42
    {
        // OS/2 PANOSE starts at offset 32; bProportion is byte 3 (offset 35), 9 = Monospaced.
        if data.get(off + 35) == Some(&9) {
            is_monospace = true;
        }
    }

    let (name_off, name_len) = name_table?;
    let name_slice = data.get(name_off..name_off + name_len)?;
    let (family, subfamily) = parse_name_table(name_slice)?;

    // Also treat well-known monospace family names as monospace if a font omitted the post/OS/2 flag.
    if !is_monospace {
        let lower = family.to_ascii_lowercase();
        if lower.contains("mono")
            || lower.contains("console")
            || lower.contains("consolas")
            || lower.contains("courier")
            || lower.contains("inconsolata")
            || lower.contains("menlo")
            || lower.contains("hack")
            || lower.contains("fira code")
            || lower.contains("cascadia")
            || lower.contains("fixed")
        {
            is_monospace = true;
        }
    }

    Some(SfntInfo {
        family,
        subfamily,
        is_monospace,
    })
}

fn parse_name_table(table: &[u8]) -> Option<(String, String)> {
    let count = read_u16(table, 2)? as usize;
    let string_offset = read_u16(table, 4)? as usize;

    let mut best_family: Option<(u8, String)> = None;
    let mut best_subfamily: Option<(u8, String)> = None;

    for i in 0..count {
        let rec = 6 + i * 12;
        if rec + 12 > table.len() {
            break;
        }
        let platform_id = read_u16(table, rec)?;
        let encoding_id = read_u16(table, rec + 2)?;
        let language_id = read_u16(table, rec + 4)?;
        let name_id = read_u16(table, rec + 6)?;
        let length = read_u16(table, rec + 8)? as usize;
        let offset = read_u16(table, rec + 10)? as usize;

        if name_id != 1 && name_id != 2 && name_id != 16 {
            continue;
        }
        let start = string_offset.checked_add(offset)?;
        let raw = table.get(start..start.checked_add(length)?)?;
        let decoded = decode_name_string(platform_id, encoding_id, raw)?;
        let trimmed = decoded.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }

        // Prefer Windows English (platform 3, lang 0x0409), then Unicode, then Mac Roman.
        let base_prio = match (platform_id, language_id) {
            (3, 0x0409) => 0u8,
            (0, _) => 1,
            (3, _) => 2,
            (1, 0) => 3,
            _ => 4,
        };
        // Prefer typographic family (name_id 16) over legacy family (name_id 1) if available.
        if name_id == 16 || name_id == 1 {
            let prio = if name_id == 16 {
                base_prio
            } else {
                base_prio + 10
            };
            if best_family.as_ref().is_none_or(|(p, _)| prio < *p) {
                best_family = Some((prio, trimmed));
            }
        } else if name_id == 2 && best_subfamily.as_ref().is_none_or(|(p, _)| base_prio < *p) {
            best_subfamily = Some((base_prio, trimmed));
        }
    }

    let family = best_family?.1;
    let subfamily = best_subfamily.map(|(_, s)| s).unwrap_or_default();
    Some((family, subfamily))
}

fn decode_name_string(platform_id: u16, encoding_id: u16, raw: &[u8]) -> Option<String> {
    match (platform_id, encoding_id) {
        (0, _) | (3, 1) | (3, 10) => {
            if !raw.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        (1, 0) => Some(raw.iter().map(|&b| b as char).collect()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_ranking_prefers_regular_over_bold_italic() {
        assert!(style_rank("Regular") < style_rank("Bold"));
        assert!(style_rank("Book") < style_rank("Bold Italic"));
        assert!(style_rank("Medium") < style_rank("Italic"));
    }

    #[test]
    fn font_manager_returns_builtin_for_empty_or_default() {
        let ctx = egui::Context::default();
        let mut mgr = FontManager::new();
        assert_eq!(mgr.resolve_family(&ctx, None), FontFamily::Monospace);
        assert_eq!(mgr.resolve_family(&ctx, Some("")), FontFamily::Monospace);
        assert_eq!(
            mgr.resolve_family(&ctx, Some(BUILTIN_FONT_LABEL)),
            FontFamily::Monospace
        );
    }

    #[test]
    fn font_manager_records_error_for_missing_font_and_falls_back() {
        let ctx = egui::Context::default();
        let mut mgr = FontManager::new();
        let fam = mgr.resolve_family(&ctx, Some("/nonexistent/path/to/fake.ttf"));
        assert_eq!(fam, FontFamily::Monospace);
        assert!(
            mgr.last_error_for("/nonexistent/path/to/fake.ttf")
                .is_some()
        );
    }
}
