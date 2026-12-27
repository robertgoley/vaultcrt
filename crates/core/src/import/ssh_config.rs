//! OpenSSH `ssh_config` importer: concrete `Host` aliases become native SSH2 sessions.
//!
//! Wildcard-only patterns (`Host *`) never become sessions but still supply defaults, as in
//! `ssh`. `Match` blocks decidable at import (`host`, `originalhost`, `user`, `all`)
//! are merged in exact file order (first-value-wins); `Match version` is ignored as a criterion;
//! runtime `Match` blocks (`localuser`, `localnetwork`, `sessiontype`, `exec`,
//! `canonical`/`final`, etc.) are stored as conditional rules evaluated at connect time.
//! `Include` files are followed with bounded depth and file count, resolved relative to
//! the imported file's directory first and then `~/.ssh`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::config::{ForwardKind, JumpHostEntry, PortForward, SessionOverride};
use crate::rules::{
    ConditionalRule, RuleCondition, RuleSessionType, RuleSource, UnmappedSshOption,
};
use crate::traits::{AuthMethod, ProtocolKind};

use super::{
    ImportBundle, ImportedNode, ImportedSession, JumpRef, ProfileImporter, SourceKind, expand_tilde,
};

/// Options controlling `ssh_config` import behavior.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshConfigImportOptions {
    /// Optional mode: turn `Host *` and shared values across imported sessions into
    /// folder defaults instead of flattening every value onto each session.
    /// Default `false` (flattening remains the default).
    pub extract_folder_defaults: bool,
    /// Opt-in: also read the system `/etc/ssh/ssh_config` after user config (lower precedence).
    /// Default `false`.
    pub include_system_config: bool,
}

pub struct SshConfigImporter;

impl SshConfigImporter {
    /// Imports an `ssh_config` file or folder with explicit [`SshConfigImportOptions`].
    pub fn import_with_options(
        &self,
        path: &Path,
        options: &SshConfigImportOptions,
    ) -> Result<ImportBundle, String> {
        let path = expand_tilde(&path.to_string_lossy());
        if !path.is_file() && !path.is_dir() {
            return Err(format!("{} is not a file or folder", path.display()));
        }
        let mut bundle = ImportBundle {
            format: self.id().into(),
            source: path.display().to_string(),
            ..Default::default()
        };
        let mut blocks = vec![Block::default()];
        let mut budget = 64usize;
        let mut visited: HashSet<PathBuf> = HashSet::new();

        if path.is_dir() {
            let primary = path.join("config");
            if primary.is_file() {
                read_into(
                    &primary,
                    &mut blocks,
                    0,
                    &mut budget,
                    &mut visited,
                    &mut bundle.warnings,
                )?;
            }
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&path)
                .map_err(|e| format!("read folder {}: {e}", path.display()))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && is_candidate_config_file(p))
                .collect();
            entries.sort();
            for file in entries {
                let canon = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
                if visited.contains(&canon) {
                    continue;
                }
                if budget == 0 {
                    bundle
                        .warnings
                        .push("File limit reached; remaining files in folder skipped".into());
                    break;
                }
                budget -= 1;
                if let Err(e) = read_into(
                    &file,
                    &mut blocks,
                    0,
                    &mut budget,
                    &mut visited,
                    &mut bundle.warnings,
                ) {
                    bundle.warnings.push(format!("{}: {e}", file.display()));
                }
            }
        } else {
            read_into(
                &path,
                &mut blocks,
                0,
                &mut budget,
                &mut visited,
                &mut bundle.warnings,
            )?;
        }

        if options.include_system_config {
            let sys = PathBuf::from("/etc/ssh/ssh_config");
            if sys.is_file() {
                if let Err(e) = read_into(
                    &sys,
                    &mut blocks,
                    0,
                    &mut budget,
                    &mut visited,
                    &mut bundle.warnings,
                ) {
                    bundle
                        .warnings
                        .push(format!("system config {}: {e}", sys.display()));
                }
            } else {
                bundle
                    .warnings
                    .push("/etc/ssh/ssh_config not found; skipped".into());
            }
        }

        let hosts = resolve(&blocks);
        let mut sessions: Vec<ImportedSession> = hosts.iter().map(session_from_host).collect();

        if options.extract_folder_defaults && !sessions.is_empty() {
            let folder_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty() && n != "config")
                .unwrap_or_else(|| "Imported ssh_config".to_string());
            let defaults = extract_shared_defaults(&blocks, &mut sessions);
            for s in &mut sessions {
                s.path = format!("{folder_name}/{}", s.name);
            }
            let children = sessions
                .into_iter()
                .map(|s| ImportedNode::Session(Box::new(s)))
                .collect();
            bundle.roots.push(ImportedNode::Folder {
                name: folder_name,
                defaults,
                children,
            });
        } else {
            for s in sessions {
                bundle.roots.push(ImportedNode::Session(Box::new(s)));
            }
        }

        if bundle.roots.is_empty() {
            bundle.warnings.push(
                "No concrete Host aliases found (wildcard-only Host blocks are defaults)".into(),
            );
        }
        Ok(bundle)
    }
}

impl ProfileImporter for SshConfigImporter {
    fn id(&self) -> &'static str {
        "ssh_config"
    }

    fn label(&self) -> &'static str {
        "OpenSSH ssh_config (Host aliases)"
    }

    fn source_hint(&self) -> &'static str {
        "Pick an OpenSSH config file (e.g. ~/.ssh/config) or a folder of config files"
    }

    fn source_kind(&self) -> SourceKind {
        SourceKind::FileOrDirectory
    }

    fn default_source(&self) -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(".ssh").join("config"))
    }

    fn import(&self, path: &Path) -> Result<ImportBundle, String> {
        self.import_with_options(path, &SshConfigImportOptions::default())
    }
}

/// Skips non-config files commonly found in `~/.ssh` when importing a whole folder.
fn is_candidate_config_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.') || name.ends_with('~') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("id_")
        || lower.starts_with("known_hosts")
        || lower.starts_with("authorized_keys")
        || lower.ends_with(".pub")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".ppk")
        || lower.ends_with(".bak")
    {
        return false;
    }
    true
}

/// One parsed criterion on an OpenSSH `Match` line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MatchCriterionKind {
    All,
    Canonical,
    Final,
    Host(Vec<String>),
    OriginalHost(Vec<String>),
    User(Vec<String>),
    LocalUser(Vec<String>),
    LocalNetwork(Vec<String>),
    SessionType(Vec<String>),
    Version(Vec<String>),
    Exec(String),
    Tagged(Vec<String>),
    Command(Vec<String>),
    Unknown(String, Option<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MatchCriterion {
    negate: bool,
    kind: MatchCriterionKind,
}

#[derive(Clone, Debug, Default)]
struct Block {
    patterns: Vec<String>,
    is_match: bool,
    match_criteria: Vec<MatchCriterion>,
    raw_criteria: Option<String>,
    source_file: Option<String>,
    source_line: Option<usize>,
    /// Options as `(lowercase_key, original_key, args)`.
    options: Vec<(String, String, Vec<String>)>,
}

const MAX_FILE_BYTES: u64 = 1024 * 1024;

fn read_into(
    path: &Path,
    blocks: &mut Vec<Block>,
    depth: usize,
    budget: &mut usize,
    visited: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    use std::io::Read;
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    visited.insert(canon);
    let file = std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} is not a regular config file", path.display()));
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let label = path.display().to_string();
    parse_text(&text, &base, &label, blocks, depth, budget, visited, warnings);
    Ok(())
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// Splits a line into `(lowercase_key, original_key, raw_rest, parsed_args)`.
fn split_line(line: &str) -> Option<(String, String, String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let idx = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let orig_key = line[..idx].to_string();
    let mut key = orig_key.to_ascii_lowercase();
    if key == "pubkeyacceptedkeytypes" {
        // Deprecated alias of PubkeyAcceptedAlgorithms; same option, first occurrence wins.
        key = "pubkeyacceptedalgorithms".to_string();
    }
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    Some((key, orig_key, rest.to_string(), split_args(rest)))
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// Parses an OpenSSH `Match` criteria list (supporting `key val`, `key=val`, `!key val`,
/// `!key=val`, and quoted arguments such as `exec "test -f ~/.on-vpn"`).
fn parse_match_criteria(args: &[String]) -> Vec<MatchCriterion> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        let (negate, rest) = match token.strip_prefix('!') {
            Some(r) => (true, r),
            None => (false, token),
        };
        let (kw_raw, inline_val) = match rest.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (rest, None),
        };
        let kw = kw_raw.to_ascii_lowercase();
        let mut take_arg = || -> Option<String> {
            if let Some(v) = inline_val.clone() {
                Some(v)
            } else if i + 1 < args.len() {
                i += 1;
                Some(args[i].clone())
            } else {
                None
            }
        };
        let kind = match kw.as_str() {
            "all" => MatchCriterionKind::All,
            "canonical" => MatchCriterionKind::Canonical,
            "final" => MatchCriterionKind::Final,
            "host" => MatchCriterionKind::Host(split_csv(&take_arg().unwrap_or_default())),
            "originalhost" => {
                MatchCriterionKind::OriginalHost(split_csv(&take_arg().unwrap_or_default()))
            }
            "user" => MatchCriterionKind::User(split_csv(&take_arg().unwrap_or_default())),
            "localuser" => {
                MatchCriterionKind::LocalUser(split_csv(&take_arg().unwrap_or_default()))
            }
            "localnetwork" => {
                MatchCriterionKind::LocalNetwork(split_csv(&take_arg().unwrap_or_default()))
            }
            "sessiontype" => {
                MatchCriterionKind::SessionType(split_csv(&take_arg().unwrap_or_default()))
            }
            "version" => MatchCriterionKind::Version(split_csv(&take_arg().unwrap_or_default())),
            "exec" => MatchCriterionKind::Exec(take_arg().unwrap_or_default()),
            "tagged" => MatchCriterionKind::Tagged(split_csv(&take_arg().unwrap_or_default())),
            "command" => MatchCriterionKind::Command(split_csv(&take_arg().unwrap_or_default())),
            other => MatchCriterionKind::Unknown(other.to_string(), inline_val),
        };
        out.push(MatchCriterion { negate, kind });
        i += 1;
    }
    out
}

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

/// Evaluates an OpenSSH comma-separated pattern-list (with `!` negations).
fn pattern_list_matches(patterns: &[String], text: &str, case_insensitive: bool) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let text_cmp = if case_insensitive {
        text.to_ascii_lowercase()
    } else {
        text.to_string()
    };
    let mut matched = false;
    for pat in patterns {
        let pat_cmp = if case_insensitive {
            pat.to_ascii_lowercase()
        } else {
            pat.clone()
        };
        if let Some(neg) = pat_cmp.strip_prefix('!') {
            if glob_match(neg, &text_cmp) {
                return false;
            }
        } else if glob_match(&pat_cmp, &text_cmp) {
            matched = true;
        }
    }
    matched
}

fn expand_include(arg: &str, base: &Path) -> Vec<PathBuf> {
    let path = if arg.starts_with('~') {
        expand_tilde(arg)
    } else if Path::new(arg).is_absolute() {
        PathBuf::from(arg)
    } else {
        // Resolve relative Include paths against the imported file's directory first, then ~/.ssh.
        let local = base.join(arg);
        if local.exists()
            || local
                .parent()
                .is_some_and(|d| d.exists() && arg.contains(['*', '?']))
        {
            local
        } else {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".ssh")
                .join(arg)
        }
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !name.contains(['*', '?']) {
        return vec![path];
    }
    let Some(dir) = path.parent() else {
        return vec![];
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .is_some_and(|n| glob_match(&name, &n.to_string_lossy()))
        })
        .collect();
    files.sort();
    files
}

#[allow(clippy::too_many_arguments)]
fn parse_text(
    text: &str,
    base: &Path,
    source_label: &str,
    blocks: &mut Vec<Block>,
    depth: usize,
    budget: &mut usize,
    visited: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) {
    for (idx, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line_no = idx + 1;
        let Some((key, orig_key, raw_rest, args)) = split_line(line) else {
            continue;
        };
        match key.as_str() {
            "host" => blocks.push(Block {
                patterns: args,
                source_file: Some(source_label.to_string()),
                source_line: Some(line_no),
                ..Default::default()
            }),
            "match" => {
                let criteria = parse_match_criteria(&args);
                blocks.push(Block {
                    is_match: true,
                    match_criteria: criteria,
                    raw_criteria: Some(raw_rest),
                    source_file: Some(source_label.to_string()),
                    source_line: Some(line_no),
                    ..Default::default()
                });
            }
            "include" if depth < 8 => {
                let enclosing = blocks.last().cloned();
                let before = blocks.len();
                'inc: for arg in &args {
                    for file in expand_include(arg, base) {
                        if *budget == 0 {
                            warnings
                                .push("Include limit reached; remaining includes skipped".into());
                            break 'inc;
                        }
                        *budget -= 1;
                        if let Err(e) =
                            read_into(&file, blocks, depth + 1, budget, visited, warnings)
                        {
                            warnings.push(format!("Include {arg}: {e}"));
                        }
                    }
                }
                if blocks.len() > before
                    && let Some(mut enc) = enclosing
                {
                    enc.options.clear();
                    blocks.push(enc);
                }
            }
            "include" => warnings.push("Include nesting too deep; skipped".into()),
            _ => {
                if let Some(block) = blocks.last_mut()
                    && !args.is_empty()
                {
                    block.options.push((key, orig_key, args));
                }
            }
        }
    }
}

fn host_block_matches(block: &Block, alias: &str) -> bool {
    if block.is_match {
        return false;
    }
    if block.patterns.is_empty() {
        return true;
    }
    let mut matched = false;
    for pat in &block.patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match(neg, alias) {
                return false;
            }
        } else if glob_match(pat, alias) {
            matched = true;
        }
    }
    matched
}

/// Outcome of evaluating a `Match` block against one alias during import.
enum MatchEval {
    /// At least one import-time criterion failed; block does not apply to this alias.
    NoMatch,
    /// All criteria were decided at import time and matched; merge options into profile.
    StaticMatch,
    /// Import-time criteria matched, and runtime criteria remain; store as a ConditionalRule.
    RuntimeRule(RuleCondition, Option<String>, Vec<String>),
}

fn eval_match_block(block: &Block, alias: &str, h: &ResolvedHost) -> MatchEval {
    if block.match_criteria.is_empty() {
        return MatchEval::NoMatch;
    }
    let eff_host = h.hostname.as_deref().unwrap_or(alias);
    let eff_user = h.user.clone().or_else(|| {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
    });
    let mut runtime_conds: Vec<RuleCondition> = Vec::new();
    let mut exec_cmd: Option<String> = None;
    let mut notes: Vec<String> = Vec::new();

    for c in &block.match_criteria {
        match &c.kind {
            MatchCriterionKind::All => {
                if c.negate {
                    return MatchEval::NoMatch;
                }
            }
            // Scope item 3: ignore Match version and evaluate the block generally.
            MatchCriterionKind::Version(_) => {}
            MatchCriterionKind::OriginalHost(pats) => {
                let m = pattern_list_matches(pats, alias, true);
                let ok = if c.negate { !m } else { m };
                if !ok {
                    return MatchEval::NoMatch;
                }
            }
            MatchCriterionKind::Host(pats) => {
                let m = pattern_list_matches(pats, eff_host, true);
                let ok = if c.negate { !m } else { m };
                if !ok {
                    return MatchEval::NoMatch;
                }
            }
            MatchCriterionKind::User(pats) => {
                let m = eff_user
                    .as_deref()
                    .is_some_and(|u| pattern_list_matches(pats, u, false));
                let ok = if c.negate { !m } else { m };
                if !ok {
                    return MatchEval::NoMatch;
                }
            }
            MatchCriterionKind::LocalUser(names) => {
                runtime_conds.push(RuleCondition::LocalUser {
                    names: names.clone(),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::LocalNetwork(cidrs) => {
                runtime_conds.push(RuleCondition::LocalNetwork {
                    cidrs: cidrs.clone(),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::SessionType(types) => {
                let mut mapped = Vec::new();
                for t in types {
                    match t.to_ascii_lowercase().as_str() {
                        "shell" => {
                            if !mapped.contains(&RuleSessionType::Shell) {
                                mapped.push(RuleSessionType::Shell);
                            }
                        }
                        "sftp" | "subsystem" => {
                            if !mapped.contains(&RuleSessionType::Sftp) {
                                mapped.push(RuleSessionType::Sftp);
                            }
                        }
                        other => {
                            notes.push(format!(
                                "Match sessiontype '{other}' has no direct VaultCRT equivalent"
                            ));
                        }
                    }
                }
                if !mapped.is_empty() {
                    runtime_conds.push(RuleCondition::SessionType {
                        types: mapped,
                        negate: c.negate,
                    });
                } else {
                    runtime_conds.push(RuleCondition::Unsupported {
                        criterion: format!("sessiontype {}", types.join(",")),
                        negate: c.negate,
                    });
                }
            }
            MatchCriterionKind::Exec(cmd) => {
                exec_cmd = Some(cmd.clone());
                runtime_conds.push(RuleCondition::Exec {
                    command: cmd.clone(),
                    allow_exec: false,
                    negate: c.negate,
                });
            }
            MatchCriterionKind::Canonical => {
                runtime_conds.push(RuleCondition::Unsupported {
                    criterion: "canonical".into(),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::Final => {
                runtime_conds.push(RuleCondition::Unsupported {
                    criterion: "final".into(),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::Tagged(pats) => {
                runtime_conds.push(RuleCondition::Unsupported {
                    criterion: format!("tagged {}", pats.join(",")),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::Command(pats) => {
                runtime_conds.push(RuleCondition::Unsupported {
                    criterion: format!("command {}", pats.join(",")),
                    negate: c.negate,
                });
            }
            MatchCriterionKind::Unknown(k, v) => {
                let crit = match v {
                    Some(val) => format!("{k} {val}"),
                    None => k.clone(),
                };
                runtime_conds.push(RuleCondition::Unsupported {
                    criterion: crit,
                    negate: c.negate,
                });
            }
        }
    }

    if runtime_conds.is_empty() {
        MatchEval::StaticMatch
    } else if runtime_conds.len() == 1 {
        MatchEval::RuntimeRule(runtime_conds.remove(0), exec_cmd, notes)
    } else {
        MatchEval::RuntimeRule(RuleCondition::All(runtime_conds), exec_cmd, notes)
    }
}

/// One resolved alias.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedHost {
    pub alias: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_jump: Vec<String>,
    pub forwards: Vec<PortForward>,
    pub certificate_file: Option<String>,
    pub server_alive_interval: Option<u64>,
    pub connect_timeout: Option<u64>,
    pub forward_agent: Option<bool>,
    pub preferred_authentications: Option<String>,
    pub password_authentication: Option<bool>,
    /// Algorithm lists as written (Ciphers, MACs, KexAlgorithms, HostKeyAlgorithms,
    /// PubkeyAcceptedAlgorithms or PubkeyAcceptedKeyTypes).
    pub algorithms: [Option<String>; 5],
    /// Arguments of the first SetEnv line.
    pub set_env: Option<Vec<String>>,
    /// `SendEnv` arguments in order, including `-PATTERN` removals.
    pub send_env: Vec<String>,
    /// Runtime conditional rules derived from `Match` blocks for this alias.
    pub rules: Vec<ConditionalRule>,
    /// Unmapped `ssh_config` directives preserved read-only for display and export.
    pub unmapped_options: Vec<UnmappedSshOption>,
    pub warnings: Vec<String>,
}

fn ssh_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// An OpenSSH time value in seconds: a plain number or parts with s/m/h/d/w suffixes
/// (`1m30s`).
fn ssh_seconds(value: &str) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    let mut total = 0u64;
    let mut num: Option<u64> = None;
    for c in value.chars() {
        if let Some(d) = c.to_digit(10) {
            num = Some(
                num.unwrap_or(0)
                    .checked_mul(10)?
                    .checked_add(u64::from(d))?,
            );
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
            _ => return None,
        };
        total = total.checked_add(num.take()?.checked_mul(unit)?)?;
    }
    total.checked_add(num.unwrap_or(0))
}

fn forward(key: &str, args: &[String]) -> Option<PortForward> {
    let allow_zero = key == "remoteforward";
    let port_of = |s: &str| -> Option<u16> {
        s.rsplit(':')
            .next()?
            .parse::<u16>()
            .ok()
            .filter(|&p| allow_zero || p > 0)
    };
    let listen_port = port_of(args.first()?)?;
    let listen_spec = args.first()?.as_str();
    let bind_host = match listen_spec.rsplit_once(':') {
        Some((bind, _)) if !bind.is_empty() => {
            let b = bind.trim_start_matches('[').trim_end_matches(']');
            if b == "*" {
                "0.0.0.0".to_string()
            } else {
                b.to_string()
            }
        }
        _ => "127.0.0.1".to_string(),
    };
    if key == "dynamicforward" {
        return Some(PortForward {
            kind: ForwardKind::Dynamic,
            bind_host,
            bind_port: listen_port,
            target_host: String::new(),
            target_port: 0,
            enabled: true,
            allow_non_loopback: false,
            ..Default::default()
        });
    }
    let target = args.get(1)?;
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    let target_port = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    Some(PortForward {
        kind: if key == "localforward" {
            ForwardKind::Local
        } else {
            ForwardKind::Remote
        },
        bind_host,
        bind_port: listen_port,
        target_host: host.to_string(),
        target_port,
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    })
}

/// Applies one block's options onto a `ResolvedHost` using OpenSSH first-value-wins semantics.
#[allow(clippy::too_many_arguments)]
fn apply_block_options<'a>(
    alias: &str,
    options: &'a [(String, String, Vec<String>)],
    h: &mut ResolvedHost,
    seen: &mut HashSet<&'a str>,
    jump_seen: &mut bool,
    identity_seen: &mut bool,
    set_env_seen: &mut bool,
    unmapped_seen: &mut HashSet<String>,
) {
    for (key, orig_key, args) in options {
        let value = &args[0];
        let first = seen.insert(key.as_str());
        match key.as_str() {
            "ciphers"
            | "macs"
            | "kexalgorithms"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "pubkeyacceptedkeytypes"
                if first =>
            {
                let idx = match key.as_str() {
                    "ciphers" => 0,
                    "macs" => 1,
                    "kexalgorithms" => 2,
                    "hostkeyalgorithms" => 3,
                    _ => 4,
                };
                h.algorithms[idx] = Some(args.join(""));
            }
            "ciphers"
            | "macs"
            | "kexalgorithms"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "pubkeyacceptedkeytypes" => {}
            "setenv" if !*set_env_seen => {
                *set_env_seen = true;
                h.set_env = Some(args.clone());
            }
            "setenv" => {}
            "sendenv" => h.send_env.extend(args.iter().cloned()),
            "certificatefile" if first => {
                if !value.is_empty() && !value.eq_ignore_ascii_case("none") {
                    h.certificate_file = Some(value.clone());
                }
            }
            "certificatefile" => {}
            "serveraliveinterval" if first => match ssh_seconds(value) {
                Some(s) => h.server_alive_interval = Some(s),
                None => h
                    .warnings
                    .push(format!("invalid ServerAliveInterval \"{value}\"; ignored")),
            },
            "serveraliveinterval" => {}
            "serveralivecountmax" if first => {
                if value != "3" {
                    h.warnings.push(format!(
                        "ServerAliveCountMax {value} not imported; VaultCRT uses 3"
                    ));
                }
            }
            "serveralivecountmax" => {}
            "connecttimeout" if first => {
                if !value.eq_ignore_ascii_case("none") {
                    match ssh_seconds(value) {
                        Some(s) => h.connect_timeout = Some(s),
                        None => h
                            .warnings
                            .push(format!("invalid ConnectTimeout \"{value}\"; ignored")),
                    }
                }
            }
            "connecttimeout" => {}
            "forwardagent" if first => match ssh_bool(value) {
                Some(b) => h.forward_agent = Some(b),
                None => h.warnings.push(format!(
                    "ForwardAgent \"{value}\" not imported; only yes/no is supported"
                )),
            },
            "forwardagent" => {}
            "preferredauthentications" if first => {
                h.preferred_authentications = Some(value.clone());
            }
            "preferredauthentications" => {}
            "passwordauthentication" if first => {
                h.password_authentication = ssh_bool(value);
            }
            "passwordauthentication" => {}
            "hostname" if h.hostname.is_none() => {
                h.hostname = Some(value.replace("%h", alias));
            }
            "hostname" => {}
            "port" if h.port.is_none() => {
                h.port = value.parse::<u16>().ok().filter(|&p| p > 0);
            }
            "port" => {}
            "user" if h.user.is_none() => h.user = Some(value.clone()),
            "user" => {}
            "identityfile" if !*identity_seen => {
                *identity_seen = true;
                if !value.eq_ignore_ascii_case("none") {
                    h.identity_file = Some(value.clone());
                }
            }
            "identityfile" => {}
            "proxyjump" if !*jump_seen => {
                *jump_seen = true;
                if !value.eq_ignore_ascii_case("none") {
                    h.proxy_jump = value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
            "proxyjump" => {}
            "localforward" | "remoteforward" | "dynamicforward" => {
                if let Some(f) = forward(key, args) {
                    h.forwards.push(f);
                }
            }
            _ => {
                if unmapped_seen.insert(key.clone()) {
                    h.unmapped_options.push(UnmappedSshOption {
                        key: orig_key.clone(),
                        value: args.join(" "),
                    });
                }
            }
        }
    }
}

/// Builds a sparse `SessionOverride` from a runtime `Match` block's options.
fn override_from_match_block(
    alias: &str,
    block: &Block,
    warnings: &mut Vec<String>,
) -> SessionOverride {
    let mut temp = ResolvedHost {
        alias: alias.to_string(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let (mut jump_seen, mut identity_seen, mut set_env_seen) = (false, false, false);
    let mut unmapped_seen = HashSet::new();
    apply_block_options(
        alias,
        &block.options,
        &mut temp,
        &mut seen,
        &mut jump_seen,
        &mut identity_seen,
        &mut set_env_seen,
        &mut unmapped_seen,
    );
    warnings.extend(temp.warnings.iter().cloned());

    let mut ov = SessionOverride::default();
    if let Some(auth) = auth_method_for(&temp, warnings) {
        ov.auth_method = Some(auth);
    }
    if let Some(host) = temp.hostname {
        ov.host = Some(host);
    }
    if let Some(port) = temp.port {
        ov.port = Some(port);
    }
    if let Some(user) = temp.user {
        ov.username = Some(user);
    }
    if let Some(id) = temp.identity_file {
        ov.identity_file = Some(id);
    }
    if let Some(cert) = temp.certificate_file {
        ov.certificate_file = Some(cert);
    }
    if let Some(ka) = temp.server_alive_interval {
        ov.keepalive_secs = Some(ka);
    }
    if let Some(ct) = temp.connect_timeout {
        ov.ssh_connect_timeout_secs = Some(ct);
    }
    if let Some(fa) = temp.forward_agent {
        ov.forward_agent = Some(fa);
    }
    if jump_seen {
        if temp.proxy_jump.is_empty() {
            ov.jump_hosts = Some(vec![JumpHostEntry::Spec {
                spec: "none".into(),
            }]);
        } else {
            ov.jump_hosts = Some(
                temp.proxy_jump
                    .iter()
                    .map(|tok| JumpHostEntry::Spec {
                        spec: parse_jump_hop(tok)
                            .map(|h| h.to_spec())
                            .unwrap_or_else(|| tok.clone()),
                    })
                    .collect(),
            );
        }
    }
    if !temp.forwards.is_empty() {
        ov.forwards = Some(temp.forwards);
    }
    if !temp.unmapped_options.is_empty() {
        ov.unmapped_ssh_options = Some(temp.unmapped_options);
    }
    ov
}

fn resolve(blocks: &[Block]) -> Vec<ResolvedHost> {
    let mut aliases: Vec<String> = Vec::new();
    for b in blocks.iter().filter(|b| !b.is_match) {
        for p in &b.patterns {
            if !p.contains(['*', '?', '!']) && !aliases.contains(p) {
                aliases.push(p.clone());
            }
        }
    }
    aliases
        .into_iter()
        .map(|alias| {
            let mut h = ResolvedHost {
                alias: alias.clone(),
                ..Default::default()
            };
            let (mut jump_seen, mut identity_seen, mut set_env_seen) = (false, false, false);
            let mut seen: HashSet<&str> = HashSet::new();
            let mut unmapped_seen: HashSet<String> = HashSet::new();

            for block in blocks {
                if !block.is_match {
                    if host_block_matches(block, &alias) {
                        apply_block_options(
                            &alias,
                            &block.options,
                            &mut h,
                            &mut seen,
                            &mut jump_seen,
                            &mut identity_seen,
                            &mut set_env_seen,
                            &mut unmapped_seen,
                        );
                    }
                } else {
                    match eval_match_block(block, &alias, &h) {
                        MatchEval::NoMatch => {}
                        MatchEval::StaticMatch => {
                            apply_block_options(
                                &alias,
                                &block.options,
                                &mut h,
                                &mut seen,
                                &mut jump_seen,
                                &mut identity_seen,
                                &mut set_env_seen,
                                &mut unmapped_seen,
                            );
                        }
                        MatchEval::RuntimeRule(cond, exec_cmd, notes) => {
                            h.warnings.extend(notes);
                            let mut rule_warnings = Vec::new();
                            let ov = override_from_match_block(&alias, block, &mut rule_warnings);
                            h.warnings.extend(rule_warnings);
                            if ov != SessionOverride::default() {
                                let name = block
                                    .raw_criteria
                                    .as_deref()
                                    .map(|c| format!("Match {c}"))
                                    .unwrap_or_else(|| "Imported Match rule".into());
                                h.rules.push(ConditionalRule {
                                    name,
                                    enabled: true,
                                    when: cond,
                                    set: Box::new(ov),
                                    timeout_ms: None,
                                    warn_on_check_failure: false,
                                    on_check_error: Default::default(),
                                    source: Some(RuleSource {
                                        format: "ssh_config".into(),
                                        file: block.source_file.clone(),
                                        line: block.source_line,
                                        criteria: block.raw_criteria.clone(),
                                        exec_command: exec_cmd,
                                    }),
                                });
                            }
                        }
                    }
                }
            }
            h
        })
        .collect()
}

/// Optional import mode: extracts values shared across all imported sessions (and `Host *`)
/// into folder defaults and clears those matching fields from the child sessions.
fn extract_shared_defaults(_blocks: &[Block], sessions: &mut [ImportedSession]) -> SessionOverride {
    if sessions.is_empty() {
        return SessionOverride::default();
    }
    let mut defaults = SessionOverride::default();

    macro_rules! hoist_if_shared {
        ($field:ident) => {
            if let Some(first) = sessions[0].overrides.$field.clone()
                && sessions
                    .iter()
                    .all(|s| s.overrides.$field.as_ref() == Some(&first))
            {
                defaults.$field = Some(first);
                for s in sessions.iter_mut() {
                    s.overrides.$field = None;
                }
            }
        };
    }

    hoist_if_shared!(username);
    hoist_if_shared!(port);
    hoist_if_shared!(identity_file);
    hoist_if_shared!(certificate_file);
    hoist_if_shared!(keepalive_secs);
    hoist_if_shared!(ssh_connect_timeout_secs);
    hoist_if_shared!(forward_agent);
    hoist_if_shared!(auth_method);
    hoist_if_shared!(allow_legacy_ssh_algorithms);
    hoist_if_shared!(ssh_algorithms);
    hoist_if_shared!(environment);
    defaults
}

/// One parsed ProxyJump hop: `[user@]host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpHopSpec {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl JumpHopSpec {
    /// The hop as `[user@]host[:port]`, bracketing IPv6 hosts.
    pub fn to_spec(&self) -> String {
        let mut out = String::new();
        if let Some(u) = &self.user {
            out.push_str(u);
            out.push('@');
        }
        if self.host.contains(':') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(p) = self.port {
            out.push_str(&format!(":{p}"));
        }
        out
    }
}

/// Parses a ProxyJump hop, including the `ssh://[user@]host[:port]` URI form.
pub fn parse_jump_hop(token: &str) -> Option<JumpHopSpec> {
    let mut t = token.trim();
    if let Some(rest) = t.strip_prefix("ssh://") {
        t = rest.strip_suffix('/').unwrap_or(rest);
    }
    if t.is_empty() || t.eq_ignore_ascii_case("none") {
        return None;
    }
    let (user, hostport) = match t.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_string()), hp),
        Some(_) => return None,
        None => (None, t),
    };
    let port_of = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            Some(port_of(after.strip_prefix(':')?)?)
        };
        (host, port)
    } else if hostport.matches(':').count() == 1 {
        let (h, p) = hostport.split_once(':')?;
        (h, Some(port_of(p)?))
    } else {
        (hostport, None)
    };
    if host.is_empty() {
        return None;
    }
    Some(JumpHopSpec {
        user,
        host: host.to_string(),
        port,
    })
}

/// Host part of a ProxyJump token (`[user@]host[:port]`), without user/port.
pub fn jump_alias(token: &str) -> String {
    parse_jump_hop(token)
        .map(|h| h.host)
        .unwrap_or_else(|| token.trim().to_string())
}

/// The authentication method implied by `PreferredAuthentications` or
/// `PasswordAuthentication no`. `None` leaves the default (normally Auto).
fn auth_method_for(h: &ResolvedHost, warnings: &mut Vec<String>) -> Option<AuthMethod> {
    let no_password = h.password_authentication == Some(false);
    let key_method = if h.identity_file.is_some() {
        AuthMethod::PublicKey
    } else {
        AuthMethod::Agent
    };
    if let Some(list) = &h.preferred_authentications {
        let methods: Vec<AuthMethod> = list
            .split(',')
            .filter_map(|m| match m.trim().to_ascii_lowercase().as_str() {
                "publickey" => Some(key_method),
                "keyboard-interactive" => Some(AuthMethod::KeyboardInteractive),
                "password" if !no_password => Some(AuthMethod::Password),
                _ => None,
            })
            .collect();
        let Some(first) = methods.first().copied() else {
            warnings.push(format!(
                "PreferredAuthentications \"{list}\" has no supported method; left inherited"
            ));
            return None;
        };
        if first == AuthMethod::PublicKey && methods.contains(&AuthMethod::Password) {
            return None;
        }
        return Some(first);
    }
    no_password.then_some(key_method)
}

fn session_from_host(h: &ResolvedHost) -> ImportedSession {
    let mut warnings = h.warnings.clone();
    let mut o = SessionOverride {
        protocol: Some(ProtocolKind::Ssh2),
        host: Some(h.hostname.clone().unwrap_or_else(|| h.alias.clone())),
        port: Some(h.port.unwrap_or(22)),
        ..Default::default()
    };
    if let Some(u) = h.user.clone().filter(|u| !u.is_empty()) {
        o.username = Some(u);
    }
    o.identity_file = h.identity_file.clone();
    o.certificate_file = h.certificate_file.clone();
    o.auth_method = auth_method_for(h, &mut warnings);
    o.keepalive_secs = h.server_alive_interval;
    o.ssh_connect_timeout_secs = h.connect_timeout;
    o.forward_agent = h.forward_agent;
    if !h.forwards.is_empty() {
        for f in h.forwards.iter().filter(|f| f.needs_non_loopback_opt_in()) {
            warnings.push(super::non_loopback_warning(f));
        }
        o.forwards = Some(h.forwards.clone());
    }
    if let Some(pairs) = &h.set_env {
        let mut env = crate::shorthand::EnvironmentConfig::default();
        super::algorithms::import_environment(
            "SetEnv",
            pairs.iter().map(String::as_str),
            &mut env,
            &mut warnings,
        );
        if !env.is_empty() {
            o.environment = Some(env);
        }
    }
    if !h.send_env.is_empty() {
        let mut send: Vec<String> = Vec::new();
        for arg in &h.send_env {
            if let Some(pat) = arg.strip_prefix('-') {
                send.retain(|e| !crate::shorthand::glob_match(pat, e));
                continue;
            }
            if let Err(e) = crate::shorthand::validate_send_pattern(arg) {
                warnings.push(format!("SendEnv: {e}; not imported"));
                continue;
            }
            if !send.contains(arg) {
                send.push(arg.clone());
            }
        }
        if send.len() > crate::shorthand::MAX_ENV_VARS {
            send.truncate(crate::shorthand::MAX_ENV_VARS);
            warnings.push(format!(
                "SendEnv: only the first {} patterns were imported",
                crate::shorthand::MAX_ENV_VARS
            ));
        }
        for p in &send {
            if let Some(w) = crate::shorthand::secretish_env_warning(p) {
                warnings.push(format!("SendEnv: {w}"));
            }
        }
        if !send.is_empty() {
            o.environment.get_or_insert_with(Default::default).send = send;
        }
    }
    {
        use super::algorithms::{ListSyntax, enable_legacy_if_listed, import_algorithm_list};
        use crate::shorthand::AlgKind;
        let mut algs = crate::shorthand::SshAlgorithms::default();
        for (idx, kind, label) in [
            (0, AlgKind::Ciphers, "Ciphers"),
            (1, AlgKind::Macs, "MACs"),
            (2, AlgKind::Kex, "KexAlgorithms"),
            (3, AlgKind::HostKey, "HostKeyAlgorithms"),
            (4, AlgKind::Pubkey, "PubkeyAcceptedAlgorithms"),
        ] {
            if let Some(spec) = &h.algorithms[idx]
                && let Some(v) =
                    import_algorithm_list(kind, label, spec, ListSyntax::OpenSsh, &mut warnings)
            {
                *algs.get_mut(kind) = v;
            }
        }
        if !algs.is_empty() {
            enable_legacy_if_listed(&algs, &mut o.allow_legacy_ssh_algorithms, &mut warnings);
            o.ssh_algorithms = Some(algs);
        }
    }
    if !h.rules.is_empty() {
        o.rules = Some(h.rules.clone());
    }
    if !h.unmapped_options.is_empty() {
        o.unmapped_ssh_options = Some(h.unmapped_options.clone());
    }
    let mut jump_refs = Vec::new();
    for tok in &h.proxy_jump {
        match parse_jump_hop(tok) {
            Some(hop) => jump_refs.push(JumpRef::Spec(hop.to_spec())),
            None => {
                warnings.push(format!(
                    "unrecognized ProxyJump hop \"{tok}\"; kept as written"
                ));
                jump_refs.push(JumpRef::Spec(tok.clone()));
            }
        }
    }
    ImportedSession {
        name: h.alias.clone(),
        path: h.alias.clone(),
        source: h.alias.clone(),
        overrides: o,
        jump_refs,
        warnings,
        selected: true,
    }
}

/// Marks jump tokens that name an imported alias (even with user/port) — used by tests.
pub fn alias_index(bundle: &ImportBundle) -> HashMap<String, String> {
    bundle
        .sessions()
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s.path.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JumpHostEntry, SessionNode, SessionTree};
    use crate::import::{DuplicatePolicy, merge_bundle};

    const CONFIG: &str = r#"
# sample
Host bastion
    HostName bastion.example.com
    User ops
    Port 2222
    IdentityFile ~/.ssh/bastion_ed25519

Host app
    HostName 10.0.0.5
    ProxyJump bastion
    LocalForward 8080 localhost:80
    RemoteForward 9000 localhost:9001
    DynamicForward 1080

Host db
    HostName 10.0.0.6
    ProxyJump ops@bastion:2222,app

Host *.internal
    User internal

Host *
    User fallback
    ServerAliveInterval 30
"#;

    #[test]
    fn imports_aliases_defaults_and_forwards() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, CONFIG).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let names: Vec<String> = bundle.sessions().iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, vec!["bastion", "app", "db"]);
        let app = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "app")
            .unwrap()
            .clone();
        assert_eq!(app.overrides.host.as_deref(), Some("10.0.0.5"));
        assert_eq!(app.overrides.username.as_deref(), Some("fallback"));
        assert_eq!(app.overrides.forwards.as_ref().unwrap().len(), 3);
        assert_eq!(app.jump_refs, vec![JumpRef::Spec("bastion".into())]);
        assert_eq!(app.overrides.keepalive_secs, Some(30));
        let bastion = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "bastion")
            .unwrap()
            .clone();
        assert_eq!(bastion.overrides.port, Some(2222));
        assert_eq!(bastion.overrides.username.as_deref(), Some("ops"));
        assert_eq!(
            bastion.overrides.identity_file.as_deref(),
            Some("~/.ssh/bastion_ed25519")
        );
        assert_eq!(bastion.overrides.auth_method, None);

        let mut tree = SessionTree::default();
        let report = merge_bundle(&mut tree, &bundle, None, "ssh", DuplicatePolicy::Skip);
        assert_eq!(report.imported, 3);
        assert!(report.resolved_jumps >= 1);
        let app_id = tree.find_session_by_name("app").unwrap();
        let (_, cfg) = tree.resolve_session(app_id).unwrap();
        assert!(matches!(cfg.jump_hosts[0], JumpHostEntry::Session { .. }));
        let chain = tree.resolve_jump_chain(Some(app_id), &cfg).unwrap();
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn follows_includes_bounded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        std::fs::write(
            dir.path().join("conf.d").join("a.conf"),
            "Host included\n  HostName inc.example.com\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Include conf.d/*.conf\nHost main\n HostName main.example.com\n",
        )
        .unwrap();
        let bundle = SshConfigImporter
            .import(&dir.path().join("config"))
            .unwrap();
        let names: Vec<String> = bundle.sessions().iter().map(|s| s.name.clone()).collect();
        assert!(names.contains(&"included".to_string()), "{names:?}");
        assert!(names.contains(&"main".to_string()));
    }

    #[test]
    fn jump_alias_parsing() {
        assert_eq!(jump_alias("bastion"), "bastion");
        assert_eq!(jump_alias("ops@bastion:2222"), "bastion");
        assert_eq!(jump_alias("[::1]:22"), "::1");
        let hop = parse_jump_hop("ssh://ops@[::1]:2200/").unwrap();
        assert_eq!(hop.user.as_deref(), Some("ops"));
        assert_eq!(hop.port, Some(2200));
        assert_eq!(hop.to_spec(), "ops@[::1]:2200");
        assert_eq!(parse_jump_hop("bastion:0"), None);
        assert_eq!(parse_jump_hop("bastion:x"), None);
    }

    fn import_text(text: &str) -> ImportBundle {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, text).unwrap();
        SshConfigImporter.import(&path).unwrap()
    }

    fn find(bundle: &ImportBundle, name: &str) -> ImportedSession {
        bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
            .clone()
    }

    fn merged_jumps(jump: &str) -> (Vec<JumpHostEntry>, uuid::Uuid) {
        let bundle = import_text(&format!(
            "Host bastion\n HostName bastion.example.com\n User ops\n Port 22\nHost app\n ProxyJump {jump}\n"
        ));
        let mut tree = SessionTree::default();
        tree.roots.clear();
        merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
        let bastion = tree.find_session_by_name("bastion").unwrap();
        let app = tree.find_session_by_name("app").unwrap();
        (tree.resolve_session(app).unwrap().1.jump_hosts, bastion)
    }

    fn jump_folder_sessions(tree: &SessionTree) -> Vec<(String, SessionOverride)> {
        tree.roots
            .iter()
            .find_map(|n| match n {
                SessionNode::Folder { name, children, .. }
                    if name == crate::import::IMPORTED_JUMP_HOSTS_FOLDER =>
                {
                    Some(children)
                }
                _ => None,
            })
            .map(|c| {
                c.iter()
                    .filter_map(|n| match n {
                        SessionNode::Session {
                            name, overrides, ..
                        } => Some((name.clone(), overrides.clone())),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn proxy_jump_creates_sessions_for_overriding_port_and_user() {
        for (hop, host, port, user) in [
            ("bastion:2222", "bastion", 2222, None),
            ("root@bastion", "bastion", 22, Some("root")),
            ("ops@other:2200", "other", 2200, Some("ops")),
        ] {
            let bundle = import_text(&format!(
                "Host bastion\n HostName bastion.example.com\n User ops\n Port 22\nHost app\n ProxyJump {hop}\n"
            ));
            let mut tree = SessionTree::default();
            tree.roots.clear();
            merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
            let app = tree.find_session_by_name("app").unwrap();
            let created = jump_folder_sessions(&tree);
            assert_eq!(created.len(), 1, "{hop}: {created:?}");
            assert_eq!(created[0].0, hop);
            assert_eq!(created[0].1.host.as_deref(), Some(host));
            assert_eq!(created[0].1.port, Some(port));
            assert_eq!(created[0].1.username.as_deref(), user);
            let id = tree
                .roots
                .iter()
                .find_map(|n| match n {
                    SessionNode::Folder { children, .. } => children.first().map(|c| c.id()),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                tree.resolve_session(app).unwrap().1.jump_hosts,
                vec![JumpHostEntry::Session { session_id: id }],
                "{hop}"
            );
        }
        for hop in ["bastion", "ops@bastion", "bastion:22", "ops@bastion:22"] {
            let (jumps, bastion) = merged_jumps(hop);
            assert_eq!(
                jumps,
                vec![JumpHostEntry::Session {
                    session_id: bastion
                }],
                "{hop}"
            );
        }
    }

    #[test]
    fn inline_hops_share_created_jump_sessions_and_reuse_them_on_reimport() {
        let text = "Host web1\n ProxyJump ops@jump:2200,shortname\nHost web2\n ProxyJump ops@jump:2200\nHost web3\n ProxyJump jump:2200\n";
        let bundle = import_text(text);
        let mut tree = SessionTree::default();
        tree.roots.clear();
        merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
        let created = jump_folder_sessions(&tree);
        let names: Vec<&str> = created.iter().map(|c| c.0.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(names.contains(&"ops@jump:2200"));
        assert!(names.contains(&"shortname"));
        assert!(names.contains(&"jump:2200"));
        let jumps = |tree: &SessionTree, n: &str| {
            let id = tree.find_session_by_name(n).unwrap();
            tree.resolve_session(id).unwrap().1.jump_hosts
        };
        let w1 = jumps(&tree, "web1");
        let w2 = jumps(&tree, "web2");
        assert_eq!(w1.len(), 2);
        assert_eq!(w1[0], w2[0]);
        assert_ne!(w1[0], jumps(&tree, "web3")[0]);
        let short = created.iter().find(|c| c.0 == "shortname").unwrap();
        assert_eq!(short.1.host.as_deref(), Some("shortname"));
        assert_eq!(short.1.port, Some(22));

        // Re-import: existing jump sessions are reused, none duplicated.
        merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Overwrite);
        assert_eq!(jump_folder_sessions(&tree).len(), 3);
        assert_eq!(jumps(&tree, "web1"), w1);
    }

    #[test]
    fn inline_hop_lookup_fallback_keeps_specs_when_enabled() {
        let bundle = import_text("Host app\n ProxyJump bastion:2222\n");
        let mut tree = SessionTree::default();
        tree.roots.clear();
        assert!(!tree.preferences.resolve_inline_jumps_via_ssh_config);
        tree.preferences.resolve_inline_jumps_via_ssh_config = true;
        merge_bundle(&mut tree, &bundle, None, "", DuplicatePolicy::Skip);
        let app = tree.find_session_by_name("app").unwrap();
        assert_eq!(
            tree.resolve_session(app).unwrap().1.jump_hosts,
            vec![JumpHostEntry::Spec {
                spec: "bastion:2222".into()
            }]
        );
        assert!(jump_folder_sessions(&tree).is_empty());
    }

    #[test]
    fn imports_algorithm_lists_with_modifiers_and_warnings() {
        let b = import_text(
            "Host a\n Ciphers aes128-ctr,twofish-cbc,aes256-ctr\n MACs -hmac-sha2-512\n KexAlgorithms ^ecdh-sha2-nistp521\n HostKeyAlgorithms ssh-ed25519,ssh-rsa\nHost b\n Ciphers +aes128-gcm@openssh.com\nHost c\nHost *\n MACs hmac-sha2-256\n",
        );
        let a = find(&b, "a");
        let algs = a.overrides.ssh_algorithms.clone().unwrap();
        assert_eq!(algs.ciphers, "aes128-ctr,aes256-ctr");
        assert_eq!(
            algs.macs,
            "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256"
        );
        assert!(
            algs.kex
                .starts_with("ecdh-sha2-nistp521,mlkem768x25519-sha256")
        );
        assert_eq!(algs.host_key, "ssh-ed25519,ssh-rsa");
        assert!(
            a.warnings.iter().any(|w| w.contains("twofish-cbc")),
            "{:?}",
            a.warnings
        );
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("legacy algorithm(s) kept") && w.contains("ssh-rsa"))
        );
        assert_eq!(a.overrides.allow_legacy_ssh_algorithms, Some(true));
        // "+" that adds nothing supported leaves the list inherited.
        let b_algs = find(&b, "b").overrides.ssh_algorithms.unwrap();
        assert!(b_algs.ciphers.is_empty());
        // Host * defaults apply; first match wins.
        assert_eq!(
            find(&b, "c").overrides.ssh_algorithms.unwrap().macs,
            "hmac-sha2-256"
        );
    }

    #[test]
    fn imports_pubkey_accepted_algorithms_and_alias_with_legacy_handling() {
        let b = import_text(concat!(
            "Host modern
",
            " PubkeyAcceptedAlgorithms rsa-sha2-256,ssh-ed25519,bogus-alg
",
            "Host legacy
",
            " PubkeyAcceptedAlgorithms +ssh-rsa
",
            "Host alias-first
",
            " PubkeyAcceptedKeyTypes ssh-ed25519
",
            " PubkeyAcceptedAlgorithms rsa-sha2-512
",
            "Host canonical-first
",
            " PubkeyAcceptedAlgorithms rsa-sha2-512
",
            " PubkeyAcceptedKeyTypes ssh-ed25519
",
            "Host wild
",
            " PubkeyAcceptedAlgorithms rsa-sha2-*,ssh-rsa-cert-*
",
        ));
        let m = find(&b, "modern");
        assert_eq!(
            m.overrides.ssh_algorithms.as_ref().unwrap().pubkey,
            "rsa-sha2-256,ssh-ed25519"
        );
        assert_eq!(m.overrides.allow_legacy_ssh_algorithms, None);
        assert!(m.warnings.iter().any(|w| w.contains("bogus-alg")));

        let l = find(&b, "legacy");
        let l_pk = &l.overrides.ssh_algorithms.as_ref().unwrap().pubkey;
        assert!(l_pk.ends_with(",ssh-rsa"), "{l_pk}");
        assert_eq!(l.overrides.allow_legacy_ssh_algorithms, Some(true));
        assert!(
            l.warnings
                .iter()
                .any(|w| w.contains("legacy algorithm(s) kept") && w.contains("ssh-rsa"))
        );

        assert_eq!(
            find(&b, "alias-first")
                .overrides
                .ssh_algorithms
                .as_ref()
                .unwrap()
                .pubkey,
            "ssh-ed25519"
        );
        assert_eq!(
            find(&b, "canonical-first")
                .overrides
                .ssh_algorithms
                .as_ref()
                .unwrap()
                .pubkey,
            "rsa-sha2-512"
        );

        let w = find(&b, "wild");
        assert_eq!(
            w.overrides.ssh_algorithms.as_ref().unwrap().pubkey,
            "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256,ssh-rsa-cert-v01@openssh.com"
        );
        assert_eq!(w.overrides.allow_legacy_ssh_algorithms, Some(true));
    }

    #[test]
    fn imports_setenv_and_sendenv() {
        let b = import_text(
            "Host a\n SetEnv LANG=C.UTF-8 \"GREETING=hello there\" DB_PASSWORD=hunter2\n SetEnv IGNORED=1\n SendEnv LC_*\n",
        );
        let a = find(&b, "a");
        let env = a.overrides.environment.clone().unwrap();
        assert_eq!(env.set.len(), 3, "{:?}", env.set);
        assert_eq!(env.set["LANG"], "C.UTF-8");
        assert_eq!(env.set["GREETING"], "hello there");
        assert_eq!(env.set["DB_PASSWORD"], "hunter2");
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("DB_PASSWORD") && w.contains("secret"))
        );
        assert_eq!(env.send, vec!["LC_*"]);
        assert!(!a.warnings.iter().any(|w| w.contains("not imported")));
        assert!(!a.warnings.iter().any(|w| w.contains("hunter2")));
    }

    #[test]
    fn sendenv_accumulates_and_honors_removal() {
        let b = import_text(
            "Host a\n SendEnv LANG\n SendEnv LC_* TZ API_TOKEN\n SendEnv -LC_*\n SendEnv TERM\nHost b\n SendEnv -LANG\nHost *\n SendEnv LANG\n",
        );
        let a = find(&b, "a").overrides.environment.unwrap();
        assert_eq!(a.send, vec!["LANG", "TZ", "API_TOKEN", "TERM"]);
        // Host * adds LANG for b, then nothing removes it... order: matching blocks in file
        // order, so b's own "-LANG" comes before the later Host * "LANG".
        let bb = find(&b, "b").overrides.environment.unwrap();
        assert_eq!(bb.send, vec!["LANG"]);
        let a2 = find(&b, "a");
        assert!(
            a2.warnings
                .iter()
                .any(|w| w.contains("API_TOKEN") && w.contains("secret"))
        );
    }

    #[test]
    fn imports_certificate_agent_forwarding_and_timeout() {
        let b = import_text(
            "Host a\n CertificateFile ~/.ssh/a-cert.pub\n ForwardAgent yes\n ConnectTimeout 1m\nHost b\n ForwardAgent no\n ConnectTimeout none\nHost *\n ForwardAgent yes\n ConnectTimeout 20\n",
        );
        let a = find(&b, "a").overrides;
        assert_eq!(a.certificate_file.as_deref(), Some("~/.ssh/a-cert.pub"));
        assert_eq!(a.forward_agent, Some(true));
        assert_eq!(a.ssh_connect_timeout_secs, Some(60));
        let bb = find(&b, "b").overrides;
        assert_eq!(bb.forward_agent, Some(false));
        assert_eq!(bb.ssh_connect_timeout_secs, None);
        assert_eq!(
            find(&import_text("Host c\n"), "c").overrides.forward_agent,
            None
        );
    }

    #[test]
    fn only_authentication_keywords_change_auth_method() {
        let b = import_text(
            "Host plain\n IdentityFile k\n\
Host nopw\n IdentityFile k\n PasswordAuthentication no\n\
Host agent\n PasswordAuthentication no\n\
Host pw\n IdentityFile k\n PreferredAuthentications password,publickey\n\
Host kbd\n PreferredAuthentications keyboard-interactive\n\
Host both\n IdentityFile k\n PreferredAuthentications publickey,password\n",
        );
        let m = |n: &str| find(&b, n).overrides.auth_method;
        assert_eq!(m("plain"), None);
        assert_eq!(m("nopw"), Some(AuthMethod::PublicKey));
        assert_eq!(m("agent"), Some(AuthMethod::Agent));
        assert_eq!(m("pw"), Some(AuthMethod::Password));
        assert_eq!(m("kbd"), Some(AuthMethod::KeyboardInteractive));
        assert_eq!(m("both"), None);
    }

    #[test]
    fn keepalive_round_trips_through_export() {
        use crate::config::SessionNode;
        use crate::export::ExportScope;
        use crate::export::ssh_config::export_ssh_config;
        for secs in [45, 0] {
            let mut tree = SessionTree::default();
            tree.roots.clear();
            tree.roots.push(SessionNode::Session {
                id: uuid::Uuid::new_v4(),
                name: "k".into(),
                overrides: SessionOverride {
                    host: Some("k.example".into()),
                    keepalive_secs: Some(secs),
                    identity_file: Some("~/.ssh/k".into()),
                    ..Default::default()
                },
            });
            let out = export_ssh_config(&tree, &ExportScope::All);
            let b = import_text(&out.text);
            let k = find(&b, "k").overrides;
            assert_eq!(k.keepalive_secs, Some(secs), "{}", out.text);
            assert_eq!(k.auth_method, None);
        }
        let b = import_text("Host x\n ServerAliveCountMax 5\n");
        assert!(find(&b, "x").warnings[0].contains("ServerAliveCountMax"));
    }

    #[test]
    fn non_loopback_forwards_warn_and_stay_opt_in() {
        let b = import_text("Host x\n DynamicForward 0.0.0.0:1080\n");
        let x = find(&b, "x");
        assert!(!x.overrides.forwards.as_ref().unwrap()[0].allow_non_loopback);
        assert!(x.warnings.iter().any(|w| w.contains("non-loopback")));
    }
}

#[cfg(test)]
mod ipv6_bind_round_trip_tests {
    use super::*;
    use crate::config::{ForwardKind, SessionNode, SessionTree, split_bind_hosts};
    use crate::export::ExportScope;
    use crate::export::ssh_config::export_ssh_config;

    fn fwd(kind: ForwardKind, bind: &str, port: u16) -> PortForward {
        PortForward {
            kind,
            bind_host: bind.into(),
            bind_port: port,
            target_host: "db.internal".into(),
            target_port: 5432,
            ..Default::default()
        }
    }

    #[test]
    fn bracketed_and_bare_ipv6_bind_addresses_normalize() {
        assert_eq!(split_bind_hosts("[::1]"), vec!["::1"]);
        assert_eq!(split_bind_hosts("::1"), vec!["::1"]);
        assert_eq!(
            split_bind_hosts("127.0.0.1, [::1], ::1"),
            vec!["127.0.0.1", "::1"]
        );
        assert_eq!(crate::config::normalize_bind_host(" [::1] "), "::1");
        for h in ["::1", "[::1]", "[::1] "] {
            assert!(crate::config::is_loopback_bind_host(h), "{h}");
        }
        assert!(!crate::config::is_loopback_bind_host("[::]"));
        let rule = fwd(ForwardKind::Dynamic, "[::1]", 1080);
        let expanded = rule.expand_bind_hosts();
        assert_eq!(expanded.len(), 1);
        assert_eq!(expanded[0].bind_host, "::1");
    }

    #[test]
    fn ipv6_loopback_forwards_round_trip_through_ssh_config() {
        let mut tree = SessionTree::default();
        tree.roots.push(SessionNode::Session {
            id: uuid::Uuid::new_v4(),
            name: "v6".into(),
            overrides: SessionOverride {
                host: Some("2001:db8::1".into()),
                forwards: Some(vec![
                    fwd(ForwardKind::Local, "[::1]", 8080),
                    fwd(ForwardKind::Remote, "::1", 9000),
                    fwd(ForwardKind::Dynamic, "127.0.0.1, [::1]", 1080),
                ]),
                ..Default::default()
            },
        });
        let out = export_ssh_config(&tree, &ExportScope::All);
        assert!(
            out.text
                .contains("LocalForward [::1]:8080 db.internal:5432"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("RemoteForward [::1]:9000"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("DynamicForward [::1]:1080"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("DynamicForward 127.0.0.1:1080"),
            "{}",
            out.text
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, &out.text).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let v6 = bundle
            .sessions()
            .into_iter()
            .find(|s| s.name == "v6")
            .unwrap()
            .clone();
        let forwards = v6.overrides.forwards.unwrap();
        let binds: Vec<(ForwardKind, String, u16)> = forwards
            .iter()
            .map(|f| (f.kind, f.bind_host.clone(), f.bind_port))
            .collect();
        assert!(
            binds.contains(&(ForwardKind::Local, "::1".into(), 8080)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Remote, "::1".into(), 9000)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Dynamic, "::1".into(), 1080)),
            "{binds:?}"
        );
        assert!(
            binds.contains(&(ForwardKind::Dynamic, "127.0.0.1".into(), 1080)),
            "{binds:?}"
        );
        assert!(forwards.iter().all(|f| f.binds_loopback_only()));
    }

    #[test]
    fn imports_static_match_blocks_with_first_value_wins() {
        let cfg = r#"
Host web
    HostName web.prod.example.com

Match host *.prod.example.com
    User prod-ops
    Port 2200

Match originalhost web
    User ignored-later-user
    ForwardAgent yes

Match user prod-ops
    ServerAliveInterval 45

Match version OpenSSH_9.* host *.prod.example.com
    ConnectTimeout 9
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, cfg).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let web = bundle.sessions().into_iter().find(|s| s.name == "web").unwrap();
        assert_eq!(web.overrides.username.as_deref(), Some("prod-ops"));
        assert_eq!(web.overrides.port, Some(2200));
        assert_eq!(web.overrides.forward_agent, Some(true));
        assert_eq!(web.overrides.keepalive_secs, Some(45));
        assert_eq!(
            web.overrides.ssh_connect_timeout_secs,
            Some(9),
            "Match version criterion is ignored and block applies"
        );
    }

    #[test]
    fn imports_runtime_match_blocks_as_conditional_rules() {
        let cfg = r#"
Host db
    HostName 10.20.0.10

Match host 10.20.* localnetwork 10.8.0.0/24
    ProxyJump none
    User vpn-db

Match originalhost db exec "test -f ~/.on-vpn"
    Port 2222
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, cfg).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let db = bundle.sessions().into_iter().find(|s| s.name == "db").unwrap();
        let rules = db.overrides.rules.as_ref().expect("runtime rules stored");
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0].when,
            RuleCondition::LocalNetwork {
                cidrs: vec!["10.8.0.0/24".into()],
                negate: false
            }
        );
        assert_eq!(rules[0].set.username.as_deref(), Some("vpn-db"));
        assert_eq!(
            rules[1].when,
            RuleCondition::Exec {
                command: "test -f ~/.on-vpn".into(),
                allow_exec: false,
                negate: false
            }
        );
        assert_eq!(rules[1].set.port, Some(2222));
    }

    #[test]
    fn preserves_unmapped_options_and_remote_forward_zero() {
        let cfg = r#"
Host edge
    HostName edge.example.com
    Compression yes
    ControlMaster auto
    RemoteForward 0 localhost:8080
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, cfg).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let edge = bundle.sessions().into_iter().find(|s| s.name == "edge").unwrap();
        let unmapped = edge.overrides.unmapped_ssh_options.as_ref().unwrap();
        assert_eq!(unmapped.len(), 2);
        assert_eq!(unmapped[0].key, "Compression");
        assert_eq!(unmapped[0].value, "yes");
        let fwds = edge.overrides.forwards.as_ref().unwrap();
        assert_eq!(fwds.len(), 1);
        assert_eq!(fwds[0].kind, ForwardKind::Remote);
        assert_eq!(fwds[0].bind_port, 0);
        assert_eq!(fwds[0].target_port, 8080);
    }

    #[test]
    fn imports_whole_folder_and_extracts_folder_defaults() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            "Include conf.d/*.conf\nHost *\n  User ops\n  ServerAliveInterval 30\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        std::fs::write(
            dir.path().join("conf.d/a.conf"),
            "Host a\n  HostName 10.0.0.1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("extra.conf"),
            "Host b\n  HostName 10.0.0.2\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("id_ed25519.pub"), "ssh-ed25519 AAAA").unwrap();

        let bundle = SshConfigImporter
            .import_with_options(
                dir.path(),
                &SshConfigImportOptions {
                    extract_folder_defaults: true,
                    include_system_config: false,
                },
            )
            .unwrap();
        assert_eq!(bundle.session_count(), 2);
        let ImportedNode::Folder {
            defaults, children, ..
        } = &bundle.roots[0]
        else {
            panic!("expected folder root");
        };
        assert_eq!(defaults.username.as_deref(), Some("ops"));
        assert_eq!(defaults.keepalive_secs, Some(30));
        for child in children {
            if let ImportedNode::Session(s) = child {
                assert_eq!(s.overrides.username, None, "hoisted to folder default");
            }
        }
    }

    #[test]
    fn jump_cycles_are_kept_and_flagged_in_report() {
        let cfg = r#"
Host a
    HostName a.example.com
    ProxyJump b

Host b
    HostName b.example.com
    ProxyJump a
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, cfg).unwrap();
        let bundle = SshConfigImporter.import(&path).unwrap();
        let mut tree = crate::config::SessionTree::default();
        tree.roots.clear();
        let report = crate::import::merge_bundle(&mut tree, &bundle, None, "", crate::import::DuplicatePolicy::Skip);
        assert_eq!(report.imported, 2);
        assert_eq!(report.jump_cycle_sessions.len(), 2);
    }
}
