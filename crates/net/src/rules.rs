//! Connect-time evaluation of conditional rules and native network/host checks.
//!
//! Implements `docs/conditional-rules-design.md` §§3, 5, 6, 7, 8.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::net::TcpStream;
use vaultcrt_core::config::{JumpHostEntry, SessionConfig};
use vaultcrt_core::rules::{
    DEFAULT_EXEC_TIMEOUT_MS, MAX_CONDITION_DEPTH, MAX_REMOTE_CHECKS_PER_ATTEMPT,
    MAX_RULES_PER_ATTEMPT, OnCheckError, RULE_EVAL_BUDGET_MS, RuleCondition, RuleLevel,
    RuleSessionType, apply_matched_rules, clamp_rule_check_timeout_ms, iface_name_matches,
    ip_matches_cidr, is_assigned_non_link_local, is_secret_env_name,
};

/// Snapshot of one local network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    pub is_up: bool,
    pub addrs: Vec<IpAddr>,
    /// True when address enumeration succeeded for this interface.
    pub has_addr_info: bool,
}

/// Abstraction over local OS state so rule evaluation is deterministically testable.
pub trait LocalEnvProvider: Send + Sync {
    fn local_user(&self) -> Option<String>;
    fn interfaces(&self) -> Vec<LocalInterface>;
    fn env_var(&self, name: &str) -> Option<String>;
}

/// Default provider reading real OS environment and network interfaces.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemEnvProvider;

impl LocalEnvProvider for SystemEnvProvider {
    fn local_user(&self) -> Option<String> {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
            .filter(|s| !s.is_empty())
    }

    fn interfaces(&self) -> Vec<LocalInterface> {
        collect_system_interfaces()
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

/// Options controlling one connect-time rule evaluation pass.
#[derive(Clone, Debug)]
pub struct RuleEvalOptions {
    pub session_type: RuleSessionType,
    pub default_timeout_ms: u64,
    pub allow_match_exec: bool,
    pub budget_ms: u64,
}

impl Default for RuleEvalOptions {
    fn default() -> Self {
        Self {
            session_type: RuleSessionType::Shell,
            default_timeout_ms: vaultcrt_core::rules::DEFAULT_RULE_CHECK_TIMEOUT_MS,
            allow_match_exec: false,
            budget_ms: RULE_EVAL_BUDGET_MS,
        }
    }
}

/// A failed remote check in a rule with `warn_on_check_failure = true` (design doc §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedRemoteCheck {
    pub rule_name: String,
    pub level: String,
    pub check_description: String,
    pub failure_reason: String,
}

/// Log entry for one evaluated rule (design doc §5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleEvalLogEntry {
    pub level: String,
    pub rule_name: String,
    pub matched: bool,
    pub condition_summary: String,
    pub applied_fields: Vec<&'static str>,
    pub ignored_fields: Vec<&'static str>,
    pub note: Option<String>,
}

/// Result of evaluating all applicable rules for one connection attempt.
#[derive(Clone, Debug)]
pub struct RuleEvalOutcome {
    pub resolved: SessionConfig,
    pub logs: Vec<RuleEvalLogEntry>,
    pub failed_check_warnings: Vec<FailedRemoteCheck>,
    pub outcome_summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum RemoteCacheKey {
    Tcp {
        host: String,
        port: u16,
        timeout_ms: u64,
    },
    Host {
        host: String,
        ports: Vec<u16>,
        timeout_ms: u64,
    },
    Dns {
        name: String,
        timeout_ms: u64,
    },
}

#[derive(Clone, Debug)]
enum CheckResult {
    True,
    False(Option<String>),
    Error(String),
}

struct EvalContext<'a> {
    baseline: &'a SessionConfig,
    opts: &'a RuleEvalOptions,
    env: &'a dyn LocalEnvProvider,
    deadline: Instant,
    cached_user: Option<Option<String>>,
    cached_ifaces: Option<Vec<LocalInterface>>,
    remote_cache: HashMap<RemoteCacheKey, CheckResult>,
    remote_checks_run: usize,
}

impl<'a> EvalContext<'a> {
    fn new(
        baseline: &'a SessionConfig,
        opts: &'a RuleEvalOptions,
        env: &'a dyn LocalEnvProvider,
    ) -> Self {
        Self {
            baseline,
            opts,
            env,
            deadline: Instant::now() + Duration::from_millis(opts.budget_ms),
            cached_user: None,
            cached_ifaces: None,
            remote_cache: HashMap::new(),
            remote_checks_run: 0,
        }
    }

    fn local_user(&mut self) -> Option<String> {
        if let Some(ref u) = self.cached_user {
            return u.clone();
        }
        let u = self.env.local_user();
        self.cached_user = Some(u.clone());
        u
    }

    fn interfaces(&mut self) -> &[LocalInterface] {
        if self.cached_ifaces.is_none() {
            self.cached_ifaces = Some(self.env.interfaces());
        }
        self.cached_ifaces.as_deref().unwrap_or(&[])
    }

    fn remaining_budget(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    fn effective_timeout(&self, rule_timeout_ms: Option<u64>) -> Duration {
        let base_ms = clamp_rule_check_timeout_ms(
            rule_timeout_ms.unwrap_or(self.opts.default_timeout_ms),
        );
        Duration::from_millis(base_ms).min(self.remaining_budget())
    }
}

/// Evaluates all rules in `levels` against `baseline` using real OS state.
pub async fn evaluate_rules(
    baseline: &SessionConfig,
    levels: &[RuleLevel],
    opts: &RuleEvalOptions,
) -> Result<RuleEvalOutcome> {
    evaluate_rules_with_env(baseline, levels, opts, &SystemEnvProvider).await
}

/// Evaluates all rules in `levels` against `baseline` using a custom [`LocalEnvProvider`].
pub async fn evaluate_rules_with_env(
    baseline: &SessionConfig,
    levels: &[RuleLevel],
    opts: &RuleEvalOptions,
    env: &dyn LocalEnvProvider,
) -> Result<RuleEvalOutcome> {
    let mut ctx = EvalContext::new(baseline, opts, env);
    let mut matched_per_level: Vec<Vec<usize>> = Vec::with_capacity(levels.len());
    let mut raw_logs: Vec<(usize, usize, RuleEvalLogEntry)> = Vec::new();
    let mut failed_check_warnings: Vec<FailedRemoteCheck> = Vec::new();
    let mut evaluated_count = 0usize;

    for (level_idx, level) in levels.iter().enumerate() {
        let mut level_matches = Vec::new();
        for (rule_idx, rule) in level.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            if evaluated_count >= MAX_RULES_PER_ATTEMPT {
                raw_logs.push((
                    level_idx,
                    rule_idx,
                    RuleEvalLogEntry {
                        level: level.label.clone(),
                        rule_name: rule.display_name(),
                        matched: false,
                        condition_summary: rule.when.describe(),
                        applied_fields: Vec::new(),
                        ignored_fields: Vec::new(),
                        note: Some(format!(
                            "skipped: rule evaluation limit ({MAX_RULES_PER_ATTEMPT}) reached"
                        )),
                    },
                ));
                continue;
            }
            evaluated_count += 1;

            if rule.when.depth() > MAX_CONDITION_DEPTH {
                let msg = format!(
                    "condition nesting depth {} exceeds limit {MAX_CONDITION_DEPTH}",
                    rule.when.depth()
                );
                match rule.on_check_error {
                    OnCheckError::FailConnect => {
                        bail!("rule '{}' ({}): {msg}", rule.display_name(), level.label)
                    }
                    OnCheckError::SkipRule | OnCheckError::ConditionFalse => {
                        raw_logs.push((
                            level_idx,
                            rule_idx,
                            RuleEvalLogEntry {
                                level: level.label.clone(),
                                rule_name: rule.display_name(),
                                matched: false,
                                condition_summary: rule.when.describe(),
                                applied_fields: Vec::new(),
                                ignored_fields: Vec::new(),
                                note: Some(msg),
                            },
                        ));
                        continue;
                    }
                }
            }

            let mut rule_failed_check: Option<(String, String)> = None;
            let mut exec_skipped_note: Option<String> = None;
            let res = eval_condition(
                &rule.when,
                rule.timeout_ms,
                &mut ctx,
                &mut rule_failed_check,
                &mut exec_skipped_note,
            )
            .await;

            if rule.warn_on_check_failure
                && let Some((check_desc, reason)) = rule_failed_check
            {
                failed_check_warnings.push(FailedRemoteCheck {
                    rule_name: rule.display_name(),
                    level: level.label.clone(),
                    check_description: check_desc,
                    failure_reason: reason,
                });
            }

            let (matched, note) = match res {
                CheckResult::True => (true, exec_skipped_note),
                CheckResult::False(reason) => (false, exec_skipped_note.or(reason)),
                CheckResult::Error(err) => match rule.on_check_error {
                    OnCheckError::FailConnect => {
                        bail!(
                            "rule '{}' ({}) check error: {err}",
                            rule.display_name(),
                            level.label
                        );
                    }
                    OnCheckError::SkipRule => {
                        log::warn!(
                            "rule '{}' ({}) skipped due to check error: {err}",
                            rule.display_name(),
                            level.label
                        );
                        (false, Some(format!("check error (skipped): {err}")))
                    }
                    OnCheckError::ConditionFalse => {
                        (false, Some(format!("check error (treated as false): {err}")))
                    }
                },
            };

            if matched {
                level_matches.push(rule_idx);
            }
            raw_logs.push((
                level_idx,
                rule_idx,
                RuleEvalLogEntry {
                    level: level.label.clone(),
                    rule_name: rule.display_name(),
                    matched,
                    condition_summary: rule.when.describe(),
                    applied_fields: Vec::new(),
                    ignored_fields: Vec::new(),
                    note,
                },
            ));
        }
        matched_per_level.push(level_matches);
    }

    let (resolved, app_entries) = apply_matched_rules(baseline, levels, &matched_per_level);

    let mut app_iter = app_entries.into_iter();
    let mut logs = Vec::with_capacity(raw_logs.len());
    for (_, _, mut entry) in raw_logs {
        if entry.matched
            && let Some(app) = app_iter.next()
        {
            entry.applied_fields = app.applied_fields;
            entry.ignored_fields = app.ignored_fields;
        }
        logs.push(entry);
    }

    let outcome_summary = summarize_outcome(baseline, &resolved);
    Ok(RuleEvalOutcome {
        resolved,
        logs,
        failed_check_warnings,
        outcome_summary,
    })
}

fn summarize_outcome(baseline: &SessionConfig, resolved: &SessionConfig) -> String {
    let mut parts = Vec::new();
    let jumps: Vec<String> = resolved
        .jump_hosts
        .iter()
        .filter_map(|j| match j {
            JumpHostEntry::Spec { spec } if !spec.eq_ignore_ascii_case("none") => {
                Some(spec.clone())
            }
            JumpHostEntry::Session { session_id } => Some(format!("session:{session_id}")),
            _ => None,
        })
        .collect();
    if jumps.is_empty() {
        parts.push(format!(
            "Connect directly to {}:{}",
            resolved.host, resolved.port
        ));
    } else {
        parts.push(format!(
            "Connect through {} to {}:{}",
            jumps.join(" -> "),
            resolved.host,
            resolved.port
        ));
    }
    if resolved.username != baseline.username && !resolved.username.is_empty() {
        parts.push(format!("as user '{}'", resolved.username));
    }
    parts.join(" ")
}

fn eval_condition<'a, 'b>(
    cond: &'a RuleCondition,
    rule_timeout_ms: Option<u64>,
    ctx: &'a mut EvalContext<'b>,
    first_remote_failure: &'a mut Option<(String, String)>,
    exec_skipped_note: &'a mut Option<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = CheckResult> + Send + 'a>> {
    Box::pin(async move {
        match cond {
            RuleCondition::All(items) => {
                if items.is_empty() {
                    return CheckResult::False(Some("empty all() condition".into()));
                }
                let mut static_items = Vec::new();
                let mut dynamic_items = Vec::new();
                for item in items {
                    if item.has_remote_check() || item.has_exec() {
                        dynamic_items.push(item);
                    } else {
                        static_items.push(item);
                    }
                }
                for item in static_items.into_iter().chain(dynamic_items) {
                    match eval_condition(
                        item,
                        rule_timeout_ms,
                        ctx,
                        first_remote_failure,
                        exec_skipped_note,
                    )
                    .await
                    {
                        CheckResult::True => continue,
                        other => return other,
                    }
                }
                CheckResult::True
            }
            RuleCondition::Any(items) => {
                if items.is_empty() {
                    return CheckResult::False(Some("empty any() condition".into()));
                }
                let mut static_items = Vec::new();
                let mut dynamic_items = Vec::new();
                for item in items {
                    if item.has_remote_check() || item.has_exec() {
                        dynamic_items.push(item);
                    } else {
                        static_items.push(item);
                    }
                }
                let mut last_false = None;
                for item in static_items.into_iter().chain(dynamic_items) {
                    match eval_condition(
                        item,
                        rule_timeout_ms,
                        ctx,
                        first_remote_failure,
                        exec_skipped_note,
                    )
                    .await
                    {
                        CheckResult::True => return CheckResult::True,
                        CheckResult::Error(e) => return CheckResult::Error(e),
                        CheckResult::False(reason) => last_false = reason,
                    }
                }
                CheckResult::False(last_false)
            }
            RuleCondition::Not(inner) => {
                match eval_condition(
                    inner,
                    rule_timeout_ms,
                    ctx,
                    first_remote_failure,
                    exec_skipped_note,
                )
                .await
                {
                    CheckResult::True => CheckResult::False(None),
                    CheckResult::False(_) => CheckResult::True,
                    CheckResult::Error(e) => CheckResult::Error(e),
                }
            }
            RuleCondition::LocalUser { names, negate } => {
                let matched = ctx.local_user().is_some_and(|u| {
                    names.iter().any(|pat| {
                        #[cfg(windows)]
                        {
                            pat.eq_ignore_ascii_case(&u)
                        }
                        #[cfg(not(windows))]
                        {
                            pat == &u
                        }
                    })
                });
                apply_negate(matched, *negate)
            }
            RuleCondition::SessionType { types, negate } => {
                let matched = types.contains(&ctx.opts.session_type);
                apply_negate(matched, *negate)
            }
            RuleCondition::EnvPresent {
                name,
                value,
                negate,
            } => {
                if name.trim().is_empty() {
                    return CheckResult::Error("env_present: variable name is empty".into());
                }
                if is_secret_env_name(name) {
                    return CheckResult::Error(format!(
                        "env_present: refusing to inspect secret-like variable '{name}'"
                    ));
                }
                let matched = match ctx.env.env_var(name) {
                    Some(actual) => match value {
                        Some(expected) => &actual == expected,
                        None => true,
                    },
                    None => false,
                };
                apply_negate(matched, *negate)
            }
            RuleCondition::LocalNetwork { cidrs, negate } => {
                let matched = ctx.interfaces().iter().any(|iface| {
                    iface.is_up
                        && iface
                            .addrs
                            .iter()
                            .any(|&ip| cidrs.iter().any(|c| ip_matches_cidr(ip, c)))
                });
                apply_negate(matched, *negate)
            }
            RuleCondition::InterfaceUp { name, negate } => {
                let matched = ctx.interfaces().iter().any(|iface| {
                    iface.is_up
                        && iface_name_matches(name, &iface.name)
                        && (!iface.has_addr_info
                            || iface
                                .addrs
                                .iter()
                                .any(|&ip| is_assigned_non_link_local(ip)))
                });
                apply_negate(matched, *negate)
            }
            RuleCondition::TcpReachable { host, port, negate } => {
                let target_host = host
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&ctx.baseline.host)
                    .trim()
                    .to_string();
                let target_port = port.unwrap_or(ctx.baseline.port);
                if target_host.is_empty() || target_port == 0 {
                    return CheckResult::Error("tcp_reachable: missing target host or port".into());
                }
                let timeout = ctx.effective_timeout(rule_timeout_ms);
                let key = RemoteCacheKey::Tcp {
                    host: target_host.clone(),
                    port: target_port,
                    timeout_ms: timeout.as_millis() as u64,
                };
                let raw = eval_remote_cached(ctx, key, || {
                    tcp_probe(target_host.clone(), target_port, timeout)
                })
                .await;
                if let CheckResult::False(Some(ref reason)) = raw
                    && first_remote_failure.is_none()
                {
                    *first_remote_failure = Some((
                        format!("TCP reachability check to {target_host}:{target_port}"),
                        reason.clone(),
                    ));
                }
                negate_result(raw, *negate)
            }
            RuleCondition::HostReachable {
                host,
                ports,
                negate,
            } => {
                let target_host = host
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&ctx.baseline.host)
                    .trim()
                    .to_string();
                let target_ports = if ports.is_empty() {
                    vec![ctx.baseline.port]
                } else {
                    ports.clone()
                };
                if target_host.is_empty() || target_ports.iter().all(|&p| p == 0) {
                    return CheckResult::Error(
                        "host_reachable: missing target host or ports".into(),
                    );
                }
                let timeout = ctx.effective_timeout(rule_timeout_ms);
                let key = RemoteCacheKey::Host {
                    host: target_host.clone(),
                    ports: target_ports.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                };
                let raw = eval_remote_cached(ctx, key, || {
                    host_probe(target_host.clone(), target_ports.clone(), timeout)
                })
                .await;
                if let CheckResult::False(Some(ref reason)) = raw
                    && first_remote_failure.is_none()
                {
                    let ps = target_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    *first_remote_failure = Some((
                        format!("Host reachability check to {target_host} (ports {ps})"),
                        reason.clone(),
                    ));
                }
                negate_result(raw, *negate)
            }
            RuleCondition::DnsResolves { name, negate } => {
                let target = name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&ctx.baseline.host)
                    .trim()
                    .to_string();
                if target.is_empty() {
                    return CheckResult::Error("dns_resolves: missing target name".into());
                }
                if target.parse::<IpAddr>().is_ok() {
                    return apply_negate(true, *negate);
                }
                let timeout = ctx.effective_timeout(rule_timeout_ms);
                let key = RemoteCacheKey::Dns {
                    name: target.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                };
                let raw = eval_remote_cached(ctx, key, || dns_probe(target.clone(), timeout)).await;
                if let CheckResult::False(Some(ref reason)) = raw
                    && first_remote_failure.is_none()
                {
                    *first_remote_failure = Some((
                        format!("DNS resolution check for {target}"),
                        reason.clone(),
                    ));
                }
                negate_result(raw, *negate)
            }
            RuleCondition::Exec {
                command,
                allow_exec,
                negate,
            } => {
                if !ctx.opts.allow_match_exec && !*allow_exec {
                    *exec_skipped_note = Some(
                        "Match exec not executed (execution opt-in is off; enable per rule or in Global Options)"
                            .into(),
                    );
                    return CheckResult::False(None);
                }
                let timeout_ms = rule_timeout_ms
                    .unwrap_or(DEFAULT_EXEC_TIMEOUT_MS)
                    .min(ctx.remaining_budget().as_millis() as u64);
                let raw = exec_probe(command, Duration::from_millis(timeout_ms)).await;
                negate_result(raw, *negate)
            }
            RuleCondition::Unsupported { criterion, .. } => {
                *exec_skipped_note = Some(format!(
                    "imported Match criterion '{criterion}' cannot be evaluated at runtime"
                ));
                CheckResult::False(None)
            }
        }
    })
}

fn apply_negate(matched: bool, negate: bool) -> CheckResult {
    let val = if negate { !matched } else { matched };
    if val {
        CheckResult::True
    } else {
        CheckResult::False(None)
    }
}

fn negate_result(res: CheckResult, negate: bool) -> CheckResult {
    match res {
        CheckResult::True => {
            if negate {
                CheckResult::False(None)
            } else {
                CheckResult::True
            }
        }
        CheckResult::False(reason) => {
            if negate {
                CheckResult::True
            } else {
                CheckResult::False(reason)
            }
        }
        CheckResult::Error(e) => CheckResult::Error(e),
    }
}

async fn eval_remote_cached<F, Fut>(
    ctx: &mut EvalContext<'_>,
    key: RemoteCacheKey,
    probe: F,
) -> CheckResult
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = CheckResult>,
{
    if let Some(cached) = ctx.remote_cache.get(&key) {
        return cached.clone();
    }
    if ctx.remote_checks_run >= MAX_REMOTE_CHECKS_PER_ATTEMPT {
        return CheckResult::False(Some(format!(
            "remote check limit ({MAX_REMOTE_CHECKS_PER_ATTEMPT}) reached"
        )));
    }
    if ctx.remaining_budget().is_zero() {
        return CheckResult::False(Some("overall rule evaluation budget exhausted".into()));
    }
    ctx.remote_checks_run += 1;
    let res = probe().await;
    ctx.remote_cache.insert(key, res.clone());
    res
}

async fn tcp_probe(host: String, port: u16, timeout: Duration) -> CheckResult {
    if timeout.is_zero() {
        return CheckResult::False(Some("timed out (budget exhausted)".into()));
    }
    match tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(stream)) => {
            drop(stream);
            CheckResult::True
        }
        Ok(Err(e)) => CheckResult::False(Some(describe_io_error(&e))),
        Err(_) => CheckResult::False(Some(format!("timed out after {} ms", timeout.as_millis()))),
    }
}

async fn host_probe(host: String, ports: Vec<u16>, timeout: Duration) -> CheckResult {
    if timeout.is_zero() {
        return CheckResult::False(Some("timed out (budget exhausted)".into()));
    }
    let mut last_reason = None;
    for port in ports {
        if port == 0 {
            continue;
        }
        match tcp_probe(host.clone(), port, timeout).await {
            CheckResult::True => return CheckResult::True,
            CheckResult::False(r) => last_reason = r,
            CheckResult::Error(e) => return CheckResult::Error(e),
        }
    }
    CheckResult::False(last_reason)
}

async fn dns_probe(name: String, timeout: Duration) -> CheckResult {
    if timeout.is_zero() {
        return CheckResult::False(Some("timed out (budget exhausted)".into()));
    }
    match tokio::time::timeout(timeout, tokio::net::lookup_host((name.as_str(), 0))).await {
        Ok(Ok(mut addrs)) => {
            if addrs.next().is_some() {
                CheckResult::True
            } else {
                CheckResult::False(Some("name not resolved (no addresses)".into()))
            }
        }
        Ok(Err(e)) => CheckResult::False(Some(format!("name not resolved: {e}"))),
        Err(_) => CheckResult::False(Some(format!("timed out after {} ms", timeout.as_millis()))),
    }
}

async fn exec_probe(command: &str, timeout: Duration) -> CheckResult {
    if timeout.is_zero() {
        return CheckResult::False(Some("exec timed out (budget exhausted)".into()));
    }
    let command = command.to_string();
    let timeout_ms = timeout.as_millis();
    let handle = tokio::task::spawn_blocking(move || {
        let mut cmd = {
            #[cfg(windows)]
            {
                let mut c = std::process::Command::new("cmd");
                c.args(["/C", &command]);
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = std::process::Command::new("sh");
                c.args(["-c", &command]);
                c
            }
        };
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return CheckResult::Error(format!("failed to spawn Match exec: {e}")),
        };
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return if status.success() {
                        CheckResult::True
                    } else {
                        CheckResult::False(Some(format!(
                            "command exited with status {}",
                            status
                                .code()
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "signal".into())
                        )))
                    };
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return CheckResult::False(Some(format!(
                            "Match exec timed out after {timeout_ms} ms"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return CheckResult::Error(format!("Match exec wait error: {e}")),
            }
        }
    });
    match handle.await {
        Ok(res) => res,
        Err(e) => CheckResult::Error(format!("Match exec task failed: {e}")),
    }
}

fn describe_io_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::ConnectionRefused => "connection refused".into(),
        ErrorKind::TimedOut => "timed out".into(),
        ErrorKind::HostUnreachable => "host unreachable".into(),
        ErrorKind::NetworkUnreachable => "network unreachable".into(),
        _ => e.to_string(),
    }
}

/// Enumerates active local network interfaces and their IP addresses across Linux and Windows
/// without requiring elevated privileges or extra crates.
fn collect_system_interfaces() -> Vec<LocalInterface> {
    #[cfg(target_os = "linux")]
    {
        if let Some(ifaces) = collect_linux_ip_cmd() {
            return ifaces;
        }
        collect_linux_sysfs_fallback()
    }
    #[cfg(windows)]
    {
        collect_windows_ipconfig()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_ip_cmd() -> Option<Vec<LocalInterface>> {
    let link_out = std::process::Command::new("ip")
        .args(["-o", "link", "show"])
        .output()
        .ok()?;
    if !link_out.status.success() {
        return None;
    }
    let mut map: HashMap<String, LocalInterface> = HashMap::new();
    for line in String::from_utf8_lossy(&link_out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let _idx = parts.next();
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let name = raw_name
            .trim_end_matches(':')
            .split('@')
            .next()
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let flags = parts.next().unwrap_or("");
        let is_up = flags
            .trim_matches(|c| c == '<' || c == '>')
            .split(',')
            .any(|f| f == "UP");
        map.insert(
            name.clone(),
            LocalInterface {
                name,
                is_up,
                addrs: Vec::new(),
                has_addr_info: true,
            },
        );
    }

    if let Ok(addr_out) = std::process::Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
        && addr_out.status.success()
    {
        for line in String::from_utf8_lossy(&addr_out.stdout).lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let name = parts[1].trim_end_matches(':').split('@').next().unwrap_or("");
            if parts[2] != "inet" && parts[2] != "inet6" {
                continue;
            }
            let ip_str = parts[3].split('/').next().unwrap_or("");
            if let Ok(ip) = ip_str.parse::<IpAddr>()
                && let Some(entry) = map.get_mut(name)
            {
                entry.addrs.push(ip);
            }
        }
    }

    Some(map.into_values().collect())
}

#[cfg(target_os = "linux")]
fn collect_linux_sysfs_fallback() -> Vec<LocalInterface> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let flags_path = entry.path().join("flags");
        let is_up = std::fs::read_to_string(flags_path)
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
            .is_some_and(|f| (f & 1) != 0);
        out.push(LocalInterface {
            name,
            is_up,
            addrs: Vec::new(),
            has_addr_info: false,
        });
    }
    out
}

#[cfg(windows)]
fn collect_windows_ipconfig() -> Vec<LocalInterface> {
    let Ok(out) = std::process::Command::new("ipconfig").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut ifaces: Vec<LocalInterface> = Vec::new();
    let mut cur: Option<LocalInterface> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && line.trim_end().ends_with(':') {
            if let Some(c) = cur.take() {
                ifaces.push(c);
            }
            let header = line.trim().trim_end_matches(':');
            let name = header
                .split_once("adapter ")
                .map(|(_, n)| n.trim())
                .unwrap_or(header)
                .to_string();
            cur = Some(LocalInterface {
                name,
                is_up: true,
                addrs: Vec::new(),
                has_addr_info: true,
            });
        } else if let Some(ref mut c) = cur {
            let trimmed = line.trim();
            if trimmed.contains("Media disconnected") {
                c.is_up = false;
            } else if let Some((_, val)) = trimmed.split_once(':') {
                let candidate = val
                    .trim()
                    .trim_end_matches("(Preferred)")
                    .trim()
                    .split('%')
                    .next()
                    .unwrap_or("")
                    .trim();
                if let Ok(ip) = candidate.parse::<IpAddr>() {
                    c.addrs.push(ip);
                }
            }
        }
    }
    if let Some(c) = cur {
        ifaces.push(c);
    }
    ifaces
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use vaultcrt_core::config::SessionOverride;
    use vaultcrt_core::rules::ConditionalRule;

    struct FakeEnv {
        user: Option<String>,
        ifaces: Vec<LocalInterface>,
        vars: HashMap<String, String>,
    }

    impl LocalEnvProvider for FakeEnv {
        fn local_user(&self) -> Option<String> {
            self.user.clone()
        }
        fn interfaces(&self) -> Vec<LocalInterface> {
            self.ifaces.clone()
        }
        fn env_var(&self, name: &str) -> Option<String> {
            self.vars.get(name).cloned()
        }
    }

    #[tokio::test]
    async fn evaluates_local_conditions_and_precedence() {
        let env = FakeEnv {
            user: Some("alice".into()),
            ifaces: vec![LocalInterface {
                name: "wg0".into(),
                is_up: true,
                addrs: vec!["10.8.0.5".parse().unwrap()],
                has_addr_info: true,
            }],
            vars: HashMap::from([("CORP_MODE".into(), "1".into())]),
        };
        let baseline = SessionConfig {
            host: "10.20.0.10".into(),
            port: 22,
            username: "default".into(),
            ..Default::default()
        };
        let levels = vec![RuleLevel {
            label: "Session (srv)".into(),
            rules: vec![ConditionalRule {
                name: "VPN direct".into(),
                when: RuleCondition::All(vec![
                    RuleCondition::InterfaceUp {
                        name: "wg*".into(),
                        negate: false,
                    },
                    RuleCondition::LocalNetwork {
                        cidrs: vec!["10.8.0.0/24".into()],
                        negate: false,
                    },
                    RuleCondition::LocalUser {
                        names: vec!["alice".into()],
                        negate: false,
                    },
                    RuleCondition::SessionType {
                        types: vec![RuleSessionType::Shell],
                        negate: false,
                    },
                    RuleCondition::EnvPresent {
                        name: "CORP_MODE".into(),
                        value: Some("1".into()),
                        negate: false,
                    },
                ]),
                set: Box::new(SessionOverride {
                    username: Some("vpn-ops".into()),
                    jump_hosts: Some(vec![JumpHostEntry::Spec {
                        spec: "none".into(),
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            stored_override: Some(SessionOverride::default()),
        }];

        let outcome = evaluate_rules_with_env(&baseline, &levels, &RuleEvalOptions::default(), &env)
            .await
            .expect("eval");
        assert_eq!(outcome.resolved.username, "vpn-ops");
        assert_eq!(
            outcome.resolved.jump_hosts,
            vec![JumpHostEntry::Spec {
                spec: "none".into()
            }]
        );
        assert_eq!(outcome.logs.len(), 1);
        assert!(outcome.logs[0].matched);
    }

    #[tokio::test]
    async fn tcp_reachable_and_warn_on_check_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let baseline = SessionConfig {
            host: "127.0.0.1".into(),
            port: open_port,
            ..Default::default()
        };
        let env = FakeEnv {
            user: None,
            ifaces: vec![],
            vars: HashMap::new(),
        };
        let levels = vec![RuleLevel {
            label: "Session (test)".into(),
            rules: vec![
                ConditionalRule {
                    name: "Reachable open".into(),
                    when: RuleCondition::TcpReachable {
                        host: Some("127.0.0.1".into()),
                        port: Some(open_port),
                        negate: false,
                    },
                    set: Box::new(SessionOverride {
                        username: Some("direct".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ConditionalRule {
                    name: "Closed port warning".into(),
                    when: RuleCondition::TcpReachable {
                        host: Some("127.0.0.1".into()),
                        port: Some(closed_port),
                        negate: true,
                    },
                    set: Box::new(SessionOverride {
                        port: Some(2222),
                        ..Default::default()
                    }),
                    warn_on_check_failure: true,
                    ..Default::default()
                },
            ],
            stored_override: Some(SessionOverride::default()),
        }];

        let outcome = evaluate_rules_with_env(&baseline, &levels, &RuleEvalOptions::default(), &env)
            .await
            .expect("eval");
        assert_eq!(outcome.resolved.username, "direct");
        assert_eq!(outcome.resolved.port, 2222);
        assert_eq!(outcome.failed_check_warnings.len(), 1);
        assert_eq!(
            outcome.failed_check_warnings[0].rule_name,
            "Closed port warning"
        );
    }

    #[tokio::test]
    async fn match_exec_off_by_default_and_runs_when_opted_in() {
        let env = FakeEnv {
            user: None,
            ifaces: vec![],
            vars: HashMap::new(),
        };
        let baseline = SessionConfig::default();
        let make_levels = |allow_exec: bool| {
            vec![RuleLevel {
                label: "Session (exec)".into(),
                rules: vec![ConditionalRule {
                    name: "Exec rule".into(),
                    when: RuleCondition::Exec {
                        command: "exit 0".into(),
                        allow_exec,
                        negate: false,
                    },
                    set: Box::new(SessionOverride {
                        username: Some("exec-user".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                stored_override: Some(SessionOverride::default()),
            }]
        };

        let out_off = evaluate_rules_with_env(
            &baseline,
            &make_levels(false),
            &RuleEvalOptions::default(),
            &env,
        )
        .await
        .unwrap();
        assert_eq!(out_off.resolved.username, "");
        assert!(!out_off.logs[0].matched);
        assert!(
            out_off.logs[0]
                .note
                .as_deref()
                .unwrap_or("")
                .contains("opt-in is off")
        );

        let out_on = evaluate_rules_with_env(
            &baseline,
            &make_levels(true),
            &RuleEvalOptions::default(),
            &env,
        )
        .await
        .unwrap();
        assert_eq!(out_on.resolved.username, "exec-user");
        assert!(out_on.logs[0].matched);
    }
}
