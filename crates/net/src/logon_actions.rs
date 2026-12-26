//! SecureCRT-style Logon Actions: an expect/send state machine run after a session connects.
//!
//! The runner is deterministic and clock-injected (callers pass `now`), matches across
//! partial reads, skips disabled steps, never panics on invalid regexes, and never exposes
//! `hide_echo` secrets in status text.

use std::time::{Duration, Instant};

use regex::{Regex, RegexBuilder};
use vaultcrt_core::buttons::parse_send_escapes;
use vaultcrt_core::config::LogonAction;

/// Maximum buffered unmatched output kept for matching (bytes).
const MAX_BUFFER: usize = 64 * 1024;

#[derive(Clone, Debug)]
struct Step {
    matcher: Matcher,
    send: Vec<u8>,
    hide_echo: bool,
    timeout: Option<Duration>,
}

#[derive(Clone, Debug)]
enum Matcher {
    /// Send immediately without waiting.
    Immediate,
    Literal(Vec<u8>),
    Regex(Regex),
    /// Invalid regex: the step can never match and stops the sequence on timeout/never.
    Never,
}

/// Why the runner stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogonStatus {
    Running,
    Completed,
    TimedOut,
    Aborted,
    /// A step had an invalid regular expression.
    InvalidPattern,
}

/// Result of feeding output or polling the clock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogonOutput {
    /// Byte sequences to send to the transport, in order.
    pub sends: Vec<Vec<u8>>,
    /// True when the runner finished (completed, timed out, aborted, invalid) on this call.
    pub finished: bool,
}

/// Expect/send state machine.
pub struct LogonRunner {
    steps: Vec<Step>,
    current: usize,
    buffer: Vec<u8>,
    step_started: Instant,
    status: LogonStatus,
    /// Secrets (decoded hidden sends) to mask in echoed output.
    secrets: Vec<Vec<u8>>,
    pending_secret_tail: Vec<u8>,
}

impl std::fmt::Debug for LogonRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print send payloads (they may be secrets).
        f.debug_struct("LogonRunner")
            .field("steps", &self.steps.len())
            .field("current", &self.current)
            .field("status", &self.status)
            .finish()
    }
}

fn compile_step(action: &LogonAction) -> Step {
    let matcher = if action.expect.is_empty() {
        Matcher::Immediate
    } else if action.is_regex {
        match RegexBuilder::new(&action.expect)
            .size_limit(1 << 22)
            .build()
        {
            Ok(re) => Matcher::Regex(re),
            Err(_) => Matcher::Never,
        }
    } else {
        Matcher::Literal(action.expect.as_bytes().to_vec())
    };
    Step {
        matcher,
        send: parse_send_escapes(&action.send),
        hide_echo: action.hide_echo,
        timeout: (action.timeout_ms > 0).then(|| Duration::from_millis(action.timeout_ms)),
    }
}

/// Finds the end offset (exclusive) of the first match of `matcher` in `buf`.
fn find_match_end(matcher: &Matcher, buf: &[u8]) -> Option<usize> {
    match matcher {
        Matcher::Immediate => Some(0),
        Matcher::Literal(lit) => {
            if lit.is_empty() {
                return Some(0);
            }
            buf.windows(lit.len())
                .position(|w| w == lit.as_slice())
                .map(|p| p + lit.len())
        }
        Matcher::Regex(re) => {
            let text = String::from_utf8_lossy(buf);
            // Lossy conversion can change lengths; for valid UTF-8 offsets are identical.
            // Search on the lossy text and map back only when it is valid UTF-8.
            if let Ok(valid) = std::str::from_utf8(buf) {
                re.find(valid).filter(|m| !m.is_empty()).map(|m| m.end())
            } else {
                re.find(&text)
                    .filter(|m| !m.is_empty())
                    .map(|m| m.end().min(buf.len()))
            }
        }
        Matcher::Never => None,
    }
}

impl LogonRunner {
    /// Builds a runner from configured steps (disabled steps are skipped).
    /// Returns `None` when there is nothing to run.
    pub fn new(actions: &[LogonAction], now: Instant) -> Option<Self> {
        let steps: Vec<Step> = actions
            .iter()
            .filter(|a| a.enabled)
            .map(compile_step)
            .collect();
        if steps.is_empty() {
            return None;
        }
        let runner = Self {
            steps,
            current: 0,
            buffer: Vec::new(),
            step_started: now,
            status: LogonStatus::Running,
            secrets: Vec::new(),
            pending_secret_tail: Vec::new(),
        };
        Some(runner)
    }

    pub fn status(&self) -> LogonStatus {
        self.status
    }

    pub fn is_running(&self) -> bool {
        self.status == LogonStatus::Running
    }

    /// Index of the step currently waiting (for status display).
    pub fn current_step(&self) -> usize {
        self.current
    }

    /// Starts the runner, performing any leading immediate-send steps.
    pub fn start(&mut self, now: Instant) -> LogonOutput {
        self.step_started = now;
        let mut out = LogonOutput::default();
        self.advance(now, &mut out);
        out
    }

    /// Feeds newly received output and returns bytes to send.
    pub fn feed(&mut self, chunk: &[u8], now: Instant) -> LogonOutput {
        let mut out = LogonOutput::default();
        if !self.is_running() {
            return out;
        }
        self.check_timeout(now, &mut out);
        if !self.is_running() {
            return out;
        }
        self.buffer.extend_from_slice(chunk);
        if self.buffer.len() > MAX_BUFFER {
            let drop = self.buffer.len() - MAX_BUFFER;
            self.buffer.drain(..drop);
        }
        self.advance(now, &mut out);
        out
    }

    /// Checks the current step's timeout.
    pub fn poll(&mut self, now: Instant) -> LogonOutput {
        let mut out = LogonOutput::default();
        if self.is_running() {
            self.check_timeout(now, &mut out);
        }
        out
    }

    /// Time remaining before the current step times out, if it has a timeout.
    pub fn time_to_timeout(&self, now: Instant) -> Option<Duration> {
        if !self.is_running() {
            return None;
        }
        let step = self.steps.get(self.current)?;
        if matches!(step.matcher, Matcher::Immediate) {
            return None;
        }
        step.timeout
            .map(|t| t.saturating_sub(now.saturating_duration_since(self.step_started)))
    }

    /// Stops the runner (tab disconnected or user cancelled).
    pub fn abort(&mut self) {
        if self.is_running() {
            self.status = LogonStatus::Aborted;
            self.buffer.clear();
        }
    }

    fn check_timeout(&mut self, now: Instant, out: &mut LogonOutput) {
        let Some(step) = self.steps.get(self.current) else {
            return;
        };
        if matches!(step.matcher, Matcher::Immediate) {
            return;
        }
        if let Some(t) = step.timeout
            && now.saturating_duration_since(self.step_started) >= t
        {
            self.status = if matches!(step.matcher, Matcher::Never) {
                LogonStatus::InvalidPattern
            } else {
                LogonStatus::TimedOut
            };
            self.buffer.clear();
            out.finished = true;
        }
    }

    /// Advances through every step whose expectation is already satisfied.
    fn advance(&mut self, now: Instant, out: &mut LogonOutput) {
        while self.is_running() {
            let Some(step) = self.steps.get(self.current) else {
                self.status = LogonStatus::Completed;
                out.finished = true;
                break;
            };
            if matches!(step.matcher, Matcher::Never) {
                // Never matches; wait for timeout (or abort) so the user sees it stop.
                if step.timeout.is_none() {
                    self.status = LogonStatus::InvalidPattern;
                    out.finished = true;
                }
                break;
            }
            let Some(end) = find_match_end(&step.matcher, &self.buffer) else {
                break;
            };
            self.buffer.drain(..end.min(self.buffer.len()));
            if !step.send.is_empty() {
                if step.hide_echo {
                    self.secrets.push(step.send.clone());
                }
                out.sends.push(step.send.clone());
            }
            self.current += 1;
            self.step_started = now;
            if self.current >= self.steps.len() {
                self.status = LogonStatus::Completed;
                self.buffer.clear();
                out.finished = true;
            }
        }
    }

    /// Masks echoed hidden sends in output before it is displayed or logged.
    /// Keeps a tail that could be the prefix of a secret split across chunks.
    pub fn mask_echo(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() && self.pending_secret_tail.is_empty() {
            return chunk.to_vec();
        }
        let mut data = std::mem::take(&mut self.pending_secret_tail);
        data.extend_from_slice(chunk);
        let secrets: Vec<Vec<u8>> = self
            .secrets
            .iter()
            .map(|s| {
                let mut v = s.clone();
                while matches!(v.last(), Some(b'\r' | b'\n')) {
                    v.pop();
                }
                v
            })
            .filter(|s| !s.is_empty())
            .collect();
        // Replace full occurrences.
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        while i < data.len() {
            let mut matched = false;
            for s in &secrets {
                if data[i..].starts_with(s) {
                    out.extend(std::iter::repeat_n(b'*', s.len()));
                    i += s.len();
                    matched = true;
                    break;
                }
            }
            if !matched {
                out.push(data[i]);
                i += 1;
            }
        }
        // Hold back the longest suffix that is a proper prefix of any secret.
        let mut hold = 0;
        for s in &secrets {
            let max = s.len().saturating_sub(1).min(out.len());
            for len in (1..=max).rev() {
                if out[out.len() - len..] == s[..len] {
                    hold = hold.max(len);
                    break;
                }
            }
        }
        if hold > 0 {
            self.pending_secret_tail = out.split_off(out.len() - hold);
        }
        out
    }

    /// Flushes any held-back echo tail (call when the runner finishes). A tail that is a
    /// prefix of a hidden secret is masked rather than revealed.
    pub fn flush_echo_tail(&mut self) -> Vec<u8> {
        let tail = std::mem::take(&mut self.pending_secret_tail);
        if tail.is_empty() {
            return tail;
        }
        let is_prefix = self.secrets.iter().any(|s| {
            let s = s.strip_suffix(b"\r").unwrap_or(s);
            s.starts_with(&tail)
        });
        if is_prefix {
            vec![b'*'; tail.len()]
        } else {
            tail
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(expect: &str, send: &str) -> LogonAction {
        LogonAction {
            expect: expect.into(),
            send: send.into(),
            timeout_ms: 1000,
            ..Default::default()
        }
    }

    #[test]
    fn multi_step_sequence_across_split_chunks() {
        let t0 = Instant::now();
        let actions = vec![
            step("login:", r"admin\r"),
            step("Password:", r"secret\r"),
            step("$ ", "show version\\r"),
        ];
        let mut r = LogonRunner::new(&actions, t0).unwrap();
        assert!(r.start(t0).sends.is_empty());
        assert!(r.feed(b"Welcome\r\nlog", t0).sends.is_empty());
        let out = r.feed(b"in: ", t0);
        assert_eq!(out.sends, vec![b"admin\r".to_vec()]);
        assert!(r.feed(b"\r\nPass", t0).sends.is_empty());
        let out = r.feed(b"word:", t0);
        assert_eq!(out.sends, vec![b"secret\r".to_vec()]);
        let out = r.feed(b"\r\nrouter$ ", t0);
        assert_eq!(out.sends, vec![b"show version\r".to_vec()]);
        assert!(out.finished);
        assert_eq!(r.status(), LogonStatus::Completed);
        assert!(r.feed(b"login:", t0).sends.is_empty());
    }

    #[test]
    fn regex_matching_and_invalid_regex_never_panics() {
        let t0 = Instant::now();
        let mut a = step(r"[$#>] ", "enable\\r");
        a.is_regex = true;
        let mut r = LogonRunner::new(&[a], t0).unwrap();
        r.start(t0);
        assert!(r.feed(b"host#", t0).sends.is_empty());
        assert_eq!(r.feed(b" $", t0).sends, vec![b"enable\r".to_vec()]);

        let mut bad = step("(", "x");
        bad.is_regex = true;
        bad.timeout_ms = 0;
        let mut r = LogonRunner::new(&[bad.clone()], t0).unwrap();
        let out = r.start(t0);
        assert!(out.finished);
        assert_eq!(r.status(), LogonStatus::InvalidPattern);
        bad.timeout_ms = 100;
        let mut r = LogonRunner::new(&[bad], t0).unwrap();
        r.start(t0);
        assert!(r.feed(b"(", t0).sends.is_empty());
        let later = t0 + Duration::from_millis(200);
        assert!(r.poll(later).finished);
        assert_eq!(r.status(), LogonStatus::InvalidPattern);
    }

    #[test]
    fn timeout_stops_remaining_steps() {
        let t0 = Instant::now();
        let mut r = LogonRunner::new(&[step("never", "x\\r"), step("y", "z")], t0).unwrap();
        r.start(t0);
        assert_eq!(r.time_to_timeout(t0), Some(Duration::from_millis(1000)));
        assert!(!r.poll(t0 + Duration::from_millis(999)).finished);
        assert!(r.poll(t0 + Duration::from_millis(1000)).finished);
        assert_eq!(r.status(), LogonStatus::TimedOut);
        assert!(
            r.feed(b"never", t0 + Duration::from_millis(1001))
                .sends
                .is_empty()
        );
    }

    #[test]
    fn disabled_steps_are_skipped_and_immediate_steps_send_on_start() {
        let t0 = Instant::now();
        let mut off = step("anything", "nope");
        off.enabled = false;
        let first = step("", "hello\\r");
        let mut r = LogonRunner::new(&[off, first, step("ok", "")], t0).unwrap();
        let out = r.start(t0);
        assert_eq!(out.sends, vec![b"hello\r".to_vec()]);
        assert!(r.is_running());
        let out = r.feed(b"ok", t0);
        assert!(out.sends.is_empty());
        assert_eq!(r.status(), LogonStatus::Completed);
        assert!(LogonRunner::new(&[], t0).is_none());
    }

    #[test]
    fn abort_stops_runner() {
        let t0 = Instant::now();
        let mut r = LogonRunner::new(&[step("login:", "a")], t0).unwrap();
        r.start(t0);
        r.abort();
        assert_eq!(r.status(), LogonStatus::Aborted);
        assert!(r.feed(b"login:", t0).sends.is_empty());
    }

    #[test]
    fn hidden_echo_is_masked_across_chunks() {
        let t0 = Instant::now();
        let mut hidden = step("Password:", r"hunter2\r");
        hidden.hide_echo = true;
        let mut r = LogonRunner::new(&[hidden], t0).unwrap();
        r.start(t0);
        let out = r.feed(b"Password:", t0);
        assert_eq!(out.sends, vec![b"hunter2\r".to_vec()]);
        let a = r.mask_echo(b"hun");
        assert_eq!(a, b"");
        let b = r.mask_echo(b"ter2\r\n$ ");
        assert_eq!(b, b"*******\r\n$ ");
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("hunter2"));
    }

    #[test]
    fn literal_expect_is_not_treated_as_regex() {
        let t0 = Instant::now();
        let mut r = LogonRunner::new(&[step("a.c", "x")], t0).unwrap();
        r.start(t0);
        assert!(r.feed(b"abc", t0).sends.is_empty());
        assert_eq!(r.feed(b" a.c", t0).sends, vec![b"x".to_vec()]);
    }
}

/// Shared slot holding a tab's optional Logon Actions runner.
#[derive(Default)]
pub struct LogonSlot {
    runner: parking_lot::Mutex<Option<LogonRunner>>,
    pending: parking_lot::Mutex<Vec<Vec<u8>>>,
}

/// What the sink should do with an incoming output chunk.
pub struct LogonSinkResult {
    /// Output to display/log (hidden echoes masked).
    pub display: Vec<u8>,
    /// Bytes to send to the transport.
    pub sends: Vec<Vec<u8>>,
}

impl LogonSlot {
    /// Installs and starts a runner for the actions (no runner when nothing is enabled).
    /// Sends produced by leading immediate steps are queued for `take_pending`.
    pub fn start(&self, actions: &[LogonAction], now: Instant) {
        let mut runner = LogonRunner::new(actions, now);
        if let Some(r) = runner.as_mut() {
            let out = r.start(now);
            self.pending.lock().extend(out.sends);
        }
        *self.runner.lock() = runner;
    }

    /// Takes sends queued by `start` (immediate steps).
    pub fn take_pending(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.pending.lock())
    }

    pub fn is_running(&self) -> bool {
        self.runner
            .lock()
            .as_ref()
            .is_some_and(LogonRunner::is_running)
    }

    pub fn status(&self) -> Option<LogonStatus> {
        self.runner.lock().as_ref().map(LogonRunner::status)
    }

    /// Processes an incoming chunk: runs the matcher and masks hidden echoes.
    pub fn on_output(&self, chunk: &[u8], now: Instant) -> LogonSinkResult {
        let mut sends = self.take_pending();
        let mut guard = self.runner.lock();
        let Some(r) = guard.as_mut() else {
            return LogonSinkResult {
                display: chunk.to_vec(),
                sends,
            };
        };
        let out = r.feed(chunk, now);
        sends.extend(out.sends);
        // Keep masking after completion: the echo of a hidden send usually arrives after
        // the last step has already finished. A partial secret prefix stays held back.
        let display = r.mask_echo(chunk);
        LogonSinkResult { display, sends }
    }

    /// Polls timeouts; returns whether the runner just finished.
    pub fn poll(&self, now: Instant) -> bool {
        let mut guard = self.runner.lock();
        match guard.as_mut() {
            Some(r) => r.poll(now).finished,
            None => false,
        }
    }

    pub fn time_to_timeout(&self, now: Instant) -> Option<Duration> {
        self.runner
            .lock()
            .as_ref()
            .and_then(|r| r.time_to_timeout(now))
    }

    /// Aborts the runner (disconnect / tab close).
    pub fn abort(&self) {
        if let Some(r) = self.runner.lock().as_mut() {
            r.abort();
        }
        self.pending.lock().clear();
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;
    use crate::mock::MockTransport;

    /// Feeds chunked prompt bytes through the slot against a MockTransport.
    #[test]
    fn slot_drives_mock_transport_across_chunks() {
        let sink_log: std::sync::Arc<parking_lot::Mutex<Vec<u8>>> = Default::default();
        let log2 = sink_log.clone();
        let sink: crate::OutputSink = std::sync::Arc::new(move |b: &[u8]| {
            log2.lock().extend_from_slice(b);
        });
        let mock = MockTransport::new(sink, false);
        let slot = LogonSlot::default();
        let now = Instant::now();
        let mut hidden = LogonAction {
            expect: "Password:".into(),
            send: r"s3cret\r".into(),
            hide_echo: true,
            ..Default::default()
        };
        hidden.timeout_ms = 5000;
        slot.start(
            &[
                LogonAction {
                    expect: "login:".into(),
                    send: r"admin\r".into(),
                    ..Default::default()
                },
                hidden,
            ],
            now,
        );
        for chunk in [
            &b"login"[..],
            b": ",
            b"admin\r\nPass",
            b"word: ",
            b"s3",
            b"cret\r\n$ ",
        ] {
            let res = slot.on_output(chunk, now);
            if !res.display.is_empty() {
                mock.inject_output(&res.display);
            }
            for s in res.sends {
                vaultcrt_core::traits::Transport::send_bytes(mock.as_ref(), &s).unwrap();
            }
        }
        assert_eq!(slot.status(), Some(LogonStatus::Completed));
        assert_eq!(mock.sent_input(), b"admin\rs3cret\r");
        let shown = sink_log.lock().clone();
        let text = String::from_utf8_lossy(&shown).to_string();
        assert!(!text.contains("s3cret"), "hidden echo leaked: {text}");
        assert!(text.bytes().filter(|b| *b == b'*').count() >= 6, "{text}");
    }
}
