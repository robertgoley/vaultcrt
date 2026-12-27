//! Clipboard (CLIPBOARD) and "cut buffer" (X11/Wayland PRIMARY selection) access.
//!
//! * **CLIPBOARD** is the regular clipboard used by Copy / Paste (Ctrl+Shift+C / Ctrl+Shift+V,
//!   the Edit and right-click menus).
//! * **PRIMARY** is the X11/Wayland selection that text selection fills and that middle-click
//!   pastes (xterm's "cut buffer" behaviour). On Windows, which has no PRIMARY, an
//!   app-internal buffer stands in.
//!
//! On X11 and Windows, OS clipboard calls run on one dedicated worker thread that owns a
//! single long-lived `arboard::Clipboard`, so a slow clipboard owner cannot freeze the UI.
//! On Wayland, egui's own clipboard backend is used instead, because it speaks the standard
//! Wayland clipboard protocol that every compositor supports.
//!
//! Every copy and paste is checked against the configured size limit and refused whole when
//! larger. Buffers VaultCRT keeps are zeroized when dropped.

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::{Condvar, Mutex};
use vaultcrt_core::config::MiddleClickPaste;
use zeroize::Zeroizing;

/// Clipboard text held by VaultCRT, wiped from memory when dropped.
pub type ClipText = Zeroizing<String>;

/// Which buffer a paste reads from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteSource {
    Clipboard,
    Primary,
}

/// Outcome of a clipboard read.
pub enum ReadResult {
    Text(ClipText),
    Empty,
    TooLarge(usize),
}

/// Linux only talks to the OS PRIMARY; elsewhere the internal buffer is the primary.
const OS_PRIMARY: bool = cfg!(all(unix, not(target_os = "macos")));

/// Most clipboard reads that may wait for the worker.
const MAX_PENDING_READS: usize = 4;

type Done = Box<dyn FnOnce(ReadResult) + Send>;

enum Request {
    Write(PasteSource, ClipText),
    Read(PasteSource, Done),
}

#[derive(Default)]
struct Work {
    queue: VecDeque<Request>,
    reads: usize,
    shutdown: bool,
}

struct Worker {
    work: Mutex<Work>,
    ready: Condvar,
    exited: (Mutex<bool>, Condvar),
}

#[derive(Default)]
struct State {
    /// App-internal primary buffer: the only primary on Windows, and the fallback on Linux
    /// when the OS PRIMARY is unavailable.
    internal_primary: ClipText,
    /// Internal CLIPBOARD used only when no clipboard worker can run.
    internal_clipboard: ClipText,
    worker: Option<std::sync::Arc<Worker>>,
    worker_failed: bool,
    /// Wayland: go through egui's clipboard backend.
    wayland: bool,
    /// Wayland CLIPBOARD reads waiting for egui's paste event.
    egui_paste: Option<(uuid::Uuid, u8)>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

static LIMIT: AtomicUsize =
    AtomicUsize::new(vaultcrt_core::config::DEFAULT_CLIPBOARD_MAX_MIB as usize * 1024 * 1024);

/// Sets the size limit for copies and pastes.
pub fn set_limit(bytes: usize) {
    LIMIT.store(bytes, Ordering::Relaxed);
}

/// The size limit for copies and pastes.
pub fn limit() -> usize {
    LIMIT.load(Ordering::Relaxed)
}

/// Selects the clipboard backend for the window system in use.
pub fn init(cc: &eframe::CreationContext<'_>) {
    #[cfg(target_os = "linux")]
    {
        use raw_window_handle::{HasDisplayHandle as _, RawDisplayHandle};
        let wayland = cc
            .display_handle()
            .is_ok_and(|h| matches!(h.as_raw(), RawDisplayHandle::Wayland(_)));
        state().lock().wayland = wayland;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cc;
}

/// Stops the clipboard worker and wipes the internal buffers.
pub fn shutdown() {
    let worker = {
        let mut st = state().lock();
        st.internal_primary = ClipText::default();
        st.internal_clipboard = ClipText::default();
        st.egui_paste = None;
        st.worker_failed = true;
        st.worker.take()
    };
    inbox().lock().clear();
    if let Some(w) = worker {
        {
            let mut work = w.work.lock();
            work.shutdown = true;
            work.queue.clear();
        }
        w.ready.notify_all();
        let mut exited = w.exited.0.lock();
        if !*exited {
            w.exited
                .1
                .wait_for(&mut exited, std::time::Duration::from_millis(250));
        }
    }
}

fn check_size(text: String) -> ReadResult {
    let text = Zeroizing::new(text);
    if text.is_empty() {
        ReadResult::Empty
    } else if text.len() > limit() {
        ReadResult::TooLarge(text.len())
    } else {
        ReadResult::Text(text)
    }
}

fn internal(source: PasteSource) -> ReadResult {
    let st = state().lock();
    let buf = match source {
        PasteSource::Primary => &st.internal_primary,
        PasteSource::Clipboard => &st.internal_clipboard,
    };
    if buf.is_empty() {
        ReadResult::Empty
    } else if buf.len() > limit() {
        ReadResult::TooLarge(buf.len())
    } else {
        ReadResult::Text(buf.clone())
    }
}

#[cfg(not(test))]
mod os {
    use super::*;

    pub type Backend = arboard::Clipboard;

    pub fn open() -> Option<Backend> {
        arboard::Clipboard::new()
            .map_err(|e| tracing::debug!("clipboard unavailable: {e}"))
            .ok()
    }

    pub fn write(c: &mut Backend, source: PasteSource, text: &str) {
        let result = match source {
            PasteSource::Clipboard => c.set_text(text.to_owned()),
            PasteSource::Primary => write_primary(c, text),
        };
        if let Err(e) = result {
            tracing::debug!("could not write clipboard: {e}");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn write_primary(c: &mut Backend, text: &str) -> Result<(), arboard::Error> {
        use arboard::SetExtLinux as _;
        c.set()
            .clipboard(arboard::LinuxClipboardKind::Primary)
            .text(text.to_owned())
    }

    #[cfg(not(all(unix, not(target_os = "macos"))))]
    fn write_primary(_c: &mut Backend, _text: &str) -> Result<(), arboard::Error> {
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn read_primary(c: &mut Backend) -> Result<String, arboard::Error> {
        use arboard::GetExtLinux as _;
        c.get()
            .clipboard(arboard::LinuxClipboardKind::Primary)
            .text()
    }

    #[cfg(not(all(unix, not(target_os = "macos"))))]
    fn read_primary(_c: &mut Backend) -> Result<String, arboard::Error> {
        Err(arboard::Error::ClipboardNotSupported)
    }

    /// `None` when the OS buffer is unavailable and the internal fallback should be used.
    pub fn read(c: &mut Backend, source: PasteSource) -> Option<ReadResult> {
        let result = match source {
            PasteSource::Clipboard => c.get_text(),
            PasteSource::Primary => read_primary(c),
        };
        match result {
            Ok(text) => Some(check_size(text)),
            Err(arboard::Error::ContentNotAvailable) => Some(ReadResult::Empty),
            Err(e) => {
                tracing::debug!("could not read clipboard: {e}");
                None
            }
        }
    }
}

/// Unit tests never touch the real OS clipboard.
#[cfg(test)]
mod os {
    use super::*;

    pub type Backend = ();

    pub fn open() -> Option<Backend> {
        Some(())
    }

    pub fn write(_c: &mut Backend, _source: PasteSource, _text: &str) {}

    pub fn read(_c: &mut Backend, _source: PasteSource) -> Option<ReadResult> {
        None
    }
}

fn worker_loop(w: &Worker) {
    let mut backend: Option<os::Backend> = None;
    loop {
        let req = {
            let mut work = w.work.lock();
            loop {
                if work.shutdown {
                    return;
                }
                if let Some(req) = work.queue.pop_front() {
                    break req;
                }
                w.ready.wait(&mut work);
            }
        };
        if backend.is_none() {
            backend = std::panic::catch_unwind(os::open).ok().flatten();
        }
        match req {
            Request::Write(source, text) => {
                if let Some(b) = backend.as_mut() {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        os::write(b, source, &text);
                    }));
                    if r.is_err() {
                        tracing::warn!("clipboard write failed unexpectedly");
                        backend = None;
                    }
                }
            }
            Request::Read(source, done) => {
                let mut result = None;
                if let Some(b) = backend.as_mut() {
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        os::read(b, source)
                    })) {
                        Ok(r) => result = r,
                        Err(_) => {
                            tracing::warn!("clipboard read failed unexpectedly");
                            backend = None;
                        }
                    }
                }
                {
                    let mut work = w.work.lock();
                    work.reads = work.reads.saturating_sub(1);
                }
                done(result.unwrap_or_else(|| internal(source)));
            }
        }
    }
}

fn worker(st: &mut State) -> Option<std::sync::Arc<Worker>> {
    if st.worker.is_none() && !st.worker_failed {
        let w = std::sync::Arc::new(Worker {
            work: Mutex::new(Work::default()),
            ready: Condvar::new(),
            exited: (Mutex::new(false), Condvar::new()),
        });
        let inner = w.clone();
        let spawned = std::thread::Builder::new()
            .name("vaultcrt-clipboard".into())
            .spawn(move || {
                worker_loop(&inner);
                *inner.exited.0.lock() = true;
                inner.exited.1.notify_all();
            });
        match spawned {
            Ok(_) => st.worker = Some(w),
            Err(e) => {
                tracing::warn!("could not start clipboard thread: {e}");
                st.worker_failed = true;
            }
        }
    }
    st.worker.clone()
}

fn enqueue_write(source: PasteSource, text: ClipText) {
    let w = worker(&mut state().lock());
    let Some(w) = w else {
        return;
    };
    let mut work = w.work.lock();
    // Only the newest queued write to a buffer matters, unless a read sits between them.
    if let Some(pos) = work.queue.iter().rposition(|r| {
        matches!(r, Request::Read(..)) || matches!(r, Request::Write(s, _) if *s == source)
    }) && matches!(work.queue[pos], Request::Write(..))
    {
        work.queue[pos] = Request::Write(source, text);
    } else {
        work.queue.push_back(Request::Write(source, text));
    }
    drop(work);
    w.ready.notify_one();
}

fn store(source: PasteSource, ctx: Option<&egui::Context>, text: ClipText) {
    let wayland = {
        let mut st = state().lock();
        match source {
            PasteSource::Primary => st.internal_primary = text.clone(),
            // CLIPBOARD is only mirrored internally when no OS clipboard can be reached.
            PasteSource::Clipboard if cfg!(test) || st.worker_failed => {
                st.internal_clipboard = text.clone();
            }
            PasteSource::Clipboard => {}
        }
        st.wayland
    };
    if source == PasteSource::Primary && !OS_PRIMARY {
        return;
    }
    if wayland {
        if let Some(ctx) = ctx {
            let s = text.to_string();
            match source {
                PasteSource::Clipboard => ctx.copy_text(s),
                PasteSource::Primary => {
                    ctx.send_cmd(egui::OutputCommand::TextSelectionSettled(s));
                }
            }
        }
        return;
    }
    enqueue_write(source, text);
}

/// Stores selected text in PRIMARY. Empty text leaves PRIMARY unchanged, like xterm.
pub fn set_primary(ctx: Option<&egui::Context>, text: &str) {
    if text.is_empty() || text.len() > limit() {
        return;
    }
    store(PasteSource::Primary, ctx, Zeroizing::new(text.to_owned()));
}

/// Copies terminal text: PRIMARY always, and CLIPBOARD too when `also_clipboard` is set.
/// Returns `false` when the text is over the size limit.
pub fn copy_terminal_text(ctx: &egui::Context, text: String, also_clipboard: bool) -> bool {
    let text = Zeroizing::new(text);
    if text.is_empty() {
        return true;
    }
    if text.len() > limit() {
        return false;
    }
    if also_clipboard {
        store(PasteSource::Clipboard, Some(ctx), text.clone());
    }
    store(PasteSource::Primary, Some(ctx), text);
    true
}

/// Writes an already-approved remote OSC 52 payload to CLIPBOARD only. Never touches PRIMARY.
pub fn write_remote_clipboard(ctx: &egui::Context, text: String) {
    store(PasteSource::Clipboard, Some(ctx), Zeroizing::new(text));
}

/// Reads a paste source and calls `done` with the result, usually on the clipboard thread.
pub fn read_async(source: PasteSource, done: impl FnOnce(ReadResult) + Send + 'static) {
    if source == PasteSource::Primary && !OS_PRIMARY {
        done(internal(source));
        return;
    }
    let w = worker(&mut state().lock());
    let Some(w) = w else {
        done(internal(source));
        return;
    };
    let mut work = w.work.lock();
    if work.shutdown || work.reads >= MAX_PENDING_READS {
        drop(work);
        done(ReadResult::Empty);
        return;
    }
    work.reads += 1;
    work.queue.push_back(Request::Read(source, Box::new(done)));
    drop(work);
    w.ready.notify_one();
}

type Ready = (uuid::Uuid, PasteSource, ReadResult);

fn inbox() -> &'static Mutex<Vec<Ready>> {
    static INBOX: OnceLock<Mutex<Vec<Ready>>> = OnceLock::new();
    INBOX.get_or_init(|| Mutex::new(Vec::new()))
}

/// Clipboard reads requested for terminal tabs.
pub struct PasteInbox;

impl PasteInbox {
    /// Starts reading `source` for tab `tab`. `ctx` is repainted when the text arrives.
    pub fn request(ctx: &egui::Context, tab: uuid::Uuid, source: PasteSource) {
        if source == PasteSource::Clipboard {
            let mut st = state().lock();
            if st.wayland {
                if st.egui_paste.is_none() {
                    // eframe may deliver the answer one or two frames later.
                    st.egui_paste = Some((tab, 3));
                    drop(st);
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    ctx.request_repaint();
                }
                return;
            }
        }
        let ctx = ctx.clone();
        read_async(source, move |result| {
            inbox().lock().push((tab, source, result));
            ctx.request_repaint();
        });
    }

    /// Delivers text that is already known (an egui paste event).
    pub fn deliver(tab: uuid::Uuid, source: PasteSource, text: String) {
        inbox().lock().push((tab, source, check_size(text)));
    }

    /// Takes egui's answer to a Wayland CLIPBOARD read out of the next frame's raw events, so
    /// no widget sees it. Call once per frame from `raw_input_hook`.
    pub fn capture_egui_paste(ctx: &egui::Context, events: &mut Vec<egui::Event>) {
        let mut st = state().lock();
        let Some((tab, frames)) = st.egui_paste.take() else {
            return;
        };
        let Some(pos) = events
            .iter()
            .rposition(|e| matches!(e, egui::Event::Paste(_) | egui::Event::PasteImage(_)))
        else {
            if frames > 1 {
                st.egui_paste = Some((tab, frames - 1));
                drop(st);
                ctx.request_repaint();
            }
            return;
        };
        drop(st);
        if let egui::Event::Paste(text) = events.remove(pos) {
            Self::deliver(tab, PasteSource::Clipboard, text);
        }
    }

    /// Completed reads since the last call.
    pub fn take_ready() -> Vec<Ready> {
        std::mem::take(&mut *inbox().lock())
    }
}

/// Moves clipboard writes from egui widgets (text fields, dialogs) onto the clipboard worker,
/// so they stay ordered with terminal copies and pastes.
pub fn redirect_egui_writes(commands: &mut Vec<egui::OutputCommand>) {
    {
        let st = state().lock();
        if st.wayland || st.worker_failed {
            return;
        }
    }
    let mut kept = Vec::with_capacity(commands.len());
    for cmd in commands.drain(..) {
        match cmd {
            egui::OutputCommand::CopyText(text) => {
                store(PasteSource::Clipboard, None, Zeroizing::new(text));
            }
            egui::OutputCommand::TextSelectionSettled(text) if OS_PRIMARY => {
                if !text.is_empty() {
                    store(PasteSource::Primary, None, Zeroizing::new(text));
                }
            }
            other => kept.push(other),
        }
    }
    *commands = kept;
}

/// Whether middle-click PRIMARY pastes should use egui's `MiddleClickPaste` event.
pub fn uses_egui_primary() -> bool {
    state().lock().wayland
}

/// What a middle click in a terminal does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiddleClickAction {
    /// Mouse tracking is on and Shift is not held: the click goes to the remote program.
    ReportToRemote,
    Paste(PasteSource),
    Nothing,
}

/// Middle-click routing: a remote program that enabled mouse tracking gets the click unless
/// Shift is held (Shift bypasses tracking, as in other terminals). Otherwise the
/// `middle_click_paste` preference decides.
pub fn middle_click_action(
    mouse_reporting: bool,
    shift_held: bool,
    pref: MiddleClickPaste,
) -> MiddleClickAction {
    if mouse_reporting && !shift_held {
        return MiddleClickAction::ReportToRemote;
    }
    match pref {
        MiddleClickPaste::Primary => MiddleClickAction::Paste(PasteSource::Primary),
        MiddleClickPaste::Clipboard => MiddleClickAction::Paste(PasteSource::Clipboard),
        MiddleClickPaste::Disabled => MiddleClickAction::Nothing,
    }
}

/// What the Shift+Insert binding pastes: PRIMARY on Linux (xterm behaviour), CLIPBOARD on
/// Windows, which has no PRIMARY selection.
pub const SHIFT_INSERT_SOURCE: PasteSource = if OS_PRIMARY {
    PasteSource::Primary
} else {
    PasteSource::Clipboard
};

/// Serializes tests that share the process-wide clipboard state.
#[cfg(test)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub fn test_text(source: PasteSource) -> String {
    let st = state().lock();
    match source {
        PasteSource::Primary => st.internal_primary.to_string(),
        PasteSource::Clipboard => st.internal_clipboard.to_string(),
    }
}

#[cfg(test)]
pub fn test_set(source: PasteSource, text: &str) {
    let mut st = state().lock();
    let buf = match source {
        PasteSource::Primary => &mut st.internal_primary,
        PasteSource::Clipboard => &mut st.internal_clipboard,
    };
    *buf = Zeroizing::new(text.to_owned());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_now(source: PasteSource) -> ReadResult {
        let (tx, rx) = std::sync::mpsc::channel();
        read_async(source, move |r| {
            let _ = tx.send(r);
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("clipboard read completed")
    }

    #[test]
    fn middle_click_routing() {
        use MiddleClickAction::*;
        use MiddleClickPaste::*;
        assert_eq!(
            middle_click_action(false, false, Primary),
            Paste(PasteSource::Primary)
        );
        assert_eq!(
            middle_click_action(false, true, Primary),
            Paste(PasteSource::Primary)
        );
        assert_eq!(
            middle_click_action(false, false, Clipboard),
            Paste(PasteSource::Clipboard)
        );
        assert_eq!(middle_click_action(false, false, Disabled), Nothing);
        assert_eq!(middle_click_action(true, false, Primary), ReportToRemote);
        assert_eq!(middle_click_action(true, false, Clipboard), ReportToRemote);
        assert_eq!(
            middle_click_action(true, true, Primary),
            Paste(PasteSource::Primary)
        );
        assert_eq!(
            middle_click_action(true, true, Clipboard),
            Paste(PasteSource::Clipboard)
        );
        assert_eq!(middle_click_action(true, true, Disabled), Nothing);
    }

    #[test]
    fn internal_primary_round_trip_and_empty_keeps_previous() {
        let _g = TEST_LOCK.lock();
        set_primary(None, "cut buffer text");
        set_primary(None, "");
        match read_now(PasteSource::Primary) {
            ReadResult::Text(t) => assert_eq!(t.as_str(), "cut buffer text"),
            _ => panic!("expected text"),
        }
    }

    #[test]
    fn copy_targets_and_remote_writes() {
        let _g = TEST_LOCK.lock();
        let ctx = egui::Context::default();
        test_set(PasteSource::Clipboard, "before");
        assert!(copy_terminal_text(&ctx, "sel".into(), false));
        assert_eq!(test_text(PasteSource::Primary), "sel");
        assert_eq!(test_text(PasteSource::Clipboard), "before");
        assert!(copy_terminal_text(&ctx, "both".into(), true));
        assert_eq!(test_text(PasteSource::Primary), "both");
        assert_eq!(test_text(PasteSource::Clipboard), "both");
        write_remote_clipboard(&ctx, "remote".into());
        assert_eq!(test_text(PasteSource::Clipboard), "remote");
        assert_eq!(test_text(PasteSource::Primary), "both");
    }

    #[test]
    fn oversized_copies_and_reads_are_refused() {
        let _g = TEST_LOCK.lock();
        let ctx = egui::Context::default();
        let old = limit();
        set_limit(8);
        test_set(PasteSource::Primary, "keep");
        assert!(!copy_terminal_text(&ctx, "123456789".into(), true));
        assert_eq!(test_text(PasteSource::Primary), "keep");
        test_set(PasteSource::Clipboard, "1234567890");
        assert!(matches!(
            read_now(PasteSource::Clipboard),
            ReadResult::TooLarge(10)
        ));
        set_limit(old);
    }

    #[test]
    fn wayland_clipboard_read_captures_egui_paste_event() {
        let _g = TEST_LOCK.lock();
        let ctx = egui::Context::default();
        let tab = uuid::Uuid::new_v4();
        let _ = PasteInbox::take_ready();
        state().lock().wayland = true;
        PasteInbox::request(&ctx, tab, PasteSource::Clipboard);
        state().lock().wayland = false;
        PasteInbox::capture_egui_paste(&ctx, &mut Vec::new());
        let mut events = vec![egui::Event::Paste("from egui".into())];
        PasteInbox::capture_egui_paste(&ctx, &mut events);
        assert!(events.is_empty());
        let ready = PasteInbox::take_ready();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].0, tab);
        assert!(matches!(&ready[0].2, ReadResult::Text(t) if t.as_str() == "from egui"));
    }

    #[test]
    fn shift_insert_source_is_platform_like_xterm() {
        if cfg!(windows) {
            assert_eq!(SHIFT_INSERT_SOURCE, PasteSource::Clipboard);
        } else if OS_PRIMARY {
            assert_eq!(SHIFT_INSERT_SOURCE, PasteSource::Primary);
        }
    }
}
