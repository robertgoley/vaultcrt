//! Shared registry of live terminal tabs exposed to both the GUI and the MCP test harness.

use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vaultcrt_core::traits::{ProtocolKind, Transport};
use vaultcrt_net::mock::MockTransport;
use vaultcrt_term::Terminal;
use vaultcrt_term::replay::{GridSnapshot, read_scrollback, snapshot_terminal};

/// Live handle to one open terminal tab.
#[derive(Clone)]
pub struct TabHandle {
    pub id: Uuid,
    pub title: String,
    pub protocol: ProtocolKind,
    pub terminal: Arc<Terminal>,
    pub transport: Arc<dyn Transport>,
    pub mock: Option<Arc<MockTransport>>,
}

/// Serializable metadata returned by `term_list_tabs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabInfo {
    pub id: Uuid,
    pub title: String,
    pub protocol: ProtocolKind,
    pub active: bool,
    pub connected: bool,
    pub is_mock: bool,
    pub cols: usize,
    pub rows: usize,
}

#[derive(Default)]
struct Inner {
    tabs: Vec<TabHandle>,
    active: Option<Uuid>,
}

/// Thread-safe registry of open terminal tabs.
#[derive(Clone, Default)]
pub struct TerminalRegistry {
    inner: Arc<RwLock<Inner>>,
}

impl TerminalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, handle: TabHandle) {
        let mut guard = self.inner.write();
        let id = handle.id;
        guard.tabs.retain(|t| t.id != id);
        guard.tabs.push(handle);
        if guard.active.is_none() {
            guard.active = Some(id);
        }
    }

    pub fn unregister(&self, id: Uuid) {
        let mut guard = self.inner.write();
        guard.tabs.retain(|t| t.id != id);
        if guard.active == Some(id) {
            guard.active = guard.tabs.first().map(|t| t.id);
        }
    }

    pub fn set_active(&self, id: Uuid) {
        let mut guard = self.inner.write();
        if guard.tabs.iter().any(|t| t.id == id) {
            guard.active = Some(id);
        }
    }

    pub fn active_id(&self) -> Option<Uuid> {
        self.inner.read().active
    }

    pub fn get(&self, id: Option<Uuid>) -> Option<TabHandle> {
        let guard = self.inner.read();
        let target = id.or(guard.active)?;
        guard.tabs.iter().find(|t| t.id == target).cloned()
    }

    pub fn list(&self) -> Vec<TabInfo> {
        let guard = self.inner.read();
        guard
            .tabs
            .iter()
            .map(|t| {
                let (cols, rows) = {
                    let w = t.terminal.window.lock();
                    (usize::from(w.num_cols), usize::from(w.num_lines))
                };
                TabInfo {
                    id: t.id,
                    title: t.title.clone(),
                    protocol: t.protocol,
                    active: guard.active == Some(t.id),
                    connected: t.transport.is_connected(),
                    is_mock: t.mock.is_some(),
                    cols,
                    rows,
                }
            })
            .collect()
    }

    pub fn snapshot(&self, id: Option<Uuid>) -> Option<GridSnapshot> {
        let tab = self.get(id)?;
        Some(snapshot_terminal(&tab.terminal))
    }

    pub fn scrollback(&self, id: Option<Uuid>, max_lines: usize) -> Option<Vec<String>> {
        let tab = self.get(id)?;
        Some(read_scrollback(&tab.terminal, max_lines))
    }
}
