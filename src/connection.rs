use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::address::Destination;
use crate::error::{Error, Result};
use crate::router::Network;

pub type ConnectionId = u64;

#[derive(Debug, Default)]
pub struct Traffic {
    pub uploaded: AtomicU64,
    pub downloaded: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub id: ConnectionId,
    pub inbound_tag: Arc<str>,
    pub source: SocketAddr,
    /// `None` while the handshake is in progress.
    pub network: Option<Network>,
    pub destination: Option<Destination>,
    pub outbound_tag: Option<Arc<str>>,
    pub uploaded: u64,
    pub downloaded: u64,
}

struct Record {
    info: ConnectionInfo,
    traffic: Arc<Traffic>,
    cancel: CancellationToken,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub active: usize,
    pub accepted: u64,
    pub rejected: u64,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Default)]
struct Table {
    live: HashMap<ConnectionId, Record>,
    closed: Totals,
}

pub struct ConnectionManager {
    table: Mutex<Table>,
    limit: Arc<Semaphore>,
    next_id: AtomicU64,
    root: CancellationToken,
    pub(crate) tasks: TaskTracker,
}

impl ConnectionManager {
    pub fn new(max_connections: usize) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::default(),
            limit: Arc::new(Semaphore::new(max_connections)),
            next_id: AtomicU64::new(1),
            root: CancellationToken::new(),
            tasks: TaskTracker::new(),
        })
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn register(self: &Arc<Self>, inbound_tag: Arc<str>, source: SocketAddr) -> Result<ConnectionGuard> {
        let cancel = self.root.child_token();
        self.register_with_cancel(inbound_tag, source, cancel)
    }

    /// Registers an additional connection (for example an HTTP/2 stream inside
    /// an already registered transport connection). It is cancelled together
    /// with `parent`.
    pub fn register_child(
        self: &Arc<Self>,
        inbound_tag: Arc<str>,
        source: SocketAddr,
        parent: &CancellationToken,
    ) -> Result<ConnectionGuard> {
        self.register_with_cancel(inbound_tag, source, parent.child_token())
    }

    fn register_with_cancel(self: &Arc<Self>, inbound_tag: Arc<str>, source: SocketAddr, cancel: CancellationToken) -> Result<ConnectionGuard> {
        let Ok(permit) = self.limit.clone().try_acquire_owned() else {
            self.table().closed.rejected += 1;
            return Err(Error::Limit("connections"));
        };
        let id = self.next_id.fetch_add(1, Relaxed);
        let traffic = Arc::new(Traffic::default());
        let info = ConnectionInfo {
            id,
            inbound_tag,
            source,
            network: None,
            destination: None,
            outbound_tag: None,
            uploaded: 0,
            downloaded: 0,
        };
        let mut table = self.table();
        table.closed.accepted += 1;
        table.live.insert(id, Record { info, traffic: traffic.clone(), cancel: cancel.clone() });
        Ok(ConnectionGuard { id, traffic, cancel, manager: self.clone(), _permit: permit })
    }

    pub fn list(&self) -> Vec<ConnectionInfo> {
        let table = self.table();
        table
            .live
            .values()
            .map(|r| ConnectionInfo {
                uploaded: r.traffic.uploaded.load(Relaxed),
                downloaded: r.traffic.downloaded.load(Relaxed),
                ..r.info.clone()
            })
            .collect()
    }

    pub fn close(&self, id: ConnectionId) -> bool {
        self.table().live.get(&id).map(|r| r.cancel.cancel()).is_some()
    }

    pub(crate) fn close_all(&self) {
        self.root.cancel();
    }

    /// A token cancelled when all connections are forcibly closed (shutdown).
    pub fn shutdown_token(&self) -> CancellationToken {
        self.root.child_token()
    }

    pub fn totals(&self) -> Totals {
        let table = self.table();
        let mut t = table.closed;
        t.active = table.live.len();
        for r in table.live.values() {
            t.uploaded += r.traffic.uploaded.load(Relaxed);
            t.downloaded += r.traffic.downloaded.load(Relaxed);
        }
        t
    }
}

/// Owns one connection's slot. Dropping it removes the connection.
pub struct ConnectionGuard {
    pub id: ConnectionId,
    pub traffic: Arc<Traffic>,
    pub cancel: CancellationToken,
    manager: Arc<ConnectionManager>,
    _permit: OwnedSemaphorePermit,
}

impl ConnectionGuard {
    pub fn set_route(&self, network: Network, destination: Option<Destination>, outbound: Option<Arc<str>>) {
        if let Some(r) = self.manager.table().live.get_mut(&self.id) {
            r.info.network = Some(network);
            r.info.destination = destination;
            r.info.outbound_tag = outbound;
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        let mut table = self.manager.table();
        table.live.remove(&self.id);
        table.closed.uploaded += self.traffic.uploaded.load(Relaxed);
        table.closed.downloaded += self.traffic.downloaded.load(Relaxed);
    }
}
