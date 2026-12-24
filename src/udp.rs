//! UDP sessions: one per (client association, outbound), bounded and expiring.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::address::Destination;
use crate::connection::Traffic;
use crate::error::{Error, Result};
use crate::outbound::Entry;

pub const MAX_DATAGRAM: usize = 65_535;

pub struct Datagram {
    pub peer: Destination,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpConfig {
    pub max_sessions: usize,
    pub idle_timeout: Duration,
    /// Datagrams queued per direction before new ones are dropped.
    pub queue: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self { max_sessions: 1024, idle_timeout: Duration::from_secs(60), queue: 64 }
    }
}

pub struct UdpSessionManager {
    config: UdpConfig,
    slots: Arc<Semaphore>,
    dropped: Arc<AtomicU64>,
}

impl UdpSessionManager {
    pub fn new(config: UdpConfig) -> Self {
        let slots = Arc::new(Semaphore::new(config.max_sessions));
        Self { config, slots, dropped: Arc::default() }
    }

    pub fn active(&self) -> usize {
        self.config.max_sessions - self.slots.available_permits()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    pub(crate) fn count_drop(&self) {
        self.dropped.fetch_add(1, Relaxed);
    }

    pub fn queue(&self) -> usize {
        self.config.queue.max(1)
    }

    /// Starts a session and returns its input queue. The queue closes when the
    /// session expires, fails, or `cancel` fires.
    pub(crate) fn open(
        &self,
        entry: Entry,
        replies: mpsc::Sender<Datagram>,
        traffic: Arc<Traffic>,
        cancel: CancellationToken,
        tasks: &TaskTracker,
    ) -> Result<mpsc::Sender<Datagram>> {
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| Error::Limit("UDP sessions"))?;
        let (tx, mut rx) = mpsc::channel::<Datagram>(self.queue());
        let idle = self.config.idle_timeout;
        let dropped = self.dropped.clone();

        tasks.spawn(async move {
            let _permit = permit;
            let session = async {
                let socket = entry.outbound.bind_udp().await;
                entry.record(socket.is_ok());
                let socket = socket?;
                let mut buf = vec![0; MAX_DATAGRAM];
                loop {
                    tokio::select! {
                        out = rx.recv() => {
                            let Some(d) = out else { break };
                            // A bad destination must not end the whole session.
                            match tokio::time::timeout(idle, socket.send_to(&d.data, &d.peer)).await {
                                Ok(Ok(())) => { traffic.uploaded.fetch_add(d.data.len() as u64, Relaxed); }
                                _ => { dropped.fetch_add(1, Relaxed); }
                            }
                        }
                        incoming = socket.recv_from(&mut buf) => {
                            let (n, peer) = incoming?;
                            let reply = Datagram { peer, data: buf[..n].to_vec() };
                            if replies.try_send(reply).is_err() {
                                dropped.fetch_add(1, Relaxed);
                            }
                        }
                        // The timer restarts after any traffic in either direction.
                        _ = tokio::time::sleep(idle) => break,
                    }
                }
                Ok::<_, Error>(())
            };
            tokio::select! {
                r = session => if let Err(e) = r { tracing::debug!(error = %e, "UDP session ended") },
                _ = cancel.cancelled() => {}
            }
        });
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{Direct, OutboundManager, SystemResolver};

    #[tokio::test]
    async fn sessions_are_bounded_and_expire() {
        let outbounds = OutboundManager::default();
        outbounds.add(Arc::new(Direct::new("d", Arc::new(SystemResolver)))).unwrap();
        let udp = UdpSessionManager::new(UdpConfig { max_sessions: 1, idle_timeout: Duration::from_millis(50), queue: 4 });
        let tasks = TaskTracker::new();
        let open = || {
            let (tx, _rx) = mpsc::channel(1);
            udp.open(outbounds.get("d").unwrap(), tx, Arc::default(), CancellationToken::new(), &tasks)
        };
        let first = open().unwrap();
        assert!(matches!(open(), Err(Error::Limit(_))));
        first.closed().await;
        tasks.close();
        tasks.wait().await;
        assert_eq!(udp.active(), 0);
    }
}
