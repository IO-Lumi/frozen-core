//! Bidirectional TCP forwarding with half-close, idle timeouts and pooled buffers.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::connection::Traffic;
use crate::error::{Error, Result};

/// Reuses relay buffers. Keeps at most `max_idle` spare ones.
pub struct BufferPool {
    free: Mutex<Vec<Box<[u8]>>>,
    size: usize,
    max_idle: usize,
}

impl BufferPool {
    pub fn new(size: usize, max_idle: usize) -> Self {
        Self { free: Mutex::default(), size: size.max(512), max_idle }
    }

    fn take(&self) -> Pooled<'_> {
        let buf = self.free.lock().unwrap_or_else(|e| e.into_inner()).pop();
        Pooled { buf: buf.unwrap_or_else(|| vec![0; self.size].into()), pool: self }
    }
}

struct Pooled<'a> {
    buf: Box<[u8]>,
    pool: &'a BufferPool,
}

impl Drop for Pooled<'_> {
    fn drop(&mut self) {
        let mut free = self.pool.free.lock().unwrap_or_else(|e| e.into_inner());
        if free.len() < self.pool.max_idle {
            free.push(std::mem::take(&mut self.buf));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RelayTimeouts {
    pub idle: Duration,
    /// Idle limit once one side has finished sending.
    pub half_closed: Duration,
}

struct Activity {
    start: Instant,
    last_ms: AtomicU64,
    half_closed: AtomicBool,
}

impl Activity {
    fn touch(&self) {
        self.last_ms.store(self.start.elapsed().as_millis() as u64, Relaxed);
    }

    async fn expired(&self, t: RelayTimeouts) {
        loop {
            let limit = if self.half_closed.load(Relaxed) { t.half_closed.min(t.idle) } else { t.idle };
            let last = self.start + Duration::from_millis(self.last_ms.load(Relaxed));
            if Instant::now() >= last + limit {
                return;
            }
            // Wake at least once per half-close period so a shorter limit is noticed.
            tokio::time::sleep_until((last + limit).min(Instant::now() + t.half_closed)).await;
        }
    }
}

/// Reading stops while the writer is blocked, which gives backpressure.
async fn pump<R, W>(mut r: R, mut w: W, buf: &mut [u8], count: &AtomicU64, activity: &Activity) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let n = r.read(buf).await?;
        if n == 0 {
            break;
        }
        activity.touch();
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let written = w.write(rest).await?;
            if written == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            rest = &rest[written..];
            count.fetch_add(written as u64, Relaxed);
            activity.touch();
        }
        w.flush().await?;
    }
    activity.half_closed.store(true, Relaxed);
    activity.touch();
    w.shutdown().await?;
    Ok(())
}

pub async fn relay<A, B>(
    client: A,
    remote: B,
    pool: &BufferPool,
    traffic: &Traffic,
    timeouts: RelayTimeouts,
    cancel: &CancellationToken,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let (cr, cw) = tokio::io::split(client);
    let (rr, rw) = tokio::io::split(remote);
    let (mut up, mut down) = (pool.take(), pool.take());
    let activity = Activity { start: Instant::now(), last_ms: AtomicU64::new(0), half_closed: AtomicBool::new(false) };

    let both = async {
        tokio::try_join!(
            pump(cr, rw, &mut up.buf, &traffic.uploaded, &activity),
            pump(rr, cw, &mut down.buf, &traffic.downloaded, &activity),
        )
    };
    tokio::select! {
        r = both => r.map(|_| ()),
        _ = activity.expired(timeouts) => Err(Error::Timeout("idle")),
        _ = cancel.cancelled() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_relay_times_out_and_returns_buffers() {
        let (_a, b) = tokio::io::duplex(64);
        let (c, _d) = tokio::io::duplex(64);
        let pool = BufferPool::new(1024, 2);
        let t = RelayTimeouts { idle: Duration::from_secs(60), half_closed: Duration::from_secs(5) };
        let r = relay(b, c, &pool, &Traffic::default(), t, &CancellationToken::new()).await;
        assert!(matches!(r, Err(Error::Timeout("idle"))));
        assert_eq!(pool.free.lock().unwrap().len(), 2);
    }
}
