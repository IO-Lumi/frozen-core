//! Transport-aware stream multiplexing built on Yamux.
//!
//! Multiplexing is only exposed for reliable, ordered byte streams (raw TCP,
//! TLS and REALITY). Transports that already provide streams or message
//! framing (QUIC, HTTP/2, gRPC, WebSocket, HTTPUpgrade) and UDP are rejected:
//! nesting Yamux there would duplicate flow control or add head-of-line
//! blocking. Use [`MuxSupport`] / [`MuxTransportKind`] to check beforehand,
//! or the helpers on [`crate::transport::ClientTransport`] and
//! [`crate::transport::ServerTransport`].
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::AcqRel, Ordering::Acquire, Ordering::Relaxed, Ordering::Release};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::poll_fn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use yamux::{ConnectionError, Mode};

use crate::error::{Error, Result};

/// Underlying transport/protocol stack considered for multiplexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MuxTransportKind {
    TcpRaw,
    Tls,
    Reality,
    WebSocket,
    HttpUpgrade,
    Grpc,
    Http2,
    Quic,
    Udp,
}

/// Whether multiplexing may be layered on a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxSupport {
    Supported,
    Unsupported(&'static str),
}

impl MuxSupport {
    pub fn for_transport(kind: MuxTransportKind) -> Self {
        match kind {
            MuxTransportKind::TcpRaw | MuxTransportKind::Tls | MuxTransportKind::Reality => Self::Supported,
            MuxTransportKind::WebSocket | MuxTransportKind::HttpUpgrade => {
                Self::Unsupported("message-framed transport is unsuitable for stream multiplexing")
            }
            MuxTransportKind::Grpc | MuxTransportKind::Http2 => {
                Self::Unsupported("HTTP/2 already multiplexes streams")
            }
            MuxTransportKind::Quic => Self::Unsupported("QUIC already provides native streams"),
            MuxTransportKind::Udp => Self::Unsupported("UDP is datagram-based and cannot carry streams"),
        }
    }

    pub fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Supported => None,
            Self::Unsupported(reason) => Some(reason),
        }
    }

    pub fn ensure(self) -> Result<()> {
        match self {
            Self::Supported => Ok(()),
            Self::Unsupported(reason) => Err(Error::Unsupported(reason)),
        }
    }
}

/// Limits and health-check settings for one multiplexed connection.
#[derive(Debug, Clone)]
pub struct MuxConfig {
    /// Maximum number of simultaneously tracked Yamux streams (both
    /// directions). Valid range: `1..=4096`.
    pub max_streams: usize,
    /// Upper bound for the connection-wide receive window. It is automatically
    /// raised to `max_streams * 256 KiB` (Yamux's minimum per-stream credit).
    pub receive_window: usize,
    /// Maximum payload bytes in one Yamux data frame.
    pub split_send_size: usize,
    /// Bounded queue of accepted streams waiting for the application.
    pub accept_backlog: usize,
    /// Bounded queue of outbound stream-open requests.
    pub open_backlog: usize,
    /// How long `open_stream` waits for a stream ID before failing.
    pub open_timeout: Duration,
    /// How often the connection driver checks liveness and drives Yamux's
    /// built-in ping exchange.
    pub health_interval: Duration,
    /// Maximum time without any connection-level I/O progress before the
    /// session is closed as unresponsive. Must be at least `health_interval`;
    /// keep it above Yamux's 10 second ping interval.
    pub health_timeout: Duration,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_streams: 256,
            receive_window: 64 * 1024 * 1024,
            split_send_size: 16 * 1024,
            accept_backlog: 64,
            open_backlog: 64,
            open_timeout: Duration::from_secs(10),
            health_interval: Duration::from_secs(5),
            health_timeout: Duration::from_secs(30),
        }
    }
}

impl MuxConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_streams == 0 || self.max_streams > 4096 {
            return Err(Error::InvalidConfig("mux max_streams must be in 1..=4096".into()));
        }
        if self.receive_window == 0 {
            return Err(Error::InvalidConfig("mux receive_window must be positive".into()));
        }
        if self.split_send_size == 0 {
            return Err(Error::InvalidConfig("mux split_send_size must be positive".into()));
        }
        if self.accept_backlog == 0 || self.open_backlog == 0 {
            return Err(Error::InvalidConfig("mux backlogs must be positive".into()));
        }
        if self.open_timeout.is_zero() || self.health_interval.is_zero() || self.health_timeout.is_zero() {
            return Err(Error::InvalidConfig("mux timeouts must be positive".into()));
        }
        if self.health_timeout < self.health_interval {
            return Err(Error::InvalidConfig("mux health_timeout must not be shorter than health_interval".into()));
        }
        Ok(())
    }
}

/// Observable connection health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxHealth {
    Healthy,
    Closed(String),
}

impl MuxHealth {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Snapshot of session stream counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MuxStats {
    pub active_streams: u64,
    pub opened_streams: u64,
    pub accepted_streams: u64,
    pub rejected_streams: u64,
    pub cancelled_streams: u64,
}

#[derive(Default)]
struct Stats {
    active: AtomicU64,
    opened: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    cancelled: AtomicU64,
}

impl Stats {
    fn snapshot(&self) -> MuxStats {
        MuxStats {
            active_streams: self.active.load(Relaxed),
            opened_streams: self.opened.load(Relaxed),
            accepted_streams: self.accepted.load(Relaxed),
            rejected_streams: self.rejected.load(Relaxed),
            cancelled_streams: self.cancelled.load(Relaxed),
        }
    }
}

struct ActivityClock {
    start: tokio::time::Instant,
    last_millis: AtomicU64,
}

impl ActivityClock {
    fn new() -> Self {
        Self { start: tokio::time::Instant::now(), last_millis: AtomicU64::new(0) }
    }

    fn touch(&self) {
        let elapsed = self.start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_millis.store(elapsed, Release);
    }

    fn idle(&self) -> Duration {
        let elapsed = self.start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let last = self.last_millis.load(Acquire);
        Duration::from_millis(elapsed.saturating_sub(last))
    }
}

/// Adapts a Tokio stream to the futures-IO traits Yamux expects while
/// recording connection-level progress for health checks.
struct ActivityIo<T> {
    inner: T,
    clock: Arc<ActivityClock>,
}

impl<T: AsyncRead + Unpin> futures_util::io::AsyncRead for ActivityIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let mut read = ReadBuf::new(buf);
        match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let n = read.filled().len();
                if n > 0 {
                    this.clock.touch();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> futures_util::io::AsyncWrite for ActivityIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.clock.touch();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

/// One multiplexed byte stream. Implements Tokio's async read/write traits;
/// half-close is mapped to Yamux `FIN`, and dropping or calling
/// [`MuxStream::cancel`] resets an unfinished stream without disturbing other
/// streams on the same session.
pub struct MuxStream {
    inner: Option<yamux::Stream>,
    stats: Arc<Stats>,
    counted: bool,
}

impl fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStream")
            .field("closed", &self.is_closed())
            .field("write_closed", &self.is_write_closed())
            .finish()
    }
}

impl MuxStream {
    fn new(stream: yamux::Stream, stats: Arc<Stats>) -> Self {
        stats.active.fetch_add(1, Relaxed);
        Self { inner: Some(stream), stats, counted: true }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.as_ref().map(|s| s.is_closed()).unwrap_or(true)
    }

    pub fn is_write_closed(&self) -> bool {
        self.inner.as_ref().map(|s| s.is_write_closed()).unwrap_or(true)
    }

    /// Immediately cancels this stream. Other streams and the session remain
    /// usable. Subsequent reads/writes return `BrokenPipe`.
    pub fn cancel(&mut self) {
        if let Some(stream) = self.inner.take() {
            drop(stream);
            self.stats.cancelled.fetch_add(1, Relaxed);
        }
        self.release_slot();
    }

    fn release_slot(&mut self) {
        if self.counted {
            self.counted = false;
            self.stats.active.fetch_sub(1, Relaxed);
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        // Dropping the Yamux stream resets it if it was not closed cleanly.
        self.inner.take();
        self.release_slot();
    }
}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux stream cancelled")
}

impl AsyncRead for MuxStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.inner.as_mut() else {
            return Poll::Ready(Err(cancelled_error()));
        };
        let unfilled = buf.initialize_unfilled();
        match futures_util::io::AsyncRead::poll_read(Pin::new(stream), cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let Some(stream) = self.inner.as_mut() else {
            return Poll::Ready(Err(cancelled_error()));
        };
        futures_util::io::AsyncWrite::poll_write(Pin::new(stream), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.inner.as_mut() else {
            return Poll::Ready(Err(cancelled_error()));
        };
        futures_util::io::AsyncWrite::poll_flush(Pin::new(stream), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(stream) = self.inner.as_mut() else {
            return Poll::Ready(Err(cancelled_error()));
        };
        futures_util::io::AsyncWrite::poll_close(Pin::new(stream), cx)
    }
}

type OpenRequest = oneshot::Sender<Result<MuxStream>>;

struct SessionInner {
    open_tx: mpsc::Sender<OpenRequest>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
    close_reason: Arc<StdMutex<Option<String>>>,
    stats: Arc<Stats>,
    open_timeout: Duration,
}

impl SessionInner {
    fn health(&self) -> MuxHealth {
        if self.closed.load(Acquire) {
            let reason = self
                .close_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(|| "closed".into());
            MuxHealth::Closed(reason)
        } else {
            MuxHealth::Healthy
        }
    }

    fn mark_closed(&self, reason: String) {
        if !self.closed.swap(true, AcqRel) {
            *self.close_reason.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason);
        }
    }
}

/// A multiplexed Yamux session. Use [`MuxSession::client`] or
/// [`MuxSession::server`] after checking transport support.
pub struct MuxSession {
    inner: Arc<SessionInner>,
    accept_rx: Mutex<mpsc::Receiver<MuxStream>>,
}

impl std::fmt::Debug for MuxSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxSession")
            .field("health", &self.inner.health())
            .field("stats", &self.inner.stats.snapshot())
            .finish()
    }
}

impl MuxSession {
    pub fn client<T>(io: T, config: MuxConfig) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(io, config, Mode::Client)
    }

    pub fn server<T>(io: T, config: MuxConfig) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(io, config, Mode::Server)
    }

    fn new<T>(io: T, config: MuxConfig, mode: Mode) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        config.validate()?;
        let mut yamux = yamux::Config::default();
        // Yamux treats hitting its own stream ceiling as fatal for the whole
        // connection, so leave headroom for streams that were just dropped and
        // enforce the configured limit with our own active-stream accounting.
        const YAMUX_STREAM_SLACK: usize = 128;
        const YAMUX_DEFAULT_MAX_STREAMS: usize = 512;
        let yamux_max = config.max_streams.saturating_add(YAMUX_STREAM_SLACK);
        let credit = yamux::DEFAULT_CREDIT as usize;
        let min_window = yamux_max.saturating_mul(credit);
        let window = config.receive_window.max(min_window);
        // Both Yamux setters assert that the window covers every stream. The
        // default config has 512 streams and a 1 GiB window, so apply the
        // larger side first.
        if yamux_max <= YAMUX_DEFAULT_MAX_STREAMS {
            yamux.set_max_num_streams(yamux_max);
            yamux.set_max_connection_receive_window(Some(window));
        } else {
            yamux.set_max_connection_receive_window(Some(window));
            yamux.set_max_num_streams(yamux_max);
        }
        yamux.set_split_send_size(config.split_send_size);

        let clock = Arc::new(ActivityClock::new());
        let stats = Arc::new(Stats::default());
        let (open_tx, open_rx) = mpsc::channel(config.open_backlog);
        let (accept_tx, accept_rx) = mpsc::channel(config.accept_backlog);
        let cancel = CancellationToken::new();
        let closed = Arc::new(AtomicBool::new(false));
        let close_reason = Arc::new(StdMutex::new(None));

        let connection = yamux::Connection::new(
            ActivityIo { inner: io, clock: clock.clone() },
            yamux,
            mode,
        );
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Transport("mux requires a Tokio runtime".into()))?;
        handle.spawn(run_driver(
            connection,
            open_rx,
            accept_tx,
            clock,
            cancel.clone(),
            closed.clone(),
            close_reason.clone(),
            stats.clone(),
            config.clone(),
        ));

        Ok(Self {
            inner: Arc::new(SessionInner {
                open_tx,
                cancel,
                closed,
                close_reason,
                stats,
                open_timeout: config.open_timeout,
            }),
            accept_rx: Mutex::new(accept_rx),
        })
    }

    /// Opens one outbound stream, applying backpressure on the bounded open
    /// queue and failing with [`Error::Limit`] when the configured stream count
    /// is reached.
    pub async fn open_stream(&self) -> Result<MuxStream> {
        if let MuxHealth::Closed(reason) = self.inner.health() {
            return Err(Error::Transport(format!("mux session closed: {reason}")));
        }
        let (tx, rx) = oneshot::channel();
        let send = async {
            self.inner
                .open_tx
                .send(tx)
                .await
                .map_err(|_| Error::Transport("mux session closed".into()))?;
            rx.await.map_err(|_| Error::Transport("mux session closed".into()))?
        };
        tokio::time::timeout(self.inner.open_timeout, send)
            .await
            .map_err(|_| Error::Timeout("mux open stream"))?
    }

    /// Accepts the next inbound stream. Streams beyond `accept_backlog` are
    /// reset and counted as rejected.
    pub async fn accept(&self) -> Result<MuxStream> {
        if let MuxHealth::Closed(reason) = self.inner.health() {
            return Err(Error::Transport(format!("mux session closed: {reason}")));
        }
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| Error::Transport("mux session closed".into()))
    }

    /// Current connection health (healthy or closed with a reason).
    pub fn health(&self) -> MuxHealth {
        self.inner.health()
    }

    pub fn is_healthy(&self) -> bool {
        self.inner.health().is_healthy()
    }

    pub fn stats(&self) -> MuxStats {
        self.inner.stats.snapshot()
    }

    /// Closes the session and all streams with a bounded, graceful reset.
    pub fn close(&self) {
        self.inner.mark_closed("closed".into());
        self.inner.cancel.cancel();
    }
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.inner.cancel.cancel();
    }
}

enum DriverExit {
    Reason(String),
}

fn map_open_error(error: &ConnectionError) -> Error {
    match error {
        ConnectionError::TooManyStreams => Error::Limit("mux streams"),
        ConnectionError::Closed => Error::Transport("mux session closed".into()),
        ConnectionError::Io(e) => Error::Io(io::Error::new(e.kind(), format!("mux i/o: {e}"))),
        other => Error::Transport(format!("mux open stream: {other}")),
    }
}

fn open_error_is_fatal(error: &ConnectionError) -> bool {
    !matches!(error, ConnectionError::TooManyStreams)
}

#[allow(clippy::too_many_arguments)]
fn poll_driver<T>(
    cx: &mut Context<'_>,
    conn: &mut yamux::Connection<ActivityIo<T>>,
    open_rx: &mut mpsc::Receiver<OpenRequest>,
    pending_open: &mut Option<OpenRequest>,
    accept_tx: &mut mpsc::Sender<MuxStream>,
    ticker: &mut tokio::time::Interval,
    clock: &Arc<ActivityClock>,
    stats: &Arc<Stats>,
    config: &MuxConfig,
) -> Poll<DriverExit>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    while ticker.poll_tick(cx).is_ready() {
        let idle = clock.idle();
        if idle > config.health_timeout {
            return Poll::Ready(DriverExit::Reason(format!(
                "mux health timeout after {} ms without progress",
                idle.as_millis()
            )));
        }
    }

    loop {
        let mut progress = false;

        if let Some(reply) = pending_open.take() {
            if stats.active.load(Relaxed) >= config.max_streams as u64 {
                let _ = reply.send(Err(Error::Limit("mux streams")));
                progress = true;
            } else {
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        stats.opened.fetch_add(1, Relaxed);
                        let mux = MuxStream::new(stream, stats.clone());
                        let _ = reply.send(Ok(mux));
                        progress = true;
                    }
                    Poll::Ready(Err(e)) => {
                        let fatal = open_error_is_fatal(&e);
                        let err = map_open_error(&e);
                        let _ = reply.send(Err(err));
                        if fatal {
                            return Poll::Ready(DriverExit::Reason(format!("mux connection error: {e}")));
                        }
                        progress = true;
                    }
                    Poll::Pending => {
                        *pending_open = Some(reply);
                    }
                }
            }
        } else {
            match Pin::new(&mut *open_rx).poll_recv(cx) {
                Poll::Ready(Some(reply)) => {
                    *pending_open = Some(reply);
                    progress = true;
                }
                Poll::Ready(None) => return Poll::Ready(DriverExit::Reason("closed".into())),
                Poll::Pending => {}
            }
        }

        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(stream))) => {
                if stats.active.load(Relaxed) >= config.max_streams as u64 {
                    stats.rejected.fetch_add(1, Relaxed);
                    drop(stream);
                } else {
                    let mux = MuxStream::new(stream, stats.clone());
                    if accept_tx.try_send(mux).is_err() {
                        stats.rejected.fetch_add(1, Relaxed);
                    } else {
                        stats.accepted.fetch_add(1, Relaxed);
                    }
                }
                progress = true;
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(DriverExit::Reason(format!("mux connection error: {e}")));
            }
            Poll::Ready(None) => {
                return Poll::Ready(DriverExit::Reason("mux connection closed by peer".into()));
            }
            Poll::Pending => {}
        }

        if !progress {
            return Poll::Pending;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_driver<T>(
    mut conn: yamux::Connection<ActivityIo<T>>,
    mut open_rx: mpsc::Receiver<OpenRequest>,
    mut accept_tx: mpsc::Sender<MuxStream>,
    clock: Arc<ActivityClock>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
    close_reason: Arc<StdMutex<Option<String>>>,
    stats: Arc<Stats>,
    config: MuxConfig,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + config.health_interval,
        config.health_interval,
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending_open: Option<OpenRequest> = None;

    let exit = {
        let driver = poll_fn(|cx| {
            poll_driver(
                cx,
                &mut conn,
                &mut open_rx,
                &mut pending_open,
                &mut accept_tx,
                &mut ticker,
                &clock,
                &stats,
                &config,
            )
        });
        tokio::pin!(driver);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => DriverExit::Reason("closed".into()),
            exit = &mut driver => exit,
        }
    };

    // Drop the Yamux connection explicitly so streams observe the reset before
    // the session reports itself closed.
    drop(conn);
    drop(pending_open);
    let DriverExit::Reason(reason) = exit;
    let mut reason = Some(reason);
    if !closed.swap(true, AcqRel) {
        *close_reason.lock().unwrap_or_else(|e| e.into_inner()) = reason.take();
    }
    cancel.cancel();
}
