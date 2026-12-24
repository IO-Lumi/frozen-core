//! Local control surface for a running engine.
//!
//! FROZ and future frozen-core API layers use this Unix-domain socket to read
//! snapshots and perform bounded runtime actions without sharing memory with
//! the engine process. The protocol is newline-delimited JSON with strict
//! message size limits. Socket files are created with owner-only permissions.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::engine::Engine;
use crate::outbound::Health;
use crate::router::{Network, StaticRouter};
use crate::error::{Error, Result};

const MAX_REQUEST_LINE: usize = 32 * 1024;
const MAX_RESPONSE_LINE: usize = 4 * 1024 * 1024;
const MAX_CONTROL_CLIENTS: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const LONG_REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How the VPN ingress is exposed to local applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnMode {
    /// Native local mixed SOCKS5/HTTP proxy (Xray-compatible client endpoint).
    #[default]
    Xray,
    /// System-wide TUN inbound.
    Tun,
}

impl VpnMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Xray => "Xray",
            Self::Tun => "TUN",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            Self::Xray => Self::Tun,
            Self::Tun => Self::Xray,
        }
    }
}

/// VPN state exposed to FROZ alongside the engine snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnSnapshot {
    pub config_path: Option<String>,
    pub mode: VpnMode,
    pub active_profile: Option<String>,
    pub profiles: Vec<ProfileSnapshot>,
    pub subscriptions: Vec<SubscriptionSnapshot>,
}

impl Default for VpnSnapshot {
    fn default() -> Self {
        Self {
            config_path: None,
            mode: VpnMode::Xray,
            active_profile: None,
            profiles: Vec::new(),
            subscriptions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSnapshot {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Loading,
    Ready,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionSnapshot {
    pub id: String,
    pub name: String,
    /// Scheme and host only; tokens in the path/query are never exposed.
    pub display_url: String,
    pub status: SubscriptionStatus,
    pub profile_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Serializable engine state consumed by FROZ and API integrations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub version: String,
    pub pid: u32,
    pub active_outbound: String,
    pub inbounds: Vec<InboundSnapshot>,
    pub outbounds: Vec<OutboundSnapshot>,
    pub connections: ConnectionsSnapshot,
    #[serde(default)]
    pub vpn: VpnSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboundSnapshot {
    pub id: u64,
    pub tag: String,
    pub protocol: String,
    pub listen: String,
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboundSnapshot {
    pub tag: String,
    pub protocol: String,
    pub attempts: u64,
    pub failures: u64,
    pub health: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionsSnapshot {
    pub active: usize,
    pub limit: usize,
    pub accepted: u64,
    pub rejected: u64,
    pub uploaded: u64,
    pub downloaded: u64,
    pub list: Vec<ConnectionSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub id: u64,
    pub inbound_tag: String,
    pub source: String,
    pub network: Option<String>,
    pub destination: Option<String>,
    pub outbound_tag: Option<String>,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Snapshot,
    SetOutbound { tag: String },
    CloseConnection { id: u64 },
    ActivateProfile { id: String },
    CloseVpn,
    SetMode { mode: VpnMode },
    AddSubscription { url: String },
    AddProfile { link: String },
    RefreshSubscriptions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<ControlSnapshot>,
}

impl ControlResponse {
    pub fn ok(snapshot: ControlSnapshot) -> Self {
        Self { ok: true, error: None, snapshot: Some(snapshot) }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, error: Some(message.into()), snapshot: None }
    }
}

fn health_name(health: Health) -> &'static str {
    match health {
        Health::Unknown => "unknown",
        Health::Healthy => "healthy",
        Health::Failing => "failing",
    }
}

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Tcp => "tcp",
        Network::Udp => "udp",
    }
}

/// Builds a point-in-time snapshot from public engine state.
pub fn snapshot(engine: &Engine, active_outbound: &str) -> ControlSnapshot {
    snapshot_with_vpn(engine, active_outbound, VpnSnapshot::default())
}

/// Builds a point-in-time snapshot with application-specific VPN state.
pub fn snapshot_with_vpn(
    engine: &Engine,
    active_outbound: &str,
    vpn: VpnSnapshot,
) -> ControlSnapshot {
    let mut inbounds: Vec<_> = engine
        .inbounds
        .list()
        .into_iter()
        .map(|i| InboundSnapshot {
            id: i.id,
            tag: i.tag.to_string(),
            protocol: i.protocol.to_string(),
            listen: i.listen.to_string(),
            udp: i.udp,
        })
        .collect();
    inbounds.sort_by_key(|i| i.id);

    let outbounds = engine
        .outbounds
        .list()
        .into_iter()
        .map(|(tag, protocol, stats)| OutboundSnapshot {
            tag,
            protocol: protocol.to_string(),
            attempts: stats.attempts,
            failures: stats.failures,
            health: health_name(stats.health).to_string(),
        })
        .collect();

    let mut list: Vec<_> = engine
        .connections
        .list()
        .into_iter()
        .map(|c| ConnectionSnapshot {
            id: c.id,
            inbound_tag: c.inbound_tag.to_string(),
            source: c.source.to_string(),
            network: c.network.map(|n| network_name(n).to_string()),
            destination: c.destination.map(|d| d.to_string()),
            outbound_tag: c.outbound_tag.map(|t| t.to_string()),
            uploaded: c.uploaded,
            downloaded: c.downloaded,
        })
        .collect();
    list.sort_by_key(|c| c.id);

    let totals = engine.connections.totals();
    ControlSnapshot {
        version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        active_outbound: active_outbound.to_string(),
        inbounds,
        outbounds,
        connections: ConnectionsSnapshot {
            active: totals.active,
            limit: engine.config.max_connections,
            accepted: totals.accepted,
            rejected: totals.rejected,
            uploaded: totals.uploaded,
            downloaded: totals.downloaded,
            list,
        },
        vpn,
    }
}

/// Request handler used by [`ControlServer`].
///
/// The default [`EngineControl`] supports engine-only operations. The daemon
/// installs a handler that additionally manages configuration, subscriptions,
/// VPN profiles and ingress modes.
#[async_trait]
pub trait ControlHandler: Send + Sync {
    async fn handle(
        &self,
        request: ControlRequest,
        engine: &Arc<Engine>,
        router: &Arc<StaticRouter>,
    ) -> ControlResponse;
}

/// Engine-only control handler used when no VPN manager is installed.
#[derive(Debug, Default)]
pub struct EngineControl;

#[async_trait]
impl ControlHandler for EngineControl {
    async fn handle(
        &self,
        request: ControlRequest,
        engine: &Arc<Engine>,
        router: &Arc<StaticRouter>,
    ) -> ControlResponse {
        handle_engine_request(request, engine, router)
    }
}

/// Handles the engine operations shared by the default and daemon handlers.
pub fn handle_engine_request(
    request: ControlRequest,
    engine: &Engine,
    router: &StaticRouter,
) -> ControlResponse {
    match request {
        ControlRequest::Snapshot => {
            ControlResponse::ok(snapshot(engine, &router.current()))
        }
        ControlRequest::SetOutbound { tag } => {
            if tag.is_empty() || tag.len() > 256 {
                return ControlResponse::err("invalid outbound tag");
            }
            if engine.outbounds.get(&tag).is_err() {
                return ControlResponse::err(format!("unknown outbound: {tag}"));
            }
            router.select(&tag);
            ControlResponse::ok(snapshot(engine, &router.current()))
        }
        ControlRequest::CloseConnection { id } => {
            if engine.connections.close(id) {
                ControlResponse::ok(snapshot(engine, &router.current()))
            } else {
                ControlResponse::err("connection not found")
            }
        }
        _ => ControlResponse::err("request is not supported by this engine"),
    }
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let (consumed, complete, eof) = {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                if out.is_empty() {
                    return Ok(None);
                }
                return Err(Error::Protocol("unterminated control message"));
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    if out.len() + pos > max {
                        return Err(Error::Protocol("control message too large"));
                    }
                    out.extend_from_slice(&buf[..pos]);
                    (pos + 1, true, false)
                }
                None => {
                    if out.len() + buf.len() > max {
                        return Err(Error::Protocol("control message too large"));
                    }
                    out.extend_from_slice(buf);
                    (buf.len(), false, false)
                }
            }
        };
        reader.consume(consumed);
        if complete {
            return Ok(Some(out));
        }
        if eof {
            return Ok(None);
        }
    }
}

async fn write_response(stream: &mut UnixStream, response: &ControlResponse) -> Result<()> {
    let mut line = serde_json::to_vec(response).map_err(|_| Error::Protocol("cannot encode control response"))?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_client(
    stream: UnixStream,
    engine: Arc<Engine>,
    router: Arc<StaticRouter>,
    backend: Arc<dyn ControlHandler>,
    stop: CancellationToken,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let line = tokio::select! {
            _ = stop.cancelled() => break,
            result = tokio::time::timeout(
                SOCKET_READ_TIMEOUT,
                read_line_limited(&mut reader, MAX_REQUEST_LINE),
            ) => match result {
                Ok(Ok(Some(line))) => line,
                Ok(Ok(None)) | Err(_) => break,
                Ok(Err(_)) => {
                    let response = ControlResponse::err("invalid control message");
                    let _ = write_response(reader.get_mut(), &response).await;
                    break;
                }
            }
        };
        let response = match serde_json::from_slice::<ControlRequest>(&line) {
            Ok(request) => backend.handle(request, &engine, &router).await,
            Err(_) => ControlResponse::err("invalid control request"),
        };
        if write_response(reader.get_mut(), &response).await.is_err() {
            break;
        }
    }
}

/// Runs the local control socket for `engine` until it is shut down or dropped.
pub struct ControlServer {
    path: PathBuf,
    stop: CancellationToken,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    tasks: TaskTracker,
}

impl ControlServer {
    pub async fn bind(
        engine: Arc<Engine>,
        router: Arc<StaticRouter>,
        path: impl Into<PathBuf>,
    ) -> Result<Self> {
        Self::bind_with(engine, router, Arc::new(EngineControl), path).await
    }

    pub async fn bind_with(
        engine: Arc<Engine>,
        router: Arc<StaticRouter>,
        backend: Arc<dyn ControlHandler>,
        path: impl Into<PathBuf>,
    ) -> Result<Self> {
        let path = path.into();
        prepare_socket_path(&path).await?;
        let listener = UnixListener::bind(&path)?;
        if let Err(error) = restrict_socket_permissions(&path) {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }

        let stop = CancellationToken::new();
        let tasks = TaskTracker::new();
        let tasks_for_accept = tasks.clone();
        let stop_for_accept = stop.clone();
        let path_for_log = path.clone();
        let accept_task = tokio::spawn(async move {
            let limit = Arc::new(Semaphore::new(MAX_CONTROL_CLIENTS));
            loop {
                let accepted = tokio::select! {
                    _ = stop_for_accept.cancelled() => break,
                    result = listener.accept() => result,
                };
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        if stop_for_accept.is_cancelled() {
                            break;
                        }
                        tracing::warn!(%error, path = %path_for_log.display(), "control accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                if stop_for_accept.is_cancelled() {
                    break;
                }
                let engine = engine.clone();
                let router = router.clone();
                let backend = backend.clone();
                let stop = stop_for_accept.clone();
                tasks_for_accept.spawn(async move {
                    let _permit = permit;
                    handle_client(stream, engine, router, backend, stop).await;
                });
            }
        });

        Ok(Self { path, stop, accept_task: Some(accept_task), tasks })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn shutdown(mut self) {
        self.stop.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        self.tasks.close();
        self.tasks.wait().await;
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.cancel();
        if self.accept_task.is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn prepare_socket_path(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
            restrict_directory_permissions(parent)?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return Err(Error::InvalidConfig(format!(
                    "control path exists and is not a socket: {}",
                    path.display()
                )));
            }
            match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
                Ok(Ok(_)) => {
                    return Err(Error::InvalidConfig(format!(
                        "control socket already in use: {}",
                        path.display()
                    )));
                }
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    std::fs::remove_file(path)?;
                }
                Ok(Err(error)) => {
                    return Err(Error::Io(io::Error::new(
                        error.kind(),
                        format!("control socket {} appears to be in use: {error}", path.display()),
                    )));
                }
                Err(_) => {
                    return Err(Error::Timeout("control socket probe"));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn restrict_socket_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn restrict_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Default control socket location for the current user.
pub fn default_control_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("FROZEN_CORE_CONTROL") {
        if !path.is_empty() {
            return Ok(PathBuf::from(path));
        }
    }
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty());
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    default_control_path_in(xdg.as_deref(), home.as_deref())
}

fn default_control_path_in(xdg_runtime: Option<&std::ffi::OsStr>, home: Option<&std::ffi::OsStr>) -> Result<PathBuf> {
    if let Some(dir) = xdg_runtime {
        return Ok(PathBuf::from(dir).join("frozen-core").join("control.sock"));
    }
    if let Some(home) = home {
        return Ok(PathBuf::from(home).join(".cache").join("frozen-core").join("control.sock"));
    }
    Err(Error::InvalidConfig(
        "cannot determine control socket path: set FROZEN_CORE_CONTROL, XDG_RUNTIME_DIR or HOME".into(),
    ))
}

/// Client for the newline-delimited JSON control protocol.
pub struct ControlClient {
    path: PathBuf,
    reader: Option<BufReader<UnixStream>>,
}

impl ControlClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), reader: None }
    }

    pub async fn connect(path: impl Into<PathBuf>) -> Result<Self> {
        let mut client = Self::new(path);
        client.ensure_connected().await?;
        Ok(client)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    async fn ensure_connected(&mut self) -> Result<()> {
        if self.reader.is_some() {
            return Ok(());
        }
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.path))
            .await
            .map_err(|_| Error::Timeout("control connect"))??;
        self.reader = Some(BufReader::new(stream));
        Ok(())
    }

    pub async fn request(&mut self, request: &ControlRequest) -> Result<ControlResponse> {
        self.request_with_timeout(request, REQUEST_TIMEOUT).await
    }

    async fn request_with_timeout(
        &mut self,
        request: &ControlRequest,
        timeout: Duration,
    ) -> Result<ControlResponse> {
        let result = self.request_once(request, timeout).await;
        if result.is_err() {
            self.reader = None;
        }
        result
    }

    async fn request_once(
        &mut self,
        request: &ControlRequest,
        timeout: Duration,
    ) -> Result<ControlResponse> {
        self.ensure_connected().await?;
        let mut line = serde_json::to_vec(request).map_err(|_| Error::Protocol("cannot encode control request"))?;
        line.push(b'\n');
        let reader = self.reader.as_mut().ok_or(Error::Protocol("control client is disconnected"))?;
        let raw = tokio::time::timeout(timeout, async {
            reader.get_mut().write_all(&line).await?;
            reader.get_mut().flush().await?;
            read_line_limited(reader, MAX_RESPONSE_LINE).await
        })
        .await
        .map_err(|_| Error::Timeout("control request"))??;
        let raw = raw.ok_or(Error::Protocol("control connection closed"))?;
        serde_json::from_slice(&raw).map_err(|_| Error::Protocol("invalid control response"))
    }

    fn response_snapshot(response: ControlResponse) -> Result<ControlSnapshot> {
        if response.ok {
            response.snapshot.ok_or(Error::Protocol("control response is missing a snapshot"))
        } else {
            Err(Error::Control(response.error.unwrap_or_else(|| "request failed".into())))
        }
    }

    async fn operation(&mut self, request: &ControlRequest, timeout: Duration) -> Result<ControlSnapshot> {
        let response = self.request_with_timeout(request, timeout).await?;
        Self::response_snapshot(response)
    }

    pub async fn snapshot(&mut self) -> Result<ControlSnapshot> {
        let response = self.request(&ControlRequest::Snapshot).await?;
        Self::response_snapshot(response)
    }

    pub async fn set_outbound(&mut self, tag: &str) -> Result<ControlSnapshot> {
        let response = self.request(&ControlRequest::SetOutbound { tag: tag.to_owned() }).await?;
        Self::response_snapshot(response)
    }

    pub async fn close_connection(&mut self, id: u64) -> Result<ControlSnapshot> {
        let response = self.request(&ControlRequest::CloseConnection { id }).await?;
        Self::response_snapshot(response)
    }

    pub async fn activate_profile(&mut self, id: &str) -> Result<ControlSnapshot> {
        self.operation(
            &ControlRequest::ActivateProfile { id: id.to_owned() },
            OPERATION_TIMEOUT,
        )
        .await
    }

    pub async fn close_vpn(&mut self) -> Result<ControlSnapshot> {
        self.operation(&ControlRequest::CloseVpn, OPERATION_TIMEOUT).await
    }

    pub async fn set_mode(&mut self, mode: VpnMode) -> Result<ControlSnapshot> {
        self.operation(&ControlRequest::SetMode { mode }, OPERATION_TIMEOUT).await
    }

    pub async fn add_subscription(&mut self, url: &str) -> Result<ControlSnapshot> {
        self.operation(
            &ControlRequest::AddSubscription { url: url.to_owned() },
            LONG_REQUEST_TIMEOUT,
        )
        .await
    }

    pub async fn add_profile(&mut self, link: &str) -> Result<ControlSnapshot> {
        self.operation(
            &ControlRequest::AddProfile { link: link.to_owned() },
            OPERATION_TIMEOUT,
        )
        .await
    }

    pub async fn refresh_subscriptions(&mut self) -> Result<ControlSnapshot> {
        let response = self
            .request_with_timeout(&ControlRequest::RefreshSubscriptions, LONG_REQUEST_TIMEOUT)
            .await?;
        Self::response_snapshot(response)
    }

    pub fn disconnect(&mut self) {
        self.reader = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_path_prefers_runtime_directory() {
        let path = default_control_path_in(Some(std::ffi::OsStr::new("/run/user/7")), Some(std::ffi::OsStr::new("/home/u"))).unwrap();
        assert_eq!(path, PathBuf::from("/run/user/7/frozen-core/control.sock"));
    }

    #[test]
    fn default_path_falls_back_to_cache() {
        let path = default_control_path_in(None, Some(std::ffi::OsStr::new("/home/u"))).unwrap();
        assert_eq!(path, PathBuf::from("/home/u/.cache/frozen-core/control.sock"));
    }

    #[test]
    fn default_path_requires_some_location() {
        assert!(default_control_path_in(None, None).is_err());
    }

    #[test]
    fn vpn_mode_serializes_lowercase_and_toggles() {
        assert_eq!(serde_json::to_string(&VpnMode::Tun).unwrap(), "\"tun\"");
        assert_eq!(serde_json::to_string(&VpnMode::Xray).unwrap(), "\"xray\"");
        assert_eq!(VpnMode::default(), VpnMode::Xray);
        assert_eq!(VpnMode::Xray.toggled(), VpnMode::Tun);
        assert_eq!(VpnMode::Tun.toggled(), VpnMode::Xray);
    }
}
