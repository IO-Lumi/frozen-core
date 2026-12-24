//! TUN inbound: turns raw IP packets into TCP streams and UDP datagrams and
//! forwards them through [`Engine::dial`] and [`Engine::udp`].
//!
//! Packet parsing and TCP termination are provided by `netstack-smoltcp`
//! (backed by `smoltcp`); the OS device is created with the `tun` crate.
//! Creating a real device needs `/dev/net/tun` and normally `CAP_NET_ADMIN`
//! (root) on Linux. For tests and embedders,
//! [`InboundManager::start_tun_with_io`](crate::inbound::InboundManager::start_tun_with_io)
//! accepts any packet-oriented `AsyncRead + AsyncWrite` implementation.
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::smoltcp::wire::{
    IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket,
};
use netstack_smoltcp::StackBuilder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::address::{Destination, Host};
use crate::connection::Traffic;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::udp::Datagram;

const DEFAULT_MTU: u16 = 1500;
const MIN_MTU: u16 = 1280;
const MIN_STREAM_BUFFER: u32 = 4 * 1024;
const MAX_STREAM_BUFFER: u32 = 1024 * 1024;
const MAX_FLOWS_LIMIT: usize = 65_536;
const MAX_QUEUE_LIMIT: usize = 65_536;

/// Configuration for a TUN inbound.
///
/// `address`, `netmask` and `destination` are optional OS interface settings.
/// If omitted, the interface is created without changing those settings; the
/// caller (or the OS) can configure addressing separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// Interface name. `None` lets the OS pick one.
    pub name: Option<String>,
    /// IPv4/IPv6 address assigned to the interface.
    pub address: Option<IpAddr>,
    /// Netmask assigned to the interface.
    pub netmask: Option<IpAddr>,
    /// Point-to-point destination address of the interface.
    pub destination: Option<IpAddr>,
    /// Interface MTU. Valid range: `1280..=65535`.
    pub mtu: u16,
    /// Bring the interface up after configuring it.
    pub up: bool,
    /// Accept and relay TCP flows.
    pub tcp: bool,
    /// Accept and relay UDP datagrams.
    pub udp: bool,
    /// Maximum concurrently tracked TCP and UDP flows for this TUN inbound.
    pub max_flows: usize,
    /// Bounded queue of UDP replies waiting to be written back to the TUN.
    pub udp_replies: usize,
    /// Per-direction netstack TCP buffer size. Note that netstack-smoltcp
    /// allocates roughly four buffers of this size per TCP flow. Valid range:
    /// `4 KiB..=1 MiB`.
    pub stream_buffer: u32,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            address: None,
            netmask: None,
            destination: None,
            mtu: DEFAULT_MTU,
            up: true,
            tcp: true,
            udp: true,
            max_flows: 512,
            udp_replies: 256,
            stream_buffer: 32 * 1024,
        }
    }
}

impl TunConfig {
    pub fn validate(&self) -> Result<()> {
        if !(MIN_MTU..=u16::MAX).contains(&self.mtu) {
            return Err(Error::InvalidConfig(format!(
                "TUN MTU must be in {MIN_MTU}..={}",
                u16::MAX
            )));
        }
        if let Some(name) = &self.name {
            if name.is_empty() || name.len() >= 16 || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return Err(Error::InvalidConfig("invalid TUN interface name".into()));
            }
        }
        if let Some(address) = self.address {
            if address.is_unspecified() || address.is_multicast() {
                return Err(Error::InvalidConfig("invalid TUN address".into()));
            }
            if let Some(netmask) = self.netmask {
                if !same_family(address, netmask) || !valid_netmask(netmask) {
                    return Err(Error::InvalidConfig("TUN netmask does not match address".into()));
                }
            }
            if let Some(destination) = self.destination {
                if !same_family(address, destination)
                    || destination.is_unspecified()
                    || destination.is_multicast()
                {
                    return Err(Error::InvalidConfig(
                        "TUN destination does not match address".into(),
                    ));
                }
            }
        } else if self.netmask.is_some() || self.destination.is_some() {
            return Err(Error::InvalidConfig(
                "TUN netmask/destination requires an address".into(),
            ));
        }
        if !self.tcp && !self.udp {
            return Err(Error::InvalidConfig(
                "TUN must enable TCP or UDP (or both)".into(),
            ));
        }
        if self.max_flows == 0 || self.max_flows > MAX_FLOWS_LIMIT {
            return Err(Error::InvalidConfig(format!(
                "TUN max_flows must be in 1..={MAX_FLOWS_LIMIT}"
            )));
        }
        if self.udp_replies == 0 || self.udp_replies > MAX_QUEUE_LIMIT {
            return Err(Error::InvalidConfig(format!(
                "TUN udp_replies must be in 1..={MAX_QUEUE_LIMIT}"
            )));
        }
        if !(MIN_STREAM_BUFFER..=MAX_STREAM_BUFFER).contains(&self.stream_buffer) {
            return Err(Error::InvalidConfig(format!(
                "TUN stream_buffer must be in {MIN_STREAM_BUFFER}..={MAX_STREAM_BUFFER}"
            )));
        }
        Ok(())
    }

    /// Address reported in [`InboundInfo`](crate::inbound::InboundInfo) lists.
    pub fn listen_addr(&self) -> SocketAddr {
        SocketAddr::new(
            self.address.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            0,
        )
    }
}

fn same_family(a: IpAddr, b: IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

fn valid_netmask(mask: IpAddr) -> bool {
    match mask {
        IpAddr::V4(mask) => {
            let bits = u32::from(mask);
            let ones = bits.leading_ones();
            bits.checked_shl(ones).unwrap_or(0) == 0
        }
        IpAddr::V6(mask) => {
            let bits = u128::from(mask);
            let ones = bits.leading_ones();
            bits.checked_shl(ones).unwrap_or(0) == 0
        }
    }
}

/// Structurally validates one raw IP packet before it is handed to the
/// netstack. `netstack-smoltcp` treats a malformed UDP segment as end-of-stream,
/// so rejecting bad TCP/UDP headers here keeps junk traffic from tearing down
/// unrelated flows.
fn validate_packet(bytes: &[u8]) -> std::result::Result<(), &'static str> {
    if bytes.is_empty() {
        return Err("empty packet");
    }
    let version = IpVersion::of_packet(bytes).map_err(|_| "invalid IP version")?;
    match version {
        IpVersion::Ipv4 => {
            let packet = Ipv4Packet::new_checked(bytes).map_err(|_| "invalid IPv4 packet")?;
            if packet.more_frags() || packet.frag_offset() != 0 {
                return Err("fragmented IPv4 packet");
            }
            let payload = packet.payload();
            match packet.next_header() {
                IpProtocol::Tcp => {
                    TcpPacket::new_checked(payload).map_err(|_| "invalid TCP segment")?;
                }
                IpProtocol::Udp => {
                    UdpPacket::new_checked(payload).map_err(|_| "invalid UDP datagram")?;
                }
                _ => {}
            }
        }
        IpVersion::Ipv6 => {
            let packet = Ipv6Packet::new_checked(bytes).map_err(|_| "invalid IPv6 packet")?;
            let payload = packet.payload();
            match packet.next_header() {
                IpProtocol::Tcp => {
                    TcpPacket::new_checked(payload).map_err(|_| "invalid TCP segment")?;
                }
                IpProtocol::Udp => {
                    UdpPacket::new_checked(payload).map_err(|_| "invalid UDP datagram")?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// TUN inbound configuration and device factory.
pub struct TunInbound {
    config: TunConfig,
}

impl std::fmt::Debug for TunInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunInbound")
            .field("config", &self.config)
            .finish()
    }
}

pub(crate) struct TunBridge {
    pub(crate) stop: CancellationToken,
    pub(crate) tasks: TaskTracker,
}

struct UdpReply {
    data: Vec<u8>,
    from: SocketAddr,
    to: SocketAddr,
    traffic: Arc<Traffic>,
}

impl TunInbound {
    /// Validates the configuration and creates the handler.
    pub fn new(config: TunConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    pub fn protocol(&self) -> &'static str {
        "tun"
    }

    /// Opens the real OS TUN interface described by this configuration.
    /// Requires the privileges of the OS TUN driver (`/dev/net/tun` and
    /// typically root/`CAP_NET_ADMIN` on Linux).
    pub fn open_device(&self) -> Result<tun::AsyncDevice> {
        self.config.validate()?;
        let mut device = tun::Configuration::default();
        device.layer(tun::Layer::L3);
        if let Some(name) = &self.config.name {
            device.tun_name(name);
        }
        if let Some(address) = self.config.address {
            device.address(address);
        }
        if let Some(netmask) = self.config.netmask {
            device.netmask(netmask);
        }
        if let Some(destination) = self.config.destination {
            device.destination(destination);
        }
        device.mtu(self.config.mtu);
        if self.config.up {
            device.up();
        } else {
            device.down();
        }
        tun::create_as_async(&device).map_err(|e| Error::Io(std::io::Error::from(e)))
    }

    pub(crate) fn start_bridge<I>(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        io: I,
    ) -> Result<TunBridge>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cfg = self.config.clone();
        cfg.validate()?;

        let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
            .enable_tcp(cfg.tcp)
            .enable_udp(cfg.udp)
            .mtu(cfg.mtu as usize)
            .tcp_recv_buffer_size(cfg.stream_buffer)
            .tcp_send_buffer_size(cfg.stream_buffer)
            .build()
            .map_err(Error::Io)?;

        if cfg.tcp && tcp_listener.is_none() {
            return Err(Error::InvalidConfig("netstack did not create a TCP listener".into()));
        }
        if cfg.udp && udp_socket.is_none() {
            return Err(Error::InvalidConfig("netstack did not create a UDP socket".into()));
        }

        // A child of the engine shutdown token so forced engine shutdown also
        // tears down TUN-owned flows.
        let cancel = engine.connections.shutdown_token();
        let tasks = TaskTracker::new();
        let flows = Arc::new(Semaphore::new(cfg.max_flows));
        let (mut tun_reader, mut tun_writer) = tokio::io::split(io);
        let (mut stack_sink, mut stack_stream) = stack.split();

        if let Some(runner) = runner {
            let cancel = cancel.clone();
            tasks.spawn(async move {
                tokio::select! {
                    result = runner => {
                        if let Err(e) = result {
                            tracing::debug!(error = %e, "TUN netstack runner stopped");
                        }
                    }
                    _ = cancel.cancelled() => {}
                }
                cancel.cancel();
            });
        }

        // TUN -> netstack. One read yields one IP packet.
        {
            let cancel = cancel.clone();
            let mtu = cfg.mtu as usize;
            tasks.spawn(async move {
                let mut buf = vec![0u8; mtu + 4];
                loop {
                    let n = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tun_reader.read(&mut buf) => match r {
                            Ok(n) => n,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => {
                                tracing::debug!(error = %e, "TUN read failed");
                                break;
                            }
                        },
                    };
                    if n == 0 {
                        break;
                    }
                    if let Err(reason) = validate_packet(&buf[..n]) {
                        tracing::debug!(reason, len = n, "malformed TUN packet dropped");
                        continue;
                    }
                    let packet = buf[..n].to_vec();
                    let result = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = stack_sink.send(packet) => r,
                    };
                    match result {
                        Ok(()) => {}
                        // Malformed or unsupported packet: drop it and keep the
                        // interface and other flows alive.
                        Err(e) if e.kind() == ErrorKind::InvalidInput => {
                            tracing::debug!(error = %e, "TUN packet rejected");
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "TUN netstack input stopped");
                            break;
                        }
                    }
                }
                cancel.cancel();
            });
        }

        // netstack -> TUN. One write emits one IP packet.
        {
            let cancel = cancel.clone();
            tasks.spawn(async move {
                loop {
                    let item = tokio::select! {
                        _ = cancel.cancelled() => break,
                        item = stack_stream.next() => item,
                    };
                    let Some(item) = item else { break };
                    let packet = match item {
                        Ok(packet) => packet,
                        Err(e) => {
                            tracing::debug!(error = %e, "TUN netstack output error");
                            continue;
                        }
                    };
                    let written = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tun_writer.write(&packet) => r,
                    };
                    match written {
                        Ok(n) if n == packet.len() => {}
                        Ok(n) => {
                            tracing::debug!(written = n, expected = packet.len(), "short TUN write");
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => {
                            tracing::debug!(error = %e, "TUN write failed");
                            break;
                        }
                    }
                }
                cancel.cancel();
            });
        }

        if let Some(mut listener) = tcp_listener {
            let cancel = cancel.clone();
            let engine = engine.clone();
            let tag = tag.clone();
            let flows = flows.clone();
            tasks.spawn(async move {
                loop {
                    let next = tokio::select! {
                        _ = cancel.cancelled() => break,
                        item = listener.next() => item,
                    };
                    let Some((stream, local, remote)) = next else { break };
                    let Ok(permit) = flows.clone().try_acquire_owned() else {
                        tracing::debug!(%local, %remote, "TUN flow limit reached");
                        drop(stream);
                        continue;
                    };
                    let guard = match engine.connections.register_child(tag.clone(), local, &cancel) {
                        Ok(guard) => guard,
                        Err(e) => {
                            tracing::debug!(error = %e, "TUN connection rejected");
                            drop(stream);
                            drop(permit);
                            continue;
                        }
                    };
                    let destination = Destination::from(remote);
                    guard.set_route(Network::Tcp, Some(destination.clone()), None);
                    let task_engine = engine.clone();
                    let task_tag = tag.clone();
                    engine.connections.tasks.spawn(async move {
                        let _permit = permit;
                        let result = async {
                            let request = RouteRequest {
                                inbound_tag: &task_tag,
                                source: local,
                                destination: &destination,
                                network: Network::Tcp,
                                user: None,
                            };
                            let (outbound, remote_stream) = task_engine.dial(request).await?;
                            guard.set_route(Network::Tcp, Some(destination), Some(outbound));
                            tcp::relay(
                                stream,
                                remote_stream,
                                &task_engine.buffers,
                                &guard.traffic,
                                task_engine.config.relay,
                                &guard.cancel,
                            )
                            .await
                        }
                        .await;
                        if let Err(e) = result {
                            tracing::debug!(%local, %remote, error = %e, "TUN TCP flow ended");
                        }
                    });
                }
                cancel.cancel();
            });
        }

        if let Some(udp_socket) = udp_socket {
            let (mut udp_reader, mut udp_writer) = udp_socket.split();
            let (replies_tx, mut replies_rx) = mpsc::channel::<UdpReply>(cfg.udp_replies);

            // Single writer for netstack UDP replies.
            {
                let cancel = cancel.clone();
                tasks.spawn(async move {
                    loop {
                        let reply = tokio::select! {
                            _ = cancel.cancelled() => break,
                            item = replies_rx.recv() => item,
                        };
                        let Some(reply) = reply else { break };
                        let len = reply.data.len();
                        let message = (reply.data, reply.from, reply.to);
                        let sent = tokio::select! {
                            _ = cancel.cancelled() => break,
                            r = udp_writer.send(message) => r,
                        };
                        if let Err(e) = sent {
                            tracing::debug!(error = %e, "TUN UDP reply failed");
                            break;
                        }
                        reply.traffic.downloaded.fetch_add(len as u64, Relaxed);
                    }
                    cancel.cancel();
                });
            }

            // netstack UDP datagrams -> routed UDP sessions.
            {
                let cancel = cancel.clone();
                let engine = engine.clone();
                let tag = tag.clone();
                let flows = flows.clone();
                tasks.spawn(async move {
                    let sessions: Mutex<HashMap<(SocketAddr, Arc<str>), mpsc::Sender<Datagram>>> =
                        Mutex::new(HashMap::new());
                    loop {
                        let next = tokio::select! {
                            _ = cancel.cancelled() => break,
                            item = udp_reader.next() => item,
                        };
                        let Some((data, local, remote)) = next else { break };
                        let destination = Destination::from(remote);
                        let outbound = engine.router.route(&RouteRequest {
                            inbound_tag: &tag,
                            source: local,
                            destination: &destination,
                            network: Network::Udp,
                            user: None,
                        });
                        let key = (local, outbound.clone());
                        let existing = {
                            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                            map.retain(|_, tx| !tx.is_closed());
                            map.get(&key).cloned()
                        };
                        let sender = if let Some(tx) = existing {
                            tx
                        } else {
                            let Ok(permit) = flows.clone().try_acquire_owned() else {
                                tracing::debug!(%local, %remote, "TUN UDP flow limit reached");
                                engine.udp.count_drop();
                                continue;
                            };
                            let entry = match engine.outbounds.get(&outbound) {
                                Ok(entry) => entry,
                                Err(e) => {
                                    tracing::debug!(error = %e, "TUN UDP outbound unavailable");
                                    engine.udp.count_drop();
                                    continue;
                                }
                            };
                            let guard = match engine.connections.register_child(
                                tag.clone(),
                                local,
                                &cancel,
                            ) {
                                Ok(guard) => guard,
                                Err(e) => {
                                    tracing::debug!(error = %e, "TUN UDP connection rejected");
                                    engine.udp.count_drop();
                                    continue;
                                }
                            };
                            guard.set_route(
                                Network::Udp,
                                Some(destination.clone()),
                                Some(outbound.clone()),
                            );
                            let (reply_tx, mut reply_rx) =
                                mpsc::channel::<Datagram>(engine.udp.queue());
                            let session_tx = match engine.udp.open(
                                entry,
                                reply_tx,
                                guard.traffic.clone(),
                                guard.cancel.clone(),
                                &engine.connections.tasks,
                            ) {
                                Ok(tx) => tx,
                                Err(e) => {
                                    tracing::debug!(error = %e, "TUN UDP session rejected");
                                    engine.udp.count_drop();
                                    continue;
                                }
                            };
                            let reply_queue = replies_tx.clone();
                            let task_engine = engine.clone();
                            let task_cancel = guard.cancel.clone();
                            let traffic = guard.traffic.clone();
                            engine.connections.tasks.spawn(async move {
                                let _guard = guard;
                                let _permit = permit;
                                loop {
                                    let reply = tokio::select! {
                                        _ = task_cancel.cancelled() => break,
                                        item = reply_rx.recv() => item,
                                    };
                                    let Some(reply) = reply else { break };
                                    let Some(peer) = destination_socket(&reply.peer) else {
                                        task_engine.udp.count_drop();
                                        continue;
                                    };
                                    if peer.is_ipv4() != local.is_ipv4() {
                                        task_engine.udp.count_drop();
                                        continue;
                                    }
                                    let message = UdpReply {
                                        data: reply.data,
                                        from: peer,
                                        to: local,
                                        traffic: traffic.clone(),
                                    };
                                    if reply_queue.try_send(message).is_err() {
                                        task_engine.udp.count_drop();
                                    }
                                }
                            });
                            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                            map.retain(|_, tx| !tx.is_closed());
                            map.insert(key, session_tx.clone());
                            session_tx
                        };
                        if sender
                            .try_send(Datagram { peer: destination, data })
                            .is_err()
                        {
                            engine.udp.count_drop();
                        }
                    }
                    cancel.cancel();
                });
            }
        }

        tasks.close();
        Ok(TunBridge { stop: cancel, tasks })
    }
}

fn destination_socket(destination: &Destination) -> Option<SocketAddr> {
    match destination.host {
        Host::Ip(ip) => Some(SocketAddr::new(ip, destination.port)),
        Host::Domain(_) => None,
    }
}
