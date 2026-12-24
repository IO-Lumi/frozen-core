use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use frozen_proxy::outbound::{Block, Direct, SystemResolver};
use frozen_proxy::router::{Network, RouteRequest, Router};
use frozen_proxy::tun::{TunConfig, TunInbound};
use frozen_proxy::udp::UdpConfig;
use frozen_proxy::{Destination, Engine, EngineConfig, Error, Host};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::time::{sleep, timeout, timeout_at, Instant};

// ---------------------------------------------------------------------------
// Packet-framed in-memory TUN I/O. Each read/write is exactly one IP packet.
// ---------------------------------------------------------------------------

struct PacketIo {
    incoming: UnboundedReceiver<Vec<u8>>,
    outgoing: UnboundedSender<Vec<u8>>,
    pending: Option<Vec<u8>>,
    offset: usize,
}

struct PacketPeer {
    to_tun: UnboundedSender<Vec<u8>>,
    from_tun: UnboundedReceiver<Vec<u8>>,
}

fn packet_pair() -> (PacketIo, PacketPeer) {
    let (to_tun, incoming) = unbounded_channel();
    let (outgoing, from_tun) = unbounded_channel();
    (
        PacketIo { incoming, outgoing, pending: None, offset: 0 },
        PacketPeer { to_tun, from_tun },
    )
}

impl PacketPeer {
    fn send(&self, packet: Vec<u8>) {
        self.to_tun.send(packet).expect("TUN input closed");
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.from_tun.recv().await
    }
}

impl AsyncRead for PacketIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pending.is_some() {
                let len = this.pending.as_ref().unwrap().len();
                if this.offset == len {
                    this.pending = None;
                    this.offset = 0;
                    continue;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = (len - this.offset).min(buf.remaining());
                let end = this.offset + n;
                buf.put_slice(&this.pending.as_ref().unwrap()[this.offset..end]);
                this.offset = end;
                if this.offset == len {
                    this.pending = None;
                    this.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.incoming.poll_recv(cx) {
                Poll::Ready(Some(packet)) => {
                    if packet.is_empty() {
                        continue;
                    }
                    this.pending = Some(packet);
                    this.offset = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.outgoing.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "test packet peer closed"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Minimal raw IPv4/IPv6 + TCP/UDP packet builder and parser for tests.
// ---------------------------------------------------------------------------

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn checksum(data: &[u8]) -> u16 {
    !fold(sum_words(data))
}

fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            sum += sum_words(&src.octets());
            sum += sum_words(&dst.octets());
            sum += protocol as u32;
            sum += segment.len() as u32;
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            sum += sum_words(&src.octets());
            sum += sum_words(&dst.octets());
            let len = segment.len() as u32;
            sum += len >> 16;
            sum += len & 0xffff;
            sum += protocol as u32;
        }
        _ => panic!("mixed address families"),
    }
    sum += sum_words(segment);
    !fold(sum)
}

fn ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = 20 + payload.len();
            assert!(total <= u16::MAX as usize);
            let mut packet = vec![0u8; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            packet[4..6].copy_from_slice(&1u16.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = protocol;
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            let c = checksum(&packet);
            packet[10..12].copy_from_slice(&c.to_be_bytes());
            packet.extend_from_slice(payload);
            packet
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            assert!(payload.len() <= u16::MAX as usize);
            let mut packet = vec![0u8; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            packet[6] = protocol;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
            packet.extend_from_slice(payload);
            packet
        }
        _ => panic!("mixed address families"),
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_segment(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(src.is_ipv4(), dst.is_ipv4());
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&window.to_be_bytes());
    segment.extend_from_slice(payload);
    let c = transport_checksum(src.ip(), dst.ip(), 6, &segment);
    segment[16..18].copy_from_slice(&c.to_be_bytes());
    segment
}

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let segment = tcp_segment(src, dst, seq, ack, flags, window, payload);
    ip_packet(src.ip(), dst.ip(), 6, &segment)
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    assert_eq!(src.is_ipv4(), dst.is_ipv4());
    let len = 8 + payload.len();
    assert!(len <= u16::MAX as usize);
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    segment.extend_from_slice(payload);
    let mut c = transport_checksum(src.ip(), dst.ip(), 17, &segment);
    if c == 0 {
        c = 0xffff;
    }
    segment[6..8].copy_from_slice(&c.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), 17, &segment)
}

struct IpView {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: Vec<u8>,
}

fn parse_ip(data: &[u8]) -> Option<IpView> {
    let first = *data.first()?;
    match first >> 4 {
        4 => {
            if data.len() < 20 {
                return None;
            }
            let ihl = (first & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([data[2], data[3]]) as usize;
            if ihl < 20 || total < ihl || total > data.len() {
                return None;
            }
            Some(IpView {
                src: IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15])),
                dst: IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19])),
                protocol: data[9],
                payload: data[ihl..total].to_vec(),
            })
        }
        6 => {
            if data.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
            let total = 40 + payload_len;
            if total > data.len() {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&data[8..24]);
            dst.copy_from_slice(&data[24..40]);
            Some(IpView {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                protocol: data[6],
                payload: data[40..total].to_vec(),
            })
        }
        _ => None,
    }
}

struct TcpView {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_tcp(ip: &IpView) -> Option<TcpView> {
    if ip.protocol != 6 || ip.payload.len() < 20 {
        return None;
    }
    let segment = &ip.payload;
    let offset = (segment[12] >> 4) as usize * 4;
    if offset < 20 || offset > segment.len() {
        return None;
    }
    Some(TcpView {
        src: SocketAddr::new(ip.src, u16::from_be_bytes([segment[0], segment[1]])),
        dst: SocketAddr::new(ip.dst, u16::from_be_bytes([segment[2], segment[3]])),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload: segment[offset..].to_vec(),
    })
}

struct UdpView {
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
}

fn parse_udp(ip: &IpView) -> Option<UdpView> {
    if ip.protocol != 17 || ip.payload.len() < 8 {
        return None;
    }
    let len = u16::from_be_bytes([ip.payload[4], ip.payload[5]]) as usize;
    if len < 8 || len > ip.payload.len() {
        return None;
    }
    Some(UdpView {
        src: SocketAddr::new(ip.src, u16::from_be_bytes([ip.payload[0], ip.payload[1]])),
        dst: SocketAddr::new(ip.dst, u16::from_be_bytes([ip.payload[2], ip.payload[3]])),
        payload: ip.payload[8..len].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Test rig, echo servers and helpers.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteRecord {
    inbound_tag: String,
    source: SocketAddr,
    destination: Destination,
    network: Network,
    user: Option<String>,
}

struct TestRouter {
    log: Mutex<Vec<RouteRecord>>,
    selected: RwLock<Arc<str>>,
}

impl TestRouter {
    fn new(tag: &str) -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            selected: RwLock::new(tag.into()),
        })
    }

    fn select(&self, tag: &str) {
        *self.selected.write().unwrap_or_else(|e| e.into_inner()) = tag.into();
    }

    fn routes(&self) -> Vec<RouteRecord> {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Router for TestRouter {
    fn route(&self, request: &RouteRequest<'_>) -> Arc<str> {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).push(RouteRecord {
            inbound_tag: request.inbound_tag.to_owned(),
            source: request.source,
            destination: request.destination.clone(),
            network: request.network,
            user: request.user.map(str::to_owned),
        });
        self.selected.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

struct Rig {
    engine: Arc<Engine>,
    router: Arc<TestRouter>,
    peer: PacketPeer,
}

async fn rig(tun: TunConfig, config: EngineConfig) -> Rig {
    let router = TestRouter::new("direct");
    let engine = Engine::new(config, router.clone());
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    engine.outbounds.add(Arc::new(Block("block".into()))).unwrap();
    let (io, peer) = packet_pair();
    let handler = Arc::new(TunInbound::new(tun).unwrap());
    let info = engine.inbounds.start_tun_with_io(&engine, "tun0", handler, io).await.unwrap();
    assert_eq!(info.protocol, "tun");
    assert_eq!(info.tag.as_ref(), "tun0");
    assert_eq!(info.listen.port(), 0);
    Rig { engine, router, peer }
}

async fn wait_until<F: FnMut() -> bool>(limit: Duration, mut condition: F) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(5)).await;
    }
}

async fn tcp_echo_after_eof(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut data = Vec::new();
                if stream.read_to_end(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn udp_echo(bind: &str) -> SocketAddr {
    let socket = UdpSocket::bind(bind).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else { break };
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

struct TcpFlow {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl TcpFlow {
    async fn connect(peer: &mut PacketPeer, src: SocketAddr, dst: SocketAddr) -> Self {
        let isn = 0x1000u32.wrapping_add((src.port() as u32).wrapping_mul(37));
        peer.send(tcp_packet(src, dst, isn, 0, SYN, 65535, &[]));
        let server_isn = timeout(Duration::from_secs(3), async {
            loop {
                let packet = peer.recv().await.expect("TUN output closed during handshake");
                let Some(ip) = parse_ip(&packet) else { continue };
                let Some(tcp) = parse_tcp(&ip) else { continue };
                if tcp.src != dst || tcp.dst != src {
                    continue;
                }
                if tcp.flags & RST != 0 {
                    panic!("connection reset during handshake");
                }
                if tcp.flags & (SYN | ACK) == (SYN | ACK) {
                    assert_eq!(tcp.ack, isn.wrapping_add(1));
                    break tcp.seq;
                }
            }
        })
        .await
        .expect("SYN-ACK timed out");
        let flow = Self {
            src,
            dst,
            seq: isn.wrapping_add(1),
            ack: server_isn.wrapping_add(1),
        };
        flow.send_ack(peer);
        flow
    }

    fn send_ack(&self, peer: &PacketPeer) {
        peer.send(tcp_packet(self.src, self.dst, self.seq, self.ack, ACK, 65535, &[]));
    }

    fn send_data(&mut self, peer: &PacketPeer, data: &[u8]) {
        for chunk in data.chunks(1000) {
            peer.send(tcp_packet(
                self.src,
                self.dst,
                self.seq,
                self.ack,
                ACK | PSH,
                65535,
                chunk,
            ));
            self.seq = self.seq.wrapping_add(chunk.len() as u32);
        }
    }

    async fn finish(mut self, peer: &mut PacketPeer) -> Vec<u8> {
        peer.send(tcp_packet(self.src, self.dst, self.seq, self.ack, FIN | ACK, 65535, &[]));
        self.seq = self.seq.wrapping_add(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut data = Vec::new();
        let mut fin = false;
        while !fin {
            let packet = match timeout_at(deadline, peer.recv()).await {
                Ok(Some(packet)) => packet,
                Ok(None) => panic!("TUN output closed while waiting for FIN"),
                Err(_) => panic!("timed out waiting for echoed data and FIN"),
            };
            let Some(ip) = parse_ip(&packet) else { continue };
            let Some(tcp) = parse_tcp(&ip) else { continue };
            if tcp.src != self.dst || tcp.dst != self.src {
                continue;
            }
            if tcp.flags & RST != 0 {
                panic!("connection reset while waiting for echo");
            }
            let mut ack_needed = false;
            if tcp.seq == self.ack {
                if !tcp.payload.is_empty() {
                    data.extend_from_slice(&tcp.payload);
                    self.ack = self.ack.wrapping_add(tcp.payload.len() as u32);
                    ack_needed = true;
                }
                if tcp.flags & FIN != 0 {
                    self.ack = self.ack.wrapping_add(1);
                    ack_needed = true;
                    fin = true;
                }
            } else if (self.ack.wrapping_sub(tcp.seq) as i32) > 0 {
                if !tcp.payload.is_empty() || tcp.flags & FIN != 0 {
                    ack_needed = true;
                }
            } else {
                // Future/out-of-order segment: re-ACK what we expect.
                ack_needed = true;
            }
            if ack_needed {
                self.send_ack(peer);
            }
        }
        self.send_ack(peer);
        data
    }
}

async fn recv_udp(peer: &mut PacketPeer, wait: Duration) -> UdpView {
    let deadline = Instant::now() + wait;
    loop {
        let packet = match timeout_at(deadline, peer.recv()).await {
            Ok(Some(packet)) => packet,
            Ok(None) => panic!("TUN output closed while waiting for UDP reply"),
            Err(_) => panic!("timed out waiting for UDP reply"),
        };
        let Some(ip) = parse_ip(&packet) else { continue };
        if let Some(udp) = parse_udp(&ip) {
            return udp;
        }
    }
}

async fn wait_idle(engine: &Engine) {
    assert!(
        timeout(Duration::from_secs(5), async {
            while engine.connections.totals().active != 0 || engine.udp.active() != 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok(),
        "connections or UDP sessions leaked"
    );
}

fn assert_invalid(config: TunConfig) {
    assert!(
        matches!(TunInbound::new(config), Err(Error::InvalidConfig(_))),
        "invalid TUN config was accepted"
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn config_validation_covers_bounds_and_never_panics() {
    let default = TunConfig::default();
    assert!(TunInbound::new(default.clone()).is_ok());
    assert_eq!(default.listen_addr(), "0.0.0.0:0".parse().unwrap());

    let configured = TunConfig {
        name: Some("tun0".into()),
        address: Some("10.0.0.1".parse().unwrap()),
        netmask: Some("255.255.255.0".parse().unwrap()),
        destination: Some("10.0.0.2".parse().unwrap()),
        ..default.clone()
    };
    assert_eq!(configured.listen_addr(), "10.0.0.1:0".parse().unwrap());
    assert!(TunInbound::new(configured).is_ok());

    // Full-width masks must validate without overflowing a shift.
    for mask in ["255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"] {
        let address = if mask.contains(':') { "fd00::1" } else { "10.0.0.1" };
        assert!(TunInbound::new(TunConfig {
            address: Some(address.parse().unwrap()),
            netmask: Some(mask.parse().unwrap()),
            ..default.clone()
        })
        .is_ok());
    }

    for mtu in [0, 1, 1279] {
        assert_invalid(TunConfig { mtu, ..default.clone() });
    }
    assert!(TunInbound::new(TunConfig { mtu: 1280, ..default.clone() }).is_ok());
    assert!(TunInbound::new(TunConfig { mtu: u16::MAX, ..default.clone() }).is_ok());

    for name in ["", &"a".repeat(16), "bad name", "bad\tname", "bad\u{7f}"] {
        assert_invalid(TunConfig { name: Some(name.into()), ..default.clone() });
    }
    assert!(TunInbound::new(TunConfig { name: Some("tun0".into()), ..default.clone() }).is_ok());

    for address in ["0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
        assert_invalid(TunConfig { address: Some(address.parse().unwrap()), ..default.clone() });
    }
    assert_invalid(TunConfig {
        address: Some("10.0.0.1".parse().unwrap()),
        netmask: Some("255.0.255.0".parse().unwrap()),
        ..default.clone()
    });
    assert_invalid(TunConfig {
        address: Some("10.0.0.1".parse().unwrap()),
        netmask: Some("ffff:ffff::".parse().unwrap()),
        ..default.clone()
    });
    assert_invalid(TunConfig {
        address: Some("10.0.0.1".parse().unwrap()),
        destination: Some("0.0.0.0".parse().unwrap()),
        ..default.clone()
    });
    assert_invalid(TunConfig {
        address: Some("10.0.0.1".parse().unwrap()),
        destination: Some("fd00::2".parse().unwrap()),
        ..default.clone()
    });
    assert_invalid(TunConfig { netmask: Some("255.255.255.0".parse().unwrap()), ..default.clone() });
    assert_invalid(TunConfig { destination: Some("10.0.0.2".parse().unwrap()), ..default.clone() });

    assert_invalid(TunConfig { tcp: false, udp: false, ..default.clone() });
    assert!(TunInbound::new(TunConfig { tcp: true, udp: false, ..default.clone() }).is_ok());
    assert!(TunInbound::new(TunConfig { tcp: false, udp: true, ..default.clone() }).is_ok());

    for max_flows in [0, 65_537] {
        assert_invalid(TunConfig { max_flows, ..default.clone() });
    }
    for udp_replies in [0, 65_537] {
        assert_invalid(TunConfig { udp_replies, ..default.clone() });
    }
    for stream_buffer in [0, 4095, 1024 * 1024 + 1] {
        assert_invalid(TunConfig { stream_buffer, ..default.clone() });
    }
    assert!(TunInbound::new(TunConfig { stream_buffer: 4096, ..default }).is_ok());
}

#[tokio::test]
async fn tcp_forwarding_half_close_routing_and_stats() {
    let target = tcp_echo_after_eof("127.0.0.1:0").await;
    let mut rig = rig(TunConfig::default(), EngineConfig::default()).await;
    let src: SocketAddr = "10.0.0.2:40001".parse().unwrap();

    let mut flow = TcpFlow::connect(&mut rig.peer, src, target).await;

    // The accepted TUN flow must be visible with its route and source/destination.
    assert!(
        wait_until(Duration::from_secs(2), || {
            rig.engine.connections.list().iter().any(|c| {
                c.inbound_tag.as_ref() == "tun0"
                    && c.source == src
                    && c.network == Some(Network::Tcp)
                    && c.destination.as_ref() == Some(&Destination::from(target))
                    && c.outbound_tag.as_deref() == Some("direct")
            })
        })
        .await,
        "TUN TCP connection was not registered with its route"
    );

    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    flow.send_data(&rig.peer, &payload);
    let echoed = flow.finish(&mut rig.peer).await;
    assert_eq!(echoed, payload);

    wait_idle(&rig.engine).await;
    let totals = rig.engine.connections.totals();
    assert_eq!(totals.accepted, 1);
    assert_eq!(totals.rejected, 0);
    assert_eq!(totals.uploaded, payload.len() as u64);
    assert_eq!(totals.downloaded, payload.len() as u64);

    let routes = rig.router.routes();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].inbound_tag, "tun0");
    assert_eq!(routes[0].source, src);
    assert_eq!(routes[0].destination, Destination::from(target));
    assert_eq!(routes[0].network, Network::Tcp);
    assert_eq!(routes[0].user, None);
    let stats = rig.engine.outbounds.stats("direct").unwrap();
    assert_eq!((stats.attempts, stats.failures), (1, 0));

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn udp_forwarding_reuses_sessions_routes_and_reclaims_idle() {
    let target = udp_echo("127.0.0.1:0").await;
    let config = EngineConfig {
        udp: UdpConfig { idle_timeout: Duration::from_millis(150), ..UdpConfig::default() },
        ..EngineConfig::default()
    };
    let mut rig = rig(TunConfig::default(), config).await;
    let src1: SocketAddr = "10.0.0.2:50001".parse().unwrap();
    let src2: SocketAddr = "10.0.0.2:50002".parse().unwrap();

    rig.peer.send(udp_packet(src1, target, b"first"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!((reply.src, reply.dst), (target, src1));
    assert_eq!(reply.payload, b"first");

    rig.peer.send(udp_packet(src1, target, b"second"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!((reply.src, reply.dst), (target, src1));
    assert_eq!(reply.payload, b"second");

    // Same client address reuses its NAT session; a new client opens another.
    assert_eq!(rig.engine.connections.totals().accepted, 1);
    let session = rig.engine.connections.list();
    assert_eq!(session.len(), 1);
    assert_eq!(session[0].inbound_tag.as_ref(), "tun0");
    assert_eq!(session[0].source, src1);
    assert_eq!(session[0].network, Some(Network::Udp));
    assert_eq!(session[0].destination.as_ref(), Some(&Destination::from(target)));
    assert_eq!(session[0].outbound_tag.as_deref(), Some("direct"));

    rig.peer.send(udp_packet(src2, target, b"third"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!((reply.src, reply.dst), (target, src2));
    assert_eq!(reply.payload, b"third");
    assert_eq!(rig.engine.connections.totals().accepted, 2);

    // Replies are counted as download traffic; sent datagrams as upload.
    assert!(
        wait_until(Duration::from_secs(2), || {
            let t = rig.engine.connections.totals();
            let active = rig.engine.connections.list();
            t.uploaded == 16
                && t.downloaded == 16
                && active.len() == 2
                && active.iter().all(|c| c.uploaded == 5 || c.uploaded == 6 || c.uploaded == 11)
        })
        .await
    );

    wait_idle(&rig.engine).await;
    assert_eq!(rig.engine.connections.totals().active, 0);
    assert_eq!(rig.engine.udp.active(), 0);

    let routes = rig.router.routes();
    assert_eq!(routes.len(), 3);
    assert!(routes.iter().all(|r| {
        r.inbound_tag == "tun0"
            && r.destination == Destination::from(target)
            && r.network == Network::Udp
            && r.user.is_none()
    }));
    assert_eq!(routes[0].source, src1);
    assert_eq!(routes[1].source, src1);
    assert_eq!(routes[2].source, src2);

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn malformed_packets_are_isolated_and_valid_traffic_continues() {
    let udp_target = udp_echo("127.0.0.1:0").await;
    let tcp_target = tcp_echo_after_eof("127.0.0.1:0").await;
    let config = EngineConfig {
        udp: UdpConfig { idle_timeout: Duration::from_millis(150), ..UdpConfig::default() },
        ..EngineConfig::default()
    };
    let mut rig = rig(TunConfig::default(), config).await;
    let udp_src: SocketAddr = "10.0.0.2:51000".parse().unwrap();
    let tcp_src: SocketAddr = "10.0.0.2:41000".parse().unwrap();
    let v4_src: SocketAddr = "10.0.0.2:51001".parse().unwrap();

    // Invalid IP versions/truncated headers.
    rig.peer.send(vec![0x00, 1, 2, 3]);
    rig.peer.send(vec![0x45, 0, 0, 20]);
    rig.peer.send(vec![0x60, 0, 0, 0, 0]);
    rig.peer.send(vec![0xff; 60]);
    // Structurally valid IP header with truncated/malformed UDP and TCP.
    rig.peer.send(ip_packet(v4_src.ip(), target_ip(udp_target), 17, &[0, 53, 0, 53]));
    rig.peer.send(ip_packet(v4_src.ip(), target_ip(tcp_target), 6, &[0u8; 12]));
    rig.peer.send(ip_packet(v4_src.ip(), target_ip(udp_target), 17, &[0u8; 8]));
    // IPv4 fragment: even with a full TCP header this must not reach the stack.
    let mut fragment = tcp_packet(v4_src, tcp_target, 1, 0, SYN, 4096, &[]);
    fragment[6] = 0x20;
    fragment[7] = 0x00;
    rig.peer.send(fragment);
    // Broadcast/multicast destinations are filtered by the netstack.
    rig.peer.send(udp_packet(v4_src, "224.0.0.1:53".parse().unwrap(), b"multicast"));
    rig.peer.send(udp_packet(v4_src, "255.255.255.255:53".parse().unwrap(), b"broadcast"));
    for _ in 0..32 {
        rig.peer.send(vec![0x45, 0, 0, 40, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 127, 0, 0, 1]);
    }

    // UDP path still works afterwards.
    rig.peer.send(udp_packet(udp_src, udp_target, b"still here"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!((reply.src, reply.dst), (udp_target, udp_src));
    assert_eq!(reply.payload, b"still here");

    // TCP path still works afterwards.
    let mut flow = TcpFlow::connect(&mut rig.peer, tcp_src, tcp_target).await;
    flow.send_data(&rig.peer, b"tcp survives malformed packets");
    let echoed = flow.finish(&mut rig.peer).await;
    assert_eq!(echoed, b"tcp survives malformed packets");

    wait_idle(&rig.engine).await;
    rig.engine.shutdown(Duration::from_secs(1)).await;
}

fn target_ip(addr: SocketAddr) -> IpAddr {
    addr.ip()
}

#[tokio::test]
async fn blocked_route_rejects_flow_and_routing_switch_works() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_for_task = attempts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            attempts_for_task.fetch_add(1, Relaxed);
            let mut data = Vec::new();
            if stream.read_to_end(&mut data).await.is_ok() {
                let _ = stream.write_all(&data).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let mut rig = rig(TunConfig::default(), EngineConfig::default()).await;
    rig.router.select("block");
    let src: SocketAddr = "10.0.0.2:41111".parse().unwrap();
    rig.peer.send(tcp_packet(src, target, 777, 0, SYN, 65535, &[]));

    assert!(
        wait_until(Duration::from_secs(2), || {
            let totals = rig.engine.connections.totals();
            !rig.router.routes().is_empty() && totals.accepted == 1 && totals.active == 0
        })
        .await,
        "blocked route did not accept and close the flow"
    );
    let routes = rig.router.routes();
    assert_eq!(routes[0].destination, Destination::from(target));
    assert_eq!(routes[0].network, Network::Tcp);
    assert_eq!(attempts.load(Relaxed), 0, "blocked flow must not connect");
    assert_eq!(rig.engine.outbounds.stats("direct").unwrap().attempts, 0);

    // Switching the router back to direct takes effect for the next flow.
    rig.router.select("direct");
    let src2: SocketAddr = "10.0.0.2:41112".parse().unwrap();
    let mut flow = TcpFlow::connect(&mut rig.peer, src2, target).await;
    flow.send_data(&rig.peer, b"allowed");
    assert_eq!(flow.finish(&mut rig.peer).await, b"allowed");
    wait_idle(&rig.engine).await;
    assert_eq!(attempts.load(Relaxed), 1);
    assert_eq!(rig.engine.outbounds.stats("direct").unwrap().attempts, 1);

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn tun_flow_limit_isolates_excess_flow() {
    let target = tcp_echo_after_eof("127.0.0.1:0").await;
    let mut rig = rig(TunConfig { max_flows: 1, ..TunConfig::default() }, EngineConfig::default()).await;
    let src1: SocketAddr = "10.0.0.2:42001".parse().unwrap();
    let src2: SocketAddr = "10.0.0.2:42002".parse().unwrap();

    let mut first = TcpFlow::connect(&mut rig.peer, src1, target).await;
    assert!(
        wait_until(Duration::from_secs(2), || rig.engine.connections.totals().active == 1).await
    );

    // A second flow exceeds max_flows=1 and is dropped without touching flow 1.
    rig.peer.send(tcp_packet(src2, target, 999, 0, SYN, 65535, &[]));
    sleep(Duration::from_millis(150)).await;
    let totals = rig.engine.connections.totals();
    assert_eq!((totals.accepted, totals.active), (1, 1));

    first.send_data(&rig.peer, b"first flow");
    assert_eq!(first.finish(&mut rig.peer).await, b"first flow");
    wait_idle(&rig.engine).await;

    // The released permit is reusable by a later flow.
    let src3: SocketAddr = "10.0.0.2:42003".parse().unwrap();
    let mut third = TcpFlow::connect(&mut rig.peer, src3, target).await;
    third.send_data(&rig.peer, b"third flow");
    assert_eq!(third.finish(&mut rig.peer).await, b"third flow");
    wait_idle(&rig.engine).await;
    assert_eq!(rig.engine.connections.totals().accepted, 2);

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn engine_connection_limit_is_enforced_for_tun() {
    let target = tcp_echo_after_eof("127.0.0.1:0").await;
    let config = EngineConfig { max_connections: 1, ..EngineConfig::default() };
    let mut rig = rig(TunConfig::default(), config).await;
    let src1: SocketAddr = "10.0.0.2:43001".parse().unwrap();
    let src2: SocketAddr = "10.0.0.2:43002".parse().unwrap();

    let mut first = TcpFlow::connect(&mut rig.peer, src1, target).await;
    assert!(
        wait_until(Duration::from_secs(2), || rig.engine.connections.totals().active == 1).await
    );

    rig.peer.send(tcp_packet(src2, target, 1001, 0, SYN, 65535, &[]));
    assert!(
        wait_until(Duration::from_secs(2), || {
            let totals = rig.engine.connections.totals();
            totals.accepted == 1 && totals.rejected == 1 && totals.active == 1
        })
        .await,
        "engine connection limit was not applied to TUN: {:?}",
        rig.engine.connections.totals()
    );

    first.send_data(&rig.peer, b"still alive");
    assert_eq!(first.finish(&mut rig.peer).await, b"still alive");
    wait_idle(&rig.engine).await;

    let src3: SocketAddr = "10.0.0.2:43003".parse().unwrap();
    let mut third = TcpFlow::connect(&mut rig.peer, src3, target).await;
    third.send_data(&rig.peer, b"after limit");
    assert_eq!(third.finish(&mut rig.peer).await, b"after limit");
    wait_idle(&rig.engine).await;

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn cancellation_duplicate_tag_and_inbound_stop_cleanup() {
    let tcp_target = tcp_echo_after_eof("127.0.0.1:0").await;
    let udp_target = udp_echo("127.0.0.1:0").await;
    let mut rig = rig(TunConfig::default(), EngineConfig::default()).await;
    let tcp_src: SocketAddr = "10.0.0.2:44001".parse().unwrap();
    let udp_src: SocketAddr = "10.0.0.2:54001".parse().unwrap();

    // Leave a TCP flow and a UDP session active simultaneously.
    let _tcp = TcpFlow::connect(&mut rig.peer, tcp_src, tcp_target).await;
    drop(_tcp); // release the packet peer without closing the TCP flow
    rig.peer.send(udp_packet(udp_src, udp_target, b"keepalive"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!(reply.payload, b"keepalive");
    assert!(
        wait_until(Duration::from_secs(2), || {
            let list = rig.engine.connections.list();
            let tcp = list.iter().any(|c| c.network == Some(Network::Tcp) && c.source == tcp_src);
            let udp = list.iter().any(|c| c.network == Some(Network::Udp) && c.source == udp_src);
            tcp && udp && rig.engine.udp.active() == 1
        })
        .await,
        "expected one active TCP flow and one active UDP session"
    );

    // A duplicate tag is rejected while the TUN inbound is running.
    let (io2, _peer2) = packet_pair();
    let dup = rig
        .engine
        .inbounds
        .start_tun_with_io(
            &rig.engine,
            "tun0",
            Arc::new(TunInbound::new(TunConfig::default()).unwrap()),
            io2,
        )
        .await;
    assert!(matches!(dup, Err(Error::DuplicateTag(tag)) if tag == "tun0"));

    // Cancelling one registered connection does not disturb the other flow.
    let tcp_id = rig
        .engine
        .connections
        .list()
        .into_iter()
        .find(|c| c.network == Some(Network::Tcp) && c.source == tcp_src)
        .unwrap()
        .id;
    assert!(rig.engine.connections.close(tcp_id));
    assert!(
        wait_until(Duration::from_secs(2), || {
            let list = rig.engine.connections.list();
            !list.iter().any(|c| c.id == tcp_id)
                && list.iter().any(|c| c.network == Some(Network::Udp) && c.source == udp_src)
        })
        .await
    );

    // The UDP session still forwards after that cancellation.
    rig.peer.send(udp_packet(udp_src, udp_target, b"second"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!(reply.payload, b"second");

    let info = rig.engine.inbounds.list();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].tag.as_ref(), "tun0");
    assert_eq!(info[0].protocol, "tun");
    assert!(info[0].udp);

    assert!(rig.engine.inbounds.stop("tun0").await);
    assert!(!rig.engine.inbounds.stop("tun0").await);
    assert!(rig.engine.inbounds.list().is_empty());
    wait_idle(&rig.engine).await;

    // Stopping the inbound closes the packet I/O (after draining any final packet).
    let closed = timeout(Duration::from_secs(1), async {
        while rig.peer.recv().await.is_some() {}
    })
    .await;
    assert!(closed.is_ok(), "TUN packet output stayed open after stop");

    rig.engine.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
#[ignore = "needs IPv6 loopback: cargo test --test tun -- --ignored"]
async fn ipv6_tcp_and_udp_forwarding() {
    let tcp_target = tcp_echo_after_eof("[::1]:0").await;
    let udp_target = udp_echo("[::1]:0").await;
    let config = EngineConfig {
        udp: UdpConfig { idle_timeout: Duration::from_millis(150), ..UdpConfig::default() },
        ..EngineConfig::default()
    };
    let mut rig = rig(TunConfig::default(), config).await;

    let tcp_src: SocketAddr = "[fd00::2]:45001".parse().unwrap();
    let mut flow = TcpFlow::connect(&mut rig.peer, tcp_src, tcp_target).await;
    flow.send_data(&rig.peer, b"ipv6 tcp");
    assert_eq!(flow.finish(&mut rig.peer).await, b"ipv6 tcp");

    let udp_src: SocketAddr = "[fd00::2]:55001".parse().unwrap();
    rig.peer.send(udp_packet(udp_src, udp_target, b"ipv6 udp"));
    let reply = recv_udp(&mut rig.peer, Duration::from_secs(3)).await;
    assert_eq!((reply.src, reply.dst), (udp_target, udp_src));
    assert_eq!(reply.payload, b"ipv6 udp");

    wait_idle(&rig.engine).await;
    assert!(matches!(rig.router.routes()[0].destination.host, Host::Ip(IpAddr::V6(_))));
    rig.engine.shutdown(Duration::from_secs(1)).await;
}
