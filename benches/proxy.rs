//! Performance benchmarks for the proxy subsystem (stage 20).
//!
//! Every measurement here uses loopback or in-memory I/O only; no external
//! network, credentials or real TUN device are required.
use std::hint::black_box;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, BenchmarkGroup, Criterion, Throughput};
use frozen_proxy::address::{parse_host_port, Destination};
use frozen_proxy::connection::{ConnectionManager, Traffic};
use frozen_proxy::engine::Engine;
use frozen_proxy::mux::{MuxConfig, MuxSession};
use frozen_proxy::outbound::{Direct, Outbound, SystemResolver};
use frozen_proxy::protocol::shadowsocks::{derive_master_key, CipherKind, SsStream};
use frozen_proxy::protocol::trojan::{
    credential_key, read_request as read_trojan_request, write_request_header as write_trojan_request,
    CMD_TCP as TROJAN_TCP,
};
use frozen_proxy::protocol::vless::{
    read_request_header as read_vless_request, write_request_header as write_vless_request, VlessId,
    CMD_TCP as VLESS_TCP,
};
use frozen_proxy::protocol::vmess::{
    decode_auth_id, default_option, encode_request_header as encode_vmess_request,
    open_request_header as open_vmess_request, parse_request_plain as parse_vmess_plain,
    read_auth_id as read_vmess_auth_id, unix_now, VmessRequestHeader, VmessSecurity,
    CMD_TCP as VMESS_TCP,
};
use frozen_proxy::router::{Network, RouteRequest, Router, StaticRouter};
use frozen_proxy::tcp::{relay, BufferPool, RelayTimeouts};
use frozen_proxy::{EngineConfig, Error, Result};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const CONNECTION_LIMIT: usize = 1024;
const BENCH_TAG: &str = "bench";

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build benchmark runtime")
}

fn configure_group(group: &mut BenchmarkGroup<'_, criterion::measurement::WallTime>) {
    group
        .sample_size(20)
        .warm_up_time(Duration::from_millis(400))
        .measurement_time(Duration::from_millis(900));
}

/// In-memory AsyncWrite sink used to encode handshake headers without sockets.
#[derive(Default)]
struct ByteSink(Vec<u8>);

impl AsyncWrite for ByteSink {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().0.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP echo");
    let addr = listener.local_addr().expect("TCP echo addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if writer.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = writer.shutdown().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP echo");
    let addr = socket.local_addr().expect("UDP echo addr");
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    (addr, handle)
}

fn tcp_forwarding_pool() -> BufferPool {
    BufferPool::new(16 * 1024, 64)
}

fn relay_timeouts() -> RelayTimeouts {
    RelayTimeouts {
        idle: Duration::from_secs(30),
        half_closed: Duration::from_secs(10),
    }
}

fn bench_tcp_forwarding(c: &mut Criterion) {
    let rt = runtime();
    let (target, echo_task) = rt.block_on(spawn_tcp_echo());
    let payload = vec![0x5au8; 64 * 1024];
    let pool = tcp_forwarding_pool();
    let timeouts = relay_timeouts();

    let mut group = c.benchmark_group("tcp_forwarding");
    configure_group(&mut group);
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("relay_64kib_roundtrip", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let payload = payload.clone();
                    let remote = TcpStream::connect(target).await.expect("connect echo");
                    remote.set_nodelay(true).expect("nodelay");
                    let (client, peer) = tokio::io::duplex(64 * 1024);
                    let traffic = Traffic::default();
                    let cancel = CancellationToken::new();
                    let peer_side = async move {
                        let mut peer = peer;
                        peer.write_all(&payload).await.expect("peer write");
                        peer.shutdown().await.expect("peer shutdown");
                        let mut got = Vec::with_capacity(payload.len());
                        peer.read_to_end(&mut got).await.expect("peer read");
                        assert_eq!(got.len(), payload.len());
                        assert!(got == payload);
                    };
                    let relay_side = relay(client, remote, &pool, &traffic, timeouts, &cancel);
                    let start = Instant::now();
                    let ((), result) = tokio::join!(peer_side, relay_side);
                    let elapsed = start.elapsed();
                    result.expect("relay");
                    total += elapsed;
                }
                total
            })
        });
    });
    group.finish();
    echo_task.abort();
}

fn bench_udp_forwarding(c: &mut Criterion) {
    let rt = runtime();
    let (target, echo_task) = rt.block_on(spawn_udp_echo());
    let direct = Direct::new("direct", Arc::new(SystemResolver));
    let socket = rt.block_on(direct.bind_udp()).expect("bind direct UDP");
    let destination = Destination::from(target);
    let payload = vec![0x3cu8; 1024];
    let mut recv_buf = vec![0u8; 2048];

    let mut group = c.benchmark_group("udp_forwarding");
    configure_group(&mut group);
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("direct_roundtrip_1kib", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    socket
                        .send_to(&payload, &destination)
                        .await
                        .expect("UDP send");
                    let (n, from) = socket.recv_from(&mut recv_buf).await.expect("UDP recv");
                    let elapsed = start.elapsed();
                    assert_eq!(n, payload.len());
                    assert_eq!(&recv_buf[..n], &payload[..]);
                    assert_eq!(from, destination);
                    total += elapsed;
                }
                total
            })
        });
    });
    group.finish();
    echo_task.abort();
}

fn bench_protocol_handshakes(c: &mut Criterion) {
    let rt = runtime();
    let ip_dest = Destination::from(SocketAddr::from(([127, 0, 0, 1], 443)));
    let domain_dest = parse_host_port("example.com:443", None).expect("domain destination");

    let mut group = c.benchmark_group("protocol_handshake");
    configure_group(&mut group);

    let vless_id = VlessId::from_bytes([0x11; 16]);
    group.bench_function("vless_request_header", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    let mut sink = ByteSink::default();
                    write_vless_request(&mut sink, &vless_id, VLESS_TCP, Some(&domain_dest))
                        .await
                        .expect("encode VLESS header");
                    let mut input = sink.0.as_slice();
                    let request = read_vless_request(&mut input).await.expect("decode VLESS header");
                    total += start.elapsed();
                    black_box(request);
                }
                total
            })
        });
    });

    let trojan_key = credential_key(b"benchmark-password");
    let trojan_users = vec![("bench".to_string(), trojan_key)];
    group.bench_function("trojan_request_header", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    let key = credential_key(b"benchmark-password");
                    let mut sink = ByteSink::default();
                    write_trojan_request(&mut sink, &key, TROJAN_TCP, &domain_dest)
                        .await
                        .expect("encode Trojan header");
                    let mut input = sink.0.as_slice();
                    let parsed = read_trojan_request(&mut input, &trojan_users)
                        .await
                        .expect("decode Trojan header");
                    total += start.elapsed();
                    black_box(parsed);
                }
                total
            })
        });
    });

    let cipher = CipherKind::Aes256Gcm;
    let ss_master = derive_master_key(cipher, b"benchmark-password");
    let mut ss_header = Vec::new();
    ip_dest.write_socks(&mut ss_header).expect("Shadowsocks address");
    group.bench_function("shadowsocks_aead_stream", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let (client_io, server_io) = tokio::io::duplex(512);
                    let start = Instant::now();
                    let mut client = SsStream::client(client_io, cipher, &ss_master).expect("SS client");
                    let mut server = SsStream::server(server_io, cipher, &ss_master).expect("SS server");
                    let client_side = async {
                        client.write_all(&ss_header).await.expect("SS header write");
                        client.flush().await.expect("SS flush");
                    };
                    let server_side = async {
                        let mut got = vec![0u8; ss_header.len()];
                        server.read_exact(&mut got).await.expect("SS header read");
                        assert_eq!(got, ss_header);
                    };
                    tokio::join!(client_side, server_side);
                    total += start.elapsed();
                }
                total
            })
        });
    });

    let cmd_key = [0x23u8; 16];
    let vmess_request = VmessRequestHeader {
        body_iv: [1; 16],
        body_key: [2; 16],
        response_header: 0,
        option: default_option(false),
        security: VmessSecurity::Aes128Gcm,
        command: VMESS_TCP,
        destination: Some(domain_dest.clone()),
    };
    group.bench_function("vmess_request_header_aead", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    let wire = encode_vmess_request(&cmd_key, &vmess_request).expect("encode VMess header");
                    let mut input = wire.as_slice();
                    let auth_id = read_vmess_auth_id(&mut input).await.expect("VMess auth id");
                    let _timestamp =
                        decode_auth_id(&cmd_key, &auth_id, unix_now()).expect("VMess timestamp");
                    let plain = open_vmess_request(&mut input, &cmd_key, &auth_id)
                        .await
                        .expect("open VMess header");
                    let parsed = parse_vmess_plain(&plain).expect("parse VMess header");
                    total += start.elapsed();
                    black_box(parsed);
                }
                total
            })
        });
    });

    group.finish();
}

fn bench_connection_establishment(c: &mut Criterion) {
    let rt = runtime();
    let listener = rt
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .expect("bind accept loop");
    let target = listener.local_addr().expect("accept loop addr");
    let accept_task = rt.spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => drop(stream),
                Err(_) => break,
            }
        }
    });

    let router = Arc::new(StaticRouter::new("direct"));
    let engine = Engine::new(EngineConfig::default(), router);
    engine
        .outbounds
        .add(Arc::new(Direct::new("direct", Arc::new(SystemResolver))))
        .expect("add direct outbound");
    let destination = Destination::from(target);
    let source: SocketAddr = "127.0.0.1:40000".parse().expect("source");

    let mut group = c.benchmark_group("connection_establishment");
    configure_group(&mut group);
    group.bench_function("engine_dial_direct_tcp", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let request = RouteRequest {
                        inbound_tag: BENCH_TAG,
                        source,
                        destination: &destination,
                        network: Network::Tcp,
                        user: None,
                    };
                    let start = Instant::now();
                    let (tag, stream) = engine.dial(request).await.expect("engine dial");
                    let elapsed = start.elapsed();
                    assert_eq!(tag.as_ref(), "direct");
                    drop(stream);
                    total += elapsed;
                }
                total
            })
        });
    });
    group.finish();
    accept_task.abort();
}

async fn run_bench_flow(
    engine: Arc<Engine>,
    pool: Arc<BufferPool>,
    target: Destination,
    payload: Arc<Vec<u8>>,
    source: SocketAddr,
    tag: Arc<str>,
) -> Result<()> {
    let guard = engine.connections.register(tag, source)?;
    guard.set_route(Network::Tcp, Some(target.clone()), None);
    let request = RouteRequest {
        inbound_tag: BENCH_TAG,
        source,
        destination: &target,
        network: Network::Tcp,
        user: None,
    };
    let (outbound, remote) = engine.dial(request).await?;
    guard.set_route(Network::Tcp, Some(target), Some(outbound));
    let (client, peer) = tokio::io::duplex(16 * 1024);
    let traffic = guard.traffic.clone();
    let cancel = guard.cancel.clone();
    let timeouts = relay_timeouts();
    let peer_payload = payload.clone();
    let peer_side = async move {
        let mut peer = peer;
        peer.write_all(peer_payload.as_slice()).await?;
        peer.shutdown().await?;
        let mut got = Vec::with_capacity(peer_payload.len());
        peer.read_to_end(&mut got).await?;
        if got.as_slice() != peer_payload.as_slice() {
            return Err(Error::Protocol("benchmark echo mismatch".into()));
        }
        Ok::<(), Error>(())
    };
    let relay_side = relay(client, remote, &pool, &traffic, timeouts, &cancel);
    let (peer_result, relay_result) = tokio::join!(peer_side, relay_side);
    peer_result?;
    relay_result?;
    drop(guard);
    Ok(())
}

fn bench_concurrent_connections(c: &mut Criterion) {
    let rt = runtime();
    let (target_addr, echo_task) = rt.block_on(spawn_tcp_echo());
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = Engine::new(EngineConfig::default(), router);
    engine
        .outbounds
        .add(Arc::new(Direct::new("direct", Arc::new(SystemResolver))))
        .expect("add direct outbound");
    let target = Destination::from(target_addr);
    let payload = Arc::new(vec![0x7eu8; 4096]);
    let pool = Arc::new(tcp_forwarding_pool());
    let tag: Arc<str> = BENCH_TAG.into();

    for concurrency in [1usize, 8, 32] {
        let mut group = c.benchmark_group(format!("concurrent_connections/{concurrency}"));
        configure_group(&mut group);
        group.throughput(Throughput::Bytes((concurrency * payload.len()) as u64));
        group.bench_function("engine_flows_4kib_each", |b| {
            b.iter_custom(|iters| {
                rt.block_on(async {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let start = Instant::now();
                        let mut tasks = JoinSet::new();
                        for index in 0..concurrency {
                            let engine = engine.clone();
                            let pool = pool.clone();
                            let target = target.clone();
                            let payload = payload.clone();
                            let tag = tag.clone();
                            let source = SocketAddr::from((
                                [127, 0, 0, 1],
                                41000u16 + index as u16,
                            ));
                            tasks.spawn(async move {
                                run_bench_flow(engine, pool, target, payload, source, tag).await
                            });
                        }
                        while let Some(result) = tasks.join_next().await {
                            result
                                .expect("flow task panicked")
                                .expect("benchmark flow failed");
                        }
                        total += start.elapsed();
                    }
                    total
                })
            });
        });
        group.finish();
    }
    echo_task.abort();
}

fn bench_memory_usage(c: &mut Criterion) {
    report_live_connection_memory();

    let manager = ConnectionManager::new(CONNECTION_LIMIT);
    let tag: Arc<str> = BENCH_TAG.into();
    let source: SocketAddr = "127.0.0.1:42000".parse().expect("source");
    let mut group = c.benchmark_group("memory_usage");
    configure_group(&mut group);
    group.bench_function("connection_tracking_register_drop", |b| {
        b.iter(|| {
            let guard = manager.register(tag.clone(), source).expect("register connection");
            black_box(guard.id);
            drop(guard);
        });
    });
    group.finish();
}

fn rss_bytes() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// Measures resident memory added by live connection tracking records.
/// The number is informational; timing is benchmarked above.
fn report_live_connection_memory() {
    const LIVE: usize = 20_000;
    let Some(before) = rss_bytes() else {
        return;
    };
    let manager = ConnectionManager::new(LIVE);
    let tag: Arc<str> = BENCH_TAG.into();
    let mut guards = Vec::with_capacity(LIVE);
    for index in 0..LIVE {
        let source = SocketAddr::from(([127, 0, 0, 1], 10000 + (index % 50000) as u16));
        guards.push(manager.register(tag.clone(), source).expect("register live connection"));
    }
    let after = rss_bytes().unwrap_or(before);
    let delta = after.saturating_sub(before);
    eprintln!(
        "memory_usage: {LIVE} live tracked connections RSS delta = {delta} bytes (~{} bytes/connection)",
        delta / LIVE
    );
    drop(guards);
    drop(manager);
}

fn bench_multiplexing(c: &mut Criterion) {
    let rt = runtime();
    let (client, server) = rt.block_on(async {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let config = MuxConfig::default();
        let client = MuxSession::client(a, config.clone()).expect("mux client");
        let server = MuxSession::server(b, config).expect("mux server");
        (client, server)
    });
    let server = Arc::new(server);
    let server_for_echo = server.clone();
    let echo_task = rt.spawn(async move {
        loop {
            let Ok(stream) = server_for_echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    let payload = vec![0xa5u8; 1024];

    let mut group = c.benchmark_group("multiplexing");
    configure_group(&mut group);
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("mux_stream_roundtrip_1kib", |b| {
        b.iter_custom(|iters| {
            rt.block_on(async {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let start = Instant::now();
                    let stream = client.open_stream().await.expect("open mux stream");
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    writer.write_all(&payload).await.expect("mux write");
                    writer.shutdown().await.expect("mux shutdown");
                    let mut got = Vec::with_capacity(payload.len());
                    reader.read_to_end(&mut got).await.expect("mux read");
                    total += start.elapsed();
                    assert_eq!(got, payload);
                }
                total
            })
        });
    });
    group.finish();
    client.close();
    server.close();
    echo_task.abort();
}

fn bench_routing_decisions(c: &mut Criterion) {
    let router = StaticRouter::new("direct");
    let destination = Destination::from(SocketAddr::from(([127, 0, 0, 1], 443)));
    let source: SocketAddr = "127.0.0.1:43000".parse().expect("source");
    let request = RouteRequest {
        inbound_tag: BENCH_TAG,
        source,
        destination: &destination,
        network: Network::Tcp,
        user: Some("bench"),
    };

    let mut group = c.benchmark_group("routing_decisions");
    configure_group(&mut group);
    group.bench_function("static_router_route", |b| {
        b.iter_custom(|iters| {
            let start = Instant::now();
            for _ in 0..iters {
                black_box(router.route(black_box(&request)));
            }
            start.elapsed()
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_tcp_forwarding,
    bench_udp_forwarding,
    bench_protocol_handshakes,
    bench_connection_establishment,
    bench_concurrent_connections,
    bench_memory_usage,
    bench_multiplexing,
    bench_routing_decisions,
);
criterion_main!(benches);
