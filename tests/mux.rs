use std::sync::Arc;
use std::time::{Duration, Instant};

use frozen_proxy::mux::{MuxConfig, MuxHealth, MuxSession, MuxSupport, MuxTransportKind};
use frozen_proxy::transport::{
    ClientFramingConfig, ClientSecurityConfig, ClientTransport, ServerTransport,
};
use frozen_proxy::transport::httpupgrade::HttpUpgradeClientConfig;
use frozen_proxy::transport::grpc::{GrpcClientConfig, H2ClientConfig};
use frozen_proxy::transport::websocket::WsClientConfig;
use frozen_proxy::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

async fn wait_until<F: FnMut() -> bool>(limit: Duration, mut condition: F) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    condition()
}

fn spawn_echo_server(session: Arc<MuxSession>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match session.accept().await {
                Ok(stream) => {
                    tokio::spawn(async move {
                        let (mut reader, mut writer) = tokio::io::split(stream);
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        let _ = writer.shutdown().await;
                    });
                }
                Err(_) => break,
            }
        }
    })
}

fn pair(config: MuxConfig) -> (MuxSession, MuxSession) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = MuxSession::client(a, config.clone()).unwrap();
    let server = MuxSession::server(b, config).unwrap();
    (client, server)
}

#[tokio::test]
async fn concurrent_streams_transfer_large_payload_with_lifecycle_stats() {
    let (client, server) = pair(MuxConfig::default());
    let server = Arc::new(server);
    let echo = spawn_echo_server(server.clone());

    let payload: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    let mut tasks = Vec::new();
    for index in 0..6u32 {
        let client_ref = &client;
        let payload = payload.clone();
        tasks.push(async move {
            let stream = client_ref.open_stream().await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut data = payload;
            data.extend_from_slice(&index.to_le_bytes());
            let write = async {
                writer.write_all(&data).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let read = async {
                let mut back = Vec::new();
                reader.read_to_end(&mut back).await.unwrap();
                back
            };
            let ((), back) = tokio::join!(write, read);
            assert_eq!(back, data);
        });
    }
    timeout(Duration::from_secs(20), futures_util::future::join_all(tasks)).await.unwrap();

    let stats = client.stats();
    assert_eq!(stats.opened_streams, 6);
    assert_eq!(stats.active_streams, 0, "streams must release their slots when dropped");
    assert!(client.health().is_healthy());
    let server_stats = server.stats();
    assert_eq!(server_stats.accepted_streams, 6);
    assert!(wait_until(Duration::from_secs(2), || server.stats().active_streams == 0).await);

    client.close();
    server.close();
    let _ = echo.await;
}

#[tokio::test]
async fn stream_count_limit_is_enforced_without_killing_other_streams() {
    let client_config = MuxConfig { max_streams: 3, ..Default::default() };
    let server_config = MuxConfig { max_streams: 8, ..Default::default() };
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = MuxSession::client(a, client_config).unwrap();
    let server = Arc::new(MuxSession::server(b, server_config).unwrap());
    let echo = spawn_echo_server(server.clone());

    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(client.open_stream().await.unwrap());
    }
    let err = match client.open_stream().await {
        Ok(_) => panic!("fourth stream must be rejected by max_streams=3"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::Limit(_)), "unexpected error: {err:?}");

    // Existing streams still work while the connection is at its limit.
    streams[0].write_all(b"still works").await.unwrap();
    streams[0].shutdown().await.unwrap();
    let mut buf = vec![0u8; 11];
    streams[0].read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"still works");
    drop(streams.remove(0));

    // Once a stream is released and the reset is processed, a new stream fits.
    let mut opened = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match client.open_stream().await {
            Ok(stream) => {
                opened = Some(stream);
                break;
            }
            Err(Error::Limit(_)) => tokio::time::sleep(Duration::from_millis(10)).await,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    let mut fresh = opened.expect("slot must be reusable after dropping a stream");
    fresh.write_all(b"fresh").await.unwrap();
    fresh.shutdown().await.unwrap();
    let mut back = Vec::new();
    fresh.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"fresh");
    assert!(client.health().is_healthy());

    for mut stream in streams {
        stream.cancel();
    }
    client.close();
    server.close();
    let _ = echo.await;
}

#[tokio::test]
async fn cancelled_stream_does_not_disturb_session_or_sibling() {
    let (client, server) = pair(MuxConfig::default());
    let server = Arc::new(server);
    let echo = spawn_echo_server(server.clone());

    let mut first = client.open_stream().await.unwrap();
    let mut second = client.open_stream().await.unwrap();

    first.write_all(b"first").await.unwrap();
    first.shutdown().await.unwrap();
    let mut back = Vec::new();
    first.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"first");

    second.write_all(b"half written").await.unwrap();
    second.cancel();
    assert!(second.is_closed());
    assert!(second.write_all(b"more").await.is_err());
    let mut buf = [0u8; 4];
    assert!(matches!(second.read(&mut buf).await, Ok(0) | Err(_)));
    assert_eq!(client.stats().cancelled_streams, 1);

    // Sibling and later streams remain fully functional.
    let mut third = client.open_stream().await.unwrap();
    third.write_all(b"third").await.unwrap();
    third.shutdown().await.unwrap();
    let mut back = Vec::new();
    third.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"third");
    assert!(client.health().is_healthy());
    assert_eq!(client.stats().active_streams, 2);

    drop(first);
    drop(third);
    client.close();
    server.close();
    let _ = echo.await;
}

#[tokio::test]
async fn accept_backlog_rejects_excess_streams_but_queued_stream_works() {
    let client_config = MuxConfig { max_streams: 32, ..Default::default() };
    let server_config = MuxConfig { accept_backlog: 1, max_streams: 32, ..Default::default() };
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = MuxSession::client(a, client_config).unwrap();
    let server = MuxSession::server(b, server_config).unwrap();

    let mut client_streams = Vec::new();
    for _ in 0..4 {
        let mut stream = client.open_stream().await.unwrap();
        // Yamux emits the SYN on the first write, which materializes the stream
        // at the server even before the application accepts it.
        stream.write_all(b"x").await.unwrap();
        client_streams.push(stream);
    }
    assert!(
        wait_until(Duration::from_secs(2), || server.stats().rejected_streams == 3).await,
        "server should reject streams beyond accept_backlog=1, stats={:?}",
        server.stats()
    );
    assert_eq!(server.stats().accepted_streams, 1);
    assert_eq!(server.stats().accepted_streams + server.stats().rejected_streams, 4);

    // The one stream that fit in the backlog is delivered and still works.
    let mut accepted = timeout(Duration::from_secs(2), server.accept()).await.unwrap().unwrap();
    accepted.write_all(b"queued").await.unwrap();
    accepted.shutdown().await.unwrap();

    let mut got = None;
    for stream in client_streams.iter_mut() {
        let mut buf = [0u8; 6];
        if timeout(Duration::from_millis(200), stream.read_exact(&mut buf)).await.is_ok_and(|r| r.is_ok()) {
            got = Some(buf);
            break;
        }
    }
    assert_eq!(got, Some(*b"queued"));
    assert!(client.health().is_healthy());

    client.close();
    server.close();
}

#[tokio::test]
async fn unhealthy_peer_is_detected_by_health_timeout() {
    let config = MuxConfig {
        health_interval: Duration::from_millis(50),
        health_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let (a, peer) = tokio::io::duplex(64 * 1024);
    let session = MuxSession::client(a, config).unwrap();
    // Keep the other end alive but never read or respond to Yamux ping frames.
    let _peer = peer;
    assert!(wait_until(Duration::from_secs(3), || !session.health().is_healthy()).await);
    match session.health() {
        MuxHealth::Closed(reason) => assert!(reason.contains("health timeout"), "reason: {reason}"),
        MuxHealth::Healthy => panic!("must be closed"),
    }
    let err = session.open_stream().await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "unexpected error: {err:?}");
}

#[tokio::test]
async fn healthy_idle_session_is_not_closed_by_health_ticker() {
    let config = MuxConfig {
        health_interval: Duration::from_millis(10),
        health_timeout: Duration::from_secs(30),
        ..Default::default()
    };
    let (client, server) = pair(config);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(client.health().is_healthy());
    assert!(server.health().is_healthy());
    // A simple round trip still works after the ticker has run.
    let mut stream = client.open_stream().await.unwrap();
    let accept = tokio::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.shutdown().await.unwrap();
        server
    });
    stream.write_all(b"hi").await.unwrap();
    let mut back = [0u8; 2];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hi");
    let server = accept.await.unwrap();
    client.close();
    server.close();
}

#[tokio::test]
async fn closing_session_fails_waiting_accept_and_is_reported() {
    let (client, server) = pair(MuxConfig::default());
    let waiting = tokio::spawn(async move { server.accept().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.close();
    // Dropping the client also closes the transport; the server detects it.
    let result = timeout(Duration::from_secs(2), waiting).await.unwrap().unwrap();
    assert!(result.is_err(), "accept must fail after the session closes");
}

#[tokio::test]
async fn transports_report_mux_policy_and_enforce_it() {
    assert_eq!(MuxSupport::for_transport(MuxTransportKind::TcpRaw), MuxSupport::Supported);
    assert_eq!(MuxSupport::for_transport(MuxTransportKind::Tls), MuxSupport::Supported);
    assert_eq!(MuxSupport::for_transport(MuxTransportKind::Reality), MuxSupport::Supported);
    for kind in [
        MuxTransportKind::WebSocket,
        MuxTransportKind::HttpUpgrade,
        MuxTransportKind::Grpc,
        MuxTransportKind::Http2,
        MuxTransportKind::Quic,
        MuxTransportKind::Udp,
    ] {
        let support = MuxSupport::for_transport(kind);
        assert!(!support.is_supported(), "{kind:?} must not allow nested mux");
        assert!(support.reason().is_some());
        assert!(matches!(support.ensure(), Err(Error::Unsupported(_))));
    }

    let plain = ClientTransport::plain();
    assert_eq!(plain.transport_kind(), MuxTransportKind::TcpRaw);
    assert!(plain.mux_support().is_supported());
    let plain_server = ServerTransport::plain();
    assert_eq!(plain_server.transport_kind(), MuxTransportKind::TcpRaw);
    assert!(plain_server.mux_support().is_supported());

    let (ws_side, _) = tokio::io::duplex(1024);
    let ws = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::WebSocket(WsClientConfig::default()),
    )
    .unwrap();
    assert_eq!(ws.transport_kind(), MuxTransportKind::WebSocket);
    assert!(matches!(ws.open_mux_session(ws_side, MuxConfig::default()), Err(Error::Unsupported(_))));

    let upgrades = [
        ClientFramingConfig::HttpUpgrade(HttpUpgradeClientConfig::default()),
        ClientFramingConfig::Grpc(GrpcClientConfig::default()),
        ClientFramingConfig::Http2(H2ClientConfig::default()),
    ];
    for framing in upgrades {
        let transport = ClientTransport::new(ClientSecurityConfig::None, framing).unwrap();
        assert!(!transport.mux_support().is_supported());
        assert!(transport.mux_support().reason().is_some());
    }

    // The transport helpers actually build a working session on raw TCP streams.
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = plain.open_mux_session(a, MuxConfig::default()).unwrap();
    let server = plain_server.accept_mux_session(b, MuxConfig::default()).unwrap();
    let (tx, rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        tx.send(buf).unwrap();
        stream.write_all(b"pong").await.unwrap();
        stream.shutdown().await.unwrap();
        server
    });
    let mut stream = client.open_stream().await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    assert_eq!(rx.await.unwrap(), *b"ping");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    let server = server_task.await.unwrap();
    client.close();
    server.close();
}

#[test]
fn mux_config_validation_and_minimum_window_clamping() {
    let default = MuxConfig::default();
    default.validate().unwrap();

    for bad in [
        MuxConfig { max_streams: 0, ..Default::default() },
        MuxConfig { max_streams: 4097, ..Default::default() },
        MuxConfig { receive_window: 0, ..Default::default() },
        MuxConfig { split_send_size: 0, ..Default::default() },
        MuxConfig { accept_backlog: 0, ..Default::default() },
        MuxConfig { open_backlog: 0, ..Default::default() },
        MuxConfig { open_timeout: Duration::ZERO, ..Default::default() },
        MuxConfig { health_interval: Duration::ZERO, ..Default::default() },
        MuxConfig { health_timeout: Duration::ZERO, ..Default::default() },
        MuxConfig {
            health_interval: Duration::from_secs(5),
            health_timeout: Duration::from_secs(1),
            ..Default::default()
        },
    ] {
        assert!(matches!(bad.validate(), Err(Error::InvalidConfig(_))), "should reject {bad:?}");
    }

    // A window smaller than max_streams * 256 KiB is raised rather than panicking.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let (a, b) = tokio::io::duplex(1024);
        let config = MuxConfig { max_streams: 4, receive_window: 1, ..Default::default() };
        let client = MuxSession::client(a, config.clone()).unwrap();
        let server = MuxSession::server(b, config).unwrap();
        client.close();
        server.close();
    });
}
