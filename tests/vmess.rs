use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use frozen_proxy::inbound::vmess::{VmessInbound, VmessServerConfig};
use frozen_proxy::outbound::{Direct, Outbound, SystemResolver, VmessOutbound, VmessOutboundConfig};
use frozen_proxy::protocol::vmess::{
    cmd_key, default_option, encode_request_plain, parse_uuid, response_key_iv, seal_request_header,
    VmessRequestHeader, VmessSecurity, CMD_TCP,
};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::{Destination, Engine, EngineConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const OTHER_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30812";

async fn echo_after_eof() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = s.read_to_end(&mut data).await;
                let _ = s.write_all(&data).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 65535];
        loop {
            let (n, from) = s.recv_from(&mut b).await.unwrap();
            let _ = s.send_to(&b[..n], from).await;
        }
    });
    addr
}

async fn start_server() -> (Arc<Engine>, Destination) {
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = Engine::new(EngineConfig::default(), router);
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    let inbound = Arc::new(VmessInbound::new(VmessServerConfig::single(UUID).unwrap()).unwrap());
    let info = engine
        .inbounds
        .start(&engine, "vmess-in", "127.0.0.1:0".parse().unwrap(), inbound)
        .await
        .unwrap();
    (engine, Destination::from(info.listen))
}

fn client(server: Destination, id: &str, security: VmessSecurity, auth_len: bool) -> Arc<Engine> {
    let router = Arc::new(StaticRouter::new("vmess"));
    let engine = Engine::new(EngineConfig::default(), router);
    let outbound = VmessOutbound::new(
        "vmess",
        VmessOutboundConfig::new(server, id, security).authenticated_length(auth_len),
        Arc::new(SystemResolver),
    )
    .unwrap();
    engine.outbounds.add(Arc::new(outbound)).unwrap();
    engine
}

fn outbound(engine: &Engine) -> Arc<dyn Outbound> {
    engine.outbounds.get("vmess").unwrap().outbound
}

#[tokio::test]
async fn tcp_roundtrip_with_half_close_all_modes() {
    let target = echo_after_eof().await;
    let (_server, server_addr) = start_server().await;
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();

    for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305, VmessSecurity::Auto] {
        for auth_len in [false, true] {
            let engine = client(server_addr.clone(), UUID, security, auth_len);
            let mut stream = timeout(
                Duration::from_secs(5),
                outbound(&engine).connect_tcp(&Destination::from(target)),
            )
            .await
            .unwrap()
            .unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut back = Vec::new();
            timeout(Duration::from_secs(5), stream.read_to_end(&mut back)).await.unwrap().unwrap();
            assert_eq!(back, payload, "security={security:?} auth_len={auth_len}");
            drop(stream);
            engine.shutdown(Duration::from_millis(200)).await;
        }
    }
    _server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_roundtrip_all_securities() {
    let target = udp_echo().await;
    let (server, server_addr) = start_server().await;
    for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305] {
        for auth_len in [false, true] {
            let engine = client(server_addr.clone(), UUID, security, auth_len);
            let socket = timeout(Duration::from_secs(5), outbound(&engine).bind_udp()).await.unwrap().unwrap();
            let dest = Destination::from(target);
            for payload in [b"ping".as_slice(), &vec![7u8; 4000]] {
                socket.send_to(payload, &dest).await.unwrap();
                let mut buf = vec![0u8; 8192];
                let (n, peer) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
                assert_eq!(&buf[..n], payload, "security={security:?} auth_len={auth_len}");
                assert_eq!(peer, dest);
            }
            drop(socket);
            tokio::time::sleep(Duration::from_millis(50)).await;
            engine.shutdown(Duration::from_millis(200)).await;
        }
    }
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn oversized_udp_datagram_is_rejected_locally() {
    let (_server, server_addr) = start_server().await;
    let engine = client(server_addr, UUID, VmessSecurity::Aes128Gcm, false);
    let socket = outbound(&engine).bind_udp().await.unwrap();
    let dest: Destination = "127.0.0.1:9".parse::<SocketAddr>().unwrap().into();
    let big = vec![0u8; 9000];
    assert!(socket.send_to(&big, &dest).await.is_err());
    // Even a rejected send must not poison the socket for a valid destination.
    let target = udp_echo().await;
    socket.send_to(b"ok", &Destination::from(target)).await.unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"ok");
    drop(socket);
    engine.shutdown(Duration::from_millis(200)).await;
    _server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn wrong_user_is_rejected_without_response_header() {
    let target = echo_after_eof().await;
    let (_server, server_addr) = start_server().await;
    let engine = client(server_addr, OTHER_UUID, VmessSecurity::Aes128Gcm, false);
    let mut stream = outbound(&engine).connect_tcp(&Destination::from(target)).await.unwrap();
    let _ = stream.write_all(b"hello").await;
    let mut buf = [0u8; 8];
    let read = timeout(Duration::from_secs(5), stream.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "bad credentials must not get data: {read:?}");
    drop(stream);
    engine.shutdown(Duration::from_millis(200)).await;
    _server.shutdown(Duration::from_millis(200)).await;
}

async fn read_result(stream: &mut TcpStream) -> std::io::Result<usize> {
    let mut buf = [0u8; 1];
    timeout(Duration::from_secs(5), stream.read(&mut buf)).await.unwrap()
}

#[tokio::test]
async fn auth_id_replay_and_duplicate_session_are_rejected() {
    let target = echo_after_eof().await;
    let (server, server_addr) = start_server().await;
    let listen: SocketAddr = match &server_addr.host {
        frozen_proxy::Host::Ip(ip) => SocketAddr::new(*ip, server_addr.port),
        _ => panic!("loopback must be an IP"),
    };
    let uuid = parse_uuid(UUID).unwrap();
    let ck = cmd_key(&uuid);

    let request = VmessRequestHeader {
        body_iv: [3u8; 16],
        body_key: [4u8; 16],
        response_header: 0x5a,
        option: default_option(false),
        security: VmessSecurity::Aes128Gcm,
        command: CMD_TCP,
        destination: Some(Destination::from(target)),
    };
    let plain = encode_request_plain(&request).unwrap();
    let wire = seal_request_header(&ck, &plain).unwrap();

    // First use is accepted and receives the 38-byte response header.
    let mut first = TcpStream::connect(listen).await.unwrap();
    first.write_all(&wire).await.unwrap();
    let mut response_header = [0u8; 38];
    timeout(Duration::from_secs(5), first.read_exact(&mut response_header)).await.unwrap().unwrap();
    drop(first);

    // Replaying the same AuthID is rejected before any response.
    let mut replay = TcpStream::connect(listen).await.unwrap();
    replay.write_all(&wire).await.unwrap();
    assert!(matches!(read_result(&mut replay).await, Ok(0) | Err(_)));
    drop(replay);

    // A fresh AuthID with the same body key/IV is rejected by session history.
    let duplicate = seal_request_header(&ck, &plain).unwrap();
    assert_ne!(duplicate, wire);
    let mut dup = TcpStream::connect(listen).await.unwrap();
    dup.write_all(&duplicate).await.unwrap();
    assert!(matches!(read_result(&mut dup).await, Ok(0) | Err(_)));
    drop(dup);

    // A fresh AuthID and fresh session still works, proving the server survived.
    let fresh_req = VmessRequestHeader {
        body_iv: [5u8; 16],
        body_key: [6u8; 16],
        response_header: 0x5b,
        option: default_option(false),
        security: VmessSecurity::Aes128Gcm,
        command: CMD_TCP,
        destination: Some(Destination::from(target)),
    };
    let fresh = seal_request_header(&ck, &encode_request_plain(&fresh_req).unwrap()).unwrap();
    let mut ok = TcpStream::connect(listen).await.unwrap();
    ok.write_all(&fresh).await.unwrap();
    let mut response_header = [0u8; 38];
    timeout(Duration::from_secs(5), ok.read_exact(&mut response_header)).await.unwrap().unwrap();
    drop(ok);

    // Sanity: response header keys derived from the request keys are non-zero.
    let (rk, riv) = response_key_iv(&request.body_key, &request.body_iv);
    assert_ne!(rk, [0u8; 16]);
    assert_ne!(riv, [0u8; 16]);

    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn malformed_traffic_does_not_break_server() {
    let target = echo_after_eof().await;
    let (server, server_addr) = start_server().await;
    let listen: SocketAddr = match &server_addr.host {
        frozen_proxy::Host::Ip(ip) => SocketAddr::new(*ip, server_addr.port),
        _ => panic!("loopback must be an IP"),
    };
    // Garbage, truncated auth id, and a header claiming an invalid length.
    for junk in [vec![0u8; 1], vec![0x55u8; 16], vec![0xaa; 64], [&[0u8; 16][..], &[0xff; 24][..]].concat()] {
        let mut s = TcpStream::connect(listen).await.unwrap();
        let _ = s.write_all(&junk).await;
        let _ = s.shutdown().await;
        let _ = read_result(&mut s).await;
    }
    // The server still accepts a genuine client.
    let engine = client(server_addr, UUID, VmessSecurity::Aes128Gcm, false);
    let mut stream = outbound(&engine).connect_tcp(&Destination::from(target)).await.unwrap();
    stream.write_all(b"alive").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, b"alive");
    drop(stream);
    engine.shutdown(Duration::from_millis(200)).await;
    server.shutdown(Duration::from_millis(200)).await;
}
