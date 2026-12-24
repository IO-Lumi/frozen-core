use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use frozen_proxy::auth::Secret;
use frozen_proxy::inbound::tuic::{TuicInbound, TuicServerConfig, TuicUser};
use frozen_proxy::inbound::InboundManager;
use frozen_proxy::outbound::{Direct, Outbound, SystemResolver, TuicOutbound, TuicOutboundConfig};
use frozen_proxy::protocol::tuic::{
    auth_token, build_auth_request, encode_packet_message, TuicUuid, UdpMessage, COMMAND_AUTHENTICATE,
    HEARTBEAT_MESSAGE, VERSION,
};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::transport::quic::{build_quic_client_config_with_alpn, QuicOptions};
use frozen_proxy::transport::tls::{RootCertificates, TlsClientConfig, TlsServerConfig};
use frozen_proxy::{Destination, Engine, EngineConfig};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

struct Pki {
    ca_der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
}

fn new_pki() -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "TUIC Test CA");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut params = CertificateParams::new(vec!["proxy.test".to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, "proxy.test");
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();
    Pki { ca_der, cert_pem: cert.pem(), key_pem: key.serialize_pem() }
}

fn new_uuid() -> String {
    let bytes: [u8; 16] = rand::random();
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn rand_password() -> String {
    format!("pw-{:016x}", rand::random::<u64>())
}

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

fn server_tls(pki: &Pki) -> TlsServerConfig {
    TlsServerConfig::new(pki.cert_pem.clone(), pki.key_pem.clone().into_bytes())
}

fn client_tls(pki: &Pki) -> TlsClientConfig {
    TlsClientConfig::new("proxy.test").roots(RootCertificates::Custom(vec![pki.ca_der.clone()]))
}

fn listen_addr(destination: &Destination) -> SocketAddr {
    match &destination.host {
        frozen_proxy::Host::Ip(ip) => SocketAddr::new(*ip, destination.port),
        _ => panic!("expected IP destination"),
    }
}

async fn start_server(
    pki: &Pki,
    user: &str,
    uuid: &str,
    password: &str,
    udp_enabled: bool,
    udp_idle: Duration,
    auth_timeout: Duration,
) -> (Arc<Engine>, Destination) {
    let router = Arc::new(StaticRouter::new("direct"));
    let mut config = EngineConfig::default();
    config.udp.idle_timeout = udp_idle;
    let engine = Engine::new(config, router);
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    let tuic = TuicServerConfig::new(vec![TuicUser::new(user, uuid, password.as_bytes()).unwrap()], server_tls(pki))
        .udp_enabled(udp_enabled)
        .auth_timeout(auth_timeout);
    let inbound = Arc::new(TuicInbound::new(tuic).unwrap());
    let info = engine
        .inbounds
        .start_quic(&engine, "tuic-in", "127.0.0.1:0".parse().unwrap(), inbound)
        .await
        .unwrap();
    (engine, Destination::from(info.listen))
}

fn client_engine(
    pki: &Pki,
    server: Destination,
    uuid: &str,
    password: &str,
    udp: bool,
    udp_stream: bool,
    timeout_ms: u64,
) -> Arc<Engine> {
    let router = Arc::new(StaticRouter::new("tuic"));
    let engine = Engine::new(EngineConfig::default(), router);
    let mut config = TuicOutboundConfig::new(server, uuid, password.as_bytes())
        .unwrap()
        .tls(client_tls(pki))
        .udp(udp)
        .udp_over_stream(udp_stream);
    config.timeout = Duration::from_millis(timeout_ms);
    let outbound = TuicOutbound::new("tuic", config, Arc::new(SystemResolver)).unwrap();
    engine.outbounds.add(Arc::new(outbound)).unwrap();
    engine
}

fn outbound(engine: &Engine) -> Arc<dyn Outbound> {
    engine.outbounds.get("tuic").unwrap().outbound
}

async fn tcp_roundtrip(pki: &Pki, server_addr: Destination, uuid: &str, password: &str, target: SocketAddr) {
    let engine = client_engine(pki, server_addr, uuid, password, true, false, 5000);
    let ob = outbound(&engine);
    let dest = Destination::from(target);
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();

    // Two concurrent streams share one authenticated QUIC connection.
    let first = ob.connect_tcp(&dest);
    let second = ob.connect_tcp(&dest);
    let (mut a, mut b) = timeout(Duration::from_secs(8), async { tokio::try_join!(first, second) })
        .await
        .unwrap()
        .unwrap();

    let (r1, r2) = tokio::join!(
        async {
            a.write_all(&payload).await.unwrap();
            a.shutdown().await.unwrap();
            let mut back = Vec::new();
            a.read_to_end(&mut back).await.unwrap();
            back
        },
        async {
            b.write_all(b"second stream").await.unwrap();
            b.shutdown().await.unwrap();
            let mut back = Vec::new();
            b.read_to_end(&mut back).await.unwrap();
            back
        }
    );
    assert_eq!(r1, payload);
    assert_eq!(r2, b"second stream");
    drop(a);
    drop(b);
    engine.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn tcp_roundtrip_and_shared_connection() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    tcp_roundtrip(&pki, addr, &uuid, &password, target).await;
    server.shutdown(Duration::from_millis(200)).await;
}

async fn udp_roundtrip(pki: &Pki, server_addr: Destination, uuid: &str, password: &str, target: SocketAddr) {
    let engine = client_engine(pki, server_addr, uuid, password, true, false, 5000);
    let ob = outbound(&engine);
    let socket = timeout(Duration::from_secs(5), ob.bind_udp()).await.unwrap().unwrap();
    let second = timeout(Duration::from_secs(5), ob.bind_udp()).await.unwrap().unwrap();
    let dest = Destination::from(target);

    for payload in [b"ping".to_vec(), vec![7u8; 4000], (0..2500u32).map(|i| (i % 199) as u8).collect()] {
        socket.send_to(&payload, &dest).await.unwrap();
        let mut buf = vec![0u8; 8192];
        let (n, peer) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], &payload[..]);
        assert_eq!(peer, dest);
    }
    second.send_to(b"other session", &dest).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, peer) = timeout(Duration::from_secs(5), second.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"other session");
    assert_eq!(peer, dest);
    drop(socket);
    drop(second);
    engine.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_roundtrip_fragmented() {
    let pki = new_pki();
    let target = udp_echo().await;
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    udp_roundtrip(&pki, addr, &uuid, &password, target).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_roundtrip_over_streams() {
    let pki = new_pki();
    let target = udp_echo().await;
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    let engine = client_engine(&pki, addr, &uuid, &password, true, true, 5000);
    let socket = timeout(Duration::from_secs(5), outbound(&engine).bind_udp()).await.unwrap().unwrap();
    let dest = Destination::from(target);
    for payload in [b"stream-one".to_vec(), vec![9u8; 3000]] {
        socket.send_to(&payload, &dest).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, peer) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], &payload[..]);
        assert_eq!(peer, dest);
    }
    drop(socket);
    engine.shutdown(Duration::from_millis(200)).await;
    server.shutdown(Duration::from_millis(200)).await;
}

async fn raw_connection(pki: &Pki, addr: SocketAddr) -> (quinn::Endpoint, quinn::Connection) {
    let cfg = build_quic_client_config_with_alpn(&client_tls(pki), &QuicOptions::default(), None).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = endpoint.connect_with(cfg, addr, "proxy.test").unwrap();
    let conn = timeout(Duration::from_secs(5), connecting).await.unwrap().unwrap();
    (endpoint, conn)
}

async fn send_auth(conn: &quinn::Connection, uuid: &TuicUuid, password: &Secret) {
    let token = auth_token(conn, uuid, password).unwrap();
    let request = build_auth_request(uuid, &token);
    let mut send = conn.open_uni().await.unwrap();
    send.write_all(&request).await.unwrap();
    send.finish().unwrap();
}

#[tokio::test]
async fn raw_quic_auth_failures_and_malformed_traffic_close_connection() {
    let pki = new_pki();
    let uuid_str = new_uuid();
    let uuid = TuicUuid::parse(&uuid_str).unwrap();
    let password = rand_password();
    let (server, addr_dest) = start_server(&pki, "alice", &uuid_str, &password, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    let addr = listen_addr(&addr_dest);

    // Wrong UUID closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    let other_uuid = TuicUuid::parse(&new_uuid()).unwrap();
    send_auth(&conn, &other_uuid, &Secret::new(password.as_bytes().to_vec())).await;
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Wrong password token closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    send_auth(&conn, &uuid, &Secret::new(b"wrong-password".to_vec())).await;
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Malformed auth stream (truncated payload) closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    let mut send = conn.open_uni().await.unwrap();
    send.write_all(&[VERSION, COMMAND_AUTHENTICATE, 1, 2, 3]).await.unwrap();
    send.finish().unwrap();
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Authenticating twice closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    send_auth(&conn, &uuid, &Secret::new(password.as_bytes().to_vec())).await;
    send_auth(&conn, &uuid, &Secret::new(password.as_bytes().to_vec())).await;
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Unknown unidirectional command after authentication closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    send_auth(&conn, &uuid, &Secret::new(password.as_bytes().to_vec())).await;
    let mut send = conn.open_uni().await.unwrap();
    send.write_all(&[VERSION, 0x09]).await.unwrap();
    send.finish().unwrap();
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Malformed datagram packet after authentication closes the connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    send_auth(&conn, &uuid, &Secret::new(password.as_bytes().to_vec())).await;
    // Give the server a moment to process authentication before the datagram.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let bad = [VERSION, 0x02, 0, 1];
    conn.send_datagram(bytes::Bytes::copy_from_slice(&bad)).unwrap();
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    drop(endpoint);

    // Heartbeat datagrams are accepted and ignored on an authenticated connection.
    let (endpoint, conn) = raw_connection(&pki, addr).await;
    send_auth(&conn, &uuid, &Secret::new(password.as_bytes().to_vec())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    conn.send_datagram(bytes::Bytes::from_static(&HEARTBEAT_MESSAGE)).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(conn.close_reason().is_none(), "heartbeat must not close the connection");
    conn.close(quinn::VarInt::from_u32(0), b"done");
    drop(endpoint);

    // A valid full client still works after the malformed traffic.
    let target = echo_after_eof().await;
    tcp_roundtrip(&pki, addr_dest, &uuid_str, &password, target).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn auth_timeout_closes_idle_connection() {
    let pki = new_pki();
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr_dest) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(5), Duration::from_millis(150)).await;
    let (endpoint, conn) = raw_connection(&pki, listen_addr(&addr_dest)).await;
    let start = Instant::now();
    timeout(Duration::from_secs(2), conn.closed()).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(100), "connection must not close before auth timeout");
    drop(endpoint);
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn wrong_credentials_do_not_echo_and_server_recovers() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    let dest = Destination::from(target);

    let wrong_uuid = new_uuid();
    for (u, p) in [(&wrong_uuid, &password), (&uuid, &"wrong-password".to_string())] {
        let bad = client_engine(&pki, addr.clone(), u, p, true, false, 1000);
        if let Ok(mut stream) = timeout(Duration::from_secs(3), outbound(&bad).connect_tcp(&dest)).await.unwrap_or(Err(frozen_proxy::Error::Timeout("connect"))) {
            let _ = stream.write_all(b"must-not-echo").await;
            let _ = stream.shutdown().await;
            let mut back = Vec::new();
            let read = timeout(Duration::from_secs(1), stream.read_to_end(&mut back)).await;
            match read {
                Ok(Ok(_)) => assert!(back.is_empty(), "wrong credentials must not echo data"),
                Ok(Err(_)) | Err(_) => {}
            }
        }
        bad.shutdown(Duration::from_millis(100)).await;
    }

    // Valid credentials still work and share the server after failed attempts.
    tcp_roundtrip(&pki, addr, &uuid, &password, target).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_is_not_exposed_when_disabled() {
    let pki = new_pki();
    let target = udp_echo().await;
    let uuid = new_uuid();
    let password = rand_password();

    // Server disabled UDP: no reply, and no relay session should be opened.
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, false, Duration::from_millis(200), Duration::from_secs(3)).await;
    let engine = client_engine(&pki, addr, &uuid, &password, true, false, 2000);
    let socket = outbound(&engine).bind_udp().await.unwrap();
    socket.send_to(b"dropped", &Destination::from(target)).await.unwrap();
    let mut buf = [0u8; 64];
    let result = timeout(Duration::from_millis(500), socket.recv_from(&mut buf)).await;
    assert!(result.is_err(), "server with UDP disabled must not reply");
    assert_eq!(server.udp.active(), 0);
    drop(socket);
    engine.shutdown(Duration::from_millis(100)).await;
    server.shutdown(Duration::from_millis(200)).await;

    // Client with UDP disabled: bind_udp is unsupported.
    let uuid2 = new_uuid();
    let password2 = rand_password();
    let (server2, addr2) = start_server(&pki, "alice", &uuid2, &password2, true, Duration::from_secs(5), Duration::from_secs(3)).await;
    let engine2 = client_engine(&pki, addr2, &uuid2, &password2, false, false, 2000);
    let err = match outbound(&engine2).bind_udp().await {
        Ok(_) => panic!("UDP must not be exposed when disabled"),
        Err(e) => e,
    };
    assert!(matches!(err, frozen_proxy::Error::Unsupported(_)), "unexpected error: {err:?}");
    engine2.shutdown(Duration::from_millis(100)).await;
    server2.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn dissociate_closes_server_session_before_idle_expiry() {
    let pki = new_pki();
    let target = udp_echo().await;
    let uuid = new_uuid();
    let password = rand_password();
    let (server, addr) = start_server(&pki, "alice", &uuid, &password, true, Duration::from_secs(30), Duration::from_secs(3)).await;
    let engine = client_engine(&pki, addr, &uuid, &password, true, false, 5000);
    let socket = outbound(&engine).bind_udp().await.unwrap();
    let dest = Destination::from(target);
    socket.send_to(b"hello", &dest).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"hello");
    assert_eq!(server.udp.active(), 1);

    drop(socket);
    let deadline = Instant::now() + Duration::from_secs(2);
    while server.udp.active() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.udp.active(), 0, "Dissociate must close the server UDP session before idle expiry");
    engine.shutdown(Duration::from_millis(100)).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_packet_codec_is_used_on_wire() {
    // Verify the helper encoding stays consistent with the server-facing message shape.
    let message = UdpMessage {
        session_id: 7,
        packet_id: 8,
        fragment_total: 1,
        fragment_id: 0,
        destination: Some(Destination::from("127.0.0.1:53".parse::<SocketAddr>().unwrap())),
        payload: b"x".to_vec(),
    };
    let encoded = encode_packet_message(&message).unwrap();
    assert_eq!(&encoded[..2], &[VERSION, 0x02]);
}

#[test]
fn secrets_and_uuid_are_redacted_from_debug() {
    let pki = new_pki();
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let password = "top-secret-password";
    let server = TuicServerConfig::new(
        vec![TuicUser::new("alice", uuid, password.as_bytes()).unwrap()],
        server_tls(&pki),
    );
    let debug = format!("{server:?}");
    assert!(!debug.contains(password));
    assert!(!debug.contains(uuid));

    let outbound = TuicOutboundConfig::new(
        Destination::from("127.0.0.1:443".parse::<SocketAddr>().unwrap()),
        uuid,
        b"top-secret-outbound".to_vec(),
    )
    .unwrap();
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("top-secret-outbound"));
    assert!(!debug.contains(uuid));
    let _ = InboundManager::default();
}

#[test]
fn configuration_validation_rejects_bad_values() {
    let pki = new_pki();
    let uuid = new_uuid();
    let bad_uuid = TuicUuid::parse(&uuid).unwrap();

    assert!(TuicUser::new("alice", "not-a-uuid", b"pw".to_vec()).is_err());
    assert!(TuicServerConfig::new(vec![TuicUser::new("alice", &uuid, Vec::new()).unwrap()], server_tls(&pki))
        .clone()
        .auth_timeout(Duration::ZERO)
        .heartbeat(Duration::from_secs(1))
        .validate_for_test()
        .is_err());
    assert!(TuicServerConfig::new(
        vec![
            TuicUser::new("alice", &uuid, b"a".to_vec()).unwrap(),
            TuicUser::new("bob", &uuid, b"b".to_vec()).unwrap(),
        ],
        server_tls(&pki)
    )
    .validate_for_test()
    .is_err());
    assert!(TuicServerConfig::new(vec![TuicUser::new("alice", &uuid, b"pw".to_vec()).unwrap()], server_tls(&pki))
        .udp_enabled(true)
        .max_udp_sessions(0)
        .validate_for_test()
        .is_err());
    assert!(TuicServerConfig::new(vec![TuicUser::new("alice", &uuid, b"pw".to_vec()).unwrap()], server_tls(&pki))
        .max_datagram_size(0)
        .validate_for_test()
        .is_err());

    let server = Destination::from("127.0.0.1:443".parse::<SocketAddr>().unwrap());
    assert!(TuicOutboundConfig::new(server.clone(), uuid.clone(), Vec::new()).unwrap().validate().is_err());
    let bad = TuicOutboundConfig::new(server.clone(), uuid.clone(), b"pw".to_vec()).unwrap().timeout(Duration::ZERO);
    assert!(bad.validate().is_err());
    let bad = TuicOutboundConfig::new(server.clone(), uuid.clone(), b"pw".to_vec()).unwrap().heartbeat(Duration::ZERO);
    assert!(bad.validate().is_err());
    let bad = TuicOutboundConfig::new(server, uuid, b"pw".to_vec()).unwrap().max_datagram_size(0);
    assert!(bad.validate().is_err());
    assert!(TuicOutboundConfig::from_uuid(
        Destination::from("127.0.0.1:443".parse::<SocketAddr>().unwrap()),
        bad_uuid,
        b"pw".to_vec()
    )
    .validate()
    .is_ok());
}

trait ValidateForTest {
    fn validate_for_test(&self) -> frozen_proxy::Result<()>;
}

impl ValidateForTest for TuicServerConfig {
    fn validate_for_test(&self) -> frozen_proxy::Result<()> {
        let inbound = TuicInbound::new(self.clone());
        inbound?;
        Ok(())
    }
}

#[tokio::test]
#[ignore = "needs IPv6 loopback: cargo test -- --ignored"]
async fn tcp_roundtrip_ipv6_loopback() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let uuid = new_uuid();
    let password = rand_password();
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    drop(listener);
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = Engine::new(EngineConfig::default(), router);
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    let tuic = TuicServerConfig::new(vec![TuicUser::new("alice", &uuid, password.as_bytes()).unwrap()], server_tls(&pki));
    let inbound = Arc::new(TuicInbound::new(tuic).unwrap());
    let info = engine.inbounds.start_quic(&engine, "tuic-v6", listen, inbound).await.unwrap();
    tcp_roundtrip(&pki, Destination::from(info.listen), &uuid, &password, target).await;
    engine.shutdown(Duration::from_millis(200)).await;
}
