use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use frozen_proxy::inbound::hysteria2::{Hysteria2Inbound, Hysteria2ServerConfig, Hysteria2User};
use frozen_proxy::inbound::InboundManager;
use frozen_proxy::outbound::{Direct, Hysteria2Outbound, Hysteria2OutboundConfig, Outbound, SystemResolver};
use frozen_proxy::protocol::hysteria2::{
    auth_padding, build_auth_request, parse_auth_response, AuthRx, STATUS_AUTH_OK,
};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::transport::quic::{build_quic_client_config, QuicOptions};
use frozen_proxy::transport::tls::{RootCertificates, TlsClientConfig, TlsServerConfig};
use frozen_proxy::{Destination, Engine, EngineConfig};
use http::StatusCode;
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
    ca_params.distinguished_name.push(DnType::CommonName, "Hysteria2 Test CA");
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

async fn start_server(
    pki: &Pki,
    password: &str,
    obfs: Option<&str>,
    udp_enabled: bool,
    udp_idle: Duration,
) -> (Arc<Engine>, Destination) {
    let router = Arc::new(StaticRouter::new("direct"));
    let mut config = EngineConfig::default();
    config.udp.idle_timeout = udp_idle;
    let engine = Engine::new(config, router);
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    let mut hysteria = Hysteria2ServerConfig::new(
        vec![Hysteria2User::new("alice", password.as_bytes())],
        server_tls(pki),
    )
    .udp_enabled(udp_enabled);
    if let Some(secret) = obfs {
        hysteria = hysteria.obfs_password(secret.as_bytes());
    }
    let inbound = Arc::new(Hysteria2Inbound::new(hysteria).unwrap());
    let info = engine
        .inbounds
        .start_quic(&engine, "hy2-in", "127.0.0.1:0".parse().unwrap(), inbound)
        .await
        .unwrap();
    (engine, Destination::from(info.listen))
}

fn client_engine(
    pki: &Pki,
    server: Destination,
    password: &str,
    obfs: Option<&str>,
    timeout_ms: u64,
) -> Arc<Engine> {
    let router = Arc::new(StaticRouter::new("hy2"));
    let engine = Engine::new(EngineConfig::default(), router);
    let mut config = Hysteria2OutboundConfig::new(server, password.as_bytes())
        .tls(client_tls(pki));
    config.timeout = Duration::from_millis(timeout_ms);
    if let Some(secret) = obfs {
        config = config.obfs_password(secret.as_bytes());
    }
    let outbound = Hysteria2Outbound::new("hy2", config, Arc::new(SystemResolver)).unwrap();
    engine.outbounds.add(Arc::new(outbound)).unwrap();
    engine
}

fn outbound(engine: &Engine) -> Arc<dyn Outbound> {
    engine.outbounds.get("hy2").unwrap().outbound
}

#[tokio::test]
async fn tcp_roundtrip_and_shared_connection() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let (server, server_addr) = start_server(&pki, "s3cret-password", None, true, Duration::from_secs(5)).await;
    let engine = client_engine(&pki, server_addr, "s3cret-password", None, 5000);
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();

    // Two concurrent streams must share one authenticated QUIC connection.
    let hy2 = outbound(&engine);
    let dest = Destination::from(target);
    let first = hy2.connect_tcp(&dest);
    let second = hy2.connect_tcp(&dest);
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
    engine.shutdown(Duration::from_millis(300)).await;
    server.shutdown(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn udp_roundtrip_fragmented_and_sessions_expire() {
    let pki = new_pki();
    let target = udp_echo().await;
    let (server, server_addr) = start_server(&pki, "udp-password", None, true, Duration::from_millis(150)).await;
    let engine = client_engine(&pki, server_addr, "udp-password", None, 5000);
    let socket = timeout(Duration::from_secs(5), outbound(&engine).bind_udp()).await.unwrap().unwrap();
    let second = timeout(Duration::from_secs(5), outbound(&engine).bind_udp()).await.unwrap().unwrap();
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
    let (n, _) = timeout(Duration::from_secs(5), second.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"other session");

    // Outbound UDP sessions expire on the server and are cleaned up.
    drop(socket);
    drop(second);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(server.udp.active(), 0, "idle UDP sessions must expire");
    engine.shutdown(Duration::from_millis(200)).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn wrong_password_and_masquerade_do_not_crash_server() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let (server, server_addr) = start_server(&pki, "right-password", None, true, Duration::from_secs(5)).await;

    // Wrong password gets a masquerade 404, never access.
    let bad = client_engine(&pki, server_addr.clone(), "wrong-password", None, 1500);
    let err = match timeout(Duration::from_secs(5), outbound(&bad).connect_tcp(&Destination::from(target)))
        .await
        .unwrap()
    {
        Ok(_) => panic!("wrong password must not connect"),
        Err(e) => e,
    };
    assert!(matches!(err, frozen_proxy::Error::Auth), "unexpected error: {err:?}");
    bad.shutdown(Duration::from_millis(100)).await;

    // Random UDP packets are dropped cleanly.
    let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen: SocketAddr = match &server_addr.host {
        frozen_proxy::Host::Ip(ip) => SocketAddr::new(*ip, server_addr.port),
        _ => panic!(),
    };
    for junk in [b"short".as_slice(), &[0xffu8; 60], &vec![0u8; 1400]] {
        let _ = raw.send_to(junk, listen).await;
    }
    let _ = raw.send_to(&[0x44, 0x01, 0x80, 0, 0, 0, 0, 0, 0], listen).await;

    // The server still accepts a valid client afterwards.
    let good = client_engine(&pki, server_addr, "right-password", None, 5000);
    let mut stream = timeout(Duration::from_secs(5), outbound(&good).connect_tcp(&Destination::from(target)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"still alive").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, b"still alive");
    good.shutdown(Duration::from_millis(200)).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn raw_h3_auth_fallback_and_repeat_auth() {
    let pki = new_pki();
    let (server, server_addr) = start_server(&pki, "direct-password", None, true, Duration::from_secs(5)).await;
    let listen: SocketAddr = match &server_addr.host {
        frozen_proxy::Host::Ip(ip) => SocketAddr::new(*ip, server_addr.port),
        _ => panic!(),
    };
    let remote = Destination::from(listen);
    let quic_config = build_quic_client_config(&client_tls(&pki), &QuicOptions::default()).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connection = endpoint.connect_with(quic_config, listen, "proxy.test").unwrap().await.unwrap();
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection.clone())).await.unwrap();
    let driver_task = tokio::spawn(async move { let _ = driver.wait_idle().await; });

    // Wrong method / path gets the masquerade response.
    let req = http::Request::get("https://hysteria/not-auth").body(()).unwrap();
    let mut stream = send_request.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Wrong password also gets 404 and does not authenticate the connection.
    let bad_req = build_auth_request(&frozen_proxy::auth::Secret::new(b"bad".to_vec()), 0, &auth_padding()).unwrap();
    let mut stream = send_request.send_request(bad_req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Correct auth returns 233 and the advertised UDP flag / RX hint.
    let good_req = build_auth_request(
        &frozen_proxy::auth::Secret::new(b"direct-password".to_vec()),
        0,
        &auth_padding(),
    )
    .unwrap();
    let mut stream = send_request.send_request(good_req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status().as_u16(), STATUS_AUTH_OK);
    let auth = parse_auth_response(resp.headers());
    assert!(auth.udp_enabled);
    assert_eq!(auth.rx, AuthRx::Auto);

    // Repeated auth on an already authenticated connection also succeeds.
    let repeat = build_auth_request(&frozen_proxy::auth::Secret::new(b"bad".to_vec()), 0, &auth_padding()).unwrap();
    let mut stream = send_request.send_request(repeat).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status().as_u16(), STATUS_AUTH_OK);

    drop(send_request);
    let _ = timeout(Duration::from_millis(200), connection.closed()).await;
    driver_task.abort();
    let _ = remote;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn salamander_obfuscation_roundtrip_and_wrong_obfs_fails() {
    let pki = new_pki();
    let target = echo_after_eof().await;
    let (server, server_addr) = start_server(&pki, "obfs-secret-auth", Some("salamander-key"), true, Duration::from_secs(5)).await;

    // Without the shared obfuscation key the handshake must not complete.
    let plain = client_engine(&pki, server_addr.clone(), "obfs-secret-auth", None, 600);
    assert!(timeout(Duration::from_secs(3), outbound(&plain).connect_tcp(&Destination::from(target))).await.unwrap().is_err());
    plain.shutdown(Duration::from_millis(100)).await;

    let engine = client_engine(&pki, server_addr, "obfs-secret-auth", Some("salamander-key"), 5000);
    let udp_target = udp_echo().await;
    let mut stream = outbound(&engine).connect_tcp(&Destination::from(target)).await.unwrap();
    stream.write_all(b"obfuscated hello").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, b"obfuscated hello");
    let socket = outbound(&engine).bind_udp().await.unwrap();
    socket.send_to(b"obfs udp", &Destination::from(udp_target)).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"obfs udp");
    drop(socket);
    engine.shutdown(Duration::from_millis(200)).await;
    server.shutdown(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_disabled_by_server_is_not_exposed() {
    let pki = new_pki();
    let (_server, server_addr) = start_server(&pki, "no-udp-password", None, false, Duration::from_secs(5)).await;
    let engine = client_engine(&pki, server_addr, "no-udp-password", None, 5000);
    let err = match timeout(Duration::from_secs(5), outbound(&engine).bind_udp()).await.unwrap() {
        Ok(_) => panic!("UDP must not be exposed when the server disabled it"),
        Err(e) => e,
    };
    assert!(matches!(err, frozen_proxy::Error::Unsupported(_)), "unexpected error: {err:?}");
    engine.shutdown(Duration::from_millis(200)).await;
    _server.shutdown(Duration::from_millis(200)).await;
}

#[test]
fn secrets_are_redacted_from_debug() {
    let pki = new_pki();
    let server = Hysteria2ServerConfig::new(
        vec![Hysteria2User::new("alice", b"top-secret-password".to_vec())],
        server_tls(&pki),
    )
    .obfs_password(b"top-secret-obfs".to_vec());
    let debug = format!("{server:?}");
    assert!(!debug.contains("top-secret-password"));
    assert!(!debug.contains("top-secret-obfs"));
    let outbound = Hysteria2OutboundConfig::new(Destination::from("127.0.0.1:443".parse::<SocketAddr>().unwrap()), b"top-secret-out".to_vec())
        .obfs_password(b"top-secret-obfs2".to_vec());
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("top-secret-out"));
    assert!(!debug.contains("top-secret-obfs2"));
    let _ = Bytes::new();
    let _ = InboundManager::default();
    let _ = STATUS_AUTH_OK;
}
