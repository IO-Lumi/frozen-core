use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use frozen_proxy::connection::ConnectionGuard;
use frozen_proxy::engine::Engine;
use frozen_proxy::error::Result as FResult;
use frozen_proxy::inbound::vless::{VlessInbound, VlessServerConfig};
use frozen_proxy::inbound::Inbound;
use frozen_proxy::outbound::{BoxStream, Direct, Outbound, SystemResolver, VlessOutbound};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::transport::grpc::{GrpcServerConfig, H2ServerConfig};
use frozen_proxy::transport::httpupgrade::HttpUpgradeServerConfig;
use frozen_proxy::transport::reality::{RealityClientConfig, RealityServerConfig};
use frozen_proxy::transport::tls::{
    ClientAuth, RootCertificates, TlsClient, TlsClientConfig, TlsServer, TlsServerConfig,
};
use frozen_proxy::transport::websocket::WsServerConfig;
use frozen_proxy::transport::{
    ClientFramingConfig, ClientSecurityConfig, ClientTransport, ServerFramingConfig, ServerSecurityConfig,
    ServerTransport, StreamHandler,
};
use frozen_proxy::{Destination, EngineConfig};
use http::Request as HttpRequest;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_DURATION: Duration = Duration::from_secs(10);

// ---------- certificate helpers ----------

struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    der: Vec<u8>,
}

struct Leaf {
    cert_pem: String,
    key_pem: String,
}

fn new_ca(name: &str) -> TestCa {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    TestCa { issuer: Issuer::new(params, key), der }
}

fn new_leaf(ca: &TestCa, name: &str, sans: &[&str], server: bool) -> Leaf {
    let sans: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
    let mut params = CertificateParams::new(sans).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![if server {
        ExtendedKeyUsagePurpose::ServerAuth
    } else {
        ExtendedKeyUsagePurpose::ClientAuth
    }];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    Leaf { cert_pem: cert.pem(), key_pem: key.serialize_pem() }
}

struct Pki {
    ca: TestCa,
    other_ca: TestCa,
    server: Leaf,
    client: Leaf,
    stranger_client: Leaf,
}

fn test_pki() -> Pki {
    let ca = new_ca("frozen-core test CA");
    let other_ca = new_ca("frozen-core other CA");
    let server = new_leaf(&ca, "proxy.test", &["proxy.test", "localhost", "127.0.0.1"], true);
    let client = new_leaf(&ca, "client.test", &["client.test"], false);
    let stranger_client = new_leaf(&other_ca, "stranger.test", &["stranger.test"], false);
    Pki { ca, other_ca, server, client, stranger_client }
}

// ---------- TLS tests ----------

async fn tls_echo_server(server: TlsServer) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let server = server.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = server.accept(Box::new(tcp)).await else { return };
                let mut buf = Vec::new();
                if stream.read_to_end(&mut buf).await.is_ok() {
                    let _ = stream.write_all(&buf).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (addr, handle)
}

async fn tls_client_rtt(client: &TlsClient, addr: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let mut stream = timeout(TEST_DURATION, client.connect(Box::new(tcp), "127.0.0.1"))
        .await
        .map_err(|_| "handshake timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    stream.write_all(payload).await.map_err(|e| e.to_string())?;
    stream.shutdown().await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    timeout(TEST_DURATION, stream.read_to_end(&mut out))
        .await
        .map_err(|_| "read timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    Ok(out)
}

#[tokio::test]
async fn tls_verification_is_on_by_default_and_uses_custom_roots_and_sni() {
    let pki = test_pki();
    let server = TlsServer::new(TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone())).unwrap();
    let (addr, task) = tls_echo_server(server).await;

    // Default WebPKI roots do not trust the test CA: verification fails.
    let untrusted = TlsClient::new(TlsClientConfig::new("proxy.test").roots(RootCertificates::WebPki)).unwrap();
    assert!(tls_client_rtt(&untrusted, addr, b"nope").await.is_err(), "untrusted certificate must be rejected");

    // Opting into insecure verification is explicit and works.
    let cfg = TlsClientConfig::new("proxy.test").roots(RootCertificates::WebPki);
    assert!(!cfg.allow_insecure);
    let insecure = TlsClient::new(TlsClientConfig { allow_insecure: true, ..cfg }).unwrap();
    assert_eq!(tls_client_rtt(&insecure, addr, b"insecure").await.unwrap(), b"insecure");

    // Custom root, configured SNI "proxy.test" (endpoint is an IP) succeeds.
    let verified = TlsClient::new(
        TlsClientConfig::new("proxy.test").roots(RootCertificates::Custom(vec![pki.ca.der.clone()])),
    )
    .unwrap();
    assert_eq!(tls_client_rtt(&verified, addr, b"verified").await.unwrap(), b"verified");

    // Fallback to endpoint name is only used when server_name is empty, and an
    // IP endpoint is not in the certificate SAN in this negative case.
    let wrong_name = TlsClient::new(
        TlsClientConfig::new("other.test").roots(RootCertificates::Custom(vec![pki.ca.der.clone()])),
    )
    .unwrap();
    assert!(tls_client_rtt(&wrong_name, addr, b"x").await.is_err(), "SNI mismatch must be rejected");

    task.abort();
}

#[tokio::test]
async fn tls_mutual_authentication_required_and_optional() {
    let pki = test_pki();
    let roots = RootCertificates::Custom(vec![pki.ca.der.clone()]);

    // Required client certificate: no cert and unknown-CA cert fail; valid cert passes.
    let required_cfg = TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone())
        .require_client_cert(roots.clone());
    assert_eq!(required_cfg.client_auth, ClientAuth::Required);
    let required = TlsServer::new(required_cfg).unwrap();
    let (addr, task) = tls_echo_server(required).await;

    let no_cert = TlsClient::new(TlsClientConfig::new("proxy.test").roots(roots.clone())).unwrap();
    assert!(tls_client_rtt(&no_cert, addr, b"x").await.is_err());

    let with_cert = TlsClient::new(
        TlsClientConfig::new("proxy.test")
            .roots(roots.clone())
            .client_identity(pki.client.cert_pem.clone(), pki.client.key_pem.clone().into_bytes()),
    )
    .unwrap();
    assert_eq!(tls_client_rtt(&with_cert, addr, b"mtls").await.unwrap(), b"mtls");

    let stranger = TlsClient::new(
        TlsClientConfig::new("proxy.test")
            .roots(roots.clone())
            .client_identity(pki.stranger_client.cert_pem.clone(), pki.stranger_client.key_pem.clone().into_bytes()),
    )
    .unwrap();
    assert!(tls_client_rtt(&stranger, addr, b"x").await.is_err(), "client cert from another CA must be rejected");
    task.abort();

    // Optional client certificate accepts both unauthenticated and authenticated clients.
    let optional = TlsServer::new(
        TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone()).optional_client_cert(roots.clone()),
    )
    .unwrap();
    let (addr, task) = tls_echo_server(optional).await;
    assert_eq!(tls_client_rtt(&no_cert, addr, b"plain").await.unwrap(), b"plain");
    assert_eq!(tls_client_rtt(&with_cert, addr, b"cert").await.unwrap(), b"cert");
    task.abort();
}

#[tokio::test]
async fn tls12_and_tls13_versions() {
    let pki = test_pki();
    let roots = RootCertificates::Custom(vec![pki.ca.der.clone()]);

    // Server with tls13_only rejects a TLS1.2-only client.
    let server13 = TlsServer::new(
        TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone()).tls13_only(),
    )
    .unwrap();
    let (addr, task) = tls_echo_server(server13).await;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls12_only_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.store().unwrap())
        .with_no_client_auth();
    tls12_only_cfg.alpn_protocols = Vec::new();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls12_only_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("proxy.test".to_owned()).unwrap();
    match timeout(TEST_DURATION, connector.connect(name, tcp)).await {
        Ok(Err(_)) => {}
        other => panic!("TLS 1.2 must be rejected by tls13_only server: {other:?}"),
    }
    task.abort();

    // Default server accepts both TLS 1.2 and TLS 1.3 clients; default client negotiates TLS 1.3.
    let server = TlsServer::new(TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone())).unwrap();
    let (addr, task) = tls_echo_server(server).await;

    let mut tls12_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.store().unwrap())
        .with_no_client_auth();
    tls12_cfg.alpn_protocols = Vec::new();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls12_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("proxy.test".to_owned()).unwrap();
    let mut s = timeout(TEST_DURATION, connector.connect(name, tcp)).await.unwrap().unwrap();
    s.write_all(b"v12").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"v12");

    #[derive(Debug)]
    struct NoCheck;
    impl rustls::client::danger::ServerCertVerifier for NoCheck {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &rustls::crypto::ring::default_provider().signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &rustls::crypto::ring::default_provider().signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }
    // Inspect negotiated protocol version through a direct rustls connection.
    let mut probe_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCheck))
        .with_no_client_auth();
    probe_cfg.alpn_protocols = Vec::new();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(probe_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("proxy.test".to_owned()).unwrap();
    let s = timeout(TEST_DURATION, connector.connect(name, tcp)).await.unwrap().unwrap();
    assert_eq!(s.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    task.abort();
}

#[test]
fn tls_configs_redact_private_keys() {
    let pki = test_pki();
    let server_cfg = TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone());
    let debug = format!("{server_cfg:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(!debug.contains(&pki.server.key_pem));

    let client_cfg = TlsClientConfig::new("proxy.test").client_identity(pki.client.cert_pem.clone(), pki.client.key_pem.clone());
    let debug = format!("{client_cfg:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(!debug.contains(&pki.client.key_pem));
}

// ---------- full proxy stack across transports ----------

struct EchoAfterEof;

async fn echo_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn start_vless_server(transport: ServerTransport) -> (Arc<Engine>, SocketAddr) {
    let engine = Engine::new(EngineConfig::default(), Arc::new(StaticRouter::new("direct")));
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    let inbound = Arc::new(
        VlessInbound::with_transport(VlessServerConfig::single(UUID).unwrap(), transport).unwrap(),
    );
    let info = engine
        .inbounds
        .start(&engine, "vless-in", "127.0.0.1:0".parse().unwrap(), inbound)
        .await
        .unwrap();
    (engine, info.listen)
}

fn vless_client(server: SocketAddr, transport: ClientTransport) -> Arc<Engine> {
    let engine = Engine::new(EngineConfig::default(), Arc::new(StaticRouter::new("vless")));
    let outbound = VlessOutbound::new("vless", Destination::from(server), UUID, Arc::new(SystemResolver))
        .unwrap()
        .with_transport(transport);
    engine.outbounds.add(Arc::new(outbound)).unwrap();
    engine
}

async fn vless_roundtrip(server: SocketAddr, transport: ClientTransport, payload: &[u8]) -> FResult<Vec<u8>> {
    let engine = vless_client(server, transport);
    let outbound: Arc<dyn Outbound> = engine.outbounds.get("vless")?.outbound;
    let target = echo_target().await;
    let mut stream = timeout(TEST_DURATION, outbound.connect_tcp(&Destination::from(target)))
        .await
        .map_err(|_| frozen_proxy::Error::Timeout("test connect"))??;
    stream.write_all(payload).await?;
    let mut out = vec![0u8; payload.len()];
    timeout(TEST_DURATION, stream.read_exact(&mut out))
        .await
        .map_err(|_| frozen_proxy::Error::Timeout("test read"))??;
    let _ = stream.shutdown().await;
    drop(stream);
    engine.shutdown(Duration::from_millis(50)).await;
    Ok(out)
}

fn ws_pair() -> (ClientFramingConfig, ServerFramingConfig) {
    (
        ClientFramingConfig::WebSocket(frozen_proxy::transport::websocket::WsClientConfig::new("/ws")),
        ServerFramingConfig::WebSocket(WsServerConfig::new("/ws")),
    )
}

fn httpupgrade_pair() -> (ClientFramingConfig, ServerFramingConfig) {
    (
        ClientFramingConfig::HttpUpgrade(frozen_proxy::transport::httpupgrade::HttpUpgradeClientConfig::new("/up")),
        ServerFramingConfig::HttpUpgrade(HttpUpgradeServerConfig::new("/up")),
    )
}

fn grpc_pair() -> (ClientFramingConfig, ServerFramingConfig) {
    (
        ClientFramingConfig::Grpc(frozen_proxy::transport::grpc::GrpcClientConfig::default()),
        ServerFramingConfig::Grpc(GrpcServerConfig::default()),
    )
}

fn h2_pair() -> (ClientFramingConfig, ServerFramingConfig) {
    (
        ClientFramingConfig::Http2(frozen_proxy::transport::grpc::H2ClientConfig { path: "/h2".into(), ..Default::default() }),
        ServerFramingConfig::Http2(H2ServerConfig { path: "/h2".into(), ..Default::default() }),
    )
}

#[tokio::test]
async fn vless_roundtrip_through_every_security_and_framing() {
    let pki = test_pki();
    let payload: Vec<u8> = (0..90_000u32).map(|i| (i % 251) as u8).collect();
    let framing_builders: Vec<(&str, fn() -> (ClientFramingConfig, ServerFramingConfig))> = vec![
        ("raw", || (ClientFramingConfig::Raw, ServerFramingConfig::Raw)),
        ("ws", ws_pair),
        ("httpupgrade", httpupgrade_pair),
        ("grpc", grpc_pair),
        ("h2", h2_pair),
    ];

    let reality_seed = [9u8; 32];
    let reality_server_cfg = RealityServerConfig::new(
        reality_seed.to_vec(),
        vec!["proxy.test".into()],
        vec![b"sid-1".to_vec()],
    )
    .unwrap();
    let reality_pub = reality_server_cfg.public_key();

    for security in ["none", "tls", "reality"] {
        for (name, build) in &framing_builders {
            let (cf, sf) = build();
            let (security_pair, server_security) = match security {
                "none" => (
                    ClientSecurityConfig::None,
                    ServerSecurityConfig::None,
                ),
                "tls" => (
                    ClientSecurityConfig::Tls(
                        TlsClientConfig::new("proxy.test").roots(RootCertificates::Custom(vec![pki.ca.der.clone()])),
                    ),
                    ServerSecurityConfig::Tls(TlsServerConfig::new(
                        pki.server.cert_pem.clone(),
                        pki.server.key_pem.clone(),
                    )),
                ),
                "reality" => (
                    ClientSecurityConfig::Reality(RealityClientConfig::new(
                        reality_pub,
                        "proxy.test",
                        b"sid-1".to_vec(),
                    )),
                    ServerSecurityConfig::Reality(reality_server_cfg.clone()),
                ),
                _ => unreachable!(),
            };
            let client_transport = ClientTransport::new(security_pair, cf.clone()).unwrap();
            let server_transport = ServerTransport::new(server_security, sf.clone()).unwrap();
            let (server_engine, server_addr) = start_vless_server(server_transport).await;
            let got = vless_roundtrip(server_addr, client_transport, &payload)
                .await
                .unwrap_or_else(|e| panic!("{security}/{name} failed: {e}"));
            assert_eq!(got, payload, "security={security} framing={name}");
            server_engine.shutdown(Duration::from_millis(50)).await;
        }
    }
}

#[tokio::test]
async fn transport_rejections_do_not_break_the_server() {
    let pki = test_pki();
    let payload = b"still-alive";

    // TLS: wrong root fails, then the right client still works.
    let tls_transport = || {
        ServerTransport::new(
            ServerSecurityConfig::Tls(TlsServerConfig::new(pki.server.cert_pem.clone(), pki.server.key_pem.clone())),
            ServerFramingConfig::Raw,
        )
        .unwrap()
    };
    let (engine, addr) = start_vless_server(tls_transport()).await;
    let wrong_root = ClientTransport::new(
        ClientSecurityConfig::Tls(TlsClientConfig::new("proxy.test").roots(RootCertificates::WebPki)),
        ClientFramingConfig::Raw,
    )
    .unwrap();
    assert!(vless_roundtrip(addr, wrong_root, payload).await.is_err());
    let good_tls = ClientTransport::new(
        ClientSecurityConfig::Tls(
            TlsClientConfig::new("proxy.test").roots(RootCertificates::Custom(vec![pki.ca.der.clone()])),
        ),
        ClientFramingConfig::Raw,
    )
    .unwrap();
    assert_eq!(vless_roundtrip(addr, good_tls, payload).await.unwrap(), payload);
    engine.shutdown(Duration::from_millis(50)).await;

    // WebSocket: wrong path fails; malformed handshakes do not kill the listener.
    let ws_server = || {
        ServerTransport::new(
            ServerSecurityConfig::None,
            ServerFramingConfig::WebSocket(WsServerConfig::new("/ws")),
        )
        .unwrap()
    };
    let (engine, addr) = start_vless_server(ws_server()).await;
    let bad_path = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::WebSocket(frozen_proxy::transport::websocket::WsClientConfig::new("/bad")),
    )
    .unwrap();
    assert!(vless_roundtrip(addr, bad_path, payload).await.is_err());
    for junk in [b"GET /ws HTTP/1.1\r\n\r\n".as_slice(), b"\x00\x01\x02garbage".as_slice()] {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let _ = raw.write_all(junk).await;
        let _ = raw.shutdown().await;
        let mut junk_buf = [0u8; 16];
        let _ = timeout(Duration::from_millis(500), raw.read(&mut junk_buf)).await;
    }
    let good_ws = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::WebSocket(
            frozen_proxy::transport::websocket::WsClientConfig::new("/ws").header("X-Test", "1"),
        ),
    )
    .unwrap();
    assert_eq!(vless_roundtrip(addr, good_ws, payload).await.unwrap(), payload);
    engine.shutdown(Duration::from_millis(50)).await;

    // HTTPUpgrade: wrong host and wrong path are rejected; correct config works.
    let upgrade_server = || {
        ServerTransport::new(
            ServerSecurityConfig::None,
            ServerFramingConfig::HttpUpgrade(HttpUpgradeServerConfig::new("/up").host("proxy.test")),
        )
        .unwrap()
    };
    let (engine, addr) = start_vless_server(upgrade_server()).await;
    let wrong_host = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::HttpUpgrade(
            frozen_proxy::transport::httpupgrade::HttpUpgradeClientConfig::new("/up").host("wrong.test"),
        ),
    )
    .unwrap();
    assert!(vless_roundtrip(addr, wrong_host, payload).await.is_err());
    let wrong_path = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::HttpUpgrade(
            frozen_proxy::transport::httpupgrade::HttpUpgradeClientConfig::new("/nope").host("proxy.test"),
        ),
    )
    .unwrap();
    assert!(vless_roundtrip(addr, wrong_path, payload).await.is_err());
    let good_upgrade = ClientTransport::new(
        ClientSecurityConfig::None,
        ClientFramingConfig::HttpUpgrade(
            frozen_proxy::transport::httpupgrade::HttpUpgradeClientConfig::new("/up").host("proxy.test"),
        ),
    )
    .unwrap();
    assert_eq!(vless_roundtrip(addr, good_upgrade, payload).await.unwrap(), payload);
    engine.shutdown(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn httpupgrade_preserves_early_bytes_after_headers() {
    use frozen_proxy::transport::httpupgrade::{accept, HttpUpgradeServerConfig};

    let (mut client, server) = tokio::io::duplex(4096);
    let request = b"GET /up HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nearly-data";
    client.write_all(request).await.unwrap();
    let mut upgraded = accept(Box::new(server), &HttpUpgradeServerConfig::new("/up")).await.unwrap();
    let mut head = [0u8; 128];
    let n = client.read(&mut head).await.unwrap();
    assert!(std::str::from_utf8(&head[..n]).unwrap().starts_with("HTTP/1.1 101"));
    let mut early = [0u8; 10];
    upgraded.read_exact(&mut early).await.unwrap();
    assert_eq!(&early, b"early-data");
}

#[tokio::test]
async fn reality_rejects_wrong_key_short_id_and_name() {
    let seed = [3u8; 32];
    let server_cfg = RealityServerConfig::new(
        seed.to_vec(),
        vec!["proxy.test".into()],
        vec![b"good".to_vec()],
    )
    .unwrap();
    let public = server_cfg.public_key();
    let server_transport = ServerTransport::new(
        ServerSecurityConfig::Reality(server_cfg.clone()),
        ServerFramingConfig::Raw,
    )
    .unwrap();
    let (engine, addr) = start_vless_server(server_transport).await;

    let wrong_key = RealityServerConfig::new(
        [4u8; 32].to_vec(),
        vec!["proxy.test".into()],
        vec![b"good".to_vec()],
    )
    .unwrap()
    .public_key();
    let cases = [
        ("wrong public key", RealityClientConfig::new(wrong_key, "proxy.test", b"good".to_vec())),
        ("wrong short id", RealityClientConfig::new(public, "proxy.test", b"bad".to_vec())),
        ("wrong server name", RealityClientConfig::new(public, "other.test", b"good".to_vec())),
    ];
    for (name, cfg) in cases {
        let transport = ClientTransport::new(
            ClientSecurityConfig::Reality(cfg),
            ClientFramingConfig::Raw,
        )
        .unwrap();
        assert!(vless_roundtrip(addr, transport, b"x").await.is_err(), "{name} must be rejected");
    }

    let ok = ClientTransport::new(
        ClientSecurityConfig::Reality(RealityClientConfig::new(public, "proxy.test", b"good".to_vec())),
        ClientFramingConfig::Raw,
    )
    .unwrap();
    assert_eq!(vless_roundtrip(addr, ok, b"reality").await.unwrap(), b"reality");
    engine.shutdown(Duration::from_millis(50)).await;

    // Config validation and redaction.
    assert!(RealityServerConfig::new(vec![0u8; 31], vec!["a.test".into()], vec![vec![]]).is_err());
    assert!(RealityServerConfig::new(vec![0u8; 32], vec![], vec![vec![]]).is_err());
    assert!(RealityServerConfig::new(vec![0u8; 32], vec!["a.test".into()], vec![vec![0u8; 9]]).is_err());
    let debug = format!("{server_cfg:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains(&format!("{:02x}", seed[0]).repeat(32)));
    let client_debug = format!("{:?}", RealityClientConfig::new(public, "proxy.test", b"good".to_vec()));
    assert!(client_debug.contains("proxy.test"));
    assert!(client_debug.contains("676f6f64"));
}

// ---------- HTTP/2 and gRPC server-side multiplexing ----------

struct EchoHandler;

#[async_trait]
impl StreamHandler for EchoHandler {
    fn protocol(&self) -> &'static str {
        "echo-test"
    }

    async fn handle_stream(
        &self,
        _engine: Arc<Engine>,
        _tag: Arc<str>,
        mut stream: BoxStream,
        _connection: &ConnectionGuard,
        _source: SocketAddr,
    ) -> FResult<()> {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
        stream.shutdown().await?;
        Ok(())
    }
}

struct TransportInbound {
    transport: ServerTransport,
    handler: Arc<dyn StreamHandler>,
}

#[async_trait]
impl Inbound for TransportInbound {
    fn protocol(&self) -> &'static str {
        "transport-test"
    }

    async fn handle(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        stream: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> FResult<()> {
        stream.set_nodelay(true)?;
        let timeout = engine.config.handshake_timeout;
        self.transport
            .serve(engine, tag, stream, connection, source, timeout, self.handler.clone())
            .await
    }
}

async fn start_transport_server(transport: ServerTransport) -> (Arc<Engine>, SocketAddr) {
    let engine = Engine::new(EngineConfig::default(), Arc::new(StaticRouter::new("direct")));
    let inbound = Arc::new(TransportInbound { transport, handler: Arc::new(EchoHandler) });
    let info = engine
        .inbounds
        .start(&engine, "transport-test", "127.0.0.1:0".parse().unwrap(), inbound)
        .await
        .unwrap();
    (engine, info.listen)
}

async fn h2_connect(addr: SocketAddr) -> (h2::client::SendRequest<Bytes>, JoinHandle<()>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (send, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, driver)
}

async fn h2_post(
    send: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    content_type: Option<&str>,
    body: Bytes,
) -> (http::StatusCode, http::HeaderMap, Vec<u8>, Option<http::HeaderMap>) {
    let mut req = HttpRequest::builder().method("POST").uri(format!("https://localhost{path}"));
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    let req = req.body(()).unwrap();
    let mut ready = send.clone().ready().await.unwrap();
    let end_on_headers = body.is_empty();
    let (resp_fut, mut stream) = ready.send_request(req, end_on_headers).unwrap();
    if !body.is_empty() {
        stream.reserve_capacity(body.len());
        futures_util::future::poll_fn(|cx| match stream.poll_capacity(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Some(Ok(_))) => std::task::Poll::Ready(()),
            std::task::Poll::Ready(Some(Err(e))) => panic!("h2 capacity: {e}"),
            std::task::Poll::Ready(None) => panic!("h2 stream closed before send"),
        })
        .await;
        stream.send_data(body, true).unwrap();
    }
    let response = timeout(TEST_DURATION, resp_fut).await.unwrap().unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = response.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = timeout(TEST_DURATION, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        out.extend_from_slice(&chunk);
    }
    let trailers = body.trailers().await.unwrap();
    (status, headers, out, trailers)
}

#[tokio::test]
async fn h2_server_multiplexes_concurrent_streams_and_isolates_errors() {
    let transport = ServerTransport::new(
        ServerSecurityConfig::None,
        ServerFramingConfig::Http2(H2ServerConfig { path: "/echo".into(), ..Default::default() }),
    )
    .unwrap();
    let (engine, addr) = start_transport_server(transport).await;
    let (mut send, driver) = h2_connect(addr).await;

    let mut tasks = Vec::new();
    for i in 0..8 {
        let mut send = send.clone();
        tasks.push(tokio::spawn(async move {
            let payload = format!("h2-multiplex-stream-{i}-{}", "x".repeat(2048 + i * 37));
            let (status, _headers, body, _trailers) =
                h2_post(&mut send, "/echo", Some("application/octet-stream"), Bytes::from(payload.clone())).await;
            assert_eq!(status, http::StatusCode::OK);
            assert_eq!(body, payload.as_bytes());
        }));
    }
    // A wrong path on a separate stream must not affect the other streams.
    let (bad_status, _, _, _) = h2_post(&mut send, "/missing", None, Bytes::new()).await;
    assert_eq!(bad_status, http::StatusCode::NOT_FOUND);
    for t in tasks {
        t.await.unwrap();
    }
    // The connection is still usable after an error response.
    let (status, _, body, _) = h2_post(&mut send, "/echo", None, Bytes::from_static(b"after-error")).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body, b"after-error");
    engine.shutdown(Duration::from_millis(50)).await;
    driver.abort();
}

fn grpc_frame(payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn parse_grpc_frames(mut body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        assert!(body.len() >= 5, "truncated gRPC frame header");
        assert_eq!(body[0], 0, "compressed frame");
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        body = &body[5..];
        assert!(body.len() >= len, "truncated gRPC frame body");
        out.push(body[..len].to_vec());
        body = &body[len..];
    }
    out
}

#[tokio::test]
async fn grpc_server_multiplexes_and_frames_messages() {
    let cfg = GrpcServerConfig::default();
    let path = cfg.path();
    let transport =
        ServerTransport::new(ServerSecurityConfig::None, ServerFramingConfig::Grpc(cfg)).unwrap();
    let (engine, addr) = start_transport_server(transport).await;
    let (mut send, driver) = h2_connect(addr).await;

    // Wrong path and wrong content-type are rejected with proper statuses.
    let (status, _, _, _) = h2_post(&mut send, "/wrong/Path", Some("application/grpc"), Bytes::new()).await;
    assert_eq!(status, http::StatusCode::NOT_FOUND);
    let (status, _, _, _) = h2_post(&mut send, &path, Some("text/plain"), Bytes::new()).await;
    assert_eq!(status, http::StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let mut tasks = Vec::new();
    for i in 0..6 {
        let mut send = send.clone();
        let path = path.clone();
        tasks.push(tokio::spawn(async move {
            // Multiple gRPC messages, each larger than the 16 KiB write chunk.
            let payload: Vec<u8> = (0..40_000u32).map(|j| ((j + i as u32) % 251) as u8).collect();
            let mut framed = Vec::new();
            let first = payload.len() / 2;
            framed.extend_from_slice(&grpc_frame(&payload[..first]));
            framed.extend_from_slice(&grpc_frame(&payload[first..]));
            let (status, headers, body, trailers) =
                h2_post(&mut send, &path, Some("application/grpc"), Bytes::from(framed)).await;
            assert_eq!(status, http::StatusCode::OK);
            assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
            let messages = parse_grpc_frames(&body);
            let got = messages.concat();
            assert_eq!(got.len(), payload.len(), "length mismatch");
            if got != payload {
                let pos = got.iter().zip(payload.iter()).position(|(a, b)| a != b).unwrap();
                panic!("payload mismatch at {pos}: got {:?} expected {:?} (len {})", &got[pos..(pos + 8).min(got.len())], &payload[pos..(pos + 8).min(payload.len())], got.len());
            }
            let trailers = trailers.expect("gRPC trailers");
            assert_eq!(trailers.get("grpc-status").unwrap(), "0");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    engine.shutdown(Duration::from_millis(50)).await;
    driver.abort();
}
