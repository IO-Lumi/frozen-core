use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use frozen_proxy::auth::{Authenticator, Secret, User};
use frozen_proxy::inbound::socks5::Socks5;
use frozen_proxy::outbound::{Block, Direct, SystemResolver};
use frozen_proxy::router::StaticRouter;
use frozen_proxy::{Destination, Engine, EngineConfig, Host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

struct Rig {
    engine: Arc<Engine>,
    router: Arc<StaticRouter>,
    proxy: SocketAddr,
}

async fn rig(bind: &str, auth: Authenticator, config: EngineConfig) -> Rig {
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = Engine::new(config, router.clone());
    engine.outbounds.add(Arc::new(Direct::new("direct", Arc::new(SystemResolver)))).unwrap();
    engine.outbounds.add(Arc::new(Block("block".into()))).unwrap();
    let inbound = Arc::new(Socks5 { auth });
    let info = engine.inbounds.start(&engine, "in", bind.parse().unwrap(), inbound).await.unwrap();
    Rig { engine, router, proxy: info.listen }
}

async fn default_rig() -> Rig {
    rig("127.0.0.1:0", Authenticator::default(), EngineConfig::default()).await
}

/// Reads until EOF, then echoes: only works if half-close is forwarded.
async fn echo_after_eof(bind: &str) -> SocketAddr {
    let l = TcpListener::bind(bind).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut data = Vec::new();
                s.read_to_end(&mut data).await.unwrap();
                s.write_all(&data).await.unwrap();
            });
        }
    });
    addr
}

async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0; 2048];
        loop {
            let (n, from) = s.recv_from(&mut b).await.unwrap();
            s.send_to(&b[..n], from).await.unwrap();
        }
    });
    addr
}

/// Returns the reply code and bound address.
async fn command(s: &mut TcpStream, cmd: u8, dest: &Destination) -> (u8, Destination) {
    let mut req = vec![5, cmd, 0];
    dest.write_socks(&mut req).unwrap();
    s.write_all(&req).await.unwrap();
    let mut head = [0; 3];
    s.read_exact(&mut head).await.unwrap();
    (head[1], Destination::read_socks(s).await.unwrap())
}

async fn greet(proxy: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    s
}

async fn round_trip(mut s: TcpStream, payload: &[u8]) {
    s.write_all(payload).await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, payload);
}

async fn wait_idle(engine: &Engine) {
    timeout(Duration::from_secs(5), async {
        while engine.connections.totals().active != 0 || engine.udp.active() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connections or sessions leaked");
}

#[tokio::test]
async fn connect_ipv4_with_half_close_and_stats() {
    let target = echo_after_eof("127.0.0.1:0").await;
    let r = default_rig().await;
    let mut s = greet(r.proxy).await;
    assert_eq!(command(&mut s, 1, &target.into()).await.0, 0);
    let payload = vec![7u8; 1 << 20];
    round_trip(s, &payload).await;
    wait_idle(&r.engine).await;
    let t = r.engine.connections.totals();
    assert_eq!((t.accepted, t.uploaded, t.downloaded), (1, 1 << 20, 1 << 20));
}

#[tokio::test]
async fn connect_by_domain() {
    let target = echo_after_eof("127.0.0.1:0").await;
    let r = default_rig().await;
    let mut s = greet(r.proxy).await;
    let dest = Destination { host: Host::Domain("localhost".into()), port: target.port() };
    assert_eq!(command(&mut s, 1, &dest).await.0, 0);
    round_trip(s, b"domain").await;
}

#[tokio::test]
#[ignore = "needs IPv6 loopback: cargo test -- --ignored"]
async fn connect_ipv6() {
    let target = echo_after_eof("[::1]:0").await;
    let r = rig("[::1]:0", Authenticator::default(), EngineConfig::default()).await;
    let mut s = greet(r.proxy).await;
    assert_eq!(command(&mut s, 1, &target.into()).await.0, 0);
    round_trip(s, b"v6").await;
}

#[tokio::test]
async fn password_auth() {
    let auth = Authenticator::new(vec![User { name: "u".into(), password: Secret::new("pw") }]);
    let r = rig("127.0.0.1:0", auth, EngineConfig::default()).await;
    for (password, status) in [(b"pw".as_slice(), 0), (b"no".as_slice(), 1)] {
        let mut s = TcpStream::connect(r.proxy).await.unwrap();
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut a = [0; 2];
        s.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [5, 2]);
        s.write_all(&[1, 1, b'u', password.len() as u8]).await.unwrap();
        s.write_all(password).await.unwrap();
        s.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [1, status]);
    }
    // A client offering only "no auth" is refused.
    let mut s = TcpStream::connect(r.proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut a = [0; 2];
    s.read_exact(&mut a).await.unwrap();
    assert_eq!(a, [5, 0xff]);
}

#[tokio::test]
async fn error_replies_and_runtime_switch() {
    let r = default_rig().await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let mut s = greet(r.proxy).await;
    assert_eq!(command(&mut s, 1, &closed.into()).await.0, 5);
    let mut s = greet(r.proxy).await;
    assert_eq!(command(&mut s, 2, &closed.into()).await.0, 7);
    r.router.select("block");
    let mut s = greet(r.proxy).await;
    assert_eq!(command(&mut s, 1, &closed.into()).await.0, 2);
    wait_idle(&r.engine).await;
    assert_eq!(r.engine.outbounds.stats("direct").unwrap().failures, 1);
}

#[tokio::test]
async fn udp_associate() {
    let target = udp_echo().await;
    let r = default_rig().await;
    let mut control = greet(r.proxy).await;
    let zero: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let (code, bound) = command(&mut control, 3, &zero.into()).await;
    assert_eq!(code, 0);
    let Host::Ip(ip) = bound.host else { panic!("relay address must be an IP") };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0];
    Destination::from(target).write_socks(&mut packet).unwrap();
    packet.extend_from_slice(b"ping");
    let mut b = [0; 2048];
    client.send_to(&packet, (ip, bound.port)).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b[..n], &packet[..]);

    // Another source port is ignored once the client is pinned.
    let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    intruder.send_to(&packet, (ip, bound.port)).await.unwrap();
    assert!(timeout(Duration::from_millis(200), intruder.recv_from(&mut b)).await.is_err());

    // Malformed and fragmented datagrams do not break the association.
    for bad in [&[0u8, 0][..], &[0, 0, 1, 1, 127, 0, 0, 1, 0, 1], &[0, 0, 0, 9]] {
        client.send_to(bad, (ip, bound.port)).await.unwrap();
    }
    client.send_to(&packet, (ip, bound.port)).await.unwrap();
    timeout(Duration::from_secs(5), client.recv_from(&mut b)).await.unwrap().unwrap();

    drop(control);
    wait_idle(&r.engine).await;
    assert_eq!(r.engine.connections.totals().uploaded, 8);
}

#[tokio::test]
async fn garbage_handshake_timeout_and_limit() {
    let config = EngineConfig { max_connections: 1, handshake_timeout: Duration::from_millis(200), ..Default::default() };
    let r = rig("127.0.0.1:0", Authenticator::default(), config).await;
    let mut slow = TcpStream::connect(r.proxy).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    let mut extra = TcpStream::connect(r.proxy).await.unwrap();
    let mut b = [0; 1];
    assert!(matches!(extra.read(&mut b).await, Ok(0) | Err(_)));
    assert!(matches!(slow.read(&mut b).await, Ok(0) | Err(_)));
    wait_idle(&r.engine).await;
    assert_eq!(r.engine.connections.totals().rejected, 1);

    let mut junk = TcpStream::connect(r.proxy).await.unwrap();
    junk.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(matches!(junk.read(&mut b).await, Ok(0) | Err(_)));
    wait_idle(&r.engine).await;
    greet(r.proxy).await;
}

#[tokio::test]
async fn close_by_id_shutdown_and_inbound_lifecycle() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = l.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(l.accept().await.unwrap());
        }
    });
    let r = default_rig().await;
    let dup = r.engine.inbounds.start(&r.engine, "in", "127.0.0.1:0".parse().unwrap(), Arc::new(Socks5::default())).await;
    assert!(dup.is_err());

    let mut a = greet(r.proxy).await;
    assert_eq!(command(&mut a, 1, &target.into()).await.0, 0);
    let id = r.engine.connections.list()[0].id;
    assert!(r.engine.connections.close(id));
    let mut b = [0; 1];
    assert!(matches!(timeout(Duration::from_secs(5), a.read(&mut b)).await.unwrap(), Ok(0) | Err(_)));
    wait_idle(&r.engine).await;

    let mut c = greet(r.proxy).await;
    assert_eq!(command(&mut c, 1, &target.into()).await.0, 0);
    timeout(Duration::from_secs(5), r.engine.shutdown(Duration::from_millis(100))).await.unwrap();
    assert_eq!(r.engine.connections.totals().active, 0);
    assert!(TcpStream::connect(r.proxy).await.is_err());
}
