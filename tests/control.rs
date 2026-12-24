use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use frozen_proxy::address::Destination;
use frozen_proxy::control::{ControlClient, ControlRequest, ControlServer};
use frozen_proxy::outbound::{Block, Direct, SystemResolver};
use frozen_proxy::router::{Network, StaticRouter};
use frozen_proxy::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn temp_socket(name: &str) -> (PathBuf, PathBuf) {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frozen-proxy-control-{name}-{}-{nanos}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("control.sock");
    (dir, path)
}

fn test_engine(router: Arc<StaticRouter>) -> Arc<Engine> {
    let engine = Engine::new(Default::default(), router);
    engine
        .outbounds
        .add(Arc::new(Direct::new("direct", Arc::new(SystemResolver))))
        .unwrap();
    engine.outbounds.add(Arc::new(Block("block".into()))).unwrap();
    engine
}

#[tokio::test]
async fn snapshot_and_actions_work_over_unix_socket() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, path) = temp_socket("snapshot");
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = test_engine(router.clone());
    let guard = engine
        .connections
        .register("mixed-in".into(), "127.0.0.1:40001".parse().unwrap())
        .unwrap();
    let destination = Destination::from("127.0.0.1:8080".parse::<std::net::SocketAddr>().unwrap());
    guard.set_route(Network::Tcp, Some(destination), Some("direct".into()));

    let server = ControlServer::bind(engine.clone(), router.clone(), &path).await.unwrap();
    assert_eq!(server.path(), path.as_path());
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "control socket must be owner-only");

    let mut client = ControlClient::connect(&path).await.unwrap();
    let snapshot = client.snapshot().await.unwrap();
    assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(snapshot.pid, std::process::id());
    assert_eq!(snapshot.active_outbound, "direct");
    assert!(snapshot.inbounds.is_empty());
    assert_eq!(snapshot.outbounds.len(), 2);
    assert_eq!(snapshot.outbounds[0].tag, "block");
    assert_eq!(snapshot.outbounds[1].tag, "direct");
    assert_eq!(snapshot.outbounds[1].health, "unknown");
    assert_eq!(snapshot.connections.active, 1);
    assert_eq!(snapshot.connections.accepted, 1);
    assert_eq!(snapshot.connections.limit, 4096);
    assert_eq!(snapshot.connections.list.len(), 1);
    let connection = &snapshot.connections.list[0];
    assert_eq!(connection.id, guard.id);
    assert_eq!(connection.inbound_tag, "mixed-in");
    assert_eq!(connection.network.as_deref(), Some("tcp"));
    assert_eq!(connection.destination.as_deref(), Some("127.0.0.1:8080"));
    assert_eq!(connection.outbound_tag.as_deref(), Some("direct"));

    let snapshot = client.set_outbound("block").await.unwrap();
    assert_eq!(snapshot.active_outbound, "block");
    assert_eq!(router.current().as_ref(), "block");

    let error = client.set_outbound("missing").await.unwrap_err();
    assert!(error.to_string().contains("unknown outbound"), "{error}");
    assert_eq!(router.current().as_ref(), "block");

    let snapshot = client.close_connection(guard.id).await.unwrap();
    assert!(snapshot.connections.active >= 1);
    assert!(guard.cancel.is_cancelled());
    let error = client.close_connection(u64::MAX).await.unwrap_err();
    assert!(error.to_string().contains("connection not found"), "{error}");

    drop(guard);
    let snapshot = client.snapshot().await.unwrap();
    assert_eq!(snapshot.connections.active, 0);
    assert!(snapshot.connections.list.is_empty());

    drop(client);
    server.shutdown().await;
    assert!(!path.exists(), "shutdown removes the socket file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn malformed_and_oversized_messages_are_isolated() {
    let (dir, path) = temp_socket("malformed");
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = test_engine(router.clone());
    let server = ControlServer::bind(engine, router, &path).await.unwrap();

    let mut stream = UnixStream::connect(&path).await.unwrap();
    stream.write_all(b"{not json}\n").await.unwrap();
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).await.unwrap();
    let response: frozen_proxy::control::ControlResponse =
        serde_json::from_slice(&buf[..n - 1]).unwrap();
    assert!(!response.ok);
    assert!(response.snapshot.is_none());

    // Same connection stays usable for a valid request.
    stream
        .write_all(b"{\"op\":\"snapshot\"}\n")
        .await
        .unwrap();
    let n = stream.read(&mut buf).await.unwrap();
    let response: frozen_proxy::control::ControlResponse =
        serde_json::from_slice(&buf[..n - 1]).unwrap();
    assert!(response.ok);
    drop(stream);

    // Oversized request line is rejected and the connection is closed.
    let mut stream = UnixStream::connect(&path).await.unwrap();
    let oversized = vec![b'x'; 9 * 1024];
    let _ = stream.write_all(&oversized).await;
    let mut response_text = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut response_text)).await;
    assert!(response_text.contains("invalid control message"), "{response_text}");

    // The server remains healthy after malformed input.
    let mut client = ControlClient::connect(&path).await.unwrap();
    assert_eq!(client.snapshot().await.unwrap().active_outbound, "direct");
    drop(client);
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn second_server_refuses_live_socket_and_cleans_stale_socket() {
    let (dir, path) = temp_socket("reuse");
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = test_engine(router.clone());
    let server = ControlServer::bind(engine.clone(), router.clone(), &path).await.unwrap();

    let second = ControlServer::bind(engine.clone(), router.clone(), &path).await;
    match second {
        Ok(_) => panic!("second control server must not take over a live socket"),
        Err(error) => assert!(error.to_string().contains("already in use"), "{error}"),
    }
    server.shutdown().await;

    // A bound-then-dropped std listener leaves a stale socket file behind.
    {
        let _stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
    }
    assert!(path.exists());
    let restarted = ControlServer::bind(engine, router, &path).await.unwrap();
    let mut client = ControlClient::connect(&path).await.unwrap();
    assert!(client.request(&ControlRequest::Snapshot).await.unwrap().ok);
    drop(client);
    restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn non_socket_control_path_is_never_removed() {
    let (dir, path) = temp_socket("regular");
    std::fs::write(&path, b"keep me").unwrap();
    let router = Arc::new(StaticRouter::new("direct"));
    let engine = test_engine(router.clone());
    let result = ControlServer::bind(engine, router, &path).await;
    assert!(result.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
    let _ = std::fs::remove_dir_all(&dir);
}

