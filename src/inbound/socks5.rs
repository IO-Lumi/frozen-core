//! SOCKS5 server: RFC 1928, username/password per RFC 1929.
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::Inbound;
use crate::address::{Destination, Host};
use crate::auth::Authenticator;
use crate::connection::ConnectionGuard;
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::udp::{Datagram, MAX_DATAGRAM};

const VERSION: u8 = 5;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;
const METHOD_REJECT: u8 = 0xff;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;

#[derive(Default)]
pub struct Socks5 {
    pub auth: Authenticator,
}

async fn reply(s: &mut TcpStream, code: u8, bound: SocketAddr) -> Result<()> {
    let mut out = vec![VERSION, code, 0];
    Destination { host: Host::Ip(bound.ip()), port: bound.port() }.write_socks(&mut out)?;
    s.write_all(&out).await?;
    Ok(())
}

fn reply_code(e: &Error) -> u8 {
    match e {
        Error::Blocked => 2,
        Error::Timeout(_) => 6,
        Error::Unsupported(_) => 7,
        Error::Io(e) => match e.kind() {
            ErrorKind::NetworkUnreachable => 3,
            ErrorKind::HostUnreachable | ErrorKind::NotFound => 4,
            ErrorKind::ConnectionRefused => 5,
            _ => 1,
        },
        _ => 1,
    }
}

fn unspecified() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

impl Socks5 {
    /// Method negotiation and authentication. Returns the user name, if any.
    async fn authenticate(&self, s: &mut TcpStream) -> Result<Option<String>> {
        if s.read_u8().await? != VERSION {
            return Err(Error::Protocol("not SOCKS5"));
        }
        let mut methods = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut methods).await?;
        let wanted = if self.auth.required() { METHOD_PASSWORD } else { METHOD_NONE };
        if !methods.contains(&wanted) {
            s.write_all(&[VERSION, METHOD_REJECT]).await?;
            return Err(Error::Auth);
        }
        s.write_all(&[VERSION, wanted]).await?;
        if wanted == METHOD_NONE {
            return Ok(None);
        }

        if s.read_u8().await? != 1 {
            return Err(Error::Protocol("bad auth version"));
        }
        let mut name = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut name).await?;
        let mut password = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut password).await?;
        let ok = self.auth.verify(&name, &password);
        s.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            return Err(Error::Auth);
        }
        Ok(Some(String::from_utf8_lossy(&name).into_owned()))
    }

    async fn request(&self, s: &mut TcpStream) -> Result<(u8, Destination, Option<String>)> {
        let user = self.authenticate(s).await?;
        let mut head = [0; 3];
        s.read_exact(&mut head).await?;
        if head[0] != VERSION || head[2] != 0 {
            return Err(Error::Protocol("bad request header"));
        }
        match Destination::read_socks(s).await {
            Ok(d) => Ok((head[1], d, user)),
            Err(e) => {
                if matches!(e, Error::Unsupported(_)) {
                    reply(s, 8, unspecified()).await?;
                }
                Err(e)
            }
        }
    }
}

#[async_trait]
impl Inbound for Socks5 {
    fn protocol(&self) -> &'static str {
        "socks5"
    }

    async fn handle(
        &self,
        engine: Arc<Engine>,
        tag: Arc<str>,
        mut stream: TcpStream,
        connection: &ConnectionGuard,
        source: SocketAddr,
    ) -> Result<()> {
        stream.set_nodelay(true)?;
        let (command, destination, user) =
            tokio::time::timeout(engine.config.handshake_timeout, self.request(&mut stream))
                .await
                .map_err(|_| Error::Timeout("handshake"))??;

        match command {
            CMD_CONNECT => {
                connection.set_route(Network::Tcp, Some(destination.clone()), None);
                let request = RouteRequest {
                    inbound_tag: &tag,
                    source,
                    destination: &destination,
                    network: Network::Tcp,
                    user: user.as_deref(),
                };
                match engine.dial(request).await {
                    Ok((outbound, remote)) => {
                        connection.set_route(Network::Tcp, Some(destination), Some(outbound));
                        reply(&mut stream, 0, unspecified()).await?;
                        tcp::relay(stream, remote, &engine.buffers, &connection.traffic, engine.config.relay, &connection.cancel)
                            .await
                    }
                    Err(e) => {
                        reply(&mut stream, reply_code(&e), unspecified()).await?;
                        Err(e)
                    }
                }
            }
            CMD_UDP_ASSOCIATE => {
                connection.set_route(Network::Udp, None, None);
                associate(&engine, &tag, stream, connection, source, destination, user).await
            }
            _ => {
                reply(&mut stream, 7, unspecified()).await?;
                Err(Error::Unsupported("SOCKS5 command"))
            }
        }
    }
}

/// Serves one UDP association. It lives as long as the TCP control connection.
async fn associate(
    engine: &Arc<Engine>,
    tag: &str,
    mut control: TcpStream,
    connection: &ConnectionGuard,
    source: SocketAddr,
    announced: Destination,
    user: Option<String>,
) -> Result<()> {
    let relay = UdpSocket::bind((control.local_addr()?.ip(), 0)).await?;
    reply(&mut control, 0, relay.local_addr()?).await?;

    let client_ip: IpAddr = source.ip().to_canonical();
    // Only the TCP peer may use the relay. Its port is the announced one, else the first seen.
    let mut client: Option<SocketAddr> = None;
    let announced_port = announced.port;
    let (replies, mut reply_rx) = mpsc::channel::<Datagram>(engine.udp.queue());
    let mut sessions: HashMap<Arc<str>, mpsc::Sender<Datagram>> = HashMap::new();
    let mut buf = vec![0; MAX_DATAGRAM];
    let mut control_buf = [0; 64];
    // Ends every session when this function returns or is cancelled.
    let children = connection.cancel.child_token();
    let _end_sessions = children.clone().drop_guard();

    loop {
        tokio::select! {
            r = control.read(&mut control_buf) => {
                if r? == 0 {
                    return Ok(());
                }
            }
            r = relay.recv_from(&mut buf) => {
                let (n, from) = r?;
                let port_ok = match client {
                    Some(c) => c == from,
                    None => announced_port == 0 || announced_port == from.port(),
                };
                if from.ip().to_canonical() != client_ip || !port_ok {
                    engine.udp.count_drop();
                    continue;
                }
                // RSV(2) FRAG(1) ADDR DATA. Fragmentation is optional in the RFC and not supported.
                let packet = &buf[..n];
                if packet.len() < 4 || packet[..3] != [0, 0, 0] {
                    engine.udp.count_drop();
                    continue;
                }
                let mut rest = &packet[3..];
                let Ok(peer) = Destination::read_socks(&mut rest).await else {
                    engine.udp.count_drop();
                    continue;
                };
                client = Some(from);
                let outbound = engine.router.route(&RouteRequest {
                    inbound_tag: tag,
                    source,
                    destination: &peer,
                    network: Network::Udp,
                    user: user.as_deref(),
                });
                if sessions.get(&outbound).is_none_or(|s| s.is_closed()) {
                    let opened = engine.outbounds.get(&outbound).and_then(|entry| {
                        engine.udp.open(entry, replies.clone(), connection.traffic.clone(), children.child_token(), &engine.connections.tasks)
                    });
                    sessions.retain(|_, s| !s.is_closed());
                    match opened {
                        Ok(session) => { sessions.insert(outbound.clone(), session); }
                        Err(e) => {
                            tracing::debug!(error = %e, "UDP datagram dropped");
                            engine.udp.count_drop();
                            continue;
                        }
                    }
                }
                let datagram = Datagram { peer, data: rest.to_vec() };
                if sessions[&outbound].try_send(datagram).is_err() {
                    engine.udp.count_drop();
                }
            }
            Some(d) = reply_rx.recv() => {
                let Some(to) = client else { continue };
                let mut out = vec![0, 0, 0];
                d.peer.write_socks(&mut out)?;
                out.extend_from_slice(&d.data);
                match relay.send_to(&out, to).await {
                    Ok(_) => { connection.traffic.downloaded.fetch_add(d.data.len() as u64, std::sync::atomic::Ordering::Relaxed); }
                    Err(_) => engine.udp.count_drop(),
                }
            }
        }
    }
}
