//! HTTP proxy inbound: CONNECT tunnelling and plain HTTP forwarding, with
//! optional Basic proxy authentication. `HttpsProxy` wraps the same handler in
//! TLS; `MixedInbound` lives in `mixed.rs`.
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::Inbound;
use crate::address::{parse_host_port, Destination, Host};
use crate::auth::Authenticator;
use crate::connection::{ConnectionGuard, Traffic};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::router::{Network, RouteRequest};
use crate::tcp;
use crate::transport::tls::{TlsServer, TlsServerConfig};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_CHUNK_LINE: usize = 8 * 1024;

#[derive(Clone)]
pub struct HttpInbound {
    pub auth: Authenticator,
    pub max_header_bytes: usize,
}

impl HttpInbound {
    pub fn new(auth: Authenticator) -> Self {
        Self { auth, max_header_bytes: MAX_HEADER_BYTES }
    }
}

impl Default for HttpInbound {
    fn default() -> Self {
        Self::new(Authenticator::default())
    }
}

/// HTTP proxy over TLS (HTTPS proxy). Certificate verification is performed by
/// clients; this side only presents the configured TLS server certificate.
#[derive(Clone)]
pub struct HttpsProxy {
    pub auth: Authenticator,
    tls: TlsServer,
}

impl HttpsProxy {
    pub fn new(auth: Authenticator, tls: TlsServerConfig) -> Result<Self> {
        Ok(Self { auth, tls: TlsServer::new(tls)? })
    }
}

struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    leftover: Vec<u8>,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn parse_head(head: &[u8]) -> Result<(String, String, String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).map_err(|_| Error::Protocol("HTTP header is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ').filter(|p| !p.is_empty());
    let method = parts.next().ok_or(Error::Protocol("invalid HTTP request line"))?;
    let target = parts.next().ok_or(Error::Protocol("invalid HTTP request line"))?;
    let version = parts.next().ok_or(Error::Protocol("invalid HTTP request line"))?;
    if parts.next().is_some() || method.is_empty() || target.is_empty() {
        return Err(Error::Protocol("invalid HTTP request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Error::Protocol("unsupported HTTP version"));
    }
    if !method.bytes().all(is_tchar) || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(Error::Protocol("invalid HTTP request line"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(Error::Protocol("too many HTTP headers"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(Error::Protocol("obsolete folded HTTP header"));
        }
        let (name, value) = line.split_once(':').ok_or(Error::Protocol("invalid HTTP header"))?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(Error::Protocol("invalid HTTP header name"));
        }
        let value = value.trim();
        if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(Error::Protocol("invalid HTTP header value"));
        }
        headers.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    Ok((method.to_owned(), target.to_owned(), version.to_owned(), headers))
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> Result<Option<Head>> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            let leftover = buf[end..].to_vec();
            let head = &buf[..end - 2]; // parse_head expects no trailing empty line, split handles it anyway
            let (method, target, version, headers) = parse_head(head)?;
            return Ok(Some(Head { method, target, version, headers, leftover }));
        }
        if buf.len() >= limit {
            return Err(Error::Protocol("HTTP request header too large"));
        }
        let want = (limit - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(Error::Protocol("truncated HTTP request header"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn has_token(value: &str, token: &str) -> bool {
    value.split(',').any(|p| p.trim().eq_ignore_ascii_case(token))
}

fn check_auth(auth: &Authenticator, headers: &[(String, String)]) -> std::result::Result<Option<String>, ()> {
    if !auth.required() {
        return Ok(None);
    }
    let Some(value) = header(headers, "proxy-authorization") else { return Err(()) };
    let mut parts = value.splitn(2, ' ');
    let scheme = parts.next().unwrap_or("");
    let encoded = parts.next().unwrap_or("").trim();
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(());
    }
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_| ())?;
    let colon = decoded.iter().position(|b| *b == b':').ok_or(())?;
    let (name, password) = (&decoded[..colon], &decoded[colon + 1..]);
    if auth.verify(name, password) {
        Ok(Some(String::from_utf8_lossy(name).into_owned()))
    } else {
        Err(())
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

fn error_status(e: &Error) -> u16 {
    match e {
        Error::Timeout(_) => 504,
        Error::Blocked => 403,
        Error::Unsupported(_) => 501,
        Error::Auth => 407,
        Error::Protocol(_) => 400,
        _ => 502,
    }
}

async fn write_response<S: AsyncWrite + Unpin>(stream: &mut S, code: u16, extra: &str, body: &str) -> Result<()> {
    let msg = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        reason(code),
        body.len()
    );
    stream.write_all(msg.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn auth_failed() -> &'static str {
    "Proxy-Authenticate: Basic realm=\"frozen-core\"\r\n"
}

fn connection_header_tokens(headers: &[(String, String)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n == "connection" || n == "proxy-connection")
        .flat_map(|(_, v)| v.split(',').map(|t| t.trim().to_ascii_lowercase()))
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_hop_by_hop(name: &str, conn_tokens: &[String]) -> bool {
    matches!(name, "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive" | "upgrade" | "te" | "trailer")
        || conn_tokens.iter().any(|t| t == name)
}

struct PlainTarget {
    destination: Destination,
    origin: String,
    authority: String,
}

fn split_authority(rest: &str) -> (&str, &str) {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (&rest[..end], &rest[end..])
}

fn parse_plain_target(target: &str, headers: &[(String, String)]) -> Result<PlainTarget> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path_part) = split_authority(rest);
        if authority.is_empty() || authority.contains('@') {
            return Err(Error::Protocol("invalid HTTP proxy target"));
        }
        let mut destination = parse_host_port(authority, Some(80))?;
        if destination.port == 0 {
            destination.port = 80;
        }
        let origin = if path_part.is_empty() {
            "/".to_owned()
        } else if path_part.starts_with('?') {
            format!("/{path_part}")
        } else {
            path_part.to_owned()
        };
        if origin.len() > 8192 || origin.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(Error::Protocol("invalid HTTP request target"));
        }
        Ok(PlainTarget { destination, origin, authority: authority.to_owned() })
    } else if target.starts_with('/') {
        let authority = header(headers, "host").ok_or(Error::Protocol("missing Host header"))?;
        if authority.contains('@') {
            return Err(Error::Protocol("invalid Host header"));
        }
        let destination = parse_host_port(authority, Some(80))?;
        if target.len() > 8192 || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(Error::Protocol("invalid HTTP request target"));
        }
        Ok(PlainTarget { destination, origin: target.to_owned(), authority: authority.to_owned() })
    } else {
        Err(Error::Protocol("unsupported HTTP request target"))
    }
}

/// Returns (content_length, chunked). Rejects ambiguous framing.
fn body_framing(headers: &[(String, String)]) -> Result<(Option<u64>, bool)> {
    let mut cl: Option<u64> = None;
    for (_, value) in headers.iter().filter(|(n, _)| n == "content-length") {
        for part in value.split(',') {
            let p = part.trim();
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol("invalid Content-Length"));
            }
            let v: u64 = p.parse().map_err(|_| Error::Protocol("invalid Content-Length"))?;
            if let Some(prev) = cl {
                if prev != v {
                    return Err(Error::Protocol("conflicting Content-Length headers"));
                }
            }
            cl = Some(v);
        }
    }
    let te_values: Vec<&str> = headers.iter().filter(|(n, _)| n == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
    let chunked = !te_values.is_empty();
    if chunked {
        if cl.is_some() {
            return Err(Error::Protocol("both Content-Length and Transfer-Encoding present"));
        }
        let tokens: Vec<String> = te_values
            .iter()
            .flat_map(|v| v.split(','))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() || tokens.last().map(|s| s.as_str()) != Some("chunked") {
            return Err(Error::Protocol("unsupported Transfer-Encoding"));
        }
        // Only chunked is supported; other codings on top would need decoding.
        if tokens.len() != 1 {
            return Err(Error::Protocol("unsupported Transfer-Encoding"));
        }
    }
    Ok((cl, chunked))
}

async fn copy_exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    mut remaining: u64,
    traffic: &Traffic,
) -> Result<()> {
    let mut buf = [0u8; 16 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = r.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(Error::Protocol("truncated HTTP request body"));
        }
        w.write_all(&buf[..n]).await?;
        traffic.uploaded.fetch_add(n as u64, Relaxed);
        remaining -= n as u64;
    }
    Ok(())
}

async fn read_chunk_line<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b).await?;
        line.push(b[0]);
        if line.len() > MAX_CHUNK_LINE {
            return Err(Error::Protocol("HTTP chunk line too long"));
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
}

async fn forward_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    traffic: &Traffic,
) -> Result<()> {
    loop {
        let line = read_chunk_line(r).await?;
        w.write_all(&line).await?;
        traffic.uploaded.fetch_add(line.len() as u64, Relaxed);
        let text = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| Error::Protocol("invalid chunk size"))?;
        let size_str = text.split(';').next().unwrap_or("").trim();
        if size_str.is_empty() || size_str.len() > 16 || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Protocol("invalid HTTP chunk size"));
        }
        let size = u64::from_str_radix(size_str, 16).map_err(|_| Error::Protocol("invalid HTTP chunk size"))?;
        if size == 0 {
            // Trailer section ends with an empty line.
            loop {
                let line = read_chunk_line(r).await?;
                w.write_all(&line).await?;
                traffic.uploaded.fetch_add(line.len() as u64, Relaxed);
                if line == b"\r\n" {
                    break;
                }
            }
            break;
        }
        copy_exact(r, w, size, traffic).await?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(Error::Protocol("missing CRLF after HTTP chunk"));
        }
        w.write_all(&crlf).await?;
    }
    w.flush().await?;
    Ok(())
}

fn build_forward_head(method: &str, origin: &str, headers: &[(String, String)], authority: &str, expect_continue: bool) -> Vec<u8> {
    let tokens = connection_header_tokens(headers);
    let mut out = format!("{method} {origin} HTTP/1.1\r\n").into_bytes();
    let mut has_host = false;
    for (name, value) in headers {
        if is_hop_by_hop(name, &tokens) || name == "content-length" || name == "transfer-encoding" {
            continue;
        }
        if name == "expect" && expect_continue {
            continue;
        }
        if name == "host" {
            if has_host {
                continue;
            }
            has_host = true;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !has_host {
        out.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
    }
    // Re-emit framing headers explicitly, exactly once.
    for (name, value) in headers {
        if name == "content-length" || name == "transfer-encoding" {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out
}

async fn serve_generic<S>(
    mut stream: S,
    engine: &Arc<Engine>,
    tag: &Arc<str>,
    connection: &ConnectionGuard,
    source: SocketAddr,
    auth: &Authenticator,
    max_header_bytes: usize,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let head = match read_head(&mut stream, max_header_bytes).await {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()),
        Err(e) => {
            let _ = write_response(&mut stream, 400, "", "malformed proxy request\n").await;
            return Err(e);
        }
    };
    let user = match check_auth(auth, &head.headers) {
        Ok(u) => u,
        Err(()) => {
            let _ = write_response(&mut stream, 407, auth_failed(), "proxy authentication required\n").await;
            return Err(Error::Auth);
        }
    };

    let is_connect = head.method.eq_ignore_ascii_case("CONNECT");
    if is_connect {
        let destination = match parse_host_port(&head.target, Some(443)) {
            Ok(d) => d,
            Err(e) => {
                let _ = write_response(&mut stream, 400, "", "invalid CONNECT target\n").await;
                return Err(e);
            }
        };
        connection.set_route(Network::Tcp, Some(destination.clone()), None);
        let request = RouteRequest {
            inbound_tag: tag,
            source,
            destination: &destination,
            network: Network::Tcp,
            user: user.as_deref(),
        };
        match engine.dial(request).await {
            Ok((outbound, remote)) => {
                connection.set_route(Network::Tcp, Some(destination), Some(outbound));
                stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                stream.flush().await?;
                let client = crate::transport::PrefixedStream::new(head.leftover, stream);
                tcp::relay(client, remote, &engine.buffers, &connection.traffic, engine.config.relay, &connection.cancel).await
            }
            Err(e) => {
                let code = error_status(&e);
                let _ = write_response(&mut stream, code, "", &format!("upstream error: {}\n", reason(code))).await;
                Err(e)
            }
        }
    } else {
        let target = match parse_plain_target(&head.target, &head.headers) {
            Ok(t) => t,
            Err(e) => {
                let _ = write_response(&mut stream, error_status(&e), "", "unsupported proxy request\n").await;
                return Err(e);
            }
        };
        let (content_length, chunked) = match body_framing(&head.headers) {
            Ok(v) => v,
            Err(e) => {
                let _ = write_response(&mut stream, 400, "", "invalid request framing\n").await;
                return Err(e);
            }
        };
        if is_connect || matches!(head.method.as_str(), "GET" | "HEAD") {
            // GET/HEAD bodies are unusual but legal; handled below.
        }
        connection.set_route(Network::Tcp, Some(target.destination.clone()), None);
        let request = RouteRequest {
            inbound_tag: tag,
            source,
            destination: &target.destination,
            network: Network::Tcp,
            user: user.as_deref(),
        };
        let (outbound, mut remote) = match engine.dial(request).await {
            Ok(v) => v,
            Err(e) => {
                let code = error_status(&e);
                let _ = write_response(&mut stream, code, "", &format!("upstream error: {}\n", reason(code))).await;
                return Err(e);
            }
        };
        connection.set_route(Network::Tcp, Some(target.destination), Some(outbound));

        let expect_continue = header(&head.headers, "expect").is_some_and(|v| v.trim().eq_ignore_ascii_case("100-continue"));
        if expect_continue {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            stream.flush().await?;
        }
        let out_head = build_forward_head(&head.method, &target.origin, &head.headers, &target.authority, expect_continue);
        remote.write_all(&out_head).await?;
        connection.traffic.uploaded.fetch_add(out_head.len() as u64, Relaxed);

        let (mut cr, mut cw) = tokio::io::split(stream);
        // Forward any bytes read past the header plus the remaining body.
        let leftover = head.leftover;
        if chunked {
            let mut reader = crate::transport::PrefixedStream::new(leftover, cr);
            forward_chunked(&mut reader, &mut remote, &connection.traffic).await?;
            cr = reader.into_inner();
        } else if let Some(mut len) = content_length {
            if len > 0 {
                let from_left = (leftover.len() as u64).min(len);
                let n = from_left as usize;
                if n > 0 {
                    remote.write_all(&leftover[..n]).await?;
                    connection.traffic.uploaded.fetch_add(n as u64, Relaxed);
                }
                len -= from_left;
                if len > 0 {
                    let mut reader = crate::transport::PrefixedStream::new(leftover[n..].to_vec(), cr);
                    copy_exact(&mut reader, &mut remote, len, &connection.traffic).await?;
                    cr = reader.into_inner();
                }
            }
        }
        remote.shutdown().await?;

        let mut buf = vec![0u8; engine.config.buffer_size.max(1024)];
        loop {
            let n = remote.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            cw.write_all(&buf[..n]).await?;
            connection.traffic.downloaded.fetch_add(n as u64, Relaxed);
        }
        cw.flush().await?;
        let _ = cw.shutdown().await;
        let _ = cr;
        Ok(())
    }
}

#[async_trait]
impl Inbound for HttpInbound {
    fn protocol(&self) -> &'static str {
        "http"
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
        let timeout = engine.config.handshake_timeout;
        let result = tokio::time::timeout(timeout, async {
            serve_generic(&mut stream, &engine, &tag, connection, source, &self.auth, self.max_header_bytes).await
        })
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                let _ = stream.write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
                Err(Error::Timeout("http request header"))
            }
        }
    }
}

#[async_trait]
impl Inbound for HttpsProxy {
    fn protocol(&self) -> &'static str {
        "https"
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
        let tls_stream: BoxStream = tokio::time::timeout(
            engine.config.handshake_timeout,
            self.tls.accept(Box::new(stream)),
        )
        .await
        .map_err(|_| Error::Timeout("tls handshake"))??;
        let timeout = engine.config.handshake_timeout;
        match tokio::time::timeout(
            timeout,
            serve_generic(tls_stream, &engine, &tag, connection, source, &self.auth, 32 * 1024),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout("http request header")),
        }
    }
}

// Keep Duration and Host imported for API compatibility with callers constructing
// destinations; these are used through parse helpers above in tests.
#[allow(dead_code)]
fn _unused(_: Duration, _: Host) {}
