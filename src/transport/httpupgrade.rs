//! Xray-compatible HTTPUpgrade transport: an HTTP/1.1 upgrade handshake
//! followed by a raw bidirectional byte stream.
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::transport::PrefixedStream;

const MAX_HEAD: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct HttpUpgradeClientConfig {
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
}

impl Default for HttpUpgradeClientConfig {
    fn default() -> Self {
        Self { path: "/".into(), host: None, headers: Vec::new() }
    }
}

impl HttpUpgradeClientConfig {
    pub fn new(path: impl Into<String>) -> Self {
        let mut p = path.into();
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self { path: p, ..Default::default() }
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpUpgradeServerConfig {
    pub path: String,
    /// Empty accepts any Host header.
    pub host: Option<String>,
}

impl Default for HttpUpgradeServerConfig {
    fn default() -> Self {
        Self { path: "/".into(), host: None }
    }
}

impl HttpUpgradeServerConfig {
    pub fn new(path: impl Into<String>) -> Self {
        let mut p = path.into();
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self { path: p, host: None }
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }
}

fn safe_token(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b <= b' ' || b == 0x7f)
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            let rest = buf[end..].to_vec();
            buf.truncate(end);
            return Ok((buf, rest));
        }
        if buf.len() >= MAX_HEAD {
            return Err(Error::Protocol("HTTP upgrade header too large"));
        }
        let want = (MAX_HEAD - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Err(Error::Protocol("truncated HTTP upgrade header"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_head(head: &[u8]) -> Result<(String, String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).map_err(|_| Error::Protocol("HTTP header is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(Error::Protocol("empty HTTP message"))?;
    let mut parts = first.split_whitespace();
    let a = parts.next().ok_or(Error::Protocol("invalid HTTP start line"))?;
    let b = parts.next().ok_or(Error::Protocol("invalid HTTP start line"))?;
    if a.starts_with("HTTP/1.") {
        // Status line: HTTP/1.1 101 <reason phrase...>. The reason phrase is free text.
        if !a.starts_with("HTTP/1.") || b.is_empty() {
            return Err(Error::Protocol("invalid HTTP start line"));
        }
    } else {
        // Request line: METHOD TARGET HTTP/1.x.
        let version = parts.next().ok_or(Error::Protocol("invalid HTTP start line"))?;
        if parts.next().is_some() || !version.starts_with("HTTP/1.") {
            return Err(Error::Protocol("invalid HTTP start line"));
        }
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(Error::Protocol("invalid HTTP header line"))?;
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(Error::Protocol("invalid HTTP header name"));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok((a.to_owned(), b.to_owned(), headers))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn has_token(value: &str, token: &str) -> bool {
    value.split(',').any(|p| p.trim().eq_ignore_ascii_case(token))
}

fn host_part(host: &str) -> &str {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

fn host_matches(actual: &str, expected: &str) -> bool {
    actual.eq_ignore_ascii_case(expected) || host_part(actual).eq_ignore_ascii_case(host_part(expected))
}

fn ws_accept(key: &str) -> String {
    use base64::Engine;
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

pub async fn connect(
    mut stream: BoxStream,
    cfg: &HttpUpgradeClientConfig,
    fallback_host: &str,
    port: u16,
) -> Result<BoxStream> {
    let host = cfg.host.clone().filter(|h| !h.is_empty()).unwrap_or_else(|| fallback_host.to_owned());
    if !safe_token(&host) || !safe_token(&cfg.path) {
        return Err(Error::InvalidConfig("invalid HTTPUpgrade host or path".into()));
    }
    let mut key = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
    let key = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(key)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        cfg.path, host, key
    );
    for (name, value) in &cfg.headers {
        let lower = name.to_ascii_lowercase();
        if lower.is_empty()
            || !safe_token(name)
            || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            || matches!(lower.as_str(), "host" | "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-version")
        {
            continue;
        }
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, rest) = read_head(&mut stream).await?;
    let (version, status, headers) = parse_head(&head)?;
    if version != "HTTP/1.1" || !status.starts_with("101") {
        return Err(Error::Transport("HTTPUpgrade: server did not switch protocols".into()));
    }
    let upgrade_ok = header(&headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_ok = header(&headers, "connection").is_some_and(|v| has_token(v, "upgrade"));
    if !upgrade_ok || !conn_ok {
        return Err(Error::Transport("HTTPUpgrade: invalid upgrade response headers".into()));
    }
    if let Some(accept) = header(&headers, "sec-websocket-accept") {
        if accept != ws_accept(&key) {
            return Err(Error::Transport("HTTPUpgrade: bad Sec-WebSocket-Accept".into()));
        }
    }
    let _ = port;
    if rest.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(rest, stream)))
    }
}

async fn reject(mut stream: BoxStream, status: &str, reason: &str) -> Result<()> {
    let msg = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.flush().await;
    Err(Error::Protocol("HTTPUpgrade request rejected"))
}

pub async fn accept(stream: BoxStream, cfg: &HttpUpgradeServerConfig) -> Result<PrefixedStream<BoxStream>> {
    let mut stream = stream;
    let (head, rest) = read_head(&mut stream).await?;
    let (method, target, headers) = match parse_head(&head) {
        Ok(v) => v,
        Err(e) => {
            reject(stream, "400", "Bad Request").await?;
            return Err(e);
        }
    };
    if method != "GET" {
        reject(stream, "405", "Method Not Allowed").await?;
        return Err(Error::Protocol("HTTPUpgrade: method not GET"));
    }
    let path = target.split('?').next().unwrap_or(&target);
    if path != cfg.path {
        reject(stream, "404", "Not Found").await?;
        return Err(Error::Protocol("HTTPUpgrade: bad path"));
    }
    if let Some(expected) = cfg.host.as_deref().filter(|h| !h.is_empty()) {
        let actual = header(&headers, "host").unwrap_or("");
        if !host_matches(actual, expected) {
            reject(stream, "400", "Bad Request").await?;
            return Err(Error::Protocol("HTTPUpgrade: bad Host header"));
        }
    }
    let upgrade_ok = header(&headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_ok = header(&headers, "connection").is_some_and(|v| has_token(v, "upgrade"));
    if !upgrade_ok || !conn_ok {
        reject(stream, "400", "Bad Request").await?;
        return Err(Error::Protocol("HTTPUpgrade: missing upgrade headers"));
    }
    let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n");
    if let Some(key) = header(&headers, "sec-websocket-key") {
        resp.push_str(&format!("Sec-WebSocket-Accept: {}\r\n", ws_accept(key)));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(PrefixedStream::new(rest, stream))
}

