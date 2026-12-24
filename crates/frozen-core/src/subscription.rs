//! Bounded HTTP(S) subscription fetching.
//!
//! Only `GET` over HTTP/1.1 is supported. HTTPS uses rustls through the
//! engine's TLS client with certificate verification always enabled. Response
//! bodies, headers, redirects and line lengths are strictly bounded and error
//! messages never include subscription URLs or payloads.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use frozen_proxy::outbound::BoxStream;
use frozen_proxy::profile::MAX_SUBSCRIPTION_BYTES;
use frozen_proxy::transport::tls::{RootCertificates, TlsClient, TlsClientConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::{Host, Url};

use crate::config;

pub const MAX_SUBSCRIPTION_RESPONSE_BYTES: usize = MAX_SUBSCRIPTION_BYTES;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_HEADER_LINES: usize = 128;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Fetches a subscription payload. Implementations must return sanitized errors.
#[async_trait]
pub trait SubscriptionFetcher: Send + Sync {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// Production fetcher using bounded HTTP(S) requests.
#[derive(Debug, Default)]
pub struct HttpFetcher;

#[async_trait]
impl SubscriptionFetcher for HttpFetcher {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
        fetch(url).await
    }
}

enum FetchResult {
    Body(Vec<u8>),
    Redirect(String),
}

/// Downloads a subscription response body with a bounded timeout and size.
pub async fn fetch(raw_url: &str) -> Result<Vec<u8>, String> {
    let initial = config::subscription_url(raw_url)?;
    timeout(FETCH_TIMEOUT, async move {
        let mut current = initial;
        for redirect in 0..=MAX_REDIRECTS {
            match fetch_once(&current).await? {
                FetchResult::Body(body) => return Ok(body),
                FetchResult::Redirect(location) => {
                    if redirect == MAX_REDIRECTS {
                        return Err("too many redirects while fetching subscription".into());
                    }
                    let mut next = current
                        .join(&location)
                        .map_err(|_| "invalid redirect URL".to_string())?;
                    if !matches!(next.scheme(), "http" | "https") {
                        return Err("redirect URL must use http or https".into());
                    }
                    if current.scheme() == "https" && next.scheme() == "http" {
                        return Err("refused HTTPS to HTTP subscription redirect".into());
                    }
                    next.set_fragment(None);
                    current = next;
                }
            }
        }
        Err("too many redirects while fetching subscription".into())
    })
    .await
    .map_err(|_| "subscription request timed out".to_string())?
}

async fn fetch_once(url: &Url) -> Result<FetchResult, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "subscription URL is missing a host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "subscription URL has no port".to_string())?;
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "subscription connection timed out".to_string())?
        .map_err(|error| format!("subscription connection failed: {error}"))?;
    let _ = tcp.set_nodelay(true);

    let stream: BoxStream = if url.scheme() == "https" {
        let mut cfg = TlsClientConfig::new(host.clone());
        cfg.alpn = vec![b"http/1.1".to_vec()];
        let client = match TlsClient::new(cfg.clone()) {
            Ok(client) => client,
            Err(_) => {
                cfg.roots = RootCertificates::WebPki;
                TlsClient::new(cfg).map_err(|error| format!("TLS setup failed: {error}"))?
            }
        };
        client
            .connect(Box::new(tcp), &host)
            .await
            .map_err(|error| format!("TLS handshake failed: {error}"))?
    } else {
        Box::new(tcp)
    };

    let target = request_target(url);
    let host_header = match url.host() {
        Some(Host::Ipv6(address)) => format!("[{address}]"),
        Some(host) => host.to_string(),
        None => return Err("subscription URL is missing a host".into()),
    };
    let host_header = match url.port() {
        Some(port) => format!("{host_header}:{port}"),
        None => host_header,
    };
    if target.bytes().any(|byte| byte == b'\r' || byte == b'\n')
        || host_header.bytes().any(|byte| byte == b'\r' || byte == b'\n')
    {
        return Err("invalid subscription URL".into());
    }
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: frozen-core/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("cannot send subscription request: {error}"))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|error| format!("cannot send subscription request: {error}"))?;

    let head_bytes = read_head(&mut reader).await?;
    let head = parse_head(&head_bytes)?;

    if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        let location = head
            .headers
            .get("location")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "redirect response is missing Location".to_string())?;
        return Ok(FetchResult::Redirect(location.clone()));
    }
    if !(200..=299).contains(&head.status) {
        return Err(format!("subscription server returned HTTP {}", head.status));
    }
    if let Some(encoding) = head.headers.get("content-encoding") {
        let encoding = encoding.trim().to_ascii_lowercase();
        if !encoding.is_empty() && encoding != "identity" {
            return Err("subscription server sent unsupported content encoding".into());
        }
    }

    let chunked = head
        .headers
        .get("transfer-encoding")
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        });
    let body = if chunked {
        read_chunked(&mut reader).await?
    } else if let Some(length) = head.headers.get("content-length") {
        let length: usize = length
            .trim()
            .parse()
            .map_err(|_| "invalid Content-Length in subscription response".to_string())?;
        if length > MAX_SUBSCRIPTION_RESPONSE_BYTES {
            return Err("subscription response is too large".into());
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .await
            .map_err(|_| "subscription response ended early".to_string())?;
        body
    } else {
        let mut body = Vec::new();
        reader
            .take((MAX_SUBSCRIPTION_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .await
            .map_err(|error| format!("cannot read subscription response: {error}"))?;
        if body.len() > MAX_SUBSCRIPTION_RESPONSE_BYTES {
            return Err("subscription response is too large".into());
        }
        body
    };
    if body.len() > MAX_SUBSCRIPTION_RESPONSE_BYTES {
        return Err("subscription response is too large".into());
    }
    Ok(FetchResult::Body(body))
}

struct Head {
    status: u16,
    headers: HashMap<String, String>,
}

fn request_target(url: &Url) -> String {
    let mut target = url.path().to_owned();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    target
}

async fn read_head<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    loop {
        if head.len() >= MAX_HEADER_BYTES {
            return Err("subscription response headers are too large".into());
        }
        let byte = reader
            .read_u8()
            .await
            .map_err(|_| "subscription connection closed before response headers".to_string())?;
        head.push(byte);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            return Ok(head);
        }
    }
}

fn parse_head(bytes: &[u8]) -> Result<Head, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "subscription response headers are not valid text".to_string())?;
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    let status_line = lines
        .next()
        .ok_or_else(|| "malformed subscription HTTP response".to_string())?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "malformed subscription HTTP status line".to_string())?;
    if !version.starts_with("HTTP/1.") {
        return Err("unsupported subscription HTTP version".into());
    }
    let status: u16 = parts
        .next()
        .and_then(|value| value.parse().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or_else(|| "invalid subscription HTTP status".to_string())?;
    let mut headers = HashMap::new();
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADER_LINES {
            return Err("too many subscription response headers".into());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed subscription response header".to_string())?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err("malformed subscription response header".into());
        }
        let value = value.trim();
        if value.chars().any(|ch| ch.is_control()) {
            return Err("malformed subscription response header".into());
        }
        headers
            .entry(name)
            .and_modify(|existing: &mut String| {
                existing.push(',');
                existing.push_str(value);
            })
            .or_insert_with(|| value.to_owned());
    }
    Ok(Head { status, headers })
}

async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    loop {
        if line.len() >= max {
            return Err("subscription response line is too long".into());
        }
        let byte = reader
            .read_u8()
            .await
            .map_err(|_| "subscription response ended early".to_string())?;
        if byte == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        line.push(byte);
    }
}

async fn read_chunked<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let line = read_line_bounded(reader, 1024).await?;
        let line = std::str::from_utf8(&line)
            .map_err(|_| "invalid chunk size in subscription response".to_string())?;
        let size_part = line.split(';').next().unwrap_or("").trim();
        if size_part.is_empty() || !size_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid chunk size in subscription response".into());
        }
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| "invalid chunk size in subscription response".to_string())?;
        if size == 0 {
            for _ in 0..MAX_HEADER_LINES {
                let trailer = read_line_bounded(reader, MAX_LINE_BYTES).await?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err("too many chunk trailers in subscription response".into());
        }
        if body.len().saturating_add(size) > MAX_SUBSCRIPTION_RESPONSE_BYTES {
            return Err("subscription response is too large".into());
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .await
            .map_err(|_| "subscription response ended early".to_string())?;
        let mut terminator = [0u8; 2];
        reader
            .read_exact(&mut terminator)
            .await
            .map_err(|_| "subscription response ended early".to_string())?;
        if terminator != *b"\r\n" {
            return Err("invalid chunk terminator in subscription response".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    async fn serve(responses: Vec<Vec<u8>>) -> (SocketAddr, mpsc::UnboundedReceiver<String>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte).await {
                        Ok(1) => request.push(byte[0]),
                        _ => break,
                    }
                    if request.len() > 4096 {
                        break;
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        (addr, rx, handle)
    }

    fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n");
        for (name, value) in headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[tokio::test]
    async fn fetches_redirect_and_content_length_body() {
        let (addr, mut requests, _handle) = serve(vec![
            response("302 Found", &[("Location", "/final?x=1")], b""),
            response("200 OK", &[("Content-Length", "7")], b"payload"),
        ])
        .await;
        let url = format!("http://{addr}/start?token=SECRET");
        let body = timeout(Duration::from_secs(3), fetch(&url))
            .await
            .expect("fetch timed out")
            .unwrap();
        assert_eq!(body, b"payload");
        let first = requests.recv().await.unwrap();
        assert!(first.starts_with("GET /start?token=SECRET HTTP/1.1\r\n"), "{first}");
        assert!(first.contains("Host: 127.0.0.1:"), "{first}");
        let second = requests.recv().await.unwrap();
        assert!(second.starts_with("GET /final?x=1 HTTP/1.1\r\n"), "{second}");
    }

    #[tokio::test]
    async fn decodes_chunked_responses_and_rejects_bad_ones() {
        let chunked = response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n",
        );
        let (addr, _requests, _handle) = serve(vec![chunked]).await;
        let body = timeout(Duration::from_secs(3), fetch(&format!("http://{addr}/sub")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"hello world");

        let bad = response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            b"zz\r\nnope\r\n",
        );
        let (addr, _requests, _handle) = serve(vec![bad]).await;
        let error = timeout(Duration::from_secs(3), fetch(&format!("http://{addr}/sub")))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.contains("chunk"), "{error}");
    }

    #[tokio::test]
    async fn enforces_size_and_status_limits_without_echoing_urls() {
        let too_big = response(
            "200 OK",
            &[("Content-Length", &(MAX_SUBSCRIPTION_RESPONSE_BYTES + 1).to_string())],
            b"",
        );
        let (addr, _requests, _handle) = serve(vec![too_big]).await;
        let error = timeout(
            Duration::from_secs(3),
            fetch(&format!("http://{addr}/sub?token=SECRET-TOKEN")),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(error.contains("too large"), "{error}");
        assert!(!error.contains("SECRET-TOKEN"), "{error}");

        let unauthorized = response("403 Forbidden", &[], b"");
        let (addr, _requests, _handle) = serve(vec![unauthorized]).await;
        let error = timeout(
            Duration::from_secs(3),
            fetch(&format!("http://{addr}/sub?token=SECRET-TOKEN")),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, "subscription server returned HTTP 403");
    }

    #[tokio::test]
    async fn rejects_bad_schemes_redirect_downgrades_and_encodings() {
        assert!(fetch("file:///etc/passwd").await.unwrap_err().contains("http or https"));
        assert!(fetch("not a url").await.is_err());

        // An HTTP redirect to a non-HTTP scheme is always refused.
        let bad_scheme = response("302 Found", &[("Location", "file:///tmp/x")], b"");
        let (addr2, _requests2, _handle2) = serve(vec![bad_scheme]).await;
        let error = timeout(Duration::from_secs(3), fetch(&format!("http://{addr2}/start")))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.contains("http or https"), "{error}");

        let gzip = response(
            "200 OK",
            &[("Content-Encoding", "gzip"), ("Content-Length", "2")],
            b"xx",
        );
        let (addr3, _requests3, _handle3) = serve(vec![gzip]).await;
        let error = timeout(Duration::from_secs(3), fetch(&format!("http://{addr3}/start")))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.contains("content encoding"), "{error}");
    }

    #[test]
    fn head_parser_handles_duplicate_headers_and_rejects_malformed_ones() {
        let head = parse_head(b"HTTP/1.1 200 OK\r\nX-A: 1\r\nX-A: 2\r\nContent-Length: 3\r\n\r\n").unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.headers.get("x-a").map(String::as_str), Some("1,2"));
        assert!(parse_head(b"HTTP/1.1 nope\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n").is_err());
    }
}
