//! Hysteria2 wire protocol: QUIC variable integers, HTTP/3 authentication
//! headers, TCP request/response streams, UDP datagram messages with bounded
//! fragmentation/reassembly and the Salamander packet codec (re-exported from
//! the shared QUIC transport helpers).
use std::collections::{HashMap, VecDeque};
use std::fmt;

use http::header::{HeaderMap, HeaderValue};
use http::Request;
use rand::Rng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::{parse_host_port, Destination};
use crate::auth::Secret;
use crate::error::{Error, Result};

pub use crate::transport::quic::{salamander_decode_in_place, salamander_encode};

pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const MAX_ADDRESS_LENGTH: usize = 2048;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;
pub const MAX_UDP_SIZE: usize = 4096;
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Budget used by the reference implementation for one encrypted datagram.
pub const DEFAULT_UDP_BUDGET: usize = 1200 - 3;

// ---------- QUIC variable-length integers ----------

pub fn varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16_383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

pub fn write_varint(out: &mut Vec<u8>, value: u64) -> Result<()> {
    if value > MAX_VARINT {
        return Err(Error::Protocol("QUIC varint out of range"));
    }
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16_383 {
        out.push(0x40 | (value >> 8) as u8);
        out.push(value as u8);
    } else if value <= 1_073_741_823 {
        out.push(0x80 | (value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else {
        out.push(0xc0 | (value >> 56) as u8);
        out.push((value >> 48) as u8);
        out.push((value >> 40) as u8);
        out.push((value >> 32) as u8);
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    }
    Ok(())
}

pub fn decode_varint(input: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = input.first() else {
        return Err(Error::Protocol("truncated QUIC varint"));
    };
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Err(Error::Protocol("truncated QUIC varint"));
    }
    let mut value = u64::from(first & 0x3f);
    for &b in &input[1..len] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, len))
}

pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut value = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        reader.read_exact(&mut rest[..len - 1]).await?;
        for b in &rest[..len - 1] {
            value = (value << 8) | u64::from(*b);
        }
    }
    Ok(value)
}

pub async fn write_vstring<W: AsyncWrite + Unpin>(writer: &mut W, value: &[u8], max: usize) -> Result<()> {
    if value.len() > max {
        return Err(Error::Protocol("string too long"));
    }
    let mut head = Vec::with_capacity(8);
    write_varint(&mut head, value.len() as u64)?;
    writer.write_all(&head).await?;
    writer.write_all(value).await?;
    Ok(())
}

pub async fn read_vstring<R: AsyncRead + Unpin>(reader: &mut R, max: usize) -> Result<Vec<u8>> {
    let len = read_varint(reader).await?;
    if len > max as u64 {
        return Err(Error::Protocol("string too long"));
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn discard_exact<R: AsyncRead + Unpin>(reader: &mut R, mut len: usize) -> Result<()> {
    let mut buf = [0u8; 256];
    while len > 0 {
        let n = len.min(buf.len());
        reader.read_exact(&mut buf[..n]).await?;
        len -= n;
    }
    Ok(())
}

// ---------- padding ----------

fn padding_chars() -> &'static [u8] {
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
}

pub fn random_padding(min: usize, max_exclusive: usize) -> String {
    let (lo, hi) = if max_exclusive > min { (min, max_exclusive) } else { (min, min + 1) };
    let n = rand::thread_rng().gen_range(lo..hi);
    let chars = padding_chars();
    let mut out = String::with_capacity(n);
    let mut rng = rand::thread_rng();
    for _ in 0..n {
        out.push(chars[rng.gen_range(0..chars.len())] as char);
    }
    out
}

pub fn auth_padding() -> String {
    random_padding(256, 2048)
}

pub fn tcp_request_padding() -> String {
    random_padding(64, 512)
}

pub fn tcp_response_padding() -> String {
    random_padding(128, 1024)
}

// ---------- address strings ----------

pub fn encode_address_string(destination: &Destination) -> String {
    destination.to_string()
}

pub fn decode_address_string(value: &str) -> Result<Destination> {
    parse_host_port(value, None)
}

// ---------- HTTP/3 authentication ----------

pub const HEADER_AUTH: &str = "hysteria-auth";
pub const HEADER_UDP_ENABLED: &str = "hysteria-udp";
pub const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const HEADER_PADDING: &str = "hysteria-padding";
pub const STATUS_AUTH_OK: u16 = 233;
pub const AUTH_URL: &str = "https://hysteria/auth";

#[derive(Clone)]
pub struct AuthRequest {
    pub auth: Secret,
    /// `0` means the client does not know its receive bandwidth.
    pub rx: u64,
}

impl fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRequest")
            .field("auth", &self.auth)
            .field("rx", &self.rx)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRx {
    Auto,
    Speed(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    pub udp_enabled: bool,
    pub rx: AuthRx,
}

pub fn build_auth_request(auth: &Secret, rx: u64, padding: &str) -> Result<Request<()>> {
    if auth.expose().is_empty() {
        return Err(Error::InvalidConfig("Hysteria2 password is empty".into()));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::Protocol("auth padding too long"));
    }
    let value = HeaderValue::from_bytes(auth.expose())
        .map_err(|_| Error::InvalidConfig("Hysteria2 password is not a valid HTTP header value".into()))?;
    let mut request = Request::post(AUTH_URL)
        .body(())
        .map_err(|_| Error::InvalidConfig("cannot build Hysteria2 auth request".into()))?;
    let headers = request.headers_mut();
    headers.insert(HEADER_AUTH, value);
    headers.insert(
        HEADER_CC_RX,
        HeaderValue::from_str(&rx.to_string()).map_err(|_| Error::Protocol("invalid rx"))?,
    );
    headers.insert(
        HEADER_PADDING,
        HeaderValue::from_str(padding).map_err(|_| Error::Protocol("invalid padding"))?,
    );
    Ok(request)
}

pub fn parse_auth_request(headers: &HeaderMap) -> Result<AuthRequest> {
    let auth = headers.get(HEADER_AUTH).ok_or(Error::Auth)?;
    let auth = Secret::new(auth.as_bytes().to_vec());
    let rx = headers
        .get(HEADER_CC_RX)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(AuthRequest { auth, rx })
}

pub fn auth_response_headers(udp_enabled: bool, rx: AuthRx, padding: &str) -> Result<HeaderMap> {
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::Protocol("auth padding too long"));
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        HEADER_UDP_ENABLED,
        HeaderValue::from_static(if udp_enabled { "true" } else { "false" }),
    );
    let rx_value = match rx {
        AuthRx::Auto => "auto".to_owned(),
        AuthRx::Speed(v) => v.to_string(),
    };
    headers.insert(
        HEADER_CC_RX,
        HeaderValue::from_str(&rx_value).map_err(|_| Error::Protocol("invalid rx"))?,
    );
    headers.insert(
        HEADER_PADDING,
        HeaderValue::from_str(padding).map_err(|_| Error::Protocol("invalid padding"))?,
    );
    Ok(headers)
}

pub fn parse_auth_response(headers: &HeaderMap) -> AuthResponse {
    let udp_enabled = headers
        .get(HEADER_UDP_ENABLED)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let rx = match headers.get(HEADER_CC_RX).and_then(|v| v.to_str().ok()) {
        Some("auto") => AuthRx::Auto,
        Some(s) => AuthRx::Speed(s.parse::<u64>().unwrap_or(0)),
        None => AuthRx::Speed(0),
    };
    AuthResponse { udp_enabled, rx }
}

/// Constant-time credential check over all configured users. Returns the
/// matching user name.
pub fn verify_auth<'a>(users: &'a [(String, Secret)], request: &AuthRequest) -> Option<&'a str> {
    let candidate = request.auth.expose();
    let mut matched: Option<&str> = None;
    for (name, password) in users {
        let eq = password.expose().ct_eq(candidate);
        if bool::from(eq) {
            matched = Some(name.as_str());
        }
    }
    matched
}

// ---------- TCP request / response ----------

/// Server-side TCP request body, after the `0x401` frame type has been read.
pub async fn read_tcp_request_body<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let addr_len = read_varint(reader).await?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH as u64 {
        return Err(Error::Protocol("invalid Hysteria2 address length"));
    }
    let mut addr = vec![0u8; addr_len as usize];
    reader.read_exact(&mut addr).await?;
    let address = String::from_utf8(addr).map_err(|_| Error::Protocol("Hysteria2 address is not UTF-8"))?;
    let padding = read_varint(reader).await?;
    if padding > MAX_PADDING_LENGTH as u64 {
        return Err(Error::Protocol("invalid Hysteria2 padding length"));
    }
    discard_exact(reader, padding as usize).await?;
    Ok(address)
}

pub async fn read_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let frame = read_varint(reader).await?;
    if frame != FRAME_TYPE_TCP_REQUEST {
        return Err(Error::Protocol("unexpected Hysteria2 frame type"));
    }
    read_tcp_request_body(reader).await
}

pub async fn write_tcp_request<W: AsyncWrite + Unpin>(writer: &mut W, address: &str, padding: &str) -> Result<()> {
    if address.is_empty() || address.len() > MAX_ADDRESS_LENGTH {
        return Err(Error::Protocol("invalid Hysteria2 address length"));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::Protocol("invalid Hysteria2 padding length"));
    }
    let mut head = Vec::with_capacity(16 + address.len());
    write_varint(&mut head, FRAME_TYPE_TCP_REQUEST)?;
    write_varint(&mut head, address.len() as u64)?;
    head.extend_from_slice(address.as_bytes());
    write_varint(&mut head, padding.len() as u64)?;
    writer.write_all(&head).await?;
    writer.write_all(padding.as_bytes()).await?;
    Ok(())
}

pub async fn write_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ok: bool,
    message: &str,
    padding: &str,
) -> Result<()> {
    if message.len() > MAX_MESSAGE_LENGTH {
        return Err(Error::Protocol("Hysteria2 response message too long"));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(Error::Protocol("invalid Hysteria2 padding length"));
    }
    let mut out = Vec::with_capacity(16 + message.len());
    out.push(if ok { 0 } else { 1 });
    write_varint(&mut out, message.len() as u64)?;
    out.extend_from_slice(message.as_bytes());
    write_varint(&mut out, padding.len() as u64)?;
    out.extend_from_slice(padding.as_bytes());
    writer.write_all(&out).await?;
    Ok(())
}

pub async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(bool, String)> {
    let status = reader.read_u8().await?;
    if status > 1 {
        return Err(Error::Protocol("invalid Hysteria2 TCP response status"));
    }
    let message = read_vstring(reader, MAX_MESSAGE_LENGTH).await?;
    let message = String::from_utf8(message).map_err(|_| Error::Protocol("Hysteria2 message is not UTF-8"))?;
    let padding = read_varint(reader).await?;
    if padding > MAX_PADDING_LENGTH as u64 {
        return Err(Error::Protocol("invalid Hysteria2 padding length"));
    }
    discard_exact(reader, padding as usize).await?;
    Ok((status == 0, message))
}

// ---------- UDP messages ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub fragment_id: u8,
    pub fragment_total: u8,
    pub destination: String,
    pub payload: Vec<u8>,
}

pub fn encode_udp_message(message: &UdpMessage) -> Result<Vec<u8>> {
    if message.destination.is_empty() || message.destination.len() > MAX_ADDRESS_LENGTH {
        return Err(Error::Protocol("invalid Hysteria2 destination length"));
    }
    if message.payload.len() > MAX_UDP_SIZE {
        return Err(Error::Protocol("Hysteria2 UDP payload too large"));
    }
    if message.fragment_total == 0 || message.fragment_id >= message.fragment_total {
        return Err(Error::Protocol("invalid Hysteria2 fragment fields"));
    }
    let mut out = Vec::with_capacity(8 + 2 + message.destination.len() + message.payload.len());
    out.extend_from_slice(&message.session_id.to_be_bytes());
    out.extend_from_slice(&message.packet_id.to_be_bytes());
    out.push(message.fragment_id);
    out.push(message.fragment_total);
    write_varint(&mut out, message.destination.len() as u64)?;
    out.extend_from_slice(message.destination.as_bytes());
    out.extend_from_slice(&message.payload);
    Ok(out)
}

pub fn decode_udp_message(data: &[u8]) -> Result<UdpMessage> {
    if data.len() < 8 {
        return Err(Error::Protocol("truncated Hysteria2 UDP message"));
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes(data[4..6].try_into().unwrap());
    let fragment_id = data[6];
    let fragment_total = data[7];
    if fragment_total == 0 || fragment_id >= fragment_total {
        return Err(Error::Protocol("invalid Hysteria2 fragment fields"));
    }
    let (addr_len, used) = decode_varint(&data[8..])?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH as u64 {
        return Err(Error::Protocol("invalid Hysteria2 destination length"));
    }
    let start = 8 + used;
    let end = start
        .checked_add(addr_len as usize)
        .ok_or(Error::Protocol("Hysteria2 UDP message overflow"))?;
    if end > data.len() {
        return Err(Error::Protocol("truncated Hysteria2 UDP message"));
    }
    let destination = std::str::from_utf8(&data[start..end])
        .map_err(|_| Error::Protocol("Hysteria2 destination is not UTF-8"))?
        .to_owned();
    let payload = &data[end..];
    if payload.len() > MAX_UDP_SIZE {
        return Err(Error::Protocol("Hysteria2 UDP payload too large"));
    }
    Ok(UdpMessage {
        session_id,
        packet_id,
        fragment_id,
        fragment_total,
        destination,
        payload: payload.to_vec(),
    })
}

pub fn udp_header_size(destination: &str) -> usize {
    8 + varint_len(destination.len() as u64) + destination.len()
}

/// Splits a message so that each encoded fragment fits in `max_packet_size`.
pub fn fragment_udp_message(message: UdpMessage, max_packet_size: usize) -> Result<Vec<UdpMessage>> {
    if message.payload.len() > MAX_UDP_SIZE {
        return Err(Error::Protocol("Hysteria2 UDP payload too large"));
    }
    let header = udp_header_size(&message.destination);
    if header == 0 || max_packet_size <= header {
        return Err(Error::Protocol("Hysteria2 UDP datagram budget too small"));
    }
    let chunk = max_packet_size - header;
    if message.payload.len() <= chunk {
        let mut single = message;
        single.fragment_id = 0;
        single.fragment_total = 1;
        return Ok(vec![single]);
    }
    let total = message.payload.len().div_ceil(chunk);
    if total > u8::MAX as usize {
        return Err(Error::Protocol("too many Hysteria2 UDP fragments"));
    }
    let mut out = Vec::with_capacity(total);
    for (index, chunk_data) in message.payload.chunks(chunk).enumerate() {
        out.push(UdpMessage {
            session_id: message.session_id,
            packet_id: message.packet_id,
            fragment_id: index as u8,
            fragment_total: total as u8,
            destination: message.destination.clone(),
            payload: chunk_data.to_vec(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedUdp {
    pub session_id: u32,
    pub packet_id: u16,
    pub destination: String,
    pub payload: Vec<u8>,
}

const MAX_PENDING_REASSEMBLIES: usize = 128;
const MAX_REASSEMBLY_BYTES: usize = 1024 * 1024;

struct Reassembly {
    total: u8,
    destination: String,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
}

/// Bounded fragment reassembler keyed by `(session_id, packet_id)`.
#[derive(Default)]
pub struct UdpReassembler {
    pending: HashMap<(u32, u16), Reassembly>,
    order: VecDeque<(u32, u16)>,
    bytes: usize,
}

impl UdpReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    fn evict_until(&mut self, extra: usize) {
        while self.pending.len() >= MAX_PENDING_REASSEMBLIES
            || (self.bytes + extra > MAX_REASSEMBLY_BYTES && !self.pending.is_empty())
        {
            let Some(key) = self.order.pop_front() else { break };
            if let Some(entry) = self.pending.remove(&key) {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
            }
        }
    }

    /// Feeds one message. Returns a completed datagram when all fragments have
    /// arrived. Invalid, duplicate and incomplete fragments yield `None`.
    pub fn push(&mut self, message: UdpMessage) -> Option<CompletedUdp> {
        if message.fragment_total <= 1 {
            if message.payload.len() > MAX_UDP_SIZE {
                return None;
            }
            return Some(CompletedUdp {
                session_id: message.session_id,
                packet_id: message.packet_id,
                destination: message.destination,
                payload: message.payload,
            });
        }
        if message.fragment_id >= message.fragment_total {
            return None;
        }
        let key = (message.session_id, message.packet_id);
        if !self.pending.contains_key(&key) {
            let extra = message.payload.len();
            self.evict_until(extra);
            self.pending.insert(
                key,
                Reassembly {
                    total: message.fragment_total,
                    destination: message.destination.clone(),
                    fragments: vec![None; message.fragment_total as usize],
                    received: 0,
                    bytes: 0,
                },
            );
            self.order.push_back(key);
        }
        let entry = self.pending.get_mut(&key)?;
        if entry.total != message.fragment_total {
            // Fragment layout changed mid-packet: restart this packet.
            self.bytes = self.bytes.saturating_sub(entry.bytes);
            entry.total = message.fragment_total;
            entry.destination = message.destination.clone();
            entry.fragments = vec![None; message.fragment_total as usize];
            entry.received = 0;
            entry.bytes = 0;
        }
        let slot = &mut entry.fragments[message.fragment_id as usize];
        if slot.is_some() {
            return None; // duplicate fragment
        }
        if self.bytes + entry.bytes + message.payload.len() > MAX_REASSEMBLY_BYTES {
            return None;
        }
        *slot = Some(message.payload.clone());
        entry.received += 1;
        entry.bytes += message.payload.len();
        self.bytes += message.payload.len();
        if entry.received != entry.fragments.len() {
            return None;
        }
        let done = self.pending.remove(&key)?;
        self.bytes = self.bytes.saturating_sub(done.bytes);
        let total_len: usize = done.fragments.iter().map(|f| f.as_ref().map_or(0, Vec::len)).sum();
        if total_len == 0 || total_len > MAX_UDP_SIZE {
            return None;
        }
        let destination = done.destination;
        let mut payload = Vec::with_capacity(total_len);
        for fragment in done.fragments {
            payload.extend_from_slice(fragment.as_deref()?);
        }
        Some(CompletedUdp {
            session_id: message.session_id,
            packet_id: message.packet_id,
            destination,
            payload,
        })
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_and_boundaries() {
        for value in [0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, MAX_VARINT] {
            let mut buf = Vec::new();
            write_varint(&mut buf, value).unwrap();
            assert_eq!(buf.len(), varint_len(value));
            let (decoded, used) = decode_varint(&buf).unwrap();
            assert_eq!((decoded, used), (value, buf.len()));
        }
        let mut buf = Vec::new();
        assert!(write_varint(&mut buf, MAX_VARINT + 1).is_err());
        for n in 0..4 {
            assert!(decode_varint(&[0xc0, 0, 0, 0][..n]).is_err());
        }
    }

    #[tokio::test]
    async fn tcp_codecs_round_trip_and_reject_truncation() {
        assert_eq!(read_varint(&mut &[0x44, 0x01][..]).await.unwrap(), 0x401);
        let mut buf = Vec::new();
        write_tcp_request(&mut buf, "[2001:db8::1]:443", "abcd").await.unwrap();
        assert_eq!(read_tcp_request(&mut buf.as_slice()).await.unwrap(), "[2001:db8::1]:443");
        for n in 0..buf.len() {
            assert!(read_tcp_request(&mut &buf[..n]).await.is_err(), "len {n}");
        }
        let mut buf = Vec::new();
        write_tcp_response(&mut buf, true, "ok", "xyz").await.unwrap();
        assert_eq!(read_tcp_response(&mut buf.as_slice()).await.unwrap(), (true, "ok".into()));
        for n in 0..buf.len() {
            assert!(read_tcp_response(&mut &buf[..n]).await.is_err(), "len {n}");
        }
        // Oversized lengths are rejected before allocation.
        let mut bad = Vec::new();
        write_varint(&mut bad, MAX_ADDRESS_LENGTH as u64 + 1).unwrap();
        assert!(read_tcp_request_body(&mut &bad[..]).await.is_err());
        let mut bad = Vec::new();
        bad.push(0);
        write_varint(&mut bad, MAX_MESSAGE_LENGTH as u64 + 1).unwrap();
        assert!(read_tcp_response(&mut &bad[..]).await.is_err());
        // Unknown status byte.
        assert!(read_tcp_response(&mut &[2u8, 0, 0, 0][..]).await.is_err());
    }

    #[test]
    fn auth_headers_round_trip_and_redaction() {
        let secret = Secret::new("correct horse battery staple");
        let request = build_auth_request(&secret, 0, "padding").unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().host(), Some("hysteria"));
        assert_eq!(request.uri().path(), "/auth");
        let parsed = parse_auth_request(request.headers()).unwrap();
        assert!(bool::from(parsed.auth.expose().ct_eq(secret.expose())));
        assert_eq!(parsed.rx, 0);
        assert!(!format!("{parsed:?}").contains("correct"));
        assert!(!format!("{secret:?}").contains("correct"));

        let headers = auth_response_headers(true, AuthRx::Auto, "abc").unwrap();
        assert_eq!(parse_auth_response(&headers), AuthResponse { udp_enabled: true, rx: AuthRx::Auto });
        let headers = auth_response_headers(false, AuthRx::Speed(1234), "abc").unwrap();
        assert_eq!(parse_auth_response(&headers), AuthResponse { udp_enabled: false, rx: AuthRx::Speed(1234) });
        assert_eq!(parse_auth_response(&HeaderMap::new()), AuthResponse { udp_enabled: false, rx: AuthRx::Speed(0) });
        assert!(parse_auth_request(&HeaderMap::new()).is_err());
    }

    #[test]
    fn udp_message_codec_and_fragmentation() {
        let message = UdpMessage {
            session_id: 0x11223344,
            packet_id: 0x5566,
            fragment_id: 0,
            fragment_total: 1,
            destination: "example.com:53".into(),
            payload: vec![7u8; 3000],
        };
        let encoded = encode_udp_message(&message).unwrap();
        assert_eq!(decode_udp_message(&encoded).unwrap(), message);
        for n in 0..encoded.len().min(20) {
            assert!(decode_udp_message(&encoded[..n]).is_err());
        }
        let oversized = UdpMessage { payload: vec![0; MAX_UDP_SIZE + 1], ..message.clone() };
        assert!(encode_udp_message(&oversized).is_err());

        let fragments = fragment_udp_message(message.clone(), 1200).unwrap();
        assert_eq!(fragments.len(), 3);
        assert!(fragments.iter().all(|f| encode_udp_message(f).unwrap().len() <= 1200));
        assert!(fragments.iter().all(|f| f.fragment_total == 3));
        assert!(fragment_udp_message(message.clone(), 10).is_err());

        let mut reassembler = UdpReassembler::new();
        let mut out = None;
        // Out of order, with a duplicate and an invalid id.
        let order = [2usize, 0, 0, 1];
        for i in order {
            out = reassembler.push(fragments[i].clone());
        }
        let done = out.unwrap();
        assert_eq!(done.session_id, message.session_id);
        assert_eq!(done.destination, message.destination);
        assert_eq!(done.payload, message.payload);
        assert_eq!(reassembler.pending(), 0);

        // Empty / incomplete / mismatched fragments never complete.
        let mut r = UdpReassembler::new();
        let mut first = fragments[0].clone();
        first.fragment_id = 1;
        first.fragment_total = 2;
        assert!(r.push(first).is_none());
        let mut bad = fragments[0].clone();
        bad.fragment_id = 2;
        bad.fragment_total = 2;
        assert!(encode_udp_message(&bad).is_err());
    }

    #[test]
    fn reassembler_is_bounded() {
        let mut reassembler = UdpReassembler::new();
        for id in 0..(MAX_PENDING_REASSEMBLIES as u16 + 20) {
            let msg = UdpMessage {
                session_id: 1,
                packet_id: id,
                fragment_id: 0,
                fragment_total: 2,
                destination: "127.0.0.1:9".into(),
                payload: vec![1; 100],
            };
            assert!(reassembler.push(msg).is_none());
        }
        assert!(reassembler.pending() <= MAX_PENDING_REASSEMBLIES);
    }

    #[test]
    fn salamander_codec_round_trip() {
        for len in [1usize, 2, 15, 1200, 4096] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let mut encoded = salamander_encode(b"secret", &payload);
            assert_eq!(encoded.len(), payload.len() + 8);
            assert!(!encoded[8..].iter().eq(payload.iter()));
            let decoded = salamander_decode_in_place(b"secret", &mut encoded).unwrap();
            assert_eq!(decoded, &payload[..]);
            // A packet with only salt (or less) is dropped.
            assert!(salamander_decode_in_place(b"secret", &mut vec![0u8; 8]).is_none());
        }
    }

    #[test]
    fn address_strings() {
        for dest in [
            Destination { host: crate::address::Host::Domain("example.com".into()), port: 443 },
            Destination::from("127.0.0.1:80".parse::<std::net::SocketAddr>().unwrap()),
            Destination::from("[::1]:8080".parse::<std::net::SocketAddr>().unwrap()),
        ] {
            let s = encode_address_string(&dest);
            assert_eq!(decode_address_string(&s).unwrap(), dest);
        }
    }
}
