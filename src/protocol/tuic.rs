//! TUIC v5 wire protocol: UUID/token authentication, address encoding,
//! Connect/Dissociate/Heartbeat commands and the UDP Packet message with
//! bounded fragmentation and reassembly.
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::address::{Destination, Host};
use crate::auth::Secret;
use crate::error::{Error, Result};

pub const VERSION: u8 = 5;
pub const COMMAND_AUTHENTICATE: u8 = 0x00;
pub const COMMAND_CONNECT: u8 = 0x01;
pub const COMMAND_PACKET: u8 = 0x02;
pub const COMMAND_DISSOCIATE: u8 = 0x03;
pub const COMMAND_HEARTBEAT: u8 = 0x04;
pub const AUTH_REQUEST_LEN: usize = 2 + 16 + 32;
pub const MAX_UDP_SIZE: usize = u16::MAX as usize;
pub const MAX_DOMAIN_LENGTH: usize = 255;
/// Reference implementation budget for one QUIC datagram (1200-byte path
/// budget minus 3 bytes of QUIC framing).
pub const DEFAULT_DATAGRAM_BUDGET: usize = 1200 - 3;

const AF_DOMAIN: u8 = 0x00;
const AF_IPV4: u8 = 0x01;
const AF_IPV6: u8 = 0x02;
const AF_EMPTY: u8 = 0xff;

/// A TUIC user identifier. Debug output is redacted because the UUID is part
/// of the authentication credential.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TuicUuid([u8; 16]);

impl TuicUuid {
    pub fn parse(input: &str) -> Result<Self> {
        let parsed = uuid::Uuid::parse_str(input).map_err(|_| Error::InvalidConfig("invalid TUIC UUID".into()))?;
        Ok(Self(parsed.into_bytes()))
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for TuicUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TuicUuid([redacted])")
    }
}

impl std::str::FromStr for TuicUuid {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl From<[u8; 16]> for TuicUuid {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_DOMAIN_LENGTH && !name.bytes().any(|c| c <= b' ' || c == 0x7f)
}

/// Appends the TUIC `TYPE | ADDR | PORT` address form to `out`.
pub fn encode_address(out: &mut Vec<u8>, destination: &Destination) -> Result<()> {
    if destination.port == 0 {
        return Err(Error::Protocol("TUIC address port is zero"));
    }
    match &destination.host {
        Host::Domain(name) => {
            if !valid_domain(name) {
                return Err(Error::Protocol("invalid TUIC domain name"));
            }
            out.push(AF_DOMAIN);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(AF_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(AF_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&destination.port.to_be_bytes());
    Ok(())
}

/// Appends the empty (`0xff`) address used by non-first UDP fragments.
pub fn encode_empty_address(out: &mut Vec<u8>) {
    out.push(AF_EMPTY);
}

/// Length of the encoded address in bytes (including the two-byte port when
/// present, or one byte for the empty form).
pub fn encoded_address_len(destination: &Destination) -> Result<usize> {
    if destination.port == 0 {
        return Err(Error::Protocol("TUIC address port is zero"));
    }
    match &destination.host {
        Host::Domain(name) => {
            if !valid_domain(name) {
                return Err(Error::Protocol("invalid TUIC domain name"));
            }
            Ok(1 + 1 + name.len() + 2)
        }
        Host::Ip(IpAddr::V4(_)) => Ok(1 + 4 + 2),
        Host::Ip(IpAddr::V6(_)) => Ok(1 + 16 + 2),
    }
}

/// Decodes an address from the beginning of `input`, returning the address
/// (`None` for `0xff`) and the number of bytes consumed.
pub fn decode_address(input: &[u8]) -> Result<(Option<Destination>, usize)> {
    let Some(&af) = input.first() else {
        return Err(Error::Protocol("truncated TUIC address"));
    };
    match af {
        AF_EMPTY => Ok((None, 1)),
        AF_IPV4 => {
            if input.len() < 1 + 4 + 2 {
                return Err(Error::Protocol("truncated TUIC IPv4 address"));
            }
            let ip = Ipv4Addr::new(input[1], input[2], input[3], input[4]);
            let port = u16::from_be_bytes([input[5], input[6]]);
            if port == 0 {
                return Err(Error::Protocol("TUIC address port is zero"));
            }
            Ok((Some(Destination { host: Host::Ip(IpAddr::V4(ip)), port }), 7))
        }
        AF_IPV6 => {
            if input.len() < 1 + 16 + 2 {
                return Err(Error::Protocol("truncated TUIC IPv6 address"));
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&input[1..17]);
            let port = u16::from_be_bytes([input[17], input[18]]);
            if port == 0 {
                return Err(Error::Protocol("TUIC address port is zero"));
            }
            Ok((Some(Destination { host: Host::Ip(IpAddr::V6(Ipv6Addr::from(bytes))), port }), 19))
        }
        AF_DOMAIN => {
            if input.len() < 2 {
                return Err(Error::Protocol("truncated TUIC domain address"));
            }
            let len = input[1] as usize;
            if len == 0 || input.len() < 2 + len + 2 {
                return Err(Error::Protocol("truncated TUIC domain address"));
            }
            let name = std::str::from_utf8(&input[2..2 + len])
                .map_err(|_| Error::Protocol("TUIC domain is not UTF-8"))?;
            if !valid_domain(name) {
                return Err(Error::Protocol("invalid TUIC domain name"));
            }
            let port = u16::from_be_bytes([input[2 + len], input[3 + len]]);
            if port == 0 {
                return Err(Error::Protocol("TUIC address port is zero"));
            }
            Ok((Some(Destination { host: Host::Domain(name.to_owned()), port }), 2 + len + 2))
        }
        _ => Err(Error::Protocol("unknown TUIC address type")),
    }
}

async fn read_u8<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).await?;
    Ok(b[0])
}

async fn read_port<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    reader.read_exact(&mut b).await?;
    let port = u16::from_be_bytes(b);
    if port == 0 {
        return Err(Error::Protocol("TUIC address port is zero"));
    }
    Ok(port)
}

/// Reads a TUIC address from `reader`. `Ok(None)` is the empty address.
pub async fn read_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Destination>> {
    match read_u8(reader).await? {
        AF_EMPTY => Ok(None),
        AF_IPV4 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            let port = read_port(reader).await?;
            Ok(Some(Destination { host: Host::Ip(IpAddr::V4(Ipv4Addr::from(b))), port }))
        }
        AF_IPV6 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            let port = read_port(reader).await?;
            Ok(Some(Destination { host: Host::Ip(IpAddr::V6(Ipv6Addr::from(b))), port }))
        }
        AF_DOMAIN => {
            let len = read_u8(reader).await? as usize;
            if len == 0 {
                return Err(Error::Protocol("invalid TUIC domain length"));
            }
            let mut b = vec![0u8; len];
            reader.read_exact(&mut b).await?;
            let name = String::from_utf8(b).map_err(|_| Error::Protocol("TUIC domain is not UTF-8"))?;
            if !valid_domain(&name) {
                return Err(Error::Protocol("invalid TUIC domain name"));
            }
            let port = read_port(reader).await?;
            Ok(Some(Destination { host: Host::Domain(name), port }))
        }
        _ => Err(Error::Protocol("unknown TUIC address type")),
    }
}

// ---------- authentication ----------

/// Derives the 32-byte authentication token from the current TLS session.
/// The UUID is the TLS exporter label and the raw password is the context.
pub fn auth_token(connection: &quinn::Connection, uuid: &TuicUuid, password: &Secret) -> Result<[u8; 32]> {
    let mut token = [0u8; 32];
    connection
        .export_keying_material(&mut token, uuid.as_bytes(), password.expose())
        .map_err(|_| Error::Transport("TUIC keying material export failed".into()))?;
    Ok(token)
}

pub fn build_auth_request(uuid: &TuicUuid, token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_REQUEST_LEN);
    out.push(VERSION);
    out.push(COMMAND_AUTHENTICATE);
    out.extend_from_slice(uuid.as_bytes());
    out.extend_from_slice(token);
    out
}

pub fn parse_auth_request(data: &[u8]) -> Result<(TuicUuid, [u8; 32])> {
    if data.len() != AUTH_REQUEST_LEN {
        return Err(Error::Protocol("invalid TUIC authentication length"));
    }
    if data[0] != VERSION || data[1] != COMMAND_AUTHENTICATE {
        return Err(Error::Protocol("invalid TUIC authentication header"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&data[2..18]);
    let mut token = [0u8; 32];
    token.copy_from_slice(&data[18..50]);
    Ok((TuicUuid(uuid), token))
}

pub fn verify_auth_token(expected: &[u8; 32], given: &[u8; 32]) -> bool {
    bool::from(expected.as_slice().ct_eq(given.as_slice()))
}

// ---------- commands ----------

pub fn encode_connect_header(destination: &Destination) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + encoded_address_len(destination)?);
    out.push(VERSION);
    out.push(COMMAND_CONNECT);
    encode_address(&mut out, destination)?;
    Ok(out)
}

pub async fn read_connect_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(Error::Protocol("unknown TUIC version"));
    }
    if head[1] != COMMAND_CONNECT {
        return Err(Error::Protocol("unsupported TUIC stream command"));
    }
    read_address(reader)
        .await?
        .ok_or(Error::Protocol("empty TUIC connect address"))
}

pub const HEARTBEAT_MESSAGE: [u8; 2] = [VERSION, COMMAND_HEARTBEAT];

pub fn encode_dissociate(session_id: u16) -> [u8; 4] {
    let p = session_id.to_be_bytes();
    [VERSION, COMMAND_DISSOCIATE, p[0], p[1]]
}

pub async fn read_dissociate_session<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    reader.read_exact(&mut b).await?;
    Ok(u16::from_be_bytes(b))
}

// ---------- UDP Packet message ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u16,
    pub packet_id: u16,
    pub fragment_total: u8,
    pub fragment_id: u8,
    pub destination: Option<Destination>,
    pub payload: Vec<u8>,
}

fn validate_fragment_fields(fragment_total: u8, fragment_id: u8) -> Result<()> {
    if fragment_total == 0 || fragment_id >= fragment_total {
        return Err(Error::Protocol("invalid TUIC fragment fields"));
    }
    Ok(())
}

/// Encodes `[VER | PACKET] + message` (the full datagram or uni-stream payload).
pub fn encode_packet_message(message: &UdpMessage) -> Result<Vec<u8>> {
    validate_fragment_fields(message.fragment_total, message.fragment_id)?;
    if message.payload.len() > MAX_UDP_SIZE {
        return Err(Error::Protocol("TUIC UDP payload too large"));
    }
    let size = u16::try_from(message.payload.len()).map_err(|_| Error::Protocol("TUIC UDP payload too large"))?;
    let mut out = Vec::with_capacity(
        10 + message.destination.as_ref().map(encoded_address_len).transpose()?.unwrap_or(1)
            + message.payload.len(),
    );
    out.push(VERSION);
    out.push(COMMAND_PACKET);
    out.extend_from_slice(&message.session_id.to_be_bytes());
    out.extend_from_slice(&message.packet_id.to_be_bytes());
    out.push(message.fragment_total);
    out.push(message.fragment_id);
    out.extend_from_slice(&size.to_be_bytes());
    match &message.destination {
        Some(destination) => encode_address(&mut out, destination)?,
        None => encode_empty_address(&mut out),
    }
    out.extend_from_slice(&message.payload);
    Ok(out)
}

fn parse_packet_header(body: &[u8]) -> Result<(u16, u16, u8, u8, u16)> {
    if body.len() < 8 {
        return Err(Error::Protocol("truncated TUIC UDP message"));
    }
    let session_id = u16::from_be_bytes([body[0], body[1]]);
    let packet_id = u16::from_be_bytes([body[2], body[3]]);
    let fragment_total = body[4];
    let fragment_id = body[5];
    validate_fragment_fields(fragment_total, fragment_id)?;
    let size = u16::from_be_bytes([body[6], body[7]]);
    Ok((session_id, packet_id, fragment_total, fragment_id, size))
}

/// Decodes a complete `[VER | PACKET] + message` datagram.
pub fn decode_packet_message(data: &[u8]) -> Result<UdpMessage> {
    if data.len() < 2 {
        return Err(Error::Protocol("truncated TUIC message"));
    }
    if data[0] != VERSION {
        return Err(Error::Protocol("unknown TUIC version"));
    }
    if data[1] != COMMAND_PACKET {
        return Err(Error::Protocol("unknown TUIC datagram command"));
    }
    decode_packet_body(&data[2..])
}

fn decode_packet_body(body: &[u8]) -> Result<UdpMessage> {
    let (session_id, packet_id, fragment_total, fragment_id, size) = parse_packet_header(body)?;
    let (destination, consumed) = decode_address(&body[8..])?;
    let payload_start = 8 + consumed;
    let payload = &body[payload_start..];
    if payload.len() != size as usize {
        return Err(Error::Protocol("invalid TUIC UDP payload length"));
    }
    Ok(UdpMessage {
        session_id,
        packet_id,
        fragment_total,
        fragment_id,
        destination,
        payload: payload.to_vec(),
    })
}

/// Reads the UDP message body (after the `VER | PACKET` header bytes) from a
/// unidirectional stream.
pub async fn read_packet_message_body<R: AsyncRead + Unpin>(reader: &mut R) -> Result<UdpMessage> {
    let mut head = [0u8; 8];
    reader.read_exact(&mut head).await?;
    let (session_id, packet_id, fragment_total, fragment_id, size) = parse_packet_header(&head)?;
    let destination = read_address(reader).await?;
    let mut payload = vec![0u8; size as usize];
    reader.read_exact(&mut payload).await?;
    Ok(UdpMessage {
        session_id,
        packet_id,
        fragment_total,
        fragment_id,
        destination,
        payload,
    })
}

/// Maximum encoded packet size (including the two-byte command prefix) for a
/// message carrying `destination`.
pub fn packet_encoded_len(destination: &Destination, payload_len: usize) -> Result<usize> {
    let header = 10usize
        .checked_add(encoded_address_len(destination)?)
        .ok_or(Error::Protocol("TUIC packet size overflow"))?;
    header.checked_add(payload_len).ok_or(Error::Protocol("TUIC packet size overflow"))
}

/// Splits a message so every encoded fragment (prefix included) fits within
/// `max_packet_size`. Matches the reference fragmentation layout: only the
/// first fragment carries the destination address.
pub fn fragment_udp_message(message: UdpMessage, max_packet_size: usize) -> Result<Vec<UdpMessage>> {
    if message.payload.len() > MAX_UDP_SIZE {
        return Err(Error::Protocol("TUIC UDP payload too large"));
    }
    let destination = message
        .destination
        .ok_or(Error::Protocol("TUIC fragment source has no destination"))?;
    let header = 10usize
        .checked_add(encoded_address_len(&destination)?)
        .ok_or(Error::Protocol("TUIC packet size overflow"))?;
    if max_packet_size <= header {
        return Err(Error::Protocol("TUIC datagram budget too small"));
    }
    let chunk = max_packet_size - header;
    if message.payload.len() <= chunk {
        return Ok(vec![UdpMessage {
            session_id: message.session_id,
            packet_id: message.packet_id,
            fragment_total: 1,
            fragment_id: 0,
            destination: Some(destination),
            payload: message.payload,
        }]);
    }
    let total = message.payload.len().div_ceil(chunk);
    if total > u8::MAX as usize {
        return Err(Error::Protocol("too many TUIC fragments"));
    }
    let mut fragments = Vec::with_capacity(total);
    for (index, data) in message.payload.chunks(chunk).enumerate() {
        fragments.push(UdpMessage {
            session_id: message.session_id,
            packet_id: message.packet_id,
            fragment_total: total as u8,
            fragment_id: index as u8,
            destination: if index == 0 { Some(destination.clone()) } else { None },
            payload: data.to_vec(),
        });
    }
    Ok(fragments)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedUdp {
    pub session_id: u16,
    pub packet_id: u16,
    pub destination: Destination,
    pub payload: Vec<u8>,
}

const MAX_PENDING_REASSEMBLIES: usize = 64;
const MAX_REASSEMBLY_BYTES: usize = 1024 * 1024;

struct Reassembly {
    total: u8,
    destination: Option<Destination>,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
}

/// Bounded fragment reassembler keyed by packet id within one UDP relay
/// session. Old entries are evicted first and total buffered bytes are capped.
#[derive(Default)]
pub struct UdpReassembler {
    pending: HashMap<u16, Reassembly>,
    order: VecDeque<u16>,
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

    /// Feeds one message. Returns a complete datagram once all fragments have
    /// arrived; invalid, duplicate and incomplete fragments yield `None`.
    pub fn push(&mut self, message: UdpMessage) -> Option<CompletedUdp> {
        if message.fragment_total == 0 {
            return None;
        }
        if message.payload.len() > MAX_UDP_SIZE {
            return None;
        }
        if message.fragment_total == 1 {
            if message.fragment_id != 0 {
                return None;
            }
            let destination = message.destination?;
            return Some(CompletedUdp {
                session_id: message.session_id,
                packet_id: message.packet_id,
                destination,
                payload: message.payload,
            });
        }
        if message.fragment_id >= message.fragment_total {
            return None;
        }
        let key = message.packet_id;
        if !self.pending.contains_key(&key) {
            let extra = message.payload.len();
            self.evict_until(extra);
            self.pending.insert(
                key,
                Reassembly {
                    total: message.fragment_total,
                    destination: None,
                    fragments: vec![None; message.fragment_total as usize],
                    received: 0,
                    bytes: 0,
                },
            );
            self.order.push_back(key);
        }
        let fragment_id = message.fragment_id;
        let destination = message.destination;
        let payload = message.payload;
        let payload_len = payload.len();
        let entry = self.pending.get_mut(&key)?;
        if entry.total != message.fragment_total {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
            entry.total = message.fragment_total;
            entry.destination = None;
            entry.fragments = vec![None; message.fragment_total as usize];
            entry.received = 0;
            entry.bytes = 0;
        }
        if entry.fragments[fragment_id as usize].is_some() {
            return None;
        }
        let new_entry_bytes = match entry.bytes.checked_add(payload_len) {
            Some(v) if v <= MAX_UDP_SIZE => v,
            _ => return None,
        };
        if self.bytes.saturating_add(payload_len) > MAX_REASSEMBLY_BYTES {
            return None;
        }
        if fragment_id == 0 {
            entry.destination = destination;
        }
        entry.fragments[fragment_id as usize] = Some(payload);
        entry.received += 1;
        entry.bytes = new_entry_bytes;
        self.bytes += payload_len;
        if entry.received != entry.fragments.len() {
            return None;
        }
        let done = self.pending.remove(&key)?;
        self.bytes = self.bytes.saturating_sub(done.bytes);
        let destination = done.destination?;
        let mut payload = Vec::with_capacity(done.bytes);
        for fragment in done.fragments {
            payload.extend_from_slice(fragment.as_deref()?);
        }
        if payload.len() > MAX_UDP_SIZE {
            return None;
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
    use crate::address::{Host, Destination};

    fn dest_v4() -> Destination {
        Destination { host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))), port: 53 }
    }

    fn dest_v6() -> Destination {
        Destination { host: Host::Ip(IpAddr::V6("2001:db8::1".parse().unwrap())), port: 443 }
    }

    fn dest_domain() -> Destination {
        Destination { host: Host::Domain("example.com".into()), port: 8080 }
    }

    #[test]
    fn uuid_parse_and_redaction() {
        let uuid = TuicUuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        assert_eq!(uuid.as_bytes()[0], 0xb8);
        assert_eq!(format!("{uuid:?}"), "TuicUuid([redacted])");
        assert!(TuicUuid::parse("not-a-uuid").is_err());
        assert!(TuicUuid::parse("").is_err());
    }

    #[test]
    fn address_codec_round_trip_and_truncation() {
        for destination in [dest_v4(), dest_v6(), dest_domain()] {
            let mut buf = Vec::new();
            encode_address(&mut buf, &destination).unwrap();
            assert_eq!(encoded_address_len(&destination).unwrap(), buf.len());
            let (decoded, used) = decode_address(&buf).unwrap();
            assert_eq!(decoded, Some(destination));
            assert_eq!(used, buf.len());
            for n in 0..buf.len() {
                assert!(decode_address(&buf[..n]).is_err(), "truncated at {n}");
            }
        }
        let mut empty = Vec::new();
        encode_empty_address(&mut empty);
        assert_eq!(decode_address(&empty).unwrap(), (None, 1));
        assert!(decode_address(&[]).is_err());
        assert!(decode_address(&[0x7f]).is_err());
        let mut zero_port = Vec::new();
        assert!(encode_address(&mut zero_port, &Destination { host: Host::Domain("a.com".into()), port: 0 }).is_err());
        assert!(encode_address(&mut zero_port, &Destination { host: Host::Domain(String::new()), port: 1 }).is_err());
        assert!(decode_address(&[0x00, 0]).is_err());
        assert!(decode_address(&[0x00, 1, b'a', 0, 0]).is_err());
        assert!(decode_address(&[0x00, 1, 0xff, 0, 1]).is_err());
        assert!(decode_address(&[0x01, 1, 2, 3, 4, 0, 0]).is_err());
    }

    #[tokio::test]
    async fn async_address_and_connect_header_round_trip() {
        for destination in [dest_v4(), dest_v6(), dest_domain()] {
            let header = encode_connect_header(&destination).unwrap();
            let parsed = read_connect_header(&mut header.as_slice()).await.unwrap();
            assert_eq!(parsed, destination);
            for n in 0..header.len() {
                assert!(read_connect_header(&mut &header[..n]).await.is_err());
            }
        }
        let mut bad_version = encode_connect_header(&dest_v4()).unwrap();
        bad_version[0] = 4;
        assert!(read_connect_header(&mut bad_version.as_slice()).await.is_err());
        let mut bad_cmd = encode_connect_header(&dest_v4()).unwrap();
        bad_cmd[1] = COMMAND_PACKET;
        assert!(read_connect_header(&mut bad_cmd.as_slice()).await.is_err());
    }

    #[test]
    fn auth_request_round_trip() {
        let uuid = TuicUuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let token = [7u8; 32];
        let request = build_auth_request(&uuid, &token);
        assert_eq!(request.len(), AUTH_REQUEST_LEN);
        let (parsed_uuid, parsed_token) = parse_auth_request(&request).unwrap();
        assert_eq!(parsed_uuid, uuid);
        assert_eq!(parsed_token, token);
        assert!(verify_auth_token(&token, &parsed_token));
        assert!(!verify_auth_token(&token, &[8u8; 32]));
        for n in 0..request.len() {
            assert!(parse_auth_request(&request[..n]).is_err());
        }
        let mut wrong_cmd = request.clone();
        wrong_cmd[1] = COMMAND_CONNECT;
        assert!(parse_auth_request(&wrong_cmd).is_err());
    }

    #[test]
    fn packet_message_round_trip_and_errors() {
        let message = UdpMessage {
            session_id: 0x1234,
            packet_id: 0xabcd,
            fragment_total: 1,
            fragment_id: 0,
            destination: Some(dest_domain()),
            payload: b"hello".to_vec(),
        };
        let encoded = encode_packet_message(&message).unwrap();
        assert_eq!(decode_packet_message(&encoded).unwrap(), message);
        for n in 0..encoded.len() {
            assert!(decode_packet_message(&encoded[..n]).is_err(), "truncated at {n}");
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_packet_message(&trailing).is_err());
        let mut bad_version = encoded.clone();
        bad_version[0] = 4;
        assert!(decode_packet_message(&bad_version).is_err());
        let mut bad_cmd = encoded.clone();
        bad_cmd[1] = COMMAND_CONNECT;
        assert!(decode_packet_message(&bad_cmd).is_err());
        let mut bad_frag = message.clone();
        bad_frag.fragment_total = 2;
        bad_frag.fragment_id = 2;
        assert!(encode_packet_message(&bad_frag).is_err());
        // Empty address is accepted in the wire format for non-first fragments.
        let empty = UdpMessage {
            destination: None,
            fragment_total: 2,
            fragment_id: 1,
            ..message.clone()
        };
        let encoded = encode_packet_message(&empty).unwrap();
        assert_eq!(decode_packet_message(&encoded).unwrap(), empty);
    }

    #[tokio::test]
    async fn stream_packet_body_round_trip() {
        let message = UdpMessage {
            session_id: 7,
            packet_id: 9,
            fragment_total: 1,
            fragment_id: 0,
            destination: Some(dest_v6()),
            payload: vec![3u8; 400],
        };
        let encoded = encode_packet_message(&message).unwrap();
        let mut body = &encoded[2..];
        assert_eq!(read_packet_message_body(&mut body).await.unwrap(), message);
        for n in 0..encoded[2..].len() {
            assert!(read_packet_message_body(&mut &encoded[2..2 + n]).await.is_err());
        }
        let mut wrong_frag = encoded[2..].to_vec();
        wrong_frag[4] = 0;
        assert!(read_packet_message_body(&mut wrong_frag.as_slice()).await.is_err());
    }

    #[test]
    fn dissociate_and_heartbeat_constants() {
        assert_eq!(encode_dissociate(0x0102), [5, 3, 1, 2]);
        assert_eq!(HEARTBEAT_MESSAGE, [5, 4]);
    }

    #[test]
    fn fragmentation_and_reassembly_round_trip() {
        let payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
        let message = UdpMessage {
            session_id: 5,
            packet_id: 42,
            fragment_total: 1,
            fragment_id: 0,
            destination: Some(dest_v4()),
            payload: payload.clone(),
        };
        let fragments = fragment_udp_message(message.clone(), 600).unwrap();
        assert!(fragments.len() > 1);
        for (i, fragment) in fragments.iter().enumerate() {
            if i == 0 {
                assert_eq!(fragment.destination, Some(dest_v4()));
            } else {
                assert_eq!(fragment.destination, None);
            }
            let encoded = encode_packet_message(fragment).unwrap();
            assert!(encoded.len() <= 600, "fragment {} too large: {}", i, encoded.len());
        }
        // Out-of-order delivery, including a leading non-first fragment.
        let mut reassembler = UdpReassembler::new();
        let mut completed = None;
        for fragment in fragments.iter().skip(1).rev().chain(fragments.first()) {
            if let Some(c) = reassembler.push(fragment.clone()) {
                assert!(completed.is_none());
                completed = Some(c);
            }
        }
        let completed = completed.unwrap();
        assert_eq!(completed.session_id, 5);
        assert_eq!(completed.packet_id, 42);
        assert_eq!(completed.destination, dest_v4());
        assert_eq!(completed.payload, payload);
        assert_eq!(reassembler.pending(), 0);

        // A fragmented payload arriving in one fragment stays single.
        let single = fragment_udp_message(
            UdpMessage { destination: Some(dest_v4()), payload: vec![1, 2, 3], ..message.clone() },
            600,
        )
        .unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].fragment_total, 1);
    }

    #[test]
    fn reassembler_handles_duplicates_restarts_and_bounds() {
        let base = UdpMessage {
            session_id: 1,
            packet_id: 0,
            fragment_total: 2,
            fragment_id: 0,
            destination: Some(dest_v4()),
            payload: vec![1; 10],
        };
        let mut r = UdpReassembler::new();
        assert!(r.push(base.clone()).is_none());
        // Duplicate first fragment is ignored.
        assert!(r.push(base.clone()).is_none());
        let mut second = base.clone();
        second.fragment_id = 1;
        second.destination = None;
        second.payload = vec![2; 10];
        let done = r.push(second.clone()).unwrap();
        assert_eq!(done.payload.len(), 20);
        assert_eq!(done.payload[..10], [1; 10]);
        assert_eq!(done.payload[10..], [2; 10]);

        // Incomplete entries are bounded and old ones evicted.
        for packet_id in 0..(MAX_PENDING_REASSEMBLIES as u16 * 2) {
            let mut m = base.clone();
            m.packet_id = packet_id;
            assert!(r.push(m).is_none());
            assert!(r.pending() <= MAX_PENDING_REASSEMBLIES);
        }
        assert_eq!(r.pending(), MAX_PENDING_REASSEMBLIES);

        // Duplicate/out-of-range fields and missing destination cannot complete.
        let mut r = UdpReassembler::new();
        let mut missing_dest = base.clone();
        missing_dest.destination = None;
        assert!(r.push(missing_dest).is_none());
        let mut with_second = second.clone();
        with_second.packet_id = 1;
        assert!(r.push(with_second).is_none());
        // A changed fragment count restarts the pending entry.
        let mut restarted = base.clone();
        restarted.packet_id = 1;
        restarted.fragment_total = 3;
        restarted.fragment_id = 0;
        assert!(r.push(restarted).is_none());
        assert!(r.push(base.clone()).is_none());
        assert!(fragment_udp_message(
            UdpMessage { destination: Some(dest_v4()), payload: vec![0; 5000], ..base.clone() },
            20
        )
        .is_err());
        assert!(fragment_udp_message(UdpMessage { destination: None, ..base }, 600).is_err());
    }
}
