//! VMess AEAD protocol (Xray-compatible header, chunk framing and ciphers).
//!
//! Supported security: AES-128-GCM (3) and ChaCha20-Poly1305 (4); AUTO resolves
//! to AES-128-GCM like Xray on hardware with AES-GCM support. Legacy CFB and
//! "none" security, mux and alterId > 0 are deliberately not implemented.
use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest, Md5};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update as ShakeUpdate, XofReader};
use sha3::Shake128;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::address::{Destination, Host};
use crate::error::{Error, Result};

pub const VERSION: u8 = 1;
pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;
pub const MAX_PADDING: usize = 64;
pub const MAX_CHUNK_PAYLOAD: usize = 8192 - 16 - 2 - MAX_PADDING;
/// Largest chunk frame on the wire that Xray writes (`buf.Size`).
pub const MAX_WIRE_CHUNK: usize = 8192;
pub const MAX_HEADER_PAYLOAD: usize = 1024;
pub const AUTH_ID_TOLERANCE_SECS: i64 = 120;

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const SALT_HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const SALT_HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const SALT_RESP_HEADER_KEY: &[u8] = b"AEAD Resp Header Key";
const SALT_RESP_HEADER_IV: &[u8] = b"AEAD Resp Header IV";
const SALT_AUTH_LEN: &[u8] = b"auth_len";
const UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    /// Resolves to AES-128-GCM (matching Xray on AES-GCM capable CPUs).
    Auto,
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl VmessSecurity {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "aes-128-gcm" | "aes128-gcm" | "aes-128" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" | "chacha20" => Ok(Self::ChaCha20Poly1305),
            other => Err(Error::InvalidConfig(format!("unsupported VMess security {other:?}"))),
        }
    }

    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => Self::Aes128Gcm,
            other => other,
        }
    }

    fn wire_byte(self) -> Result<u8> {
        match self.resolve() {
            Self::Aes128Gcm => Ok(3),
            Self::ChaCha20Poly1305 => Ok(4),
            Self::Auto => Err(Error::InvalidConfig("unresolved VMess security".into())),
        }
    }

    fn from_wire_byte(b: u8) -> Result<Self> {
        match b {
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            _ => Err(Error::Unsupported("VMess security type")),
        }
    }
}

// ---------- KDF ----------

fn pad_key(key: &[u8], pad: u8) -> [u8; 64] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        block[..32].copy_from_slice(&d);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    for b in &mut block {
        *b ^= pad;
    }
    block
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key");
    Mac::update(&mut mac, data);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn kdf_level(level: usize, path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    if level == 0 {
        return hmac_sha256(KDF_SALT, data);
    }
    let v = path[level - 1];
    let ipad = pad_key(v, 0x36);
    let opad = pad_key(v, 0x5c);
    let mut inner_data = Vec::with_capacity(64 + data.len());
    inner_data.extend_from_slice(&ipad);
    inner_data.extend_from_slice(data);
    let inner = kdf_level(level - 1, &path[..level - 1], &inner_data);
    let mut outer_data = Vec::with_capacity(64 + 32);
    outer_data.extend_from_slice(&opad);
    outer_data.extend_from_slice(&inner);
    kdf_level(level - 1, &path[..level - 1], &outer_data)
}

/// Nested HMAC-SHA256 KDF used by VMess AEAD. `path[0]` is the salt constant.
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    kdf_level(path.len(), path, key)
}

pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}


/// Default option bits used by the Xray VMess client for AEAD ciphers.
pub fn default_option(authenticated_length: bool) -> u8 {
    let base = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING;
    if authenticated_length {
        base | OPT_AUTHENTICATED_LENGTH
    } else {
        base
    }
}

/// Maximum plaintext payload of one chunk for the given request option bits.
pub fn max_payload_for_option(option: u8) -> Result<usize> {
    let flags = OptionFlags::parse(option, VmessSecurity::Aes128Gcm)?;
    let size_len = if flags.auth_len { 18 } else { 2 };
    let max_padding = if flags.global_padding { MAX_PADDING } else { 0 };
    MAX_WIRE_CHUNK
        .checked_sub(size_len + 16 + max_padding)
        .ok_or(Error::Protocol("invalid VMess chunk limits"))
}

// ---------- UUID / account key ----------

pub fn parse_uuid(input: &str) -> Result<[u8; 16]> {
    let s = input.trim();
    let hex: String = if s.len() == 36 {
        let mut h = String::with_capacity(32);
        for (i, c) in s.chars().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != '-' {
                    return Err(Error::InvalidConfig("invalid VMess UUID".into()));
                }
            } else if c.is_ascii_hexdigit() {
                h.push(c);
            } else {
                return Err(Error::InvalidConfig("invalid VMess UUID".into()));
            }
        }
        h
    } else if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        s.to_owned()
    } else {
        return Err(Error::InvalidConfig("invalid VMess UUID".into()));
    };
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::InvalidConfig("invalid VMess UUID".into()))?;
    }
    Ok(out)
}

/// VMess command key: MD5(uuid || fixed salt).
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    Digest::update(&mut h, uuid);
    Digest::update(&mut h, UUID_SALT);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d);
    out
}

// ---------- AuthID ----------

fn aes_ecb_key(cmd_key: &[u8; 16]) -> Result<aes::Aes128> {
    let k = kdf16(cmd_key, &[SALT_AUTH_ID]);
    <aes::Aes128 as KeyInit>::new_from_slice(&k).map_err(|_| Error::Crypto)
}

/// Creates the 16-byte encrypted auth id with timestamp and CRC32.
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64) -> Result<[u8; 16]> {
    let cipher = aes_ecb_key(cmd_key)?;
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    OsRng.fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

/// Decrypts an auth id and validates CRC and timestamp window.
pub fn decode_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16], now_unix: i64) -> Result<i64> {
    let cipher = aes_ecb_key(cmd_key)?;
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(auth_id);
    cipher.decrypt_block(&mut block);
    let plain = &block[..];
    let expected = crc32fast::hash(&plain[..12]);
    let actual = u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]);
    if expected != actual {
        return Err(Error::Auth);
    }
    let timestamp = i64::from_be_bytes(plain[..8].try_into().map_err(|_| Error::Auth)?);
    if timestamp < 0 {
        return Err(Error::Protocol("negative VMess timestamp"));
    }
    if (timestamp - now_unix).abs() > AUTH_ID_TOLERANCE_SECS {
        return Err(Error::Protocol("VMess timestamp outside tolerance"));
    }
    Ok(timestamp)
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ---------- Replay / session history ----------

struct ExpiringSet<K> {
    entries: HashMap<K, Instant>,
    ttl: Duration,
    max_entries: usize,
    next_prune: Instant,
}

impl<K: Eq + Hash + Copy> ExpiringSet<K> {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        let now = Instant::now();
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
            next_prune: now,
        }
    }

    fn insert(&mut self, key: K, now: Instant) -> bool {
        if now >= self.next_prune {
            self.entries.retain(|_, expiry| *expiry > now);
            let interval = (self.ttl / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
            self.next_prune = now + interval;
        }
        if let Some(expiry) = self.entries.get(&key) {
            if *expiry > now {
                return false;
            }
        }
        if self.entries.len() >= self.max_entries {
            // Fail closed: a full cache must not silently stop tracking replays.
            self.entries.retain(|_, expiry| *expiry > now);
            if self.entries.len() >= self.max_entries {
                return false;
            }
        }
        self.entries.insert(key, now + self.ttl);
        true
    }
}

/// Bounded replay cache for VMess AEAD AuthIDs. Entries live for the timestamp
/// tolerance window (120 seconds by default), matching Xray.
pub struct AuthIdReplayCache {
    inner: Mutex<ExpiringSet<[u8; 16]>>,
}

impl Default for AuthIdReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthIdReplayCache {
    pub const DEFAULT_CAPACITY: usize = 65_536;

    pub fn new() -> Self {
        Self::with_limits(Duration::from_secs(AUTH_ID_TOLERANCE_SECS as u64), Self::DEFAULT_CAPACITY)
    }

    pub fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self { inner: Mutex::new(ExpiringSet::new(ttl, max_entries)) }
    }

    /// Returns `true` and records `auth_id` when it has not been seen before.
    /// Returns `false` for replays, expired capacity or a full cache.
    pub fn check_and_insert(&self, auth_id: [u8; 16]) -> bool {
        self.check_and_insert_at(auth_id, Instant::now())
    }

    pub fn check_and_insert_at(&self, auth_id: [u8; 16], now: Instant) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(auth_id, now)
    }
}

/// Bounded VMess session history keyed by `(uuid, request body key, request body IV)`.
/// Prevents replaying an already accepted request header; entries expire after 3 minutes.
pub struct SessionHistory {
    inner: Mutex<ExpiringSet<([u8; 16], [u8; 16], [u8; 16])>>,
}

impl Default for SessionHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionHistory {
    pub const DEFAULT_CAPACITY: usize = 65_536;
    pub const TTL: Duration = Duration::from_secs(180);

    pub fn new() -> Self {
        Self::with_limits(Self::TTL, Self::DEFAULT_CAPACITY)
    }

    pub fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self { inner: Mutex::new(ExpiringSet::new(ttl, max_entries)) }
    }

    pub fn check_and_insert(&self, uuid: [u8; 16], body_key: [u8; 16], body_iv: [u8; 16]) -> bool {
        self.check_and_insert_at(uuid, body_key, body_iv, Instant::now())
    }

    pub fn check_and_insert_at(
        &self,
        uuid: [u8; 16],
        body_key: [u8; 16],
        body_iv: [u8; 16],
        now: Instant,
    ) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((uuid, body_key, body_iv), now)
    }
}

// ---------- Request header AEAD ----------

fn gcm128_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .encrypt(aes_gcm::Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| Error::Crypto)
}

fn gcm128_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let cipher = <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .decrypt(aes_gcm::Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Crypto)
}

fn nonce12(bytes: &[u8], len: usize) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..len.min(12)].copy_from_slice(&bytes[..len.min(12)]);
    n
}

/// Seals an encoded VMess request header (without the 38-byte plaintext body).
pub fn seal_request_header(cmd_key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_HEADER_PAYLOAD {
        return Err(Error::Protocol("VMess request header too large"));
    }
    let timestamp = unix_now();
    let auth_id = create_auth_id(cmd_key, timestamp)?;
    let mut connection_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut connection_nonce);

    let len_key = kdf16(cmd_key, &[SALT_HEADER_LEN_KEY, &auth_id, &connection_nonce]);
    let len_nonce = nonce12(&kdf(cmd_key, &[SALT_HEADER_LEN_NONCE, &auth_id, &connection_nonce]), 12);
    let len_plain = (plaintext.len() as u16).to_be_bytes();
    let sealed_len = gcm128_seal(&len_key, &len_nonce, &auth_id, &len_plain)?;

    let key = kdf16(cmd_key, &[SALT_HEADER_KEY, &auth_id, &connection_nonce]);
    let nonce = nonce12(&kdf(cmd_key, &[SALT_HEADER_NONCE, &auth_id, &connection_nonce]), 12);
    let sealed_payload = gcm128_seal(&key, &nonce, &auth_id, plaintext)?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + sealed_payload.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&connection_nonce);
    out.extend_from_slice(&sealed_payload);
    Ok(out)
}

/// Authid part of a request, before user matching.
pub async fn read_auth_id<R: AsyncRead + Unpin>(r: &mut R) -> Result<[u8; 16]> {
    let mut auth_id = [0u8; 16];
    r.read_exact(&mut auth_id).await?;
    Ok(auth_id)
}

/// Opens the rest of the AEAD request header after the auth id was accepted.
pub async fn open_request_header<R: AsyncRead + Unpin>(
    r: &mut R,
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
) -> Result<Vec<u8>> {
    let mut sealed_len = [0u8; 18];
    r.read_exact(&mut sealed_len).await?;
    let mut connection_nonce = [0u8; 8];
    r.read_exact(&mut connection_nonce).await?;

    let len_key = kdf16(cmd_key, &[SALT_HEADER_LEN_KEY, auth_id, &connection_nonce]);
    let len_nonce = nonce12(&kdf(cmd_key, &[SALT_HEADER_LEN_NONCE, auth_id, &connection_nonce]), 12);
    let len_plain = gcm128_open(&len_key, &len_nonce, auth_id, &sealed_len).map_err(|_| Error::Auth)?;
    if len_plain.len() != 2 {
        return Err(Error::Protocol("bad VMess header length"));
    }
    let length = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if length == 0 || length > MAX_HEADER_PAYLOAD {
        return Err(Error::Protocol("VMess header length out of range"));
    }
    let mut sealed_payload = vec![0u8; length + 16];
    r.read_exact(&mut sealed_payload).await?;
    let key = kdf16(cmd_key, &[SALT_HEADER_KEY, auth_id, &connection_nonce]);
    let nonce = nonce12(&kdf(cmd_key, &[SALT_HEADER_NONCE, auth_id, &connection_nonce]), 12);
    let payload = gcm128_open(&key, &nonce, auth_id, &sealed_payload).map_err(|_| Error::Auth)?;
    if payload.len() != length {
        return Err(Error::Protocol("bad VMess header payload length"));
    }
    Ok(payload)
}

// ---------- 38-byte request metadata + port-first address ----------

#[derive(Clone, Debug)]
pub struct VmessRequestHeader {
    pub body_iv: [u8; 16],
    pub body_key: [u8; 16],
    pub response_header: u8,
    pub option: u8,
    pub security: VmessSecurity,
    pub command: u8,
    pub destination: Option<Destination>,
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c9dc5u32;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn encode_plain_header(req: &VmessRequestHeader) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    out.push(VERSION);
    out.extend_from_slice(&req.body_iv);
    out.extend_from_slice(&req.body_key);
    out.push(req.response_header);
    out.push(req.option);
    let padding_len = (rand::random::<u8>() & 0x0f) as usize;
    out.push(((padding_len as u8) << 4) | req.security.wire_byte()?);
    out.push(0); // reserved
    out.push(req.command);
    match req.command {
        CMD_TCP | CMD_UDP => {
            let dest = req.destination.as_ref().ok_or(Error::Protocol("VMess needs a destination"))?;
            dest.write_xray_port_first(&mut out)?;
        }
        _ => return Err(Error::Unsupported("VMess command")),
    }
    let mut padding = vec![0u8; padding_len];
    OsRng.fill_bytes(&mut padding);
    out.extend_from_slice(&padding);
    let hash = fnv1a32(&out);
    out.extend_from_slice(&hash.to_be_bytes());
    if out.len() > MAX_HEADER_PAYLOAD {
        return Err(Error::Protocol("VMess request header too large"));
    }
    Ok(out)
}

fn parse_plain_header(plain: &[u8]) -> Result<VmessRequestHeader> {
    if plain.len() < 38 + 4 {
        return Err(Error::Protocol("truncated VMess request header"));
    }
    if plain[0] != VERSION {
        return Err(Error::Protocol("unsupported VMess version"));
    }
    let body_iv: [u8; 16] = plain[1..17].try_into().map_err(|_| Error::Protocol("bad VMess IV"))?;
    let body_key: [u8; 16] = plain[17..33].try_into().map_err(|_| Error::Protocol("bad VMess key"))?;
    let response_header = plain[33];
    let option = plain[34];
    if option & !0x1f != 0 {
        return Err(Error::Protocol("unknown VMess request options"));
    }
    let padding_len = (plain[35] >> 4) as usize;
    let security = VmessSecurity::from_wire_byte(plain[35] & 0x0f)?;
    if plain[36] != 0 {
        return Err(Error::Protocol("VMess reserved byte is not zero"));
    }
    let command = plain[37];
    if command != CMD_TCP && command != CMD_UDP {
        return Err(Error::Unsupported("VMess command"));
    }
    let mut rest = &plain[38..];
    let destination = read_xray_port_first_sync(&mut rest)?;
    if rest.len() != padding_len + 4 {
        return Err(Error::Protocol("truncated or trailing bytes in VMess header padding/checksum"));
    }
    let body_len = plain.len() - 4;
    let expected = u32::from_be_bytes(plain[body_len..].try_into().map_err(|_| Error::Protocol("bad VMess checksum"))?);
    if fnv1a32(&plain[..body_len]) != expected {
        return Err(Error::Protocol("invalid VMess header checksum"));
    }
    validate_options(option)?;
    Ok(VmessRequestHeader { body_iv, body_key, response_header, option, security, command, destination: Some(destination) })
}

fn validate_options(option: u8) -> Result<()> {
    let masking = option & OPT_CHUNK_MASKING != 0;
    if option & OPT_GLOBAL_PADDING != 0 && !masking {
        return Err(Error::Protocol("VMess global padding requires chunk masking"));
    }
    Ok(())
}

fn read_xray_port_first_sync(r: &mut &[u8]) -> Result<Destination> {
    if r.len() < 2 {
        return Err(Error::Protocol("truncated VMess destination"));
    }
    let port = u16::from_be_bytes([r[0], r[1]]);
    *r = &r[2..];
    if r.is_empty() {
        return Err(Error::Protocol("truncated VMess destination"));
    }
    let atyp = r[0];
    *r = &r[1..];
    let host = match atyp {
        1 => {
            if r.len() < 4 {
                return Err(Error::Protocol("truncated VMess IPv4"));
            }
            let ip = std::net::Ipv4Addr::new(r[0], r[1], r[2], r[3]);
            *r = &r[4..];
            Host::Ip(ip.into())
        }
        3 => {
            if r.len() < 16 {
                return Err(Error::Protocol("truncated VMess IPv6"));
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&r[..16]);
            *r = &r[16..];
            Host::Ip(std::net::Ipv6Addr::from(oct).into())
        }
        2 => {
            if r.is_empty() {
                return Err(Error::Protocol("truncated VMess domain length"));
            }
            let len = r[0] as usize;
            *r = &r[1..];
            if r.len() < len {
                return Err(Error::Protocol("truncated VMess domain"));
            }
            let name = std::str::from_utf8(&r[..len]).map_err(|_| Error::Protocol("VMess domain is not UTF-8"))?;
            if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return Err(Error::Protocol("invalid VMess domain"));
            }
            *r = &r[len..];
            Host::Domain(name.to_owned())
        }
        _ => return Err(Error::Protocol("unknown VMess address type")),
    };
    Ok(Destination { host, port })
}

pub fn encode_request_plain(req: &VmessRequestHeader) -> Result<Vec<u8>> {
    encode_plain_header(req)
}

pub fn parse_request_plain(plain: &[u8]) -> Result<VmessRequestHeader> {
    parse_plain_header(plain)
}

/// Complete client request header (AEAD sealed).
pub fn encode_request_header(cmd_key: &[u8; 16], req: &VmessRequestHeader) -> Result<Vec<u8>> {
    let plain = encode_plain_header(req)?;
    seal_request_header(cmd_key, &plain)
}

// ---------- Response header ----------

fn response_keys(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let k = Sha256::digest(body_key);
    let iv = Sha256::digest(body_iv);
    let mut rk = [0u8; 16];
    let mut riv = [0u8; 16];
    rk.copy_from_slice(&k[..16]);
    riv.copy_from_slice(&iv[..16]);
    (rk, riv)
}

pub fn response_key_iv(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    response_keys(body_key, body_iv)
}

/// Encodes the server response header: 18-byte sealed length (value 4) + 20-byte
/// sealed payload `[response_header, option, 0, 0]`.
pub fn encode_response_header(response_header: u8, resp_key: &[u8; 16], resp_iv: &[u8; 16]) -> Result<Vec<u8>> {
    let payload = [response_header, 0u8, 0u8, 0u8];
    let len_key = kdf16(resp_key, &[SALT_RESP_LEN_KEY]);
    let len_nonce = nonce12(&kdf(resp_iv, &[SALT_RESP_LEN_IV]), 12);
    let sealed_len = gcm128_seal(&len_key, &len_nonce, &[], &(payload.len() as u16).to_be_bytes())?;
    let key = kdf16(resp_key, &[SALT_RESP_HEADER_KEY]);
    let nonce = nonce12(&kdf(resp_iv, &[SALT_RESP_HEADER_IV]), 12);
    let sealed_payload = gcm128_seal(&key, &nonce, &[], &payload)?;
    let mut out = Vec::with_capacity(18 + sealed_payload.len());
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&sealed_payload);
    Ok(out)
}

/// Precomputed keys for validating the server's VMess response header.
#[derive(Clone)]
pub struct ResponseHeaderKeys {
    expected: u8,
    len_key: [u8; 16],
    len_nonce: [u8; 12],
    key: [u8; 16],
    nonce: [u8; 12],
}

impl ResponseHeaderKeys {
    pub fn new(expected_response_header: u8, resp_key: &[u8; 16], resp_iv: &[u8; 16]) -> Self {
        Self {
            expected: expected_response_header,
            len_key: kdf16(resp_key, &[SALT_RESP_LEN_KEY]),
            len_nonce: nonce12(&kdf(resp_iv, &[SALT_RESP_LEN_IV]), 12),
            key: kdf16(resp_key, &[SALT_RESP_HEADER_KEY]),
            nonce: nonce12(&kdf(resp_iv, &[SALT_RESP_HEADER_IV]), 12),
        }
    }

    /// Opens the 18-byte sealed length field and returns the plaintext length.
    fn open_length(&self, sealed_len: &[u8; 18]) -> Result<usize> {
        let len_plain = gcm128_open(&self.len_key, &self.len_nonce, &[], sealed_len)?;
        if len_plain.len() != 2 {
            return Err(Error::Protocol("bad VMess response header length"));
        }
        let length = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if !(4..=MAX_HEADER_PAYLOAD).contains(&length) {
            return Err(Error::Protocol("VMess response header length out of range"));
        }
        Ok(length)
    }

    fn open_payload(&self, length: usize, sealed_payload: &[u8]) -> Result<()> {
        if sealed_payload.len() != length + 16 {
            return Err(Error::Protocol("bad VMess response header payload size"));
        }
        let payload = gcm128_open(&self.key, &self.nonce, &[], sealed_payload)?;
        if payload.len() != length {
            return Err(Error::Protocol("bad VMess response header payload"));
        }
        if payload.len() < 4 {
            return Err(Error::Protocol("truncated VMess response header"));
        }
        if payload[0] != self.expected {
            return Err(Error::Protocol("unexpected VMess response header"));
        }
        if payload[2] != 0 || payload[3] != 0 {
            return Err(Error::Unsupported("VMess response command"));
        }
        Ok(())
    }

    /// Reads and validates the response header from an async reader.
    pub async fn decode<R: AsyncRead + Unpin>(&self, r: &mut R) -> Result<()> {
        let mut sealed_len = [0u8; 18];
        r.read_exact(&mut sealed_len).await?;
        let length = self.open_length(&sealed_len)?;
        let mut sealed_payload = vec![0u8; length + 16];
        r.read_exact(&mut sealed_payload).await?;
        self.open_payload(length, &sealed_payload)
    }
}

pub async fn decode_response_header<R: AsyncRead + Unpin>(
    r: &mut R,
    expected_response_header: u8,
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
) -> Result<()> {
    ResponseHeaderKeys::new(expected_response_header, resp_key, resp_iv).decode(r).await
}

// ---------- Body cipher ----------

fn chacha_key(key16: &[u8]) -> [u8; 32] {
    let a = Md5::digest(key16);
    let b = Md5::digest(&a[..16]);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&a);
    out[16..].copy_from_slice(&b);
    out
}

enum BodyCipher {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl BodyCipher {
    fn new(security: VmessSecurity, key16: &[u8; 16]) -> Result<Self> {
        match security.resolve() {
            VmessSecurity::Aes128Gcm => {
                let c = <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(key16).map_err(|_| Error::Crypto)?;
                Ok(Self::Aes(Box::new(c)))
            }
            VmessSecurity::ChaCha20Poly1305 => {
                let k = chacha_key(key16);
                let c = <ChaCha20Poly1305 as aes_gcm::KeyInit>::new_from_slice(&k).map_err(|_| Error::Crypto)?;
                Ok(Self::ChaCha(Box::new(c)))
            }
            VmessSecurity::Auto => Err(Error::InvalidConfig("unresolved VMess security".into())),
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes(c) => c
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain)
                .map_err(|_| Error::Crypto),
            Self::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plain)
                .map_err(|_| Error::Crypto),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>> {
        if ct.len() < 16 {
            return Err(Error::Crypto);
        }
        match self {
            Self::Aes(c) => c
                .decrypt(aes_gcm::Nonce::from_slice(nonce), ct)
                .map_err(|_| Error::Crypto),
            Self::ChaCha(c) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ct)
                .map_err(|_| Error::Crypto),
        }
    }
}

struct ShakeReader(sha3::Shake128Reader);

impl ShakeReader {
    fn new(iv: &[u8; 16]) -> Self {
        let mut h = Shake128::default();
        h.update(iv);
        Self(h.finalize_xof())
    }

    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.0.read(&mut b);
        u16::from_be_bytes(b)
    }
}

fn counter_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..2].copy_from_slice(&count.to_be_bytes());
    n[2..].copy_from_slice(&iv[2..12]);
    n
}

#[derive(Clone, Copy)]
struct OptionFlags {
    masking: bool,
    global_padding: bool,
    auth_len: bool,
}

impl OptionFlags {
    fn parse(option: u8, security: VmessSecurity) -> Result<Self> {
        validate_options(option)?;
        let masking = option & OPT_CHUNK_MASKING != 0;
        let global_padding = option & OPT_GLOBAL_PADDING != 0;
        let auth_len = option & OPT_AUTHENTICATED_LENGTH != 0;
        let _ = security;
        Ok(Self { masking, global_padding, auth_len })
    }

    fn shake_needed(&self) -> bool {
        (self.masking && !self.auth_len) || self.global_padding
    }
}

pub struct BodyEncoder {
    cipher: BodyCipher,
    nonce_count: u16,
    iv: [u8; 16],
    len_cipher: Option<BodyCipher>,
    len_nonce_count: u16,
    len_iv: [u8; 16],
    shake: Option<ShakeReader>,
    flags: OptionFlags,
}

impl BodyEncoder {
    pub fn new(
        security: VmessSecurity,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        option: u8,
        length_key: &[u8; 16],
        length_iv: &[u8; 16],
    ) -> Result<Self> {
        let flags = OptionFlags::parse(option, security)?;
        let cipher = BodyCipher::new(security, body_key)?;
        let len_cipher = if flags.auth_len {
            let k = kdf16(length_key, &[SALT_AUTH_LEN]);
            Some(BodyCipher::new(security, &k)?)
        } else {
            None
        };
        let shake = if flags.shake_needed() { Some(ShakeReader::new(body_iv)) } else { None };
        Ok(Self {
            cipher,
            nonce_count: 0,
            iv: *body_iv,
            len_cipher,
            len_nonce_count: 0,
            len_iv: *length_iv,
            shake,
            flags,
        })
    }

    /// Maximum plaintext payload accepted by [`seal`](Self::seal).
    pub fn max_payload(&self) -> usize {
        let size_len = if self.flags.auth_len { 18 } else { 2 };
        let max_padding = if self.flags.global_padding { MAX_PADDING } else { 0 };
        MAX_WIRE_CHUNK - size_len - 16 - max_padding
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > self.max_payload() {
            return Err(Error::Protocol("VMess chunk payload too large"));
        }
        let padding = if self.flags.global_padding {
            (self.shake.as_mut().ok_or(Error::Crypto)?.next_u16() % 64) as usize
        } else {
            0
        };
        let mask = if self.flags.masking && !self.flags.auth_len {
            self.shake.as_mut().ok_or(Error::Crypto)?.next_u16()
        } else {
            0
        };
        let total = plain.len() + 16 + padding;
        let size_len = if self.flags.auth_len { 18 } else { 2 };
        if size_len + total > MAX_WIRE_CHUNK || total > 65535 {
            return Err(Error::Protocol("VMess chunk too large"));
        }
        let mut out = Vec::with_capacity(size_len + total);
        if self.flags.auth_len {
            let len_cipher = self.len_cipher.as_ref().ok_or(Error::Crypto)?;
            let nonce = counter_nonce(&self.len_iv, self.len_nonce_count);
            self.len_nonce_count = self.len_nonce_count.wrapping_add(1);
            let value = ((total - 16) as u16).to_be_bytes();
            let sealed = len_cipher.seal(&nonce, &value)?;
            out.extend_from_slice(&sealed);
        } else {
            let value = (total as u16) ^ mask;
            out.extend_from_slice(&value.to_be_bytes());
        }
        let nonce = counter_nonce(&self.iv, self.nonce_count);
        self.nonce_count = self.nonce_count.wrapping_add(1);
        let ct = self.cipher.seal(&nonce, plain)?;
        out.extend_from_slice(&ct);
        if padding > 0 {
            let start = out.len();
            out.resize(start + padding, 0);
            OsRng.fill_bytes(&mut out[start..]);
        }
        Ok(out)
    }
}

pub struct BodyDecoder {
    cipher: BodyCipher,
    nonce_count: u16,
    iv: [u8; 16],
    len_cipher: Option<BodyCipher>,
    len_nonce_count: u16,
    len_iv: [u8; 16],
    shake: Option<ShakeReader>,
    flags: OptionFlags,
}

impl BodyDecoder {
    pub fn new(
        security: VmessSecurity,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        option: u8,
        length_key: &[u8; 16],
        length_iv: &[u8; 16],
    ) -> Result<Self> {
        let flags = OptionFlags::parse(option, security)?;
        let cipher = BodyCipher::new(security, body_key)?;
        let len_cipher = if flags.auth_len {
            let k = kdf16(length_key, &[SALT_AUTH_LEN]);
            Some(BodyCipher::new(security, &k)?)
        } else {
            None
        };
        let shake = if flags.shake_needed() { Some(ShakeReader::new(body_iv)) } else { None };
        Ok(Self {
            cipher,
            nonce_count: 0,
            iv: *body_iv,
            len_cipher,
            len_nonce_count: 0,
            len_iv: *length_iv,
            shake,
            flags,
        })
    }

    pub fn length_len(&self) -> usize {
        if self.flags.auth_len { 18 } else { 2 }
    }

    /// Parses the length field and returns (total wire chunk length, padding).
    pub fn decode_length(&mut self, bytes: &[u8]) -> Result<(usize, usize)> {
        let (total, padding) = if self.flags.auth_len {
            if bytes.len() != 18 {
                return Err(Error::Protocol("bad VMess length field size"));
            }
            let len_cipher = self.len_cipher.as_ref().ok_or(Error::Crypto)?;
            let nonce = counter_nonce(&self.len_iv, self.len_nonce_count);
            self.len_nonce_count = self.len_nonce_count.wrapping_add(1);
            let plain = len_cipher.open(&nonce, bytes)?;
            if plain.len() != 2 {
                return Err(Error::Protocol("bad VMess length plaintext"));
            }
            let value = u16::from_be_bytes([plain[0], plain[1]]) as usize;
            let total = value + 16;
            let padding = if self.flags.global_padding {
                (self.shake.as_mut().ok_or(Error::Crypto)?.next_u16() % 64) as usize
            } else {
                0
            };
            (total, padding)
        } else {
            if bytes.len() != 2 {
                return Err(Error::Protocol("bad VMess length field size"));
            }
            let mut value = u16::from_be_bytes([bytes[0], bytes[1]]);
            // SHAKE consumption order matches the writer: padding, then mask.
            let padding = if self.flags.global_padding {
                (self.shake.as_mut().ok_or(Error::Crypto)?.next_u16() % 64) as usize
            } else {
                0
            };
            if self.flags.masking {
                value ^= self.shake.as_mut().ok_or(Error::Crypto)?.next_u16();
            }
            (value as usize, padding)
        };
        if total < 16 + padding || total > 65535 {
            return Err(Error::Protocol("VMess chunk length out of range"));
        }
        Ok((total, padding))
    }

    /// Decrypts a full chunk buffer (`total` bytes, including trailing padding).
    pub fn decode_body(&mut self, data: &[u8], padding: usize) -> Result<Vec<u8>> {
        if data.len() < padding + 16 {
            return Err(Error::Protocol("truncated VMess chunk"));
        }
        let ct = &data[..data.len() - padding];
        let nonce = counter_nonce(&self.iv, self.nonce_count);
        self.nonce_count = self.nonce_count.wrapping_add(1);
        self.cipher.open(&nonce, ct)
    }

    /// Reads one chunk. `Ok(None)` means clean EOF or an empty termination chunk.
    pub async fn read_chunk<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> Result<Option<Vec<u8>>> {
        let len_len = self.length_len();
        let mut first = [0u8; 1];
        let n = r.read(&mut first).await?;
        if n == 0 {
            return Ok(None);
        }
        let mut len_buf = vec![0u8; len_len];
        len_buf[0] = first[0];
        r.read_exact(&mut len_buf[1..]).await?;
        let (total, padding) = self.decode_length(&len_buf)?;
        let mut data = vec![0u8; total];
        r.read_exact(&mut data).await?;
        let plain = self.decode_body(&data, padding)?;
        if plain.is_empty() {
            Ok(None)
        } else {
            Ok(Some(plain))
        }
    }
}

// ---------- Async stream wrapper for TCP ----------

enum ReadStage {
    Length { buf: Vec<u8>, target: usize },
    Body { total: usize, padding: usize, buf: Vec<u8> },
}

enum HeaderStage {
    Length { buf: Vec<u8> },
    Payload { buf: Vec<u8>, target: usize, length: usize },
}

pub struct VmessStream<S> {
    inner: S,
    decoder: BodyDecoder,
    encoder: BodyEncoder,
    out: Vec<u8>,
    out_pos: usize,
    pending: Option<usize>,
    plain: Vec<u8>,
    plain_pos: usize,
    stage: ReadStage,
    /// Present on the client side until the lazy response header is validated.
    response_header: Option<ResponseHeaderKeys>,
    header_stage: HeaderStage,
    eof: bool,
    eof_sent: bool,
    closed: bool,
}

fn crypto_io(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        _ => io::Error::new(io::ErrorKind::InvalidData, "VMess cryptographic error"),
    }
}

fn poll_fill<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut std::task::Context<'_>,
    buf: &mut Vec<u8>,
    target: usize,
) -> std::task::Poll<io::Result<bool>> {
    use std::task::Poll;
    let mut tmp = [0u8; 4096];
    while buf.len() < target {
        if buf.capacity() < target {
            buf.reserve(target - buf.len());
        }
        let want = (target - buf.len()).min(tmp.len());
        let mut rb = ReadBuf::new(&mut tmp[..want]);
        match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(false));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess chunk",
                    )));
                }
                buf.extend_from_slice(rb.filled());
            }
        }
    }
    Poll::Ready(Ok(true))
}

fn poll_response_header<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut std::task::Context<'_>,
    keys: &ResponseHeaderKeys,
    stage: &mut HeaderStage,
) -> std::task::Poll<io::Result<()>> {
    use std::task::Poll;
    loop {
        match stage {
            HeaderStage::Length { buf } => match poll_fill(inner, cx, buf, 18) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess response header",
                    )))
                }
                Poll::Ready(Ok(true)) => {
                    let mut sealed = [0u8; 18];
                    sealed.copy_from_slice(&buf[..18]);
                    let length = match keys.open_length(&sealed) {
                        Ok(v) => v,
                        Err(e) => return Poll::Ready(Err(crypto_io(e))),
                    };
                    let target = length + 16;
                    *stage = HeaderStage::Payload { buf: Vec::with_capacity(target), target, length };
                }
            },
            HeaderStage::Payload { buf, target, length } => match poll_fill(inner, cx, buf, *target) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess response header payload",
                    )))
                }
                Poll::Ready(Ok(true)) => {
                    if let Err(e) = keys.open_payload(*length, buf) {
                        return Poll::Ready(Err(crypto_io(e)));
                    }
                    return Poll::Ready(Ok(()));
                }
            },
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VmessStream<S> {
    pub fn new(inner: S, decoder: BodyDecoder, encoder: BodyEncoder) -> Self {
        let target = decoder.length_len();
        Self {
            inner,
            decoder,
            encoder,
            out: Vec::new(),
            out_pos: 0,
            pending: None,
            plain: Vec::new(),
            plain_pos: 0,
            stage: ReadStage::Length { buf: Vec::with_capacity(target), target },
            response_header: None,
            header_stage: HeaderStage::Length { buf: Vec::new() },
            eof: false,
            eof_sent: false,
            closed: false,
        }
    }

    /// Client-side stream that lazily reads and validates the response header
    /// on the first read. Writes can proceed before the server answers, as
    /// required by servers that delay the response header until first output.
    pub fn client(inner: S, decoder: BodyDecoder, encoder: BodyEncoder, keys: ResponseHeaderKeys) -> Self {
        let mut stream = Self::new(inner, decoder, encoder);
        stream.response_header = Some(keys);
        stream
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_drain(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "VMess write zero")))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "VMess stream closed")));
        }
        if let Some(n) = this.pending {
            futures_util::ready!(this.poll_drain(cx))?;
            this.pending = None;
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        futures_util::ready!(this.poll_drain(cx))?;
        let n = buf.len().min(this.encoder.max_payload());
        let sealed = this.encoder.seal(&buf[..n]).map_err(crypto_io)?;
        this.out = sealed;
        this.out_pos = 0;
        this.pending = Some(n);
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => {
                this.pending = None;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                this.pending = None;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        futures_util::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        futures_util::ready!(this.poll_drain(cx))?;
        if !this.eof_sent {
            let sealed = this.encoder.seal(&[]).map_err(crypto_io)?;
            this.out = sealed;
            this.out_pos = 0;
            this.eof_sent = true;
            futures_util::ready!(this.poll_drain(cx))?;
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                this.closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let Some(keys) = this.response_header.take() {
            match poll_response_header(&mut this.inner, cx, &keys, &mut this.header_stage) {
                Poll::Pending => {
                    this.response_header = Some(keys);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.eof = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        loop {
            if this.plain_pos < this.plain.len() {
                let avail = &this.plain[this.plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let dummy_target = this.decoder.length_len();
            let stage = std::mem::replace(&mut this.stage, ReadStage::Length { buf: Vec::new(), target: dummy_target });
            match stage {
                ReadStage::Length { mut buf, target } => {
                    let filled = match poll_fill(&mut this.inner, cx, &mut buf, target) {
                        Poll::Pending => {
                            this.stage = ReadStage::Length { buf, target };
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(v)) => v,
                        Poll::Ready(Err(e)) => {
                            this.stage = ReadStage::Length { buf, target };
                            return Poll::Ready(Err(e));
                        }
                    };
                    if !filled {
                        this.eof = true;
                        this.stage = ReadStage::Length { buf: Vec::new(), target };
                        return Poll::Ready(Ok(()));
                    }
                    let (total, padding) = match this.decoder.decode_length(&buf) {
                        Ok(v) => v,
                        Err(e) => {
                            this.stage = ReadStage::Length { buf: Vec::new(), target };
                            return Poll::Ready(Err(crypto_io(e)));
                        }
                    };
                    this.stage = ReadStage::Body { total, padding, buf: Vec::with_capacity(total) };
                }
                ReadStage::Body { total, padding, mut buf } => {
                    let filled = match poll_fill(&mut this.inner, cx, &mut buf, total) {
                        Poll::Pending => {
                            this.stage = ReadStage::Body { total, padding, buf };
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(v)) => v,
                        Poll::Ready(Err(e)) => {
                            this.stage = ReadStage::Body { total, padding, buf };
                            return Poll::Ready(Err(e));
                        }
                    };
                    if !filled {
                        this.stage = ReadStage::Body { total, padding, buf };
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VMess chunk payload",
                        )));
                    }
                    let plain = match this.decoder.decode_body(&buf, padding) {
                        Ok(v) => v,
                        Err(e) => {
                            this.stage = ReadStage::Body { total, padding, buf };
                            return Poll::Ready(Err(crypto_io(e)));
                        }
                    };
                    let target = this.decoder.length_len();
                    this.stage = ReadStage::Length { buf: Vec::with_capacity(target), target };
                    if plain.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.plain = plain;
                    this.plain_pos = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn kdf_vectors() {
        // Cross-checked against an independent implementation of the nested
        // HMAC construction documented by sing-vmess/Xray.
        let k = kdf16(b"Demo Key for Auth ID Test", &[b"Demo Path for Auth ID Test"]);
        assert_eq!(hex(&k), "66e41ad47fa745fbfd1e97325e93dbf4");

        let key = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        assert_eq!(hex(&kdf16(&key, &[SALT_AUTH_ID])), "9fa4289c41650861a45b34aeab3879fe");
        assert_eq!(hex(&kdf16(&key, &[SALT_AUTH_LEN])), "1dccf11d87f6b6c6ffbaa5b90794383c");
    }

    #[test]
    fn auth_id_crc_timestamp() {
        let uuid = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let ck = cmd_key(&uuid);
        let now = 1_700_000_000;
        let id = create_auth_id(&ck, now).unwrap();
        assert_eq!(decode_auth_id(&ck, &id, now).unwrap(), now);
        // Wrong key or tampered auth id fails.
        let ck2 = cmd_key(&parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30812").unwrap());
        assert!(decode_auth_id(&ck2, &id, now).is_err());
        let mut bad = id;
        bad[3] ^= 1;
        assert!(decode_auth_id(&ck, &bad, now).is_err());
        // Stale timestamp fails.
        assert!(decode_auth_id(&ck, &id, now + 121).is_err());
    }

    #[tokio::test]
    async fn request_header_round_trip() {
        let uuid = parse_uuid("b331381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let ck = cmd_key(&uuid);
        for dest in [
            Destination::from("1.2.3.4:443".parse::<SocketAddr>().unwrap()),
            Destination::from("[2001:db8::1]:53".parse::<SocketAddr>().unwrap()),
            Destination { host: Host::Domain("example.com".into()), port: 80 },
        ] {
            let req = VmessRequestHeader {
                body_iv: [7u8; 16],
                body_key: [9u8; 16],
                response_header: 0x42,
                option: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING,
                security: VmessSecurity::Aes128Gcm,
                command: CMD_TCP,
                destination: Some(dest.clone()),
            };
            let wire = encode_request_header(&ck, &req).unwrap();
            let mut r = wire.as_slice();
            let auth_id = read_auth_id(&mut r).await.unwrap();
            let plain = open_request_header(&mut r, &ck, &auth_id).await.unwrap();
            let parsed = parse_request_plain(&plain).unwrap();
            assert_eq!(parsed.security, VmessSecurity::Aes128Gcm);
            assert_eq!(parsed.command, CMD_TCP);
            assert_eq!(parsed.destination.unwrap(), dest);
            // Corrupting any byte fails before/at parsing.
            let mut tampered = wire.clone();
            tampered[30] ^= 1;
            let mut r = tampered.as_slice();
            let a = read_auth_id(&mut r).await.unwrap();
            assert!(open_request_header(&mut r, &ck, &a).await.is_err());
        }
    }

    #[tokio::test]
    async fn response_header_round_trip() {
        let body_key = [3u8; 16];
        let body_iv = [5u8; 16];
        let (rk, riv) = response_key_iv(&body_key, &body_iv);
        let wire = encode_response_header(0x77, &rk, &riv).unwrap();
        decode_response_header(&mut wire.as_slice(), 0x77, &rk, &riv).await.unwrap();
        assert!(decode_response_header(&mut wire.as_slice(), 0x78, &rk, &riv).await.is_err());
    }

    fn body_params(security: VmessSecurity, option: u8) -> (BodyEncoder, BodyDecoder) {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let enc = BodyEncoder::new(security, &key, &iv, option, &key, &iv).unwrap();
        let dec = BodyDecoder::new(security, &key, &iv, option, &key, &iv).unwrap();
        (enc, dec)
    }

    #[tokio::test]
    async fn body_chunks_round_trip_all_modes() {
        let modes = [
            OPT_CHUNK_STREAM,
            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING,
            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH,
            OPT_CHUNK_MASKING | OPT_AUTHENTICATED_LENGTH,
        ];
        for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305] {
            for option in modes {
                let (mut enc, mut dec) = body_params(security, option);
                let mut wire = Vec::new();
                let max = enc.max_payload();
                assert_eq!(max, max_payload_for_option(option).unwrap());
                let big = vec![7u8; max];
                for chunk in [b"hello".as_slice(), &[0u8; 100], big.as_slice()] {
                    wire.extend_from_slice(&enc.seal(chunk).unwrap());
                }
                assert!(enc.seal(&vec![0u8; max + 1]).is_err());
                // Empty chunk terminates the stream.
                wire.extend_from_slice(&enc.seal(&[]).unwrap());
                let mut r = wire.as_slice();
                assert_eq!(dec.read_chunk(&mut r).await.unwrap().unwrap(), b"hello");
                assert_eq!(dec.read_chunk(&mut r).await.unwrap().unwrap(), vec![0u8; 100]);
                assert_eq!(dec.read_chunk(&mut r).await.unwrap().unwrap(), big);
                assert!(dec.read_chunk(&mut r).await.unwrap().is_none());
            }
        }
    }

    #[tokio::test]
    async fn body_rejects_tamper_and_invalid_options() {
        let (mut enc, mut dec) = body_params(VmessSecurity::Aes128Gcm, OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING);
        let mut wire = enc.seal(b"secret payload").unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0xff;
        // With global padding the last byte may be padding; corrupt the ciphertext.
        let len = wire.len();
        let _ = len;
        let _ = &mut dec;
        // Build without padding randomness by tampering every byte position until failure.
        let mut failed = false;
        for i in 0..wire.len() {
            let mut bad = wire.clone();
            bad[i] ^= 0xff;
            let mut d = body_params(VmessSecurity::Aes128Gcm, OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING).1;
            let mut slice = bad.as_slice();
            match d.read_chunk(&mut slice).await {
                Ok(Some(v)) if v != b"secret payload" => failed = true,
                Err(_) => failed = true,
                _ => {}
            }
            if failed { break; }
        }
        assert!(failed);
        // Global padding without masking is invalid.
        let k = [0u8; 16];
        assert!(BodyDecoder::new(VmessSecurity::Aes128Gcm, &k, &k, OPT_GLOBAL_PADDING, &k, &k).is_err());
        assert!(VmessSecurity::from_wire_byte(1).is_err());
    }

    #[test]
    fn replay_caches_expire_and_fail_closed() {
        let t0 = Instant::now();
        let auth = AuthIdReplayCache::with_limits(Duration::from_secs(10), 2);
        assert!(auth.check_and_insert_at([1u8; 16], t0));
        assert!(!auth.check_and_insert_at([1u8; 16], t0));
        assert!(auth.check_and_insert_at([2u8; 16], t0));
        // Full cache fails closed rather than forgetting old entries.
        assert!(!auth.check_and_insert_at([3u8; 16], t0));
        let t1 = t0 + Duration::from_secs(11);
        assert!(auth.check_and_insert_at([1u8; 16], t1));
        assert!(auth.check_and_insert_at([3u8; 16], t1));

        let history = SessionHistory::with_limits(Duration::from_secs(5), 8);
        assert!(history.check_and_insert_at([1u8; 16], [2u8; 16], [3u8; 16], t0));
        assert!(!history.check_and_insert_at([1u8; 16], [2u8; 16], [3u8; 16], t0));
        assert!(history.check_and_insert_at(
            [1u8; 16],
            [2u8; 16],
            [3u8; 16],
            t0 + Duration::from_secs(6)
        ));
    }

    #[tokio::test]
    async fn stream_round_trip() {
        for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305] {
            let key = [1u8; 16];
            let iv = [2u8; 16];
            let option = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING;
            let enc = BodyEncoder::new(security, &key, &iv, option, &key, &iv).unwrap();
            let dec = BodyDecoder::new(security, &key, &iv, option, &key, &iv).unwrap();
            let enc2 = BodyEncoder::new(security, &key, &iv, option, &key, &iv).unwrap();
            let dec2 = BodyDecoder::new(security, &key, &iv, option, &key, &iv).unwrap();
            let (a, b) = tokio::io::duplex(512);
            let mut client = VmessStream::new(a, dec, enc2);
            let mut server = VmessStream::new(b, dec2, enc);
            let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
            let d2 = data.clone();
            let writer = tokio::spawn(async move {
                client.write_all(&d2).await.unwrap();
                client.shutdown().await.unwrap();
            });
            let mut out = Vec::new();
            server.read_to_end(&mut out).await.unwrap();
            writer.await.unwrap();
            assert_eq!(out, data);
        }
    }
}
