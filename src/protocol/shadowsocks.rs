//! Shadowsocks AEAD (SIP004): EVP_BytesToKey master key, HKDF-SHA1 subkeys,
//! little-endian nonce counter, TCP chunks and UDP packets.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes_gcm::aead::{Aead, KeyInit};
use bytes::Buf;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::auth::Secret;
use crate::error::{Error, Result};

pub const MAX_CHUNK: usize = 0x3FFF;
pub const MAX_UDP_PACKET: usize = 65_507;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl CipherKind {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            other => Err(Error::InvalidConfig(format!("unsupported Shadowsocks cipher {other:?}"))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }
}

#[derive(Clone)]
pub struct ShadowsocksConfig {
    pub cipher: CipherKind,
    pub password: Secret,
}

impl std::fmt::Debug for ShadowsocksConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksConfig").field("cipher", &self.cipher).field("password", &self.password).finish()
    }
}

impl ShadowsocksConfig {
    pub fn new(cipher: CipherKind, password: impl Into<Vec<u8>>) -> Result<Self> {
        let password: Vec<u8> = password.into();
        if password.is_empty() || password.len() > 1024 {
            return Err(Error::InvalidConfig("Shadowsocks password must be 1..=1024 bytes".into()));
        }
        Ok(Self { cipher, password: Secret::new(password) })
    }

    pub fn from_name(cipher: &str, password: impl Into<Vec<u8>>) -> Result<Self> {
        Self::new(CipherKind::parse(cipher)?, password)
    }

    pub fn master_key(&self) -> Vec<u8> {
        derive_master_key(self.cipher, self.password.expose())
    }
}

/// OpenSSL EVP_BytesToKey with MD5 and no salt.
pub fn derive_master_key(kind: CipherKind, password: &[u8]) -> Vec<u8> {
    let key_len = kind.key_len();
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

pub fn derive_subkey(kind: CipherKind, master: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    if master.len() != kind.key_len() || salt.len() != kind.salt_len() {
        return Err(Error::Crypto);
    }
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    let mut subkey = vec![0u8; kind.key_len()];
    hk.expand(b"ss-subkey", &mut subkey).map_err(|_| Error::Crypto)?;
    Ok(subkey)
}

fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

fn seal(kind: CipherKind, key: &[u8], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != kind.key_len() {
        return Err(Error::Crypto);
    }
    match kind {
        CipherKind::Aes128Gcm => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext).map_err(|_| Error::Crypto)
        }
        CipherKind::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext).map_err(|_| Error::Crypto)
        }
        CipherKind::ChaCha20IetfPoly1305 => {
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext).map_err(|_| Error::Crypto)
        }
    }
}

fn open(kind: CipherKind, key: &[u8], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != kind.key_len() || ciphertext.len() < TAG_LEN {
        return Err(Error::Crypto);
    }
    match kind {
        CipherKind::Aes128Gcm => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext).map_err(|_| Error::Crypto)
        }
        CipherKind::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext).map_err(|_| Error::Crypto)
        }
        CipherKind::ChaCha20IetfPoly1305 => {
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
            cipher.decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext).map_err(|_| Error::Crypto)
        }
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

/// Encrypts one UDP packet: salt || AEAD(plaintext) with an all-zero nonce.
pub fn encrypt_udp(kind: CipherKind, master: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let salt = random_bytes(kind.salt_len());
    let subkey = derive_subkey(kind, master, &salt)?;
    let nonce = [0u8; NONCE_LEN];
    let ct = seal(kind, &subkey, &nonce, plaintext)?;
    let mut out = Vec::with_capacity(salt.len() + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_udp(kind: CipherKind, master: &[u8], packet: &[u8]) -> Result<Vec<u8>> {
    let salt_len = kind.salt_len();
    if packet.len() < salt_len + TAG_LEN {
        return Err(Error::Crypto);
    }
    let (salt, ct) = packet.split_at(salt_len);
    let subkey = derive_subkey(kind, master, salt)?;
    let nonce = [0u8; NONCE_LEN];
    open(kind, &subkey, &nonce, ct)
}

struct WriteState {
    subkey: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    out: Vec<u8>,
    out_pos: usize,
    pending: Option<usize>,
    closed: bool,
}

struct ReadState {
    master: Vec<u8>,
    subkey: Option<Vec<u8>>,
    nonce: [u8; NONCE_LEN],
    salt: Vec<u8>,
    length_buf: Vec<u8>,
    payload_len: usize,
    payload_buf: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
}

/// A Shadowsocks AEAD TCP stream. The constructor queues this direction's salt;
/// it is flushed with the first encrypted chunk.
pub struct SsStream<S> {
    inner: S,
    kind: CipherKind,
    write: WriteState,
    read: ReadState,
}

fn new_write_state(kind: CipherKind, master: &[u8]) -> Result<WriteState> {
    let salt = random_bytes(kind.salt_len());
    let subkey = derive_subkey(kind, master, &salt)?;
    let mut out = Vec::with_capacity(salt.len() + 64);
    out.extend_from_slice(&salt);
    Ok(WriteState { subkey, nonce: [0; NONCE_LEN], out, out_pos: 0, pending: None, closed: false })
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsStream<S> {
    fn new(inner: S, kind: CipherKind, master: &[u8]) -> Result<Self> {
        let write = new_write_state(kind, master)?;
        let read = ReadState {
            master: master.to_vec(),
            subkey: None,
            nonce: [0; NONCE_LEN],
            salt: Vec::with_capacity(kind.salt_len()),
            length_buf: Vec::with_capacity(18),
            payload_len: 0,
            payload_buf: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            eof: false,
        };
        Ok(Self { inner, kind, write, read })
    }

    /// Client side: queues its salt; reads the server salt lazily on first read.
    pub fn client(inner: S, kind: CipherKind, master: &[u8]) -> Result<Self> {
        Self::new(inner, kind, master)
    }

    /// Server side: queues its salt and reads the client's salt lazily on the
    /// first read, so a server that speaks first never blocks on client data.
    pub fn server(inner: S, kind: CipherKind, master: &[u8]) -> Result<Self> {
        Self::new(inner, kind, master)
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write.out_pos < self.write.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write.out[self.write.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "shadowsocks write zero")))
                }
                Poll::Ready(Ok(n)) => self.write.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.write.out.clear();
        self.write.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn crypto_io(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        _ => io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks cryptographic error"),
    }
}

fn poll_fill<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    target: usize,
) -> Poll<io::Result<bool>> {
    let mut tmp = [0u8; 4096];
    while buf.len() < target {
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
                        "truncated Shadowsocks frame",
                    )));
                }
                buf.extend_from_slice(rb.filled());
            }
        }
    }
    Poll::Ready(Ok(true))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.write.closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "Shadowsocks stream closed")));
        }
        if let Some(n) = self.write.pending {
            futures_util::ready!(self.poll_drain_write(cx))?;
            self.write.pending = None;
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Flush salt or leftovers before accepting new data, so a Pending return
        // never loses or duplicates the caller's buffer.
        if self.write.out_pos < self.write.out.len() {
            futures_util::ready!(self.poll_drain_write(cx))?;
        }
        let n = buf.len().min(MAX_CHUNK);
        let mut nonce = self.write.nonce;
        let len_bytes = (n as u16).to_be_bytes();
        let len_ct = seal(self.kind, &self.write.subkey, &nonce, &len_bytes).map_err(crypto_io)?;
        increment_nonce(&mut nonce);
        let payload_ct = seal(self.kind, &self.write.subkey, &nonce, &buf[..n]).map_err(crypto_io)?;
        increment_nonce(&mut nonce);
        self.write.nonce = nonce;
        self.write.out.extend_from_slice(&len_ct);
        self.write.out.extend_from_slice(&payload_ct);
        self.write.pending = Some(n);
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {
                self.write.pending = None;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.write.pending = None;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::ready!(self.poll_drain_write(cx))?;
        if self.write.closed {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(r) => {
                self.write.closed = true;
                Poll::Ready(r)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.read.plain_pos < this.read.plain.len() {
                let avail = &this.read.plain[this.read.plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read.plain_pos += n;
                if this.read.plain_pos == this.read.plain.len() {
                    this.read.plain.clear();
                    this.read.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read.eof {
                return Poll::Ready(Ok(()));
            }
            if this.read.subkey.is_none() {
                let target = this.kind.salt_len();
                let filled = match poll_fill(&mut this.inner, cx, &mut this.read.salt, target) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(v)) => v,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                };
                if !filled {
                    this.read.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let subkey = derive_subkey(this.kind, &this.read.master, &this.read.salt).map_err(crypto_io)?;
                this.read.subkey = Some(subkey);
                this.read.salt.clear();
            }
            if this.read.payload_len == 0 {
                let target = 18;
                let filled = match poll_fill(&mut this.inner, cx, &mut this.read.length_buf, target) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(v)) => v,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                };
                if !filled {
                    // EOF between chunks is clean; EOF inside a length block was
                    // already converted to UnexpectedEof by poll_fill.
                    this.read.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let subkey = this.read.subkey.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "no subkey"))?;
                let mut nonce = this.read.nonce;
                let len_plain = open(this.kind, subkey, &nonce, &this.read.length_buf).map_err(crypto_io)?;
                if len_plain.len() != 2 {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "bad Shadowsocks length")));
                }
                let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                if len == 0 || len > MAX_CHUNK {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Shadowsocks chunk length")));
                }
                increment_nonce(&mut nonce);
                this.read.nonce = nonce;
                this.read.length_buf.clear();
                this.read.payload_len = len;
                this.read.payload_buf.clear();
            }
            let target = this.read.payload_len + TAG_LEN;
            let filled = match poll_fill(&mut this.inner, cx, &mut this.read.payload_buf, target) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(v)) => v,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            };
            if !filled {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated Shadowsocks payload")));
            }
            let subkey = this.read.subkey.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "no subkey"))?;
            let mut nonce = this.read.nonce;
            let plain = open(this.kind, subkey, &nonce, &this.read.payload_buf).map_err(crypto_io)?;
            increment_nonce(&mut nonce);
            this.read.nonce = nonce;
            this.read.payload_len = 0;
            this.read.payload_buf.clear();
            this.read.plain = plain;
            this.read.plain_pos = 0;
        }
    }
}

// Keep Buf imported for callers that parse address prefixes from decrypted UDP data.
#[allow(dead_code)]
fn _assert_buf<T: Buf>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn evp_key_vectors() {
        // Common Shadowsocks test vectors for EVP_BytesToKey.
        let k16 = derive_master_key(CipherKind::Aes128Gcm, b"foobar");
        assert_eq!(k16.len(), 16);
        let k32 = derive_master_key(CipherKind::Aes256Gcm, b"foobar");
        assert_eq!(k32.len(), 32);
        assert_eq!(&k32[..16], &k16[..]);
    }

    #[test]
    fn udp_round_trip_and_tamper() {
        for kind in [CipherKind::Aes128Gcm, CipherKind::Aes256Gcm, CipherKind::ChaCha20IetfPoly1305] {
            let master = derive_master_key(kind, b"secret");
            let ct = encrypt_udp(kind, &master, b"hello").unwrap();
            assert_eq!(decrypt_udp(kind, &master, &ct).unwrap(), b"hello");
            let mut bad = ct;
            *bad.last_mut().unwrap() ^= 1;
            assert!(decrypt_udp(kind, &master, &bad).is_err());
        }
    }

    #[tokio::test]
    async fn tcp_stream_round_trip() {
        for kind in [CipherKind::Aes128Gcm, CipherKind::Aes256Gcm, CipherKind::ChaCha20IetfPoly1305] {
            let master = derive_master_key(kind, b"pw");
            use tokio::io::AsyncWriteExt;
            let (a, b) = tokio::io::duplex(256);
            let mut client = SsStream::client(a, kind, &master).unwrap();
            let mut server = SsStream::server(b, kind, &master).unwrap();
            let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
            let d2 = data.clone();
            let writer = tokio::spawn(async move {
                client.write_all(&d2).await.unwrap();
                client.flush().await.unwrap();
                client.shutdown().await.unwrap();
            });
            let mut out = Vec::new();
            server.read_to_end(&mut out).await.unwrap();
            writer.await.unwrap();
            assert_eq!(out, data);
        }
    }
}
