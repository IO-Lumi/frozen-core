//! Trojan protocol wire format: SHA224 hex password, request header and UDP
//! packet framing.
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::Destination;
use crate::error::{Error, Result};

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 3;
pub const MAX_UDP_LENGTH: usize = 8192;
pub const AUTH_LEN: usize = 56;

/// `hex(SHA224(password))` as 56 lowercase ASCII bytes.
pub fn credential_key(password: &[u8]) -> [u8; AUTH_LEN] {
    let digest = Sha224::digest(password);
    let mut out = [0u8; AUTH_LEN];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

pub async fn write_request_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    key: &[u8; AUTH_LEN],
    command: u8,
    destination: &Destination,
) -> Result<()> {
    let mut out = Vec::with_capacity(AUTH_LEN + 2 + 1 + 1 + 16 + 2 + 2);
    out.extend_from_slice(key);
    out.extend_from_slice(b"\r\n");
    out.push(command);
    destination.write_socks(&mut out)?;
    out.extend_from_slice(b"\r\n");
    w.write_all(&out).await?;
    w.flush().await?;
    Ok(())
}

/// Reads and verifies the credential hash. All candidate keys are compared in
/// constant time. Returns the matched user index and name.
pub async fn read_auth<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[(String, [u8; AUTH_LEN])],
) -> Result<(usize, String)> {
    let mut hash = [0u8; AUTH_LEN];
    r.read_exact(&mut hash).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::Auth);
    }
    let mut matched: Option<usize> = None;
    for (i, (_, key)) in users.iter().enumerate() {
        let eq = hash.ct_eq(key).unwrap_u8() == 1;
        if eq {
            matched = Some(i);
        }
    }
    match matched {
        Some(i) => Ok((i, users[i].0.clone())),
        None => Err(Error::Auth),
    }
}

pub async fn read_request_tail<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Destination)> {
    let command = r.read_u8().await?;
    let destination = Destination::read_socks(r).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::Protocol("bad Trojan request terminator"));
    }
    if command != CMD_TCP && command != CMD_UDP {
        return Err(Error::Unsupported("Trojan command"));
    }
    Ok((command, destination))
}

pub async fn read_request<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[(String, [u8; AUTH_LEN])],
) -> Result<(String, u8, Destination)> {
    let (_, name) = read_auth(r, users).await?;
    let (command, destination) = read_request_tail(r).await?;
    Ok((name, command, destination))
}

fn encode_udp_packet(destination: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_UDP_LENGTH {
        return Err(Error::Protocol("Trojan UDP payload exceeds 8192 bytes"));
    }
    let mut out = Vec::with_capacity(1 + 16 + 2 + 2 + 2 + payload.len());
    destination.write_socks(&mut out)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(out)
}

pub async fn write_udp_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    destination: &Destination,
    payload: &[u8],
) -> Result<()> {
    let out = encode_udp_packet(destination, payload)?;
    w.write_all(&out).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_udp_packet<R: AsyncRead + Unpin>(r: &mut R) -> Result<(Destination, Vec<u8>)> {
    let destination = Destination::read_socks(r).await?;
    let length = r.read_u16().await? as usize;
    if length > MAX_UDP_LENGTH {
        return Err(Error::Protocol("Trojan UDP payload exceeds 8192 bytes"));
    }
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::Protocol("bad Trojan UDP terminator"));
    }
    let mut payload = vec![0u8; length];
    r.read_exact(&mut payload).await?;
    Ok((destination, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_is_hex_sha224() {
        // sha224("password") = d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706
        // (verified against the SHA-224 specification's "abc" separately below).
        let abc = Sha224::digest(b"abc");
        assert_eq!(hex(&abc), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
        let key = credential_key(b"abc");
        assert_eq!(std::str::from_utf8(&key).unwrap(), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
