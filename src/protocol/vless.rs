//! VLESS wire format: request/response headers, UUID ids, and UDP framing.
//!
//! Supported: version 0, no addons (no XTLS Vision flow), commands TCP (1) and
//! UDP (2), port-first Xray address encoding and length-prefixed UDP frames.
use std::fmt;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::Destination;
use crate::error::{Error, Result};

pub const VERSION: u8 = 0;
pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const MAX_UDP_FRAME: usize = 65_535;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VlessId([u8; 16]);

impl VlessId {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parses a canonical UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) or 32
    /// hex digits. UUID versions are not restricted, matching Xray.
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let hex: String = if s.len() == 36 {
            let mut h = String::with_capacity(32);
            for (i, c) in s.chars().enumerate() {
                match i {
                    8 | 13 | 18 | 23 => {
                        if c != '-' {
                            return Err(Error::InvalidConfig("invalid VLESS UUID".into()));
                        }
                    }
                    _ => {
                        if !c.is_ascii_hexdigit() {
                            return Err(Error::InvalidConfig("invalid VLESS UUID".into()));
                        }
                        h.push(c);
                    }
                }
            }
            h
        } else if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            s.to_owned()
        } else {
            return Err(Error::InvalidConfig("invalid VLESS UUID".into()));
        };
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| Error::InvalidConfig("invalid VLESS UUID".into()))?;
        }
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl fmt::Debug for VlessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone, Debug)]
pub struct VlessRequest {
    pub id: VlessId,
    pub command: u8,
    pub destination: Option<Destination>,
}

pub async fn write_request_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: &VlessId,
    command: u8,
    destination: Option<&Destination>,
) -> Result<()> {
    let mut out = Vec::with_capacity(40);
    out.push(VERSION);
    out.extend_from_slice(id.as_bytes());
    out.push(0); // no addons, no flow
    out.push(command);
    match command {
        CMD_TCP | CMD_UDP => {
            let dest = destination.ok_or(Error::Protocol("VLESS TCP/UDP needs a destination"))?;
            dest.write_xray_port_first(&mut out)?;
        }
        _ => return Err(Error::Unsupported("VLESS command")),
    }
    w.write_all(&out).await?;
    w.flush().await?;
    Ok(())
}

/// Reads the request header. Any non-empty addons block is rejected because
/// only the empty flow is implemented.
pub async fn read_request_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<VlessRequest> {
    let version = r.read_u8().await?;
    if version != VERSION {
        return Err(Error::Protocol("unsupported VLESS version"));
    }
    let mut id = [0u8; 16];
    r.read_exact(&mut id).await?;
    read_addons(r).await?;
    let command = r.read_u8().await?;
    let destination = match command {
        CMD_TCP | CMD_UDP => Some(Destination::read_xray_port_first(r).await?),
        _ => return Err(Error::Unsupported("VLESS command")),
    };
    Ok(VlessRequest { id: VlessId(id), command, destination })
}

async fn read_addons<R: AsyncRead + Unpin>(r: &mut R) -> Result<()> {
    let len = r.read_u8().await? as usize;
    if len == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Err(Error::Unsupported("VLESS addons/flow"))
}

pub async fn write_response_header<W: AsyncWrite + Unpin>(w: &mut W) -> Result<()> {
    w.write_all(&[VERSION, 0]).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_response_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<()> {
    let version = r.read_u8().await?;
    if version != VERSION {
        return Err(Error::Protocol("unexpected VLESS response version"));
    }
    read_addons(r).await
}

pub async fn write_udp_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| Error::Protocol("VLESS UDP frame too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one length-prefixed UDP frame. Returns `Ok(None)` on a clean EOF
/// between frames.
pub async fn read_udp_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    let n = r.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }
    let mut second = [0u8; 1];
    r.read_exact(&mut second).await?;
    let len = u16::from_be_bytes([first[0], second[0]]) as usize;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await?;
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn uuid_forms() {
        let a = VlessId::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let b = VlessId::parse("b831381d63244d53ad4f8cda48b30811").unwrap();
        assert!(a.ct_eq(&b));
        assert!(VlessId::parse("b831381d-6324-4d53-ad4f-8cda48b3081").is_err());
        assert!(VlessId::parse("zzzzzzzz-6324-4d53-ad4f-8cda48b30811").is_err());
    }

    #[tokio::test]
    async fn request_round_trip_all_address_kinds() {
        let id = VlessId::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        for dest in [
            Destination::from("1.2.3.4:443".parse::<SocketAddr>().unwrap()),
            Destination::from("[2001:db8::1]:8443".parse::<SocketAddr>().unwrap()),
            Destination { host: crate::address::Host::Domain("example.com".into()), port: 80 },
        ] {
            let mut buf = Vec::new();
            write_request_header(&mut buf, &id, CMD_TCP, Some(&dest)).await.unwrap();
            let req = read_request_header(&mut buf.as_slice()).await.unwrap();
            assert!(req.id.ct_eq(&id));
            assert_eq!(req.command, CMD_TCP);
            assert_eq!(req.destination.unwrap(), dest);
            // Every truncation fails cleanly.
            for n in 0..buf.len() {
                assert!(read_request_header(&mut &buf[..n]).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn rejects_flow_and_unknown_command() {
        let id = VlessId::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let mut hdr = vec![0u8];
        hdr.extend_from_slice(id.as_bytes());
        hdr.push(2); // addons length
        hdr.extend_from_slice(&[0x0a, 0x00]);
        hdr.push(CMD_TCP);
        hdr.extend_from_slice(&[0, 80, 1, 1, 2, 3, 4]);
        assert!(matches!(read_request_header(&mut hdr.as_slice()).await, Err(Error::Unsupported(_))));

        let mut hdr2 = vec![0u8];
        hdr2.extend_from_slice(id.as_bytes());
        hdr2.push(0);
        hdr2.push(3);
        assert!(matches!(read_request_header(&mut hdr2.as_slice()).await, Err(Error::Unsupported(_))));
    }

    #[tokio::test]
    async fn response_and_udp_frames() {
        let mut buf = Vec::new();
        write_response_header(&mut buf).await.unwrap();
        read_response_header(&mut buf.as_slice()).await.unwrap();
        assert!(read_response_header(&mut &[0u8, 1][..]).await.is_err());
        assert!(read_response_header(&mut &[1u8, 0][..]).await.is_err());

        let mut frames = Vec::new();
        write_udp_frame(&mut frames, b"hello").await.unwrap();
        write_udp_frame(&mut frames, b"").await.unwrap();
        let mut r = frames.as_slice();
        assert_eq!(read_udp_frame(&mut r).await.unwrap().unwrap(), b"hello");
        assert_eq!(read_udp_frame(&mut r).await.unwrap().unwrap(), b"");
        assert_eq!(read_udp_frame(&mut r).await.unwrap(), None);
        // Truncated frames fail.
        let mut short = &frames[..5];
        assert!(read_udp_frame(&mut short).await.is_err());
    }
}
