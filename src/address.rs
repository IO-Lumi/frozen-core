use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    pub host: Host,
    pub port: u16,
}

const ATYP_V4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_V6: u8 = 4;

/// Address encoding used by VLESS and VMess: port first, then
/// `1 = IPv4`, `2 = domain`, `3 = IPv6`.
const XRAY_ATYP_V4: u8 = 1;
const XRAY_ATYP_DOMAIN: u8 = 2;
const XRAY_ATYP_V6: u8 = 3;

fn valid_domain(name: &str) -> bool {
    !name.is_empty() && !name.bytes().any(|c| c <= b' ' || c == 0x7f)
}

impl Host {
    pub fn parse(input: &str) -> Result<Self> {
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Host::Ip(ip.to_canonical()));
        }
        if input.is_empty() || !valid_domain(input) {
            return Err(Error::Protocol("invalid host"));
        }
        Ok(Host::Domain(input.to_owned()))
    }
}

/// Parses `host`, `host:port`, `[v6]` or `[v6]:port`. IPv6 without brackets is
/// accepted only when there is no port.
pub fn parse_host_port(input: &str, default_port: Option<u16>) -> Result<Destination> {
    let input = input.trim();
    if input.is_empty() || input.bytes().any(|c| c == 0 || c == b' ' || c == b'\t' || c == b'\r' || c == b'\n') {
        return Err(Error::Protocol("invalid host:port"));
    }
    let (host, port) = if let Some(rest) = input.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(Error::Protocol("unterminated IPv6 literal"))?;
        let ip: Ipv6Addr = inside.parse().map_err(|_| Error::Protocol("invalid IPv6 literal"))?;
        let port = if after.is_empty() {
            default_port.ok_or(Error::Protocol("missing port"))?
        } else {
            let p = after.strip_prefix(':').ok_or(Error::Protocol("invalid authority"))?;
            parse_port(p)?
        };
        (Host::Ip(ip.into()), port)
    } else if input.matches(':').count() == 1 {
        let (host, p) = input.rsplit_once(':').unwrap();
        let host = Host::parse(host)?;
        (host, parse_port(p)?)
    } else if let Ok(ip) = input.parse::<IpAddr>() {
        (Host::Ip(ip.to_canonical()), default_port.ok_or(Error::Protocol("missing port"))?)
    } else if input.contains(':') {
        return Err(Error::Protocol("invalid authority"));
    } else {
        (Host::Domain(input.to_owned()), default_port.ok_or(Error::Protocol("missing port"))?)
    };
    if port == 0 {
        return Err(Error::Protocol("port must not be zero"));
    }
    Ok(Destination { host, port })
}

fn parse_port(s: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Protocol("invalid port"));
    }
    s.parse::<u16>().map_err(|_| Error::Protocol("invalid port"))
}

impl Destination {
    /// Reads the port-first Xray address form (`port | atyp | address`).
    pub async fn read_xray_port_first<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let port = r.read_u16().await?;
        let host = match r.read_u8().await? {
            XRAY_ATYP_V4 => {
                let mut b = [0; 4];
                r.read_exact(&mut b).await?;
                Host::Ip(Ipv4Addr::from(b).into())
            }
            XRAY_ATYP_V6 => {
                let mut b = [0; 16];
                r.read_exact(&mut b).await?;
                Host::Ip(Ipv6Addr::from(b).into())
            }
            XRAY_ATYP_DOMAIN => {
                let len = r.read_u8().await? as usize;
                let mut b = vec![0; len];
                r.read_exact(&mut b).await?;
                let name = String::from_utf8(b).map_err(|_| Error::Protocol("domain is not UTF-8"))?;
                if !valid_domain(&name) {
                    return Err(Error::Protocol("invalid domain name"));
                }
                Host::Domain(name)
            }
            _ => return Err(Error::Protocol("unknown address type")),
        };
        Ok(Self { host, port })
    }

    /// Appends the port-first Xray address form to `out`.
    pub fn write_xray_port_first(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.port.to_be_bytes());
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                out.push(XRAY_ATYP_V4);
                out.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                out.push(XRAY_ATYP_V6);
                out.extend_from_slice(&ip.octets());
            }
            Host::Domain(d) => {
                let len = u8::try_from(d.len()).map_err(|_| Error::Protocol("domain too long"))?;
                if d.is_empty() {
                    return Err(Error::Protocol("empty domain"));
                }
                out.push(XRAY_ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(d.as_bytes());
            }
        }
        Ok(())
    }
}

impl Destination {
    /// Reads the SOCKS5 `ATYP | ADDR | PORT` form (also used by Trojan and Shadowsocks).
    pub async fn read_socks<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let host = match r.read_u8().await? {
            ATYP_V4 => {
                let mut b = [0; 4];
                r.read_exact(&mut b).await?;
                Host::Ip(Ipv4Addr::from(b).into())
            }
            ATYP_V6 => {
                let mut b = [0; 16];
                r.read_exact(&mut b).await?;
                Host::Ip(Ipv6Addr::from(b).into())
            }
            ATYP_DOMAIN => {
                let len = r.read_u8().await? as usize;
                let mut b = vec![0; len];
                r.read_exact(&mut b).await?;
                let name = String::from_utf8(b).map_err(|_| Error::Protocol("domain is not UTF-8"))?;
                if !valid_domain(&name) {
                    return Err(Error::Protocol("invalid domain name"));
                }
                Host::Domain(name)
            }
            _ => return Err(Error::Unsupported("address type")),
        };
        Ok(Self { host, port: r.read_u16().await? })
    }

    /// Appends the SOCKS5 form to `out`.
    pub fn write_socks(&self, out: &mut Vec<u8>) -> Result<()> {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                out.push(ATYP_V4);
                out.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                out.push(ATYP_V6);
                out.extend_from_slice(&ip.octets());
            }
            Host::Domain(d) => {
                let len = u8::try_from(d.len()).map_err(|_| Error::Protocol("domain too long"))?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(d.as_bytes());
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }
}

impl From<SocketAddr> for Destination {
    fn from(a: SocketAddr) -> Self {
        Self { host: Host::Ip(a.ip().to_canonical()), port: a.port() }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).fmt(f),
            Host::Domain(d) => write!(f, "{d}:{}", self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn codec_round_trip() {
        for d in [
            Destination::from("1.2.3.4:80".parse::<SocketAddr>().unwrap()),
            Destination::from("[2001:db8::1]:443".parse::<SocketAddr>().unwrap()),
            Destination { host: Host::Domain("example.com".into()), port: 8080 },
        ] {
            let mut buf = Vec::new();
            d.write_socks(&mut buf).unwrap();
            assert_eq!(Destination::read_socks(&mut buf.as_slice()).await.unwrap(), d);
            // Every truncation must fail cleanly.
            for n in 0..buf.len() {
                assert!(Destination::read_socks(&mut &buf[..n]).await.is_err());
            }
        }
    }
}
