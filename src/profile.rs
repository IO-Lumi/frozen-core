//! Parsing for share links used by subscriptions and manual VPN profiles.
//!
//! Link credentials are kept in redacted wrapper types and never appear in
//! error messages or `Debug` output. TLS verification is always enabled;
//! `allowInsecure` parameters from share links are ignored.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_json::Value;
use url::Url;

use crate::address::{parse_host_port, Destination, Host};
use crate::error::{Error, Result};
use crate::outbound::{
    Hysteria2Outbound, Hysteria2OutboundConfig, Outbound, Resolver, ShadowsocksOutbound,
    TrojanOutbound, TuicOutbound, TuicOutboundConfig, VlessOutbound, VmessOutbound,
    VmessOutboundConfig,
};
use crate::protocol::shadowsocks::ShadowsocksConfig;
use crate::protocol::vmess::VmessSecurity;
use crate::transport::reality::RealityClientConfig;
use crate::transport::tls::TlsClientConfig;
use crate::transport::{
    ClientFramingConfig, ClientSecurityConfig, ClientTransport, GrpcClientConfig, H2ClientConfig,
    HttpUpgradeClientConfig, WsClientConfig,
};

pub const MAX_LINK_LEN: usize = 16 * 1024;
pub const MAX_SUBSCRIPTION_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SUBSCRIPTION_PROFILES: usize = 512;
const MAX_SUBSCRIPTION_LINES: usize = 2048;

/// One supported profile parsed from a subscription payload.
#[derive(Clone)]
pub struct SubscriptionProfile {
    pub info: ProfileInfo,
    /// Raw share link. Hidden from `Debug` output.
    link: String,
}

impl SubscriptionProfile {
    pub fn link(&self) -> &str {
        &self.link
    }
}

impl fmt::Debug for SubscriptionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionProfile")
            .field("info", &self.info)
            .field("link", &"[redacted]")
            .finish()
    }
}

/// Result of parsing a subscription payload.
#[derive(Debug, Clone)]
pub struct ParsedSubscription {
    pub profiles: Vec<SubscriptionProfile>,
    /// Non-empty lines that were not supported share links.
    pub skipped: usize,
}

/// Public, non-secret metadata about a share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInfo {
    pub protocol: &'static str,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecurityKind {
    None,
    Tls,
    Reality,
}

#[derive(Clone, Debug)]
struct SecuritySpec {
    kind: SecurityKind,
    server_name: String,
    alpn: Vec<Vec<u8>>,
    reality_public_key: [u8; 32],
    reality_short_id: Vec<u8>,
}

impl Default for SecuritySpec {
    fn default() -> Self {
        Self {
            kind: SecurityKind::None,
            server_name: String::new(),
            alpn: Vec::new(),
            reality_public_key: [0; 32],
            reality_short_id: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
enum FramingSpec {
    Raw,
    WebSocket { path: String, host: Option<String> },
    HttpUpgrade { path: String, host: Option<String> },
    Grpc { service: String },
    H2 { path: String },
}

impl Default for FramingSpec {
    fn default() -> Self {
        Self::Raw
    }
}

#[derive(Clone)]
struct SecretString(String);

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone)]
enum LinkKind {
    Vless {
        destination: Destination,
        id: SecretString,
        security: SecuritySpec,
        framing: FramingSpec,
    },
    Vmess {
        destination: Destination,
        id: SecretString,
        security: VmessSecurity,
        transport_security: SecuritySpec,
        framing: FramingSpec,
    },
    Trojan {
        destination: Destination,
        password: SecretString,
        security: SecuritySpec,
        framing: FramingSpec,
    },
    Shadowsocks {
        destination: Destination,
        config: ShadowsocksConfig,
    },
    Hysteria2 {
        destination: Destination,
        password: SecretString,
        server_name: String,
        obfs_password: Option<SecretString>,
    },
    Tuic {
        destination: Destination,
        uuid: SecretString,
        password: SecretString,
        server_name: String,
        alpn: Vec<Vec<u8>>,
    },
}

#[derive(Clone)]
struct ParsedLink {
    protocol: &'static str,
    name: String,
    kind: LinkKind,
}

impl fmt::Debug for ParsedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedLink")
            .field("protocol", &self.protocol)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl SecuritySpec {
    fn build(&self) -> Result<ClientSecurityConfig> {
        match self.kind {
            SecurityKind::None => Ok(ClientSecurityConfig::None),
            SecurityKind::Tls => {
                let mut cfg = TlsClientConfig::new(self.server_name.clone());
                cfg.alpn = self.alpn.clone();
                Ok(ClientSecurityConfig::Tls(cfg))
            }
            SecurityKind::Reality => {
                let mut cfg = RealityClientConfig::new(
                    self.reality_public_key,
                    self.server_name.clone(),
                    self.reality_short_id.clone(),
                );
                cfg.alpn = self.alpn.clone();
                Ok(ClientSecurityConfig::Reality(cfg))
            }
        }
    }
}

impl FramingSpec {
    fn build(&self, default_host: &str) -> ClientFramingConfig {
        match self {
            FramingSpec::Raw => ClientFramingConfig::Raw,
            FramingSpec::WebSocket { path, host } => {
                let mut cfg = WsClientConfig::new(path.clone());
                if let Some(host) = host.clone().or_else(|| Some(default_host.to_owned())) {
                    cfg = cfg.host(host);
                }
                ClientFramingConfig::WebSocket(cfg)
            }
            FramingSpec::HttpUpgrade { path, host } => {
                let mut cfg = HttpUpgradeClientConfig::new(path.clone());
                if let Some(host) = host.clone().or_else(|| Some(default_host.to_owned())) {
                    cfg = cfg.host(host);
                }
                ClientFramingConfig::HttpUpgrade(cfg)
            }
            FramingSpec::Grpc { service } => {
                ClientFramingConfig::Grpc(GrpcClientConfig { service: service.clone(), ..Default::default() })
            }
            FramingSpec::H2 { path } => {
                ClientFramingConfig::Http2(H2ClientConfig { path: path.clone(), ..Default::default() })
            }
        }
    }
}

fn build_transport(security: &SecuritySpec, framing: &FramingSpec, host: &str) -> Result<ClientTransport> {
    ClientTransport::new(security.build()?, framing.build(host))
}

/// Validates a share link and returns only display metadata.
pub fn inspect_link(link: &str) -> Result<ProfileInfo> {
    let parsed = parse_link(link)?;
    Ok(ProfileInfo { protocol: parsed.protocol, name: parsed.name })
}

/// Builds an outbound from a supported share link.
pub fn build_outbound(
    tag: impl Into<String>,
    link: &str,
    resolver: Arc<dyn Resolver>,
) -> Result<Arc<dyn Outbound>> {
    let tag = tag.into();
    let parsed = parse_link(link)?;
    let outbound: Arc<dyn Outbound> = match parsed.kind {
        LinkKind::Vless { destination, id, security, framing } => {
            let host = server_host_for_header(&destination);
            let transport = build_transport(&security, &framing, &host)?;
            Arc::new(VlessOutbound::new(tag, destination, id.0, resolver)?.with_transport(transport))
        }
        LinkKind::Vmess { destination, id, security, transport_security, framing } => {
            let host = server_host_for_header(&destination);
            let transport = build_transport(&transport_security, &framing, &host)?;
            let config = VmessOutboundConfig::new(destination, id.0, security);
            Arc::new(VmessOutbound::new(tag, config, resolver)?.with_transport(transport))
        }
        LinkKind::Trojan { destination, password, security, framing } => {
            let host = server_host_for_header(&destination);
            let transport = build_transport(&security, &framing, &host)?;
            Arc::new(TrojanOutbound::new(tag, destination, password.0, resolver)?.with_transport(transport))
        }
        LinkKind::Shadowsocks { destination, config } => {
            Arc::new(ShadowsocksOutbound::new(tag, destination, config, resolver)?)
        }
        LinkKind::Hysteria2 { destination, password, server_name, obfs_password } => {
            let mut config = Hysteria2OutboundConfig::new(destination, password.0.into_bytes());
            config.tls = TlsClientConfig::new(server_name);
            if let Some(obfs) = obfs_password {
                config.obfs_password = Some(crate::auth::Secret::new(obfs.0.into_bytes()));
            }
            Arc::new(Hysteria2Outbound::new(tag, config, resolver)?)
        }
        LinkKind::Tuic { destination, uuid, password, server_name, alpn } => {
            let mut config = TuicOutboundConfig::new(destination, uuid.0, password.0.into_bytes())?;
            let mut tls = TlsClientConfig::new(server_name);
            tls.alpn = alpn;
            config.tls = tls;
            Arc::new(TuicOutbound::new(tag, config, resolver)?)
        }
    };
    Ok(outbound)
}

/// Parses a subscription payload: either newline-separated share links or a
/// base64-encoded block of share links. Unsupported lines are counted and
/// skipped; credentials are never included in error messages.
pub fn parse_subscription(bytes: &[u8]) -> Result<ParsedSubscription> {
    if bytes.is_empty() {
        return Err(Error::InvalidConfig("subscription payload is empty".into()));
    }
    if bytes.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(Error::InvalidConfig("subscription payload is too large".into()));
    }
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| Error::InvalidConfig("subscription payload is not valid UTF-8".into()))?;
    let raw = raw.trim_start_matches('\u{feff}').trim();
    if raw.is_empty() {
        return Err(Error::InvalidConfig("subscription payload is empty".into()));
    }
    let text = if raw.contains("://") {
        raw.to_owned()
    } else {
        let compact: String = raw.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
        let decoded = decode_b64_any(&compact)
            .map_err(|_| Error::InvalidConfig("subscription payload is not valid base64".into()))?;
        String::from_utf8(decoded)
            .map_err(|_| Error::InvalidConfig("decoded subscription is not valid UTF-8".into()))?
    };
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0usize;
    let mut lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') && !line.contains("://") {
            continue;
        }
        lines += 1;
        if lines > MAX_SUBSCRIPTION_LINES {
            return Err(Error::InvalidConfig("subscription has too many lines".into()));
        }
        if profiles.len() >= MAX_SUBSCRIPTION_PROFILES {
            return Err(Error::InvalidConfig("subscription contains too many profiles".into()));
        }
        match inspect_link(line) {
            Ok(info) => {
                if seen.insert(line.to_owned()) {
                    profiles.push(SubscriptionProfile { info, link: line.to_owned() });
                }
            }
            Err(_) => skipped += 1,
        }
    }
    if profiles.is_empty() {
        return Err(Error::InvalidConfig(
            "subscription contains no supported profiles".into(),
        ));
    }
    Ok(ParsedSubscription { profiles, skipped })
}

fn server_host_for_header(destination: &Destination) -> String {
    match &destination.host {
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(domain) => domain.clone(),
    }
}

fn parse_link(link: &str) -> Result<ParsedLink> {
    let link = link.trim();
    if link.is_empty() {
        return Err(Error::InvalidConfig("empty profile link".into()));
    }
    if link.len() > MAX_LINK_LEN {
        return Err(Error::InvalidConfig("profile link is too long".into()));
    }
    if link.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(Error::InvalidConfig("profile link contains control characters".into()));
    }
    let (scheme, _) = link
        .split_once("://")
        .ok_or_else(|| Error::InvalidConfig("profile link has no scheme".into()))?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(link),
        "vmess" => parse_vmess(link),
        "trojan" => parse_trojan(link),
        "ss" => parse_ss(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "tuic" => parse_tuic(link),
        other => Err(Error::InvalidConfig(format!("unsupported profile protocol: {other}"))),
    }
    .map(|mut parsed| {
        parsed.name = clean_name(&parsed.name);
        if parsed.name.is_empty() {
            parsed.name = format!("{} profile", parsed.protocol);
        }
        parsed
    })
}

fn parse_url(link: &str) -> Result<Url> {
    Url::parse(link).map_err(|_| Error::InvalidConfig("invalid profile link URL".into()))
}

fn url_server(url: &Url, default_port: Option<u16>) -> Result<Destination> {
    let raw_host = url
        .host_str()
        .ok_or_else(|| Error::InvalidConfig("profile link is missing a server host".into()))?;
    let host_text = raw_host.trim_start_matches('[').trim_end_matches(']');
    let host = Host::parse(host_text)
        .map_err(|_| Error::InvalidConfig("profile link has an invalid server host".into()))?;
    let port = match url.port().or(default_port) {
        Some(port) if port != 0 => port,
        _ => return Err(Error::InvalidConfig("profile link is missing a valid port".into())),
    };
    Ok(Destination { host, port })
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.into_owned()))
        .collect()
}

fn query_value<'a>(query: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| query.get(*key).map(String::as_str))
}

fn decoded_fragment(url: &Url) -> Option<String> {
    let raw = url.fragment()?;
    let decoded = percent_decode_str(raw).decode_utf8_lossy().into_owned();
    let cleaned = clean_name(&decoded);
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

fn clean_name(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn decode_percent(raw: &str) -> Result<String> {
    percent_decode_str(raw)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| Error::InvalidConfig("profile link contains invalid UTF-8".into()))
}

fn decode_b64_any(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) {
        return Ok(bytes);
    }
    Err(Error::InvalidConfig("invalid base64 data".into()))
}

fn decode_hex(input: &str) -> Result<Vec<u8>> {
    if input.len() % 2 != 0 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidConfig("invalid hex value".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks_exact(2) {
        let text = std::str::from_utf8(pair).map_err(|_| Error::InvalidConfig("invalid hex value".into()))?;
        out.push(u8::from_str_radix(text, 16).map_err(|_| Error::InvalidConfig("invalid hex value".into()))?);
    }
    Ok(out)
}

fn parse_alpn(query: &HashMap<String, String>) -> Vec<Vec<u8>> {
    query_value(query, &["alpn"])
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| part.as_bytes().to_vec())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_security(
    query: &HashMap<String, String>,
    default_mode: SecurityKind,
    server_host: &str,
) -> Result<SecuritySpec> {
    let mode = match query_value(query, &["security"]).unwrap_or(match default_mode {
        SecurityKind::Tls => "tls",
        SecurityKind::None => "none",
        SecurityKind::Reality => "reality",
    }) {
        value if value.eq_ignore_ascii_case("none") || value.is_empty() => SecurityKind::None,
        value if value.eq_ignore_ascii_case("tls") => SecurityKind::Tls,
        value if value.eq_ignore_ascii_case("reality") => SecurityKind::Reality,
        _ => return Err(Error::InvalidConfig("unsupported profile security mode".into())),
    };
    let alpn = parse_alpn(query);
    let server_name = query_value(query, &["sni", "peer", "servername"])
        .filter(|value| !value.is_empty())
        .unwrap_or(server_host)
        .to_owned();
    match mode {
        SecurityKind::None => Ok(SecuritySpec::default()),
        SecurityKind::Tls => Ok(SecuritySpec { kind: mode, server_name, alpn, ..Default::default() }),
        SecurityKind::Reality => {
            let public_key = query_value(query, &["pbk", "publickey"])
                .ok_or_else(|| Error::InvalidConfig("REALITY link is missing a public key".into()))?;
            let bytes = decode_b64_any(public_key)?;
            let reality_public_key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| Error::InvalidConfig("REALITY public key must be 32 bytes".into()))?;
            let reality_short_id = match query_value(query, &["sid", "shortid"]) {
                Some(value) if !value.is_empty() => {
                    let bytes = decode_hex(value)?;
                    if bytes.len() > 8 {
                        return Err(Error::InvalidConfig("REALITY short id is too long".into()));
                    }
                    bytes
                }
                _ => Vec::new(),
            };
            Ok(SecuritySpec {
                kind: mode,
                server_name,
                alpn,
                reality_public_key,
                reality_short_id,
            })
        }
    }
}

fn parse_framing(query: &HashMap<String, String>, default_host: &str) -> Result<FramingSpec> {
    let network = query_value(query, &["type", "net"]).unwrap_or("tcp");
    if let Some(header) = query_value(query, &["headertype"]).filter(|value| !value.is_empty()) {
        if !header.eq_ignore_ascii_case("none") {
            return Err(Error::InvalidConfig("HTTP header obfuscation is not supported".into()));
        }
    }
    match network.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Ok(FramingSpec::Raw),
        "ws" | "websocket" => {
            let path = query_value(query, &["path"]).filter(|p| !p.is_empty()).unwrap_or("/").to_owned();
            let host = query_value(query, &["host"])
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
                .or_else(|| Some(default_host.to_owned()));
            Ok(FramingSpec::WebSocket { path, host })
        }
        "httpupgrade" => {
            let path = query_value(query, &["path"]).filter(|p| !p.is_empty()).unwrap_or("/").to_owned();
            let host = query_value(query, &["host"])
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
                .or_else(|| Some(default_host.to_owned()));
            Ok(FramingSpec::HttpUpgrade { path, host })
        }
        "grpc" | "gun" => {
            let service = query_value(query, &["servicename", "path"])
                .filter(|s| !s.is_empty())
                .unwrap_or("xray.transport.internet.grpc.encoding.GRPCService")
                .to_owned();
            Ok(FramingSpec::Grpc { service })
        }
        "http" | "h2" => {
            let path = query_value(query, &["path"]).filter(|p| !p.is_empty()).unwrap_or("/").to_owned();
            Ok(FramingSpec::H2 { path })
        }
        _ => Err(Error::InvalidConfig("unsupported profile transport type".into())),
    }
}

fn parse_vless(link: &str) -> Result<ParsedLink> {
    let url = parse_url(link)?;
    let destination = url_server(&url, Some(443))?;
    let host = server_host_for_header(&destination);
    let query = query_map(&url);
    if let Some(encryption) = query_value(&query, &["encryption"]).filter(|v| !v.is_empty()) {
        if !encryption.eq_ignore_ascii_case("none") {
            return Err(Error::InvalidConfig("VLESS encryption must be none".into()));
        }
    }
    if let Some(flow) = query_value(&query, &["flow"]).filter(|v| !v.is_empty()) {
        if !flow.eq_ignore_ascii_case("none") {
            return Err(Error::InvalidConfig("VLESS flow is not supported".into()));
        }
    }
    let id = decode_percent(url.username())?;
    if id.is_empty() {
        return Err(Error::InvalidConfig("VLESS link is missing a UUID".into()));
    }
    let security = parse_security(&query, SecurityKind::None, &host)?;
    let framing = parse_framing(&query, &host)?;
    let name = decoded_fragment(&url).unwrap_or_else(|| format!("VLESS {}", host));
    Ok(ParsedLink {
        protocol: "vless",
        name,
        kind: LinkKind::Vless { destination, id: SecretString(id), security, framing },
    })
}

fn parse_trojan(link: &str) -> Result<ParsedLink> {
    let url = parse_url(link)?;
    let destination = url_server(&url, Some(443))?;
    let host = server_host_for_header(&destination);
    let query = query_map(&url);
    let password = decode_percent(url.username())?;
    if password.is_empty() {
        return Err(Error::InvalidConfig("Trojan link is missing a password".into()));
    }
    let security = parse_security(&query, SecurityKind::Tls, &host)?;
    let framing = parse_framing(&query, &host)?;
    let name = decoded_fragment(&url).unwrap_or_else(|| format!("Trojan {}", host));
    Ok(ParsedLink {
        protocol: "trojan",
        name,
        kind: LinkKind::Trojan {
            destination,
            password: SecretString(password),
            security,
            framing,
        },
    })
}

fn parse_ss(link: &str) -> Result<ParsedLink> {
    let without_scheme = link
        .strip_prefix("ss://")
        .or_else(|| link.strip_prefix("SS://"))
        .ok_or_else(|| Error::InvalidConfig("invalid Shadowsocks link".into()))?;
    let (main_with_query, fragment) = match without_scheme.split_once('#') {
        Some((main, fragment)) => (main, Some(fragment)),
        None => (without_scheme, None),
    };
    let (main, query) = match main_with_query.split_once('?') {
        Some((main, query)) => (main, Some(query)),
        None => (main_with_query, None),
    };
    if let Some(query) = query {
        let query: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        if query.get("plugin").is_some_and(|p| !p.is_empty()) {
            return Err(Error::InvalidConfig("Shadowsocks plugins are not supported".into()));
        }
    }
    let (userinfo, hostport) = if let Some((userinfo, hostport)) = main.rsplit_once('@') {
        (userinfo.to_owned(), hostport.to_owned())
    } else {
        let decoded = decode_b64_any(&decode_percent(main)?)?;
        let decoded = String::from_utf8(decoded)
            .map_err(|_| Error::InvalidConfig("Shadowsocks link is not valid UTF-8".into()))?;
        let (userinfo, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| Error::InvalidConfig("Shadowsocks link is missing a server".into()))?;
        (userinfo.to_owned(), hostport.to_owned())
    };
    let decoded_userinfo = decode_percent(&userinfo)?;
    let credentials = if decoded_userinfo.contains(':') {
        decoded_userinfo
    } else {
        let bytes = decode_b64_any(&decoded_userinfo)?;
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidConfig("Shadowsocks credentials are not UTF-8".into()))?
    };
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| Error::InvalidConfig("Shadowsocks link is missing credentials".into()))?;
    let config = ShadowsocksConfig::from_name(method, password.as_bytes())?;
    let destination = parse_host_port(hostport.trim(), Some(8388))?;
    let host = server_host_for_header(&destination);
    let name = fragment
        .map(|raw| clean_name(&decode_percent(raw).unwrap_or_default()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("Shadowsocks {}", host));
    Ok(ParsedLink {
        protocol: "shadowsocks",
        name,
        kind: LinkKind::Shadowsocks { destination, config },
    })
}

fn parse_vmess(link: &str) -> Result<ParsedLink> {
    let payload = link
        .strip_prefix("vmess://")
        .or_else(|| link.strip_prefix("VMESS://"))
        .ok_or_else(|| Error::InvalidConfig("invalid VMess link".into()))?;
    let decoded = decode_b64_any(&decode_percent(payload)?)?;
    let value: Value = serde_json::from_slice(&decoded)
        .map_err(|_| Error::InvalidConfig("VMess link payload is not valid JSON".into()))?;
    let object = value
        .as_object()
        .ok_or_else(|| Error::InvalidConfig("VMess link payload must be an object".into()))?;
    let get_string = |key: &str| -> Option<String> {
        match object.get(key) {
            Some(Value::String(value)) => Some(value.clone()),
            Some(Value::Number(value)) => Some(value.to_string()),
            _ => None,
        }
    };
    let host = get_string("add").ok_or_else(|| Error::InvalidConfig("VMess link is missing add".into()))?;
    let port_text = get_string("port").ok_or_else(|| Error::InvalidConfig("VMess link is missing port".into()))?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::InvalidConfig("VMess link has an invalid port".into()))?;
    if port == 0 {
        return Err(Error::InvalidConfig("VMess port must not be zero".into()));
    }
    let host = Host::parse(&host)?;
    let destination = Destination { host, port };
    let id = get_string("id").ok_or_else(|| Error::InvalidConfig("VMess link is missing id".into()))?;
    let security = VmessSecurity::parse(&get_string("scy").unwrap_or_else(|| "auto".into()))?;
    let net = get_string("net").unwrap_or_else(|| "tcp".into());
    let tls = get_string("tls").unwrap_or_default();
    let header_type = get_string("type").unwrap_or_default();
    let mut query = HashMap::new();
    query.insert("net".into(), net);
    query.insert("headertype".into(), header_type);
    if !tls.is_empty() && !tls.eq_ignore_ascii_case("none") {
        query.insert("security".into(), "tls".into());
    }
    if let Some(sni) = get_string("sni").filter(|s| !s.is_empty()) {
        query.insert("sni".into(), sni);
    }
    if let Some(host_header) = get_string("host").filter(|s| !s.is_empty()) {
        query.insert("host".into(), host_header);
    }
    if let Some(path) = get_string("path").filter(|s| !s.is_empty()) {
        query.insert("path".into(), path.clone());
        query.insert("servicename".into(), path);
    }
    if let Some(alpn) = get_string("alpn").filter(|s| !s.is_empty()) {
        query.insert("alpn".into(), alpn);
    }
    let host_text = server_host_for_header(&destination);
    let transport_security = parse_security(&query, SecurityKind::None, &host_text)?;
    let framing = parse_framing(&query, &host_text)?;
    let name = get_string("ps")
        .map(|raw| clean_name(&raw))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("VMess {}", host_text));
    Ok(ParsedLink {
        protocol: "vmess",
        name,
        kind: LinkKind::Vmess {
            destination,
            id: SecretString(id),
            security,
            transport_security,
            framing,
        },
    })
}

fn parse_hysteria2(link: &str) -> Result<ParsedLink> {
    let url = parse_url(link)?;
    let destination = url_server(&url, Some(443))?;
    let host = server_host_for_header(&destination);
    let query = query_map(&url);
    let password = decode_percent(url.username())?;
    if password.is_empty() {
        return Err(Error::InvalidConfig("Hysteria2 link is missing a password".into()));
    }
    let server_name = query_value(&query, &["sni", "peer"])
        .filter(|value| !value.is_empty())
        .unwrap_or(&host)
        .to_owned();
    let obfs_password = match query_value(&query, &["obfs"]) {
        None | Some("") | Some("none") => None,
        Some(value) if value.eq_ignore_ascii_case("salamander") => {
            let password = query_value(&query, &["obfs-password", "obfs_password"])
                .filter(|value| !value.is_empty())
                .ok_or_else(|| Error::InvalidConfig("Hysteria2 salamander obfs is missing a password".into()))?;
            Some(SecretString(password.to_owned()))
        }
        Some(_) => return Err(Error::InvalidConfig("unsupported Hysteria2 obfuscation".into())),
    };
    let name = decoded_fragment(&url).unwrap_or_else(|| format!("Hysteria2 {}", host));
    Ok(ParsedLink {
        protocol: "hysteria2",
        name,
        kind: LinkKind::Hysteria2 {
            destination,
            password: SecretString(password),
            server_name,
            obfs_password,
        },
    })
}

fn parse_tuic(link: &str) -> Result<ParsedLink> {
    let url = parse_url(link)?;
    let destination = url_server(&url, Some(443))?;
    let host = server_host_for_header(&destination);
    let query = query_map(&url);
    let uuid = decode_percent(url.username())?;
    let password = match url.password() {
        Some(password) => decode_percent(password)?,
        None => String::new(),
    };
    if uuid.is_empty() || password.is_empty() {
        return Err(Error::InvalidConfig("TUIC link is missing UUID or password".into()));
    }
    let server_name = query_value(&query, &["sni", "peer"])
        .filter(|value| !value.is_empty())
        .unwrap_or(&host)
        .to_owned();
    let alpn = parse_alpn(&query);
    let name = decoded_fragment(&url).unwrap_or_else(|| format!("TUIC {}", host));
    Ok(ParsedLink {
        protocol: "tuic",
        name,
        kind: LinkKind::Tuic {
            destination,
            uuid: SecretString(uuid),
            password: SecretString(password),
            server_name,
            alpn,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::SystemResolver;

    fn sample_uuid() -> &'static str {
        "11111111-2222-3333-4444-555555555555"
    }

    #[test]
    fn vlESS_metadata_is_parsed_and_debug_redacts_credentials() {
        let link = format!(
            "vless://{}@example.com:443?security=tls&sni=cdn.example.com&type=ws&path=%2Fws&host=edge.example.com#My%20Node",
            sample_uuid()
        );
        let parsed = parse_link(&link).unwrap();
        assert_eq!(parsed.protocol, "vless");
        assert_eq!(parsed.name, "My Node");
        assert!(matches!(parsed.kind, LinkKind::Vless { .. }));
        let debug = format!("{parsed:?}");
        assert!(!debug.contains(sample_uuid()), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
        let info = inspect_link(&link).unwrap();
        assert_eq!(info.name, "My Node");
    }

    #[test]
    fn vless_reality_and_rejects_unsupported_modes() {
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let link = format!(
            "vless://{}@example.com:443?security=reality&sni=www.example.com&pbk={}&sid=0102&type=tcp#R",
            sample_uuid(),
            pbk
        );
        let parsed = parse_link(&link).unwrap();
        match parsed.kind {
            LinkKind::Vless { security, .. } => {
                assert_eq!(security.kind, SecurityKind::Reality);
                assert_eq!(security.reality_public_key, [7; 32]);
                assert_eq!(security.reality_short_id, vec![1, 2]);
            }
            _ => panic!("expected vless"),
        }
        let bad_flow = format!("vless://{}@example.com:443?flow=xtls-rprx-vision", sample_uuid());
        assert!(parse_link(&bad_flow).is_err());
        let bad_security = format!("vless://{}@example.com:443?security=invalid", sample_uuid());
        assert!(parse_link(&bad_security).is_err());
    }

    #[test]
    fn trojan_defaults_to_tls_and_never_allows_insecure_override() {
        let parsed = parse_link("trojan://p%40ss@example.com:443?allowInsecure=1&type=grpc&serviceName=svc#T").unwrap();
        assert_eq!(parsed.protocol, "trojan");
        match parsed.kind {
            LinkKind::Trojan { security, framing, .. } => {
                assert_eq!(security.kind, SecurityKind::Tls);
                let built = security.build().unwrap();
                match built {
                    ClientSecurityConfig::Tls(cfg) => assert!(!cfg.allow_insecure),
                    _ => panic!("expected TLS"),
                }
                assert!(matches!(framing, FramingSpec::Grpc { .. }));
            }
            _ => panic!("expected trojan"),
        }
    }

    #[test]
    fn shadowsocks_supports_sip002_and_legacy_links() {
        let userinfo = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pass");
        let sip002 = format!("ss://{}@example.com:8388#SIP", userinfo);
        let parsed = parse_link(&sip002).unwrap();
        assert_eq!(parsed.protocol, "shadowsocks");
        assert_eq!(parsed.name, "SIP");
        let legacy_raw = base64::engine::general_purpose::STANDARD.encode("chacha20-ietf-poly1305:pw@[2001:db8::1]:9000");
        let legacy = format!("ss://{}#Legacy", legacy_raw);
        let parsed = parse_link(&legacy).unwrap();
        match parsed.kind {
            LinkKind::Shadowsocks { destination, config } => {
                assert_eq!(destination.port, 9000);
                assert_eq!(config.cipher.name(), "chacha20-ietf-poly1305");
            }
            _ => panic!("expected shadowsocks"),
        }
        assert!(parse_link(&format!("ss://{}@example.com:8388?plugin=obfs-local", userinfo)).is_err());
    }

    #[test]
    fn vmess_json_payload_parses() {
        let json = serde_json::json!({
            "v": "2",
            "ps": "VM Node",
            "add": "example.org",
            "port": "443",
            "id": sample_uuid(),
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "edge.example.org",
            "path": "/v",
            "tls": "tls",
            "sni": "sni.example.org"
        });
        let payload = base64::engine::general_purpose::STANDARD.encode(json.to_string());
        let parsed = parse_link(&format!("vmess://{payload}")).unwrap();
        assert_eq!(parsed.protocol, "vmess");
        assert_eq!(parsed.name, "VM Node");
        match parsed.kind {
            LinkKind::Vmess { transport_security, framing, .. } => {
                assert_eq!(transport_security.kind, SecurityKind::Tls);
                assert_eq!(transport_security.server_name, "sni.example.org");
                assert!(matches!(framing, FramingSpec::WebSocket { .. }));
            }
            _ => panic!("expected vmess"),
        }
    }

    #[test]
    fn hysteria2_and_tuic_links_parse() {
        let hy = parse_link("hy2://secret@example.com:8443?sni=example.com&obfs=salamander&obfs-password=obfs#H").unwrap();
        assert_eq!(hy.protocol, "hysteria2");
        match hy.kind {
            LinkKind::Hysteria2 { obfs_password, .. } => assert!(obfs_password.is_some()),
            _ => panic!("expected hysteria2"),
        }
        let tuic = parse_link(&format!("tuic://{}:pw@example.com:443?sni=edge.example.com#T", sample_uuid())).unwrap();
        assert_eq!(tuic.protocol, "tuic");
        assert!(matches!(tuic.kind, LinkKind::Tuic { .. }));
    }

    #[test]
    fn build_outbound_constructs_supported_profiles_without_connecting() {
        let resolver = Arc::new(SystemResolver);
        let links = [
            format!("vless://{}@example.com:443?security=tls&type=ws&path=%2Fws#V", sample_uuid()),
            "trojan://password@example.com:443?type=tcp#T".to_string(),
            "ss://YWVzLTEyOC1nY206cGFzcw==@example.com:8388#S".to_string(),
            "hy2://password@example.com:443?sni=example.com#H".to_string(),
            format!("tuic://{}:password@example.com:443?sni=example.com#Q", sample_uuid()),
            format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(serde_json::json!({
                "add":"example.com","port":443,"id":sample_uuid(),"net":"tcp","tls":"tls","ps":"M"
            }).to_string())),
        ];
        for (index, link) in links.iter().enumerate() {
            let outbound = build_outbound(format!("p{index}"), link, resolver.clone()).unwrap();
            assert_eq!(outbound.tag(), format!("p{index}"));
        }
    }

    #[test]
    fn subscription_payloads_parse_plain_and_base64_links() {
        let uuid = sample_uuid();
        let link1 = format!("vless://{uuid}@example.com:443?security=tls#Node%201");
        let link2 = "trojan://password@example.net:443?sni=example.net#Node%202".to_string();
        let plain = format!("# comment\n{link1}\n\nunknown://ignored\n{link2}\n{link1}\n");
        let parsed = parse_subscription(plain.as_bytes()).unwrap();
        assert_eq!(parsed.profiles.len(), 2);
        assert_eq!(parsed.skipped, 1);
        assert_eq!(parsed.profiles[0].info.name, "Node 1");
        assert_eq!(parsed.profiles[1].info.protocol, "trojan");

        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("{link1}\n{link2}\n").as_bytes());
        let wrapped = format!("{}\n{}\n", &encoded[..40], &encoded[40..]);
        let parsed = parse_subscription(wrapped.as_bytes()).unwrap();
        assert_eq!(parsed.profiles.len(), 2);
        assert_eq!(parsed.skipped, 0);

        let debug = format!("{:?}", parsed.profiles[0]);
        assert!(!debug.contains(uuid), "{debug}");
        assert!(!debug.contains("password"), "{debug}");
        assert!(parse_subscription(b"").is_err());
        assert!(parse_subscription(b"not base64 !!!").is_err());
        assert!(parse_subscription(b"only://unsupported\n").is_err());
    }

    #[test]
    fn invalid_links_do_not_echo_secrets() {
        let error = inspect_link("vless://super-secret-id@example.com:443?security=bad").unwrap_err().to_string();
        assert!(!error.contains("super-secret-id"), "{error}");
        let error = inspect_link("unknown://secret-token@example.com").unwrap_err().to_string();
        assert!(error.contains("unsupported"), "{error}");
        assert!(!error.contains("secret-token"), "{error}");
    }
}
