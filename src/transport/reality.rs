//! REALITY-style transport for frozen-core.
//!
//! A REALITY endpoint authenticates with a long-lived Ed25519 identity and a
//! short id. The server presents a temporary self-signed certificate for the
//! configured server name; the client pins the identity key instead of relying
//! on a public CA, requires TLS 1.3 only, checks the name and short id, and
//! still verifies the TLS 1.3 handshake signature. The identity key never
//! leaves the server. This is frozen-core's REALITY profile; it is not
//! wire-compatible with Xray's uTLS-based REALITY handshake.
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;

/// PKCS#8 prefix for a raw Ed25519 seed (RFC 8410).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// SubjectPublicKeyInfo prefix for an Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

#[derive(Clone)]
pub struct RealityClientConfig {
    /// Ed25519 public key of the server (32 bytes).
    pub public_key: [u8; 32],
    /// SNI sent in the ClientHello and checked against the server certificate.
    pub server_name: String,
    /// Short id identifying this client. Must be listed on the server. At most 8 bytes.
    pub short_id: Vec<u8>,
    /// Empty means `http/1.1` (or the transport default).
    pub alpn: Vec<Vec<u8>>,
}

impl fmt::Debug for RealityClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientConfig")
            .field("public_key", &hex(&self.public_key))
            .field("server_name", &self.server_name)
            .field("short_id", &hex(&self.short_id))
            .field("alpn", &self.alpn)
            .finish()
    }
}

impl RealityClientConfig {
    pub fn new(public_key: [u8; 32], server_name: impl Into<String>, short_id: impl Into<Vec<u8>>) -> Self {
        Self { public_key, server_name: server_name.into(), short_id: short_id.into(), alpn: Vec::new() }
    }
}

#[derive(Clone)]
pub struct RealityServerConfig {
    /// Ed25519 identity seed (32 bytes).
    pub private_key: Secret,
    /// Accepted SNI values and certificate SANs.
    pub server_names: Vec<String>,
    /// Accepted short ids (each at most 8 bytes).
    pub short_ids: Vec<Vec<u8>>,
    pub alpn: Vec<Vec<u8>>,
}

impl fmt::Debug for RealityServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tags: Vec<String> = self.short_ids.iter().map(|s| short_tag(s)).collect();
        f.debug_struct("RealityServerConfig")
            .field("private_key", &self.private_key)
            .field("server_names", &self.server_names)
            .field("short_ids", &tags)
            .field("alpn", &self.alpn)
            .finish()
    }
}

impl RealityServerConfig {
    pub fn new(
        private_key: impl Into<Vec<u8>>,
        server_names: Vec<String>,
        short_ids: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let private_key: Vec<u8> = private_key.into();
        if private_key.len() != 32 {
            return Err(Error::InvalidConfig("REALITY private key must be 32 bytes".into()));
        }
        if server_names.is_empty() || server_names.iter().any(|n| n.is_empty() || n.len() > 253) {
            return Err(Error::InvalidConfig("REALITY needs at least one valid server name".into()));
        }
        if short_ids.is_empty() {
            return Err(Error::InvalidConfig("REALITY needs at least one short id".into()));
        }
        if short_ids.iter().any(|s| s.len() > 8) {
            return Err(Error::InvalidConfig("REALITY short ids are at most 8 bytes".into()));
        }
        Ok(Self { private_key: Secret::new(private_key), server_names, short_ids, alpn: Vec::new() })
    }

    pub fn public_key(&self) -> [u8; 32] {
        let seed: [u8; 32] = self.private_key.expose().try_into().expect("validated length");
        SigningKey::from_bytes(&seed).verifying_key().to_bytes()
    }

    pub fn alpn(mut self, alpn: &[&[u8]]) -> Self {
        self.alpn = alpn.iter().map(|p| p.to_vec()).collect();
        self
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn short_tag(short_id: &[u8]) -> String {
    if short_id.is_empty() {
        "-".into()
    } else {
        hex(short_id)
    }
}

fn short_id_org(short_ids: &[Vec<u8>]) -> String {
    short_ids.iter().map(|s| short_tag(s)).collect::<Vec<_>>().join(",")
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Verifies that the temporary server certificate is bound to the pinned
/// Ed25519 identity, the requested server name and the configured short id.
#[derive(Debug)]
struct RealityVerifier {
    public_key: [u8; 32],
    server_name: String,
    short_id_tag: String,
    schemes: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        if !intermediates.is_empty() {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        }
        let cert = parse_x509_certificate(end_entity).map_err(|_| {
            RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let cert = cert.1;
        // The temporary certificate must carry the pinned identity key.
        let spki = cert.public_key();
        let expected_spki = [&ED25519_SPKI_PREFIX[..], &self.public_key[..]].concat();
        if spki.raw != expected_spki.as_slice() {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        }
        // Name check: the SNI used for the handshake must be present in SANs.
        let expected_name = self.server_name.as_str();
        let alt_ok = cert.extensions().iter().any(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => san.general_names.iter().any(|name| match name {
                GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(expected_name),
                GeneralName::IPAddress(ip) => {
                    std::str::from_utf8(ip).map(|s| s == expected_name).unwrap_or(false)
                        || (ip.len() == 4 && format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]) == expected_name)
                }
                _ => false,
            }),
            _ => false,
        });
        if !alt_ok {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::NotValidForName));
        }
        // The handshake ServerName must match the configured server name.
        let handshake_name = match server_name {
            ServerName::DnsName(d) => d.as_ref().to_owned(),
            ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
            _ => String::new(),
        };
        if !handshake_name.eq_ignore_ascii_case(expected_name) {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::NotValidForName));
        }
        // Short id is carried in the certificate's Organizational Unit.
        let mut orgs = Vec::new();
        for attr in cert.subject().iter_attributes() {
            if attr.attr_type() == &x509_parser::oid_registry::OID_X509_ORGANIZATIONAL_UNIT {
                if let Ok(v) = attr.as_str() {
                    orgs.extend(v.split(',').map(|s| s.to_owned()));
                }
            }
        }
        if !orgs.iter().any(|o| o == &self.short_id_tag) {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        }
        // Valid at generation time; default rcgen validity is 1975..4096.
        let now = ASN1Time::from_timestamp(now_unix() as i64).map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !cert.validity().is_valid_at(now) {
            return Err(RustlsError::InvalidCertificate(rustls::CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        // REALITY is TLS 1.3 only.
        Err(RustlsError::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(RustlsError::PeerIncompatible(rustls::PeerIncompatible::NoSignatureSchemesInCommon));
        }
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Clone)]
pub struct RealityClient {
    config: RealityClientConfig,
    connector: TlsConnector,
}

impl RealityClient {
    pub fn new(config: RealityClientConfig) -> Result<Self> {
        if config.server_name.is_empty() {
            return Err(Error::InvalidConfig("REALITY server name is empty".into()));
        }
        if config.short_id.len() > 8 {
            return Err(Error::InvalidConfig("REALITY short id is longer than 8 bytes".into()));
        }
        let provider = Arc::new(provider());
        let verifier = Arc::new(RealityVerifier {
            public_key: config.public_key,
            server_name: config.server_name.clone(),
            short_id_tag: short_tag(&config.short_id),
            schemes: provider.signature_verification_algorithms,
        });
        let mut built = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        built.alpn_protocols = config.alpn.clone();
        built.enable_sni = true;
        Ok(Self { config, connector: TlsConnector::from(Arc::new(built)) })
    }

    pub async fn connect(&self, stream: BoxStream) -> Result<BoxStream> {
        let name = ServerName::try_from(self.config.server_name.clone())
            .map_err(|e| Error::Tls(format!("invalid REALITY server name: {e}")))?;
        let stream = self.connector.connect(name, stream).await.map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}

#[derive(Clone)]
pub struct RealityServer {
    acceptor: TlsAcceptor,
}

impl RealityServer {
    pub fn new(config: &RealityServerConfig) -> Result<Self> {
        let seed: [u8; 32] = config
            .private_key
            .expose()
            .try_into()
            .map_err(|_| Error::InvalidConfig("REALITY private key must be 32 bytes".into()))?;
        let mut pkcs8 = Vec::with_capacity(48);
        pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
        pkcs8.extend_from_slice(&seed);
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(pkcs8.as_slice()), &PKCS_ED25519)
            .map_err(|e| Error::Tls(format!("REALITY key: {e}")))?;

        let mut params = CertificateParams::new(config.server_names.clone()).map_err(|e| Error::Tls(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, config.server_names[0].clone());
        dn.push(DnType::OrganizationalUnitName, short_id_org(&config.short_ids));
        params.distinguished_name = dn;
        let cert = params.self_signed(&key_pair).map_err(|e| Error::Tls(format!("REALITY certificate: {e}")))?;
        let cert_der = cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());

        let mut built = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(key_der))
            .map_err(|e| Error::Tls(e.to_string()))?;
        built.alpn_protocols = config.alpn.clone();
        built.max_early_data_size = 0;
        Ok(Self { acceptor: TlsAcceptor::from(Arc::new(built)) })
    }

    pub async fn accept(&self, stream: BoxStream) -> Result<BoxStream> {
        let stream = self.acceptor.accept(stream).await.map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}
