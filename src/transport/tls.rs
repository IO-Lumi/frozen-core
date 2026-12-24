//! TLS 1.2/1.3 integration built on rustls. Certificate verification is on by
//! default; disabling it requires an explicit opt-in on the config.
use std::fmt;
use std::io::BufReader;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig, SignatureScheme,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::auth::Secret;
use crate::error::{Error, Result};
use crate::outbound::BoxStream;

#[derive(Debug, Clone)]
pub enum RootCertificates {
    /// Operating system trust store.
    System,
    /// Mozilla roots compiled into the binary (`webpki-roots`).
    WebPki,
    /// Explicit DER-encoded trust anchors.
    Custom(Vec<Vec<u8>>),
}

impl Default for RootCertificates {
    fn default() -> Self {
        Self::System
    }
}

impl RootCertificates {
    pub fn store(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();
        match self {
            Self::System => {
                let result = rustls_native_certs::load_native_certs();
                let mut added = 0usize;
                for cert in result.certs {
                    if store.add(cert).is_ok() {
                        added += 1;
                    }
                }
                if added == 0 {
                    return Err(Error::Tls("system trust store contains no usable certificates".into()));
                }
            }
            Self::WebPki => {
                store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            Self::Custom(ders) => {
                if ders.is_empty() {
                    return Err(Error::InvalidConfig("custom trust store is empty".into()));
                }
                for der in ders {
                    store.add(CertificateDer::from(der.clone())).map_err(|e| Error::Tls(e.to_string()))?;
                }
            }
        }
        Ok(store)
    }
}

#[derive(Clone)]
pub struct ClientIdentity {
    pub cert_pem: String,
    pub key_pem: Secret,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity").field("cert_pem", &self.cert_pem).field("key_pem", &self.key_pem).finish()
    }
}

#[derive(Debug, Clone)]
pub struct TlsClientConfig {
    /// SNI and certificate name. If empty, the endpoint host is used.
    pub server_name: String,
    /// Empty means the transport's default.
    pub alpn: Vec<Vec<u8>>,
    pub roots: RootCertificates,
    pub client_cert: Option<ClientIdentity>,
    /// Never enable in production; required to be explicit.
    pub allow_insecure: bool,
    pub tls12: bool,
}

impl TlsClientConfig {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            alpn: Vec::new(),
            roots: RootCertificates::default(),
            client_cert: None,
            allow_insecure: false,
            tls12: true,
        }
    }

    pub fn alpn(mut self, alpn: &[&[u8]]) -> Self {
        self.alpn = alpn.iter().map(|p| p.to_vec()).collect();
        self
    }

    pub fn roots(mut self, roots: RootCertificates) -> Self {
        self.roots = roots;
        self
    }

    pub fn client_identity(mut self, cert_pem: impl Into<String>, key_pem: impl Into<Vec<u8>>) -> Self {
        self.client_cert = Some(ClientIdentity { cert_pem: cert_pem.into(), key_pem: Secret::new(key_pem) });
        self
    }

    pub fn tls13_only(mut self) -> Self {
        self.tls12 = false;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    None,
    Optional,
    Required,
}

#[derive(Clone)]
pub struct TlsServerConfig {
    pub cert_pem: String,
    pub key_pem: Secret,
    pub alpn: Vec<Vec<u8>>,
    pub client_auth: ClientAuth,
    pub client_roots: RootCertificates,
    pub tls12: bool,
}

impl fmt::Debug for TlsServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsServerConfig")
            .field("cert_pem", &self.cert_pem)
            .field("key_pem", &self.key_pem)
            .field("alpn", &self.alpn)
            .field("client_auth", &self.client_auth)
            .field("client_roots", &self.client_roots)
            .field("tls12", &self.tls12)
            .finish()
    }
}

impl TlsServerConfig {
    pub fn new(cert_pem: impl Into<String>, key_pem: impl Into<Vec<u8>>) -> Self {
        Self {
            cert_pem: cert_pem.into(),
            key_pem: Secret::new(key_pem),
            alpn: Vec::new(),
            client_auth: ClientAuth::None,
            client_roots: RootCertificates::default(),
            tls12: true,
        }
    }

    pub fn from_files(cert_path: impl AsRef<std::path::Path>, key_path: impl AsRef<std::path::Path>) -> Result<Self> {
        let cert = std::fs::read_to_string(cert_path.as_ref()).map_err(|e| Error::InvalidConfig(format!("certificate file: {e}")))?;
        let key = std::fs::read(key_path.as_ref()).map_err(|e| Error::InvalidConfig(format!("key file: {e}")))?;
        Ok(Self::new(cert, key))
    }

    pub fn alpn(mut self, alpn: &[&[u8]]) -> Self {
        self.alpn = alpn.iter().map(|p| p.to_vec()).collect();
        self
    }

    pub fn require_client_cert(mut self, roots: RootCertificates) -> Self {
        self.client_auth = ClientAuth::Required;
        self.client_roots = roots;
        self
    }

    pub fn optional_client_cert(mut self, roots: RootCertificates) -> Self {
        self.client_auth = ClientAuth::Optional;
        self.client_roots = roots;
        self
    }

    pub fn tls13_only(mut self) -> Self {
        self.tls12 = false;
        self
    }
}

pub(crate) fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::Tls(format!("invalid certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Tls("no CERTIFICATE blocks in PEM".into()));
    }
    Ok(certs)
}

pub(crate) fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| Error::Tls(format!("invalid private key PEM: {e}")))?
        .ok_or_else(|| Error::Tls("no private key block in PEM".into()))
}

#[derive(Debug)]
struct NoCertificateVerification {
    schemes: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.schemes)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.supported_schemes()
    }
}

fn default_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub(crate) fn build_client_config(cfg: &TlsClientConfig) -> Result<ClientConfig> {
    let provider = Arc::new(default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if cfg.tls12 {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13]
    };
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(|e| Error::Tls(e.to_string()))?;
    let wants_client_cert = if cfg.allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification {
                schemes: provider.signature_verification_algorithms,
            }))
    } else {
        let roots = cfg.roots.store()?;
        builder.with_root_certificates(roots)
    };
    let mut config = match &cfg.client_cert {
        Some(id) => {
            let certs = parse_certs(&id.cert_pem)?;
            let key = parse_key(id.key_pem.expose())?;
            wants_client_cert.with_client_auth_cert(certs, key).map_err(|e| Error::Tls(e.to_string()))?
        }
        None => wants_client_cert.with_no_client_auth(),
    };
    config.alpn_protocols = cfg.alpn.clone();
    config.enable_sni = true;
    Ok(config)
}

pub(crate) fn build_server_config(cfg: &TlsServerConfig) -> Result<ServerConfig> {
    let provider = Arc::new(default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if cfg.tls12 {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13]
    };
    let certs = parse_certs(&cfg.cert_pem)?;
    let key = parse_key(cfg.key_pem.expose())?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(|e| Error::Tls(e.to_string()))?;
    let mut config = match cfg.client_auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Optional | ClientAuth::Required => {
            let roots = Arc::new(cfg.client_roots.store()?);
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone());
            let verifier = if cfg.client_auth == ClientAuth::Optional { verifier.allow_unauthenticated() } else { verifier };
            let verifier = verifier.build().map_err(|e| Error::Tls(e.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        }
    }
    .with_single_cert(certs, key)
    .map_err(|e| Error::Tls(e.to_string()))?;
    config.alpn_protocols = cfg.alpn.clone();
    config.max_early_data_size = 0;
    Ok(config)
}

#[derive(Clone)]
pub struct TlsClient {
    config: TlsClientConfig,
    connector: TlsConnector,
}

impl TlsClient {
    pub fn new(config: TlsClientConfig) -> Result<Self> {
        let built = build_client_config(&config)?;
        Ok(Self { config, connector: TlsConnector::from(Arc::new(built)) })
    }

    /// `fallback_name` is used as SNI when the config left `server_name` empty.
    pub async fn connect(&self, stream: BoxStream, fallback_name: &str) -> Result<BoxStream> {
        let name = if self.config.server_name.is_empty() { fallback_name } else { self.config.server_name.as_str() };
        let server_name = ServerName::try_from(name.to_owned()).map_err(|e| Error::Tls(format!("invalid server name {name:?}: {e}")))?;
        let stream = self.connector.connect(server_name, stream).await.map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}

#[derive(Clone)]
pub struct TlsServer {
    acceptor: TlsAcceptor,
}

impl TlsServer {
    pub fn new(config: TlsServerConfig) -> Result<Self> {
        let built = build_server_config(&config)?;
        Ok(Self { acceptor: TlsAcceptor::from(Arc::new(built)) })
    }

    pub async fn accept(&self, stream: BoxStream) -> Result<BoxStream> {
        let stream = self.acceptor.accept(stream).await.map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> &'static rustls::crypto::CryptoProvider {
        static P: std::sync::OnceLock<rustls::crypto::CryptoProvider> = std::sync::OnceLock::new();
        P.get_or_init(|| default_provider())
    }

    #[test]
    fn insecure_is_opt_in_only() {
        let cfg = TlsClientConfig::new("example.com");
        assert!(!cfg.allow_insecure);
        let _ = provider();
    }
}
