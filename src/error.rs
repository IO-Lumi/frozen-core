use std::io;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("authentication failed")]
    Auth,
    #[error("timed out: {0}")]
    Timeout(&'static str),
    #[error("blocked by routing")]
    Blocked,
    #[error("unknown outbound: {0}")]
    UnknownOutbound(String),
    #[error("duplicate tag: {0}")]
    DuplicateTag(String),
    #[error("resource limit reached: {0}")]
    Limit(&'static str),
    #[error("operation not supported: {0}")]
    Unsupported(&'static str),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("cryptographic error")]
    Crypto,
    #[error("control error: {0}")]
    Control(String),
}
