//! Proxy networking subsystem of frozen-core. Independent from API and GUI.
#![forbid(unsafe_code)]

pub mod address;
pub mod auth;
pub mod connection;
pub mod control;
pub mod engine;
pub mod error;
pub mod inbound;
pub mod mux;
pub mod outbound;
pub mod profile;
pub mod protocol;
pub mod router;
pub mod tcp;
pub mod transport;
pub mod tun;
pub mod udp;

pub use address::{Destination, Host};
pub use engine::{Engine, EngineConfig};
pub use error::{Error, Result};
