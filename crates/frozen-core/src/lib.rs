//! `frozen-core` engine daemon, installer and FROZ terminal frontend.
//!
//! The networking engine remains in the `frozen-proxy` library crate. This
//! crate owns only process-level integration: the engine daemon, its local
//! control socket adapter, the installer, and the FROZ TUI and launcher.
#![forbid(unsafe_code)]

pub mod config;
pub mod froz_cli;
pub mod install;
pub mod launcher;
pub mod subscription;
pub mod tui;
pub mod vpn;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
