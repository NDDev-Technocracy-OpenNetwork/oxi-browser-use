//! Core host library for `oxi-browser-use`: multi-profile daemon, Native Messaging bridge,
//! cross-device routing, fail-closed CDP security policy, verified tab cleanup, and redacted
//! local diagnostics.
//!
//! The host relies on Unix sockets and file modes for its isolation and supports Linux and macOS.

pub mod admission;
pub mod cdp_relay;
pub mod channel;
pub mod cleanup;
pub mod config;
pub mod control;
pub mod credential_resolver;
pub mod daemon;
pub mod diagnostics;
pub mod doctor;
pub mod error;
pub mod handoff;
pub mod install;
pub mod link;
pub mod native_bridge;
pub mod page;
pub mod paths;
pub mod route;
pub mod security;
pub mod telemetry;
pub mod wire;

pub use doctor::run_offline_doctor;
