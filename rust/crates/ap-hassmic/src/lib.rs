//! hassmic's plugin protocol (the template's Rust client, extended for AirPlay 2) and the `ap_host::Host` over it.
//! See docs/DESIGN.md and sdk/PROTOCOL.md.
//!
//! - `wire`: the messages, their encoders and decoders, the scopes (pure, any target; its tests run on the Mac);
//! - `client`: the loop over the control socket (descriptor 3), the `Plugin` callbacks, the requests (Linux only);
//! - `host`: `HassmicHost`, `ap_host::Host` over a `Client` (Linux only);
//! - `sys`: the few musl functions std lacks (Linux only).
pub mod wire;

#[cfg(target_os = "linux")]
pub mod sys;
#[cfg(target_os = "linux")]
pub mod client;
pub mod host;

#[cfg(target_os = "linux")]
pub use client::{run, Client, Plugin};
#[cfg(target_os = "linux")]
pub use host::HassmicHost;
