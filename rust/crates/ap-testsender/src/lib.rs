//! A fake Apple AirPlay 2 sender, for loopback tests of the receiver (dev/test only).
//!
//! It is written independently of `ap-hap` / `ap-proto`: its own TLV8, SRP-6a client, HAP channel
//! and buffered-RTP encryption, from shairport-sync / pair_ap behaviour, so an end-to-end run
//! cross-checks the receiver. See `tests/README.md` for the end-to-end recipe.

pub mod aac;
pub mod hap;
pub mod pairing;
pub mod ptp;
pub mod rtp;
pub mod rtsp;
pub mod session;
pub mod srp;
pub mod tlv8;
pub mod tone;

pub use session::{run_session, NowPlayingInfo, SenderOptions, SessionReport};
