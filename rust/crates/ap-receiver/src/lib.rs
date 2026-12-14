//! The AirPlay 2 engine: RTSP sessions, pairing, SETUP, the audio streams and their timing, glued to whatever runs
//! it through [`ap_host::Host`] (hassmic's client on an Echo, `ap_standalone` on Linux or macOS). See
//! docs/DESIGN.md, "The engine's event interface"; [`Receiver`] is that interface.
//!
//! The behaviour is shairport-sync's in AirPlay 2 mode (rtsp.c, rtp.c, ap2_buffered_audio_processor.c,
//! ap2_event_receiver.c; MIT): every handler cites what it follows. Nothing here creates a socket or opens a file:
//! it runs inside hassmic's sandbox, on descriptors the host hands over, single-threaded.
//!
//! - [`receiver`]: the event methods, the PTP follower's sockets, the music output, the announcements;
//! - `session`: one RTSP connection and its requests (its module docs say how each request is answered);
//! - [`stream`]: the audio of the playing session (buffered and realtime);
//! - [`volume`]: the sender's dB to a device percent or a software gain;
//! - `nowplaying`: what plays, from `POST /command` (feature bit 50) and DMAP, for MUSIC_STATE;
//! - `trace`: one line per RTSP request for a host that asks (`Host::tracing`).

mod dmap;
mod fairplay;
mod io;
mod logbudget;
mod nowplaying;
pub mod receiver;
mod session;
pub mod stream;
mod trace;
pub mod volume;

pub use logbudget::{LOG_BURST, LOG_REFILL_US};
pub use receiver::{Config, Receiver, VolumeMode, IDENTITY_HOST_KEY, IDENTITY_KEY};
