//! AirPlay 2 wire formats: RTSP/HTTP request parsing and response encoding (`rtsp`), the device's
//! identity as advertised in mDNS TXT records and `GET /info` (`info`), plist helpers for
//! reading SETUP bodies and building SETUP responses (`plist_util`), and a reader of binary plists
//! in place for large bodies (`bplist`: `POST /command` with its cover art). No I/O. See docs/DESIGN.md.
#![forbid(unsafe_code)]

pub mod bplist;
pub mod info;
pub mod plist_util;
pub mod rtsp;

pub use plist;
