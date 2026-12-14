//! `ap_host::Host` over hassmic's client: what the AirPlay engine asks of whatever runs it, asked of hassmic (see
//! docs/DESIGN.md "The Host trait").  `HassmicHost` borrows the `Client` a `Plugin` callback was given:
//!
//! ```ignore
//! fn readable(&mut self, c: &mut Client, fd: RawFd) { self.rx.readable(&mut HassmicHost::new(c), fd) }
//! ```
//!
//! The mapping helpers (`host_error`, `clip`, `service_name`, `music_state_code`) are pure and build anywhere; the
//! `Host` itself needs the client, Linux only.
use ap_host::{HostError, MusicState};

/// hassmic's ERR_* (or the client's ERR_NOT_SPOKEN) as a HostError
pub fn host_error(code: u16) -> HostError {
    use crate::wire::*;
    match code {
        ERR_DENIED => HostError::Denied,
        ERR_BAD => HostError::Bad,
        ERR_BUSY => HostError::Busy,
        ERR_LIMIT => HostError::Limit,
        ERR_NOT_FOUND => HostError::NotFound,
        ERR_FAILED => HostError::Failed,
        ERR_UNSET => HostError::Unset,
        // (a type hassmic does not know, or of a scope not spoken: this host cannot do it)
        ERR_UNKNOWN | ERR_NOT_SPOKEN => HostError::Unsupported,
        _ => HostError::Failed,
    }
}

/// S cut to MAX bytes at most, at a character's boundary, without NUL (a str field of the wire has none)
pub fn clip(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for ch in s.chars().filter(|&c| c != '\0') {
        if out.len() + ch.len_utf8() > max { break; }
        out.push(ch);
    }
    out
}

/// an mDNS instance name as hassmic takes it (PROTOCOL.md ANNOUNCE): no control characters, 1 to 63 bytes (cut at a
/// character's boundary); "AirPlay" for one that leaves nothing
pub fn service_name(name: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control()).collect();
    let n = clip(clean.trim(), crate::wire::ANNOUNCE_NAME_MAX);
    if n.is_empty() { "AirPlay".to_string() } else { n }
}

/// MUSIC_STATE's state
pub fn music_state_code(s: MusicState) -> u8 {
    match s {
        MusicState::Playing => crate::wire::MUSIC_PLAYING,
        MusicState::Paused => crate::wire::MUSIC_PAUSED,
        MusicState::Stopped => crate::wire::MUSIC_STOPPED,
    }
}

#[cfg(target_os = "linux")]
pub use imp::HassmicHost;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::client::{self, Client};
    use ap_host::{Host, HostResult, UdpSock};
    use std::net::Ipv4Addr;
    use std::os::fd::{IntoRawFd, RawFd};

    /// `Host` on hassmic: every request goes to it over the client's control socket
    pub struct HassmicHost<'a> {
        c: &'a mut Client,
    }

    impl<'a> HassmicHost<'a> {
        pub fn new(c: &'a mut Client) -> Self { HassmicHost { c } }
        /// the client underneath (what WELCOME said: `client().info`)
        pub fn client(&mut self) -> &mut Client { self.c }
    }

    fn handle_u8(handle: u32) -> HostResult<u8> { u8::try_from(handle).map_err(|_| HostError::Bad) }

    impl Host for HassmicHost<'_> {
        fn now_us(&self) -> u64 { client::now_us() }

        fn log(&mut self, line: &str) { client::log(line) }
        // (tracing / trace: the trait's defaults, off: hassmic keeps 50 log lines a minute, PROTOCOL.md:108, and the
        // receiver's own lines take 30 of them)

        fn listen(&mut self, entry: u8) -> HostResult<u16> { self.c.listen(entry).map_err(host_error) }

        fn announce(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()> {
            self.c.announce(entry, &service_name(name), txt).map_err(host_error)
        }

        fn withdraw(&mut self, entry: u8) { let _ = self.c.withdraw(entry); }

        fn ptp_open(&mut self, port: u16) -> HostResult<RawFd> {
            self.c.ptp_open(port).map(IntoRawFd::into_raw_fd).map_err(host_error)
        }

        fn ptp_send(&mut self, from: u16, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
            self.c.ptp_send(from, to, port, data).map_err(host_error)
        }

        fn udp_open(&mut self, entry: u8) -> HostResult<UdpSock> {
            let (fd, handle, port) = self.c.udp_open(entry).map_err(host_error)?;
            Ok(UdpSock { fd: fd.into_raw_fd(), port, handle: u32::from(handle) })
        }

        fn udp_peer(&mut self, handle: u32, to: Ipv4Addr, port: u16) -> HostResult<()> {
            self.c.udp_peer(handle_u8(handle)?, to, port).map_err(host_error)
        }

        fn udp_sendto(&mut self, handle: u32, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
            self.c.udp_sendto(handle_u8(handle)?, to, port, data).map_err(host_error)
        }

        fn music_open(&mut self, rate: u32, channels: u8) -> HostResult<RawFd> {
            self.c.music_open(rate, channels).map(IntoRawFd::into_raw_fd).map_err(host_error)
        }

        fn music_state(&mut self, state: MusicState, title: &str, artist: &str) {
            let _ = self.c.music_state(music_state_code(state), &clip(title, 128), &clip(artist, 128));
        }

        fn music_close(&mut self) { let _ = self.c.music_close(); }

        fn volume_set(&mut self, percent: u8) -> HostResult<()> { self.c.volume_set(percent.min(100)).map_err(host_error) }

        fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>> { self.c.store_get(key).map_err(host_error) }

        // the Echo's node name (WELCOME): Home Assistant knows each Echo by it, so no two of the owner's share it,
        // and it stays through restarts and address changes (unlike the address, or the name the owner may set alike)
        fn fingerprint(&self) -> Option<String> {
            let node = self.c.info.node.trim();
            (!node.is_empty()).then(|| node.to_string())
        }

        fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()> {
            // (Ok(false): the Echo takes no write now; the client writes the latest value when it does)
            self.c.store_put(key, value).map(|_| ()).map_err(host_error)
        }

        fn watch(&mut self, fd: RawFd) {
            if !self.c.watch(fd) { client::log(&format!("plugin client: descriptor {fd} not watched (more than {} at once)", client::WATCH_MAX)); }
        }

        fn unwatch(&mut self, fd: RawFd) { self.c.unwatch(fd) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::*;

    #[test]
    fn errors_mapped() {
        let all = [(ERR_UNKNOWN, HostError::Unsupported), (ERR_DENIED, HostError::Denied), (ERR_BAD, HostError::Bad), (ERR_BUSY, HostError::Busy),
                   (ERR_LIMIT, HostError::Limit), (ERR_NOT_FOUND, HostError::NotFound), (ERR_FAILED, HostError::Failed),
                   (ERR_UNSET, HostError::Unset), (ERR_NOT_SPOKEN, HostError::Unsupported), (999, HostError::Failed)];
        for (c, e) in all { assert_eq!(host_error(c), e, "{c}"); }
    }

    #[test]
    fn text_clipped() {
        assert_eq!(clip("héllo", 2), "h");
        assert_eq!(clip("héllo", 3), "hé");
        assert_eq!(clip("a\0b", 10), "ab");
        assert_eq!(clip(&"é".repeat(100), 128).len(), 128);
        assert_eq!(service_name("  Kitchen\n "), "Kitchen");
        assert_eq!(service_name("\u{7}"), "AirPlay");
        let long = format!("AABBCCDDEEFF@{}", "ü".repeat(40));
        let n = service_name(&long);
        assert!(n.len() <= 63 && n.starts_with("AABBCCDDEEFF@") && announce_ok(&n, &["a=b"]));
        assert_eq!((music_state_code(MusicState::Playing), music_state_code(MusicState::Paused), music_state_code(MusicState::Stopped)),
                   (MUSIC_PLAYING, MUSIC_PAUSED, MUSIC_STOPPED));
    }
}
