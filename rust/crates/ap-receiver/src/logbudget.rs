//! hassmic keeps 50 log lines a minute of a plugin (PROTOCOL.md:108; plugin.c `log_lines`: the first 50 of each
//! minute, then only a count). Many of the receiver's lines can be caused by anyone on the network (a connection that
//! does not decipher, a wrong PIN, a takeover), so they are held to a budget of our own: [`LOG_BURST`] at once, then
//! one every [`LOG_REFILL_US`] (30 a minute), and the lines over it are counted and said in one line when the budget
//! allows. The lines that tell why playback fails then still get through after a burst.
//!
//! [`Limited`] is a [`Host`] that passes everything through to the host it wraps but the log lines, which it keeps
//! to the budget. The receiver wraps the host it is given in every event method.

use std::os::fd::RawFd;

use ap_host::{Host, HostResult, MusicState, UdpSock};

/// Lines at once.
pub const LOG_BURST: u32 = 30;
/// One more line every this long (30 a minute).
pub const LOG_REFILL_US: u64 = 2_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogBudget {
    tokens: u32,
    refill_at_us: u64,
    /// lines not written since the last that was
    suppressed: u64,
}

impl Default for LogBudget {
    fn default() -> Self {
        LogBudget { tokens: LOG_BURST, refill_at_us: 0, suppressed: 0 }
    }
}

impl LogBudget {
    fn refill(&mut self, now: u64) {
        if self.tokens >= LOG_BURST {
            self.refill_at_us = now.saturating_add(LOG_REFILL_US);
            return;
        }
        while self.tokens < LOG_BURST && now >= self.refill_at_us {
            self.tokens += 1;
            self.refill_at_us = self.refill_at_us.saturating_add(LOG_REFILL_US);
        }
    }

    /// LINE goes to H if the budget allows (after the count of the lines that did not, if any).
    pub(crate) fn log(&mut self, h: &mut dyn Host, line: &str) {
        let now = h.now_us();
        self.refill(now);
        if self.suppressed > 0 && !self.note(h) {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }
        if self.tokens == 0 {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }
        self.tokens -= 1;
        h.log(line);
    }

    /// Say how many lines were not written, if the budget has room for that and one more; true if said.
    fn note(&mut self, h: &mut dyn Host) -> bool {
        if self.tokens < 2 {
            return false;
        }
        self.tokens -= 1;
        h.log(&format!("airplay: {} log lines not written (more than {} a minute)", self.suppressed, 60_000_000 / LOG_REFILL_US));
        self.suppressed = 0;
        true
    }

    /// From the receiver's tick: the count of lines not written goes out once there is room.
    pub(crate) fn flush(&mut self, h: &mut dyn Host) {
        if self.suppressed == 0 {
            return;
        }
        let now = h.now_us();
        self.refill(now);
        if self.tokens > 0 {
            self.tokens -= 1;
            h.log(&format!("airplay: {} log lines not written (more than {} a minute)", self.suppressed, 60_000_000 / LOG_REFILL_US));
            self.suppressed = 0;
        }
    }
}

/// The host, its log held to a [`LogBudget`].
pub(crate) struct Limited<'a> {
    pub h: &'a mut dyn Host,
    pub budget: &'a mut LogBudget,
}

impl Host for Limited<'_> {
    fn now_us(&self) -> u64 {
        self.h.now_us()
    }
    fn log(&mut self, line: &str) {
        self.budget.log(self.h, line);
    }
    // the trace is the host's to limit: passed through as it is (without these the trait's defaults would drop it)
    fn tracing(&self) -> bool {
        self.h.tracing()
    }
    fn trace(&mut self, line: &str) {
        self.h.trace(line)
    }
    fn listen(&mut self, entry: u8) -> HostResult<u16> {
        self.h.listen(entry)
    }
    fn announce(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()> {
        self.h.announce(entry, name, txt)
    }
    fn withdraw(&mut self, entry: u8) {
        self.h.withdraw(entry)
    }
    fn ptp_open(&mut self, port: u16) -> HostResult<RawFd> {
        self.h.ptp_open(port)
    }
    fn ptp_send(&mut self, from: u16, to: std::net::Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        self.h.ptp_send(from, to, port, data)
    }
    fn udp_open(&mut self, entry: u8) -> HostResult<UdpSock> {
        self.h.udp_open(entry)
    }
    fn udp_peer(&mut self, handle: u32, to: std::net::Ipv4Addr, port: u16) -> HostResult<()> {
        self.h.udp_peer(handle, to, port)
    }
    fn udp_sendto(&mut self, handle: u32, to: std::net::Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        self.h.udp_sendto(handle, to, port, data)
    }
    fn music_open(&mut self, rate: u32, channels: u8) -> HostResult<RawFd> {
        self.h.music_open(rate, channels)
    }
    fn music_state(&mut self, state: MusicState, title: &str, artist: &str) {
        self.h.music_state(state, title, artist)
    }
    fn music_close(&mut self) {
        self.h.music_close()
    }
    fn volume_set(&mut self, percent: u8) -> HostResult<()> {
        self.h.volume_set(percent)
    }
    fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>> {
        self.h.store_get(key)
    }
    fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()> {
        self.h.store_put(key, value)
    }
    fn fingerprint(&self) -> Option<String> {
        self.h.fingerprint()
    }
    fn watch(&mut self, fd: RawFd) {
        self.h.watch(fd)
    }
    fn unwatch(&mut self, fd: RawFd) {
        self.h.unwatch(fd)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ap_host::HostError;
    use std::cell::Cell;

    /// A host that only keeps time (set by the test), log lines and trace lines (when `tracing`).
    #[derive(Default)]
    pub(crate) struct Logs {
        pub now: Cell<u64>,
        pub lines: Vec<String>,
        pub tracing: bool,
        pub traces: Vec<String>,
        /// what `store_put` kept
        pub store: std::collections::HashMap<String, Vec<u8>>,
        pub fingerprint: Option<String>,
    }

    impl Host for Logs {
        fn now_us(&self) -> u64 {
            self.now.get()
        }
        fn log(&mut self, line: &str) {
            self.lines.push(line.to_string());
        }
        fn tracing(&self) -> bool {
            self.tracing
        }
        fn trace(&mut self, line: &str) {
            self.traces.push(line.to_string());
        }
        fn listen(&mut self, _: u8) -> HostResult<u16> {
            Err(HostError::Unsupported)
        }
        fn announce(&mut self, _: u8, _: &str, _: &[String]) -> HostResult<()> {
            Err(HostError::Unsupported)
        }
        fn withdraw(&mut self, _: u8) {}
        fn ptp_open(&mut self, _: u16) -> HostResult<RawFd> {
            Err(HostError::Unsupported)
        }
        fn ptp_send(&mut self, _: u16, _: std::net::Ipv4Addr, _: u16, _: &[u8]) -> HostResult<()> {
            Err(HostError::Unsupported)
        }
        fn udp_open(&mut self, _: u8) -> HostResult<UdpSock> {
            Err(HostError::Unsupported)
        }
        fn udp_peer(&mut self, _: u32, _: std::net::Ipv4Addr, _: u16) -> HostResult<()> {
            Err(HostError::Unsupported)
        }
        fn udp_sendto(&mut self, _: u32, _: std::net::Ipv4Addr, _: u16, _: &[u8]) -> HostResult<()> {
            Err(HostError::Unsupported)
        }
        fn music_open(&mut self, _: u32, _: u8) -> HostResult<RawFd> {
            Err(HostError::Unsupported)
        }
        fn music_state(&mut self, _: MusicState, _: &str, _: &str) {}
        fn music_close(&mut self) {}
        fn volume_set(&mut self, _: u8) -> HostResult<()> {
            Err(HostError::Unsupported)
        }
        fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>> {
            Ok(self.store.get(key).cloned())
        }
        fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()> {
            self.store.insert(key.to_string(), value.to_vec());
            Ok(())
        }
        fn fingerprint(&self) -> Option<String> {
            self.fingerprint.clone()
        }
        fn watch(&mut self, _: RawFd) {}
        fn unwatch(&mut self, _: RawFd) {}
    }

    #[test]
    fn the_trace_passes_the_budget_by() {
        let mut h = Logs { tracing: true, ..Logs::default() };
        let mut b = LogBudget::default();
        for i in 0..1000 {
            let mut l = Limited { h: &mut h, budget: &mut b };
            assert!(l.tracing());
            l.trace(&format!("trace {i}"));
            l.log(&format!("line {i}"));
        }
        assert_eq!(h.traces.len(), 1000);
        assert_eq!(h.lines.len(), LOG_BURST as usize);
        // a host that does not trace says so through the wrapper too
        let mut quiet = Logs::default();
        assert!(!Limited { h: &mut quiet, budget: &mut b }.tracing());
    }

    #[test]
    fn a_flood_of_lines_is_held_to_the_budget_and_counted() {
        let mut h = Logs::default();
        h.now.set(1_000_000);
        let mut b = LogBudget::default();
        for i in 0..1000 {
            Limited { h: &mut h, budget: &mut b }.log(&format!("line {i}"));
        }
        assert_eq!(h.lines.len(), LOG_BURST as usize);
        // a minute later: the count first, then the line
        h.now.set(61_000_000);
        Limited { h: &mut h, budget: &mut b }.log("why the output failed");
        let n = h.lines.len();
        assert_eq!(h.lines[n - 2], "airplay: 970 log lines not written (more than 30 a minute)");
        assert_eq!(h.lines[n - 1], "why the output failed");
        // a steady flood: never more than 30 a minute (+ the burst at the start), over ten minutes
        let mut h = Logs::default();
        let mut b = LogBudget::default();
        for t in 0..600_000u64 {
            h.now.set(t * 1000);
            Limited { h: &mut h, budget: &mut b }.log("x");
        }
        assert!(h.lines.len() <= LOG_BURST as usize + 300 + 1, "{} lines", h.lines.len());
        assert!(h.lines.len() >= 300, "{} lines", h.lines.len());
        // tick says the count once there is room
        let mut h = Logs::default();
        let mut b = LogBudget::default();
        for _ in 0..31 {
            Limited { h: &mut h, budget: &mut b }.log("y");
        }
        h.now.set(10_000_000);
        b.flush(&mut h);
        assert_eq!(h.lines.last().map(String::as_str), Some("airplay: 1 log lines not written (more than 30 a minute)"));
    }
}
