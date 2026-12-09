//! The hassmic plugin: an AirPlay 2 receiver on an Echo (docs/DESIGN.md).  hassmic's client (`ap_hassmic::client`)
//! runs the loop over the control socket and calls the `Plugin` callbacks below; each hands the event on to the
//! engine (`ap_receiver::Receiver`), with a `HassmicHost` over the client for what the engine asks of hassmic.
//!
//! Settings (manifest.json): `name` (text; empty: the Echo's own name, as WELCOME says it), `volume` ("Echo volume":
//! the sender's volume sets the Echo's; "Software": the samples are scaled; "Ignore"), `latency` (ms, -500..500,
//! added to the output latency, for speakers that lag).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// the settings as the owner set them (CONFIG), parsed
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    /// empty: the Echo's own name
    name: String,
    volume: Volume,
    latency_ms: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Volume { Device, Software, Ignore }

/// manifest.json's latency bounds
const LATENCY_MAX_MS: i32 = 500;

impl Default for Settings {
    fn default() -> Self { Settings { name: String::new(), volume: Volume::Device, latency_ms: 0 } }
}

impl Settings {
    /// CONFIG's settings; what is missing or does not read keeps its default
    fn parse(settings: &[(String, String)]) -> Settings {
        let mut s = Settings::default();
        for (k, v) in settings {
            match k.as_str() {
                "name" => s.name = v.trim().to_string(),
                "volume" => s.volume = match v.as_str() { "Software" => Volume::Software, "Ignore" => Volume::Ignore, _ => Volume::Device },
                "latency" => s.latency_ms = v.trim().parse::<i32>().unwrap_or(0).clamp(-LATENCY_MAX_MS, LATENCY_MAX_MS),
                _ => {}
            }
        }
        s
    }

    /// the name the receiver shows: the setting, else the Echo's name, else its node name, else "Echo"
    fn display_name(&self, echo_name: &str, node: &str) -> String {
        [self.name.as_str(), echo_name.trim(), node.trim()].into_iter().find(|n| !n.is_empty()).unwrap_or("Echo").to_string()
    }
}

#[cfg(target_os = "linux")]
mod plugin {
    use super::{Settings, Volume};
    use ap_hassmic::client::{self, Client, Plugin, MCMD_NEXT, MCMD_PAUSE, MCMD_PREVIOUS, MCMD_RESUME, MCMD_STOP};
    use ap_hassmic::HassmicHost;
    use ap_host::{Host, MusicCmd};
    use ap_receiver::{Config, Receiver, VolumeMode};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::{OwnedFd, RawFd};
    use std::time::{Duration, Instant};

    // the manifest's entries: net.listen 0 RTSP, 1 event, 2 buffered audio data, 3 remote-control sessions (their
    // event and data connections); net.udp 0 realtime data, 1 realtime control (net.announce 0 _airplay._tcp and 1
    // _raop._tcp, both on listen 0: the receiver's to announce)
    const RTSP_ENTRY: u8 = 0;
    const EVENT_ENTRY: u8 = 1;
    const DATA_ENTRY: u8 = 2;
    const RC_ENTRY: u8 = 3;
    const RT_DATA_UDP: u8 = 0;
    const RT_CONTROL_UDP: u8 = 1;

    #[derive(Default)]
    struct AirPlay {
        settings: Settings,
        rx: Option<Receiver>,
        /// READY went out and the receiver started: it takes events from here
        started: bool,
    }

    impl AirPlay {
        fn config_for(&self, c: &Client) -> Config {
            Config {
                name: self.settings.display_name(&c.info.name, &c.info.node),
                volume_mode: match self.settings.volume { Volume::Device => VolumeMode::Device, Volume::Software => VolumeMode::Software, Volume::Ignore => VolumeMode::Ignore },
                latency_offset_ms: self.settings.latency_ms,
                rtsp_entry: RTSP_ENTRY,
                event_entry: EVENT_ENTRY,
                data_entry: DATA_ENTRY,
                rc_entry: Some(RC_ENTRY),
                rt_data_udp: RT_DATA_UDP,
                rt_control_udp: RT_CONTROL_UDP,
            }
        }

        /// F on the receiver once it runs, with hassmic as its host
        fn with(&mut self, c: &mut Client, f: impl FnOnce(&mut Receiver, &mut dyn Host)) {
            if !self.started { return; }
            if let Some(rx) = self.rx.as_mut() {
                let mut h = HassmicHost::new(c);
                f(rx, &mut h);
            }
        }
    }

    impl Plugin for AirPlay {
        fn config(&mut self, c: &mut Client, settings: &[(String, String)]) {
            let new = Settings::parse(settings);
            if new == self.settings { return; }
            self.settings = new;
            let cfg = self.config_for(c);
            self.with(c, |rx, h| rx.config(h, cfg));
        }

        fn ready(&mut self, c: &mut Client) {
            self.rx = Some(Receiver::new(self.config_for(c)));
        }

        fn started(&mut self, c: &mut Client) {
            self.started = true;
            self.with(c, |rx, h| rx.start(h));
        }

        fn tick(&mut self, c: &mut Client) { self.with(c, |rx, h| rx.tick(h)); }

        fn next_wakeup(&self) -> Option<Instant> {
            let at_us = self.rx.as_ref().filter(|_| self.started)?.next_wakeup_us()?;
            let now_us = client::now_us();
            Some(Instant::now() + Duration::from_micros(at_us.saturating_sub(now_us)))
        }

        fn wakeup(&mut self, c: &mut Client) { self.with(c, |rx, h| rx.tick(h)); }

        fn readable(&mut self, c: &mut Client, fd: RawFd) { self.with(c, |rx, h| rx.readable(h, fd)); }

        fn accepted(&mut self, c: &mut Client, entry: u8, fd: OwnedFd, addr: Ipv4Addr, port: u16) {
            // (not running yet, or stopping: the connection is dropped, which closes it)
            self.with(c, |rx, h| rx.accepted(h, entry, fd, SocketAddrV4::new(addr, port)));
        }

        fn music_writable(&mut self, c: &mut Client, fd: RawFd) { self.with(c, |rx, h| rx.music_writable(h, fd)); }

        fn music_pos(&mut self, c: &mut Client, frames: u64, at_us: u64, queued_us: u32) {
            self.with(c, |rx, h| rx.music_pos(h, frames, at_us, queued_us));
        }

        fn music_cmd(&mut self, c: &mut Client, cmd: u8, _why: u8) {
            let cmd = match cmd {
                MCMD_PAUSE => MusicCmd::Pause,
                MCMD_RESUME => MusicCmd::Resume,
                MCMD_STOP => MusicCmd::Stop,
                MCMD_NEXT => MusicCmd::Next,
                MCMD_PREVIOUS => MusicCmd::Previous,
                _ => return,
            };
            self.with(c, |rx, h| rx.music_cmd(h, cmd));
        }

        fn volume(&mut self, c: &mut Client, percent: u8) { self.with(c, |rx, h| rx.volume(h, percent)); }

        fn net(&mut self, c: &mut Client, addr: Ipv4Addr, mask: Ipv4Addr, up: bool) {
            self.with(c, |rx, h| rx.net(h, addr, mask, up));
        }

        fn stop(&mut self, c: &mut Client) {
            self.with(c, |rx, h| rx.stop(h));
            self.started = false;
        }
    }

    pub fn main() {
        let mut p = AirPlay::default();
        std::process::exit(client::run(&mut p));
    }
}

#[cfg(target_os = "linux")]
fn main() { plugin::main() }

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("plugin: this is the hassmic plugin, for Linux (an Echo); on another system run `standalone` on Linux");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(p: &[(&str, &str)]) -> Vec<(String, String)> { p.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }

    #[test]
    fn settings_parsed() {
        assert_eq!(Settings::parse(&[]), Settings::default());
        let s = Settings::parse(&kv(&[("name", " Kitchen "), ("volume", "Software"), ("latency", "-120")]));
        assert_eq!(s, Settings { name: "Kitchen".into(), volume: Volume::Software, latency_ms: -120 });
        assert_eq!(Settings::parse(&kv(&[("volume", "Ignore")])).volume, Volume::Ignore);
        assert_eq!(Settings::parse(&kv(&[("volume", "Echo volume")])).volume, Volume::Device);
        assert_eq!(Settings::parse(&kv(&[("volume", "??")])).volume, Volume::Device);
        assert_eq!(Settings::parse(&kv(&[("latency", "9999")])).latency_ms, 500);
        assert_eq!(Settings::parse(&kv(&[("latency", "-9999")])).latency_ms, -500);
        assert_eq!(Settings::parse(&kv(&[("latency", "x")])).latency_ms, 0);
    }

    #[test]
    fn name_falls_back() {
        let s = Settings::default();
        assert_eq!(s.display_name("Living Room", "echo-1"), "Living Room");
        assert_eq!(s.display_name(" ", "echo-1"), "echo-1");
        assert_eq!(s.display_name("", ""), "Echo");
        let s = Settings { name: "Mine".into(), ..Settings::default() };
        assert_eq!(s.display_name("Living Room", "echo-1"), "Mine");
    }
}
