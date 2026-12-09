//! The receiver on a plain Linux/macOS machine (a Raspberry Pi, a Mac): `StandaloneHost`'s poll loop drives
//! `ap_receiver::Receiver` exactly as hassmic's client does on an Echo. `standalone --help` for the options.

use ap_host::Host;
use ap_receiver::{Config, Receiver, VolumeMode};
use ap_standalone::{parse_args, Event, StandaloneHost, VolumeChoice};

fn main() {
    let cfg = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    let rx_cfg = Config {
        name: cfg.name.clone(),
        volume_mode: match cfg.volume {
            VolumeChoice::Device => VolumeMode::Device,
            VolumeChoice::Software => VolumeMode::Software,
            VolumeChoice::Ignore => VolumeMode::Ignore,
        },
        latency_offset_ms: cfg.latency_ms,
        // the manifest's entries: net.listen [RTSP, event, buffered data, remote control], net.udp [realtime data, control]
        rtsp_entry: 0,
        event_entry: 1,
        data_entry: 2,
        rc_entry: Some(3),
        rt_data_udp: 0,
        rt_control_udp: 1,
    };
    let mut host = match StandaloneHost::new(cfg) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("standalone: {e}");
            std::process::exit(1);
        }
    };
    let mut rx = Receiver::new(rx_cfg);
    rx.start(&mut host);
    // hassmic's NET after READY
    match host.local_net() {
        Some((addr, mask)) => rx.net(&mut host, addr, mask, true),
        None => host.log("no IPv4 address found (--ip / --interface?)"),
    }
    host.set_wakeup(rx.next_wakeup_us());

    host.run(|h, ev| {
        match ev {
            Event::Accepted { entry, fd, peer } => rx.accepted(h, entry, fd, peer),
            Event::Readable(fd) => rx.readable(h, fd),
            Event::MusicWritable(fd) => rx.music_writable(h, fd),
            Event::MusicPos { frames, at_us, queued_us } => rx.music_pos(h, frames, at_us, queued_us),
            Event::Tick | Event::Wakeup => rx.tick(h),
            Event::Signal => {
                h.log("stopping");
                rx.stop(h);
                h.quit();
                return;
            }
        }
        h.set_wakeup(rx.next_wakeup_us());
    });
}
