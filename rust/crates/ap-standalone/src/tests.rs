use super::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::FromRawFd;
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ap-standalone-{tag}-{}-{}", std::process::id(), sys::now_us()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn host(tag: &str) -> StandaloneHost {
    let cfg = Config {
        port: 0,
        mdns: false,
        out: Output::Null,
        ptp_event_port: 0,
        ptp_general_port: 0,
        state_dir: temp_dir(tag),
        ..Config::default()
    };
    StandaloneHost::new(cfg).unwrap()
}

/// stop the loop after MS whatever happens
fn deadline(h: &mut StandaloneHost, ms: u64) -> u64 {
    let at = h.now_us() + ms * 1000;
    h.set_wakeup(Some(at));
    at
}

#[test]
fn listen_accept_and_read() {
    let mut h = host("listen");
    let port = h.listen(0).unwrap();
    assert_ne!(port, 0);
    assert_eq!(h.listen(0).unwrap(), port, "listening again gives the same port");
    let p1 = h.listen(1).unwrap();
    assert_ne!(p1, port);

    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client.write_all(b"OPTIONS * RTSP/1.0\r\n\r\n").unwrap();

    let end = deadline(&mut h, 3000);
    let mut conn: Option<OwnedFd> = None;
    let mut got = Vec::new();
    let mut accepted_entry = None;
    h.run(|h, ev| match ev {
        Event::Accepted { entry, fd, peer } => {
            assert_eq!(*peer.ip(), Ipv4Addr::LOCALHOST);
            accepted_entry = Some(entry);
            h.watch(fd.as_raw_fd());
            conn = Some(fd);
        }
        Event::Readable(fd) => {
            let mut s = std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
            let mut b = [0u8; 256];
            match s.read(&mut b) {
                Ok(n) => got.extend_from_slice(&b[..n]),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "accepted sockets are non-blocking"),
            }
            if got.ends_with(b"\r\n\r\n") {
                h.unwatch(fd);
                h.quit();
            }
        }
        Event::Wakeup if h.now_us() >= end => h.quit(),
        _ => {}
    });
    assert_eq!(accepted_entry, Some(0));
    assert_eq!(got, b"OPTIONS * RTSP/1.0\r\n\r\n");
    // the connection is ours: answer on it
    let mut s = TcpStream::from(conn.unwrap());
    s.write_all(b"RTSP/1.0 200 OK\r\n\r\n").unwrap();
    let mut b = [0u8; 64];
    let n = client.read(&mut b).unwrap();
    assert_eq!(&b[..n], b"RTSP/1.0 200 OK\r\n\r\n");
}

#[test]
fn udp_peer_sendto_and_watch() {
    let mut h = host("udp");
    let a = h.udp_open(0).unwrap();
    let b = h.udp_open(1).unwrap();
    assert_ne!(a.handle, b.handle);
    assert_ne!(a.port, 0);
    let a_fd = unsafe { OwnedFd::from_raw_fd(a.fd) };
    let a_sock = UdpSocket::from(a_fd);
    assert_eq!(a_sock.local_addr().unwrap().port(), a.port);

    let remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    remote.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    let rport = remote.local_addr().unwrap().port();

    // sendto without a peer
    h.udp_sendto(a.handle, Ipv4Addr::LOCALHOST, rport, b"one").unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = remote.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"one");
    assert_eq!(from.port(), a.port);

    // a fixed peer: plain send on the receiver's fd reaches it
    h.udp_peer(a.handle, Ipv4Addr::LOCALHOST, rport).unwrap();
    a_sock.send(b"two").unwrap();
    let (n, _) = remote.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"two");

    assert_eq!(h.udp_peer(999, Ipv4Addr::LOCALHOST, 1), Err(HostError::NotFound));

    // incoming datagrams wake a watched fd
    h.watch(a.fd);
    remote.send_to(b"three", (Ipv4Addr::LOCALHOST, a.port)).unwrap();
    let end = deadline(&mut h, 3000);
    let mut got = None;
    h.run(|h, ev| match ev {
        Event::Readable(fd) => {
            assert_eq!(fd, a.fd);
            let mut b = [0u8; 64];
            let n = a_sock.recv(&mut b).unwrap();
            got = Some(b[..n].to_vec());
            h.quit();
        }
        Event::Wakeup if h.now_us() >= end => h.quit(),
        _ => {}
    });
    assert_eq!(got.as_deref(), Some(&b"three"[..]));
    drop(unsafe { OwnedFd::from_raw_fd(b.fd) });
}

#[test]
fn udp_sendto_is_rate_limited_like_hassmic() {
    let mut h = host("rate");
    let a = h.udp_open(0).unwrap();
    drop(unsafe { OwnedFd::from_raw_fd(a.fd) });
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = sink.local_addr().unwrap().port();
    let mut busy = 0;
    for _ in 0..60 {
        if h.udp_sendto(a.handle, Ipv4Addr::LOCALHOST, port, b"x") == Err(HostError::Busy) {
            busy += 1;
        }
    }
    assert_eq!(busy, 10);
}

#[test]
fn the_trace_is_limited_and_says_what_it_dropped() {
    let mut t = TraceLimit::new(TRACE_PER_S);
    let t0 = 5_000_000;
    // a flood within one second: TRACE_PER_S lines go, the rest are counted
    let written = (0..2000).filter(|_| t.admit(t0 + 10).0).count();
    assert_eq!(written, TRACE_PER_S as usize);
    assert_eq!(t.admit(t0 + 1_000_009), (false, None));
    // the next second (from the first line's): the first line goes, with the count of what was dropped, said once
    assert_eq!(t.admit(t0 + 1_000_010), (true, Some(2000 - u64::from(TRACE_PER_S) + 1)));
    assert_eq!(t.admit(t0 + 1_000_011), (true, None));
    // a real session's rate never loses a line
    let mut t = TraceLimit::new(TRACE_PER_S);
    assert!((0..1000u64).all(|i| t.admit(i * 100_000) == (true, None)));
}

#[test]
fn the_trace_says_what_it_dropped_from_the_tick_when_no_line_follows() {
    let mut t = TraceLimit::new(TRACE_PER_S);
    let t0 = 5_000_000;
    assert_eq!(t.pending(t0), None, "nothing dropped: nothing to say");
    let written = (0..TRACE_PER_S + 7).filter(|_| t.admit(t0 + 10).0).count();
    assert_eq!(written, TRACE_PER_S as usize);
    // within the second the lines were dropped in: not yet (a later line in it is dropped too)
    assert_eq!(t.pending(t0 + 999_999), None);
    // the second is over and no line came: the tick says it, once
    assert_eq!(t.pending(t0 + 1_000_010), Some(7));
    assert_eq!(t.pending(t0 + 2_000_000), None);
    // and the next line let through does not say it again
    assert_eq!(t.admit(t0 + 2_000_001), (true, None));
    // said by a line first: the tick has nothing left to say
    let mut t = TraceLimit::new(TRACE_PER_S);
    (0..TRACE_PER_S + 3).for_each(|_| {
        t.admit(t0);
    });
    assert_eq!(t.admit(t0 + 1_000_000), (true, Some(3)));
    assert_eq!(t.pending(t0 + 3_000_000), None);
}

#[test]
fn ptp_open_and_send() {
    let mut h = host("ptp");
    let ev = h.ptp_open(PTP_EVENT_PORT).unwrap();
    let ge = h.ptp_open(PTP_GENERAL_PORT).unwrap();
    assert_eq!(h.ptp_open(PTP_EVENT_PORT), Err(HostError::Busy));
    assert_eq!(h.ptp_open(1234), Err(HostError::Bad));
    let ev_sock = UdpSocket::from(unsafe { OwnedFd::from_raw_fd(ev) });
    let ev_port = h.ptp_local_port(PTP_EVENT_PORT).unwrap();
    assert_eq!(ev_sock.local_addr().unwrap().port(), ev_port);
    drop(unsafe { OwnedFd::from_raw_fd(ge) });

    // a datagram to the event port arrives on the receiver's fd
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.send_to(b"sync", (Ipv4Addr::LOCALHOST, ev_port)).unwrap();
    h.watch(ev);
    let end = deadline(&mut h, 3000);
    let mut got = None;
    h.run(|h, e| match e {
        Event::Readable(fd) if fd == ev => {
            let mut b = [0u8; 64];
            let (n, from) = ev_sock.recv_from(&mut b).unwrap();
            got = Some((b[..n].to_vec(), from));
            h.quit();
        }
        Event::Wakeup if h.now_us() >= end => h.quit(),
        _ => {}
    });
    let (data, _) = got.unwrap();
    assert_eq!(data, b"sync");
    // ptp_send only goes to 319/320
    assert_eq!(h.ptp_send(PTP_EVENT_PORT, Ipv4Addr::LOCALHOST, 5555, b"x"), Err(HostError::Bad));
    assert_eq!(h.ptp_send(PTP_EVENT_PORT, Ipv4Addr::LOCALHOST, PTP_EVENT_PORT, b"delay_req"), Ok(()));
}

#[test]
fn storage_round_trip() {
    let mut h = host("store");
    assert_eq!(h.store_get("identity"), Ok(None));
    h.store_put("identity", b"\x00\x01secret").unwrap();
    h.store_put("pair/../../evil", b"v").unwrap();
    assert_eq!(h.store_get("identity"), Ok(Some(b"\x00\x01secret".to_vec())));
    assert_eq!(h.store_get("pair/../../evil"), Ok(Some(b"v".to_vec())));
    h.store_put("identity", b"new").unwrap();
    assert_eq!(h.store_get("identity"), Ok(Some(b"new".to_vec())));
    assert_eq!(h.store_put("", b"x"), Err(HostError::Bad));
    // it lives in the directory, and only there
    let dir = h.config().state_dir.clone();
    let names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    let mut h2 = StandaloneHost::new(h.config().clone()).unwrap();
    assert_eq!(h2.store_get("identity"), Ok(Some(b"new".to_vec())));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn music_to_null_runs_in_real_time() {
    let mut h = host("music");
    assert_eq!(h.music_open(44000, 2), Err(HostError::Bad));
    assert_eq!(h.music_open(44100, 3), Err(HostError::Bad));
    let fd = h.music_open(44100, 2).unwrap();
    assert_eq!(h.music_open(44100, 2), Err(HostError::Busy));
    let mut out = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    h.music_state(MusicState::Playing, "t", "a");

    let start = h.now_us();
    let end = deadline(&mut h, 1000);
    let mut written: u64 = 0; // frames
    let mut pos: Vec<(u64, u64, u32)> = Vec::new();
    let chunk = vec![0u8; 4 * 441]; // 10 ms
    h.run(|h, ev| match ev {
        Event::MusicWritable(f) => {
            assert_eq!(f, fd);
            loop {
                match out.write(&chunk) {
                    Ok(n) => {
                        assert_eq!(n % 4, 0, "this test writes whole frames");
                        written += (n / 4) as u64;
                    }
                    Err(e) => {
                        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                        break;
                    }
                }
            }
        }
        Event::MusicPos { frames, at_us, queued_us } => pos.push((frames, at_us, queued_us)),
        Event::Wakeup if h.now_us() >= end => h.quit(),
        _ => {}
    });
    let elapsed = h.now_us() - start;
    // five a second
    assert!((4..=6).contains(&pos.len()), "{} MUSIC_POS in {elapsed} µs", pos.len());
    // frames grow, at real time
    for w in pos.windows(2) {
        assert!(w[1].0 >= w[0].0 && w[1].1 > w[0].1);
    }
    let (frames, at, queued) = *pos.last().unwrap();
    let expect = (at - start) * 44100 / 1_000_000;
    assert!(frames + 44100 / 20 >= expect && frames <= expect, "heard {frames}, expected about {expect}");
    // the null output is paced: what was written runs ahead of real time by the lead and the socket only
    assert!(written >= frames);
    let ahead_us = (written - frames) * 1_000_000 / 44100;
    assert!(ahead_us < 1_000_000, "{ahead_us} µs ahead");
    assert!(queued > 0 && u64::from(queued) <= ahead_us + 1000, "queued {queued}");

    // pausing stops MusicWritable; MusicPos goes on
    h.music_state(MusicState::Paused, "t", "a");
    let end = deadline(&mut h, 450);
    let mut writable = 0;
    let mut pos2 = 0;
    h.run(|h, ev| match ev {
        Event::MusicWritable(_) => writable += 1,
        Event::MusicPos { .. } => pos2 += 1,
        Event::Wakeup if h.now_us() >= end => h.quit(),
        _ => {}
    });
    assert_eq!(writable, 0);
    assert!(pos2 >= 1);

    // close: the rest plays out, then the stream is gone and a new one may open
    drop(out);
    h.music_close();
    let end = deadline(&mut h, 1500);
    h.run(|h, ev| {
        if matches!(ev, Event::Wakeup) && h.now_us() >= end {
            h.quit()
        }
    });
    assert!(h.music.is_none(), "played out");
    let fd2 = h.music_open(48000, 1).unwrap();
    drop(unsafe { OwnedFd::from_raw_fd(fd2) });
}

#[test]
fn music_to_file_keeps_every_byte() {
    let dir = temp_dir("file");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("out.raw");
    let cfg = Config {
        port: 0,
        mdns: false,
        out: Output::File(path.clone()),
        state_dir: dir.clone(),
        ..Config::default()
    };
    let mut h = StandaloneHost::new(cfg).unwrap();
    let fd = h.music_open(8000, 1).unwrap();
    let mut out = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let data: Vec<u8> = (0..3200u32).map(|i| (i * 7 % 251) as u8).collect(); // 200 ms
    out.write_all(&data).unwrap();
    drop(out);
    h.music_close();
    let end = deadline(&mut h, 2000);
    h.run(|h, ev| {
        if h.music.is_none() || (matches!(ev, Event::Wakeup) && h.now_us() >= end) {
            h.quit()
        }
    });
    assert!(h.music.is_none());
    assert_eq!(std::fs::read(&path).unwrap(), data);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tick_once_a_second() {
    let mut h = host("tick");
    let t0 = h.now_us();
    let mut ticks = 0;
    h.run(|h, ev| {
        if matches!(ev, Event::Tick) {
            ticks += 1;
            if ticks == 2 {
                h.quit();
            }
        }
    });
    let dt = h.now_us() - t0;
    assert!((1_900_000..2_500_000).contains(&dt), "{dt}");
}

#[test]
fn announce_needs_listen_and_valid_entry() {
    let mut h = host("announce");
    let txt = vec!["deviceid=AA:BB:CC:DD:EE:FF".to_string(), "flag".to_string()];
    assert_eq!(h.announce(0, "Kitchen", &txt), Err(HostError::Bad), "listen 0 not open");
    h.listen(0).unwrap();
    assert_eq!(h.announce(0, "Kitchen", &txt), Ok(()));
    assert_eq!(h.announce(1, "AABBCCDDEEFF@Kitchen", &txt), Ok(()));
    assert_eq!(h.announce(2, "x", &txt), Err(HostError::Denied));
    assert_eq!(h.announce(0, "Kitchen", &["".to_string()]), Err(HostError::Bad));
    h.withdraw(0);
}

#[test]
fn host_labels() {
    assert_eq!(host_label("Living Room (2)"), "living-room--2");
    assert_eq!(host_label("!!!"), "airplay");
}

#[test]
fn what_is_written_while_not_playing_is_dropped_as_hassmic_drops_it() {
    let dir = temp_dir("drop");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("out.raw");
    let cfg = Config { port: 0, mdns: false, out: Output::File(path.clone()), state_dir: dir.clone(), ..Config::default() };
    let mut h = StandaloneHost::new(cfg).unwrap();
    let fd = h.music_open(8000, 1).unwrap();
    let mut out = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let chunk = |v: u8| vec![v; 1600]; // 100 ms each
    let run_ms = |h: &mut StandaloneHost, ms: u64| {
        let end = deadline(h, ms);
        h.run(|h, ev| {
            if matches!(ev, Event::Wakeup) && h.now_us() >= end {
                h.quit()
            }
        });
    };
    out.write_all(&chunk(1)).unwrap();
    run_ms(&mut h, 400);
    h.music_state(MusicState::Paused, "t", "a");
    out.write_all(&chunk(2)).unwrap();
    run_ms(&mut h, 300);
    let (heard_paused, _) = h.music.as_mut().unwrap().pos(sys::now_us());
    h.music_state(MusicState::Playing, "t", "a");
    out.write_all(&chunk(3)).unwrap();
    drop(out);
    h.music_close();
    let end = deadline(&mut h, 2000);
    h.run(|h, ev| {
        if h.music.is_none() || (matches!(ev, Event::Wakeup) && h.now_us() >= end) {
            h.quit()
        }
    });
    let got = std::fs::read(&path).unwrap();
    let mut want = chunk(1);
    want.extend(chunk(3));
    assert_eq!(got, want, "the paused chunk was dropped");
    assert!(heard_paused <= 800, "MUSIC_POS did not count the dropped frames: {heard_paused}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_file_output_is_emptied_at_each_open() {
    let dir = temp_dir("truncate");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("out.raw");
    std::fs::write(&path, [7u8; 4096]).unwrap();
    let cfg = Config { port: 0, mdns: false, out: Output::File(path.clone()), state_dir: dir.clone(), ..Config::default() };
    let mut h = StandaloneHost::new(cfg).unwrap();
    for (rate, v) in [(8000u32, 1u8), (8000, 2), (16000, 3)] {
        let fd = h.music_open(rate, 1).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0, "emptied at MUSIC_OPEN");
        let mut out = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        out.write_all(&[v; 1600]).unwrap();
        drop(out);
        h.music_close();
        let end = deadline(&mut h, 2000);
        h.run(|h, ev| {
            if h.music.is_none() || (matches!(ev, Event::Wakeup) && h.now_us() >= end) {
                h.quit()
            }
        });
        assert!(h.music.is_none(), "played out");
        assert_eq!(std::fs::read(&path).unwrap(), vec![v; 1600], "the file holds the stream opened last");
    }
    let _ = std::fs::remove_dir_all(dir);
}
