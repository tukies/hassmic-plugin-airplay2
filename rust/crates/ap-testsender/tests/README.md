# ap-testsender: end-to-end tests of the receiver on loopback

`ap-testsender` is a fake iPhone. It shares no code with `ap-hap` or `ap-proto`: it has its own
TLV8, SRP-6a client, HAP channel, bplist bodies and buffered-RTP encryption, so when a session
works end to end, it cross-checks the receiver's implementations rather than repeating them. Its
wire formats come from shairport-sync and pair_ap. The citations are in the module docs
(`src/session.rs`, `src/pairing.rs`, `src/srp.rs`, `src/hap.rs`, `src/rtp.rs`, `src/ptp.rs`).

## What one session does

`run_session(&SenderOptions)` (or the `testsender HOST:PORT` binary) runs these steps in order,
over real sockets:

1. Starts a fake PTP grandmaster. It sends Announce (1 Hz) plus two-step Sync and Follow_Up
   (8 Hz) from a UDP socket. Sync goes to `ptp_event_port`; Follow_Up and Announce go to
   `ptp_general_port`. Its clock is `CLOCK_MONOTONIC + clock_offset_ns` (default +10^15 ns), and
   its clockIdentity is the `networkTimeTimelineID`.
2. `GET /info` in plaintext, with the `{qualifier: [txtAirPlay]}` body. It parses deviceID,
   name, model, features, pk and pi into the report.
3. `POST /pair-setup` with transient M1 to M4 (Flags 0x10, PIN 3939, `X-Apple-HKP: 4`). Every
   request after M4 is HAP-encrypted.
4. `GET /info` (encrypted, stage 2).
5. `SETUP` #1, which has no `streams`. It sends `timingProtocol: PTP`, `timingPeerInfo` and
   `timingPeerList` (with the sender's IP), groupUUID, sessionUUID and so on. Then it connects to
   the `eventPort` from the reply, as an iPhone does. On that connection it answers every request
   from the receiver (for example `POST /command updateInfo`) with an encrypted
   `RTSP/1.0 200 OK`, using the Events keys.
6. `SETPEERS`: a bplist array with the receiver's and the sender's IPs. Then, as a sender does for a
   receiver that advertises feature bit 50, two `POST /command` binary plists:
   `updateMRSupportedCommands`, and `updateMRNowPlayingInfo` (`npi-text`, mergePolicy `replace`) with
   the title, artist, album, `UniqueIdentifier` and a cover art of `artwork_bytes` (`--title`,
   `--artist`, `--album`, `--artwork-bytes`; `--no-now-playing` leaves them out).
7. `SETUP` #2: one stream with `type` 103, `audioFormat` 0x400000 (AAC-LC/44100/2), `ct` 4,
   `spf` 1024, `sr` 44100, a random 32-byte `shk`, the sender's `controlPort`, and so on. It reads
   `dataPort`, `controlPort` and `audioBufferSize` from the reply.
8. `RECORD`, then `SET_PARAMETER volume: -15.000000` (and with `--dmap` the track as AirPlay 1's DMAP
   `SET_PARAMETER application/x-dmap-tagged`).
9. Connects to `dataPort` and sends the built-in 1 kHz AAC-LC fixture (it loops) as encrypted
   buffered packets: `u16 BE length (incl. itself) | 0x80 seq23 | ts | ssrc 0x16000000 | ChaCha20-Poly1305(AU) | tag | nonce8`.
   It stays `lead_ms` ahead of the play time.
10. Once the first burst is sent, `SETRATEANCHORTIME` with rate 1. The anchor is `rtpTime` = the
    first packet's timestamp and `networkTimeSecs/Frac` = master time now + `anchor_delay_ms`.
    Then a `POST /command updateMRNowPlayingInfo` merge with only the position (the title stays).
    While streaming, it sends `POST /feedback` every 2 s.
11. After the last frame's play time plus `tail_ms`, it sends `SETRATEANCHORTIME` with rate 0,
    then `FLUSHBUFFERED` (`flushUntilSeq/TS` = the next packet), then `TEARDOWN {streams:[{type:103}]}`,
    then `TEARDOWN`.

Any non-200 reply, timeout, decrypt failure or bad SRP proof ends the session with `Err(String)`.
The string names the request.

The `SessionReport` holds:

- everything the receiver told the sender: the info fields, ports, `setup1_keys`, and
  `event_requests`
- everything the sender sent: `shk`, `first_seq`, `first_rtp`, packet and frame counts,
  `next_seq` and `next_rtp`
- the timing: `clock_id`, `clock_offset_ns`, `anchor_network_ns`, and `anchor_local_ns` (the
  anchor on this host's CLOCK_MONOTONIC)
- the PTP send counts
- `(method, uri, status)` for every request

## End to end through `ap-standalone` on loopback

You don't need root, mDNS or a sound card. Move PTP off 319/320 and write the audio to a file:

```sh
cd rust
cargo build --release --bin standalone        # the root package `plugin` (Linux)
cargo build --release -p ap-testsender         # target/release/testsender
rm -f /tmp/ap-e2e.raw
./target/release/standalone --port 7000 --no-mdns --volume ignore --out file:/tmp/ap-e2e.raw \
    --ptp-event-port 10319 --ptp-general-port 10320 --state-dir /tmp/ap-e2e-state -v &
./target/release/testsender 127.0.0.1:7000 --ptp-event-port 10319 --ptp-general-port 10320 --secs 3 -v
./target/release/testsender analyze /tmp/ap-e2e.raw --rate 44100 --channels 2 --freq 1000 --min-secs 2
kill -INT %1
```

`--volume ignore`: the sender sets -15 dB, and the standalone's default (`software`) scales that as
shairport-sync's software mixer does (-28.9 dB), below `analyze`'s threshold.

Both `testsender` commands exit non-zero on failure. `analyze` accepts the capture when the
following hold for channel 0:

- at least `--min-secs` of audible audio
- a zero-crossing frequency within 2 % of 1 kHz
- more than half the energy at 1 kHz (Goertzel)
- RMS above 0.01

The fixture is a 1 kHz sine at amplitude 1/8, so its RMS is about 0.06. The library exposes the
same check as `ap_testsender::tone::analyze(..).looks_like(freq, min_frames)`.

This runs as a Rust test, in-process and with the timing checked to the microsecond:
`rust/crates/ap-receiver/tests/e2e.rs` (`cargo test -p ap-receiver --test e2e`). It runs the
receiver in `ap_standalone::StandaloneHost` on a thread, records the host's MUSIC_POS, plays this
session against it, finds our own decode of the access units in the output sample for sample, and
checks that the anchored frame is heard when the anchor says (about +0.13 ms on a Mac).

A variant that runs the `standalone` program itself would go in the root package, which owns the
`standalone` bin, so `CARGO_BIN_EXE_standalone` exists. Add `ap-testsender = { path = "crates/ap-testsender" }` under
`[dev-dependencies]` in `rust/Cargo.toml`, then:

```rust
// rust/tests/e2e_loopback.rs  (Linux; standalone is a Linux program)
use ap_testsender::{run_session, tone, SenderOptions};
use std::process::{Command, Stdio};

#[test]
fn iphone_like_session_plays_the_tone() {
    let dir = std::env::temp_dir().join(format!("ap-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out.raw");
    let (port, ev, gen) = (17000, 17319, 17320); // pick free ports
    let mut child = Command::new(env!("CARGO_BIN_EXE_standalone"))
        .args(["--port", &port.to_string(), "--no-mdns", "--out", &format!("file:{}", out.display()),
               "--ptp-event-port", &ev.to_string(), "--ptp-general-port", &gen.to_string(),
               "--state-dir", dir.to_str().unwrap()])
        .stderr(Stdio::inherit())
        .spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500)); // let it listen

    let mut o = SenderOptions::new(([127, 0, 0, 1], port).into());
    o.ptp_event_port = ev;
    o.ptp_general_port = gen;
    o.audio_secs = 3.0;
    let rep = run_session(&o);
    let _ = child.kill();
    let rep = rep.expect("session");
    assert!(rep.requests.iter().all(|r| r.2 == 200));

    let pcm = tone::s16le_to_i16(&std::fs::read(&out).unwrap());
    let r = tone::analyze(&pcm, 2, 44100, 1000.0);
    assert!(r.looks_like(1000.0, 2 * 44100), "{r:?}");
}
```

## What else to check from the receiver's side

- **PTP offset.** The master's clock is exactly `CLOCK_MONOTONIC + clock_offset_ns` on the same
  host. With `-v`, or a debug hook, the receiver's `PtpClock::master()` should report
  `clock_id == rep.clock_id` and `offset_ns` close to `rep.clock_offset_ns`: within about 1 ms on
  loopback, since the only error is scheduling delay between our timestamp and its receive
  timestamp.
- **Start time.** The first frame should be heard at `rep.anchor_local_ns` (CLOCK_MONOTONIC)
  plus the receiver's latency offset. With `--out file:`, the standalone host paces the file to
  real time, so the first audible frame's offset in the file (`ToneReport::first_audible_frame`)
  divided by 44100, plus the time the file was opened, gives the start time.
- **Event port.** If the receiver sends `POST /command`, it shows up in `rep.event_requests`,
  which proves that the Events-Write/Events-Read keys agree.
- **Defensive parsing.** Use the building blocks to send broken input: `rtp::encrypt_buffered`
  with a wrong key, a bad `shk` length, truncated frames, `hap::HapChannel` with tampered bytes,
  and so on. `ptp::build_sync`, `build_follow_up` and `build_announce` produce exact packets for
  `ap-ptp` unit tests.

## Caveats

- The sender sends PTP from ephemeral ports, while a real iPhone sends from 319/320. The receiver
  must not filter on the source port. If its follower sends Delay_Req or "awakening" Announces to
  127.0.0.1:319/320, they reach nobody, unless a real nqptp or shairport-sync is running on the
  same host. Stop those first.
- The SRP hashing follows pair_ap exactly: the minimal big-endian form of s, A, B and S, and PAD
  only in k and u. The client always draws a full-length A. If the receiver's salt starts with a
  0x00 byte, pair_ap strips it in x and M1, and so does this client. If `ap-hap` instead hashes
  the raw 16 bytes, pairing fails about 1 time in 256. That is a real interop question, so the
  check is kept deliberately.
- `ct` 4 for AAC-LC is what iOS is known to send, but shairport-sync ignores `ct`. `audioFormat`
  is the field receivers actually use.
