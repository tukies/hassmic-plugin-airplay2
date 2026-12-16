# AirPlay 2 receiver for hassmic: design

A hassmic plugin, written in Rust, that makes an Echo an AirPlay 2 receiver: listed in Apple's AirPlay picker,
playing buffered (type 103, AAC-LC / ALAC) and realtime (type 96, ALAC) streams, synchronised to the sender's PTP
clock so it can play in step with other AirPlay 2 speakers (tested grouped with a Mac; HomePods not yet tested). The same core also runs as a plain Linux program (`standalone`) on a
Raspberry Pi or any Linux box, so the protocol can be tested from a Mac before an Echo is involved.

Licence: MIT. No GPL code is copied: nqptp (GPL-2.0-only) was read only to understand its behaviour.
shairport-sync (MIT-style) and pair_ap (MIT) are the behaviour references; the Rust is a reimplementation, and the
module docs cite them where useful.

## Constraints (hassmic's sandbox)

- Static armv7 musl binary (`armv7-unknown-linux-musleabihf`, rust-lld, `crt-static`), `panic = "abort"`.
  **A panic kills the plugin**: no `unwrap`/indexing that untrusted network input can reach. Parse defensively.
- No files, no socket creation (`socket`, `bind`, `connect`, `accept`, `sendmsg` refused). Sockets come from hassmic
  (fd passing over the control socket). `sendto` with an address is refused: UDP goes out via `send` on a socket
  whose peer hassmic fixed (`UDP_PEER`), or via hassmic (`SENDTO`, `PTP_SEND`).
- setsockopt only SO_KEEPALIVE/SO_RCVBUF/SO_SNDBUF/TCP_NODELAY/TCP_KEEPIDLE/INTVL/CNT/IP_TOS. `F_SETFL` and `FIONBIO`
  refused: sockets arrive non-blocking; never try to change that. No `select` (use `poll`).
- Threads allowed (manifest `threads`), but the core is **single-threaded and event-driven**: simpler and enough.
- One control-socket loop (`hassmic/client.rs`) calls the core's event methods; requests to hassmic go through
  the `Host` trait.

## Layout as planned (`rust/`)

The plan the code was written to. It became a workspace of crates: see "As built" below for where each part lives.

| File | What |
|---|---|
| `src/lib.rs` | module list |
| `src/host.rs` | `Host` trait, `HostError`, `MusicState`, `MusicCmd`, `UdpSock` |
| `src/hassmic/client.rs`, `sys.rs` | template client + net.listen, net.announce, net.ptp, net.udp, audio.volume, NET, fd watching |
| `src/hosts/hassmic.rs`, `src/main.rs`, `manifest.json` | `Host` over the client; the plugin's `main` |
| `src/crypto/{tlv8,srp,pairing,channel}.rs` | HAP pairing (transient + normal setup, verify), HKDF, encrypted RTSP channel |
| `src/rtsp.rs`, `src/info.rs` | RTSP parse/serialise; device identity, features, TXT records, `/info` plist |
| `src/ptp.rs` | PTP follower (master clock offset), pure logic |
| `src/audio/{rtp,decoder,player}.rs` | RTP + decrypt, AAC/ALAC decode (symphonia), buffer + sync + output scheduler |
| `src/hosts/standalone.rs`, `src/bin/standalone.rs` | `Host` on real Linux sockets, mDNS (mdns-sd), audio to `aplay`/stdout |
| `src/receiver.rs`, `src/session.rs` | the AirPlay engine: connections, RTSP handlers, SETUP, streams, glue |
| `tests/sender.rs` (+ helpers) | a fake Apple sender: pairs, SETUPs, sends encrypted AAC, a fake PTP master; asserts PCM out |

## The `Host` trait (binding; see `src/host.rs`)

All times are `CLOCK_MONOTONIC`. Fds a `Host` returns are owned by the caller (wrap in `OwnedFd`), already
non-blocking. `watch(fd)` makes the loop call `Receiver::readable(fd)` when it has data.

## The engine's event interface (binding; `src/receiver.rs`)

```rust
pub struct Config { pub name: String, pub volume_mode: VolumeMode, pub latency_offset_ms: i32,
                    pub rtsp_entry: u8, pub event_entry: u8, pub data_entry: u8,
                    pub rc_entry: Option<u8>,   // added: remote-control-only sessions' port (see "As built")
                    pub rt_data_udp: u8, pub rt_control_udp: u8 }
pub enum VolumeMode { Device, Software, Ignore }
impl Receiver {
    pub fn new(cfg: Config) -> Self;
    pub fn start(&mut self, h: &mut dyn Host);          // after READY: load/make identity, listen, ptp_open, announce
    pub fn config(&mut self, h: &mut dyn Host, cfg: Config);
    pub fn tick(&mut self, h: &mut dyn Host);           // about once a second
    pub fn accepted(&mut self, h: &mut dyn Host, entry: u8, fd: OwnedFd, peer: SocketAddrV4);
    pub fn readable(&mut self, h: &mut dyn Host, fd: RawFd);
    pub fn music_writable(&mut self, h: &mut dyn Host, fd: RawFd);
    pub fn music_pos(&mut self, h: &mut dyn Host, frames: u64, at_us: u64, queued_us: u32);
    pub fn music_cmd(&mut self, h: &mut dyn Host, cmd: MusicCmd);
    pub fn volume(&mut self, h: &mut dyn Host, percent: u8);
    pub fn net(&mut self, h: &mut dyn Host, addr: Ipv4Addr, mask: Ipv4Addr, up: bool);
    pub fn stop(&mut self, h: &mut dyn Host);
    pub fn next_wakeup_us(&self) -> Option<u64>;         // CLOCK_MONOTONIC µs the loop should wake by (or None)
}
```

## Module interfaces (binding signatures; internals free)

### `crypto` (now `ap-hap`)
```rust
// tlv8.rs
pub fn decode(b: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, Tlv8Error>;   // joins fragmented items
pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8>;                     // fragments >255
pub fn get(items: &[(u8, Vec<u8>)], t: u8) -> Option<&[u8]>;
// pairing.rs
pub struct Identity { pub device_id: String /* "AA:BB:CC:DD:EE:FF" */, pub pi: String /* UUID */, /* ed25519 key */ }
impl Identity { pub fn generate() -> Self; pub fn to_bytes(&self) -> Vec<u8>; pub fn from_bytes(b: &[u8]) -> Option<Self>;
                pub fn public_key(&self) -> [u8; 32]; pub fn sign(&self, m: &[u8]) -> [u8; 64]; }
pub enum PairOutcome { Continue, Done { shared_secret: Vec<u8>, transient: bool } }
pub struct PairSetup;  impl PairSetup  { pub fn new() -> Self;
    pub fn handle(&mut self, id: &Identity, body: &[u8]) -> Result<(Vec<u8>, PairOutcome), PairError>; }
pub struct PairVerify; impl PairVerify { pub fn new() -> Self;
    pub fn handle(&mut self, id: &Identity, body: &[u8]) -> Result<(Vec<u8>, PairOutcome), PairError>; }
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32];
// channel.rs: HAP framing over RTSP after pairing: u16 LE length (AAD) | ciphertext | 16-byte tag, ≤1024 plain per frame,
// nonce = 4 zero bytes ‖ u64 LE counter per direction. Keys: HKDF-SHA512(shared, "Control-Salt",
// "Control-Read-Encryption-Key") reads what the sender wrote; "...Write..." encrypts ours.
pub struct SecureChannel; impl SecureChannel {
    pub fn new(shared_secret: &[u8]) -> Self;
    pub fn decrypt(&mut self, input: &mut Vec<u8>) -> Result<Vec<u8>, ChannelError>;  // drains whole frames from input
    pub fn encrypt(&mut self, plain: &[u8]) -> Vec<u8>; }
```

### `rtsp`, `info` (now `ap-proto`)
```rust
pub struct Request { pub method: String, pub path: String, pub protocol: String, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Request { pub fn header(&self, name: &str) -> Option<&str>; /* case-insensitive */ pub fn cseq(&self) -> Option<&str>; }
pub enum Parse { Incomplete, Done(Request, usize), Error(String) }
pub fn parse_request(buf: &[u8]) -> Parse;                          // RTSP/1.0 and HTTP/1.1; Content-Length bodies; caps sizes
pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Response { pub fn new(status: u16) -> Self; pub fn header(self, k: &str, v: &str) -> Self;
                pub fn body(self, content_type: &str, b: Vec<u8>) -> Self; pub fn encode(&self, protocol: &str, cseq: Option<&str>) -> Vec<u8>; }
// info.rs
pub struct DeviceInfo { pub name: String, pub device_id: String, pub pi: String, pub pk: [u8; 32], pub port: u16,
                        pub gid: Option<String>, pub is_group_leader: bool, pub group_contains_leader: bool, pub model: String }
pub const FEATURES: u64;                                             // shairport-sync's AirPlay 2 mask, exactly
pub fn airplay_txt(d: &DeviceInfo) -> Vec<String>;
pub fn raop_txt(d: &DeviceInfo) -> Vec<String>;
pub fn raop_instance_name(d: &DeviceInfo) -> String;                 // "AABBCCDDEEFF@Name"
pub fn info_plist(d: &DeviceInfo) -> Vec<u8>;                        // binary plist for GET /info
```

### `ptp` (now `ap-ptp`)
```rust
pub struct Outgoing { pub from_port: u16, pub to: Ipv4Addr, pub port: u16, pub data: Vec<u8> }
pub struct PtpClock;  impl PtpClock {
    pub fn new(own_clock_id: u64) -> Self;
    pub fn set_peers(&mut self, peers: &[Ipv4Addr]) -> Vec<Outgoing>;   // SETPEERS / SETPEERSX (IPv4 only)
    pub fn on_packet(&mut self, port: u16, from: Ipv4Addr, data: &[u8], rx_local_ns: u64) -> Vec<Outgoing>;
    pub fn on_tick(&mut self, now_local_ns: u64) -> Vec<Outgoing>;
    pub fn master(&self) -> Option<Master>;                              // Master { clock_id: u64, offset_ns: i64 /* master - local */, last_update_local_ns: u64 }
    pub fn local_to_master(&self, local_ns: u64) -> Option<u64>;
    pub fn master_to_local(&self, master_ns: u64) -> Option<u64>; }
```
Outgoing sends are rate-limited by hassmic to 20/s: never exceed ~10/s.

### `audio` (now `ap-audio`)
```rust
// rtp.rs
pub struct RtpHeader { pub seq: u16, pub timestamp: u32, pub ssrc: u32, pub payload_type: u8, pub marker: bool }
pub fn parse_rtp(b: &[u8]) -> Option<(RtpHeader, &[u8])>;
pub fn decrypt_buffered(key: &[u8; 32], packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)>;  // AP2 type 103 ChaCha20-Poly1305
pub fn decrypt_realtime(key: &[u8; 32], packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)>;  // AP2 type 96
// decoder.rs
pub enum CodecKind { Alac, AacLc, AacEld, Pcm }
pub struct AudioFormat { pub codec: CodecKind, pub sample_rate: u32, pub channels: u8, pub frames_per_packet: u32 }
pub fn format_from_setup(ct: u64, audio_format: Option<u64>, spf: Option<u64>, sr: Option<u64>) -> Option<AudioFormat>;
pub struct Decoder; impl Decoder { pub fn new(f: &AudioFormat) -> Result<Self, String>;
    pub fn decode(&mut self, au: &[u8], out: &mut Vec<i16>) -> Result<usize, String>; }  // interleaved s16, returns frames
// player.rs
pub struct Anchor { pub rtp: u32, pub network_ns: u64 /* master clock */, pub clock_id: u64 }
pub struct Player; impl Player {
    pub fn new(sample_rate: u32, channels: u8) -> Self;
    pub fn push(&mut self, rtp: u32, pcm: Vec<i16>);                        // decoded frames for timestamp rtp
    pub fn set_anchor(&mut self, a: Option<Anchor>, playing: bool);         // SETRATEANCHORTIME
    pub fn flush(&mut self, until_rtp: Option<u32>);                        // FLUSH/FLUSHBUFFERED
    pub fn on_pos(&mut self, frames: u64, at_us: u64, queued_us: u32);      // MUSIC_POS
    pub fn set_latency_offset_us(&mut self, us: i64);
    pub fn set_gain(&mut self, g: f32);                                     // software volume
    pub fn fill(&mut self, now_local_us: u64, m2l: &dyn Fn(u64) -> Option<u64>, out: &mut Vec<i16>, max_frames: usize) -> usize;
    pub fn buffered_frames(&self) -> usize;
}
```
Sync: frame `rtp` plays at local time `m2l(a.network_ns + (rtp - a.rtp) * 1e9 / rate) + latency_offset`. The next
frame written plays at `at + (written - frames) / rate` (MUSIC_POS); the difference is corrected by inserting or
dropping single frames (drift), or silence/skip for large errors (start, after a flush). Before the first MUSIC_POS
the queued estimate is `queued_us`.

### `standalone` (now `ap-standalone`)
`StandaloneHost` implements `Host` on Linux: `listen` binds real TCP ports (entry 0 = `--port`, default 7000; others
ephemeral), `ptp_open` binds UDP 319/320 (needs root or `CAP_NET_BIND_SERVICE`), `announce` via the `mdns-sd`
crate on the chosen interface, `music_open` spawns `aplay -q -t raw -f S16_LE -r R -c C` (or `--out stdout|null`)
and reports `MUSIC_POS` itself from the frames written minus a fixed latency, storage in a directory.
Its own poll loop drives `Receiver` exactly as hassmic's client does.

## Manifest (capabilities)

`net.listen` 4 (RTSP, event, buffered data, remote-control sessions), `net.udp` 2 (realtime data, realtime control), `net.announce`
`[_airplay._tcp on listen 0, _raop._tcp on listen 0]`, `net.ptp`, `audio.music`, `audio.volume`, `storage` 16.
Settings: `name` (text, empty = the Echo's name), `volume` (select: Echo volume / Software / Ignore), `latency`
(int ms, -500..500, default 0).

## Open questions the Pi test answers

1. Does a Mac/iPhone follow the SRV port for AirPlay 2, or insist on 7000? (`standalone --port 28940`.)
   **Answered:** it follows the SRV port; an iPhone played on 28940.
2. Does a pure-listening PTP follower (no Delay_Req) stay in sync with HomePods within a few ms?
   **Open:** grouping with a Mac works (the receiver follows the Mac's clock); no HomePod has been tested.

## As built (2026-12)

The layout above became a workspace of crates (`rust/crates/*`), with the same interfaces:

| Design | Crate |
|---|---|
| `src/host.rs` | `ap-host` |
| `src/hassmic/*`, `src/hosts/hassmic.rs` | `ap-hassmic` (`src/main.rs` is the plugin) |
| `src/crypto/*` | `ap-hap` |
| `src/rtsp.rs`, `src/info.rs` | `ap-proto` (`rtsp`, `info`, `plist_util`) |
| `src/ptp.rs` | `ap-ptp` |
| `src/audio/*` | `ap-audio` |
| `src/hosts/standalone.rs` | `ap-standalone` (`src/bin/standalone.rs` is the program) |
| `src/receiver.rs`, `src/session.rs` | `ap-receiver` (`receiver`, `session`, `stream`, `volume`) |
| `tests/sender.rs` | `ap-testsender`; the end-to-end test is `ap-receiver/tests/e2e.rs` |

Additions to the binding interfaces, each in its crate's docs: `PairOutcome::{Paired, AuthFailed}`,
`SecureChannel::events/data_stream` (the event connection's keys); `DeviceInfo`'s extra fields (build it with
`DeviceInfo::new`); `AudioFormat::bit_depth`, `Player::forget_position` (the output stalled while paused);
`PtpClock::master_to_local_for` (an anchor on a previous grandmaster's timeline); the hassmic client's
`Plugin::started` and `wakeup` (`Receiver::start` runs after READY; `next_wakeup_us` is honoured); the standalone
host's `Event::Wakeup`. `Config` and the `Receiver` methods are as above, plus read-only helpers (`device_id`,
`rtsp_port`, `session_active`) and `remote_command`.

How the engine answers each request, and where it differs from shairport-sync, is in `ap-receiver`'s module docs:
encryption after pair-verify as HAP has it, MediaRemote commands on the event connection for the Echo's
pause/next/previous (airplay-esp32's finding), and a bounded decoded buffer with TCP back-pressure instead of
shairport-sync's 8 MB raw buffer.

Revisions after review (2026-12):

- **Ports.** shairport-sync binds ports for each session; hassmic gives a plugin at most four `net.listen` entries.
  PTP sessions share entry 1 for their event connection; remote-control-only sessions (a Mac or iPhone opens one
  beside its PTP session) get entry 3 (`Config::rc_entry`) for theirs, and for the data connection of a type-130
  stream SETUP that has a `seed` (`dataPort`, given once a session, as rtsp.c:3006-3063; the connection is held
  open and never read, as shairport-sync holds its). An event connection goes to the oldest session of its address
  still waiting on that port (3 s); one session has one, and the principal's is never the one evicted.
- **Readiness and takeover.** Announce only after the configured TCP listeners, both realtime sockets and
  both PTP sockets open. Retry missing ports with exponential backoff capped at 30 s. A PTP SETUP on a cached
  route receives 503 while a port is missing. Check the stream key, format, ports and realtime decoder before
  transferring playback. An auxiliary control stream leaves ownership alone.
- **Lost connections.** A new local address ends the old sessions and discards their clock estimates. A link
  outage has a 5 s grace period if the same address returns. Without a TCP close, release an unpaused stream
  after 120 s without a request from its owner, audio packets, buffered frames or a selected PTP master.
  Clock holdover can extend that interval. A pause on either side suspends this check.
- **The output (hassmic's music stream).** Opened at the stream SETUP, PLAYING, silence until the anchor. A next
  stream of the same rate and channels goes on in the open output (MUSIC_POS frames offset by what was written
  before); after a TEARDOWN of the streams while it plays the output stays open 5 s writing silence for that.
  hassmic's PAUSE says PAUSED at once. The sender's rate 0 and an immediate FLUSHBUFFERED (a pause, a seek, a skip)
  silence the player at once, but the output goes on PLAYING, writing silence, for 3 s (`SENDER_PAUSE_GRACE_US`)
  before it says PAUSED: play back within it goes on in the same output. hassmic drops what it reads while the stream
  is not PLAYING and MUSIC_POS does not count it, so playing again after PAUSED opens the output anew (MUSIC_CLOSE,
  MUSIC_OPEN: both sides count from 0; BUSY while hassmic ends the stream before is retried in 150 ms), and hassmic
  allows ten opens a minute (plugin.c `MOPEN_MINUTE`, successful opens only). Saying PAUSED at once made every seek,
  skip and pause cost an open, and the eleventh in a minute left the speaker silent until the minute was over. The
  receiver counts its own opens: past the grace the output still goes on (silence) while fewer than three are left,
  and says PAUSED once one is free again; LIMIT is retried when the oldest open is a minute old. An output that ends
  before its first MUSIC_POS gets up to two retries per stream. Ignore a position beyond the frames produced
  by the current output. A new stream, rate 0 to 1 or a marked realtime restart after rate 0 lifts hassmic's
  pause. When another source takes the speaker (EPIPE
  after the output played) the receiver says PAUSED, asks the sender to pause and does not take it back until the
  sender or hassmic plays again. The standalone host now drops what is written while not PLAYING, as hassmic does.
- **Realtime streams after rate 0.** shairport-sync never stops a realtime stream on rate 0 (it only resets the
  anchor until the next sync packet). Here rate 0 pauses one as it pauses a buffered stream, but the stream plays
  again on rate 1, on a sync packet marked as the first after a (re)start, or when packets sealed with its key still
  come more than 2.5 s (more than the realtime latency) after the pause: a sender that pauses a realtime stream and
  never says rate 1 again does not leave the speaker silent.
- **No sound.** When the sender plays (a realtime stream's SETUP, rate 0 to 1) and no decoded frame reaches the
  output for 8 s, one line says why: the stream type and format, packets, decoded, late and undecodable, the frames
  buffered, the anchor's clock and whether it maps to ours, the PTP master, and the output's state and last
  MUSIC_POS. The receiver also logs each stream SETUP's type and a realtime stream's first anchor (issue #2).
- **Experimental cold start.** Before the first PTP master is selected, a single, direct sender can supply a
  provisional offset for audio output. Two observations at least 100 ms apart must agree within 1 ms. The
  estimate lasts only for the first sample window and only for the sender's own timeline. Master selection,
  anchor changes and late-packet decisions still use the normal estimator. Two similarly delayed packets
  can agree even when both arrived late. Check the opening notes and group transitions on real speakers.
- **Timing.** MUSIC_POS is a noisy observation (hassmic's Android boards: +-8 ms): the player fits a least-squares
  line over the last 60 s of positions and takes a step only when two positions 25 ms off agree, or, once the noise
  is known, three in a row past 4 sigma (at least 3 ms); the stream's log line gives the positions' jitter.
  SETRATEANCHORTIME's 64-bit fields are read bit for bit (`plist_util::dict_get_u64_bits`). The anchor moves to a
  new grandmaster's timeline while both lines are known (`receiver::rebase_anchor_clock`); a timeline followed
  before is never mapped through another grandmaster's line. The late-packet check uses the player's anchor, which
  is rebased as it plays. Even a peer still named by the sender loses its timeline mapping after 10 minutes
  without a sample.
- **Volume.** A volume set on the Echo (VOLUME that is not our own set coming back) stands until the sender sets a
  new one; switching the setting to "Echo volume" applies the sender's volume only while a sender plays and set one.
  Ending a session or changing volume mode cancels pending volume commands. A replacement stream in the
  same session preserves a newer local adjustment. Only commands queued on the event channel can count as
  slider echoes.
- **Bounds.** Binary plists are refused if they would grow past 2 MiB once parsed (shared objects are copied for
  each reference). RTSP connections hold at most 64 KiB before they are encrypted, 256 KiB of replies (past 64 KiB
  of replies the connection is not read: back-pressure), and all of them together at most 6 MiB (past it the one
  holding the most goes, never the principal). Log lines are held to 30 a minute (a count of the rest is logged).
  A stand-in identity made without randomness is never stored.
- **Identity per device.** hassmic's "Copy plugins" may copy the plugin's storage to another Echo, and with it the
  identity (`deviceid`, `pi`, the Ed25519 key): two receivers with one identity confuse senders. Beside `identity`
  the receiver keeps `identity.host`, the `Host::fingerprint` of the device it was made on (hassmic: the Echo's node
  name from WELCOME). A stored identity whose fingerprint is another device's is made anew (one log line); one kept
  without a fingerprint (0.1.1 and before) is taken and bound to this device. The fingerprint is written after the
  identity, never before, so a failed write cannot bind a copied identity to this device. A host with no fingerprint
  (the standalone receiver) takes what is stored.

Changes after the first iPhone test (2026-12-09: a real iPhone played to the standalone receiver on a Raspberry Pi 5;
MUSIC_STATE only ever said "AirPlay" by the sender's name):

- **What plays (feature bit 50).** `ap_proto::info::FEATURES` is now shairport-sync 5.6.3's with metadata, its
  default build: 0x0005C340401C4A00 ("0x401C4A00,0x5C340", fex "AEocQEDDBQA"), and `_raop._tcp` carries `md=0,1,2`
  as that build's does (shairport.c:2016-2041, bonjour_strings.c:104-109). Without a metadata bit a sender sends no
  track information at all. With bit 50 it sends it as binary plists in `POST /command` on its RTSP connection
  (`updateMRNowPlayingInfo`, params.type "npi-text"; "replace" starts over, any other policy merges). The receiver
  reads them in place (`ap_proto::bplist`: the cover art they always carry is never copied), keeps what each
  connection said (it may come before the stream SETUP), and shows the principal's title and artist in
  MUSIC_STATE (an update on another connection from the principal's address, such as the sender's remote-control
  connection, goes into the principal's store too, as shairport-sync keeps one store for all, and that connection
  then holds the principal's merged store; another sender's never shows) (the album is kept but hassmic's
  MUSIC_STATE has no field for it). A connection that becomes the principal starts with the newest store of its
  sender's connections; when a session ends, its sender's stores are forgotten, so a later session (on a
  remote-control connection that outlived the first) never starts with the earlier session's track. An update naming another track
  (`UniqueIdentifier`) starts over too, so a new track never shows the old title. Every `/command` is 200, whatever
  its type or body, as shairport-sync answers it; DMAP `SET_PARAMETER` (AirPlay 1's way) is read the same way.
  hassmic's client keeps MUSIC_STATE to five a second (the latest only); the receiver sends it only on change.
- **Bodies too large to keep.** A request whose body is over 1 MiB (cover art can be) is no longer a 400 that ends
  the connection (and with the principal's, the playback): on an encrypted connection its head is read and its
  body skipped as it comes (up to 64 MiB; past that, 400), then POST and SET_PARAMETER are answered 200 (as
  shairport-sync answers them whatever the body) and anything else 413; the connection goes on, answers in order.
  Its now-playing info is then not shown (logged once a time); for a `POST /command` what that connection said
  before is dropped as an empty "replace" drops it, so MUSIC_STATE falls back to "AirPlay" and the sender's name
  rather than keep the previous track's title for the new one.
- **Trace.** `Host::tracing()` and `Host::trace(line)` (default: off, nothing; hassmic keeps the default): one line
  per RTSP request and its answer (connection, encrypted or not, principal, method, path, Content-Type, length, the
  body's plist key names and `type`, the now-playing keys and the cover art's size, the volume as read), connections
  opened and closed, and the event connection's traffic. Never a key, a pairing or FairPlay body, a header but
  Content-Type, a metadata value or a reply body. The trace is not held to the receiver's log budget (the wrapper
  passes it through); the standalone host takes it with `-v` and keeps it to 300 lines a second (the count of
  the rest is said with the next line let through). No `Config` field changed.
- **Volume.** A `volume:` that does not read as a finite number leaves the volume as it was (shairport-sync's atof
  makes it 0 dB, full volume); it is still answered 200.
- **The standalone's file output** is emptied at each MUSIC_OPEN: it holds the stream opened last (after a pause the
  receiver opens the output anew, so what played before the pause is not in it). MUSIC_POS counts what waits in the
  music socket by peeking at it (MSG_PEEK) rather than with FIONREAD: on the Pi, `queued_us` came out longer than
  all that was written less what was heard, an overcount of the socket's bytes (likely a partly read buffer counted
  whole).
