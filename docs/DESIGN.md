# AirPlay 2 receiver for hassmic: design

A hassmic plugin, written in Rust, that makes an Echo an AirPlay 2 receiver: listed in Apple's AirPlay picker,
playing buffered (type 103, AAC-LC / ALAC) and realtime (type 96, ALAC) streams, synchronised to the sender's PTP
clock so it plays in step with HomePods. The same core also runs as a plain Linux program (`standalone`) on a
Raspberry Pi or any Linux box, so the protocol can be tested from a Mac before an Echo is involved.

Licence: MIT. Nothing is copied from GPL code (nqptp is GPL-2.0-only: read it to understand behaviour, write our own).
shairport-sync (MIT-style) and pair_ap (MIT) are the behaviour reference; reimplement in Rust, cite where useful.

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

## Layout (`rust/`)

| File | Owner | What |
|---|---|---|
| `src/lib.rs` | skeleton | module list |
| `src/host.rs` | skeleton (binding) | `Host` trait, `HostError`, `MusicState`, `MusicCmd`, `UdpSock` |
| `src/hassmic/client.rs`, `sys.rs` | A | template client + net.listen, net.announce, net.ptp, net.udp, audio.volume, NET, fd watching |
| `src/hosts/hassmic.rs`, `src/main.rs`, `manifest.json` | A | `Host` over the client; the plugin's `main` |
| `src/crypto/{tlv8,srp,pairing,channel}.rs` | B | HAP pairing (transient + normal setup, verify), HKDF, encrypted RTSP channel |
| `src/rtsp.rs`, `src/info.rs` | C | RTSP parse/serialise; device identity, features, TXT records, `/info` plist |
| `src/ptp.rs` | D | PTP follower (master clock offset), pure logic |
| `src/audio/{rtp,decoder,player}.rs` | E | RTP + decrypt, AAC/ALAC decode (symphonia), buffer + sync + output scheduler |
| `src/hosts/standalone.rs`, `src/bin/standalone.rs` | F | `Host` on real Linux sockets, mDNS (mdns-sd), audio to `aplay`/stdout |
| `src/receiver.rs`, `src/session.rs` | G | the AirPlay engine: connections, RTSP handlers, SETUP, streams, glue |
| `tests/sender.rs` (+ helpers) | H | a fake Apple sender: pairs, SETUPs, sends encrypted AAC, a fake PTP master; asserts PCM out |

## The `Host` trait (binding; see `src/host.rs`)

All times are `CLOCK_MONOTONIC`. Fds a `Host` returns are owned by the caller (wrap in `OwnedFd`), already
non-blocking. `watch(fd)` makes the loop call `Receiver::readable(fd)` when it has data.

## The engine's event interface (binding; `src/receiver.rs`)

```rust
pub struct Config { pub name: String, pub volume_mode: VolumeMode, pub latency_offset_ms: i32,
                    pub rtsp_entry: u8, pub event_entry: u8, pub data_entry: u8,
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

### B: `crypto`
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

### C: `rtsp`, `info`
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

### D: `ptp`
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

### E: `audio`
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

### F: `standalone`
`StandaloneHost` implements `Host` on Linux: `listen` binds real TCP ports (entry 0 = `--port`, default 7000; others
ephemeral), `ptp_open` binds UDP 319/320 (needs root or `CAP_NET_BIND_SERVICE`), `announce` via the `mdns-sd`
crate on the chosen interface, `music_open` spawns `aplay -q -t raw -f S16_LE -r R -c C` (or `--out stdout|null`)
and reports `MUSIC_POS` itself from the frames written minus a fixed latency, storage in a directory.
Its own poll loop drives `Receiver` exactly as hassmic's client does.

## Manifest (capabilities)

`net.listen` 3 (RTSP, event, buffered data), `net.udp` 2 (realtime data, realtime control), `net.announce`
`[_airplay._tcp on listen 0, _raop._tcp on listen 0]`, `net.ptp`, `audio.music`, `audio.volume`, `storage` 16.
Settings: `name` (text, empty = the Echo's name), `volume` (select: Echo volume / Software / Ignore), `latency`
(int ms, -500..500, default 0).

## Open questions the Pi test answers

1. Does a Mac/iPhone follow the SRV port for AirPlay 2, or insist on 7000? (`standalone --port 28940`.)
2. Does a pure-listening PTP follower (no Delay_Req) stay in sync with HomePods within a few ms?
