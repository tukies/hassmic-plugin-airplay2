# AirPlay 2 for hassmic

[![build](https://github.com/tukies/hassmic-plugin-airplay2/actions/workflows/build.yml/badge.svg)](https://github.com/tukies/hassmic-plugin-airplay2/actions/workflows/build.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

A native AirPlay 2 receiver, written in Rust, that runs as a [hassmic](https://github.com/Gamer92000/echo-dot-assist)
plugin. An Amazon Echo running hassmic shows up as a speaker in the AirPlay menu of iPhones, iPads and Macs, plays
what they send in time with the sender's clock, and keeps working as a Home Assistant voice satellite. No server,
bridge or extra machine is involved: everything runs on the Echo.

The same engine also builds as `standalone`, a plain Linux or macOS program, so you can try it on a Raspberry Pi or
a PC first.

> **Status: early.** It plays on an Echo Dot (3rd gen) from an iPhone, with track info and volume, and groups with
> a Mac (tested on a Raspberry Pi). How closely an Echo keeps in step with other speakers is not measured yet. See
> [Status](#status).

## Features

- **AirPlay 2 receiver**: transient pairing (no PIN), encrypted control channel, `GET /info`, the two-step `SETUP`.
- **Both stream types**: buffered AAC-LC and ALAC (type 103, what Music and most apps send) and realtime ALAC
  (type 96).
- **Multi-room timing**: follows the group's PTP clock, plays each frame at the time the sender asks for, and corrects
  clock drift one frame at a time, so it can be grouped with other AirPlay 2 speakers.
- **Now playing**: title and artist reach the Echo (feature bit 50, the binary plist `POST /command` updates).
- **Volume**: the sender's volume sets the Echo's volume, scales the samples, or is ignored (a setting).
- **Built for hassmic's sandbox**: one static armv7 binary, no panics reachable from network input, about 48 MiB of
  address space, sockets handed over by hassmic.

## Status

| What | Result |
|---|---|
| iPhone to `standalone` on a Raspberry Pi 5 | Plays cleanly, on RTSP port 7000 and on 28940 (the port range an Echo gives the plugin) |
| iPhone, title and artist, volume, skip, pause | Work; cover art up to the largest sent (about 170 KB) is accepted |
| Grouped with a MacBook | Works: the receiver follows the Mac's clock as the group's master |
| Reference sender against shairport-sync | The built-in test sender plays through real shairport-sync, which cross-checks it |
| On an Echo Dot (3rd gen) | Plays from an iPhone; title and artist, volume (the Echo's own, both ways) and pause work |
| Echo in step with other speakers | **Not measured yet** |
| With a HomePod | **Not tested** (none available) |

## Install on an Echo

You need an Echo running a hassmic that offers the plugin scopes this plugin asks for (`net.listen`, `net.announce`,
`net.ptp`, `net.udp`, all at version 1).

1. Build the package (see [Build](#build)) or download `airplay2-<version>.hmp` from a release.
2. On the Echo's settings page, switch on **Plugins**, choose **Install from file...** and pick the `.hmp` file.
3. Press the Echo's action button to accept.

The Echo then appears in the AirPlay menu under its own name (or the name you set).

### Settings

| Setting | Default | What it does |
|---|---|---|
| Name | empty | The name shown in the AirPlay menu. Empty means the Echo's own name, so each Echo shows its own. Set a name only on the Echo it is for (see below). |
| Volume | Echo volume | **Echo volume**: the sender's volume sets the Echo's. **Software**: the samples are scaled and the Echo's volume stays as it is. **Ignore**: the sender's volume changes nothing. |
| Latency | 0 ms | Added to the output delay (-500 to 500 ms), to line this Echo up with other speakers by ear. |

**Copying the plugin to other Echos.** hassmic's **Copy plugins** copies the settings, and the storage too when you
pick it. Leave **Name** empty before copying, or set it again on each Echo afterwards: a name you set is copied as
it is, and Echos with one name cannot be told apart in the AirPlay menu. The
storage holds the receiver's AirPlay identity (its device ID and pairing keys). Each identity is bound to the Echo
it was made on, by the Echo's node name in Home Assistant, so a copied one is not used: the Echo makes its own on
its next start and logs `the stored identity (...) was made on another device and copied here; making a new one`.
hassmic makes the node name from the Echo's model and Wi-Fi address (`echo-dot-3-5695c4`), so renaming the Echo in
Home Assistant does not change it and the identity stays. Versions up to 0.1.1 did not bind the identity: Echos that
got a copy from one of them keep sharing it after the update. To fix that, remove the plugin from each of those
Echos and install it again (removing it deletes its storage).

### What it asks hassmic for

4 TCP ports (`net.listen`: RTSP, events, buffered audio, remote control), 2 UDP ports (`net.udp`: realtime audio and
its control channel), `_airplay._tcp` and `_raop._tcp` announced by the Echo's mDNS responder, PTP's UDP ports
319/320 (`net.ptp`), the music stream (`audio.music`), the Echo's volume (`audio.volume`) and 16 kB of storage for
its device identity and host fingerprint.

The speaker appears in the AirPlay menu once all configured ports are ready. If another service holds a port,
the receiver retries that port after 1, 2, 4, 8 and 16 seconds, then every 30 seconds. Check the log for the
port number if the speaker stays hidden.

## Try it on a Raspberry Pi or PC

```sh
make standalone                                        # build/standalone-aarch64 (Raspberry Pi 4/5, 64-bit OS)
scp build/standalone-aarch64 pi@raspberrypi.local:
```

On the Pi, stop `shairport-sync` and `nqptp` first (the receiver needs PTP's ports 319/320), then:

```sh
sudo setcap cap_net_bind_service=+ep ./standalone-aarch64   # or run it with sudo
./standalone-aarch64 --name "Pi" --interface eth0 -v
```

Pick "Pi" in the AirPlay menu. Useful options (`--help` lists them all):

| Option | What it does |
|---|---|
| `--port 28940` | Use the RTSP port an Echo would get |
| `--out file:/tmp/airplay.raw` | Write the audio (raw s16le, 44.1 or 48 kHz stereo) instead of playing it. The file is emptied each time the output opens |
| `--volume device --mixer PCM` | Let the sender's volume set an ALSA mixer (the default, `software`, scales the samples) |
| `-v` | One log line per RTSP request and its answer (method, path, body type and size, plist key names, the volume; never keys or metadata values), at most 300 lines a second |

For a 64-bit PC, build `make build/standalone-x86_64` instead.

## Build

Needs Rust (rustup reads `rust/rust-toolchain.toml` and installs Rust 1.100.0 with the three musl targets) and
Python 3. No C compiler: the musl targets link statically with Rust's own musl and `rust-lld`.

```sh
make key                        # once: secrets/author.key (never commit it) and keys/author.pub
make                            # build/airplay2-<version>.hmp: the armv7 plugin, checked, packed and signed
make standalone                 # build/standalone-aarch64
make build/standalone-x86_64    # the same for a 64-bit PC
make unit                       # every test of the workspace (some socket tests run on Linux only)
make arm-unit                   # the hassmic client's tests for armv7, under qemu-arm (Linux)
make release-test               # the release's packing with a throwaway key, and the workflow tests
make index-check                # the plugin index's own checks on the package (INDEX=../hassmic-plugins)
```

## Testing without an iPhone

`ap-testsender` (`rust/crates/ap-testsender`) is a fake iPhone: its own pairing, HAP channel, plists, RTP encryption
and PTP grandmaster. It shares no code with the receiver, so a working session cross-checks the two.

- **In `make unit`**, `rust/crates/ap-receiver/tests/e2e.rs` plays a whole iPhone-like session against the receiver
  on loopback, checks the decoded audio sample for sample and checks that the anchored frame is heard on time.
- **Against `standalone`** on loopback: see
  [rust/crates/ap-testsender/tests/README.md](rust/crates/ap-testsender/tests/README.md).
- **Against shairport-sync** (the `mikebrady/shairport-sync` Docker image, which includes nqptp), two things matter:
  - nqptp drops PTP packets whose source port is not their destination port (319 to 319, 320 to 320), so run
    `testsender` as root (or with `CAP_NET_BIND_SERVICE`) and from another machine than the Docker host.
  - After a failed run, restart the whole container, never nqptp alone inside it: shairport-sync keeps nqptp's stale
    shared memory.

  shairport-sync's pipe backend writes 48 kHz S32_LE in that image; `testsender analyze` reads s16le, so convert
  the file or set the output format to S16_LE.

## How it works

```
iPhone / Mac ──RTSP (HAP-encrypted)──▶ ap-receiver ──▶ ap-audio (decode, schedule) ──▶ hassmic music stream
        └──── PTP (UDP 319/320) ─────▶ ap-ptp (follower) ──┘
```

| Crate | What it does |
|---|---|
| `ap-hap` | HAP pairing (SRP-6a, Ed25519, X25519), HKDF and the encrypted RTSP channel |
| `ap-proto` | RTSP parsing, binary plists, the device's `/info`, features and mDNS TXT records |
| `ap-ptp` | the PTP follower: the group master's clock, estimated from Sync and Follow_Up |
| `ap-audio` | RTP decryption, AAC/ALAC decoding (symphonia), the buffer and the play-out scheduler |
| `ap-receiver` | the AirPlay engine: connections, RTSP handlers, `SETUP`, streams, now playing |
| `ap-host` | the interface between the engine and where it runs (hassmic or plain Linux) |
| `ap-hassmic` | hassmic's plugin protocol, written from `sdk/PROTOCOL.md` |
| `ap-standalone` | the `standalone` program: real sockets, mDNS, ALSA or file output |
| `ap-testsender` | the fake iPhone used by the tests |

The design and the reasoning behind it are in [docs/DESIGN.md](docs/DESIGN.md).

## Known limitations

- **Sync on an Echo is not measured, and HomePods are untested** (see [Status](#status)). On an Echo the receiver
  keeps time using hassmic's MUSIC_POS reports, which are noisy (about +-8 ms); the player fits a line over 60 s of
  them, but how close this gets to other speakers is only known from the Pi.
- **Access control.** Use a trusted network. The receiver supports encrypted AirPlay sessions but does not
  keep a list of Apple Home members. It declines requests to enable Home access control.
- **Echo volume** follows the sender within hassmic's limits (20 changes a minute): a drag moves the Echo every half
  second and its last value lands within about half a second; after much dragging in one minute only where it ends
  is set. Changes made on the Echo are sent to the sender as a volume command, which senders may or may not show.
- **The PTP follower only listens** (no Delay_Req, as nqptp does), so a one-way network delay shows up as a small
  constant offset.
- **Four TCP ports** (hassmic's `net.listen` limit): sessions share the event and remote-control ports, where
  shairport-sync opens new ones for each session.
- **AirPlay 2 only.** AirPlay 1 (RAOP) senders are not supported. FairPlay setup is answered with fixed replies but
  nothing is decrypted, so audio keys sent FairPlay-encrypted cannot be read; AirPlay 2 senders with transient
  pairing do not need that.
- **Now playing**: title and artist only. hassmic's MUSIC_STATE has no field for the album, and cover art is not
  shown. A request body over 1 MiB is skipped, along with that update's track information.
- **Pause**: after the sender pauses, seeks or skips, the Echo's music stream stays open for 3 s, playing silence,
  so play within that goes on in it. After a longer pause the Echo shows paused, and playing again opens the stream
  anew (hassmic drops what a stream writes while it is not playing). hassmic allows ten opens a minute: while fewer
  than three are left, a pause keeps the stream open (silent) until one is free again, so playing again never waits
  for the minute to end.
- **No sound?** When the sender plays and nothing is heard for 8 s, the receiver writes one line to the Echo's log
  (settings page, System, **Log › Show log...**) starting `airplay: no sound`. It names the stream type (realtime or
  buffered), the packets that came and were decoded, the timing anchor, the PTP clock and the music stream's state.
  Put that line, and the `airplay:` lines before it, in a bug report.
- The receiver writes at most 30 log lines a minute (it logs a count of the rest).

## For maintainers

### CI

`.github/workflows/build.yml` runs on every push to `master` and every pull request. It builds the plugin twice in two
folders (the bytes must match), runs `make release-test`, `make unit`, `make arm-unit`, `make notices-check` and the
two standalone builds, and checks `sdk/` against the hassmic commit `sdk/VERSION` names. Rust comes from
`.github/rust.txt`, which pins each toolchain file by its SHA-256 (`tools/rustpin.sh`). Every action is pinned by
commit. CI runs on a self-hosted runner (label `airplay2`); the release job runs on GitHub's hosted runner.

Pull requests from forks run no workflow until a maintainer approves the run (the repository requires approval for
all outside contributors). Read a pull request's changes, `.github/`, the `Makefile` and `tools/` above all, before
approving its run: it runs on the self-hosted runner.

### Releases

A tag `v<version>` (the manifest's `version`, a whole number: the first release is `v1`) runs `.github/workflows/release.yml`. It runs all of `build.yml`,
builds the plugin again and refuses it unless it matches the build job's byte for byte, packs and signs it with your
key (`tools/release.sh`), attests it (`actions/attest-build-provenance`) and publishes `airplay2-<version>.hmp` with
the attestation bundle. `tools/workflow_test.py` checks the release job step for step, and
`tools/workflow_breaks.py` checks that test against broken copies of the workflows: change the job, change the test
with it.

Before the first release:

1. `make key` and commit `keys/author.pub`.
2. In the repository's settings, create an environment `release` (tags `v*` only) with the secret
   `PLUGIN_SIGNING_KEY`, the output of `base64 -w0 secrets/author.key`.

`source` in `manifest.json` must be this repository's address; `tools/release.sh` refuses to release from any other.

**Your key**: an Echo pins the key a plugin was installed with and takes updates only when they are signed by the same
key. Keep `secrets/author.key` and a copy somewhere safe: if it is lost, the plugin can never be updated on Echos that
have it. Never publish it. `make key` refuses to overwrite one.

### Getting listed

The [plugin index](https://github.com/Gamer92000/hassmic-plugins) lists the release asset that `release.yml` built,
attested and published from a tag; it builds nothing itself. `make index-check RELEASED=<the downloaded asset>` runs
the index's checks, verifies the attestation (with `gh`) and prints the `plugins/airplay2.json` entry to propose.

### The SDK

`sdk/` is a copy of hassmic's plugin SDK, never edited here: `make drift` shows where it differs from a hassmic
checkout (`HASSMIC=../echo-dot-assist`) and `make sync` takes it again (and rewrites `sdk/VERSION`). The plugin does
not compile the SDK's C client: `rust/crates/ap-hassmic` speaks the protocol, tested against `sdk/vectors/`.
`sdk/plugcheck.py` (with `sdk/otatool.py`) checks, packs and signs the package.

## Repository layout

| Path | What |
|---|---|
| `rust/` | the Cargo workspace: `src/main.rs` is the plugin, `src/bin/standalone.rs` the standalone program, `crates/ap-*` the engine |
| `manifest.json` | the plugin's manifest: id, version, capabilities, settings |
| `sdk/` | hassmic's plugin SDK, copied by `make sync` |
| `docs/` | the design (`DESIGN.md`) |
| `tools/` | the release script and its tests, the workflow tests, `index-check`, the pinned Rust, the SDK sync |
| `.github/` | CI (`build.yml`), the release (`release.yml`), the pinned Rust toolchain (`rust.txt`) |

## Credits and licences

This project is MIT licensed, copyright 2026 Adrian Tukendorf: see [LICENSE](LICENSE). The package installed on an
Echo carries that file.

- **[hassmic-plugin-template](https://github.com/Gamer92000/hassmic-plugin-template)** by Julian Imhof, under 0BSD
  ([LICENSES/0BSD-hassmic-plugin-template.txt](LICENSES/0BSD-hassmic-plugin-template.txt)). This repository started
  from it: the `Makefile`, the workflows, `.github/rust.txt`, most of `tools/` and the protocol client in
  `rust/crates/ap-hassmic` come from it, adapted.
- **hassmic's SDK** (`sdk/`), by Julian Imhof, under its own MIT licence (`sdk/LICENSE`).
- **[shairport-sync](https://github.com/mikebrady/shairport-sync)** (MIT) is the behaviour reference throughout; the
  module docs cite its files and lines. The fixed FairPlay setup replies in `rust/crates/ap-receiver/src/fairplay.rs`
  are copied from its `rtsp.c`, and its notice is in [LICENSE](LICENSE).
- **[pair_ap](https://github.com/ejurgensen/pair_ap)** (MIT) is the reference for the pairing's SRP hashing
  conventions.
- **[airplay-esp32](https://github.com/Kristian8606/airplay-esp32)** (Apache-2.0): its protocol notes
  (`docs/rtsp-spec.md`) are cited where used, for example the MediaRemote commands on the event connection. No code
  is copied from it.
- **[nqptp](https://github.com/mikebrady/nqptp)** (GPL-2.0) was only read as a behavioural reference for PTP. No nqptp
  code is copied or translated into this project.
- **Rust crates** (`rust/Cargo.lock`) keep their own licences: mostly MIT or Apache-2.0, some BSD-3-Clause, and the
  symphonia AAC/ALAC decoders under MPL-2.0. The notices that the crates linked into the plugin require are at the end
  of [LICENSE](LICENSE); `tools/notices.py` writes them (`make notices`) and CI fails when they are out of date.

AirPlay, iPhone, iPad, Mac and HomePod are trademarks of Apple Inc.; Echo is a trademark of Amazon.com, Inc. This
project is not affiliated with or endorsed by either.
