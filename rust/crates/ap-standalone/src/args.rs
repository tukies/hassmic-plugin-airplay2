//! The standalone program's command line (std::env::args, no clap).

use std::net::Ipv4Addr;
use std::path::PathBuf;

/// where the music goes
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// `aplay -q -t raw -f S16_LE -r R -c C [-D dev]`
    Aplay,
    /// raw s16le to standard output (paced to real time)
    Stdout,
    /// nowhere (paced to real time, as a speaker would take it)
    Null,
    /// raw s16le into a file (paced to real time), emptied at each MUSIC_OPEN: it holds the stream the receiver
    /// opened last (after a pause the receiver opens the output anew, so what played before the pause goes)
    File(PathBuf),
}

/// how the receiver treats the sender's volume (maps onto ap_receiver::VolumeMode)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeChoice {
    Device,
    Software,
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// the name in the AirPlay picker
    pub name: String,
    /// TCP port of listen entry 0 (RTSP); 0: any
    pub port: u16,
    /// the address to announce on (and report as the host's NET); None: every interface
    pub ip: Option<Ipv4Addr>,
    /// the interface to announce on (and take NET from); None: every interface
    pub interface: Option<String>,
    pub out: Output,
    pub alsa_device: Option<String>,
    /// what the output holds beyond what the host sees (the device's own latency); None: 100 for aplay, else 0
    pub output_latency_ms: Option<u32>,
    /// the receiver's latency offset (Config::latency_offset_ms)
    pub latency_ms: i32,
    pub state_dir: PathBuf,
    pub mdns: bool,
    /// the port bound for PTP's 319 / 320 (0: any, for tests)
    pub ptp_event_port: u16,
    pub ptp_general_port: u16,
    /// an ALSA mixer control that volume_set drives with amixer; None: volume is only logged
    pub mixer: Option<String>,
    pub volume: VolumeChoice,
    pub verbose: bool,
}

impl Config {
    pub fn output_latency_us(&self) -> u64 {
        let ms = self.output_latency_ms.unwrap_or(match self.out {
            Output::Aplay => 100,
            _ => 0,
        });
        u64::from(ms) * 1000
    }
}

impl Default for Config {
    fn default() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        Config {
            name: "AirPlay2 Standalone".into(),
            port: 7000,
            ip: None,
            interface: None,
            out: Output::Aplay,
            alsa_device: None,
            output_latency_ms: None,
            latency_ms: 0,
            state_dir: home.join(".airplay2-standalone"),
            mdns: true,
            ptp_event_port: 319,
            ptp_general_port: 320,
            mixer: None,
            volume: VolumeChoice::Software,
            verbose: false,
        }
    }
}

pub const USAGE: &str = "\
usage: standalone [options]
  --name NAME               name in the AirPlay picker (default \"AirPlay2 Standalone\")
  --port N                  RTSP port (default 7000)
  --ip A.B.C.D              announce on this address only
  --interface IF            announce on this interface only (e.g. eth0, wlan0, en0)
  --out aplay|stdout|null|file:PATH   where the audio goes (default aplay; file: raw s16le, emptied each
                            time the output opens, so it holds the last stream: after a pause, only what
                            played since)
  --alsa-device DEV         aplay -D DEV
  --output-latency-ms N     latency of the output beyond the pipe (default 100 for aplay, else 0)
  --latency-ms N            the receiver's latency offset, -500..500 (default 0)
  --volume device|software|ignore     what the sender's volume does (default software)
  --mixer CONTROL           with --volume device: set this ALSA control with amixer
  --state-dir DIR           where identity and pairings live (default ~/.airplay2-standalone)
  --no-mdns                 do not announce
  --ptp-event-port N        bind PTP 319 here instead (tests)
  --ptp-general-port N      bind PTP 320 here instead (tests)
  -v                        verbose: host details, and one line per RTSP request and its answer
  -h, --help";

/// parse the arguments after the program's name; Err(message) for --help or a bad one
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Config, String> {
    let mut c = Config::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => it.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        match key.as_str() {
            "-h" | "--help" => return Err(USAGE.to_string()),
            "-v" | "--verbose" => c.verbose = true,
            "--no-mdns" => c.mdns = false,
            "--name" => {
                let v = value(&key)?;
                if v.is_empty() || v.len() > 63 {
                    return Err("--name: 1 to 63 bytes".into());
                }
                c.name = v;
            }
            "--port" => c.port = num(&key, &value(&key)?)?,
            "--ip" => c.ip = Some(value(&key)?.parse().map_err(|_| "--ip: not an IPv4 address".to_string())?),
            "--interface" => c.interface = Some(value(&key)?),
            "--out" => {
                let v = value(&key)?;
                c.out = match v.as_str() {
                    "aplay" => Output::Aplay,
                    "stdout" | "-" => Output::Stdout,
                    "null" => Output::Null,
                    _ => match v.strip_prefix("file:") {
                        Some(p) if !p.is_empty() => Output::File(PathBuf::from(p)),
                        _ => return Err(format!("--out: aplay, stdout, null or file:PATH, not {v:?}")),
                    },
                }
            }
            "--alsa-device" => c.alsa_device = Some(value(&key)?),
            "--output-latency-ms" => {
                let v: u32 = num(&key, &value(&key)?)?;
                if v > 5000 {
                    return Err("--output-latency-ms: 0 to 5000".into());
                }
                c.output_latency_ms = Some(v);
            }
            "--latency-ms" => {
                let v: i32 = num(&key, &value(&key)?)?;
                if !(-500..=500).contains(&v) {
                    return Err("--latency-ms: -500 to 500".into());
                }
                c.latency_ms = v;
            }
            "--volume" => {
                c.volume = match value(&key)?.as_str() {
                    "device" => VolumeChoice::Device,
                    "software" => VolumeChoice::Software,
                    "ignore" => VolumeChoice::Ignore,
                    v => return Err(format!("--volume: device, software or ignore, not {v:?}")),
                }
            }
            "--mixer" => c.mixer = Some(value(&key)?),
            "--state-dir" => c.state_dir = PathBuf::from(value(&key)?),
            "--ptp-event-port" => c.ptp_event_port = num(&key, &value(&key)?)?,
            "--ptp-general-port" => c.ptp_general_port = num(&key, &value(&key)?)?,
            _ => return Err(format!("unknown option {arg:?}\n{USAGE}")),
        }
    }
    Ok(c)
}

fn num<T: std::str::FromStr>(name: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{name}: not a number in range: {v:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Config, String> {
        parse_args(a.iter().map(|s| s.to_string()))
    }

    #[test]
    fn defaults() {
        let c = p(&[]).unwrap();
        assert_eq!(c.port, 7000);
        assert_eq!(c.out, Output::Aplay);
        assert_eq!(c.ptp_event_port, 319);
        assert_eq!(c.ptp_general_port, 320);
        assert!(c.mdns);
        assert_eq!(c.output_latency_us(), 100_000);
    }

    #[test]
    fn options() {
        let c = p(&[
            "--name", "Kitchen", "--port=28940", "--ip", "192.168.1.5", "--out", "file:/tmp/x.raw",
            "--alsa-device", "hw:1", "--output-latency-ms", "40", "--latency-ms", "-20", "--state-dir", "/s",
            "--no-mdns", "--ptp-event-port", "0", "--ptp-general-port", "0", "-v", "--volume", "device",
            "--mixer", "PCM", "--interface", "eth0",
        ])
        .unwrap();
        assert_eq!(c.name, "Kitchen");
        assert_eq!(c.port, 28940);
        assert_eq!(c.ip, Some(Ipv4Addr::new(192, 168, 1, 5)));
        assert_eq!(c.out, Output::File(PathBuf::from("/tmp/x.raw")));
        assert_eq!(c.alsa_device.as_deref(), Some("hw:1"));
        assert_eq!(c.output_latency_us(), 40_000);
        assert_eq!(c.latency_ms, -20);
        assert_eq!(c.state_dir, PathBuf::from("/s"));
        assert!(!c.mdns && c.verbose);
        assert_eq!((c.ptp_event_port, c.ptp_general_port), (0, 0));
        assert_eq!(c.volume, VolumeChoice::Device);
        assert_eq!(c.mixer.as_deref(), Some("PCM"));
        assert_eq!(c.interface.as_deref(), Some("eth0"));
        assert_eq!(p(&["--out", "null"]).unwrap().output_latency_us(), 0);
    }

    #[test]
    fn bad() {
        assert!(p(&["--port"]).is_err());
        assert!(p(&["--port", "70000"]).is_err());
        assert!(p(&["--out", "speaker"]).is_err());
        assert!(p(&["--latency-ms", "900"]).is_err());
        assert!(p(&["--bogus"]).is_err());
        assert!(p(&["--help"]).is_err());
    }
}
