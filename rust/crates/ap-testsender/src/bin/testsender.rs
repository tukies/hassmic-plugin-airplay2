//! `testsender HOST:PORT [options]`: run one fake-iPhone session against a receiver.
//! `testsender analyze FILE.raw [--rate 44100] [--channels 2] [--freq 1000]`: check captured PCM.

use ap_testsender::tone;
use ap_testsender::{run_session, SenderOptions};
use std::net::ToSocketAddrs;
use std::process::ExitCode;

const USAGE: &str = "usage:
  testsender HOST:PORT [--pin 3939] [--secs 3] [--ptp-event-port 319] [--ptp-general-port 320]
             [--no-ptp] [--offset-ns N] [--clock-id HEX] [--sender-ip IP] [--aac FILE.adts]
             [--anchor-delay-ms 1000] [--lead-ms 1500] [--warmup-ms 1500] [--tail-ms 500]
             [--volume DB|none] [--no-feedback] [--title T] [--artist A] [--album A]
             [--artwork-bytes N] [--no-now-playing] [--dmap] [-v]
  testsender analyze FILE.raw [--rate 44100] [--channels 2] [--freq 1000] [--min-secs 1]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("analyze") => analyze(args.get(1..).unwrap_or(&[])),
        Some("-h") | Some("--help") | None => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(_) => send(&args),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("testsender: {e}");
            ExitCode::FAILURE
        }
    }
}

fn value<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a str, String> {
    it.next().map(String::as_str).ok_or_else(|| format!("{flag} needs a value"))
}

fn num<T: std::str::FromStr>(s: &str, flag: &str) -> Result<T, String> {
    s.parse::<T>().map_err(|_| format!("{flag}: bad value {s:?}"))
}

fn send(args: &[String]) -> Result<(), String> {
    let mut it = args.iter();
    let target = it.next().ok_or(USAGE)?;
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("{target}: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("{target}: no IPv4 address"))?;
    let mut o = SenderOptions::new(addr);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pin" => o.pin = value(&mut it, a)?.to_string(),
            "--secs" => o.audio_secs = num(value(&mut it, a)?, a)?,
            "--ptp-event-port" => o.ptp_event_port = num(value(&mut it, a)?, a)?,
            "--ptp-general-port" => o.ptp_general_port = num(value(&mut it, a)?, a)?,
            "--no-ptp" => o.ptp = false,
            "--offset-ns" => o.clock_offset_ns = num(value(&mut it, a)?, a)?,
            "--clock-id" => {
                let v = value(&mut it, a)?;
                o.clock_id = Some(u64::from_str_radix(v.trim_start_matches("0x"), 16).map_err(|_| format!("{a}: bad hex {v:?}"))?);
            }
            "--sender-ip" => o.sender_ip = Some(num(value(&mut it, a)?, a)?),
            "--aac" => {
                let p = value(&mut it, a)?;
                o.aac_adts = Some(std::fs::read(p).map_err(|e| format!("{p}: {e}"))?);
            }
            "--anchor-delay-ms" => o.anchor_delay_ms = num(value(&mut it, a)?, a)?,
            "--lead-ms" => o.lead_ms = num(value(&mut it, a)?, a)?,
            "--warmup-ms" => o.ptp_warmup_ms = num(value(&mut it, a)?, a)?,
            "--tail-ms" => o.tail_ms = num(value(&mut it, a)?, a)?,
            "--volume" => {
                let v = value(&mut it, a)?;
                o.volume_db = if v == "none" { None } else { Some(num(v, a)?) };
            }
            "--no-feedback" => o.feedback = false,
            "--title" => o.now_playing.get_or_insert_with(Default::default).title = value(&mut it, a)?.to_string(),
            "--artist" => o.now_playing.get_or_insert_with(Default::default).artist = value(&mut it, a)?.to_string(),
            "--album" => o.now_playing.get_or_insert_with(Default::default).album = value(&mut it, a)?.to_string(),
            "--artwork-bytes" => o.now_playing.get_or_insert_with(Default::default).artwork_bytes = num(value(&mut it, a)?, a)?,
            "--no-now-playing" => o.now_playing = None,
            "--dmap" => o.now_playing_dmap = true,
            "-v" | "--verbose" => o.verbose = true,
            other => return Err(format!("unknown option {other:?}\n{USAGE}")),
        }
    }
    let rep = run_session(&o)?;
    println!("{rep:#?}");
    Ok(())
}

fn analyze(args: &[String]) -> Result<(), String> {
    let mut it = args.iter();
    let path = it.next().ok_or(USAGE)?;
    let (mut rate, mut channels, mut freq, mut min_secs) = (44100u32, 2usize, 1000.0f64, 1.0f64);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rate" => rate = num(value(&mut it, a)?, a)?,
            "--channels" => channels = num(value(&mut it, a)?, a)?,
            "--freq" => freq = num(value(&mut it, a)?, a)?,
            "--min-secs" => min_secs = num(value(&mut it, a)?, a)?,
            other => return Err(format!("unknown option {other:?}\n{USAGE}")),
        }
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let r = tone::analyze(&tone::s16le_to_i16(&bytes), channels, rate, freq);
    println!("{r:#?}");
    let min_frames = (min_secs * rate as f64) as usize;
    if r.looks_like(freq, min_frames) {
        println!("OK: {freq} Hz tone, {:.2} s audible", r.audible_frames as f64 / rate as f64);
        Ok(())
    } else {
        Err(format!("the capture does not look like a {freq} Hz tone of at least {min_secs} s"))
    }
}
