//! Reading and writing the descriptors the host hands over. They arrive non-blocking (hassmic refuses F_SETFL), so
//! every read or write may say "would block". Only read/recv/recvfrom/send (std's TcpStream writes with
//! `send(MSG_NOSIGNAL)`), write and close are used: what hassmic's sandbox allows (sdk/filter.def).

use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Take ownership of a descriptor a `Host` returned (its contract: the caller owns it).
pub(crate) fn owned(fd: RawFd) -> Option<OwnedFd> {
    if fd < 0 {
        return None;
    }
    // SAFETY: ap_host::Host documents that every descriptor it returns is the caller's to own and close; nothing
    // else in the receiver holds this one.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Append what can be read now (at most `max` bytes) to `buf`. Returns the bytes read and whether the peer closed
/// (end of stream or an error).
pub(crate) fn read_available(r: &mut impl Read, buf: &mut Vec<u8>, max: usize) -> (usize, bool) {
    let mut chunk = [0u8; 16 * 1024];
    let mut total = 0usize;
    while total < max {
        let want = chunk.len().min(max - total);
        let Some(dst) = chunk.get_mut(..want) else { break };
        match r.read(dst) {
            Ok(0) => return (total, true),
            Ok(n) => {
                buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                total = total.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return (total, false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (total, true),
        }
    }
    (total, false)
}

/// Write what the socket takes now from the front of `out` and drop it from `out`. `Err` when the connection broke.
pub(crate) fn write_pending(w: &mut impl Write, out: &mut Vec<u8>) -> Result<(), ()> {
    let mut sent = 0usize;
    let mut res = Ok(());
    while sent < out.len() {
        let Some(rest) = out.get(sent..) else { break };
        match w.write(rest) {
            Ok(0) => {
                res = Err(());
                break;
            }
            Ok(n) => sent = sent.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                res = Err(());
                break;
            }
        }
    }
    out.drain(..sent.min(out.len()));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn partial_reads_and_writes() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        let mut out = vec![7u8; 300_000];
        write_pending(&mut a, &mut out).unwrap();
        assert!(!out.is_empty(), "a socket buffer is smaller than 300 kB");
        let mut got = Vec::new();
        let mut total = 0;
        for _ in 0..1000 {
            let (n, closed) = read_available(&mut b, &mut got, 64 * 1024);
            assert!(!closed);
            total += n;
            write_pending(&mut a, &mut out).unwrap();
            if out.is_empty() && n == 0 {
                break;
            }
        }
        assert_eq!(total, 300_000);
        assert!(got.iter().all(|&x| x == 7));
        drop(a);
        let (n, closed) = read_available(&mut b, &mut got, 1024);
        assert_eq!((n, closed), (0, true));
        let mut out = vec![1u8; 10];
        assert!(write_pending(&mut b, &mut out).is_err());
    }
}
