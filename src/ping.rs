//! A single ICMP echo, using an unprivileged socket where the system allows it.

use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

const ATTEMPTS: u16 = 3;
const TIMEOUT: Duration = Duration::from_secs(2);

/// Sends up to three echoes to `target`, optionally from a specific IPv6 address.
pub fn ping(target: IpAddr, source: Option<Ipv6Addr>) -> io::Result<()> {
    let mut result = Ok(());
    for sequence in 0..ATTEMPTS {
        result = echo(target, source, sequence);
        match &result {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            _ => break,
        }
    }
    result
}

fn echo(target: IpAddr, source: Option<Ipv6Addr>, sequence: u16) -> io::Result<()> {
    let (family, protocol, request, reply) = match target {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP, 8, 0),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6, 128, 129),
    };
    let (socket, raw) = open(family, protocol)?;
    if let Some(source) = source {
        with_sockaddr(source.into(), |address, size| unsafe {
            libc::bind(socket.as_raw_fd(), address, size)
        })?;
    }

    // The kernel rewrites the identifier on unprivileged sockets, so replies are matched by payload.
    let mut nonce = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let mut packet = vec![request, 0, 0, 0, 0, 0];
    packet.extend(sequence.to_be_bytes());
    packet.extend(nonce);
    if target.is_ipv4() {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    with_sockaddr(target, |address, size| unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            address,
            size,
        ) as i32
    })?;

    let deadline = Instant::now() + TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut poll = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        match unsafe { libc::poll(&mut poll, 1, left.as_millis() as i32) } {
            0 => return Err(io::Error::new(io::ErrorKind::TimedOut, "no reply")),
            n if n < 0 => return Err(io::Error::last_os_error()),
            _ => {}
        }
        let mut buffer = [0u8; 1500];
        let size = unsafe { libc::recv(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut answer = &buffer[..size as usize];
        if raw && target.is_ipv4() {
            // Raw IPv4 sockets include the IP header.
            let header = usize::from(answer.first().copied().unwrap_or(0) & 0xF) * 4;
            answer = answer.get(header..).unwrap_or(&[]);
        }
        if answer.first() == Some(&reply) && answer.get(8..24) == Some(&nonce[..]) {
            return Ok(());
        }
    }
}

/// Some distributions disable unprivileged ping. Then CAP_NET_RAW is needed.
fn open(family: i32, protocol: i32) -> io::Result<(OwnedFd, bool)> {
    for (kind, raw) in [(libc::SOCK_DGRAM, false), (libc::SOCK_RAW, true)] {
        let fd = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, protocol) };
        if fd >= 0 {
            return Ok((unsafe { OwnedFd::from_raw_fd(fd) }, raw));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::PermissionDenied {
            return Err(error);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "not allowed to ping: grant CAP_NET_RAW",
    ))
}

fn with_sockaddr(ip: IpAddr, call: impl FnOnce(*const libc::sockaddr, libc::socklen_t) -> i32) -> io::Result<()> {
    let mut storage = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let size = match SocketAddr::new(ip, 0) {
        SocketAddr::V4(v4) => {
            let address = unsafe { &mut *storage.as_mut_ptr().cast::<libc::sockaddr_in>() };
            address.sin_family = libc::AF_INET as _;
            address.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            let address = unsafe { &mut *storage.as_mut_ptr().cast::<libc::sockaddr_in6>() };
            address.sin6_family = libc::AF_INET6 as _;
            address.sin6_addr.s6_addr = v6.ip().octets();
            size_of::<libc::sockaddr_in6>()
        }
    };
    if call(storage.as_ptr().cast(), size as libc::socklen_t) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn checksum(packet: &[u8]) -> u16 {
    let mut sum: u32 = packet
        .chunks(2)
        .map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    #[test]
    fn checksum_of_a_checksummed_packet_is_zero() {
        let mut packet = [8, 0, 0, 0, 0x12, 0x34, 0, 1, 0xAB, 0xCD, 0xEF];
        let sum = super::checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(super::checksum(&packet), 0);
    }
}
