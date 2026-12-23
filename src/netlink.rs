//! Talks to the kernel's rtnetlink: wakes on network changes and reads routes and addresses.

use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

const MAIN_TABLE: u32 = 254;
const UNICAST: u8 = 1;
const LOWER_UP: u32 = 0x10000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub ip: Ipv6Addr,
    pub interface: u32,
    pub flags: u32,
}

/// Something the kernel reported. Everything else is dropped while parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// An IPv6 address or default route was added, refreshed or removed.
    Ipv6,
    /// An IPv4 default route was added or removed.
    Gateway,
    /// An interface gained or lost its link.
    Link { interface: u32, up: bool },
    /// The kernel dropped messages, so anything may have changed.
    Overrun,
}

pub struct Monitor(OwnedFd);

impl Monitor {
    pub fn open() -> io::Result<Self> {
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_IFADDR | libc::RTMGRP_IPV6_ROUTE;
        socket(groups as u32).map(Monitor)
    }

    /// Sleeps until the kernel reports something, or `timeout` passes. `None` sleeps for good.
    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<Vec<Event>> {
        // Round up, so a wait never ends just before its deadline.
        let millis = timeout.map_or(-1, |t| t.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32);
        let mut poll = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        match unsafe { libc::poll(&mut poll, 1, millis) } {
            0 => return Ok(Vec::new()),
            n if n < 0 => {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::Interrupted {
                    Ok(Vec::new())
                } else {
                    Err(error)
                };
            }
            _ => {}
        }
        let mut buffer = [0; 32768];
        match receive(&self.0, &mut buffer) {
            Ok(size) => Ok(messages(&buffer[..size])
                .filter_map(|(kind, body)| event(kind, body))
                .collect()),
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => Ok(vec![Event::Overrun]),
            Err(error) => Err(error),
        }
    }
}

pub fn default_routes(ipv6: bool) -> io::Result<Vec<DefaultRoute>> {
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    dump(libc::RTM_GETROUTE, family, 12, default_route)
}

pub fn ipv6_addresses() -> io::Result<Vec<Address>> {
    dump(libc::RTM_GETADDR, libc::AF_INET6, 8, address)
}

fn socket(groups: u32) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as _;
    local.nl_groups = groups;
    let size = std::mem::size_of_val(&local) as libc::socklen_t;
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const local).cast(), size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Reads one datagram, ignoring any that did not come from the kernel.
fn receive(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of_val(&from) as libc::socklen_t;
        let size = unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&raw mut from).cast(),
                &mut length,
            )
        };
        if size < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if from.nl_pid == 0 {
            return Ok(size as usize);
        }
    }
}

fn dump<T>(request: u16, family: i32, body: usize, parse: fn(&[u8]) -> Option<T>) -> io::Result<Vec<T>> {
    let fd = socket(0)?;
    let mut message = vec![0u8; 16 + body];
    let size = message.len() as u32;
    message[..4].copy_from_slice(&size.to_ne_bytes());
    message[4..6].copy_from_slice(&request.to_ne_bytes());
    message[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    message[16] = family as u8;
    if unsafe { libc::send(fd.as_raw_fd(), message.as_ptr().cast(), message.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut buffer = vec![0; 65536];
    loop {
        let size = receive(&fd, &mut buffer)?;
        for (kind, body) in messages(&buffer[..size]) {
            match i32::from(kind) {
                libc::NLMSG_DONE => return Ok(found),
                libc::NLMSG_ERROR => {
                    return Err(io::Error::from_raw_os_error(-(u32_at(body, 0).unwrap_or(0) as i32)));
                }
                _ => found.extend(parse(body)),
            }
        }
    }
}

fn event(kind: u16, body: &[u8]) -> Option<Event> {
    match kind {
        libc::RTM_NEWLINK | libc::RTM_DELLINK => Some(Event::Link {
            interface: u32_at(body, 4)?,
            up: kind == libc::RTM_NEWLINK && u32_at(body, 8)? & LOWER_UP != 0,
        }),
        libc::RTM_NEWADDR | libc::RTM_DELADDR => address(body).map(|_| Event::Ipv6),
        libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
            default_route(body)?;
            Some(if i32::from(body[0]) == libc::AF_INET6 {
                Event::Ipv6
            } else {
                Event::Gateway
            })
        }
        _ => None,
    }
}

fn default_route(body: &[u8]) -> Option<DefaultRoute> {
    let header = body.get(..12)?;
    let mut table = u32::from(header[4]);
    let (mut interface, mut metric) = (None, 0);
    for (kind, value) in attributes(&body[12..]) {
        match kind {
            libc::RTA_OIF => interface = u32_at(value, 0),
            libc::RTA_PRIORITY => metric = u32_at(value, 0)?,
            libc::RTA_TABLE => table = u32_at(value, 0)?,
            _ => {}
        }
    }
    let is_default = header[1] == 0 && header[7] == UNICAST && table == MAIN_TABLE;
    is_default.then_some(DefaultRoute {
        interface: interface?,
        metric,
    })
}

/// Parses a global IPv6 address. Link-local ones have another scope and are skipped.
fn address(body: &[u8]) -> Option<Address> {
    let header = body.get(..8)?;
    if i32::from(header[0]) != libc::AF_INET6 || header[3] != libc::RT_SCOPE_UNIVERSE {
        return None;
    }
    let (mut ip, mut local, mut flags) = (None, None, u32::from(header[2]));
    for (kind, value) in attributes(&body[8..]) {
        match kind {
            libc::IFA_ADDRESS => ip = <[u8; 16]>::try_from(value).ok(),
            libc::IFA_LOCAL => local = <[u8; 16]>::try_from(value).ok(),
            libc::IFA_FLAGS => flags = u32_at(value, 0)?,
            _ => {}
        }
    }
    // On point-to-point links IFA_ADDRESS is the other end, and IFA_LOCAL is ours.
    Some(Address {
        ip: local.or(ip)?.into(),
        interface: u32_at(body, 4)?,
        flags,
    })
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Splits a datagram into (type, body) messages.
fn messages(mut rest: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let size = u32_at(rest, 0)? as usize;
        let kind = u16::from_ne_bytes([*rest.get(4)?, *rest.get(5)?]);
        let body = rest.get(16..size)?;
        rest = rest.get(size.next_multiple_of(4)..).unwrap_or(&[]);
        Some((kind, body))
    })
}

/// Splits a message's tail into (type, value) attributes.
fn attributes(mut rest: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let size = usize::from(u16::from_ne_bytes([*rest.first()?, *rest.get(1)?]));
        let kind = u16::from_ne_bytes([*rest.get(2)?, *rest.get(3)?]);
        let value = rest.get(4..size)?;
        rest = rest.get(size.next_multiple_of(4)..).unwrap_or(&[]);
        Some((kind & 0x3FFF, value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn route(family: i32, prefix: u8, table: u8) -> Vec<u8> {
        let mut body = vec![family as u8, prefix, 0, 0, table, 0, 0, UNICAST, 0, 0, 0, 0];
        body.extend(attribute(libc::RTA_OIF, &3u32.to_ne_bytes()));
        body.extend(attribute(libc::RTA_PRIORITY, &50u32.to_ne_bytes()));
        body
    }

    #[test]
    fn reads_only_main_table_default_routes() {
        let found = default_route(&route(libc::AF_INET, 0, 254));
        assert_eq!(
            found,
            Some(DefaultRoute {
                interface: 3,
                metric: 50
            })
        );
        assert_eq!(default_route(&route(libc::AF_INET, 24, 254)), None);
        assert_eq!(default_route(&route(libc::AF_INET, 0, 100)), None);
    }

    #[test]
    fn reads_address_flags_and_skips_link_local() {
        let ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut body = vec![libc::AF_INET6 as u8, 64, 0, libc::RT_SCOPE_UNIVERSE, 7, 0, 0, 0];
        body[4..8].copy_from_slice(&7u32.to_ne_bytes());
        body.extend(attribute(libc::IFA_ADDRESS, &ip.octets()));
        body.extend(attribute(libc::IFA_FLAGS, &0x300u32.to_ne_bytes()));
        assert_eq!(
            address(&body),
            Some(Address {
                ip,
                interface: 7,
                flags: 0x300
            })
        );
        body[3] = libc::RT_SCOPE_LINK;
        assert_eq!(address(&body), None);
    }

    #[test]
    fn survives_truncated_messages() {
        let body = route(libc::AF_INET6, 0, 254);
        for end in 0..body.len() {
            let _ = event(libc::RTM_NEWROUTE, &body[..end]);
            let _ = event(libc::RTM_NEWADDR, &body[..end]);
            let _ = event(libc::RTM_NEWLINK, &body[..end]);
            let _ = messages(&body[..end]).count();
        }
        assert_eq!(event(libc::RTM_NEWROUTE, &body), Some(Event::Ipv6));
    }
}
