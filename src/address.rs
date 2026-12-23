//! Works out which address each record should point to.

use crate::netlink::{Address, DefaultRoute};
use std::net::{Ipv4Addr, Ipv6Addr};

const TEMPORARY: u32 = 0x01;
const DAD_FAILED: u32 = 0x08;
const DEPRECATED: u32 = 0x20;
const TENTATIVE: u32 = 0x40;
const PERMANENT: u32 = 0x80;

/// The interface that carries internet traffic: the default route with the lowest metric.
pub fn uplink(routes: &[DefaultRoute]) -> Option<u32> {
    routes
        .iter()
        .min_by_key(|route| route.metric)
        .map(|route| route.interface)
}

/// Picks a stable public IPv6 address on the uplink. Without a suffix, the published
/// address wins while it is still valid, so records do not flap between equal choices.
pub fn choose_ipv6(
    addresses: &[Address],
    uplink: u32,
    suffix: Option<Ipv6Addr>,
    published: Option<Ipv6Addr>,
) -> Option<Ipv6Addr> {
    let unusable = TEMPORARY | DAD_FAILED | DEPRECATED | TENTATIVE;
    addresses
        .iter()
        .filter(|a| a.interface == uplink && a.flags & unusable == 0 && is_public_ipv6(a.ip))
        .filter(|a| suffix.is_none_or(|suffix| a.ip.segments()[4..] == suffix.segments()[4..]))
        .min_by_key(|a| (Some(a.ip) != published, a.flags & PERMANENT == 0, a.ip))
        .map(|a| a.ip)
}

/// 2000::/3 is the only range handed out for the public internet.
fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xE000 == 0x2000
}

/// Reads the `ip=` line from Cloudflare's trace page.
pub fn parse_trace(body: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = body
        .lines()
        .find_map(|line| line.strip_prefix("ip="))?
        .trim()
        .parse()
        .ok()?;
    (!ip.is_private() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified()).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(ip: &str, interface: u32, flags: u32) -> Address {
        Address {
            ip: ip.parse().unwrap(),
            interface,
            flags,
        }
    }

    fn choose(addresses: &[Address], suffix: Option<&str>, published: Option<&str>) -> Option<String> {
        let parse = |ip: Option<&str>| ip.map(|ip| ip.parse().unwrap());
        choose_ipv6(addresses, 2, parse(suffix), parse(published)).map(|ip| ip.to_string())
    }

    #[test]
    fn skips_addresses_that_will_not_last() {
        let addresses = [
            address("2001:db8::1", 2, TEMPORARY),
            address("2001:db8::2", 2, DEPRECATED),
            address("2001:db8::3", 2, TENTATIVE),
            address("fd00::4", 2, 0),
            address("2001:db8::5", 9, 0),
            address("2001:db8::6", 2, 0),
        ];
        assert_eq!(choose(&addresses, None, None).as_deref(), Some("2001:db8::6"));
        assert_eq!(choose(&addresses[..5], None, None), None);
    }

    #[test]
    fn suffix_follows_a_new_prefix() {
        let addresses = [
            address("2001:db8:1::2", 2, DEPRECATED),
            address("2001:db8:2::abcd", 2, 0),
            address("2001:db8:2::2", 2, 0),
        ];
        assert_eq!(
            choose(&addresses, Some("::2"), Some("2001:db8:1::2")).as_deref(),
            Some("2001:db8:2::2")
        );
        assert_eq!(choose(&addresses, Some("::3"), None), None);
    }

    #[test]
    fn keeps_the_published_address_while_it_is_valid() {
        let addresses = [address("2001:db8::1", 2, PERMANENT), address("2001:db8::9", 2, 0)];
        assert_eq!(
            choose(&addresses, None, Some("2001:db8::9")).as_deref(),
            Some("2001:db8::9")
        );
        assert_eq!(
            choose(&addresses, None, Some("2001:db8::7")).as_deref(),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn uplink_is_the_lowest_metric() {
        let route = |interface, metric| DefaultRoute { interface, metric };
        assert_eq!(uplink(&[route(3, 100), route(2, 50)]), Some(2));
        assert_eq!(uplink(&[]), None);
    }

    #[test]
    fn trace_must_hold_a_public_ipv4() {
        assert_eq!(
            parse_trace("fl=1\nip=203.0.113.7\nts=2\n"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(parse_trace("ip=192.168.1.2\n"), None);
        assert_eq!(parse_trace("ip=2001:db8::1\n"), None);
        assert_eq!(parse_trace("<html>"), None);
    }
}
