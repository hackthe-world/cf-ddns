use crate::Result;
use crate::address::{choose_ipv6, uplink};
use crate::cloudflare::{Cloudflare, Outcome};
use crate::config::{Config, Kind};
use crate::netlink::{self, Event, Monitor};
use crate::ping::ping;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

/// Network changes come in bursts. Act once nothing has happened for this long...
const QUIET: Duration = Duration::from_secs(2);
/// ...or once this much time has passed.
const MAX_SETTLE: Duration = Duration::from_secs(10);
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(300);
/// Cloudflare and Google. One answer is enough to show that an IPv6 address works.
const IPV6_PING: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
];

struct Daemon {
    config: Config,
    cloudflare: Cloudflare,
    /// What each record was last confirmed to hold, in config order.
    published: Vec<Option<IpAddr>>,
    /// The public IPv4 address is invisible behind a router, so it is looked up after gateway changes.
    ipv4_stale: bool,
    links: HashMap<u32, bool>,
}

pub fn run(config: Config, token: String) -> Result<()> {
    // Subscribe before the first check, so a change during it is not missed.
    let monitor = Monitor::open()?;
    notify_ready();
    let recheck = config
        .ipv4_recheck_minutes
        .map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
    let mut daemon = Daemon {
        published: vec![None; config.records.len()],
        cloudflare: Cloudflare::new(token),
        config,
        ipv4_stale: true,
        links: HashMap::new(),
    };
    let mut attempt = Some(Instant::now());
    let mut retry = FIRST_RETRY;
    let mut next_recheck = recheck.map(|every| Instant::now() + every);

    loop {
        let now = Instant::now();
        if next_recheck.is_some_and(|at| at <= now) {
            next_recheck = recheck.map(|every| now + every);
            daemon.ipv4_stale = true;
            attempt.get_or_insert(now);
        }
        if attempt.is_some_and(|at| at <= now) {
            attempt = match daemon.reconcile() {
                Ok(()) => {
                    retry = FIRST_RETRY;
                    None
                }
                Err(error) => {
                    eprintln!(
                        "{error}; trying again in {}s or when the network changes",
                        retry.as_secs()
                    );
                    let at = Instant::now() + retry;
                    retry = (retry * 2).min(MAX_RETRY);
                    Some(at)
                }
            };
        }

        // With nothing pending this sleeps in the kernel until the network changes.
        let deadline = [attempt, next_recheck].into_iter().flatten().min();
        let events = monitor.wait(deadline.map(|at| at.saturating_duration_since(Instant::now())))?;
        if !events.is_empty() && daemon.changed(&settle(&monitor, events)?)? {
            attempt = Some(Instant::now());
            retry = FIRST_RETRY;
        }
    }
}

fn settle(monitor: &Monitor, mut events: Vec<Event>) -> io::Result<Vec<Event>> {
    let end = Instant::now() + MAX_SETTLE;
    loop {
        let left = end.saturating_duration_since(Instant::now()).min(QUIET);
        let more = monitor.wait(Some(left))?;
        if more.is_empty() || left.is_zero() {
            events.extend(more);
            return Ok(events);
        }
        events.extend(more);
    }
}

impl Daemon {
    /// Decides whether a burst of events matters. Routers repeat IPv6 announcements every
    /// few seconds and containers come and go, so most of them do not.
    fn changed(&mut self, events: &[Event]) -> Result<bool> {
        let ipv4_uplink = uplink(&netlink::default_routes(false)?);
        let mut gateway = false;
        for event in events {
            match *event {
                Event::Gateway | Event::Overrun => gateway = true,
                Event::Link { interface, up } => {
                    let was_up = self.links.insert(interface, up).unwrap_or(true);
                    gateway |= was_up != up && Some(interface) == ipv4_uplink;
                }
                Event::Ipv6 => {}
            }
        }
        let has_ipv4 = self.config.records.iter().any(|record| record.kind == Kind::A);
        if gateway && has_ipv4 {
            self.ipv4_stale = true;
            return Ok(true);
        }
        Ok(self.differs(&self.ipv6_targets()?))
    }

    /// The address each AAAA record should hold. `None` for A records and while there is none.
    fn ipv6_targets(&self) -> Result<Vec<Option<IpAddr>>> {
        let Some(uplink) = uplink(&netlink::default_routes(true)?) else {
            return Ok(vec![None; self.config.records.len()]);
        };
        let addresses = netlink::ipv6_addresses()?;
        let targets = self
            .config
            .records
            .iter()
            .zip(&self.published)
            .map(|(record, published)| {
                let published = match published {
                    Some(IpAddr::V6(ip)) => Some(*ip),
                    _ => None,
                };
                let is_ipv6 = record.kind == Kind::AAAA;
                is_ipv6
                    .then(|| choose_ipv6(&addresses, uplink, record.suffix, published))
                    .flatten()
                    .map(IpAddr::V6)
            });
        Ok(targets.collect())
    }

    fn reconcile(&mut self) -> Result<()> {
        let mut wanted = self.ipv6_targets()?;
        for (i, record) in self.config.records.iter().enumerate() {
            if record.kind == Kind::AAAA && wanted[i].is_none() && self.published[i].is_none() {
                println!("{}: no matching public IPv6 address yet; waiting for one", record.name);
            }
        }
        let ipv4 = self.ipv4_stale && self.config.records.iter().any(|record| record.kind == Kind::A);
        if !ipv4 && !self.differs(&wanted) {
            return Ok(());
        }

        for &target in &self.config.ping {
            ping(target.into(), None).map_err(|e| format!("ping {target}: {e}"))?;
        }
        if ipv4 {
            let ip = self.cloudflare.public_ipv4()?.into();
            for (record, wanted) in self.config.records.iter().zip(&mut wanted) {
                if record.kind == Kind::A {
                    *wanted = Some(ip);
                }
            }
        }

        let mut errors = Vec::new();
        for i in 0..wanted.len() {
            let Some(ip) = wanted[i].filter(|_| wanted[i] != self.published[i]) else {
                continue;
            };
            let record = &self.config.records[i];
            let result = check_source(ip).and_then(|()| self.cloudflare.sync(record, ip, self.config.ttl));
            match result {
                Ok(outcome) => {
                    self.published[i] = Some(ip);
                    let (name, kind) = (&record.name, record.kind);
                    match outcome {
                        Outcome::AlreadyCorrect => println!("{name} {kind} is already {ip}"),
                        Outcome::Created => println!("{name} {kind} created: {ip}"),
                        Outcome::Updated { from } => println!("{name} {kind} updated: {from} -> {ip}"),
                    }
                }
                Err(error) => errors.push(format!("{}: {error}", record.name)),
            }
        }
        if !errors.is_empty() {
            return Err(errors.join("; ").into());
        }
        self.ipv4_stale = false;
        Ok(())
    }

    fn differs(&self, wanted: &[Option<IpAddr>]) -> bool {
        wanted
            .iter()
            .zip(&self.published)
            .any(|(wanted, published)| wanted.is_some() && wanted != published)
    }
}

/// After a prefix change a machine can briefly hold an address that no longer routes.
fn check_source(ip: IpAddr) -> Result<()> {
    let IpAddr::V6(source) = ip else { return Ok(()) };
    let mut result = Ok(());
    for target in IPV6_PING {
        result = ping(target.into(), Some(source));
        if result.is_ok() {
            break;
        }
    }
    result.map_err(|e| format!("{source} cannot reach the internet: {e}").into())
}

/// Prints what would change, without changing it.
pub fn check(config: Config, token: String) -> Result<()> {
    let mut cloudflare = Cloudflare::new(token);
    let ipv6_uplink = uplink(&netlink::default_routes(true)?);
    let addresses = netlink::ipv6_addresses()?;
    for record in &config.records {
        let wanted = match record.kind {
            Kind::A => Some(IpAddr::V4(cloudflare.public_ipv4()?)),
            Kind::AAAA => ipv6_uplink
                .and_then(|uplink| choose_ipv6(&addresses, uplink, record.suffix, None))
                .map(IpAddr::V6),
        };
        let wanted = wanted.map_or("no address".to_owned(), |ip| ip.to_string());
        let current = cloudflare.find(record)?.map_or("missing".to_owned(), |r| {
            format!("{} (TTL {}, proxied: {})", r.content, r.ttl, r.proxied)
        });
        println!(
            "{} {}: DNS has {current}, this machine has {wanted}",
            record.name, record.kind
        );
    }
    Ok(())
}

fn notify_ready() {
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        let _ = UnixDatagram::unbound().and_then(|socket| socket.send_to(b"READY=1", path));
    }
}
