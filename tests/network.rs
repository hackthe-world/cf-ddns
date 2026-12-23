//! Runs the real binary in its own network namespace against a fake Cloudflare API.
//! Needs root: `sudo unshare --net <test binary> --ignored`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Dns {
    ipv6: String,
    ipv4: String,
    public_ipv4: String,
    requests: usize,
    writes: Vec<String>,
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ip(args: &str) {
    let status = Command::new("ip").args(args.split(' ')).status().unwrap();
    assert!(status.success(), "ip {args}");
}

fn serve(mut stream: TcpStream, dns: &Mutex<Dns>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let mut dns = dns.lock().unwrap();
    dns.requests += 1;
    let reply = if request.starts_with("GET /trace") {
        format!("ip={}\n", dns.public_ipv4)
    } else if request.starts_with("GET /zones?") {
        let found = if request.contains("name=example.com") {
            r#"[{"id":"zone"}]"#
        } else {
            "[]"
        };
        format!(r#"{{"success":true,"result":{found}}}"#)
    } else if request.starts_with("GET /zones/zone/dns_records?") {
        let (id, content) = if request.contains("type=AAAA") {
            ("v6", &dns.ipv6)
        } else {
            ("v4", &dns.ipv4)
        };
        format!(r#"{{"success":true,"result":[{{"id":"{id}","content":"{content}","ttl":300,"proxied":false}}]}}"#)
    } else {
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["ttl"], 60);
        let content = body["content"].as_str().unwrap().to_owned();
        if request.starts_with("PATCH /zones/zone/dns_records/v6 ") {
            dns.ipv6 = content.clone();
        } else {
            assert!(request.starts_with("PATCH /zones/zone/dns_records/v4 "), "{request}");
            dns.ipv4 = content.clone();
        }
        dns.writes.push(content);
        r#"{"success":true,"result":{}}"#.to_owned()
    };
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
        reply.len()
    );
}

fn wait_for(dns: &Mutex<Dns>, seconds: u64, what: &str, done: impl Fn(&Dns) -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !done(&dns.lock().unwrap()) {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "needs root and its own network namespace"]
fn follows_network_changes() {
    let interfaces = std::fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(
        interfaces.lines().count(),
        3,
        "run this inside a fresh network namespace"
    );
    std::fs::write("/proc/sys/net/ipv4/ping_group_range", "0 2147483647").unwrap();

    // The ping targets are local addresses here, so they answer without a real network.
    ip("link set lo up");
    ip("addr add 1.1.1.1/32 dev lo");
    ip("addr add 8.8.8.8/32 dev lo");
    ip("addr add 2606:4700:4700::1111/128 dev lo nodad");
    ip("link add uplink type dummy");
    ip("link set uplink up");
    ip("addr add 192.0.2.2/24 dev uplink");
    ip("route add default via 192.0.2.1");
    ip("addr add 2001:db8:1::2/64 dev uplink nodad");
    ip("addr add 2001:db8:1::abcd/64 dev uplink nodad");
    ip("route add default via 2001:db8:1::1 dev uplink");

    let dns = Arc::new(Mutex::new(Dns {
        ipv6: "2001:db8::2".into(),
        ipv4: "198.51.100.1".into(),
        public_ipv4: "203.0.113.1".into(),
        ..Dns::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let served = dns.clone();
    std::thread::spawn(move || listener.incoming().for_each(|stream| serve(stream.unwrap(), &served)));

    let config = std::env::temp_dir().join(format!("cf-ddns-test-{}.toml", std::process::id()));
    std::fs::write(
        &config,
        "[[record]]\nname = \"home.example.com\"\ntype = \"AAAA\"\nsuffix = \"::2\"\n\
         [[record]]\nname = \"home.example.com\"\ntype = \"A\"\n",
    )
    .unwrap();
    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_cf-ddns"))
            .args(["run", config.to_str().unwrap()])
            .env("CLOUDFLARE_API_TOKEN", "test")
            .env("CF_DDNS_API_URL", &url)
            .env("CF_DDNS_TRACE_URL", format!("{url}/trace"))
            .spawn()
            .unwrap(),
    );

    wait_for(&dns, 10, "the first update", |d| {
        d.ipv6 == "2001:db8:1::2" && d.ipv4 == "203.0.113.1"
    });

    // Other interfaces and repeated announcements must not cause any requests.
    let before = dns.lock().unwrap().requests;
    ip("link add container type dummy");
    ip("link set container up");
    ip("addr add 2001:db8:9::2/64 dev container nodad");
    ip("addr change 2001:db8:1::2/64 dev uplink valid_lft 900 preferred_lft 900");
    ip("link del container");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        dns.lock().unwrap().requests,
        before,
        "unrelated changes caused requests"
    );

    // The provider hands out a new prefix.
    ip("addr add 2001:db8:2::2/64 dev uplink nodad");
    ip("addr del 2001:db8:1::2/64 dev uplink");
    wait_for(&dns, 10, "the new prefix", |d| d.ipv6 == "2001:db8:2::2");

    // The router restarts and comes back with a new public IPv4 address, but the same gateway.
    dns.lock().unwrap().public_ipv4 = "203.0.113.2".into();
    ip("route del default via 192.0.2.1");
    ip("route add default via 192.0.2.1");
    wait_for(&dns, 10, "the new public IPv4 address", |d| d.ipv4 == "203.0.113.2");

    // Nothing is written until both ping targets answer.
    let writes = dns.lock().unwrap().writes.len();
    ip("addr del 8.8.8.8/32 dev lo");
    ip("addr add 2001:db8:3::2/64 dev uplink nodad");
    ip("addr del 2001:db8:2::2/64 dev uplink");
    std::thread::sleep(Duration::from_secs(9));
    assert_eq!(
        dns.lock().unwrap().writes.len(),
        writes,
        "updated without a successful ping"
    );
    ip("addr add 8.8.8.8/32 dev lo");
    wait_for(&dns, 30, "the retry", |d| d.ipv6 == "2001:db8:3::2");
    let _ = std::fs::remove_file(config);
}
