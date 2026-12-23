# cf-ddns

Keeps Cloudflare DNS records pointed at a Linux machine whose address changes. It doesn't poll: it sleeps until the kernel reports a network change, so a new address is usually in DNS within a few seconds.

## How it works

1. It subscribes to the kernel's network events (rtnetlink) for Wi-Fi, Ethernet and anything else that carries your default route.
2. When something changes, it waits for two quiet seconds, because changes come in bursts.
3. It compares the machine's address with the one it last published. If they match, it goes back to sleep without sending anything.
4. If they differ, it pings `1.1.1.1` and `8.8.8.8`. Both must answer. A new IPv6 address must also reach the internet itself.
5. It reads the DNS record and writes it only if it's different. Records get a TTL of 60 seconds.

If a step fails, it tries again after 5 seconds, then waits longer each time, up to 5 minutes. A new network change makes it try right away.

It also checks once at startup, so a change that happened while the machine was off is picked up.

## IPv4 behind a router

IPv6 addresses live on the machine, so the kernel sees every change. A public IPv4 address usually lives on the router. cf-ddns looks it up after your gateway or link drops and comes back, which covers router restarts. If the provider changes it while your connection to the router stays up, the kernel has nothing to report. If that matters to you, set `ipv4_recheck_minutes` to look it up on a timer as well. It's off by default.

## Install

You need a Cloudflare API token with **Zone → DNS → Edit** and **Zone → Zone → Read**, limited to your zone. [Create one](https://dash.cloudflare.com/profile/api-tokens).

Download the build for your CPU from the [latest release](https://github.com/hackthe-world/cf-ddns/releases/latest). It's a static binary, so it runs on any distribution with systemd 250 or newer.

```sh
tar xzf cf-ddns-x86_64-unknown-linux-musl.tar.gz
cd cf-ddns-x86_64-unknown-linux-musl
sudo install -m 755 cf-ddns /usr/local/bin/
sudo install -m 644 cf-ddns.service /etc/systemd/system/
sudo install -D -m 644 config.example.toml /etc/cf-ddns/config.toml
sudo install -m 600 /dev/null /etc/cf-ddns/token
```

Put the token in `/etc/cf-ddns/token` and your records in `/etc/cf-ddns/config.toml`, then see what it would do and start it:

```sh
sudo CF_DDNS_TOKEN_FILE=/etc/cf-ddns/token cf-ddns check
sudo systemctl enable --now cf-ddns
journalctl -u cf-ddns -f
```

### NixOS

```nix
{
  inputs.cf-ddns.url = "github:hackthe-world/cf-ddns";

  # In your system's modules:
  imports = [ cf-ddns.nixosModules.default ];
  services.cf-ddns = {
    enable = true;
    tokenFile = "/var/lib/secrets/cf-ddns-token";
    settings.record = [
      { name = "home.example.com"; type = "AAAA"; suffix = "::2"; }
    ];
  };
}
```

## Configuration

| Setting | Default | |
|---|---|---|
| `ttl` | `60` | Seconds. Proxied records always use Cloudflare's automatic TTL |
| `ping` | `["1.1.1.1", "8.8.8.8"]` | IPv4 addresses that must all answer before a change |
| `ipv4_recheck_minutes` | off | Also look up the public IPv4 address on a timer |

Each `[[record]]` takes:

| Setting | |
|---|---|
| `name` | Full name, such as `home.example.com` |
| `type` | `A` or `AAAA` |
| `suffix` | AAAA only. Use the address with these last 64 bits, such as `::2` |
| `proxied` | Turn Cloudflare's proxy on or off. Unset keeps the current setting |
| `zone_id` | Skips finding the zone by name |

Without a `suffix`, it picks a public address that will last. It never publishes temporary (privacy), deprecated or private addresses.

It creates a missing record, and never deletes one. If a name has several records of the same type, it reports an error and leaves them alone.

## Development

```sh
cargo test
```

The integration test runs the real binary against real network changes and a fake Cloudflare, inside its own network namespace. It needs root:

```sh
cargo test --test network --no-run   # prints the path of the test binary
sudo unshare --net <test binary> --ignored --nocapture
```
