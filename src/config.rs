use crate::Result;
use serde::Deserialize;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Seconds. Cloudflare accepts 60 and up on every plan.
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Every one of these must answer before a record is changed.
    #[serde(default = "default_ping")]
    pub ping: Vec<Ipv4Addr>,
    /// Look up the public IPv4 address this often as well. Off unless set.
    pub ipv4_recheck_minutes: Option<u32>,
    #[serde(rename = "record")]
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Pick the IPv6 address with these last 64 bits, such as "::2".
    pub suffix: Option<Ipv6Addr>,
    /// Unset keeps whatever the record already has.
    pub proxied: Option<bool>,
    /// Looked up by name when unset.
    pub zone_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
pub enum Kind {
    A,
    AAAA,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Kind::A => "A",
            Kind::AAAA => "AAAA",
        })
    }
}

fn default_ttl() -> u32 {
    60
}

fn default_ping() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()).into())
    }

    fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text)?;
        if config.records.is_empty() {
            return Err("add at least one [[record]]".into());
        }
        if !(60..=86400).contains(&config.ttl) {
            return Err("ttl must be between 60 and 86400 seconds".into());
        }
        if config.ipv4_recheck_minutes == Some(0) {
            return Err("ipv4_recheck_minutes must be at least 1".into());
        }
        for record in &config.records {
            if record.suffix.is_some() && record.kind == Kind::A {
                return Err(format!("{}: suffix only applies to AAAA records", record.name).into());
            }
        }
        Ok(config)
    }
}

/// The API token comes from systemd credentials, a file, or the environment, in that order.
pub fn token() -> Result<String> {
    let file = std::env::var_os("CREDENTIALS_DIRECTORY")
        .map(|dir| Path::new(&dir).join("token"))
        .filter(|path| path.exists())
        .or_else(|| std::env::var_os("CF_DDNS_TOKEN_FILE").map(Into::into));
    let token = match file {
        Some(path) => std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        None => std::env::var("CLOUDFLARE_API_TOKEN")
            .map_err(|_| "no API token: set CF_DDNS_TOKEN_FILE or CLOUDFLARE_API_TOKEN")?,
    };
    let token = token.trim();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the API token is empty or contains spaces".into());
    }
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_in_defaults() {
        let config =
            Config::parse("[[record]]\nname = \"home.example.com\"\ntype = \"AAAA\"\nsuffix = \"::2\"").unwrap();
        assert_eq!(config.ttl, 60);
        assert_eq!(config.ping, default_ping());
        assert_eq!(config.ipv4_recheck_minutes, None);
        assert_eq!(config.records[0].suffix, Some("::2".parse().unwrap()));
    }

    #[test]
    fn rejects_mistakes() {
        for text in [
            "",
            "record = []",
            "ttl = 30\n[[record]]\nname = \"a.b\"\ntype = \"A\"",
            "tll = 60\n[[record]]\nname = \"a.b\"\ntype = \"A\"",
            "[[record]]\nname = \"a.b\"\ntype = \"A\"\nsuffix = \"::2\"",
        ] {
            assert!(Config::parse(text).is_err(), "{text:?} should be rejected");
        }
    }
}
