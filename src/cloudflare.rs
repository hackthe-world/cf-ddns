use crate::Result;
use crate::address::parse_trace;
use crate::config::Record;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

const API: &str = "https://api.cloudflare.com/client/v4";
/// Reached by address, so the answer is always IPv4 and needs no DNS.
const TRACE: &str = "https://1.1.1.1/cdn-cgi/trace";

pub struct Cloudflare {
    agent: ureq::Agent,
    token: String,
    api: String,
    trace: String,
    zones: HashMap<String, String>,
}

#[derive(Deserialize)]
struct Envelope {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    #[serde(default)]
    result: Value,
}

#[derive(Deserialize)]
struct ApiError {
    code: u32,
    message: String,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
}

#[derive(Debug, Deserialize)]
pub struct DnsRecord {
    id: String,
    pub content: String,
    pub ttl: u32,
    #[serde(default)]
    pub proxied: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    AlreadyCorrect,
    Created,
    Updated { from: String },
}

impl Cloudflare {
    pub fn new(token: String) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .user_agent(concat!("cf-ddns/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        // Overridden only by the integration test.
        let url = |name, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        Cloudflare {
            agent,
            token,
            api: url("CF_DDNS_API_URL", API),
            trace: url("CF_DDNS_TRACE_URL", TRACE),
            zones: HashMap::new(),
        }
    }

    pub fn public_ipv4(&self) -> Result<Ipv4Addr> {
        let body = self.agent.get(&self.trace).call()?.body_mut().read_to_string()?;
        parse_trace(&body).ok_or_else(|| "Cloudflare did not report a public IPv4 address".into())
    }

    /// Finds the record. Several with one name and type means round-robin DNS, which is not ours to change.
    pub fn find(&mut self, record: &Record) -> Result<Option<DnsRecord>> {
        let zone = self.zone_id(record)?;
        let url = format!("{}/zones/{zone}/dns_records", self.api);
        let request = self
            .agent
            .get(&url)
            .query("name", &record.name)
            .query("type", record.kind.to_string());
        let mut found: Vec<DnsRecord> = decode(request.header("Authorization", self.authorization()).call()?)?;
        if found.len() > 1 {
            return Err(format!("{} has {} {} records; keep one", record.name, found.len(), record.kind).into());
        }
        Ok(found.pop())
    }

    /// Makes the record point to `ip`, writing only if something differs.
    pub fn sync(&mut self, record: &Record, ip: IpAddr, ttl: u32) -> Result<Outcome> {
        let zone = self.zone_id(record)?;
        let current = self.find(record)?;
        let proxied = record.proxied.or(current.as_ref().map(|c| c.proxied)).unwrap_or(false);
        // Cloudflare only accepts automatic TTL (1) on proxied records.
        let ttl = if proxied { 1 } else { ttl };
        let url = format!("{}/zones/{zone}/dns_records", self.api);
        let body = json!({ "content": ip.to_string(), "ttl": ttl, "proxied": proxied });
        match current {
            Some(c) if c.content.parse() == Ok(ip) && c.ttl == ttl && c.proxied == proxied => {
                Ok(Outcome::AlreadyCorrect)
            }
            Some(c) => {
                let request = self.agent.patch(format!("{url}/{}", c.id));
                let _: Value = decode(request.header("Authorization", self.authorization()).send_json(&body)?)?;
                Ok(Outcome::Updated { from: c.content })
            }
            None => {
                let mut body = body;
                body["name"] = json!(record.name);
                body["type"] = json!(record.kind.to_string());
                let request = self.agent.post(&url);
                let _: Value = decode(request.header("Authorization", self.authorization()).send_json(&body)?)?;
                Ok(Outcome::Created)
            }
        }
    }

    /// Finds the zone by trying the record's name, then each parent domain.
    fn zone_id(&mut self, record: &Record) -> Result<String> {
        if let Some(id) = record.zone_id.as_ref().or_else(|| self.zones.get(&record.name)) {
            return Ok(id.clone());
        }
        let mut domain = record.name.as_str();
        while domain.contains('.') {
            let request = self.agent.get(format!("{}/zones", self.api)).query("name", domain);
            let zones: Vec<Zone> = decode(request.header("Authorization", self.authorization()).call()?)?;
            if let Some(zone) = zones.into_iter().next() {
                self.zones.insert(record.name.clone(), zone.id.clone());
                return Ok(zone.id);
            }
            domain = domain.split_once('.').map_or("", |(_, parent)| parent);
        }
        Err(format!(
            "no Cloudflare zone for {}; check the token's Zone:Read access or set zone_id",
            record.name
        )
        .into())
    }

    fn authorization(&self) -> String {
        format!("Bearer {}", self.token)
    }
}

fn decode<T: DeserializeOwned>(mut response: ureq::http::Response<ureq::Body>) -> Result<T> {
    let status = response.status();
    let envelope: Envelope = response
        .body_mut()
        .read_json()
        .map_err(|_| format!("Cloudflare answered {status} without valid JSON"))?;
    if !envelope.success {
        let errors: Vec<_> = envelope
            .errors
            .iter()
            .map(|e| format!("{} ({})", e.message, e.code))
            .collect();
        return Err(format!("Cloudflare answered {status}: {}", errors.join(", ")).into());
    }
    Ok(serde_json::from_value(envelope.result)?)
}
