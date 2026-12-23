//! Keeps Cloudflare DNS records pointed at this machine. It sleeps until the kernel
//! reports a network change instead of polling.

mod address;
mod cloudflare;
mod config;
mod daemon;
mod netlink;
mod ping;

use std::path::Path;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "\
Usage: cf-ddns [run|check] [config]

  run    keep the records up to date (default)
  check  show what DNS has and what this machine has, without changing anything

The config defaults to /etc/cf-ddns/config.toml.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["-h" | "--help"] => {
            println!("{USAGE}");
            Ok(())
        }
        ["-V" | "--version"] => {
            println!("cf-ddns {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [] | ["run"] => start(daemon::run, "/etc/cf-ddns/config.toml"),
        ["run", config] => start(daemon::run, config),
        ["check"] => start(daemon::check, "/etc/cf-ddns/config.toml"),
        ["check", config] => start(daemon::check, config),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn start(command: fn(config::Config, String) -> Result<()>, path: &str) -> Result<()> {
    command(config::Config::load(Path::new(path))?, config::token()?)
}
