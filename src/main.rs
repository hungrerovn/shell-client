mod client;
mod config;
mod crypto;
mod daemon;
mod protocol;

use anyhow::{anyhow, Result};

const USAGE: &str = "\
sc - shell over HTTPS/WSS

Usage:
  sc -h | --help
  sc -v | --version

Server:
  sc --server start [--server-url <url>]
  sc -s start [--server-url <url>]
  sc --server stop
  sc --server restart [--server-url <url>]
  sc --server passwd
  sc --server url <url>
  sc --server connect-info

Client:
  sc <000:000:000:000> [--server-url <url>]
  env: SC_CONFIG_FILE=<path>
  client hub: ~/.sc/client.conf: server_url=<url>
";

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut server_url: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--server-url" {
            i += 1;
            server_url = Some(
                args.get(i)
                    .cloned()
                    .ok_or_else(|| anyhow!("missing url"))?,
            );
        } else if arg == "-h" || arg == "--help" {
            print!("{USAGE}");
            return Ok(());
        } else if arg == "-v" || arg == "--version" {
            println!("sc {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        } else if arg == "-s" {
            rest.push("--server".to_string());
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }

    match rest.first().map(|s| s.as_str()) {
        Some("--daemon") => daemon::run_daemon().await?,
        Some("--server") => match rest.get(1).map(|s| s.as_str()) {
            Some("start") => daemon::cmd_start(server_url)?,
            Some("stop") => daemon::cmd_stop()?,
            Some("restart") => daemon::cmd_restart(server_url)?,
            Some("passwd") => daemon::cmd_passwd()?,
            Some("url") => {
                let url = rest.get(2).ok_or_else(|| anyhow!("missing url"))?;
                daemon::cmd_url(url)?;
            }
            Some("connect-info") => daemon::cmd_connect_info()?,
            _ => print!("{USAGE}"),
        },
        Some(id) => client::run(id, server_url).await?,
        None => print!("{USAGE}"),
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    if let Err(e) = run().await {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
