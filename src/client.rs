use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, Stream, StreamExt};
use std::io::{Read, Write};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, timeout, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

#[cfg(not(target_os = "android"))]
use crossterm::terminal;

use crate::config::{self, KnownServers, DEFAULT_HUB};
use crate::crypto;
use crate::protocol::{is_heartbeat, Envelope, Inner, CHUNK};

struct RawGuard;

/// Restore terminal state even if the remote shell (htop, vim, ...) was killed
/// abruptly and never got to send its own cleanup sequences.
const TERM_RESET: &str = "\
\x1b[?1000l\x1b[?1001l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\
\x1b[?2004l\x1b[?1004l\x1b[?1049l\x1b[?47l\x1b[?25h\x1b[?1l\x1b>\x1b[0m";

impl RawGuard {
    fn new() -> Result<Self> {
        #[cfg(not(target_os = "android"))]
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(TERM_RESET.as_bytes());
        let _ = out.flush();
        #[cfg(not(target_os = "android"))]
        let _ = terminal::disable_raw_mode();
    }
}

fn validate_id(id: &str) -> Result<()> {
    let b = id.as_bytes();
    if b.len() != 15
        || b[3] != b':'
        || b[7] != b':'
        || b[11] != b':'
        || !b.iter().enumerate().all(|(i, c)| i == 3 || i == 7 || i == 11 || c.is_ascii_digit())
    {
        bail!("invalid id (use 000:000:000:000)");
    }
    Ok(())
}

fn resolve_url(flag: Option<String>) -> Result<String> {
    if let Some(u) = flag {
        return Ok(config::ws_url(&u));
    }
    if let Some(u) = config::client_url()? {
        return Ok(u);
    }
    Ok(config::ws_url(DEFAULT_HUB))
}

async fn wait_envelope<S>(ws: &mut S, want: &[&str], client_from: &str) -> Result<Envelope>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let fut = async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    if is_heartbeat(&t) {
                        continue;
                    }
                    let env: Envelope = match serde_json::from_str(&t) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    if !want.contains(&env.t.as_str()) {
                        continue;
                    }
                    if env.to.as_deref() == Some(client_from) {
                        return Ok(env);
                    }
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
                None => bail!("disconnected"),
            }
        }
    };
    match timeout(Duration::from_secs(20), fut).await {
        Ok(r) => r,
        Err(_) => bail!("connect timeout"),
    }
}

pub async fn run(id: &str, server_url_flag: Option<String>) -> Result<()> {
    validate_id(id)?;
    let url = resolve_url(server_url_flag)?;

    let client_from = hex::encode(crypto::random_bytes(8));
    let mut req = url.clone().into_client_request()?;
    req.headers_mut()
        .insert("X-Room-Key", HeaderValue::from_str(id)?);
    let (mut ws, _) = match tokio_tungstenite::connect_async(req).await {
        Ok(v) => v,
        Err(_) => bail!("connect failed"),
    };

    let discover = Envelope::new("discover", &client_from, None, 0);
    ws.send(Message::Text(discover.to_json()?)).await?;

    let hello = timeout(Duration::from_secs(15), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    if is_heartbeat(&t) {
                        continue;
                    }
                    if let Ok(e) = serde_json::from_str::<Envelope>(&t) {
                        if e.t == "hello" && e.role.as_deref() == Some("server") {
                            return Ok(e);
                        }
                    }
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
                None => bail!("disconnected"),
            }
        }
    }).await
    .map_err(|_| anyhow!("connect timeout"))??;

    let server_from = hello.from.clone();
    let pubkey = hello.pubkey.ok_or_else(|| anyhow!("bad handshake"))?;
    let server_nonce = hello.nonce.ok_or_else(|| anyhow!("bad handshake"))?;
    let salt = hello.salt.ok_or_else(|| anyhow!("bad handshake"))?;

    let fp = crypto::fingerprint(&pubkey)?;
    println!("[FINGERPOINT]: {fp}");

    let mut known = KnownServers::load()?;
    match known.get(id) {
        Some((saved_pub, saved_url)) => {
            if saved_pub != &pubkey {
                bail!("key changed (possible MITM)");
            }
            if saved_url != &url {
                bail!("hub changed");
            }
        }
        None => {
            print!("Trust this server? [y/N] ");
            std::io::stdout().flush()?;
            let mut ans = String::new();
            std::io::stdin().read_line(&mut ans)?;
            if ans.trim().to_lowercase() != "y" {
                bail!("aborted");
            }
            known.trust(id, &pubkey, &url)?;
        }
    }

    let (mut session, client_nonce, eph_b64, sealed_b64) =
        crypto::client_handshake(&pubkey, &server_nonce, id)?;

    let mut msg = Envelope::new("session", &client_from, Some(&server_from), 1);
    msg.nonce = Some(client_nonce);
    msg.eph = Some(eph_b64);
    msg.d = Some(sealed_b64);
    ws.send(Message::Text(msg.to_json()?)).await?;

    let ack = wait_envelope(&mut ws, &["session_ok"], &client_from).await?;
    let ack_d = ack.d.as_deref().ok_or_else(|| anyhow!("bad handshake"))?;
    let ack_inner = Inner::decode(&mut session, &ack, ack_d)
        .map_err(|_| anyhow!("handshake failed"))?;
    if ack_inner.t != "ok" {
        bail!("handshake failed");
    }

    let salt_bytes = B64.decode(&salt).map_err(|_| anyhow!("bad handshake"))?;
    let mut seq: u64 = 2;
    let mut authed = false;
    for attempt in 0..3 {
        let password = if attempt == 0 {
            match std::env::var("SC_PASSWORD") {
                Ok(p) => p,
                Err(_) => config::prompt_pw("Password: ")?,
            }
        } else {
            config::prompt_pw("Password: ")?
        };
        let proof = hex::encode(crypto::hash_password(&password, &salt_bytes)?);
        drop(password);

        let mut auth = Envelope::new("auth", &client_from, Some(&server_from), seq);
        seq += 1;
        let inner = Inner {
            t: "auth".into(),
            proof: Some(proof),
            reason: None,
            b64: None,
            cols: None,
            rows: None,
        };
        auth.d = Some(inner.encode(&mut session, &auth)?);
        ws.send(Message::Text(auth.to_json()?)).await?;

        let resp = wait_envelope(&mut ws, &["auth_ok", "auth_fail"], &client_from).await?;
        let resp_d = resp.d.as_deref().ok_or_else(|| anyhow!("auth failed"))?;
        let _ = Inner::decode(&mut session, &resp, resp_d)
            .map_err(|_| anyhow!("auth failed"))?;
        if resp.t == "auth_ok" {
            authed = true;
            break;
        }
        eprintln!("Auth failed ({}/3)", attempt + 1);
    }
    if !authed {
        bail!("auth failed");
    }

    let _raw = RawGuard::new()?;

    let (cols, rows) = {
        #[cfg(not(target_os = "android"))]
        let size = terminal::size().unwrap_or((80, 24));
        #[cfg(target_os = "android")]
        let size = (80, 24);
        size
    };

    let mut resize = Envelope::new("resize", &client_from, Some(&server_from), seq);
    seq += 1;
    let ri = Inner {
        t: "resize".into(),
        proof: None,
        reason: None,
        b64: None,
        cols: Some(cols),
        rows: Some(rows),
    };
    resize.d = Some(ri.encode(&mut session, &resize)?);
    ws.send(Message::Text(resize.to_json()?)).await?;

    let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let stdin = std::io::stdin();
        let mut h = stdin.lock();
        loop {
            match h.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdin_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    #[cfg(not(target_os = "android"))]
    let mut winch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let mut tick = interval(Duration::from_secs(15));
    let mut watchdog = Box::pin(sleep(Duration::from_secs(35)));
    let mut out = std::io::stdout();
    let mut lost = false;

    loop {
        #[cfg(not(target_os = "android"))]
        {
            tokio::select! {
                msg = ws.next() => {
                    let Some(msg) = msg else { lost = true; break };
                    match msg? {
                        Message::Text(t) => {
                            if is_heartbeat(&t) { continue; }
                            let env: Envelope = match serde_json::from_str(&t) {
                                Ok(e) => e,
                                Err(_) => continue,
                            };
                            if env.from != server_from { continue; }
                            if let Some(ref to) = env.to {
                                if to != &client_from { continue; }
                            }
                            if env.t == "alive" {
                                watchdog.as_mut().reset(Instant::now() + Duration::from_secs(35));
                                continue;
                            }
                            if env.t == "close" { break; }
                            if env.t != "data" { continue; }
                            watchdog.as_mut().reset(Instant::now() + Duration::from_secs(35));
                            let Some(ref d) = env.d else { continue };
                            let inner = match Inner::decode(&mut session, &env, d) {
                                Ok(i) => i,
                                Err(_) => continue,
                            };
                            if let Some(b64) = inner.b64 {
                                if let Ok(bytes) = B64.decode(b64) {
                                    out.write_all(&bytes)?;
                                    out.flush()?;
                                }
                            }
                        }
                        Message::Ping(_) | Message::Pong(_) | Message::Binary(_) | Message::Frame(_) => {}
                        Message::Close(_) => break,
                    }
                }
                Some(bytes) = stdin_rx.recv() => {
                    for chunk in bytes.chunks(CHUNK) {
                        let mut env = Envelope::new("data", &client_from, Some(&server_from), seq);
                        seq += 1;
                        let inner = Inner {
                            t: "data".into(),
                            proof: None,
                            reason: None,
                            b64: Some(B64.encode(chunk)),
                            cols: None,
                            rows: None,
                        };
                        env.d = Some(inner.encode(&mut session, &env)?);
                        ws.send(Message::Text(env.to_json()?)).await?;
                    }
                }
                _ = winch.recv() => {
                    if let Ok((cols, rows)) = terminal::size() {
                        let mut env = Envelope::new("resize", &client_from, Some(&server_from), seq);
                        seq += 1;
                        let inner = Inner {
                            t: "resize".into(),
                            proof: None,
                            reason: None,
                            b64: None,
                            cols: Some(cols),
                            rows: Some(rows),
                        };
                        env.d = Some(inner.encode(&mut session, &env)?);
                        ws.send(Message::Text(env.to_json()?)).await?;
                    }
                }
                _ = tick.tick() => {
                    let mut env = Envelope::new("ping", &client_from, Some(&server_from), seq);
                    seq += 1;
                    let inner = Inner {
                        t: "ping".into(),
                        proof: None,
                        reason: None,
                        b64: None,
                        cols: None,
                        rows: None,
                    };
                    env.d = Some(inner.encode(&mut session, &env)?);
                    if ws.send(Message::Text(env.to_json()?)).await.is_err() {
                        lost = true;
                        break;
                    }
                }
                _ = watchdog.as_mut() => {
                    lost = true;
                    break;
                }
            }
        }
        #[cfg(target_os = "android")]
        {
            tokio::select! {
                msg = ws.next() => {
                    let Some(msg) = msg else { lost = true; break };
                    match msg? {
                        Message::Text(t) => {
                            if is_heartbeat(&t) { continue; }
                            let env: Envelope = match serde_json::from_str(&t) {
                                Ok(e) => e,
                                Err(_) => continue,
                            };
                            if env.from != server_from { continue; }
                            if let Some(ref to) = env.to {
                                if to != &client_from { continue; }
                            }
                            if env.t == "alive" {
                                watchdog.as_mut().reset(Instant::now() + Duration::from_secs(35));
                                continue;
                            }
                            if env.t == "close" { break; }
                            if env.t != "data" { continue; }
                            watchdog.as_mut().reset(Instant::now() + Duration::from_secs(35));
                            let Some(ref d) = env.d else { continue };
                            let inner = match Inner::decode(&mut session, &env, d) {
                                Ok(i) => i,
                                Err(_) => continue,
                            };
                            if let Some(b64) = inner.b64 {
                                if let Ok(bytes) = B64.decode(b64) {
                                    out.write_all(&bytes)?;
                                    out.flush()?;
                                }
                            }
                        }
                        Message::Ping(_) | Message::Pong(_) | Message::Binary(_) | Message::Frame(_) => {}
                        Message::Close(_) => break,
                    }
                }
                Some(bytes) = stdin_rx.recv() => {
                    for chunk in bytes.chunks(CHUNK) {
                        let mut env = Envelope::new("data", &client_from, Some(&server_from), seq);
                        seq += 1;
                        let inner = Inner {
                            t: "data".into(),
                            proof: None,
                            reason: None,
                            b64: Some(B64.encode(chunk)),
                            cols: None,
                            rows: None,
                        };
                        env.d = Some(inner.encode(&mut session, &env)?);
                        ws.send(Message::Text(env.to_json()?)).await?;
                    }
                }
                _ = tick.tick() => {
                    let mut env = Envelope::new("ping", &client_from, Some(&server_from), seq);
                    seq += 1;
                    let inner = Inner {
                        t: "ping".into(),
                        proof: None,
                        reason: None,
                        b64: None,
                        cols: None,
                        rows: None,
                    };
                    env.d = Some(inner.encode(&mut session, &env)?);
                    if ws.send(Message::Text(env.to_json()?)).await.is_err() {
                        lost = true;
                        break;
                    }
                }
                _ = watchdog.as_mut() => {
                    lost = true;
                    break;
                }
            }
        }
    }

    drop(_raw);
    if lost {
        eprintln!("Error: server unreachable");
    }
    Ok(())
}
