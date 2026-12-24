use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, StreamExt};
#[cfg(not(target_os = "android"))]
use nix::sys::signal::{kill, Signal};
#[cfg(not(target_os = "android"))]
use nix::unistd::{setsid, Pid};
#[cfg(not(target_os = "android"))]
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
#[cfg(not(target_os = "android"))]
use portable_pty::Child as PtyChild;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, sleep, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{self, DaemonConfig};
use crate::crypto::{self, Session};
use crate::protocol::{is_heartbeat, Envelope, Inner, CHUNK};

#[cfg(not(target_os = "android"))]
type DynMaster = Box<dyn MasterPty + Send>;

struct ClientSession {
    crypto: Session,
    writer_tx: Option<std_mpsc::Sender<Vec<u8>>>,
    last_seen: Instant,
    #[cfg(not(target_os = "android"))]
    master: Option<DynMaster>,
    #[cfg(not(target_os = "android"))]
    child: Option<Box<dyn PtyChild + Send + Sync>>,
    #[cfg(target_os = "android")]
    child: Option<std::process::Child>,
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
        }
    }
}

fn log(msg: &str) {
    config::log(msg);
}

/// Removes the pid file on exit only if it still belongs to this process.
struct PidGuard(u32);

impl Drop for PidGuard {
    fn drop(&mut self) {
        if config::read_pid() == Some(self.0) {
            config::remove_pid();
        }
    }
}

/// Ensures only one daemon runs per config file and claims the pid file.
fn claim_pid() -> Result<PidGuard> {
    let my_pid = std::process::id();
    if let Some(pid) = config::read_pid() {
        if pid != my_pid && config::pid_alive(pid) {
            return Err(anyhow!("already running (pid {pid})"));
        }
        if pid == my_pid {
            // Started by cmd_start, which already wrote our pid.
            return Ok(PidGuard(my_pid));
        }
        config::remove_pid();
    }
    config::ensure_dir()?;
    config::write_pid(my_pid)?;
    Ok(PidGuard(my_pid))
}

#[cfg(not(target_os = "android"))]
fn signal_daemon(sig: Signal) -> Result<()> {
    let pid = config::read_pid().ok_or_else(|| anyhow!("daemon not running"))?;
    if !config::pid_alive(pid) {
        config::remove_pid();
        return Err(anyhow!("daemon not running"));
    }
    kill(Pid::from_raw(pid as i32), sig)?;
    Ok(())
}

fn wait_stopped(pid: u32, secs: u64) -> bool {
    for _ in 0..secs * 10 {
        if !config::pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !config::pid_alive(pid)
}

pub fn cmd_start(server_url: Option<String>) -> Result<()> {
    config::ensure_dir()?;
    if let Some(pid) = config::read_pid() {
        if config::pid_alive(pid) {
            return Err(anyhow!("already running"));
        }
        config::remove_pid();
    }

    if !DaemonConfig::path()?.exists() {
        let cfg = DaemonConfig::init(server_url.as_deref().unwrap_or(config::DEFAULT_HUB))?;
        cfg.save()?;
        log(&format!("Config created, id={}", cfg.id));
    } else if let Some(url) = server_url {
        let mut cfg = DaemonConfig::load()?;
        cfg.server_url = config::ws_url(&url);
        cfg.save()?;
        log(&format!("Hub set to {}", cfg.server_url));
    }

    let log_path = config::log_path()?;
    let out_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let err_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let exe = std::env::current_exe()?;
    let child = std::process::Command::new(exe)
        .arg("--daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()?;
    config::write_pid(child.id())?;
    log(&format!("Started pid={}", child.id()));
    Ok(())
}

#[cfg(target_os = "android")]
pub fn cmd_stop() -> Result<()> {
    let pid = config::read_pid().ok_or_else(|| anyhow!("daemon not running"))?;
    if !config::pid_alive(pid) {
        config::remove_pid();
        return Err(anyhow!("daemon not running"));
    }
    let status = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()?;
    if !status.success() {
        return Err(anyhow!("kill failed"));
    }
    if wait_stopped(pid, 3) {
        config::remove_pid();
        println!("Stopped");
        Ok(())
    } else {
        Err(anyhow!("stop failed"))
    }
}

#[cfg(not(target_os = "android"))]
pub fn cmd_stop() -> Result<()> {
    let pid = config::read_pid().ok_or_else(|| anyhow!("daemon not running"))?;
    if !config::pid_alive(pid) {
        config::remove_pid();
        return Err(anyhow!("daemon not running"));
    }
    kill(Pid::from_raw(pid as i32), Signal::SIGTERM)?;
    if wait_stopped(pid, 3) {
        config::remove_pid();
        println!("Stopped");
        Ok(())
    } else {
        Err(anyhow!("stop failed"))
    }
}

pub fn cmd_restart(server_url: Option<String>) -> Result<()> {
    if config::read_pid().is_some() {
        let _ = cmd_stop();
    }
    cmd_start(server_url)
}

pub fn cmd_connect_info() -> Result<()> {
    let cfg = DaemonConfig::load()?;
    println!("[ID]: {}", cfg.id);
    println!("[SERVER]: {}", config::http_url(&cfg.server_url));
    println!("[FINGERPOINT]: {}", crypto::fingerprint(&cfg.public_key)?);
    Ok(())
}

pub fn cmd_passwd() -> Result<()> {
    let mut cfg = DaemonConfig::load()?;
    let pw = config::prompt_pw("New password: ")?;
    let pw2 = config::prompt_pw("Confirm: ")?;
    if pw != pw2 {
        return Err(anyhow!("passwords do not match"));
    }
    let salt = crypto::random_bytes(16);
    cfg.password_hash = hex::encode(crypto::hash_password(&pw, &salt)?);
    cfg.password_salt = B64.encode(salt);
    cfg.save()?;
    #[cfg(not(target_os = "android"))]
    if config::read_pid().map(config::pid_alive).unwrap_or(false) {
        signal_daemon(Signal::SIGHUP)?;
    }
    log("Password updated");
    println!("Password updated");
    Ok(())
}

pub fn cmd_url(new_url: &str) -> Result<()> {
    let mut cfg = DaemonConfig::load()?;
    cfg.server_url = config::ws_url(new_url);
    cfg.save()?;
    #[cfg(not(target_os = "android"))]
    if config::read_pid().map(config::pid_alive).unwrap_or(false) {
        signal_daemon(Signal::SIGHUP)?;
    }
    log(&format!("Hub set to {}", cfg.server_url));
    println!("Hub updated");
    Ok(())
}

pub async fn run_daemon() -> Result<()> {
    #[cfg(not(target_os = "android"))]
    {
        run_daemon_linux().await
    }
    #[cfg(target_os = "android")]
    {
        run_daemon_android().await
    }
}

#[cfg(not(target_os = "android"))]
async fn run_daemon_linux() -> Result<()> {
    // Fail fast if there is no config; cmd_start creates it before spawning.
    DaemonConfig::load()?;
    let _pid_guard = claim_pid()?;
    let _ = setsid();
    log("Daemon up");

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    loop {
        let cfg = match DaemonConfig::load() {
            Ok(c) => c,
            Err(e) => {
                log(&format!("Config error: {e}"));
                tokio::select! {
                    _ = sleep(Duration::from_secs(5)) => {}
                    _ = wait_shutdown(&mut term, &mut int) => break,
                }
                continue;
            }
        };
        match serve_once(&cfg, &shutdown_tx, &mut term, &mut int).await {
            Ok(()) => {
                if *shutdown_rx.borrow() { break; }
            }
            Err(e) => {
                log(&format!("Hub error: {e}"));
                if *shutdown_rx.borrow() { break; }
            }
        }
        tokio::select! {
            _ = sleep(Duration::from_secs(2)) => {}
            _ = wait_shutdown(&mut term, &mut int) => break,
        }
    }
    log("Daemon down");
    Ok(())
}

#[cfg(not(target_os = "android"))]
async fn wait_shutdown(
    term: &mut tokio::signal::unix::Signal,
    int: &mut tokio::signal::unix::Signal,
) {
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(target_os = "android")]
async fn run_daemon_android() -> Result<()> {
    DaemonConfig::load()?;
    let _pid_guard = claim_pid()?;
    log("Daemon up");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    loop {
        let cfg = match DaemonConfig::load() {
            Ok(c) => c,
            Err(e) => {
                log(&format!("Config error: {e}"));
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        tokio::select! {
            r = serve_once(&cfg, &shutdown_tx) => {
                if let Err(e) = r {
                    log(&format!("Hub error: {e}"));
                }
                if *shutdown_rx.borrow() { break; }
            }
        }
        tokio::select! {
            _ = sleep(Duration::from_secs(2)) => {}
        }
    }
    log("Daemon down");
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn spawn_pty(
    cid: String,
    pty_tx: mpsc::UnboundedSender<(String, Vec<u8>)>,
    done_tx: mpsc::UnboundedSender<String>,
) -> Result<(std_mpsc::Sender<Vec<u8>>, DynMaster, Box<dyn PtyChild + Send + Sync>)> {
    let pty_system = native_pty_system();
    let size = PtySize {
        rows: 24,
        cols: 80,
        pixel_width: 0,
        pixel_height: 0,
    };
    let pair = pty_system.openpty(size)?;
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let mut cmd = CommandBuilder::new(shell);
    if let Ok(home) = std::env::var("HOME") {
        cmd.cwd(home);
    }
    cmd.env("TERM", "xterm-256color");
    let child = pair.slave.spawn_command(cmd)?;
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader()?;
    let writer = pair.master.take_writer()?;
    let (wtx, wrx) = std_mpsc::channel::<Vec<u8>>();

    std::thread::spawn(move || {
        let mut w = writer;
        while let Ok(bytes) = wrx.recv() {
            if w.write_all(&bytes).is_err() || w.flush().is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pty_tx.send((cid.clone(), buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = done_tx.send(cid);
    });

    Ok((wtx, pair.master, child))
}

#[cfg(target_os = "android")]
fn spawn_pty(
    cid: String,
    pty_tx: mpsc::UnboundedSender<(String, Vec<u8>)>,
    done_tx: mpsc::UnboundedSender<String>,
) -> Result<(std_mpsc::Sender<Vec<u8>>, std::process::Child)> {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/system/bin/sh".to_string());
    let mut cmd = std::process::Command::new(shell);
    if let Ok(home) = std::env::var("HOME") {
        cmd.current_dir(home);
    }
    cmd.env("TERM", "xterm-256color");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn()?;

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (wtx, wrx) = std_mpsc::channel::<Vec<u8>>();

    std::thread::spawn(move || {
        let mut w = stdin;
        while let Ok(bytes) = wrx.recv() {
            if w.write_all(&bytes).is_err() || w.flush().is_err() {
                break;
            }
        }
    });
    let stderr_tx = pty_tx.clone();
    let stderr_cid = cid.clone();
    std::thread::spawn(move || {
        let mut reader = stderr;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stderr_tx.send((stderr_cid.clone(), buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });
    std::thread::spawn(move || {
        let mut reader = stdout;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pty_tx.send((cid.clone(), buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = done_tx.send(cid);
    });

    Ok((wtx, child))
}

#[cfg(not(target_os = "android"))]
async fn serve_once(
    cfg: &DaemonConfig,
    shutdown_tx: &watch::Sender<bool>,
    term: &mut tokio::signal::unix::Signal,
    int: &mut tokio::signal::unix::Signal,
) -> Result<()> {
    let secret = crypto::decode_secret(&cfg.private_key)?;
    let uri = cfg.server_url.clone();
    let mut req = uri.clone().into_client_request()?;
    req.headers_mut()
        .insert("X-Room-Key", HeaderValue::from_str(&cfg.id)?);
    let connect = tokio_tungstenite::connect_async(req);
    tokio::pin!(connect);
    let (mut ws, _) = tokio::select! {
        res = &mut connect => match res {
            Ok(v) => v,
            Err(e) => {
                log(&format!("Connect failed: {e:#}"));
                return Err(anyhow!("connect failed"));
            }
        },
        _ = wait_shutdown(term, int) => {
            log("Signal received");
            let _ = shutdown_tx.send(true);
            return Ok(());
        }
    };
    log(&format!("Connected to {uri}"));

    let my_from = hex::encode(crypto::random_bytes(8));
    let server_nonce = B64.encode(crypto::random_bytes(18));
    let mut seq: u64 = 0;
    let mut sessions: HashMap<String, ClientSession> = HashMap::new();
    let (pty_tx, mut pty_rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<String>();

    let mut hello = Envelope::new("hello", &my_from, None, seq);
    hello.role = Some("server".into());
    hello.pubkey = Some(cfg.public_key.clone());
    hello.nonce = Some(server_nonce.clone());
    hello.salt = Some(cfg.password_salt.clone());
    ws.send(Message::Text(hello.to_json()?)).await?;
    seq += 1;

    let mut tick = interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            msg = ws.next() => {
                let Some(msg) = msg else { break };
                match msg? {
                    Message::Text(t) => {
                        if is_heartbeat(&t) { continue; }
                        let env: Envelope = match serde_json::from_str(&t) {
                            Ok(e) => e,
                            Err(_) => continue,
                        };
                        if env.from == my_from { continue; }
                        if let Some(ref to) = env.to {
                            if to != &my_from { continue; }
                        }

                        match env.t.as_str() {
                            "discover" => {
                                let mut h = Envelope::new("hello", &my_from, Some(&env.from), seq);
                                seq += 1;
                                h.role = Some("server".into());
                                h.pubkey = Some(cfg.public_key.clone());
                                h.nonce = Some(server_nonce.clone());
                                h.salt = Some(cfg.password_salt.clone());
                                ws.send(Message::Text(h.to_json()?)).await?;
                                log(&format!("Discover from {}", env.from));
                            }
                            "session" => {
                                if sessions.contains_key(&env.from) { continue; }
                                let (Some(eph), Some(payload), Some(client_nonce)) =
                                    (env.eph.as_deref(), env.d.as_deref(), env.nonce.as_deref())
                                else { continue };
                                match crypto::server_handshake(
                                    &secret, &cfg.public_key, &server_nonce, &cfg.id,
                                    eph, payload, client_nonce,
                                ) {
                                    Ok(mut crypto) => {
                                        let mut ack = Envelope::new("session_ok", &my_from, Some(&env.from), seq);
                                        seq += 1;
                                        let inner = Inner { t: "ok".into(), proof: None, reason: None, b64: None, cols: None, rows: None };
                                        ack.d = Some(inner.encode(&mut crypto, &ack)?);
                                        ws.send(Message::Text(ack.to_json()?)).await?;
                                        sessions.insert(env.from.clone(), ClientSession {
                                            crypto,
                                            writer_tx: None,
                                            last_seen: Instant::now(),
                                            master: None,
                                            child: None,
                                        });
                                        log(&format!("Session ok {}", env.from));
                                    }
                                    Err(e) => log(&format!("Session fail {}: {e}", env.from)),
                                }
                            }
                            "auth" | "data" | "resize" | "ping" | "close" => {
                                let Some(s) = sessions.get_mut(&env.from) else { continue };
                                let Some(ref d) = env.d else { continue };
                                let inner = match Inner::decode(&mut s.crypto, &env, d) {
                                    Ok(i) => i,
                                    Err(_) => { log(&format!("Decrypt fail {}", env.from)); sessions.remove(&env.from); continue; }
                                };
                                s.last_seen = Instant::now();
                                let cid = env.from.clone();
                                match inner.t.as_str() {
                                    "auth" => {
                                        let expected = match hex::decode(&cfg.password_hash) {
                                            Ok(b) => b,
                                            Err(_) => continue,
                                        };
                                        let given = inner.proof.as_deref()
                                            .and_then(|p| hex::decode(p).ok())
                                            .unwrap_or_default();
                                        let ok = crypto::ct_eq(&expected, &given);
                                        let resp_t = if ok { "auth_ok" } else { "auth_fail" };
                                        let mut resp = Envelope::new(resp_t, &my_from, Some(&cid), seq);
                                        seq += 1;
                                        let inner_resp = Inner {
                                            t: resp_t.into(),
                                            proof: None,
                                            reason: if ok { None } else { Some("Bad password".into()) },
                                            b64: None, cols: None, rows: None,
                                        };
                                        resp.d = Some(inner_resp.encode(&mut s.crypto, &resp)?);
                                        if let Err(e) = ws.send(Message::Text(resp.to_json()?)).await {
                                            return Err(e.into());
                                        }
                                        log(&format!("Auth {} {}", cid, if ok { "ok" } else { "fail" }));
                                        if ok && s.child.is_none() {
                                            match spawn_pty(cid.clone(), pty_tx.clone(), done_tx.clone()) {
                                                Ok((wtx, master, child)) => {
                                                    if let Some(s) = sessions.get_mut(&cid) {
                                                        s.writer_tx = Some(wtx);
                                                        s.master = Some(master);
                                                        s.child = Some(child);
                                                    }
                                                    log(&format!("Shell start {cid}"));
                                                }
                                                Err(e) => log(&format!("PTY fail {cid}: {e}")),
                                            }
                                        }
                                    }
                                    "data" => {
                                        if let (Some(bytes_b64), Some(wtx)) = (inner.b64.as_deref(), s.writer_tx.as_ref()) {
                                            if let Ok(bytes) = B64.decode(bytes_b64) {
                                                let _ = wtx.send(bytes);
                                            }
                                        }
                                    }
                                    "resize" => {
                                        if let (Some(cols), Some(rows), Some(master)) =
                                            (inner.cols, inner.rows, s.master.as_ref())
                                        {
                                            let _ = master.resize(PtySize {
                                                rows, cols, pixel_width: 0, pixel_height: 0,
                                            });
                                        }
                                    }
                                    "close" => {
                                        log(&format!("Close {}", cid));
                                        sessions.remove(&cid);
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }
                    Message::Binary(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                    Message::Close(_) => break,
                }
            }
            Some((cid, bytes)) = pty_rx.recv() => {
                let Some(s) = sessions.get_mut(&cid) else { continue };
                for chunk in bytes.chunks(CHUNK) {
                    let mut env = Envelope::new("data", &my_from, Some(&cid), seq);
                    seq += 1;
                    let inner = Inner {
                        t: "data".into(), proof: None, reason: None,
                        b64: Some(B64.encode(chunk)), cols: None, rows: None,
                    };
                    match inner.encode(&mut s.crypto, &env) {
                        Ok(d) => { env.d = Some(d); }
                        Err(_) => { sessions.remove(&cid); break; }
                    }
                    if ws.send(Message::Text(env.to_json()?)).await.is_err() {
                        return Err(anyhow!("disconnected"));
                    }
                }
            }
            Some(cid) = done_rx.recv() => {
                log(&format!("Shell end {cid}"));
                if let Some(mut s) = sessions.remove(&cid) {
                    let mut env = Envelope::new("close", &my_from, Some(&cid), seq);
                    seq += 1;
                    let inner = Inner { t: "close".into(), proof: None, reason: None, b64: None, cols: None, rows: None };
                    if let Ok(d) = inner.encode(&mut s.crypto, &env) {
                        env.d = Some(d);
                        let _ = ws.send(Message::Text(env.to_json()?)).await;
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let stale: Vec<String> = sessions
                    .iter()
                    .filter(|(_, s)| now.duration_since(s.last_seen) > Duration::from_secs(45))
                    .map(|(cid, _)| cid.clone())
                    .collect();
                for cid in stale {
                    log(&format!("Session timeout {cid}"));
                    sessions.remove(&cid);
                }
                let alive = Envelope::new("alive", &my_from, None, seq);
                seq += 1;
                if ws.send(Message::Text(alive.to_json()?)).await.is_err() {
                    break;
                }
            }
            _ = wait_shutdown(term, int) => {
                log("Signal received: sending close");
                let bye = Envelope::new("close", &my_from, None, seq);
                let _ = ws.send(Message::Text(bye.to_json()?)).await;
                let _ = shutdown_tx.send(true);
                break;
            }
        }
    }
    log("Disconnected from hub");
    Ok(())
}

#[cfg(target_os = "android")]
async fn serve_once(
    cfg: &DaemonConfig,
    shutdown_tx: &watch::Sender<bool>,
) -> Result<()> {
    let secret = crypto::decode_secret(&cfg.private_key)?;
    let uri = cfg.server_url.clone();
    let mut req = uri.clone().into_client_request()?;
    req.headers_mut()
        .insert("X-Room-Key", HeaderValue::from_str(&cfg.id)?);
    let (mut ws, _) = match tokio_tungstenite::connect_async(req).await {
        Ok(v) => v,
        Err(e) => {
            log(&format!("Connect failed: {e:#}"));
            return Err(anyhow!("connect failed"));
        }
    };
    log(&format!("Connected to {uri}"));

    let my_from = hex::encode(crypto::random_bytes(8));
    let server_nonce = B64.encode(crypto::random_bytes(18));
    let mut seq: u64 = 0;
    let mut sessions: HashMap<String, ClientSession> = HashMap::new();
    let (pty_tx, mut pty_rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<String>();

    let mut hello = Envelope::new("hello", &my_from, None, seq);
    hello.role = Some("server".into());
    hello.pubkey = Some(cfg.public_key.clone());
    hello.nonce = Some(server_nonce.clone());
    hello.salt = Some(cfg.password_salt.clone());
    ws.send(Message::Text(hello.to_json()?)).await?;
    seq += 1;

    let mut tick = interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            msg = ws.next() => {
                let Some(msg) = msg else { break };
                match msg? {
                    Message::Text(t) => {
                        if is_heartbeat(&t) { continue; }
                        let env: Envelope = match serde_json::from_str(&t) {
                            Ok(e) => e,
                            Err(_) => continue,
                        };
                        if env.from == my_from { continue; }
                        if let Some(ref to) = env.to {
                            if to != &my_from { continue; }
                        }

                        match env.t.as_str() {
                            "discover" => {
                                let mut h = Envelope::new("hello", &my_from, Some(&env.from), seq);
                                seq += 1;
                                h.role = Some("server".into());
                                h.pubkey = Some(cfg.public_key.clone());
                                h.nonce = Some(server_nonce.clone());
                                h.salt = Some(cfg.password_salt.clone());
                                ws.send(Message::Text(h.to_json()?)).await?;
                                log(&format!("Discover from {}", env.from));
                            }
                            "session" => {
                                if sessions.contains_key(&env.from) { continue; }
                                let (Some(eph), Some(payload), Some(client_nonce)) =
                                    (env.eph.as_deref(), env.d.as_deref(), env.nonce.as_deref())
                                else { continue };
                                match crypto::server_handshake(
                                    &secret, &cfg.public_key, &server_nonce, &cfg.id,
                                    eph, payload, client_nonce,
                                ) {
                                    Ok(mut crypto) => {
                                        let mut ack = Envelope::new("session_ok", &my_from, Some(&env.from), seq);
                                        seq += 1;
                                        let inner = Inner { t: "ok".into(), proof: None, reason: None, b64: None, cols: None, rows: None };
                                        ack.d = Some(inner.encode(&mut crypto, &ack)?);
                                        ws.send(Message::Text(ack.to_json()?)).await?;
                                        sessions.insert(env.from.clone(), ClientSession {
                                            crypto,
                                            writer_tx: None,
                                            last_seen: Instant::now(),
                                            child: None,
                                        });
                                        log(&format!("Session ok {}", env.from));
                                    }
                                    Err(e) => log(&format!("Session fail {}: {e}", env.from)),
                                }
                            }
                            "auth" | "data" | "ping" | "close" => {
                                let Some(s) = sessions.get_mut(&env.from) else { continue };
                                let Some(ref d) = env.d else { continue };
                                let inner = match Inner::decode(&mut s.crypto, &env, d) {
                                    Ok(i) => i,
                                    Err(_) => { log(&format!("Decrypt fail {}", env.from)); sessions.remove(&env.from); continue; }
                                };
                                s.last_seen = Instant::now();
                                let cid = env.from.clone();
                                match inner.t.as_str() {
                                    "auth" => {
                                        let expected = match hex::decode(&cfg.password_hash) {
                                            Ok(b) => b,
                                            Err(_) => continue,
                                        };
                                        let given = inner.proof.as_deref()
                                            .and_then(|p| hex::decode(p).ok())
                                            .unwrap_or_default();
                                        let ok = crypto::ct_eq(&expected, &given);
                                        let resp_t = if ok { "auth_ok" } else { "auth_fail" };
                                        let mut resp = Envelope::new(resp_t, &my_from, Some(&cid), seq);
                                        seq += 1;
                                        let inner_resp = Inner {
                                            t: resp_t.into(),
                                            proof: None,
                                            reason: if ok { None } else { Some("Bad password".into()) },
                                            b64: None, cols: None, rows: None,
                                        };
                                        resp.d = Some(inner_resp.encode(&mut s.crypto, &resp)?);
                                        if let Err(e) = ws.send(Message::Text(resp.to_json()?)).await {
                                            return Err(e.into());
                                        }
                                        log(&format!("Auth {} {}", cid, if ok { "ok" } else { "fail" }));
                                        if ok && s.child.is_none() {
                                            match spawn_pty(cid.clone(), pty_tx.clone(), done_tx.clone()) {
                                                Ok((wtx, child)) => {
                                                    if let Some(s) = sessions.get_mut(&cid) {
                                                        s.writer_tx = Some(wtx);
                                                        s.child = Some(child);
                                                    }
                                                    log(&format!("Shell start {cid}"));
                                                }
                                                Err(e) => log(&format!("PTY fail {cid}: {e}")),
                                            }
                                        }
                                    }
                                    "data" => {
                                        if let (Some(bytes_b64), Some(wtx)) = (inner.b64.as_deref(), s.writer_tx.as_ref()) {
                                            if let Ok(bytes) = B64.decode(bytes_b64) {
                                                let _ = wtx.send(bytes);
                                            }
                                        }
                                    }
                                    "close" => {
                                        log(&format!("Close {}", cid));
                                        sessions.remove(&cid);
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }
                    Message::Binary(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                    Message::Close(_) => break,
                }
            }
            Some((cid, bytes)) = pty_rx.recv() => {
                let Some(s) = sessions.get_mut(&cid) else { continue };
                for chunk in bytes.chunks(CHUNK) {
                    let mut env = Envelope::new("data", &my_from, Some(&cid), seq);
                    seq += 1;
                    let inner = Inner {
                        t: "data".into(), proof: None, reason: None,
                        b64: Some(B64.encode(chunk)), cols: None, rows: None,
                    };
                    match inner.encode(&mut s.crypto, &env) {
                        Ok(d) => { env.d = Some(d); }
                        Err(_) => { sessions.remove(&cid); break; }
                    }
                    if ws.send(Message::Text(env.to_json()?)).await.is_err() {
                        return Err(anyhow!("disconnected"));
                    }
                }
            }
            Some(cid) = done_rx.recv() => {
                log(&format!("Shell end {cid}"));
                if let Some(mut s) = sessions.remove(&cid) {
                    let mut env = Envelope::new("close", &my_from, Some(&cid), seq);
                    seq += 1;
                    let inner = Inner { t: "close".into(), proof: None, reason: None, b64: None, cols: None, rows: None };
                    if let Ok(d) = inner.encode(&mut s.crypto, &env) {
                        env.d = Some(d);
                        let _ = ws.send(Message::Text(env.to_json()?)).await;
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let stale: Vec<String> = sessions
                    .iter()
                    .filter(|(_, s)| now.duration_since(s.last_seen) > Duration::from_secs(45))
                    .map(|(cid, _)| cid.clone())
                    .collect();
                for cid in stale {
                    log(&format!("Session timeout {cid}"));
                    sessions.remove(&cid);
                }
                let alive = Envelope::new("alive", &my_from, None, seq);
                seq += 1;
                if ws.send(Message::Text(alive.to_json()?)).await.is_err() {
                    break;
                }
            }
        }
    }
    log("Disconnected from hub");
    Ok(())
}
