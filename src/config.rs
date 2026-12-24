use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
#[cfg(not(target_os = "android"))]
use nix::sys::signal::kill;
#[cfg(not(target_os = "android"))]
use nix::unistd::Pid;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{derive_id, hash_password, random_bytes};

pub const DEFAULT_HUB: &str = "https://event-hub.hrv-clan.workers.dev";

pub fn user_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("HOME not found"))?;
    let dir = home.join(".sc");
    let existed = dir.exists();
    fs::create_dir_all(&dir)?;
    if !existed {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// SC_CONFIG_FILE overrides ~/.sc/daemon.conf (and its sibling pid/log).
pub fn config_file_path() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("SC_CONFIG_FILE") {
        if !p.trim().is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Ok(user_dir()?.join("daemon.conf"))
}

pub fn runtime_dir() -> Result<PathBuf> {
    let path = config_file_path()?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let existed = dir.exists();
    fs::create_dir_all(&dir)?;
    if !existed && dir != Path::new(".") {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

pub fn log_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("daemon.log"))
}

/// Simple UTC timestamp YYYY-MM-DD HH:MM:SS without extra deps.
fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

/// Prefer /dev/tty (no echo); fallback to stdin when no controlling tty.
pub fn prompt_pw(prompt: &str) -> Result<String> {
    #[cfg(not(target_os = "android"))]
    {
        match rpassword::prompt_password(prompt) {
            Ok(p) => return Ok(p),
            Err(_) => {}
        }
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

pub fn log(msg: &str) {
    if let Ok(path) = log_path() {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > 1024 * 1024 {
                let _ = fs::rename(&path, path.with_extension("log.old"));
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "[{}] {}", utc_now(), msg);
        }
    }
}

/// Convert wss:// -> https:// for display.
pub fn http_url(ws: &str) -> String {
    if let Some(rest) = ws.strip_prefix("wss://") {
        format!("https://{}", rest.trim_end_matches('/'))
    } else if let Some(rest) = ws.strip_prefix("ws://") {
        format!("http://{}", rest.trim_end_matches('/'))
    } else {
        ws.trim_end_matches('/').to_string()
    }
}

/// Chấp nhận https://, http://, ws://, wss:// hoặc bare host.
pub fn ws_url(raw: &str) -> String {
    let mut s = raw.trim().trim_end_matches('/').to_string();
    if let Some(rest) = s.strip_prefix("https://") {
        s = format!("wss://{rest}");
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = format!("ws://{rest}");
    } else if !s.starts_with("ws://") && !s.starts_with("wss://") {
        s = format!("wss://{s}");
    }
    format!("{s}/")
}

fn parse_kv(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    m
}

pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn ensure_dir() -> Result<PathBuf> {
    runtime_dir()
}

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub id: String,
    pub public_key: String,
    pub private_key: String,
    pub password_salt: String,
    pub password_hash: String,
    pub server_url: String,
}

impl DaemonConfig {
    pub fn path() -> Result<PathBuf> {
        config_file_path()
    }

    pub fn load() -> Result<Self> {
        let text = fs::read_to_string(Self::path()?)
            .map_err(|_| anyhow!("no config (run 'sc --server start')"))?;
        let m = parse_kv(&text);
        let get = |k: &str| -> Result<String> {
            m.get(k)
                .cloned()
                .ok_or_else(|| anyhow!("bad config"))
        };
        Ok(Self {
            id: get("id")?,
            public_key: get("public_key")?,
            private_key: get("private_key")?,
            password_salt: get("password_salt")?,
            password_hash: get("password_hash")?,
            server_url: ws_url(m.get("server_url").map(|s| s.as_str()).unwrap_or(DEFAULT_HUB)),
        })
    }

    pub fn save(&self) -> Result<()> {
        ensure_dir()?;
        let body = format!(
            "# sc daemon config\nid={}\npublic_key={}\nprivate_key={}\npassword_salt={}\npassword_hash={}\nserver_url={}\n",
            self.id,
            self.public_key,
            self.private_key,
            self.password_salt,
            self.password_hash,
            self.server_url
        );
        write_atomic(&Self::path()?, body.as_bytes(), 0o600)
    }

    pub fn init(server_url: &str) -> Result<Self> {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        let pub_b64 = B64.encode(public.as_bytes());
        let id = derive_id(public.as_bytes());

        let pw = prompt_pw("Password: ")?;
        let pw2 = prompt_pw("Confirm password: ")?;
        if pw != pw2 {
            return Err(anyhow!("passwords do not match"));
        }
        let salt = random_bytes(16);
        let hash = hex::encode(hash_password(&pw, &salt)?);

        Ok(Self {
            id,
            public_key: pub_b64,
            private_key: B64.encode(secret.to_bytes()),
            password_salt: B64.encode(salt),
            password_hash: hash,
            server_url: ws_url(server_url),
        })
    }
}

/// client.conf: chỉ cần server_url nếu tự host hub.
pub fn client_url() -> Result<Option<String>> {
    let path = user_dir()?.join("client.conf");
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse_kv(&text).get("server_url").map(|s| ws_url(s))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// known_servers: `<id>=<pubkey_b64>@<hub_url>` để phát hiện đổi key / đổi hub.
pub struct KnownServers {
    path: PathBuf,
    entries: HashMap<String, (String, String)>,
}

impl KnownServers {
    pub fn load() -> Result<Self> {
        let path = user_dir()?.join("known_servers");
        let mut entries = HashMap::new();
        match fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((id, val)) = line.split_once('=') {
                        if let Some((pubkey, url)) = val.split_once('@') {
                            entries.insert(id.to_string(), (pubkey.to_string(), url.to_string()));
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(Self { path, entries })
    }

    pub fn get(&self, id: &str) -> Option<&(String, String)> {
        self.entries.get(id)
    }

    pub fn trust(&mut self, id: &str, pubkey: &str, url: &str) -> Result<()> {
        let _ = user_dir()?;
        let mut existing = fs::read_to_string(&self.path).unwrap_or_default();
        if !existing.ends_with('\n') && !existing.is_empty() {
            existing.push('\n');
        }
        existing.push_str(&format!("{id}={pubkey}@{url}\n"));
        write_atomic(&self.path, existing.as_bytes(), 0o600)?;
        self.entries
            .insert(id.to_string(), (pubkey.to_string(), url.to_string()));
        Ok(())
    }
}

pub fn pid_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("daemon.pid"))
}

pub fn read_pid() -> Option<u32> {
    fs::read_to_string(pid_path().ok()?)
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "android")]
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "android"))]
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    !matches!(kill(Pid::from_raw(pid as i32), None), Err(nix::errno::Errno::ESRCH))
}

pub fn write_pid(pid: u32) -> Result<()> {
    ensure_dir()?;
    write_atomic(&pid_path()?, format!("{pid}\n").as_bytes(), 0o600)
}

pub fn remove_pid() {
    if let Ok(p) = pid_path() {
        let _ = fs::remove_file(p);
    }
}
