use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};

/// Giới hạn chunk trước khi base64 (~22KB/frame), an toàn với limit của DO.
pub const CHUNK: usize = 16 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Envelope {
    pub t: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default)]
    pub n: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eph: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d: Option<String>,
}

impl Envelope {
    pub fn new(t: &str, from: &str, to: Option<&str>, n: u64) -> Self {
        Self {
            t: t.to_string(),
            from: from.to_string(),
            to: to.map(|s| s.to_string()),
            n,
            role: None,
            pubkey: None,
            nonce: None,
            salt: None,
            eph: None,
            d: None,
        }
    }

    /// AAD gắn vào từng message mã hoá: chống tráo frame giữa các peer / reorder.
    pub fn aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            self.t,
            self.from,
            self.to.as_deref().unwrap_or(""),
            self.n
        )
        .into_bytes()
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}

/// Nội dung bên trong lớp mã hoá AES-GCM.
#[derive(Serialize, Deserialize, Debug)]
pub struct Inner {
    pub t: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
}

impl Inner {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(b)?)
    }

    pub fn encode(&self, session: &mut crate::crypto::Session, env: &Envelope) -> Result<String> {
        let ct = session.encrypt(&self.to_bytes()?, &env.aad())?;
        Ok(B64.encode(ct))
    }

    pub fn decode(
        session: &mut crate::crypto::Session,
        env: &Envelope,
        d: &str,
    ) -> Result<Self> {
        let ct = B64.decode(d)?;
        let plain = session.decrypt(&ct, &env.aad())?;
        Self::from_bytes(&plain)
    }
}

pub fn is_heartbeat(text: &str) -> bool {
    text == "ping" || text == "pong"
}
