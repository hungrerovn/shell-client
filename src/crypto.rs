use anyhow::{anyhow, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

/// id = 12 chữ số thập phân lấy từ sha256(public key), chia 3:3:3:3
pub fn derive_id(pub_bytes: &[u8]) -> String {
    let h = Sha256::digest(pub_bytes);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    let num = u64::from_be_bytes(b) % 1_000_000_000_000;
    let s = format!("{num:012}");
    format!("{}:{}:{}:{}", &s[0..3], &s[3..6], &s[6..9], &s[9..12])
}

/// Fingerprint dễ đọc kiểu SSH: AA:BB:CC:...
pub fn fingerprint(pub_b64: &str) -> Result<String> {
    let bytes = B64.decode(pub_b64).map_err(|_| anyhow!("bad key"))?;
    let h = Sha256::digest(bytes);
    Ok(h.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

pub fn hash_password(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

fn gcm_nonce(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    n
}

fn kek_for_seal(shared: &[u8; 32], aad: &str) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(aad.as_bytes()), shared);
    let mut key = [0u8; 32];
    hk.expand(b"sc-session-seal-v1", &mut key)
        .map_err(|e| anyhow!("hkdf: {e}"))?;
    Ok(key)
}

fn transcript(server_nonce: &str, client_nonce: &str, eph: &[u8], id: &str) -> Vec<u8> {
    let mut t = Vec::new();
    for part in [
        server_nonce.as_bytes(),
        b"|",
        client_nonce.as_bytes(),
        b"|",
        eph,
        b"|",
        id.as_bytes(),
    ] {
        t.extend_from_slice(part);
    }
    t
}

/// Hai khoá đối xứng tách chiều, derive từ ECDH + transcript.
pub struct Session {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_ctr: u64,
    recv_ctr: u64,
}

impl Session {
    fn from_session_key(
        session_key: &[u8],
        server_nonce: &str,
        client_nonce: &str,
        eph: &[u8],
        id: &str,
        client_side: bool,
    ) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(Some(&transcript(server_nonce, client_nonce, eph, id)), session_key);
        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];
        hk.expand(b"sc-c2s-v1", &mut c2s)
            .map_err(|e| anyhow!("hkdf: {e}"))?;
        hk.expand(b"sc-s2c-v1", &mut s2c)
            .map_err(|e| anyhow!("hkdf: {e}"))?;
        let (send_key, recv_key) = if client_side { (c2s, s2c) } else { (s2c, c2s) };
        Ok(Self {
            send_key,
            recv_key,
            send_ctr: 0,
            recv_ctr: 0,
        })
    }

    pub fn encrypt(&mut self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.send_ctr += 1;
        let cipher = Aes256Gcm::new_from_slice(&self.send_key)?;
        Ok(cipher
            .encrypt(
                Nonce::from_slice(&gcm_nonce(self.send_ctr)),
                Payload { msg: plain, aad },
            )
            .map_err(|e| anyhow!("aes-gcm encrypt: {e}"))?)
    }

    pub fn decrypt(&mut self, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.recv_ctr += 1;
        let cipher = Aes256Gcm::new_from_slice(&self.recv_key)?;
        Ok(cipher
            .decrypt(
                Nonce::from_slice(&gcm_nonce(self.recv_ctr)),
                Payload { msg: ct, aad },
            )
            .map_err(|e| anyhow!("aes-gcm decrypt: {e}"))?)
    }
}

/// Client: seal session key ngẫu nhiên bằng X25519 static của server.
/// Trả về (session, client_nonce, eph_b64, sealed_payload_b64).
pub fn client_handshake(
    server_pub_b64: &str,
    server_nonce: &str,
    id: &str,
) -> Result<(Session, String, String, String)> {
    let pub_bytes: [u8; 32] = B64.decode(server_pub_b64)
        .map_err(|_| anyhow!("bad key"))?
        .try_into()
        .map_err(|_| anyhow!("bad key"))?;
    let server_pub = PublicKey::from(pub_bytes);

    let eph = EphemeralSecret::random();
    let eph_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&server_pub);

    let session_key = random_bytes(32);
    let client_nonce = B64.encode(random_bytes(18));
    let aad = format!("{server_nonce}|{id}|{server_pub_b64}");
    let kek = kek_for_seal(shared.as_bytes(), &aad)?;
    let cipher = Aes256Gcm::new_from_slice(&kek)?;
    let sn = random_bytes(12);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&sn),
            Payload {
                msg: &session_key,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| anyhow!("seal: {e}"))?;
    let mut payload = sn;
    payload.extend_from_slice(&ct);

    let session = Session::from_session_key(
        &session_key,
        server_nonce,
        &client_nonce,
        eph_pub.as_bytes(),
        id,
        true,
    )?;

    Ok((session, client_nonce, B64.encode(eph_pub.as_bytes()), B64.encode(payload)))
}

/// Server: mở sealed session key, trả về Session nếu đúng private key.
pub fn server_handshake(
    secret: &StaticSecret,
    server_pub_b64: &str,
    server_nonce: &str,
    id: &str,
    eph_b64: &str,
    payload_b64: &str,
    client_nonce: &str,
) -> Result<Session> {
    let eph_bytes: [u8; 32] = B64.decode(eph_b64)
        .map_err(|_| anyhow!("bad handshake"))?
        .try_into()
        .map_err(|_| anyhow!("bad handshake"))?;
    let eph_pub = PublicKey::from(eph_bytes);
    let shared = secret.diffie_hellman(&eph_pub);

    let aad = format!("{server_nonce}|{id}|{server_pub_b64}");
    let kek = kek_for_seal(shared.as_bytes(), &aad)?;
    let cipher = Aes256Gcm::new_from_slice(&kek)?;
    let payload = B64.decode(payload_b64).map_err(|_| anyhow!("bad handshake"))?;
    if payload.len() < 12 {
        return Err(anyhow!("bad handshake"));
    }
    let session_key = cipher
        .decrypt(
            Nonce::from_slice(&payload[..12]),
            Payload {
                msg: &payload[12..],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| anyhow!("open: {e}"))?;

    Session::from_session_key(
        &session_key,
        server_nonce,
        client_nonce,
        eph_pub.as_bytes(),
        id,
        false,
    )
}

pub fn decode_secret(b64: &str) -> Result<StaticSecret> {
    let b: [u8; 32] = B64.decode(b64)
        .map_err(|_| anyhow!("bad config"))?
        .try_into()
        .map_err(|_| anyhow!("bad config"))?;
    Ok(StaticSecret::from(b))
}
