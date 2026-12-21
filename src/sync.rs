//! Bitwarden / Vaultwarden login + sync.
//!
//! Pull-sync decrypts all Bitwarden item types and folders. Push-sync uses a
//! three-way merge against the last sync fingerprint: local changes are pushed
//! (create/update/delete), remote-only changes are pulled, and conflicts keep
//! the local value while being reported. No tokens or master password are
//! persisted.

use crate::{
    Attachment, Collection, CustomField, Folder, Item, ItemKind, PasswordHistoryEntry, SendItem,
    ServerConfig, SyncState, VaultData, VaultError,
};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rsa::PrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa_sha1::Sha1 as RsaSha1;
use rsa_sha2::Sha256 as RsaSha256;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const CLIENT_VERSION: &str = "2026.6.0";
const USER_AGENT: &str = "Vaulty/0.1.0";

#[derive(Clone, Debug)]
pub struct KdfSettings {
    pub kind: u32,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub skipped: usize,
    pub pushed: usize,
    pub deleted: usize,
    pub conflicts: usize,
}

/// Two-factor challenge answer supplied by the user after
/// `VaultError::TwoFactorRequired`. Provider ids follow Bitwarden:
/// 0 authenticator, 1 email, 8 recovery code (others are unsupported here).
#[derive(Clone, Debug)]
pub struct TwoFactorAuth {
    pub provider: i32,
    pub token: String,
    /// Reuse the device identifier from the initial login attempt when set.
    pub device_identifier: Option<String>,
}

/// Pick the first two-factor provider Vaulty can answer.
pub fn default_two_factor_provider(providers: &[i32]) -> Option<i32> {
    [0, 1, 8, 3]
        .into_iter()
        .find(|p| providers.contains(p))
        .or_else(|| providers.first().copied())
}

pub fn two_factor_provider_name(provider: i32) -> &'static str {
    match provider {
        0 => "authenticator app (TOTP)",
        1 => "email code",
        2 => "Duo",
        3 => "YubiKey",
        4 => "U2F",
        5 => "remembered device",
        6 => "organization Duo",
        7 => "WebAuthn security key",
        8 => "recovery code",
        _ => "two-factor provider",
    }
}

struct RemoteData {
    profile_id: String,
    items: Vec<Item>,
    folders: Vec<Folder>,
    collections: Vec<Collection>,
    sends: Vec<SendItem>,
    skipped: usize,
}

fn parse_send_json(s: &Value, user_key: &[u8; 64]) -> Result<SendItem, VaultError> {
    let key_enc = s
        .get("key")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| VaultError::Format("send missing key".to_string()))?;
    let key_vec = decrypt_encstring(key_enc, user_key)?;
    if key_vec.len() != 64 {
        return Err(VaultError::Crypto(format!(
            "unexpected send key length {} (expected 64)",
            key_vec.len()
        )));
    }
    let mut send_key = [0u8; 64];
    send_key.copy_from_slice(&key_vec);
    let name = decrypt_optional(s.get("name"), &send_key)?;
    let notes = decrypt_optional(s.get("notes"), &send_key)?;
    let text_obj = s.get("text");
    let text = decrypt_optional(text_obj.and_then(|t| t.get("text")), &send_key)?;
    let hidden = text_obj
        .and_then(|t| t.get("hidden"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let file_obj = s.get("file");
    let file_name = decrypt_optional(file_obj.and_then(|f| f.get("fileName")), &send_key)?;
    let file_size = match file_obj.and_then(|f| f.get("size")) {
        Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
        Some(v) => v.as_u64().unwrap_or(0),
        None => 0,
    };
    Ok(SendItem {
        id: s
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        access_id: s
            .get("accessId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        name,
        notes,
        text,
        file_name,
        file_size,
        hidden,
        key: B64.encode(send_key),
        send_type: s.get("type").and_then(Value::as_u64).unwrap_or(0) as u32,
        auth_type: s.get("authType").and_then(Value::as_u64).unwrap_or(2) as u32,
        max_access_count: s
            .get("maxAccessCount")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        access_count: s.get("accessCount").and_then(Value::as_u64).unwrap_or(0) as u32,
        disabled: s.get("disabled").and_then(Value::as_bool).unwrap_or(false),
        hide_email: s.get("hideEmail").and_then(Value::as_bool).unwrap_or(false),
        expiration_date: s
            .get("expirationDate")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        deletion_date: s
            .get("deletionDate")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        revision_date: s
            .get("revisionDate")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

pub fn stretch_key(master_key: &[u8; 32]) -> [u8; 64] {
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut out = [0u8; 64];
    let _ = hk.expand(b"enc", &mut out[..32]);
    let _ = hk.expand(b"mac", &mut out[32..]);
    out
}

pub fn derive_master_key(
    password: &str,
    email: &str,
    kdf: &KdfSettings,
) -> Result<[u8; 32], VaultError> {
    let salt = email.trim().to_lowercase();
    let mut key = [0u8; 32];
    match kdf.kind {
        0 => {
            if kdf.iterations == 0 || kdf.iterations > 10_000_000 {
                return Err(VaultError::Format(
                    "invalid PBKDF2 iteration count from server".to_string(),
                ));
            }
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salt.as_bytes(),
                kdf.iterations,
                &mut key,
            );
        }
        1 => {
            let memory_mib = kdf.memory.unwrap_or(64);
            if memory_mib == 0 || memory_mib > 1024 {
                return Err(VaultError::Format(
                    "invalid Argon2 memory parameter from server".to_string(),
                ));
            }
            let iterations = kdf.iterations.max(1);
            if iterations > 20 {
                return Err(VaultError::Format(
                    "invalid Argon2 iteration count from server".to_string(),
                ));
            }
            let parallelism = kdf.parallelism.unwrap_or(4).clamp(1, 16);
            let m_cost = memory_mib
                .checked_mul(1024)
                .ok_or_else(|| VaultError::Format("Argon2 memory overflow".to_string()))?;
            let params = Params::new(m_cost, iterations, parallelism, Some(32))
                .map_err(|e| VaultError::Crypto(format!("bad Argon2 params: {e}")))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon
                .hash_password_into(password.as_bytes(), salt.as_bytes(), &mut key)
                .map_err(|e| VaultError::Crypto(format!("Argon2 derivation failed: {e}")))?;
        }
        other => {
            return Err(VaultError::Format(format!(
                "unsupported KDF type {other} from server"
            )));
        }
    }
    Ok(key)
}

pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut out);
    B64.encode(out)
}

pub fn encrypt_encstring(plaintext: &[u8], key64: &[u8; 64]) -> Result<String, VaultError> {
    let mut iv = crate::random_bytes::<16>();
    let enc = Aes256CbcEnc::new_from_slices(&key64[..32], &iv)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key64[32..])
        .map_err(|e| VaultError::Crypto(format!("mac init failed: {e}")))?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();
    let out = format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ciphertext),
        B64.encode(tag)
    );
    iv.zeroize();
    Ok(out)
}

pub fn decrypt_encstring(enc: &str, key64: &[u8; 64]) -> Result<Vec<u8>, VaultError> {
    let rest = enc
        .strip_prefix("2.")
        .ok_or_else(|| VaultError::Format("unsupported encrypted string format".to_string()))?;
    let mut parts = rest.split('|');
    let iv_b64 = parts
        .next()
        .ok_or_else(|| VaultError::Format("encrypted string missing IV".to_string()))?;
    let ct_b64 = parts
        .next()
        .ok_or_else(|| VaultError::Format("encrypted string missing data".to_string()))?;
    let mac_b64 = parts
        .next()
        .ok_or_else(|| VaultError::Format("encrypted string missing MAC".to_string()))?;
    if parts.next().is_some() {
        return Err(VaultError::Format(
            "encrypted string has extra fields".to_string(),
        ));
    }
    let iv = B64
        .decode(iv_b64.as_bytes())
        .map_err(|_| VaultError::Format("invalid encrypted IV".to_string()))?;
    let ct = B64
        .decode(ct_b64.as_bytes())
        .map_err(|_| VaultError::Format("invalid encrypted data".to_string()))?;
    let mac_bytes = B64
        .decode(mac_b64.as_bytes())
        .map_err(|_| VaultError::Format("invalid encrypted MAC".to_string()))?;
    if iv.len() != 16 {
        return Err(VaultError::Format("invalid IV length".to_string()));
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key64[32..])
        .map_err(|e| VaultError::Crypto(format!("mac init failed: {e}")))?;
    mac.update(&iv);
    mac.update(&ct);
    mac.verify_slice(&mac_bytes)
        .map_err(|_| VaultError::Crypto("encrypted field MAC mismatch".to_string()))?;
    let dec = Aes256CbcDec::new_from_slices(&key64[..32], &iv)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(&ct)
        .map_err(|_| VaultError::Crypto("invalid encrypted field padding".to_string()))
}

fn encrypt_optional(value: &str, key64: &[u8; 64]) -> Result<Value, VaultError> {
    if value.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::String(encrypt_encstring(value.as_bytes(), key64)?))
    }
}

fn encrypt_required(value: &str, key64: &[u8; 64]) -> Result<String, VaultError> {
    encrypt_encstring(value.as_bytes(), key64)
}

fn parse_kdf(prelogin: &Value) -> KdfSettings {
    let get_u32 = |a: Option<&Value>, b: Option<&Value>| -> Option<u32> {
        a.and_then(Value::as_u64)
            .or_else(|| b.and_then(Value::as_u64))
            .map(|v| v as u32)
    };
    let nested = prelogin.get("kdfSettings");
    let kind = get_u32(
        prelogin.get("kdf").or_else(|| prelogin.get("kdfType")),
        nested.and_then(|n| n.get("kdfType")),
    )
    .unwrap_or(0);
    let iterations = get_u32(
        prelogin.get("kdfIterations"),
        nested.and_then(|n| n.get("iterations")),
    )
    .unwrap_or(600_000);
    let memory = get_u32(
        prelogin.get("kdfMemory"),
        nested.and_then(|n| n.get("memory")),
    );
    let parallelism = get_u32(
        prelogin.get("kdfParallelism"),
        nested.and_then(|n| n.get("parallelism")),
    );
    KdfSettings {
        kind,
        iterations,
        memory,
        parallelism,
    }
}

fn is_local_url(url: &str) -> bool {
    let after_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let host = after_scheme
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn validate_server_url(server_url: &str) -> Result<String, VaultError> {
    let base = server_url.trim().trim_end_matches('/');
    if base.starts_with("https://") {
        return Ok(base.to_string());
    }
    if base.starts_with("http://") {
        let allow = std::env::var("VAULTY_ALLOW_INSECURE_HTTP").ok().as_deref() == Some("1");
        if allow || is_local_url(base) {
            return Ok(base.to_string());
        }
        return Err(VaultError::InvalidInput(
            "refusing plain http:// for a non-local server; use https:// (or set VAULTY_ALLOW_INSECURE_HTTP=1 for a trusted test endpoint)".to_string(),
        ));
    }
    Err(VaultError::InvalidInput(
        "server URL must start with https:// (http:// is only allowed for localhost)".to_string(),
    ))
}

fn http_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build();
    config.into()
}

fn http_error(err: ureq::Error) -> VaultError {
    VaultError::Network(format!("request failed: {err}"))
}

fn status_error(code: u16, body: &str) -> VaultError {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error_description"))
                .or_else(|| v.get("error"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.chars().take(180).collect());
    VaultError::Network(format!("server returned HTTP {code}: {message}"))
}

fn response_json(mut response: ureq::http::Response<ureq::Body>) -> Result<Value, VaultError> {
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(status_error(status, &body));
    }
    serde_json::from_str(&body)
        .map_err(|e| VaultError::Network(format!("invalid JSON response: {e}")))
}

fn ensure_success(mut response: ureq::http::Response<ureq::Body>) -> Result<(), VaultError> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(());
    }
    let body = response.body_mut().read_to_string().unwrap_or_default();
    Err(status_error(status, &body))
}

fn post_json(agent: &ureq::Agent, url: &str, body: &Value) -> Result<Value, VaultError> {
    let response = agent
        .post(url)
        .header("Accept", "application/json")
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send_json(body.clone())
        .map_err(http_error)?;
    response_json(response)
}

fn post_json_auth(
    agent: &ureq::Agent,
    url: &str,
    bearer: &str,
    body: &Value,
) -> Result<Value, VaultError> {
    let response = agent
        .post(url)
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {bearer}"))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send_json(body.clone())
        .map_err(http_error)?;
    response_json(response)
}

fn put_json_auth(
    agent: &ureq::Agent,
    url: &str,
    bearer: &str,
    body: &Value,
) -> Result<Value, VaultError> {
    let response = agent
        .put(url)
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {bearer}"))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send_json(body.clone())
        .map_err(http_error)?;
    response_json(response)
}

fn delete_auth(agent: &ureq::Agent, url: &str, bearer: &str) -> Result<(), VaultError> {
    let mut response = agent
        .delete(url)
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {bearer}"))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .call()
        .map_err(http_error)?;
    let status = response.status().as_u16();
    if status == 404 || (200..300).contains(&status) {
        return Ok(());
    }
    let body = response.body_mut().read_to_string().unwrap_or_default();
    Err(status_error(status, &body))
}

/// Token endpoint POST that surfaces a Bitwarden two-factor challenge instead
/// of flattening it into a generic HTTP error.
fn post_token_form(
    agent: &ureq::Agent,
    url: &str,
    form: &[(&str, &str)],
) -> Result<Value, VaultError> {
    let mut response = agent
        .post(url)
        .header("Accept", "application/json")
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send_form(form.iter().copied())
        .map_err(http_error)?;
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().unwrap_or_default();
    let parsed = serde_json::from_str::<Value>(&body).ok();
    if !(200..300).contains(&status) {
        if let Some(providers) = parsed
            .as_ref()
            .and_then(|v| v.get("TwoFactorProviders"))
            .and_then(Value::as_array)
        {
            let providers: Vec<i32> = providers
                .iter()
                .filter_map(|x| {
                    x.as_str()
                        .and_then(|s| s.parse::<i32>().ok())
                        .or_else(|| x.as_i64().map(|n| n as i32))
                })
                .collect();
            if !providers.is_empty() {
                let data = parsed
                    .as_ref()
                    .and_then(|v| v.get("TwoFactorProviders2"))
                    .cloned();
                return Err(VaultError::TwoFactorRequired {
                    providers,
                    data,
                    device_identifier: None,
                });
            }
        }
        return Err(status_error(status, &body));
    }
    parsed.ok_or_else(|| VaultError::Network("invalid JSON response".to_string()))
}

fn get_json(agent: &ureq::Agent, url: &str, bearer: &str) -> Result<Value, VaultError> {
    let response = agent
        .get(url)
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {bearer}"))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .call()
        .map_err(http_error)?;
    response_json(response)
}

/// Bitwarden attachment blob format: `0x02 | iv(16) | mac(32) | ciphertext`.
pub fn encrypt_file_blob(plaintext: &[u8], key64: &[u8; 64]) -> Result<Vec<u8>, VaultError> {
    let mut iv = crate::random_bytes::<16>();
    let enc = Aes256CbcEnc::new_from_slices(&key64[..32], &iv)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key64[32..])
        .map_err(|e| VaultError::Crypto(format!("mac init failed: {e}")))?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();
    let mut out = Vec::with_capacity(1 + 16 + 32 + ciphertext.len());
    out.push(0x02);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    iv.zeroize();
    Ok(out)
}

pub fn decrypt_file_blob(bytes: &[u8], key64: &[u8; 64]) -> Result<Vec<u8>, VaultError> {
    let (iv, mac_bytes, ct): (&[u8], &[u8], &[u8]) = if bytes.len() >= 49 && bytes[0] == 0x02 {
        (&bytes[1..17], &bytes[17..49], &bytes[49..])
    } else if bytes.len() >= 48 {
        // Legacy layout: iv | ciphertext | mac
        let n = bytes.len();
        (&bytes[..16], &bytes[n - 32..], &bytes[16..n - 32])
    } else {
        return Err(VaultError::Format(
            "attachment blob is too short".to_string(),
        ));
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key64[32..])
        .map_err(|e| VaultError::Crypto(format!("mac init failed: {e}")))?;
    mac.update(iv);
    mac.update(ct);
    mac.verify_slice(mac_bytes)
        .map_err(|_| VaultError::Crypto("attachment MAC mismatch".to_string()))?;
    let dec = Aes256CbcDec::new_from_slices(&key64[..32], iv)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|e| VaultError::Crypto(format!("attachment decrypt failed: {e}")))
}

fn decrypt_optional(value: Option<&Value>, key64: &[u8; 64]) -> Result<String, VaultError> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) if s.is_empty() => Ok(String::new()),
        Some(Value::String(s)) => {
            let bytes = decrypt_encstring(s, key64)?;
            String::from_utf8(bytes)
                .map_err(|_| VaultError::Crypto("decrypted field is not UTF-8".to_string()))
        }
        Some(_) => Err(VaultError::Format(
            "unexpected type for encrypted field".to_string(),
        )),
    }
}

fn decrypt_nested(
    obj: Option<&Value>,
    field: &str,
    key64: &[u8; 64],
) -> Result<String, VaultError> {
    decrypt_optional(obj.and_then(|v| v.get(field)), key64)
}

/// Decrypt organization symmetric keys using the account RSA private key.
/// `profile.organizations[].key` is RSA-OAEP (type 4 = SHA-1, type 3 = SHA-256)
/// and yields a 64-byte (enc+mac) organization key.
fn decrypt_org_keys(
    sync: &Value,
    token: &Value,
    user_key: &[u8; 64],
) -> Result<HashMap<String, [u8; 64]>, VaultError> {
    let orgs = sync
        .pointer("/profile/organizations")
        .and_then(Value::as_array);
    let Some(orgs) = orgs.filter(|a| !a.is_empty()) else {
        return Ok(HashMap::new());
    };
    let private_enc = token
        .get("PrivateKey")
        .or_else(|| token.get("privateKey"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            sync.pointer("/profile/privateKey")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            VaultError::Crypto("account has organizations but no RSA private key".to_string())
        })?;
    let decrypted = decrypt_encstring(private_enc, user_key)?;
    let private_b64 = String::from_utf8(decrypted)
        .map_err(|_| VaultError::Crypto("decrypted private key is not UTF-8".to_string()))?;
    let der = B64
        .decode(private_b64.trim().as_bytes())
        .map_err(|_| VaultError::Crypto("invalid base64 private key".to_string()))?;
    let private = PrivateKey::from_pkcs8_der(&der)
        .map_err(|e| VaultError::Crypto(format!("invalid RSA private key: {e}")))?;
    let mut keys = HashMap::new();
    for org in orgs {
        let Some(id) = org.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(enc) = org
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let (scheme, body) = if let Some(rest) = enc.strip_prefix("4.") {
            ("4", rest)
        } else if let Some(rest) = enc.strip_prefix("3.") {
            ("3", rest)
        } else {
            return Err(VaultError::Crypto(
                "unsupported organization key encryption type".to_string(),
            ));
        };
        let ct = B64
            .decode(body.as_bytes())
            .map_err(|_| VaultError::Crypto("invalid organization key base64".to_string()))?;
        let raw = if scheme == "4" {
            private
                .oaep_decrypt::<RsaSha1>(&ct)
                .map_err(|e| VaultError::Crypto(format!("org key RSA decrypt failed: {e}")))?
        } else {
            private
                .oaep_decrypt::<RsaSha256>(&ct)
                .map_err(|e| VaultError::Crypto(format!("org key RSA decrypt failed: {e}")))?
        };
        if raw.len() != 64 {
            return Err(VaultError::Crypto(format!(
                "unexpected organization key length {} (expected 64)",
                raw.len()
            )));
        }
        let mut key = [0u8; 64];
        key.copy_from_slice(&raw);
        keys.insert(id.to_string(), key);
    }
    Ok(keys)
}

fn parse_sync_response(sync: &Value, user_key: &[u8; 64]) -> Result<RemoteData, VaultError> {
    parse_sync_response_with_orgs(sync, user_key, &HashMap::new())
}

fn parse_sync_response_with_orgs(
    sync: &Value,
    user_key: &[u8; 64],
    org_keys: &HashMap<String, [u8; 64]>,
) -> Result<RemoteData, VaultError> {
    let profile_id = sync
        .pointer("/profile/id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut folders = Vec::new();
    if let Some(arr) = sync.get("folders").and_then(Value::as_array) {
        for folder in arr {
            let id = folder
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if id.is_empty() {
                continue;
            }
            let name = decrypt_optional(folder.get("name"), user_key)?;
            folders.push(Folder {
                id,
                name: if name.trim().is_empty() {
                    "Unnamed folder".to_string()
                } else {
                    name
                },
            });
        }
    }
    let mut collections = Vec::new();
    if let Some(arr) = sync.get("collections").and_then(Value::as_array) {
        for col in arr {
            let id = col
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if id.is_empty() {
                continue;
            }
            let organization_id = col
                .get("organizationId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let key = org_keys.get(&organization_id).unwrap_or(user_key);
            let name = decrypt_optional(col.get("name"), key)?;
            collections.push(crate::Collection {
                id,
                organization_id,
                name: if name.trim().is_empty() {
                    "Unnamed collection".to_string()
                } else {
                    name
                },
                external_id: col
                    .get("externalId")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            });
        }
    }
    let mut sends = Vec::new();
    if let Some(arr) = sync.get("sends").and_then(Value::as_array) {
        for s in arr {
            if let Ok(send) = parse_send_json(s, user_key) {
                sends.push(send);
            }
        }
    }
    let ciphers = sync
        .get("ciphers")
        .and_then(Value::as_array)
        .ok_or_else(|| VaultError::Network("sync response missing ciphers array".to_string()))?;
    let mut items = Vec::new();
    let mut skipped = 0usize;
    for cipher in ciphers {
        let organization_id = cipher
            .get("organizationId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let base_key: &[u8; 64] = if organization_id.is_empty() {
            user_key
        } else {
            org_keys.get(&organization_id).ok_or_else(|| {
                VaultError::Crypto(format!(
                    "missing organization key for organization {organization_id}"
                ))
            })?
        };
        let cipher_key_vec: Option<Vec<u8>> = match cipher.get("key").and_then(Value::as_str) {
            Some(k) if !k.is_empty() => {
                let bytes = decrypt_encstring(k, base_key)?;
                if bytes.len() != 64 {
                    return Err(VaultError::Crypto(format!(
                        "unexpected cipher key length {} (expected 64)",
                        bytes.len()
                    )));
                }
                Some(bytes)
            }
            _ => None,
        };
        let mut cipher_key = [0u8; 64];
        let key: &[u8; 64] = match &cipher_key_vec {
            Some(bytes) => {
                cipher_key.copy_from_slice(bytes);
                &cipher_key
            }
            None => base_key,
        };
        let collection_ids: Vec<String> = cipher
            .get("collectionIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let type_code = cipher.get("type").and_then(Value::as_u64).unwrap_or(0) as u32;
        let Some(kind) = ItemKind::from_code(type_code) else {
            skipped += 1;
            continue;
        };
        let id = cipher
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let name = decrypt_optional(cipher.get("name"), key)?;
        let notes = decrypt_optional(cipher.get("notes"), key)?;
        let folder_id = cipher
            .get("folderId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let favorite = cipher
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut fields = Vec::new();
        if let Some(arr) = cipher.get("fields").and_then(Value::as_array) {
            for f in arr {
                let fname = decrypt_optional(f.get("name"), key)?;
                let fvalue = decrypt_optional(f.get("value"), key)?;
                let hidden = f.get("type").and_then(Value::as_u64).unwrap_or(0) == 1;
                fields.push(CustomField {
                    name: fname,
                    value: fvalue,
                    hidden,
                });
            }
        }
        let mut password_history = Vec::new();
        if let Some(arr) = cipher.get("passwordHistory").and_then(Value::as_array) {
            for h in arr {
                let password = decrypt_optional(h.get("password"), key)?;
                if password.is_empty() {
                    continue;
                }
                password_history.push(PasswordHistoryEntry {
                    last_used_date: h
                        .get("lastUsedDate")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    password,
                });
            }
        }
        let mut attachments = Vec::new();
        if let Some(arr) = cipher.get("attachments").and_then(Value::as_array) {
            for a in arr {
                let att_id = a
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if att_id.is_empty() {
                    continue;
                }
                let file_name = decrypt_optional(a.get("fileName"), key)?;
                let key_b64 = match a.get("key").and_then(Value::as_str) {
                    Some(k) if !k.is_empty() => {
                        let bytes = decrypt_encstring(k, key)?;
                        if bytes.len() == 64 {
                            B64.encode(bytes)
                        } else {
                            String::new()
                        }
                    }
                    _ => String::new(),
                };
                let size = match a.get("size") {
                    Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
                    Some(v) => v.as_u64().unwrap_or(0),
                    None => 0,
                };
                attachments.push(Attachment {
                    id: att_id.clone(),
                    file_name: if file_name.trim().is_empty() {
                        "attachment".to_string()
                    } else {
                        file_name
                    },
                    size,
                    data: String::new(),
                    key: key_b64,
                    server_id: att_id,
                });
            }
        }
        let login = cipher.get("login");
        let username = decrypt_nested(login, "username", key)?;
        let password = decrypt_nested(login, "password", key)?;
        let totp = decrypt_nested(login, "totp", key)?;
        let mut url = String::new();
        if let Some(uris) = login.and_then(|l| l.get("uris")).and_then(Value::as_array) {
            for uri in uris {
                let value = decrypt_optional(uri.get("uri"), key)?;
                if !value.trim().is_empty() {
                    url = value;
                    break;
                }
            }
        }
        let mut passkeys = Vec::new();
        if let Some(arr) = login
            .and_then(|l| l.get("fido2Credentials"))
            .and_then(Value::as_array)
        {
            for p in arr {
                passkeys.push(crate::Fido2Credential {
                    credential_id: decrypt_optional(p.get("credentialId"), key)?,
                    key_type: decrypt_optional(p.get("keyType"), key)?,
                    key_algorithm: decrypt_optional(p.get("keyAlgorithm"), key)?,
                    key_curve: decrypt_optional(p.get("keyCurve"), key)?,
                    key_value: decrypt_optional(p.get("keyValue"), key)?,
                    rp_id: decrypt_optional(p.get("rpId"), key)?,
                    rp_name: decrypt_optional(p.get("rpName"), key)?,
                    user_handle: decrypt_optional(p.get("userHandle"), key)?,
                    user_name: decrypt_optional(p.get("userName"), key)?,
                    user_display_name: decrypt_optional(p.get("userDisplayName"), key)?,
                    counter: decrypt_optional(p.get("counter"), key)?,
                    discoverable: decrypt_optional(p.get("discoverable"), key)?,
                    creation_date: p
                        .get("creationDate")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        }
        let card = cipher.get("card");
        let identity = cipher.get("identity");
        let ssh = cipher.get("sshKey");
        items.push(Item {
            id: if id.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                id
            },
            name: if name.trim().is_empty() {
                format!("Unnamed {}", kind.label().to_lowercase())
            } else {
                name
            },
            kind,
            username,
            password,
            url,
            notes,
            totp,
            folder_id,
            favorite,
            fields,
            password_history,
            attachments,
            organization_id,
            collection_ids,
            passkeys,
            card: crate::CardData {
                cardholder_name: decrypt_nested(card, "cardholderName", key)?,
                number: decrypt_nested(card, "number", key)?,
                brand: decrypt_nested(card, "brand", key)?,
                exp_month: decrypt_nested(card, "expMonth", key)?,
                exp_year: decrypt_nested(card, "expYear", key)?,
                code: decrypt_nested(card, "code", key)?,
            },
            identity: crate::IdentityData {
                title: decrypt_nested(identity, "title", key)?,
                first_name: decrypt_nested(identity, "firstName", key)?,
                middle_name: decrypt_nested(identity, "middleName", key)?,
                last_name: decrypt_nested(identity, "lastName", key)?,
                address1: decrypt_nested(identity, "address1", key)?,
                address2: decrypt_nested(identity, "address2", key)?,
                address3: decrypt_nested(identity, "address3", key)?,
                city: decrypt_nested(identity, "city", key)?,
                state: decrypt_nested(identity, "state", key)?,
                postal_code: decrypt_nested(identity, "postalCode", key)?,
                country: decrypt_nested(identity, "country", key)?,
                company: decrypt_nested(identity, "company", key)?,
                email: decrypt_nested(identity, "email", key)?,
                phone: decrypt_nested(identity, "phone", key)?,
                ssn: decrypt_nested(identity, "ssn", key)?,
                username: decrypt_nested(identity, "username", key)?,
                passport_number: decrypt_nested(identity, "passportNumber", key)?,
                license_number: decrypt_nested(identity, "licenseNumber", key)?,
            },
            ssh_key: crate::SshKeyData {
                private_key: decrypt_nested(ssh, "privateKey", key)?,
                public_key: decrypt_nested(ssh, "publicKey", key)?,
                fingerprint: decrypt_nested(ssh, "fingerprint", key)?,
            },
        });
    }
    Ok(RemoteData {
        profile_id,
        items,
        folders,
        collections,
        sends,
        skipped,
    })
}

/// Compatibility helper for tests/tools that only need login ciphers.
pub fn parse_sync_ciphers(
    sync: &Value,
    user_key: &[u8; 64],
) -> Result<(Vec<Item>, usize), VaultError> {
    let data = parse_sync_response(sync, user_key)?;
    Ok((data.items, data.skipped))
}

pub fn merge_remote_items(data: &mut VaultData, remote: Vec<Item>) -> (usize, usize, usize) {
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    for mut item in remote {
        if let Some(existing) = data.items.iter_mut().find(|i| i.id == item.id) {
            // Keep local-only attachments (not yet uploaded); remote deletions
            // of synced attachments should be reflected.
            let local_only: Vec<Attachment> = existing
                .attachments
                .iter()
                .filter(|a| a.server_id.is_empty())
                .cloned()
                .collect();
            if !local_only.is_empty() {
                item.attachments.extend(local_only);
            }
            if *existing == item {
                unchanged += 1;
            } else {
                *existing = item;
                updated += 1;
            }
        } else {
            data.items.push(item);
            added += 1;
        }
    }
    (added, updated, unchanged)
}

#[cfg(test)]
fn cipher_payload(
    item: &Item,
    folder_id: &str,
    profile_id: &str,
    key64: &[u8; 64],
) -> Result<Value, VaultError> {
    cipher_payload_with_org(item, folder_id, profile_id, key64, "", &[])
}

fn cipher_payload_with_org(
    item: &Item,
    folder_id: &str,
    profile_id: &str,
    key64: &[u8; 64],
    organization_id: &str,
    collection_ids: &[String],
) -> Result<Value, VaultError> {
    let name = if item.name.trim().is_empty() {
        "Unnamed item"
    } else {
        item.name.trim()
    };
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), json!(item.kind.code()));
    obj.insert("name".into(), json!(encrypt_required(name, key64)?));
    obj.insert("notes".into(), encrypt_optional(&item.notes, key64)?);
    obj.insert("favorite".into(), json!(item.favorite));
    obj.insert(
        "folderId".into(),
        if folder_id.is_empty() {
            Value::Null
        } else {
            json!(folder_id)
        },
    );
    obj.insert("encryptedFor".into(), json!(profile_id));
    if !organization_id.is_empty() {
        obj.insert("organizationId".into(), json!(organization_id));
        obj.insert("collectionIds".into(), json!(collection_ids));
    }
    if !item.fields.is_empty() {
        let mut fields = Vec::new();
        for f in &item.fields {
            fields.push(json!({
                "name": encrypt_required(&f.name, key64)?,
                "value": encrypt_optional(&f.value, key64)?,
                "type": if f.hidden { 1 } else { 0 }
            }));
        }
        obj.insert("fields".into(), Value::Array(fields));
    }
    if !item.password_history.is_empty() {
        let mut history = Vec::new();
        for h in &item.password_history {
            history.push(json!({
                "lastUsedDate": h.last_used_date,
                "password": encrypt_required(&h.password, key64)?
            }));
        }
        obj.insert("passwordHistory".into(), Value::Array(history));
    }
    match item.kind {
        ItemKind::Login => {
            let uris = if item.url.trim().is_empty() {
                Vec::new()
            } else {
                vec![json!({"match": null, "uri": encrypt_required(&item.url, key64)?})]
            };
            let mut passkeys = Vec::new();
            for p in &item.passkeys {
                passkeys.push(json!({
                    "credentialId": encrypt_optional(&p.credential_id, key64)?,
                    "keyType": encrypt_optional(&p.key_type, key64)?,
                    "keyAlgorithm": encrypt_optional(&p.key_algorithm, key64)?,
                    "keyCurve": encrypt_optional(&p.key_curve, key64)?,
                    "keyValue": encrypt_optional(&p.key_value, key64)?,
                    "rpId": encrypt_optional(&p.rp_id, key64)?,
                    "rpName": encrypt_optional(&p.rp_name, key64)?,
                    "userHandle": encrypt_optional(&p.user_handle, key64)?,
                    "userName": encrypt_optional(&p.user_name, key64)?,
                    "userDisplayName": encrypt_optional(&p.user_display_name, key64)?,
                    "counter": encrypt_optional(&p.counter, key64)?,
                    "discoverable": encrypt_optional(&p.discoverable, key64)?,
                    "creationDate": p.creation_date
                }));
            }
            let mut login_obj = json!({
                "username": encrypt_optional(&item.username, key64)?,
                "password": encrypt_optional(&item.password, key64)?,
                "totp": encrypt_optional(&item.totp, key64)?,
                "uris": uris
            });
            if !passkeys.is_empty() {
                login_obj["fido2Credentials"] = Value::Array(passkeys);
            }
            obj.insert("login".into(), login_obj);
        }
        ItemKind::SecureNote => {
            obj.insert("secureNote".into(), json!({"type": 0}));
        }
        ItemKind::Card => {
            obj.insert(
                "card".into(),
                json!({
                    "cardholderName": encrypt_optional(&item.card.cardholder_name, key64)?,
                    "number": encrypt_optional(&item.card.number, key64)?,
                    "brand": encrypt_optional(&item.card.brand, key64)?,
                    "expMonth": encrypt_optional(&item.card.exp_month, key64)?,
                    "expYear": encrypt_optional(&item.card.exp_year, key64)?,
                    "code": encrypt_optional(&item.card.code, key64)?
                }),
            );
        }
        ItemKind::Identity => {
            obj.insert(
                "identity".into(),
                json!({
                    "title": encrypt_optional(&item.identity.title, key64)?,
                    "firstName": encrypt_optional(&item.identity.first_name, key64)?,
                    "middleName": encrypt_optional(&item.identity.middle_name, key64)?,
                    "lastName": encrypt_optional(&item.identity.last_name, key64)?,
                    "address1": encrypt_optional(&item.identity.address1, key64)?,
                    "address2": encrypt_optional(&item.identity.address2, key64)?,
                    "address3": encrypt_optional(&item.identity.address3, key64)?,
                    "city": encrypt_optional(&item.identity.city, key64)?,
                    "state": encrypt_optional(&item.identity.state, key64)?,
                    "postalCode": encrypt_optional(&item.identity.postal_code, key64)?,
                    "country": encrypt_optional(&item.identity.country, key64)?,
                    "company": encrypt_optional(&item.identity.company, key64)?,
                    "email": encrypt_optional(&item.identity.email, key64)?,
                    "phone": encrypt_optional(&item.identity.phone, key64)?,
                    "ssn": encrypt_optional(&item.identity.ssn, key64)?,
                    "username": encrypt_optional(&item.identity.username, key64)?,
                    "passportNumber": encrypt_optional(&item.identity.passport_number, key64)?,
                    "licenseNumber": encrypt_optional(&item.identity.license_number, key64)?
                }),
            );
        }
        ItemKind::SshKey => {
            obj.insert(
                "sshKey".into(),
                json!({
                    "privateKey": encrypt_optional(&item.ssh_key.private_key, key64)?,
                    "publicKey": encrypt_optional(&item.ssh_key.public_key, key64)?,
                    "fingerprint": encrypt_optional(&item.ssh_key.fingerprint, key64)?
                }),
            );
        }
    }
    Ok(Value::Object(obj))
}

fn item_fingerprint(item: &Item) -> String {
    let bytes = serde_json::to_vec(item).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn folder_fingerprint(name: &str) -> String {
    name.to_string()
}

struct HttpCtx<'a> {
    agent: &'a ureq::Agent,
    base: &'a str,
    access: &'a str,
}

fn resolve_api_url(base: &str, url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else if url.starts_with("/api/") {
        format!("{base}{url}")
    } else if let Some(rest) = url.strip_prefix('/') {
        format!("{base}/api/{rest}")
    } else {
        format!("{base}/api/{url}")
    }
}

fn fetch_attachment_bytes(
    agent: &ureq::Agent,
    base: &str,
    url: &str,
) -> Result<Vec<u8>, VaultError> {
    let candidates: Vec<String> = if url.starts_with("http://") || url.starts_with("https://") {
        vec![url.to_string()]
    } else if url.starts_with("/api/") {
        vec![format!("{base}{url}")]
    } else {
        vec![
            format!(
                "{base}{}",
                if url.starts_with('/') {
                    url.to_string()
                } else {
                    format!("/{url}")
                }
            ),
            resolve_api_url(base, url),
        ]
    };
    let mut last_err = VaultError::Network("attachment download failed".to_string());
    for candidate in candidates {
        match agent
            .get(&candidate)
            .header("User-Agent", USER_AGENT)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .call()
        {
            Ok(mut response) => {
                let status = response.status().as_u16();
                let bytes = response
                    .body_mut()
                    .read_to_vec()
                    .map_err(|e| VaultError::Network(format!("attachment read failed: {e}")))?;
                if !(200..300).contains(&status) {
                    last_err = status_error(status, &String::from_utf8_lossy(&bytes));
                    continue;
                }
                return Ok(bytes);
            }
            Err(e) => last_err = http_error(e),
        }
    }
    Err(last_err)
}

fn hydrate_attachments(
    agent: &ureq::Agent,
    base: &str,
    access: &str,
    items: &mut [Item],
) -> Result<(), VaultError> {
    for item in items.iter_mut() {
        for att in item.attachments.iter_mut() {
            if !att.data.is_empty() || att.server_id.is_empty() || att.key.is_empty() {
                continue;
            }
            let meta = get_json(
                agent,
                &format!(
                    "{base}/api/ciphers/{}/attachment/{}",
                    item.id, att.server_id
                ),
                access,
            )?;
            let Some(url) = meta.get("url").and_then(Value::as_str) else {
                continue;
            };
            let blob = fetch_attachment_bytes(agent, base, url)?;
            let key_vec = B64
                .decode(att.key.as_bytes())
                .map_err(|_| VaultError::Format("invalid attachment key".to_string()))?;
            if key_vec.len() != 64 {
                continue;
            }
            let mut key = [0u8; 64];
            key.copy_from_slice(&key_vec);
            let plain = decrypt_file_blob(&blob, &key)?;
            att.data = B64.encode(&plain);
            att.size = plain.len() as u64;
        }
    }
    Ok(())
}

fn upload_pending_attachments(
    agent: &ureq::Agent,
    base: &str,
    access: &str,
    data: &mut VaultData,
    user_key: &[u8; 64],
    org_keys: &HashMap<String, [u8; 64]>,
) -> Result<(), VaultError> {
    for item in data.items.iter_mut() {
        let item_key: &[u8; 64] = if item.organization_id.is_empty() {
            user_key
        } else {
            org_keys.get(&item.organization_id).ok_or_else(|| {
                VaultError::Crypto(format!(
                    "missing organization key for {}",
                    item.organization_id
                ))
            })?
        };
        for att in item.attachments.iter_mut() {
            if !att.server_id.is_empty() || att.data.is_empty() {
                continue;
            }
            let mut key = if att.key.is_empty() {
                crate::random_bytes::<64>()
            } else {
                let vec = B64
                    .decode(att.key.as_bytes())
                    .map_err(|_| VaultError::Format("invalid attachment key".to_string()))?;
                if vec.len() != 64 {
                    return Err(VaultError::Format(
                        "invalid attachment key length".to_string(),
                    ));
                }
                let mut k = [0u8; 64];
                k.copy_from_slice(&vec);
                k
            };
            let plaintext = B64
                .decode(att.data.as_bytes())
                .map_err(|_| VaultError::Format("invalid attachment data".to_string()))?;
            let blob = encrypt_file_blob(&plaintext, &key)?;
            let key_enc = encrypt_encstring(&key, item_key)?;
            let name_enc = encrypt_required(&att.file_name, item_key)?;
            let body = json!({
                "key": key_enc,
                "fileName": name_enc,
                "fileSize": blob.len()
            });
            let created = post_json_auth(
                agent,
                &format!("{base}/api/ciphers/{}/attachment/v2", item.id),
                access,
                &body,
            )?;
            let att_id = created
                .get("attachmentId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VaultError::Network(
                        "attachment create response missing attachmentId".to_string(),
                    )
                })?
                .to_string();
            let url = created.get("url").and_then(Value::as_str).ok_or_else(|| {
                VaultError::Network("attachment create response missing url".to_string())
            })?;
            let upload_url = resolve_api_url(base, url);
            let boundary = format!("----VaultyBoundary{}", uuid::Uuid::new_v4().simple());
            let safe_name = att.file_name.replace(['"', '\r', '\n'], "_");
            let mut multipart = Vec::new();
            write!(
                &mut multipart,
                "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{safe_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .map_err(VaultError::Io)?;
            multipart.extend_from_slice(&blob);
            write!(&mut multipart, "\r\n--{boundary}--\r\n").map_err(VaultError::Io)?;
            let response = agent
                .post(&upload_url)
                .header("Authorization", format!("Bearer {access}"))
                .header("User-Agent", USER_AGENT)
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .send(&multipart)
                .map_err(http_error)?;
            ensure_success(response)?;
            att.server_id = att_id.clone();
            att.id = att_id;
            att.key = B64.encode(key);
            key.zeroize();
        }
    }
    Ok(())
}

fn sync_folders(
    data: &mut VaultData,
    remote_folders: &[Folder],
    ctx: &HttpCtx<'_>,
    user_key: &[u8; 64],
    baseline: &SyncState,
    push: bool,
) -> Result<(), VaultError> {
    let remote_map: BTreeMap<String, Folder> = remote_folders
        .iter()
        .map(|f| (f.id.clone(), f.clone()))
        .collect();
    let mut remap: HashMap<String, String> = HashMap::new();
    let local_folders = data.folders.clone();
    for local in local_folders {
        if let Some(remote) = remote_map.get(&local.id) {
            if local.name != remote.name {
                let lfp = folder_fingerprint(&local.name);
                let base_fp = baseline.folder_fingerprints.get(&local.id);
                if push {
                    if base_fp == Some(&lfp) {
                        // Local unchanged, remote renamed: pull the remote name.
                        if let Some(f) = data.folders.iter_mut().find(|f| f.id == local.id) {
                            f.name = remote.name.clone();
                        }
                    } else {
                        // Local renamed (or first sync conflict): local wins.
                        let body = json!({"name": encrypt_required(&local.name, user_key)?});
                        put_json_auth(
                            ctx.agent,
                            &format!("{}/api/folders/{}", ctx.base, local.id),
                            ctx.access,
                            &body,
                        )?;
                    }
                } else if let Some(f) = data.folders.iter_mut().find(|f| f.id == local.id) {
                    f.name = remote.name.clone();
                }
            }
        } else if push {
            // Local folder missing on server: create it and remap local ids.
            let body = json!({"name": encrypt_required(&local.name, user_key)?});
            let created = post_json_auth(
                ctx.agent,
                &format!("{}/api/folders", ctx.base),
                ctx.access,
                &body,
            )?;
            let new_id = created
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VaultError::Network("folder create response missing id".to_string())
                })?
                .to_string();
            remap.insert(local.id.clone(), new_id.clone());
            if let Some(f) = data.folders.iter_mut().find(|f| f.id == local.id) {
                f.id = new_id;
            }
        }
    }
    for remote in remote_folders {
        if !data.folders.iter().any(|f| f.id == remote.id) {
            data.folders.push(remote.clone());
        }
    }
    if !remap.is_empty() {
        for item in &mut data.items {
            if let Some(new_id) = remap.get(&item.folder_id) {
                item.folder_id = new_id.clone();
            }
        }
    }
    Ok(())
}

/// Authenticate, pull remote data and merge into `data`.
/// When `push` is false this is pull-only (login); when true it performs a
/// three-way merge with local changes pushed to the server.
pub fn sync_with_server(
    data: &mut VaultData,
    server_url: &str,
    email: &str,
    password: &str,
    push: bool,
) -> Result<SyncReport, VaultError> {
    sync_with_server_2fa(data, server_url, email, password, push, None)
}

/// Like `sync_with_server`, with an optional two-factor answer.
pub fn sync_with_server_2fa(
    data: &mut VaultData,
    server_url: &str,
    email: &str,
    password: &str,
    push: bool,
    two_factor: Option<&TwoFactorAuth>,
) -> Result<SyncReport, VaultError> {
    let base = validate_server_url(server_url)?;
    let email = email.trim();
    if email.is_empty() {
        return Err(VaultError::InvalidInput(
            "email cannot be empty".to_string(),
        ));
    }
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "master password cannot be empty".to_string(),
        ));
    }
    let agent = http_agent();
    let prelogin = post_json(
        &agent,
        &format!("{base}/identity/accounts/prelogin"),
        &json!({ "email": email }),
    )?;
    let kdf = parse_kdf(&prelogin);
    let master_key = Zeroizing::new(derive_master_key(password, email, &kdf)?);
    let master_hash = Zeroizing::new(master_password_hash(&master_key, password));
    let device_id = two_factor
        .and_then(|tf| tf.device_identifier.clone())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let provider_str = two_factor.map(|tf| tf.provider.to_string());
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "password"),
        ("username", email),
        ("password", master_hash.as_str()),
        ("scope", "api offline_access"),
        ("client_id", "web"),
        ("deviceType", "9"),
        ("deviceIdentifier", device_id.as_str()),
        ("deviceName", "Vaulty"),
    ];
    if let Some(tf) = two_factor {
        form.push(("twoFactorProvider", provider_str.as_deref().unwrap_or("0")));
        form.push(("twoFactorToken", tf.token.as_str()));
        form.push(("twoFactorRemember", "0"));
    }
    let token = match post_token_form(&agent, &format!("{base}/identity/connect/token"), &form) {
        Ok(token) => token,
        Err(VaultError::TwoFactorRequired {
            providers, data, ..
        }) => {
            if two_factor.is_none() && providers.contains(&1) {
                // Email 2FA: ask the server to send the code; ignore failures
                // here because the user may not have mail configured.
                let _ = post_json(
                    &agent,
                    &format!("{base}/api/two-factor/send-email-login"),
                    &json!({
                        "email": email,
                        "masterPasswordHash": master_hash.as_str(),
                        "deviceIdentifier": device_id
                    }),
                );
            }
            return Err(VaultError::TwoFactorRequired {
                providers,
                data,
                device_identifier: Some(device_id.clone()),
            });
        }
        Err(e) => return Err(e),
    };
    let access = token
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VaultError::Network("login response missing access_token".to_string()))?
        .to_string();
    let sync = get_json(&agent, &format!("{base}/api/sync"), &access)?;
    let key_enc = token
        .get("Key")
        .or_else(|| token.get("key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| sync.pointer("/profile/key").and_then(Value::as_str))
        .ok_or_else(|| VaultError::Network("login response missing user key".to_string()))?;
    let stretched = Zeroizing::new(stretch_key(&master_key));
    let decrypted_key = Zeroizing::new(decrypt_encstring(key_enc, &stretched)?);
    if decrypted_key.len() != 64 {
        return Err(VaultError::Crypto(format!(
            "unexpected user key length {} (expected 64)",
            decrypted_key.len()
        )));
    }
    let mut user_key = [0u8; 64];
    user_key.copy_from_slice(&decrypted_key);
    let result = (|| -> Result<SyncReport, VaultError> {
        let org_keys = decrypt_org_keys(&sync, &token, &user_key)?;
        let mut remote = parse_sync_response_with_orgs(&sync, &user_key, &org_keys)?;
        hydrate_attachments(&agent, &base, &access, &mut remote.items)?;
        if sync.get("sends").is_some() {
            data.sends = remote.sends.clone();
        }
        if remote.profile_id.is_empty() {
            return Err(VaultError::Network(
                "sync response missing profile id".to_string(),
            ));
        }
        let baseline = data.sync_state.clone().unwrap_or_default();
        let mut report = SyncReport {
            added: 0,
            updated: 0,
            unchanged: 0,
            skipped: remote.skipped,
            pushed: 0,
            deleted: 0,
            conflicts: 0,
        };

        if !push {
            for rf in &remote.folders {
                if let Some(lf) = data.folders.iter_mut().find(|f| f.id == rf.id) {
                    if lf.name != rf.name {
                        lf.name = rf.name.clone();
                    }
                } else {
                    data.folders.push(rf.clone());
                }
            }
            let remote_ids: BTreeSet<String> = remote.items.iter().map(|i| i.id.clone()).collect();
            for rc in &remote.collections {
                if let Some(lc) = data.collections.iter_mut().find(|c| c.id == rc.id) {
                    *lc = rc.clone();
                } else {
                    data.collections.push(rc.clone());
                }
            }
            let (added, updated, unchanged) = merge_remote_items(data, remote.items);
            report.added = added;
            report.updated = updated;
            report.unchanged = unchanged;
            let mut fp = BTreeMap::new();
            for item in &data.items {
                if remote_ids.contains(&item.id) {
                    fp.insert(item.id.clone(), item_fingerprint(item));
                }
            }
            let folder_fp = remote
                .folders
                .iter()
                .map(|f| (f.id.clone(), folder_fingerprint(&f.name)))
                .collect();
            data.sync_state = Some(SyncState {
                fingerprints: fp,
                folder_fingerprints: folder_fp,
            });
        } else {
            sync_folders(
                data,
                &remote.folders,
                &HttpCtx {
                    agent: &agent,
                    base: &base,
                    access: &access,
                },
                &user_key,
                &baseline,
                true,
            )?;
            for rc in &remote.collections {
                if let Some(lc) = data.collections.iter_mut().find(|c| c.id == rc.id) {
                    *lc = rc.clone();
                } else {
                    data.collections.push(rc.clone());
                }
            }
            let local_map: BTreeMap<String, Item> = data
                .items
                .iter()
                .map(|i| (i.id.clone(), i.clone()))
                .collect();
            let remote_map: BTreeMap<String, Item> = remote
                .items
                .iter()
                .map(|i| (i.id.clone(), i.clone()))
                .collect();
            let mut ids: BTreeSet<String> = BTreeSet::new();
            ids.extend(local_map.keys().cloned());
            ids.extend(remote_map.keys().cloned());
            enum Op {
                PushCreate(String),
                PushUpdate(String),
                PushDelete(String),
                PullAdd(Item),
                PullUpdate(Item),
                RemoveLocal(String),
            }
            let mut ops = Vec::new();
            for id in ids {
                match (local_map.get(&id), remote_map.get(&id)) {
                    (Some(local), Some(remote_item)) => {
                        let lf = item_fingerprint(local);
                        let rf = item_fingerprint(remote_item);
                        if lf == rf {
                            report.unchanged += 1;
                        } else if let Some(base_fp) = baseline.fingerprints.get(&id) {
                            let local_changed = &lf != base_fp;
                            let remote_changed = &rf != base_fp;
                            if local_changed && !remote_changed {
                                ops.push(Op::PushUpdate(id.clone()));
                            } else if !local_changed && remote_changed {
                                ops.push(Op::PullUpdate(remote_item.clone()));
                            } else {
                                if local_changed && remote_changed {
                                    report.conflicts += 1;
                                }
                                ops.push(Op::PushUpdate(id.clone()));
                            }
                        } else {
                            report.conflicts += 1;
                            ops.push(Op::PushUpdate(id.clone()));
                        }
                    }
                    (Some(local), None) => {
                        if let Some(base_fp) = baseline.fingerprints.get(&id) {
                            if &item_fingerprint(local) == base_fp {
                                ops.push(Op::RemoveLocal(id.clone()));
                            } else {
                                report.conflicts += 1;
                                ops.push(Op::PushCreate(id.clone()));
                            }
                        } else {
                            ops.push(Op::PushCreate(id.clone()));
                        }
                    }
                    (None, Some(remote_item)) => {
                        if data.deleted_ids.contains(&id) {
                            ops.push(Op::PushDelete(id.clone()));
                        } else if let Some(base_fp) = baseline.fingerprints.get(&id) {
                            if &item_fingerprint(remote_item) == base_fp {
                                ops.push(Op::PushDelete(id.clone()));
                            } else {
                                report.conflicts += 1;
                                ops.push(Op::PullAdd(remote_item.clone()));
                            }
                        } else {
                            ops.push(Op::PullAdd(remote_item.clone()));
                        }
                    }
                    (None, None) => {}
                }
            }
            for op in ops {
                match op {
                    Op::PushCreate(id) => {
                        let item = data
                            .items
                            .iter()
                            .find(|i| i.id == id)
                            .cloned()
                            .ok_or_else(|| VaultError::ItemNotFound(id.clone()))?;
                        let folder_id = item.folder_id.clone();
                        let (key64, org_id) = if item.organization_id.is_empty() {
                            (&user_key, String::new())
                        } else {
                            let org_key = org_keys.get(&item.organization_id).ok_or_else(|| {
                                VaultError::Crypto(format!(
                                    "missing organization key for {}",
                                    item.organization_id
                                ))
                            })?;
                            (org_key, item.organization_id.clone())
                        };
                        let payload = cipher_payload_with_org(
                            &item,
                            &folder_id,
                            &remote.profile_id,
                            key64,
                            &org_id,
                            &item.collection_ids,
                        )?;
                        let created = post_json_auth(
                            &agent,
                            &format!("{base}/api/ciphers"),
                            &access,
                            &payload,
                        )?;
                        let new_id = created
                            .get("id")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                VaultError::Network("cipher create response missing id".to_string())
                            })?
                            .to_string();
                        if let Some(existing) = data.items.iter_mut().find(|i| i.id == id) {
                            existing.id = new_id;
                        }
                        report.pushed += 1;
                    }
                    Op::PushUpdate(id) => {
                        let item = data
                            .items
                            .iter()
                            .find(|i| i.id == id)
                            .cloned()
                            .ok_or_else(|| VaultError::ItemNotFound(id.clone()))?;
                        let folder_id = item.folder_id.clone();
                        let (key64, org_id) = if item.organization_id.is_empty() {
                            (&user_key, String::new())
                        } else {
                            let org_key = org_keys.get(&item.organization_id).ok_or_else(|| {
                                VaultError::Crypto(format!(
                                    "missing organization key for {}",
                                    item.organization_id
                                ))
                            })?;
                            (org_key, item.organization_id.clone())
                        };
                        let payload = cipher_payload_with_org(
                            &item,
                            &folder_id,
                            &remote.profile_id,
                            key64,
                            &org_id,
                            &item.collection_ids,
                        )?;
                        put_json_auth(
                            &agent,
                            &format!("{base}/api/ciphers/{id}"),
                            &access,
                            &payload,
                        )?;
                        report.pushed += 1;
                    }
                    Op::PushDelete(id) => {
                        delete_auth(&agent, &format!("{base}/api/ciphers/{id}"), &access)?;
                        data.deleted_ids.retain(|d| d != &id);
                        report.deleted += 1;
                    }
                    Op::PullAdd(item) => {
                        if !data.items.iter().any(|i| i.id == item.id) {
                            data.items.push(item);
                        }
                        report.added += 1;
                    }
                    Op::PullUpdate(mut item) => {
                        if let Some(existing) = data.items.iter_mut().find(|i| i.id == item.id) {
                            let local_only: Vec<Attachment> = existing
                                .attachments
                                .iter()
                                .filter(|a| a.server_id.is_empty())
                                .cloned()
                                .collect();
                            if !local_only.is_empty() {
                                item.attachments.extend(local_only);
                            }
                            *existing = item;
                        } else {
                            data.items.push(item);
                        }
                        report.updated += 1;
                    }
                    Op::RemoveLocal(id) => {
                        data.items.retain(|i| i.id != id);
                        report.deleted += 1;
                    }
                }
            }
            upload_pending_attachments(&agent, &base, &access, data, &user_key, &org_keys)?;
            let pending_deletes = data.deleted_attachments.clone();
            for pending in &pending_deletes {
                delete_auth(
                    &agent,
                    &format!(
                        "{base}/api/ciphers/{}/attachment/{}",
                        pending.cipher_id, pending.attachment_id
                    ),
                    &access,
                )?;
            }
            data.deleted_attachments.clear();
            data.deleted_ids.clear();
            let item_fps = data
                .items
                .iter()
                .map(|i| (i.id.clone(), item_fingerprint(i)))
                .collect();
            let folder_fps = data
                .folders
                .iter()
                .map(|f| (f.id.clone(), folder_fingerprint(&f.name)))
                .collect();
            data.sync_state = Some(SyncState {
                fingerprints: item_fps,
                folder_fingerprints: folder_fps,
            });
        }
        data.server = Some(ServerConfig {
            url: base.clone(),
            email: email.to_string(),
        });
        Ok(report)
    })();
    user_key.zeroize();
    result
}

/// Register a new account on a Bitwarden/Vaultwarden server.
///
/// Generates the user key and an RSA-2048 account key pair, encrypts the
/// private key with the user key, and submits the standard Bitwarden
/// registration flow. Bitwarden cloud may require email verification/CAPTCHA;
/// this works with self-hosted Vaultwarden (signups allowed).
pub fn register_account(
    server_url: &str,
    email: &str,
    password: &str,
    name: &str,
) -> Result<(), VaultError> {
    let base = validate_server_url(server_url)?;
    let email = email.trim();
    if email.is_empty() || !email.contains('@') {
        return Err(VaultError::InvalidInput(
            "a valid email address is required".to_string(),
        ));
    }
    if password.len() < 8 {
        return Err(VaultError::InvalidInput(
            "master password must be at least 8 characters".to_string(),
        ));
    }
    let name = if name.trim().is_empty() {
        "Vaulty User"
    } else {
        name.trim()
    };
    let agent = http_agent();
    let kdf = KdfSettings {
        kind: 0,
        iterations: 600_000,
        memory: None,
        parallelism: None,
    };
    let master_key = Zeroizing::new(derive_master_key(password, email, &kdf)?);
    let master_hash = Zeroizing::new(master_password_hash(&master_key, password));
    let user_key = Zeroizing::new(crate::random_bytes::<64>());
    let stretched = Zeroizing::new(stretch_key(&master_key));
    let enc_user_key = encrypt_encstring(&user_key[..], &stretched)?;
    let mut rng = getrandom::SysRng;
    let private_key = PrivateKey::new(&mut rng, 2048)
        .map_err(|e| VaultError::Crypto(format!("could not generate RSA key: {e}")))?;
    let private_der = private_key
        .to_pkcs8_der()
        .map_err(|e| VaultError::Crypto(format!("could not encode private key: {e}")))?;
    let public_der = private_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| VaultError::Crypto(format!("could not encode public key: {e}")))?;
    let private_b64 = B64.encode(private_der.as_bytes());
    let public_b64 = B64.encode(public_der.as_bytes());
    let encrypted_private = encrypt_encstring(private_b64.as_bytes(), &user_key)?;
    let verification = post_json(
        &agent,
        &format!("{base}/identity/accounts/register/send-verification-email"),
        &json!({ "email": email, "name": name }),
    )?;
    let verification_token = verification
        .get("token")
        .and_then(Value::as_str)
        .or_else(|| verification.as_str())
        .unwrap_or_default()
        .to_string();
    let payload = json!({
        "email": email,
        "name": name,
        "kdf": 0,
        "kdfIterations": 600_000,
        "key": enc_user_key,
        "masterPasswordHash": master_hash.as_str(),
        "emailVerificationToken": verification_token,
        "keys": {
            "encryptedPrivateKey": encrypted_private,
            "publicKey": public_b64
        }
    });
    post_json(
        &agent,
        &format!("{base}/identity/accounts/register/finish"),
        &payload,
    )?;
    Ok(())
}

struct ApiSession {
    agent: ureq::Agent,
    base: String,
    access: String,
    user_key: [u8; 64],
}

fn api_login(
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
) -> Result<ApiSession, VaultError> {
    let base = validate_server_url(server_url)?;
    let email = email.trim();
    if email.is_empty() || password.is_empty() {
        return Err(VaultError::InvalidInput(
            "email and master password are required".to_string(),
        ));
    }
    let agent = http_agent();
    let prelogin = post_json(
        &agent,
        &format!("{base}/identity/accounts/prelogin"),
        &json!({ "email": email }),
    )?;
    let kdf = parse_kdf(&prelogin);
    let master_key = Zeroizing::new(derive_master_key(password, email, &kdf)?);
    let master_hash = Zeroizing::new(master_password_hash(&master_key, password));
    let device_id = two_factor
        .and_then(|tf| tf.device_identifier.clone())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let provider_str = two_factor.map(|tf| tf.provider.to_string());
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "password"),
        ("username", email),
        ("password", master_hash.as_str()),
        ("scope", "api offline_access"),
        ("client_id", "web"),
        ("deviceType", "9"),
        ("deviceIdentifier", device_id.as_str()),
        ("deviceName", "Vaulty"),
    ];
    if let Some(tf) = two_factor {
        form.push(("twoFactorProvider", provider_str.as_deref().unwrap_or("0")));
        form.push(("twoFactorToken", tf.token.as_str()));
        form.push(("twoFactorRemember", "0"));
    }
    let token = match post_token_form(&agent, &format!("{base}/identity/connect/token"), &form) {
        Ok(token) => token,
        Err(VaultError::TwoFactorRequired {
            providers, data, ..
        }) => {
            if two_factor.is_none() && providers.contains(&1) {
                let _ = post_json(
                    &agent,
                    &format!("{base}/api/two-factor/send-email-login"),
                    &json!({
                        "email": email,
                        "masterPasswordHash": master_hash.as_str(),
                        "deviceIdentifier": device_id
                    }),
                );
            }
            return Err(VaultError::TwoFactorRequired {
                providers,
                data,
                device_identifier: Some(device_id.clone()),
            });
        }
        Err(e) => return Err(e),
    };
    let access = token
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VaultError::Network("login response missing access_token".to_string()))?
        .to_string();
    let key_enc = token
        .get("Key")
        .or_else(|| token.get("key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VaultError::Network("login response missing user key".to_string()))?;
    let stretched = Zeroizing::new(stretch_key(&master_key));
    let decrypted = Zeroizing::new(decrypt_encstring(key_enc, &stretched)?);
    if decrypted.len() != 64 {
        return Err(VaultError::Crypto(format!(
            "unexpected user key length {} (expected 64)",
            decrypted.len()
        )));
    }
    let mut user_key = [0u8; 64];
    user_key.copy_from_slice(&decrypted);
    Ok(ApiSession {
        agent,
        base,
        access,
        user_key,
    })
}

/// PBKDF2-HMAC-SHA256 send password proof: 100,000 rounds salted with the raw
/// 64-byte send key, base64-encoded (matches Bitwarden Send clients).
pub fn hash_send_password(password: &str, key: &[u8; 64]) -> String {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), key, 100_000, &mut out);
    B64.encode(out)
}

fn decode_send_key(key_b64: &str) -> Result<[u8; 64], VaultError> {
    let trimmed = key_b64.trim();
    let bytes = B64URL
        .decode(trimmed.as_bytes())
        .or_else(|_| B64.decode(trimmed.as_bytes()))
        .map_err(|_| {
            VaultError::InvalidInput(
                "invalid send key (expected base64url key from the Send link)".to_string(),
            )
        })?;
    if bytes.len() != 64 {
        return Err(VaultError::InvalidInput(format!(
            "invalid send key length {} (expected 64 bytes)",
            bytes.len()
        )));
    }
    let mut key = [0u8; 64];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Build the shareable Send link: `{server}/send/{accessId}#{url-safe key}`.
pub fn send_link(server_url: &str, send: &SendItem) -> Result<String, VaultError> {
    let base = validate_server_url(server_url)?;
    let key = decode_send_key(&send.key)?;
    Ok(format!(
        "{base}/send/{}#{}",
        send.access_id,
        B64URL.encode(key)
    ))
}

/// A Send opened through its public access link.
#[derive(Debug, Clone)]
pub struct AccessedSend {
    pub name: String,
    pub send_type: u32,
    pub text: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_bytes: Option<Vec<u8>>,
    pub expiration_date: String,
}

/// Open (access) a Bitwarden Send using its access id and URL key. Does not
/// require a Vaulty account; `password` is the Send password if protected.
pub fn access_send(
    server_url: &str,
    access_id: &str,
    key_b64: &str,
    password: Option<&str>,
) -> Result<AccessedSend, VaultError> {
    let base = validate_server_url(server_url)?;
    let access_id = access_id.trim();
    if access_id.is_empty() {
        return Err(VaultError::InvalidInput(
            "send access id is required".to_string(),
        ));
    }
    let key = decode_send_key(key_b64)?;
    let agent = http_agent();
    let password_hash = password
        .filter(|p| !p.is_empty())
        .map(|p| hash_send_password(p, &key));
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "send_access"),
        ("client_id", "web"),
        ("send_id", access_id),
    ];
    if let Some(hash) = &password_hash {
        form.push(("password_hash_b64", hash.as_str()));
    }
    let mut token_response = agent
        .post(&format!("{base}/identity/connect/token"))
        .header("Accept", "application/json")
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send_form(form.iter().copied())
        .map_err(http_error)?;
    let token_status = token_response.status().as_u16();
    let token_body = token_response
        .body_mut()
        .read_to_string()
        .unwrap_or_default();
    let token_parsed = serde_json::from_str::<Value>(&token_body).ok();
    if !(200..300).contains(&token_status) {
        let err_type = token_parsed
            .as_ref()
            .and_then(|v| v.get("send_access_error_type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if err_type.contains("password") {
            return Err(VaultError::SendPasswordRequired);
        }
        let message = token_parsed
            .as_ref()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("error_description"))
                    .or_else(|| v.get("error"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| token_body.chars().take(180).collect());
        return Err(VaultError::Network(format!(
            "send access failed (HTTP {token_status}): {message}"
        )));
    }
    let token_json =
        token_parsed.ok_or_else(|| VaultError::Network("invalid token response".to_string()))?;
    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VaultError::Network("send access response missing access_token".to_string())
        })?
        .to_string();
    let access_response = agent
        .post(&format!("{base}/api/sends/access"))
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {access_token}"))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .send(&[][..])
        .map_err(http_error)?;
    let access = response_json(access_response)
        .map_err(|e| VaultError::Network(format!("invalid send access JSON: {e}")))?;
    let name = decrypt_optional(access.get("name"), &key)?;
    let send_type = access.get("type").and_then(Value::as_u64).unwrap_or(0) as u32;
    let text = if send_type == 0 {
        decrypt_optional(access.get("text").and_then(|t| t.get("text")), &key)?
    } else {
        String::new()
    };
    let mut file_name = String::new();
    let mut file_size = 0u64;
    let mut file_bytes = None;
    if send_type == 1 {
        let file = access.get("file").ok_or_else(|| {
            VaultError::Format("file send response missing file object".to_string())
        })?;
        file_name = decrypt_optional(file.get("fileName"), &key)?;
        let file_id = file
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| VaultError::Format("file send response missing file id".to_string()))?;
        let download_response = agent
            .post(&format!("{base}/api/sends/access/file/{file_id}"))
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("User-Agent", USER_AGENT)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .send(&[][..])
            .map_err(http_error)?;
        let download = response_json(download_response)
            .map_err(|e| VaultError::Network(format!("invalid send file response: {e}")))?;
        let url = download
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| VaultError::Network("send file response missing url".to_string()))?;
        let resolved = resolve_api_url(&base, url);
        let mut response = agent
            .get(&resolved)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(http_error)?;
        let status = response.status().as_u16();
        let blob = response
            .body_mut()
            .read_to_vec()
            .map_err(|e| VaultError::Network(format!("send file read failed: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(status_error(status, &String::from_utf8_lossy(&blob)));
        }
        let plaintext = decrypt_file_blob(&blob, &key)?;
        file_size = plaintext.len() as u64;
        file_bytes = Some(plaintext);
    }
    let expiration_date = access
        .get("expirationDate")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(AccessedSend {
        name,
        send_type,
        text,
        file_name,
        file_size,
        file_bytes,
        expiration_date,
    })
}

/// Create a text Bitwarden Send. `days` is the deletion delay (1-31 days).
#[allow(clippy::too_many_arguments)]
pub fn create_text_send(
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
    name: &str,
    text: &str,
    notes: &str,
    send_password: Option<&str>,
    max_access: Option<u32>,
    days: u64,
    hide_email: bool,
) -> Result<SendItem, VaultError> {
    if name.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "send name cannot be empty".to_string(),
        ));
    }
    if text.is_empty() {
        return Err(VaultError::InvalidInput(
            "send text cannot be empty".to_string(),
        ));
    }
    let days = if days == 0 { 7 } else { days };
    if days > 31 {
        return Err(VaultError::InvalidInput(
            "send deletion delay must be between 1 and 31 days".to_string(),
        ));
    }
    let session = api_login(server_url, email, password, two_factor)?;
    let send_key = crate::random_bytes::<64>();
    let key_enc = encrypt_encstring(&send_key, &session.user_key)?;
    let name_enc = encrypt_required(name.trim(), &send_key)?;
    let notes_enc = if notes.trim().is_empty() {
        Value::Null
    } else {
        json!(encrypt_required(notes, &send_key)?)
    };
    let text_enc = encrypt_required(text, &send_key)?;
    let auth_type = if send_password.is_some_and(|p| !p.is_empty()) {
        1
    } else {
        2
    };
    let password_hashed = send_password
        .filter(|p| !p.is_empty())
        .map(|p| hash_send_password(p, &send_key));
    let payload = json!({
        "type": 0,
        "authType": auth_type,
        "key": key_enc,
        "password": password_hashed,
        "maxAccessCount": max_access,
        "deletionDate": crate::utc_iso_after_days(days),
        "disabled": false,
        "hideEmail": hide_email,
        "name": name_enc,
        "notes": notes_enc,
        "text": { "text": text_enc, "hidden": false }
    });
    let created = post_json_auth(
        &session.agent,
        &format!("{}/api/sends", session.base),
        &session.access,
        &payload,
    )?;
    let mut send = parse_send_json(&created, &session.user_key)?;
    send.key = B64.encode(send_key);
    Ok(send)
}

/// Create a file Bitwarden Send. The file is encrypted with a per-send key and
/// uploaded through the v2 send-file endpoint.
#[allow(clippy::too_many_arguments)]
pub fn create_file_send(
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
    name: &str,
    file_name: &str,
    file_bytes: &[u8],
    notes: &str,
    send_password: Option<&str>,
    max_access: Option<u32>,
    days: u64,
    hide_email: bool,
) -> Result<SendItem, VaultError> {
    if name.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "send name cannot be empty".to_string(),
        ));
    }
    if file_bytes.is_empty() {
        return Err(VaultError::InvalidInput("send file is empty".to_string()));
    }
    let days = if days == 0 { 7 } else { days };
    if days > 31 {
        return Err(VaultError::InvalidInput(
            "send deletion delay must be between 1 and 31 days".to_string(),
        ));
    }
    let session = api_login(server_url, email, password, two_factor)?;
    let send_key = crate::random_bytes::<64>();
    let blob = encrypt_file_blob(file_bytes, &send_key)?;
    let key_enc = encrypt_encstring(&send_key, &session.user_key)?;
    let name_enc = encrypt_required(name.trim(), &send_key)?;
    let notes_enc = if notes.trim().is_empty() {
        Value::Null
    } else {
        json!(encrypt_required(notes, &send_key)?)
    };
    let safe_file_name = if file_name.trim().is_empty() {
        "file.bin"
    } else {
        file_name.trim()
    };
    let file_name_enc = encrypt_required(safe_file_name, &send_key)?;
    let auth_type = if send_password.is_some_and(|p| !p.is_empty()) {
        1
    } else {
        2
    };
    let password_hashed = send_password
        .filter(|p| !p.is_empty())
        .map(|p| hash_send_password(p, &send_key));
    let payload = json!({
        "type": 1,
        "authType": auth_type,
        "key": key_enc,
        "password": password_hashed,
        "maxAccessCount": max_access,
        "deletionDate": crate::utc_iso_after_days(days),
        "disabled": false,
        "hideEmail": hide_email,
        "name": name_enc,
        "notes": notes_enc,
        "file": { "fileName": file_name_enc, "size": blob.len() },
        "fileLength": blob.len()
    });
    let created = post_json_auth(
        &session.agent,
        &format!("{}/api/sends/file/v2", session.base),
        &session.access,
        &payload,
    )?;
    let upload_url = created
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Network("send file response missing url".to_string()))?;
    let upload_url = resolve_api_url(&session.base, upload_url);
    let boundary = format!("----VaultySend{}", uuid::Uuid::new_v4().simple());
    let mut multipart = Vec::new();
    // Vaultwarden requires the uploaded filename to match the encrypted fileName.
    write!(
        &mut multipart,
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{file_name_enc}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .map_err(VaultError::Io)?;
    multipart.extend_from_slice(&blob);
    write!(&mut multipart, "\r\n--{boundary}--\r\n").map_err(VaultError::Io)?;
    let upload_response = session
        .agent
        .post(&upload_url)
        .header("Authorization", format!("Bearer {}", session.access))
        .header("User-Agent", USER_AGENT)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .send(&multipart)
        .map_err(http_error)?;
    ensure_success(upload_response)?;
    let send_json = created.get("sendResponse").cloned().unwrap_or(Value::Null);
    let mut send = parse_send_json(&send_json, &session.user_key)?;
    send.key = B64.encode(send_key);
    send.file_name = safe_file_name.to_string();
    send.file_size = file_bytes.len() as u64;
    Ok(send)
}

pub fn delete_send(
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
    send_id: &str,
) -> Result<(), VaultError> {
    let session = api_login(server_url, email, password, two_factor)?;
    delete_auth(
        &session.agent,
        &format!("{}/api/sends/{}", session.base, send_id),
        &session.access,
    )
}

/// Connect to the Bitwarden/Vaultwarden notifications websocket and run a
/// push sync whenever the server reports a vault change. With `max_events`
/// the function returns after that many change notifications.
pub fn watch_sync(
    data: &mut VaultData,
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
    max_events: Option<usize>,
) -> Result<SyncReport, VaultError> {
    let session = api_login(server_url, email, password, two_factor)?;
    let ws_base = if let Some(rest) = session.base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = session.base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(VaultError::InvalidInput(
            "server URL must be http(s) for websocket sync".to_string(),
        ));
    };
    let url = format!(
        "{ws_base}/notifications/hub?access_token={}",
        session.access
    );
    let (mut socket, _) = tungstenite::connect(&url)
        .map_err(|e| VaultError::Network(format!("websocket connect failed: {e}")))?;
    socket
        .send(tungstenite::Message::Text(
            "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}"
                .to_string()
                .into(),
        ))
        .map_err(|e| VaultError::Network(format!("websocket handshake failed: {e}")))?;
    let mut handshake_seen = false;
    let mut events = 0usize;
    let mut last_report = SyncReport {
        added: 0,
        updated: 0,
        unchanged: 0,
        skipped: 0,
        pushed: 0,
        deleted: 0,
        conflicts: 0,
    };
    loop {
        let message = socket
            .read()
            .map_err(|e| VaultError::Network(format!("websocket read failed: {e}")))?;
        match message {
            tungstenite::Message::Binary(bytes) => {
                if !handshake_seen {
                    handshake_seen = true;
                    continue;
                }
                if bytes.is_empty() || bytes.as_ref() == [0x02, 0x91, 0x06] {
                    continue;
                }
                events += 1;
                last_report =
                    sync_with_server_2fa(data, server_url, email, password, true, two_factor)?;
                if let Some(max) = max_events
                    && events >= max
                {
                    break;
                }
            }
            tungstenite::Message::Ping(payload) => {
                let _ = socket.send(tungstenite::Message::Pong(payload));
            }
            tungstenite::Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(last_report)
}

/// Spawn a background thread that connects to the notifications websocket and
/// sends `()` on `tx` whenever the server reports a vault change. Reconnects on
/// failure. Set `stop` to true to end the thread. Intended for the GUI
/// auto-sync toggle (non-2FA accounts; 2FA needs a fresh code on each login).
pub fn spawn_notifications(
    server_url: String,
    email: String,
    password: String,
    tx: std::sync::mpsc::Sender<()>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    std::thread::spawn(move || {
        use std::sync::atomic::Ordering;
        while !stop.load(Ordering::Relaxed) {
            let Ok(session) = api_login(&server_url, &email, &password, None) else {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            };
            let ws_base = if let Some(rest) = session.base.strip_prefix("https://") {
                format!("wss://{rest}")
            } else if let Some(rest) = session.base.strip_prefix("http://") {
                format!("ws://{rest}")
            } else {
                break;
            };
            let url = format!(
                "{ws_base}/notifications/hub?access_token={}",
                session.access
            );
            let Ok((mut socket, _)) = tungstenite::connect(&url) else {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            };
            if socket
                .send(tungstenite::Message::Text(
                    "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}"
                        .to_string()
                        .into(),
                ))
                .is_err()
            {
                continue;
            }
            let mut handshake_seen = false;
            while !stop.load(Ordering::Relaxed) {
                match socket.read() {
                    Ok(tungstenite::Message::Binary(bytes)) => {
                        if !handshake_seen {
                            handshake_seen = true;
                            continue;
                        }
                        if bytes.is_empty() || bytes.as_ref() == [0x02, 0x91, 0x06] {
                            continue;
                        }
                        if tx.send(()).is_err() {
                            return;
                        }
                    }
                    Ok(tungstenite::Message::Ping(payload)) => {
                        let _ = socket.send(tungstenite::Message::Pong(payload));
                    }
                    Ok(tungstenite::Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

/// Pull-only login/sync (used by `login` and the initial connect flow).
pub fn login_and_sync(
    data: &mut VaultData,
    server_url: &str,
    email: &str,
    password: &str,
) -> Result<SyncReport, VaultError> {
    sync_with_server(data, server_url, email, password, false)
}

pub fn login_and_sync_2fa(
    data: &mut VaultData,
    server_url: &str,
    email: &str,
    password: &str,
    two_factor: Option<&TwoFactorAuth>,
) -> Result<SyncReport, VaultError> {
    sync_with_server_2fa(data, server_url, email, password, false, two_factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stretch_and_master_password_vector() {
        let email = "vaulty-test3@example.com";
        let password = "correct horse battery staple";
        let kdf = KdfSettings {
            kind: 0,
            iterations: 600_000,
            memory: None,
            parallelism: None,
        };
        let master_key = derive_master_key(password, email, &kdf).unwrap();
        assert_eq!(
            hex(&master_key),
            "a5c1ec6af9bcc7a8d780976cbb6c6d6647f4010a7fa1eb5be311ee5e7d9e31b5"
        );
        let stretched = stretch_key(&master_key);
        assert_eq!(
            hex(&stretched),
            "22e616969d32bf44b6c3d5e1c94fb7eee0a49e104bab39752c2456cf8ca729e3\
             42eb5a206ffdeb4c477d44c2093b94a8948fb40ab447a3b20c9ddc5ef39168f7"
        );
        assert_eq!(
            master_password_hash(&master_key, password),
            "jCi5KNpnXWP6clcCmqAgqBTpehK+uRTrnp0PPNwtPR8="
        );
    }

    #[test]
    fn encstring_roundtrip_and_tamper_detection() {
        let key = [0x42u8; 64];
        let plain = "héllo ✓ vault".as_bytes();
        let enc = encrypt_encstring(plain, &key).unwrap();
        assert!(enc.starts_with("2."));
        assert_eq!(decrypt_encstring(&enc, &key).unwrap(), plain);

        let mut tampered = enc.into_bytes();
        let pos = tampered.len() / 2;
        tampered[pos] = if tampered[pos] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(decrypt_encstring(&tampered, &key).is_err());
        assert!(decrypt_encstring(&encrypt_encstring(plain, &key).unwrap(), &[0u8; 64]).is_err());
    }

    #[test]
    fn parse_kdf_handles_both_shapes() {
        let flat = json!({"kdf": 0, "kdfIterations": 600000, "kdfMemory": null});
        let k1 = parse_kdf(&flat);
        assert_eq!((k1.kind, k1.iterations, k1.memory), (0, 600000, None));
        let nested =
            json!({"kdfSettings": {"kdfType": 1, "iterations": 3, "memory": 64, "parallelism": 4}});
        let k2 = parse_kdf(&nested);
        assert_eq!(
            (k2.kind, k2.iterations, k2.memory, k2.parallelism),
            (1, 3, Some(64), Some(4))
        );
    }

    #[test]
    fn sync_parser_decrypts_types_and_folders() {
        let key = [0x24u8; 64];
        let enc = |s: &str| encrypt_encstring(s.as_bytes(), &key).unwrap();
        let sync = json!({
            "profile": {"id": "user-1"},
            "folders": [{"id": "f1", "name": enc("Work")}],
            "ciphers": [
                {
                    "id": "c1",
                    "type": 1,
                    "name": enc("GitHub"),
                    "notes": enc("work"),
                    "folderId": "f1",
                    "favorite": true,
                    "fields": [{"name": enc("PIN"), "value": enc("1234"), "type": 1}],
                    "login": {
                        "username": enc("alice"),
                        "password": enc("s3cret!"),
                        "totp": enc("JBSWY3DPEHPK3PXP"),
                        "uris": [{"uri": enc("https://example.com")}]
                    }
                },
                {"id": "n1", "type": 2, "name": enc("Secret note"), "notes": enc("hello")},
                {"id": "card1", "type": 3, "name": enc("Card"),
                 "card": {"number": enc("4111"), "brand": enc("Visa")}},
                {"id": "id1", "type": 4, "name": enc("Me"),
                 "identity": {"firstName": enc("Ada"), "email": enc("ada@example.com")}},
                {"id": "ssh1", "type": 5, "name": enc("Key"),
                 "sshKey": {"privateKey": enc("PRIV"), "fingerprint": enc("FP")}},
                {"id": "x1", "type": 99, "name": enc("Unknown")}
            ]
        });
        let (items, skipped) = parse_sync_ciphers(&sync, &key).unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(skipped, 1);
        assert_eq!(items[0].name, "GitHub");
        assert_eq!(items[0].folder_id, "f1");
        assert!(items[0].favorite);
        assert!(items[0].fields[0].hidden);
        assert_eq!(items[0].password, "s3cret!");
        assert_eq!(items[0].url, "https://example.com");
        assert_eq!(items[1].kind, ItemKind::SecureNote);
        assert_eq!(items[1].notes, "hello");
        assert_eq!(items[2].kind, ItemKind::Card);
        assert_eq!(items[2].card.number, "4111");
        assert_eq!(items[3].identity.email, "ada@example.com");
        assert_eq!(items[4].ssh_key.private_key, "PRIV");

        let parsed = parse_sync_response(&sync, &key).unwrap();
        assert_eq!(parsed.profile_id, "user-1");
        assert_eq!(parsed.folders[0].name, "Work");
    }

    #[test]
    fn merge_preserves_local_and_updates_by_id() {
        let mut local = Item::new("Local only").with_id("local-1");
        local.password = "local-secret".into();
        let mut shared = Item::new("Old name").with_id("shared-1");
        shared.password = "old".into();
        let mut data = VaultData {
            version: 1,
            items: vec![local, shared],
            ..VaultData::default()
        };
        let mut same = Item::new("Old name").with_id("shared-1");
        same.password = "old".into();
        let mut updated = same.clone();
        updated.name = "New name".into();
        updated.password = "new".into();
        let brand_new = Item::new("Remote new").with_id("remote-2");
        let (added, changed, unchanged) =
            merge_remote_items(&mut data, vec![same, updated, brand_new]);
        assert_eq!((added, changed, unchanged), (1, 1, 1));
        assert!(data.items.iter().any(|i| i.id == "local-1"));
        assert_eq!(
            data.items.iter().find(|i| i.id == "shared-1").unwrap().name,
            "New name"
        );
        assert!(data.items.iter().any(|i| i.id == "remote-2"));
    }

    #[test]
    fn cipher_payload_encrypts_roundtrip_fields() {
        let key = [0x11u8; 64];
        let mut item = Item::new("GitHub");
        item.username = "alice".into();
        item.password = "s3cret!".into();
        item.url = "https://example.com".into();
        item.folder_id = "folder-1".into();
        item.favorite = true;
        item.fields.push(CustomField {
            name: "PIN".into(),
            value: "1234".into(),
            hidden: true,
        });
        let payload = cipher_payload(&item, &item.folder_id, "user-1", &key).unwrap();
        assert_eq!(payload["type"], 1);
        assert_eq!(payload["favorite"], true);
        assert_eq!(payload["encryptedFor"], "user-1");
        assert_eq!(payload["folderId"], "folder-1");
        let name = decrypt_encstring(payload["name"].as_str().unwrap(), &key).unwrap();
        assert_eq!(name, b"GitHub");
        let username =
            decrypt_encstring(payload["login"]["username"].as_str().unwrap(), &key).unwrap();
        assert_eq!(username, b"alice");
        let uri =
            decrypt_encstring(payload["login"]["uris"][0]["uri"].as_str().unwrap(), &key).unwrap();
        assert_eq!(uri, b"https://example.com");
        let field_value =
            decrypt_encstring(payload["fields"][0]["value"].as_str().unwrap(), &key).unwrap();
        assert_eq!(field_value, b"1234");
        assert_eq!(payload["fields"][0]["type"], 1);
    }

    #[test]
    fn attachment_file_blob_roundtrip_and_tamper_detection() {
        let key = [0x22u8; 64];
        let data = b"attachment payload bytes";
        let blob = encrypt_file_blob(data, &key).unwrap();
        assert_eq!(blob[0], 0x02);
        assert_eq!(decrypt_file_blob(&blob, &key).unwrap(), data);
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_file_blob(&tampered, &key).is_err());
    }

    #[test]
    fn organization_keys_decrypt_collections_and_ciphers() {
        let user_key = [0x33u8; 64];
        let org_id = "org-1";
        let mut org_key = [0u8; 64];
        for (i, b) in org_key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let mut rng = getrandom::SysRng;
        let private = PrivateKey::new(&mut rng, 2048).unwrap();
        let private_der = private.to_pkcs8_der().unwrap();
        let private_b64 = B64.encode(private_der.as_bytes());
        let private_enc = encrypt_encstring(private_b64.as_bytes(), &user_key).unwrap();
        let org_key_enc = format!(
            "4.{}",
            B64.encode(
                private
                    .to_public_key()
                    .oaep_encrypt::<RsaSha1>(&org_key)
                    .unwrap()
            )
        );
        let sync = json!({
            "profile": {
                "id": "user-1",
                "organizations": [{"id": org_id, "key": org_key_enc}]
            },
            "folders": [],
            "collections": [{
                "id": "col-1",
                "organizationId": org_id,
                "name": encrypt_encstring(b"Shared", &org_key).unwrap()
            }],
            "ciphers": [{
                "id": "cipher-1",
                "type": 1,
                "organizationId": org_id,
                "collectionIds": ["col-1"],
                "name": encrypt_encstring(b"Org Login", &org_key).unwrap(),
                "login": {
                    "username": encrypt_encstring(b"orguser", &org_key).unwrap(),
                    "password": encrypt_encstring(b"orgpass", &org_key).unwrap(),
                    "uris": []
                }
            }]
        });
        let token = json!({"PrivateKey": private_enc});
        let org_keys = decrypt_org_keys(&sync, &token, &user_key).unwrap();
        assert_eq!(org_keys.get(org_id).unwrap(), &org_key);
        let remote = parse_sync_response_with_orgs(&sync, &user_key, &org_keys).unwrap();
        assert_eq!(remote.collections[0].name, "Shared");
        assert_eq!(remote.items[0].name, "Org Login");
        assert_eq!(remote.items[0].username, "orguser");
        assert_eq!(remote.items[0].password, "orgpass");
        assert_eq!(remote.items[0].organization_id, org_id);
        assert_eq!(remote.items[0].collection_ids, vec!["col-1".to_string()]);
    }

    #[test]
    fn https_validation_allows_localhost_only_by_default() {
        assert!(validate_server_url("https://vault.example.com").is_ok());
        assert!(validate_server_url("http://127.0.0.1:8222").is_ok());
        assert!(validate_server_url("http://localhost:8222").is_ok());
        assert!(validate_server_url("http://example.com").is_err());
        assert!(validate_server_url("ftp://example.com").is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
