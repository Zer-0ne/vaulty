//! Vaulty core: local-first encrypted password vault.
//!
//! Everything here is offline and cross-platform. The master password is
//! stretched with Argon2id and the vault payload is sealed with AES-256-GCM.
//! Secrets are only ever written to the encrypted vault file.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use data_encoding::BASE32_NOPAD;
use directories::ProjectDirs;
use hmac::{Hmac, Mac};
use rand::Rng;
use rand::RngCore;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub mod biometric;
pub mod sync;
pub mod two_factor;
pub mod update;

pub const FORMAT_V1: &str = "vaulty-v1";
pub const DEFAULT_M_COST: u32 = 65_536; // KiB = 64 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;
pub const MAX_KDF_M_COST: u32 = 1_048_576; // 1 GiB guard for untrusted vault headers

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault already exists at {0}")]
    AlreadyExists(String),
    #[error("vault not found at {0}")]
    NotFound(String),
    #[error("invalid master password or corrupted vault")]
    InvalidPassword,
    #[error("invalid vault file: {0}")]
    Format(String),
    #[error("no item matches '{0}'")]
    ItemNotFound(String),
    #[error("multiple items match {0}")]
    Ambiguous(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("two-factor authentication required (providers: {providers:?})")]
    TwoFactorRequired {
        providers: Vec<i32>,
        /// `TwoFactorProviders2` object from the server (WebAuthn challenge,
        /// Duo AuthUrl, masked email, etc.), when provided.
        data: Option<serde_json::Value>,
        /// Device identifier used for the first login attempt; 2FA retries
        /// (especially Duo OIDC nonce binding) must reuse it.
        device_identifier: Option<String>,
    },
    #[error("send password required")]
    SendPasswordRequired,
    #[error("biometric verification unavailable: {0}")]
    BiometricUnavailable(String),
    #[error("biometric verification failed: {0}")]
    BiometricFailed(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    #[default]
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

impl ItemKind {
    pub fn code(self) -> u32 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
        }
    }

    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Login),
            2 => Some(Self::SecureNote),
            3 => Some(Self::Card),
            4 => Some(Self::Identity),
            5 => Some(Self::SshKey),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::SecureNote => "Secure note",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SshKey => "SSH key",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "login" => Some(Self::Login),
            "note" | "secure_note" | "securenote" => Some(Self::SecureNote),
            "card" => Some(Self::Card),
            "identity" => Some(Self::Identity),
            "ssh_key" | "sshkey" | "ssh" => Some(Self::SshKey),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct CustomField {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub hidden: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct CardData {
    #[serde(default)]
    pub cardholder_name: String,
    #[serde(default)]
    pub number: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub exp_month: String,
    #[serde(default)]
    pub exp_year: String,
    #[serde(default)]
    pub code: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct IdentityData {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub middle_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub address1: String,
    #[serde(default)]
    pub address2: String,
    #[serde(default)]
    pub address3: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub ssn: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub passport_number: String,
    #[serde(default)]
    pub license_number: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct SshKeyData {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Folder {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Collection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub organization_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub external_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Fido2Credential {
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub key_algorithm: String,
    #[serde(default)]
    pub key_curve: String,
    #[serde(default)]
    pub key_value: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    #[serde(default)]
    pub counter: String,
    #[serde(default)]
    pub discoverable: String,
    #[serde(default)]
    pub creation_date: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct SendItem {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub access_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub file_size: u64,
    #[serde(default)]
    #[zeroize(skip)]
    pub hidden: bool,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub send_type: u32,
    #[serde(default)]
    #[zeroize(skip)]
    pub auth_type: u32,
    #[serde(default)]
    #[zeroize(skip)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    #[zeroize(skip)]
    pub access_count: u32,
    #[serde(default)]
    #[zeroize(skip)]
    pub disabled: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub hide_email: bool,
    #[serde(default)]
    pub expiration_date: String,
    #[serde(default)]
    pub deletion_date: String,
    #[serde(default)]
    pub revision_date: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedAttachment {
    #[serde(default)]
    pub cipher_id: String,
    #[serde(default)]
    pub attachment_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    #[serde(default)]
    pub fingerprints: BTreeMap<String, String>,
    #[serde(default)]
    pub folder_fingerprints: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct PasswordHistoryEntry {
    #[serde(default)]
    pub last_used_date: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Attachment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub size: u64,
    #[serde(default)]
    pub data: String,
    /// Base64 64-byte attachment key (enc+mac). Generated when attached.
    #[serde(default)]
    pub key: String,
    /// Server attachment id once uploaded/synced; empty for local-only attachments.
    #[serde(default)]
    pub server_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct Item {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub kind: ItemKind,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub folder_id: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub favorite: bool,
    #[serde(default)]
    pub fields: Vec<CustomField>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub organization_id: String,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    #[serde(default)]
    pub passkeys: Vec<Fido2Credential>,
    #[serde(default)]
    pub card: CardData,
    #[serde(default)]
    pub identity: IdentityData,
    #[serde(default)]
    pub ssh_key: SshKeyData,
}

impl Item {
    pub fn new(name: impl Into<String>) -> Self {
        Self::new_with_kind(name, ItemKind::Login)
    }

    pub fn new_with_kind(name: impl Into<String>, kind: ItemKind) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            kind,
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp: String::new(),
            folder_id: String::new(),
            favorite: false,
            fields: Vec::new(),
            password_history: Vec::new(),
            attachments: Vec::new(),
            organization_id: String::new(),
            collection_ids: Vec::new(),
            passkeys: Vec::new(),
            card: CardData::default(),
            identity: IdentityData::default(),
            ssh_key: SshKeyData::default(),
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize)]
pub struct ServerConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub email: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize)]
pub struct VaultData {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub items: Vec<Item>,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub collections: Vec<Collection>,
    #[serde(default)]
    pub sends: Vec<SendItem>,
    #[serde(default)]
    #[zeroize(skip)]
    pub deleted_ids: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub deleted_attachments: Vec<DeletedAttachment>,
    #[serde(default)]
    #[zeroize(skip)]
    pub sync_state: Option<SyncState>,
    #[serde(default)]
    pub server: Option<ServerConfig>,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            version: 1,
            items: Vec::new(),
            folders: Vec::new(),
            collections: Vec::new(),
            sends: Vec::new(),
            deleted_ids: Vec::new(),
            deleted_attachments: Vec::new(),
            sync_state: None,
            server: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KdfSpec {
    algo: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CipherSpec {
    algo: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    format: String,
    kdf: KdfSpec,
    cipher: CipherSpec,
}

/// Unlocked vault session. Dropping it zeroizes the derived key and decrypted data.
pub struct UnlockedVault {
    path: PathBuf,
    data: VaultData,
    key: [u8; 32],
    kdf: KdfSpec,
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        self.key.zeroize();
        self.data.zeroize();
    }
}

/// Default vault location, honouring `VAULTY_VAULT` when set.
pub fn default_vault_path() -> PathBuf {
    if let Ok(p) = std::env::var("VAULTY_VAULT")
        && !p.trim().is_empty()
    {
        return PathBuf::from(p);
    }
    if let Some(dirs) = ProjectDirs::from("io", "vaulty", "Vaulty") {
        dirs.config_dir().join("vault.vaulty")
    } else {
        PathBuf::from("vault.vaulty")
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Current UTC time as an ISO-8601 string (e.g. `2026-12-21T11:00:00Z`).
pub fn utc_now_iso() -> String {
    utc_iso_from_unix(now_unix())
}

pub fn utc_iso_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

pub fn utc_iso_after_days(days: u64) -> String {
    utc_iso_from_unix(now_unix().saturating_add(days.saturating_mul(86_400)))
}

/// Store an attachment inside the encrypted vault. The bytes are base64-encoded
/// in the vault payload, so they are encrypted at rest with the vault key.
pub fn add_attachment(
    item: &mut Item,
    file_name: &str,
    bytes: &[u8],
) -> Result<String, VaultError> {
    if bytes.is_empty() {
        return Err(VaultError::InvalidInput(
            "attachment file is empty".to_string(),
        ));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let key = B64.encode(random_bytes::<64>());
    item.attachments.push(Attachment {
        id: id.clone(),
        file_name: if file_name.trim().is_empty() {
            "attachment".to_string()
        } else {
            file_name.trim().to_string()
        },
        size: bytes.len() as u64,
        data: B64.encode(bytes),
        key,
        server_id: String::new(),
    });
    Ok(id)
}

pub fn attachment_bytes(attachment: &Attachment) -> Result<Vec<u8>, VaultError> {
    B64.decode(attachment.data.as_bytes())
        .map_err(|_| VaultError::Format("invalid attachment data".to_string()))
}

/// Record the previous password before it is replaced. Keeps the newest 100.
pub fn record_password_change(item: &mut Item, old_password: &str) {
    if old_password.is_empty() || old_password == item.password {
        return;
    }
    item.password_history.insert(
        0,
        PasswordHistoryEntry {
            last_used_date: utc_now_iso(),
            password: old_password.to_string(),
        },
    );
    if item.password_history.len() > 100 {
        item.password_history.truncate(100);
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn new_kdf_spec() -> KdfSpec {
    let salt = random_bytes::<16>();
    KdfSpec {
        algo: "argon2id".to_string(),
        m_cost: DEFAULT_M_COST,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
        salt: B64.encode(salt),
    }
}

fn derive_key(password: &str, kdf: &KdfSpec) -> Result<[u8; 32], VaultError> {
    let algorithm = match kdf.algo.as_str() {
        "argon2id" => Algorithm::Argon2id,
        "argon2i" => Algorithm::Argon2i,
        "argon2d" => Algorithm::Argon2d,
        other => {
            return Err(VaultError::Format(format!(
                "unsupported KDF algorithm '{other}'"
            )));
        }
    };
    if kdf.m_cost == 0
        || kdf.t_cost == 0
        || kdf.p_cost == 0
        || kdf.m_cost > MAX_KDF_M_COST
        || kdf.t_cost > 20
        || kdf.p_cost > 16
    {
        return Err(VaultError::Format("invalid KDF parameters".to_string()));
    }
    let salt = B64
        .decode(kdf.salt.as_bytes())
        .map_err(|_| VaultError::Format("invalid KDF salt".to_string()))?;
    if salt.len() < 8 {
        return Err(VaultError::Format("KDF salt too short".to_string()));
    }
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| VaultError::Crypto(format!("bad KDF params: {e}")))?;
    let argon = Argon2::new(algorithm, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), &salt, &mut key)
        .map_err(|e| VaultError::Crypto(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn encrypt_payload(data: &VaultData, key: &[u8; 32], kdf: &KdfSpec) -> Result<Vec<u8>, VaultError> {
    let plaintext = serde_json::to_vec(data)?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let nonce_bytes = random_bytes::<12>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| VaultError::Crypto("encryption failed".to_string()))?;
    let envelope = VaultEnvelope {
        format: FORMAT_V1.to_string(),
        kdf: kdf.clone(),
        cipher: CipherSpec {
            algo: "aes-256-gcm".to_string(),
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ciphertext),
        },
    };
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

fn parse_envelope(bytes: &[u8]) -> Result<VaultEnvelope, VaultError> {
    let env: VaultEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Format(format!("invalid vault JSON: {e}")))?;
    if env.format != FORMAT_V1 {
        return Err(VaultError::Format(format!(
            "unsupported vault format '{}'",
            env.format
        )));
    }
    if env.cipher.algo != "aes-256-gcm" {
        return Err(VaultError::Format(format!(
            "unsupported cipher '{}'",
            env.cipher.algo
        )));
    }
    Ok(env)
}

fn decrypt_payload(env: &VaultEnvelope, key: &[u8; 32]) -> Result<VaultData, VaultError> {
    let nonce_bytes = B64
        .decode(env.cipher.nonce.as_bytes())
        .map_err(|_| VaultError::Format("invalid nonce".to_string()))?;
    if nonce_bytes.len() != 12 {
        return Err(VaultError::Format("invalid nonce length".to_string()));
    }
    let ciphertext = B64
        .decode(env.cipher.ciphertext.as_bytes())
        .map_err(|_| VaultError::Format("invalid ciphertext".to_string()))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| VaultError::InvalidPassword)?;
    let mut data: VaultData = serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::Format(format!("invalid vault payload: {e}")))?;
    if data.version == 0 {
        data.version = 1;
    }
    Ok(data)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("vault");
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, bytes)?;
    }

    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Create a new, empty encrypted vault. Fails if the file already exists.
pub fn create_vault(path: &Path, password: &str) -> Result<(), VaultError> {
    if path.exists() {
        return Err(VaultError::AlreadyExists(path.display().to_string()));
    }
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "master password cannot be empty".to_string(),
        ));
    }
    let kdf = new_kdf_spec();
    let key = derive_key(password, &kdf)?;
    let bytes = encrypt_payload(&VaultData::default(), &key, &kdf)?;
    write_private_file(path, &bytes)
}

impl UnlockedVault {
    /// Decrypt and open a vault. Wrong password -> `VaultError::InvalidPassword`.
    pub fn open(path: &Path, password: &str) -> Result<Self, VaultError> {
        if !path.exists() {
            return Err(VaultError::NotFound(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(path)
                && meta.permissions().mode() & 0o077 != 0
            {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
        let bytes = fs::read(path)?;
        let env = parse_envelope(&bytes)?;
        let key = derive_key(password, &env.kdf)?;
        let data = decrypt_payload(&env, &key)?;
        Ok(Self {
            path: path.to_path_buf(),
            data,
            key,
            kdf: env.kdf,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn data(&self) -> &VaultData {
        &self.data
    }

    pub fn data_mut(&mut self) -> &mut VaultData {
        &mut self.data
    }

    /// Re-encrypt and atomically write the vault with a fresh nonce.
    pub fn save(&self) -> Result<(), VaultError> {
        let bytes = encrypt_payload(&self.data, &self.key, &self.kdf)?;
        write_private_file(&self.path, &bytes)
    }

    /// Change the local vault master password (new salt + Argon2id key).
    pub fn rekey(&mut self, new_password: &str) -> Result<(), VaultError> {
        if new_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "new master password cannot be empty".to_string(),
            ));
        }
        let kdf = new_kdf_spec();
        let key = derive_key(new_password, &kdf)?;
        self.key.zeroize();
        self.key = key;
        self.kdf = kdf;
        self.save()
    }

    pub fn add_item(&mut self, item: Item) -> String {
        add_item(&mut self.data, item)
    }

    pub fn delete_item(&mut self, query: &str) -> Result<Item, VaultError> {
        delete_item(&mut self.data, query)
    }

    pub fn import_bitwarden_json(&mut self, json: &str) -> Result<usize, VaultError> {
        import_bitwarden_into(&mut self.data, json)
    }

    pub fn export_bitwarden_json(&self) -> String {
        export_bitwarden_json(&self.data)
    }
}

pub fn add_item(data: &mut VaultData, mut item: Item) -> String {
    if item.id.trim().is_empty() {
        item.id = uuid::Uuid::new_v4().to_string();
    }
    let id = item.id.clone();
    data.deleted_ids.retain(|d| d != &id);
    data.items.push(item);
    id
}

pub fn folder_name(data: &VaultData, folder_id: &str) -> String {
    data.folders
        .iter()
        .find(|f| f.id == folder_id)
        .map(|f| f.name.clone())
        .unwrap_or_default()
}

pub fn resolve_folder_id(data: &VaultData, query: &str) -> Option<String> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    if let Some(f) = data.folders.iter().find(|f| f.id == q) {
        return Some(f.id.clone());
    }
    data.folders
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(q))
        .map(|f| f.id.clone())
}

/// Resolve a folder by id or name, creating a local folder when needed.
pub fn ensure_folder(data: &mut VaultData, query: &str) -> String {
    let q = query.trim();
    if q.is_empty() {
        return String::new();
    }
    if let Some(id) = resolve_folder_id(data, q) {
        return id;
    }
    let id = uuid::Uuid::new_v4().to_string();
    data.folders.push(Folder {
        id: id.clone(),
        name: q.to_string(),
    });
    id
}

pub fn collection_name(data: &VaultData, collection_id: &str) -> String {
    data.collections
        .iter()
        .find(|c| c.id == collection_id)
        .map(|c| c.name.clone())
        .unwrap_or_default()
}

/// Resolve a collection by id or name.
pub fn resolve_collection_id(data: &VaultData, query: &str) -> Option<String> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    if let Some(c) = data.collections.iter().find(|c| c.id == q) {
        return Some(c.id.clone());
    }
    data.collections
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(q))
        .map(|c| c.id.clone())
}

/// Resolve a collection by id or name, creating a local collection when needed.
pub fn ensure_collection(data: &mut VaultData, name: &str, organization_id: &str) -> String {
    let name = name.trim();
    let organization_id = organization_id.trim();
    if name.is_empty() {
        return String::new();
    }
    if let Some(existing) = data.collections.iter().find(|c| {
        c.name.eq_ignore_ascii_case(name)
            && (organization_id.is_empty() || c.organization_id == organization_id)
    }) {
        return existing.id.clone();
    }
    let id = uuid::Uuid::new_v4().to_string();
    data.collections.push(Collection {
        id: id.clone(),
        organization_id: organization_id.to_string(),
        name: name.to_string(),
        external_id: String::new(),
    });
    id
}

/// Rename a collection and update its organization id.
pub fn update_collection(
    data: &mut VaultData,
    id: &str,
    name: &str,
    organization_id: &str,
) -> Result<(), VaultError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(VaultError::InvalidInput(
            "collection name cannot be empty".to_string(),
        ));
    }
    let collection = data
        .collections
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| VaultError::InvalidInput(format!("no collection with id '{id}'")))?;
    collection.name = name.to_string();
    collection.organization_id = organization_id.trim().to_string();
    Ok(())
}

/// Delete a local collection and remove it from every item.
pub fn delete_collection(data: &mut VaultData, id: &str) -> Result<Collection, VaultError> {
    let idx = data
        .collections
        .iter()
        .position(|c| c.id == id)
        .ok_or_else(|| VaultError::InvalidInput(format!("no collection with id '{id}'")))?;
    let removed = data.collections.remove(idx);
    for item in &mut data.items {
        item.collection_ids.retain(|c| c != id);
    }
    Ok(removed)
}

pub fn item_search_text(item: &Item) -> String {
    let mut parts = vec![
        item.name.clone(),
        item.username.clone(),
        item.url.clone(),
        item.notes.clone(),
        item.kind.label().to_string(),
        item.card.cardholder_name.clone(),
        item.card.brand.clone(),
        item.card.number.clone(),
        item.identity.first_name.clone(),
        item.identity.last_name.clone(),
        item.identity.email.clone(),
        item.identity.company.clone(),
        item.identity.phone.clone(),
        item.identity.username.clone(),
        item.ssh_key.public_key.clone(),
        item.ssh_key.fingerprint.clone(),
    ];
    for field in &item.fields {
        if !field.hidden {
            parts.push(field.name.clone());
            parts.push(field.value.clone());
        }
    }
    parts.join("\n").to_lowercase()
}

pub fn item_matches(item: &Item, query: &str) -> bool {
    let haystack = item_search_text(item);
    query
        .split_whitespace()
        .all(|term| haystack.contains(&term.to_lowercase()))
}

pub fn matching_items<'a>(data: &'a VaultData, query: Option<&str>) -> Vec<&'a Item> {
    let mut out: Vec<&Item> = data
        .items
        .iter()
        .filter(|item| match query {
            Some(q) if !q.trim().is_empty() => item_matches(item, q),
            _ => true,
        })
        .collect();
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

pub fn find_item_index(data: &VaultData, query: &str) -> Result<usize, VaultError> {
    let q = query.trim();
    if q.is_empty() {
        return Err(VaultError::InvalidInput(
            "item query cannot be empty".to_string(),
        ));
    }
    if let Some(idx) = data.items.iter().position(|i| i.id == q) {
        return Ok(idx);
    }
    let prefix_matches: Vec<usize> = data
        .items
        .iter()
        .enumerate()
        .filter(|(_, i)| !i.id.is_empty() && i.id.starts_with(q))
        .map(|(idx, _)| idx)
        .collect();
    if prefix_matches.len() == 1 {
        return Ok(prefix_matches[0]);
    }
    let q_lower = q.to_lowercase();
    let exact: Vec<usize> = data
        .items
        .iter()
        .enumerate()
        .filter(|(_, i)| i.name.to_lowercase() == q_lower)
        .map(|(idx, _)| idx)
        .collect();
    match exact.len() {
        1 => return Ok(exact[0]),
        n if n > 1 => {
            return Err(VaultError::Ambiguous(format!(
                "{q} ({} exact name matches; use id)",
                n
            )));
        }
        _ => {}
    }
    let partial: Vec<usize> = data
        .items
        .iter()
        .enumerate()
        .filter(|(_, i)| item_matches(i, q))
        .map(|(idx, _)| idx)
        .collect();
    match partial.len() {
        0 => Err(VaultError::ItemNotFound(q.to_string())),
        1 => Ok(partial[0]),
        n => Err(VaultError::Ambiguous(format!("{q} ({n} matches; use id)"))),
    }
}

pub fn delete_item(data: &mut VaultData, query: &str) -> Result<Item, VaultError> {
    let idx = find_item_index(data, query)?;
    let removed = data.items.remove(idx);
    if !removed.id.is_empty() && !data.deleted_ids.contains(&removed.id) {
        data.deleted_ids.push(removed.id.clone());
    }
    Ok(removed)
}

pub fn get_field(item: &Item, field: &str) -> Result<String, VaultError> {
    let f = field.to_ascii_lowercase();
    if let Some(name) = f.strip_prefix("field:") {
        return item
            .fields
            .iter()
            .find(|cf| cf.name.eq_ignore_ascii_case(name))
            .map(|cf| cf.value.clone())
            .ok_or_else(|| VaultError::InvalidInput(format!("custom field '{name}' not found")));
    }
    match f.as_str() {
        "id" => Ok(item.id.clone()),
        "name" => Ok(item.name.clone()),
        "kind" | "type" => Ok(item.kind.label().to_string()),
        "username" => Ok(item.username.clone()),
        "password" => Ok(item.password.clone()),
        "url" => Ok(item.url.clone()),
        "notes" => Ok(item.notes.clone()),
        "folder_id" => Ok(item.folder_id.clone()),
        "organization_id" | "organization" => Ok(item.organization_id.clone()),
        "collection_ids" | "collections" => Ok(item.collection_ids.join(",")),
        "passkeys" | "fido2" => Ok(item
            .passkeys
            .iter()
            .map(|p| format!("{}\t{}\t{}", p.rp_id, p.user_name, p.credential_id))
            .collect::<Vec<_>>()
            .join("\n")),
        "favorite" => Ok(if item.favorite { "true" } else { "false" }.to_string()),
        "totp" => {
            if item.totp.trim().is_empty() {
                Err(VaultError::InvalidInput(
                    "item has no TOTP secret".to_string(),
                ))
            } else {
                totp_code(&item.totp, now_unix())
            }
        }
        "totp_secret" => Ok(item.totp.clone()),
        "password_history" | "history" => Ok(item
            .password_history
            .iter()
            .map(|h| format!("{}\t{}", h.last_used_date, h.password))
            .collect::<Vec<_>>()
            .join("\n")),
        "card_holder" | "cardholder" | "card.cardholder_name" => {
            Ok(item.card.cardholder_name.clone())
        }
        "card_number" | "number" | "card.number" => Ok(item.card.number.clone()),
        "card_brand" | "brand" | "card.brand" => Ok(item.card.brand.clone()),
        "card_exp" | "exp" => Ok(format!("{}/{}", item.card.exp_month, item.card.exp_year)),
        "card.exp_month" => Ok(item.card.exp_month.clone()),
        "card.exp_year" => Ok(item.card.exp_year.clone()),
        "card_code" | "cvv" | "card.code" => Ok(item.card.code.clone()),
        "identity_email" | "identity.email" => Ok(item.identity.email.clone()),
        "identity_phone" | "identity.phone" => Ok(item.identity.phone.clone()),
        "identity_first_name" | "identity.first_name" => Ok(item.identity.first_name.clone()),
        "identity_last_name" | "identity.last_name" => Ok(item.identity.last_name.clone()),
        "identity_username" | "identity.username" => Ok(item.identity.username.clone()),
        "ssh_private" | "ssh_key.private_key" => Ok(item.ssh_key.private_key.clone()),
        "ssh_public" | "ssh_key.public_key" => Ok(item.ssh_key.public_key.clone()),
        "ssh_fingerprint" | "ssh_key.fingerprint" => Ok(item.ssh_key.fingerprint.clone()),
        other => Err(VaultError::InvalidInput(format!(
            "unknown field '{other}'; use id, name, kind, username, password, url, notes, totp, totp_secret, password_history, card_*, identity_*, ssh_*, folder_id, favorite, field:<custom-name>"
        ))),
    }
}

pub fn set_item_field(item: &mut Item, field: &str, value: &str) -> Result<(), VaultError> {
    let f = field.trim().to_ascii_lowercase().replace('-', "_");
    if let Some(name) = f.strip_prefix("field:") {
        if let Some(cf) = item
            .fields
            .iter_mut()
            .find(|cf| cf.name.eq_ignore_ascii_case(name))
        {
            cf.value = value.to_string();
        } else {
            item.fields.push(CustomField {
                name: name.to_string(),
                value: value.to_string(),
                hidden: false,
            });
        }
        return Ok(());
    }
    match f.as_str() {
        "name" => item.name = value.to_string(),
        "kind" | "type" => {
            item.kind = ItemKind::parse(value).ok_or_else(|| {
                VaultError::InvalidInput(
                    "kind must be login, note, card, identity or ssh".to_string(),
                )
            })?;
        }
        "username" => item.username = value.to_string(),
        "password" => item.password = value.to_string(),
        "url" => item.url = value.to_string(),
        "notes" => item.notes = value.to_string(),
        "totp" => item.totp = value.to_string(),
        "folder_id" | "folder" => item.folder_id = value.to_string(),
        "organization_id" | "organization" => item.organization_id = value.to_string(),
        "collection_ids" | "collections" => {
            item.collection_ids = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        "favorite" => {
            item.favorite = match value.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" | "on" => true,
                "false" | "no" | "0" | "off" => false,
                _ => {
                    return Err(VaultError::InvalidInput(
                        "favorite must be true/false".to_string(),
                    ));
                }
            };
        }
        "card_holder" | "cardholder" | "card.cardholder_name" => {
            item.card.cardholder_name = value.to_string()
        }
        "card_number" | "number" | "card.number" => item.card.number = value.to_string(),
        "card_brand" | "brand" | "card.brand" => item.card.brand = value.to_string(),
        "card_exp" | "exp" => {
            let (month, year) = value
                .split_once('/')
                .ok_or_else(|| VaultError::InvalidInput("exp must be MM/YYYY".to_string()))?;
            item.card.exp_month = month.trim().to_string();
            item.card.exp_year = year.trim().to_string();
        }
        "card.exp_month" => item.card.exp_month = value.to_string(),
        "card.exp_year" => item.card.exp_year = value.to_string(),
        "card_code" | "cvv" | "card.code" => item.card.code = value.to_string(),
        "identity.title" => item.identity.title = value.to_string(),
        "identity_first_name" | "identity.first_name" => {
            item.identity.first_name = value.to_string()
        }
        "identity.middle_name" => item.identity.middle_name = value.to_string(),
        "identity_last_name" | "identity.last_name" => item.identity.last_name = value.to_string(),
        "identity.address1" => item.identity.address1 = value.to_string(),
        "identity.address2" => item.identity.address2 = value.to_string(),
        "identity.address3" => item.identity.address3 = value.to_string(),
        "identity.city" => item.identity.city = value.to_string(),
        "identity.state" => item.identity.state = value.to_string(),
        "identity.postal_code" => item.identity.postal_code = value.to_string(),
        "identity.country" => item.identity.country = value.to_string(),
        "identity.company" => item.identity.company = value.to_string(),
        "identity_email" | "identity.email" => item.identity.email = value.to_string(),
        "identity_phone" | "identity.phone" => item.identity.phone = value.to_string(),
        "identity.ssn" => item.identity.ssn = value.to_string(),
        "identity_username" | "identity.username" => item.identity.username = value.to_string(),
        "identity.passport_number" => item.identity.passport_number = value.to_string(),
        "identity.license_number" => item.identity.license_number = value.to_string(),
        "ssh_private" | "ssh_key.private_key" => item.ssh_key.private_key = value.to_string(),
        "ssh_public" | "ssh_key.public_key" => item.ssh_key.public_key = value.to_string(),
        "ssh_fingerprint" | "ssh_key.fingerprint" => item.ssh_key.fingerprint = value.to_string(),
        other => {
            return Err(VaultError::InvalidInput(format!("unknown field '{other}'")));
        }
    }
    Ok(())
}

// ---------------- Password generator ----------------

#[derive(Clone, Debug)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

pub fn generate_password(opts: &GeneratorOptions) -> Result<String, VaultError> {
    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";
    const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?";

    let mut sets: Vec<&str> = Vec::new();
    if opts.lowercase {
        sets.push(LOWER);
    }
    if opts.uppercase {
        sets.push(UPPER);
    }
    if opts.digits {
        sets.push(DIGITS);
    }
    if opts.symbols {
        sets.push(SYMBOLS);
    }
    if sets.is_empty() {
        return Err(VaultError::InvalidInput(
            "select at least one character set".to_string(),
        ));
    }
    if opts.length < sets.len() {
        return Err(VaultError::InvalidInput(format!(
            "length must be at least {} for the selected character sets",
            sets.len()
        )));
    }

    let pool: String = sets.iter().copied().collect();
    let pool_chars: Vec<char> = pool.chars().collect();
    let mut rng = rand::rngs::OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(opts.length);
    for set in &sets {
        let set_chars: Vec<char> = set.chars().collect();
        let idx = rng.gen_range(0..set_chars.len());
        chars.push(set_chars[idx]);
    }
    while chars.len() < opts.length {
        let idx = rng.gen_range(0..pool_chars.len());
        chars.push(pool_chars[idx]);
    }
    chars.shuffle(&mut rng);
    Ok(chars.into_iter().collect())
}

// ---------------- TOTP ----------------

struct TotpConfig {
    secret: String,
    digits: u32,
    period: u64,
    algorithm: String,
}

fn parse_totp_config(raw: &str) -> Result<TotpConfig, VaultError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(VaultError::InvalidInput("TOTP secret is empty".to_string()));
    }
    if raw.to_ascii_lowercase().starts_with("otpauth://") {
        let query = raw
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| VaultError::InvalidInput("invalid otpauth URI".to_string()))?;
        let mut secret = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algorithm = "SHA1".to_string();
        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(v.to_string()),
                "digits" => {
                    if let Ok(d) = v.parse::<u32>() {
                        digits = d;
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        period = p;
                    }
                }
                "algorithm" => algorithm = v.to_ascii_uppercase(),
                _ => {}
            }
        }
        let secret = secret
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VaultError::InvalidInput("otpauth URI has no secret".to_string()))?;
        Ok(TotpConfig {
            secret,
            digits,
            period,
            algorithm,
        })
    } else {
        Ok(TotpConfig {
            secret: raw.to_string(),
            digits: 6,
            period: 30,
            algorithm: "SHA1".to_string(),
        })
    }
}

/// RFC 6238 TOTP code for a Unix timestamp (seconds).
pub fn totp_at(
    secret_b32: &str,
    unix_time: u64,
    digits: u32,
    period: u64,
    algorithm: &str,
) -> Result<String, VaultError> {
    if !(6..=8).contains(&digits) {
        return Err(VaultError::InvalidInput(
            "TOTP digits must be between 6 and 8".to_string(),
        ));
    }
    if period == 0 {
        return Err(VaultError::InvalidInput(
            "TOTP period must be greater than zero".to_string(),
        ));
    }
    let cleaned: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect::<String>()
        .to_ascii_uppercase();
    let key = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| VaultError::InvalidInput("invalid TOTP base32 secret".to_string()))?;
    let counter = unix_time / period;
    let msg = counter.to_be_bytes();
    let digest: Vec<u8> = match algorithm.to_ascii_uppercase().as_str() {
        "SHA1" => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(format!("hmac error: {e}")))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA256" => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(format!("hmac error: {e}")))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(format!("hmac error: {e}")))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        other => {
            return Err(VaultError::InvalidInput(format!(
                "unsupported TOTP algorithm '{other}'"
            )));
        }
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    if offset + 4 > digest.len() {
        return Err(VaultError::Crypto("digest too short".to_string()));
    }
    let binary = ((digest[offset] & 0x7f) as u32) << 24
        | (digest[offset + 1] as u32) << 16
        | (digest[offset + 2] as u32) << 8
        | (digest[offset + 3] as u32);
    let code = binary % 10u32.pow(digits);
    Ok(format!("{code:0width$}", width = digits as usize))
}

pub fn totp_code(raw: &str, unix_time: u64) -> Result<String, VaultError> {
    let cfg = parse_totp_config(raw)?;
    totp_at(
        &cfg.secret,
        unix_time,
        cfg.digits,
        cfg.period,
        &cfg.algorithm,
    )
}

pub fn totp_now(raw: &str) -> Result<String, VaultError> {
    totp_code(raw, now_unix())
}

// ---------------- Bitwarden unencrypted JSON import/export ----------------

#[derive(Deserialize, Default)]
struct BwExport {
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize, Default)]
struct BwFolder {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize, Default)]
struct BwField {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
    #[serde(rename = "type", default)]
    kind: u32,
}

#[derive(Deserialize, Default)]
struct BwItem {
    #[serde(rename = "type", default)]
    item_type: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: String,
    #[serde(rename = "folderId", default)]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(rename = "passwordHistory", default)]
    password_history: Vec<BwPasswordHistory>,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    card: Option<BwCard>,
    #[serde(default)]
    identity: Option<BwIdentity>,
    #[serde(rename = "sshKey", default)]
    ssh_key: Option<BwSshKey>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BwPasswordHistory {
    #[serde(default)]
    last_used_date: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BwFido2 {
    #[serde(default)]
    credential_id: String,
    #[serde(default)]
    key_type: String,
    #[serde(default)]
    key_algorithm: String,
    #[serde(default)]
    key_curve: String,
    #[serde(default)]
    key_value: String,
    #[serde(default)]
    rp_id: String,
    #[serde(default)]
    rp_name: String,
    #[serde(default)]
    user_handle: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    #[serde(default)]
    counter: String,
    #[serde(default)]
    discoverable: String,
    #[serde(default)]
    creation_date: String,
}

#[derive(Deserialize, Default)]
struct BwLogin {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
    #[serde(rename = "fido2Credentials", default)]
    fido2_credentials: Option<Vec<BwFido2>>,
}

#[derive(Deserialize, Default)]
struct BwUri {
    #[serde(default)]
    uri: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    #[serde(default)]
    cardholder_name: String,
    #[serde(default)]
    number: String,
    #[serde(default)]
    brand: String,
    #[serde(default)]
    exp_month: String,
    #[serde(default)]
    exp_year: String,
    #[serde(default)]
    code: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    #[serde(default)]
    title: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    middle_name: String,
    #[serde(default)]
    last_name: String,
    #[serde(default)]
    address1: String,
    #[serde(default)]
    address2: String,
    #[serde(default)]
    address3: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    company: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    ssn: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    passport_number: String,
    #[serde(default)]
    license_number: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    fingerprint: String,
}

/// Parse a Bitwarden unencrypted JSON export (all item types + folders).
pub fn parse_bitwarden_export_full(json: &str) -> Result<(Vec<Folder>, Vec<Item>), VaultError> {
    let export: BwExport = serde_json::from_str(json)
        .map_err(|e| VaultError::InvalidInput(format!("invalid Bitwarden JSON export: {e}")))?;
    let mut folder_map = BTreeMap::new();
    let mut folders = Vec::new();
    for raw in export.folders {
        let new_id = uuid::Uuid::new_v4().to_string();
        if !raw.id.is_empty() {
            folder_map.insert(raw.id.clone(), new_id.clone());
        }
        folders.push(Folder {
            id: new_id,
            name: if raw.name.trim().is_empty() {
                "Unnamed folder".to_string()
            } else {
                raw.name
            },
        });
    }
    let mut items = Vec::new();
    for raw in export.items {
        let kind = ItemKind::from_code(raw.item_type).unwrap_or(if raw.login.is_some() {
            ItemKind::Login
        } else if raw.card.is_some() {
            ItemKind::Card
        } else if raw.identity.is_some() {
            ItemKind::Identity
        } else if raw.ssh_key.is_some() {
            ItemKind::SshKey
        } else {
            ItemKind::Login
        });
        let login = raw.login.unwrap_or_default();
        let url = login
            .uris
            .into_iter()
            .map(|u| u.uri.trim().to_string())
            .find(|u| !u.is_empty())
            .unwrap_or_default();
        let name = if raw.name.trim().is_empty() {
            format!("Unnamed {}", kind.label().to_lowercase())
        } else {
            raw.name
        };
        let card = raw.card.unwrap_or_default();
        let identity = raw.identity.unwrap_or_default();
        let ssh_key = raw.ssh_key.unwrap_or_default();
        let folder_id = raw
            .folder_id
            .as_deref()
            .and_then(|id| folder_map.get(id).cloned())
            .unwrap_or_default();
        items.push(Item {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            kind,
            username: login.username,
            password: login.password,
            url,
            notes: raw.notes,
            totp: login.totp.unwrap_or_default(),
            folder_id,
            favorite: raw.favorite,
            fields: raw
                .fields
                .into_iter()
                .map(|f| CustomField {
                    name: f.name,
                    value: f.value,
                    hidden: f.kind == 1,
                })
                .collect(),
            password_history: raw
                .password_history
                .into_iter()
                .filter(|h| !h.password.is_empty())
                .map(|h| PasswordHistoryEntry {
                    last_used_date: h.last_used_date,
                    password: h.password,
                })
                .collect(),
            attachments: Vec::new(),
            organization_id: String::new(),
            collection_ids: Vec::new(),
            passkeys: login
                .fido2_credentials
                .unwrap_or_default()
                .into_iter()
                .map(|p| Fido2Credential {
                    credential_id: p.credential_id,
                    key_type: p.key_type,
                    key_algorithm: p.key_algorithm,
                    key_curve: p.key_curve,
                    key_value: p.key_value,
                    rp_id: p.rp_id,
                    rp_name: p.rp_name,
                    user_handle: p.user_handle,
                    user_name: p.user_name,
                    user_display_name: p.user_display_name,
                    counter: p.counter,
                    discoverable: p.discoverable,
                    creation_date: p.creation_date,
                })
                .collect(),
            card: CardData {
                cardholder_name: card.cardholder_name,
                number: card.number,
                brand: card.brand,
                exp_month: card.exp_month,
                exp_year: card.exp_year,
                code: card.code,
            },
            identity: IdentityData {
                title: identity.title,
                first_name: identity.first_name,
                middle_name: identity.middle_name,
                last_name: identity.last_name,
                address1: identity.address1,
                address2: identity.address2,
                address3: identity.address3,
                city: identity.city,
                state: identity.state,
                postal_code: identity.postal_code,
                country: identity.country,
                company: identity.company,
                email: identity.email,
                phone: identity.phone,
                ssn: identity.ssn,
                username: identity.username,
                passport_number: identity.passport_number,
                license_number: identity.license_number,
            },
            ssh_key: SshKeyData {
                private_key: ssh_key.private_key,
                public_key: ssh_key.public_key,
                fingerprint: ssh_key.fingerprint,
            },
        });
    }
    Ok((folders, items))
}

pub fn parse_bitwarden_export(json: &str) -> Result<Vec<Item>, VaultError> {
    Ok(parse_bitwarden_export_full(json)?.1)
}

pub fn export_bitwarden_json(data: &VaultData) -> String {
    let folders: Vec<serde_json::Value> = data
        .folders
        .iter()
        .map(|f| serde_json::json!({"id": f.id, "name": f.name}))
        .collect();
    let items: Vec<serde_json::Value> = data
        .items
        .iter()
        .map(|it| {
            let mut obj = serde_json::Map::new();
            obj.insert("id".into(), serde_json::json!(it.id));
            obj.insert("name".into(), serde_json::json!(it.name));
            obj.insert("type".into(), serde_json::json!(it.kind.code()));
            obj.insert("notes".into(), serde_json::json!(it.notes));
            obj.insert("favorite".into(), serde_json::json!(it.favorite));
            if !it.folder_id.is_empty() {
                obj.insert("folderId".into(), serde_json::json!(it.folder_id));
            }
            if !it.fields.is_empty() {
                let fields: Vec<serde_json::Value> = it
                    .fields
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "name": f.name,
                            "value": f.value,
                            "type": if f.hidden { 1 } else { 0 }
                        })
                    })
                    .collect();
                obj.insert("fields".into(), serde_json::Value::Array(fields));
            }
            if !it.password_history.is_empty() {
                let history: Vec<serde_json::Value> = it
                    .password_history
                    .iter()
                    .map(|h| {
                        serde_json::json!({
                            "lastUsedDate": h.last_used_date,
                            "password": h.password
                        })
                    })
                    .collect();
                obj.insert("passwordHistory".into(), serde_json::Value::Array(history));
            }
            match it.kind {
                ItemKind::Login => {
                    let uris = if it.url.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![serde_json::json!({"match": null, "uri": it.url})]
                    };
                    let totp = if it.totp.trim().is_empty() {
                        serde_json::Value::Null
                    } else {
                        serde_json::Value::String(it.totp.clone())
                    };
                    let passkeys: Vec<serde_json::Value> = it
                        .passkeys
                        .iter()
                        .map(|p| {
                            serde_json::json!({
                                "credentialId": p.credential_id,
                                "keyType": p.key_type,
                                "keyAlgorithm": p.key_algorithm,
                                "keyCurve": p.key_curve,
                                "keyValue": p.key_value,
                                "rpId": p.rp_id,
                                "rpName": p.rp_name,
                                "userHandle": p.user_handle,
                                "userName": p.user_name,
                                "userDisplayName": p.user_display_name,
                                "counter": p.counter,
                                "discoverable": p.discoverable,
                                "creationDate": p.creation_date
                            })
                        })
                        .collect();
                    obj.insert(
                        "login".into(),
                        serde_json::json!({
                            "username": it.username,
                            "password": it.password,
                            "totp": totp,
                            "uris": uris,
                            "fido2Credentials": if passkeys.is_empty() { serde_json::Value::Null } else { serde_json::Value::Array(passkeys) }
                        }),
                    );
                }
                ItemKind::SecureNote => {
                    obj.insert("secureNote".into(), serde_json::json!({"type": 0}));
                }
                ItemKind::Card => {
                    obj.insert(
                        "card".into(),
                        serde_json::json!({
                            "cardholderName": it.card.cardholder_name,
                            "number": it.card.number,
                            "brand": it.card.brand,
                            "expMonth": it.card.exp_month,
                            "expYear": it.card.exp_year,
                            "code": it.card.code
                        }),
                    );
                }
                ItemKind::Identity => {
                    obj.insert(
                        "identity".into(),
                        serde_json::json!({
                            "title": it.identity.title,
                            "firstName": it.identity.first_name,
                            "middleName": it.identity.middle_name,
                            "lastName": it.identity.last_name,
                            "address1": it.identity.address1,
                            "address2": it.identity.address2,
                            "address3": it.identity.address3,
                            "city": it.identity.city,
                            "state": it.identity.state,
                            "postalCode": it.identity.postal_code,
                            "country": it.identity.country,
                            "company": it.identity.company,
                            "email": it.identity.email,
                            "phone": it.identity.phone,
                            "ssn": it.identity.ssn,
                            "username": it.identity.username,
                            "passportNumber": it.identity.passport_number,
                            "licenseNumber": it.identity.license_number
                        }),
                    );
                }
                ItemKind::SshKey => {
                    obj.insert(
                        "sshKey".into(),
                        serde_json::json!({
                            "privateKey": it.ssh_key.private_key,
                            "publicKey": it.ssh_key.public_key,
                            "fingerprint": it.ssh_key.fingerprint
                        }),
                    );
                }
            }
            serde_json::Value::Object(obj)
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "encrypted": false,
        "folders": folders,
        "items": items
    }))
    .unwrap_or_else(|_| "{\"encrypted\":false,\"folders\":[],\"items\":[]}".to_string())
}

pub fn import_bitwarden_into(data: &mut VaultData, json: &str) -> Result<usize, VaultError> {
    let (folders, items) = parse_bitwarden_export_full(json)?;
    let count = items.len();
    data.folders.extend(folders);
    data.items.extend(items);
    Ok(count)
}

/// Write a private file atomically (used for exports).
pub fn write_private_output(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    write_private_file(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("vaulty-test-{tag}-{}.vault", uuid::Uuid::new_v4()))
    }

    #[test]
    fn create_open_save_roundtrip_and_wrong_password() {
        let path = temp_path("roundtrip");
        create_vault(&path, "correct master password").unwrap();
        let mut v = UnlockedVault::open(&path, "correct master password").unwrap();
        let mut item = Item::new("GitHub");
        item.username = "octocat".into();
        item.password = "s3cret!".into();
        item.url = "https://github.com".into();
        item.totp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
        let id = v.add_item(item);
        v.save().unwrap();

        let reopened = UnlockedVault::open(&path, "correct master password").unwrap();
        assert_eq!(reopened.data().items.len(), 1);
        let got = &reopened.data().items[0];
        assert_eq!(got.id, id);
        assert_eq!(got.name, "GitHub");
        assert_eq!(got.username, "octocat");
        assert_eq!(got.password, "s3cret!");
        assert_eq!(got.url, "https://github.com");

        let err = match UnlockedVault::open(&path, "wrong password") {
            Ok(_) => panic!("wrong password should fail"),
            Err(e) => e,
        };
        assert!(matches!(err, VaultError::InvalidPassword));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn create_refuses_existing_file() {
        let path = temp_path("exists");
        create_vault(&path, "pw").unwrap();
        assert!(matches!(
            create_vault(&path, "pw"),
            Err(VaultError::AlreadyExists(_))
        ));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn search_and_resolve_items() {
        let mut data = VaultData::default();
        let mut a = Item::new("GitHub");
        a.username = "octocat".into();
        a.url = "https://github.com".into();
        let mut b = Item::new("GitLab");
        b.username = "tanuki".into();
        add_item(&mut data, a);
        add_item(&mut data, b);

        assert_eq!(matching_items(&data, Some("git")).len(), 2);
        assert_eq!(matching_items(&data, Some("octo")).len(), 1);
        assert_eq!(matching_items(&data, None).len(), 2);
        assert_eq!(find_item_index(&data, "GitHub").unwrap(), 0);
        assert!(
            find_item_index(&data, "git")
                .unwrap_err()
                .to_string()
                .contains("multiple")
        );

        let removed = delete_item(&mut data, "GitHub").unwrap();
        assert_eq!(removed.name, "GitHub");
        assert_eq!(data.items.len(), 1);
    }

    #[test]
    fn bitwarden_import_export_roundtrip() {
        let json = r#"{
          "encrypted": false,
          "folders": [],
          "items": [
            {"type": 1, "name": "Example", "notes": "hello",
             "login": {"username": "user", "password": "pass", "totp": "JBSWY3DPEHPK3PXP",
                       "uris": [{"uri": "https://example.com"}]}},
            {"type": 2, "name": "Note", "notes": "secret note"}
          ]
        }"#;
        let mut data = VaultData::default();
        let n = import_bitwarden_into(&mut data, json).unwrap();
        assert_eq!(n, 2);
        assert_eq!(data.items[0].name, "Example");
        assert_eq!(data.items[0].username, "user");
        assert_eq!(data.items[0].url, "https://example.com");
        assert_eq!(data.items[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(data.items[1].kind, ItemKind::SecureNote);
        assert_eq!(data.items[1].notes, "secret note");

        let exported = export_bitwarden_json(&data);
        let parsed: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(parsed["encrypted"], false);
        assert_eq!(parsed["items"][0]["login"]["username"], "user");
        assert_eq!(
            parsed["items"][0]["login"]["uris"][0]["uri"],
            "https://example.com"
        );
        assert_eq!(parsed["items"][1]["type"], 2);

        let mut again = VaultData::default();
        assert_eq!(import_bitwarden_into(&mut again, &exported).unwrap(), 2);
        assert_eq!(again.items[0].password, "pass");
        assert_eq!(again.items[1].kind, ItemKind::SecureNote);
    }

    #[test]
    fn bitwarden_import_export_all_types_and_folders() {
        let json = r#"{
          "encrypted": false,
          "folders": [{"id": "f-old", "name": "Work"}],
          "items": [
            {"type": 1, "name": "Login", "folderId": "f-old", "favorite": true,
             "fields": [{"name": "PIN", "value": "1234", "type": 1}],
             "login": {"username": "u", "password": "p", "totp": null,
                       "uris": [{"uri": "https://example.com"}]}},
            {"type": 3, "name": "Card", "card": {"cardholderName": "A B", "number": "4111",
             "brand": "Visa", "expMonth": "12", "expYear": "2030", "code": "123"}},
            {"type": 4, "name": "Me", "identity": {"firstName": "Ada", "lastName": "Lovelace",
             "email": "ada@example.com", "phone": "123"}},
            {"type": 5, "name": "Key", "sshKey": {"privateKey": "PRIV", "publicKey": "PUB",
             "fingerprint": "FP"}}
          ]
        }"#;
        let mut data = VaultData::default();
        assert_eq!(import_bitwarden_into(&mut data, json).unwrap(), 4);
        assert_eq!(data.folders.len(), 1);
        assert_eq!(data.folders[0].name, "Work");
        assert_eq!(data.items[0].folder_id, data.folders[0].id);
        assert!(data.items[0].favorite);
        assert!(data.items[0].fields[0].hidden);
        assert_eq!(data.items[1].kind, ItemKind::Card);
        assert_eq!(data.items[1].card.number, "4111");
        assert_eq!(data.items[2].identity.first_name, "Ada");
        assert_eq!(data.items[3].ssh_key.private_key, "PRIV");

        let exported = export_bitwarden_json(&data);
        let parsed: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(parsed["folders"][0]["name"], "Work");
        assert_eq!(parsed["items"][1]["card"]["expMonth"], "12");
        assert_eq!(parsed["items"][2]["identity"]["email"], "ada@example.com");
        assert_eq!(parsed["items"][3]["sshKey"]["fingerprint"], "FP");
    }

    #[test]
    fn password_history_records_and_roundtrips() {
        let mut item = Item::new("Login");
        item.password = "old-secret".into();
        item.password = "new-secret".into();
        record_password_change(&mut item, "old-secret");
        assert_eq!(item.password_history.len(), 1);
        assert_eq!(item.password_history[0].password, "old-secret");
        assert!(item.password_history[0].last_used_date.ends_with('Z'));

        // Replacing with the same password does not add a duplicate entry.
        record_password_change(&mut item, "new-secret");
        assert_eq!(item.password_history.len(), 1);

        let mut data = VaultData::default();
        add_item(&mut data, item);
        let exported = export_bitwarden_json(&data);
        let parsed: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(
            parsed["items"][0]["passwordHistory"][0]["password"],
            "old-secret"
        );
        let mut imported = VaultData::default();
        assert_eq!(import_bitwarden_into(&mut imported, &exported).unwrap(), 1);
        assert_eq!(imported.items[0].password_history.len(), 1);
        assert_eq!(imported.items[0].password_history[0].password, "old-secret");
    }

    #[test]
    fn password_generator_respects_length_and_sets() {
        let opts = GeneratorOptions::default();
        let pw = generate_password(&opts).unwrap();
        assert_eq!(pw.chars().count(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| "!@#$%^&*()-_=+[]{};:,.?".contains(c)));

        let letters = GeneratorOptions {
            length: 12,
            lowercase: true,
            uppercase: true,
            digits: false,
            symbols: false,
        };
        let pw2 = generate_password(&letters).unwrap();
        assert_eq!(pw2.chars().count(), 12);
        assert!(pw2.chars().all(|c| c.is_ascii_alphabetic()));

        let too_short = GeneratorOptions {
            length: 2,
            ..GeneratorOptions::default()
        };
        assert!(generate_password(&too_short).is_err());
    }

    #[test]
    fn totp_rfc6238_vector() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_at(secret, 59, 8, 30, "SHA1").unwrap(), "94287082");
        assert_eq!(
            totp_code(&format!("otpauth://totp/Test?secret={secret}&digits=6"), 59).unwrap(),
            "287082"
        );
        assert_eq!(totp_code(secret, 59).unwrap(), "287082");
    }

    #[test]
    fn collections_create_update_delete_and_detach_items() {
        let mut data = VaultData::default();
        let id = ensure_collection(&mut data, "Work", "org-1");
        assert!(!id.is_empty());
        assert_eq!(ensure_collection(&mut data, "work", "org-1"), id);
        assert_eq!(collection_name(&data, &id), "Work");
        assert_eq!(resolve_collection_id(&data, "WORK"), Some(id.clone()));
        assert_eq!(resolve_collection_id(&data, "missing"), None);

        let mut item = Item::new("Login");
        item.collection_ids.push(id.clone());
        add_item(&mut data, item);

        update_collection(&mut data, &id, "Shared", "org-2").unwrap();
        assert_eq!(data.collections[0].name, "Shared");
        assert_eq!(data.collections[0].organization_id, "org-2");
        assert!(update_collection(&mut data, &id, "  ", "").is_err());
        assert!(update_collection(&mut data, "missing", "X", "").is_err());

        let removed = delete_collection(&mut data, &id).unwrap();
        assert_eq!(removed.name, "Shared");
        assert!(data.collections.is_empty());
        assert!(data.items[0].collection_ids.is_empty());
        assert!(delete_collection(&mut data, &id).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn open_tightens_loose_vault_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vaulty-perm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.vaulty");
        create_vault(&path, "correct horse battery staple").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _vault = UnlockedVault::open(&path, "correct horse battery staple").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
