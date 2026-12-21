use clap::{Parser, Subcommand};
use serde::Serialize;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use vaulty::sync::{
    SyncReport, TwoFactorAuth, access_send, create_file_send, create_text_send,
    default_two_factor_provider, delete_send, register_account, send_link, sync_with_server_2fa,
    two_factor_provider_name, watch_sync,
};
use vaulty::two_factor::{duo_token_from_input, webauthn_2fa_assertion};
use vaulty::{
    CustomField, GeneratorOptions, Item, ItemKind, UnlockedVault, VaultData, VaultError,
    add_attachment, attachment_bytes, create_vault, default_vault_path, ensure_folder,
    export_bitwarden_json, find_item_index, folder_name, generate_password, get_field,
    matching_items, record_password_change, resolve_folder_id, set_item_field,
};
use zeroize::Zeroize;

#[derive(Parser)]
#[command(
    name = "vaulty",
    version,
    about = "Vaulty: lightweight local-first password vault (Bitwarden/Vaultwarden compatible, unofficial)"
)]
struct Cli {
    /// Vault file path (defaults to VAULTY_VAULT or the user config directory)
    #[arg(long, global = true, env = "VAULTY_VAULT")]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Create a new empty encrypted vault
    Init,
    /// Import items/folders from an unencrypted Bitwarden JSON export
    Import { file: PathBuf },
    /// List items (no secrets printed)
    List {
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        favorite: bool,
        #[arg(long)]
        json: bool,
    },
    /// Search items by name, username, URL, notes, card/identity fields
    Search {
        query: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        favorite: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print one field of an item (default: password)
    Get {
        query: String,
        #[arg(long, default_value = "password")]
        field: String,
    },
    /// Add an item (login, note, card, identity or ssh)
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        favorite: bool,
        /// Generate a random password instead of --password (login items)
        #[arg(long)]
        generate: bool,
        #[arg(long)]
        card_holder: Option<String>,
        #[arg(long)]
        card_number: Option<String>,
        #[arg(long)]
        card_brand: Option<String>,
        #[arg(long)]
        card_exp: Option<String>,
        #[arg(long)]
        card_code: Option<String>,
        #[arg(long)]
        identity_email: Option<String>,
        #[arg(long)]
        identity_phone: Option<String>,
        #[arg(long)]
        identity_first_name: Option<String>,
        #[arg(long)]
        identity_last_name: Option<String>,
        #[arg(long)]
        identity_username: Option<String>,
        #[arg(long)]
        ssh_private: Option<String>,
        #[arg(long)]
        ssh_public: Option<String>,
        #[arg(long)]
        ssh_fingerprint: Option<String>,
        /// Custom field as name=value (repeatable)
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Hidden custom field as name=value (repeatable)
        #[arg(long = "hidden-field")]
        hidden_fields: Vec<String>,
    },
    /// Edit an item's fields
    Edit {
        query: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        favorite: bool,
        #[arg(long)]
        no_favorite: bool,
        /// Set a field by path, e.g. card.number=4111 or field:PIN=1234 (repeatable)
        #[arg(long = "set")]
        sets: Vec<String>,
    },
    /// Delete an item by id, exact name or unique match
    Delete { query: String },
    /// List folders
    Folders,
    /// List organization collections
    Collections,
    /// List passkeys (FIDO2 credentials) stored on an item
    Passkeys { query: String },
    /// Show previous passwords for an item
    History { query: String },
    /// Attach a file to an item (stored encrypted inside the vault)
    Attach { query: String, file: PathBuf },
    /// List attachments of an item
    Attachments { query: String },
    /// Download an attachment by id or file name
    Download {
        query: String,
        attachment: String,
        output: PathBuf,
    },
    /// Remove an attachment by id or file name
    Detach { query: String, attachment: String },
    /// Generate a random password
    Generate {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_uppercase: bool,
        #[arg(long)]
        no_lowercase: bool,
    },
    /// Watch server notifications (websocket) and push-sync on changes
    Watch {
        /// Stop after N change notifications (default: run forever)
        #[arg(long)]
        events: Option<usize>,
    },
    /// Bitwarden Send (text + file sends): list/create/delete/access
    Send {
        #[command(subcommand)]
        cmd: SendCmd,
    },
    /// Register a new account on a Bitwarden/Vaultwarden server
    Register {
        #[arg(long)]
        server: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "Vaulty User")]
        name: String,
    },
    /// Log in to a Bitwarden/Vaultwarden server and pull-sync into the vault
    Login {
        #[arg(long)]
        server: String,
        #[arg(long)]
        email: String,
    },
    /// Sync with the configured Bitwarden/Vaultwarden server (push local changes + pull)
    Sync {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// Pull only; do not push local changes
        #[arg(long)]
        pull: bool,
    },
    /// Change the local vault master password
    Passwd,
    /// Export as unencrypted Bitwarden-compatible JSON
    Export {
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check GitHub Releases for a newer Vaulty version (does not self-replace)
    Update {
        /// GitHub repository in owner/name form (or set VAULTY_UPDATE_REPO)
        #[arg(long)]
        repo: Option<String>,
    },
    /// Verify the platform biometric prompt (fingerprint / Windows Hello)
    Biometric {
        #[arg(long, default_value = "Unlock Vaulty")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum SendCmd {
    /// List sends synced into the local vault (run `vaulty sync` first)
    List,
    /// Create a text Send on the server
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        text: String,
        #[arg(long, default_value = "")]
        notes: String,
        /// Optional password required to open the Send
        #[arg(long)]
        password: Option<String>,
        /// Maximum number of accesses
        #[arg(long)]
        max_access: Option<u32>,
        /// Days until the Send is deleted (1-31)
        #[arg(long, default_value_t = 7)]
        days: u64,
        #[arg(long)]
        hide_email: bool,
    },
    /// Create a file Send on the server
    CreateFile {
        #[arg(long)]
        name: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        max_access: Option<u32>,
        #[arg(long, default_value_t = 7)]
        days: u64,
        #[arg(long)]
        hide_email: bool,
    },
    /// Delete a Send by id
    Delete { id: String },
    /// Open/access a Send using its full link (server/send/<id>#<key>)
    Access {
        url: String,
        /// Override key fragment (base64url) if not present in URL
        #[arg(long)]
        key: Option<String>,
        /// Send password for password-protected sends (or VAULTY_SEND_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        /// Output path for file sends
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Serialize)]
struct Summary {
    id: String,
    name: String,
    kind: String,
    username: String,
    url: String,
    folder: String,
    favorite: bool,
    has_password: bool,
    has_totp: bool,
}

fn trim_newline(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

fn read_master_password(prompt: &str) -> Result<String, VaultError> {
    if let Ok(p) = std::env::var("VAULTY_MASTER_PASSWORD")
        && !p.is_empty()
    {
        return Ok(p);
    }
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
            .map_err(|e| VaultError::InvalidInput(format!("could not read password: {e}")))
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line))
    }
}

fn read_new_password(env_var: &str, prompt: &str) -> Result<String, VaultError> {
    if let Ok(p) = std::env::var(env_var)
        && !p.is_empty()
    {
        return Ok(p);
    }
    if std::io::stdin().is_terminal() {
        let first = rpassword::prompt_password(prompt)
            .map_err(|e| VaultError::InvalidInput(format!("could not read password: {e}")))?;
        let second = rpassword::prompt_password("Confirm new master password: ")
            .map_err(|e| VaultError::InvalidInput(format!("could not read password: {e}")))?;
        if first != second {
            return Err(VaultError::InvalidInput(
                "passwords do not match".to_string(),
            ));
        }
        if first.is_empty() {
            return Err(VaultError::InvalidInput(
                "master password cannot be empty".to_string(),
            ));
        }
        Ok(first)
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line))
    }
}

fn read_new_master_password() -> Result<String, VaultError> {
    read_new_password("VAULTY_MASTER_PASSWORD", "New master password: ")
}

fn unlock(path: &Path, prompt: &str) -> Result<UnlockedVault, VaultError> {
    let mut password = read_master_password(prompt)?;
    let result = UnlockedVault::open(path, &password);
    password.zeroize();
    result
}

fn read_server_password() -> Result<String, VaultError> {
    if let Ok(p) = std::env::var("VAULTY_SERVER_PASSWORD")
        && !p.is_empty()
    {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("VAULTY_MASTER_PASSWORD")
        && !p.is_empty()
    {
        return Ok(p);
    }
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Bitwarden master password: ")
            .map_err(|e| VaultError::InvalidInput(format!("could not read password: {e}")))
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line))
    }
}

fn read_two_factor_code(prompt: &str) -> Result<String, VaultError> {
    if let Ok(code) = std::env::var("VAULTY_TWO_FACTOR_CODE")
        && !code.trim().is_empty()
    {
        return Ok(code.trim().to_string());
    }
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
            .map_err(|e| VaultError::InvalidInput(format!("could not read code: {e}")))
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line).trim().to_string())
    }
}

fn open_url_best_effort(url: &str) {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
            let _ = std::process::Command::new("xdg-open")
                .arg(url)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
}

fn read_duo_redirect() -> Result<String, VaultError> {
    if let Ok(v) = std::env::var("VAULTY_DUO_REDIRECT")
        && !v.trim().is_empty()
    {
        return Ok(v);
    }
    if std::io::stdin().is_terminal() {
        let mut line = String::new();
        eprint!("Paste Duo redirect URL (or code|state): ");
        let _ = std::io::Write::flush(&mut std::io::stderr());
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line).trim().to_string())
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(trim_newline(line).trim().to_string())
    }
}

fn resolve_two_factor_token(
    provider: i32,
    data: Option<&serde_json::Value>,
    server: &str,
    providers: &[i32],
) -> Result<String, VaultError> {
    let provider_data = data.and_then(|d| d.get(provider.to_string()));
    match provider {
        0 | 1 | 3 | 8 => {
            let prompt = format!("{} code: ", two_factor_provider_name(provider));
            let token = read_two_factor_code(&prompt)?;
            if token.is_empty() {
                return Err(VaultError::InvalidInput(
                    "two-factor code cannot be empty".to_string(),
                ));
            }
            Ok(token)
        }
        7 => {
            let options = provider_data.ok_or_else(|| {
                VaultError::InvalidInput(
                    "server did not include WebAuthn challenge options for provider 7".to_string(),
                )
            })?;
            eprintln!(
                "WebAuthn security key required. Insert your registered key and touch it when prompted..."
            );
            webauthn_2fa_assertion(options, server)
        }
        2 | 6 => {
            let url = provider_data
                .and_then(|p| p.get("AuthUrl").or_else(|| p.get("authUrl")))
                .and_then(serde_json::Value::as_str)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    VaultError::InvalidInput(
                        "server did not include a Duo AuthUrl; this server may still be using the legacy Duo Web flow, which Vaulty does not support"
                            .to_string(),
                    )
                })?;
            eprintln!("Duo authentication required. Complete the prompt in your browser:");
            eprintln!("{url}");
            open_url_best_effort(url);
            let redirect = read_duo_redirect()?;
            duo_token_from_input(&redirect)
        }
        other => {
            let available = providers
                .iter()
                .map(|p| format!("{p} ({})", two_factor_provider_name(*p)))
                .collect::<Vec<_>>()
                .join(", ");
            Err(VaultError::InvalidInput(format!(
                "two-factor provider {other} ({}) is not supported by Vaulty; available: {available}. Supported: authenticator (0), email (1), Duo OIDC (2/6), YubiKey (3), WebAuthn security key (7), recovery code (8)",
                two_factor_provider_name(other)
            )))
        }
    }
}

fn sync_with_two_factor_flow(
    data: &mut VaultData,
    server: &str,
    email: &str,
    server_password: &str,
    push: bool,
) -> Result<SyncReport, VaultError> {
    let env_provider = std::env::var("VAULTY_TWO_FACTOR_PROVIDER")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok());
    let mut two_factor: Option<TwoFactorAuth> = None;
    let mut two_factor_device: Option<String> = None;
    loop {
        match sync_with_server_2fa(
            data,
            server,
            email,
            server_password,
            push,
            two_factor.as_ref(),
        ) {
            Err(VaultError::TwoFactorRequired {
                providers,
                data,
                device_identifier,
            }) => {
                if two_factor.is_some() {
                    return Err(VaultError::InvalidInput(
                        "two-factor token was rejected".to_string(),
                    ));
                }
                if two_factor_device.is_none() {
                    two_factor_device = device_identifier;
                }
                let available = providers
                    .iter()
                    .map(|p| format!("{p} ({})", two_factor_provider_name(*p)))
                    .collect::<Vec<_>>()
                    .join(", ");
                eprintln!("Two-factor authentication required. Available providers: {available}");
                let provider = env_provider
                    .or_else(|| default_two_factor_provider(&providers))
                    .ok_or_else(|| {
                        VaultError::InvalidInput("server offered no 2FA providers".to_string())
                    })?;
                let token = resolve_two_factor_token(provider, data.as_ref(), server, &providers)?;
                two_factor = Some(TwoFactorAuth {
                    provider,
                    token,
                    device_identifier: two_factor_device.clone(),
                });
            }
            other => return other,
        }
    }
}

fn with_two_factor<T, F>(server: &str, mut call: F) -> Result<T, VaultError>
where
    F: FnMut(Option<&TwoFactorAuth>) -> Result<T, VaultError>,
{
    let env_provider = std::env::var("VAULTY_TWO_FACTOR_PROVIDER")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok());
    let mut two_factor: Option<TwoFactorAuth> = None;
    let mut two_factor_device: Option<String> = None;
    loop {
        match call(two_factor.as_ref()) {
            Err(VaultError::TwoFactorRequired {
                providers,
                data,
                device_identifier,
            }) => {
                if two_factor.is_some() {
                    return Err(VaultError::InvalidInput(
                        "two-factor token was rejected".to_string(),
                    ));
                }
                if two_factor_device.is_none() {
                    two_factor_device = device_identifier;
                }
                let available = providers
                    .iter()
                    .map(|p| format!("{p} ({})", two_factor_provider_name(*p)))
                    .collect::<Vec<_>>()
                    .join(", ");
                eprintln!("Two-factor authentication required. Available providers: {available}");
                let provider = env_provider
                    .or_else(|| default_two_factor_provider(&providers))
                    .ok_or_else(|| {
                        VaultError::InvalidInput("server offered no 2FA providers".to_string())
                    })?;
                let token = resolve_two_factor_token(provider, data.as_ref(), server, &providers)?;
                two_factor = Some(TwoFactorAuth {
                    provider,
                    token,
                    device_identifier: two_factor_device.clone(),
                });
            }
            other => return other,
        }
    }
}

fn stored_server_and_email(data: &VaultData) -> Result<(String, String), VaultError> {
    let stored = data.server.clone();
    let server = stored
        .as_ref()
        .map(|s| s.url.clone())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            VaultError::InvalidInput(
                "no server configured; run `vaulty login --server URL --email EMAIL`".to_string(),
            )
        })?;
    let email = stored
        .as_ref()
        .map(|s| s.email.clone())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| VaultError::InvalidInput("no email configured".to_string()))?;
    Ok((server, email))
}

fn print_sync_report(prefix: &str, report: &SyncReport) {
    println!(
        "{prefix}: {} added, {} updated, {} unchanged, {} skipped, {} pushed, {} deleted, {} conflict(s).",
        report.added,
        report.updated,
        report.unchanged,
        report.skipped,
        report.pushed,
        report.deleted,
        report.conflicts
    );
}

fn parse_kind(kind: Option<&str>) -> Result<ItemKind, VaultError> {
    match kind {
        Some(value) => ItemKind::parse(value).ok_or_else(|| {
            VaultError::InvalidInput("kind must be login, note, card, identity or ssh".to_string())
        }),
        None => Ok(ItemKind::Login),
    }
}

fn parse_custom_field(raw: &str, hidden: bool) -> Result<CustomField, VaultError> {
    let (name, value) = raw.split_once('=').ok_or_else(|| {
        VaultError::InvalidInput(format!("custom field must be name=value, got '{raw}'"))
    })?;
    if name.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "custom field name cannot be empty".to_string(),
        ));
    }
    Ok(CustomField {
        name: name.trim().to_string(),
        value: value.to_string(),
        hidden,
    })
}

fn filtered_items<'a>(
    data: &'a VaultData,
    query: Option<&str>,
    kind: Option<&str>,
    folder: Option<&str>,
    favorite: bool,
) -> Result<Vec<&'a Item>, VaultError> {
    let kind_filter = match kind {
        Some(value) => Some(ItemKind::parse(value).ok_or_else(|| {
            VaultError::InvalidInput("kind must be login, note, card, identity or ssh".to_string())
        })?),
        None => None,
    };
    let folder_filter = match folder {
        Some(value) => Some(
            resolve_folder_id(data, value)
                .ok_or_else(|| VaultError::ItemNotFound(format!("folder '{value}'")))?,
        ),
        None => None,
    };
    let mut items = matching_items(data, query);
    items.retain(|item| {
        kind_filter.is_none_or(|k| item.kind == k)
            && folder_filter
                .as_ref()
                .is_none_or(|fid| &item.folder_id == fid)
            && (!favorite || item.favorite)
    });
    Ok(items)
}

fn print_items(data: &VaultData, items: &[&Item], json: bool) -> Result<(), VaultError> {
    if json {
        let summaries: Vec<Summary> = items
            .iter()
            .map(|it| Summary {
                id: it.id.clone(),
                name: it.name.clone(),
                kind: it.kind.label().to_string(),
                username: it.username.clone(),
                url: it.url.clone(),
                folder: folder_name(data, &it.folder_id),
                favorite: it.favorite,
                has_password: !it.password.is_empty(),
                has_totp: !it.totp.is_empty(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&summaries)?);
    } else if items.is_empty() {
        println!("No items.");
    } else {
        for it in items {
            let folder = folder_name(data, &it.folder_id);
            let fav = if it.favorite { "*" } else { "" };
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}{}",
                it.id,
                it.kind.label(),
                it.name,
                it.username,
                it.url,
                folder,
                fav
            );
        }
    }
    Ok(())
}

fn parse_send_link(
    url: &str,
    key_override: Option<&str>,
) -> Result<(String, String, String), VaultError> {
    let trimmed = url.trim();
    let (without_fragment, fragment) = match trimmed.split_once('#') {
        Some((before, after)) => (before, after),
        None => (trimmed, ""),
    };
    let (base, tail) = without_fragment.rsplit_once("/send/").ok_or_else(|| {
        VaultError::InvalidInput(
            "send link must look like https://host/send/<accessId>#<key>".to_string(),
        )
    })?;
    let access_id = tail.split('?').next().unwrap_or(tail).trim_matches('/');
    if base.is_empty() || access_id.is_empty() {
        return Err(VaultError::InvalidInput(
            "send link must look like https://host/send/<accessId>#<key>".to_string(),
        ));
    }
    let key = key_override
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .or_else(|| Some(fragment.trim()).filter(|k| !k.is_empty()))
        .ok_or_else(|| {
            VaultError::InvalidInput(
                "send link is missing the key fragment (#...) or --key".to_string(),
            )
        })?;
    Ok((base.to_string(), access_id.to_string(), key.to_string()))
}

fn apply_set(item: &mut Item, data: &mut VaultData, raw: &str) -> Result<(), VaultError> {
    let (field, value) = raw.split_once('=').ok_or_else(|| {
        VaultError::InvalidInput(format!("--set expects field=value, got '{raw}'"))
    })?;
    let key = field.trim();
    if key.eq_ignore_ascii_case("folder") || key.eq_ignore_ascii_case("folder_id") {
        item.folder_id = if value.trim().is_empty() {
            String::new()
        } else {
            ensure_folder(data, value.trim())
        };
        Ok(())
    } else {
        set_item_field(item, key, value)
    }
}

fn run() -> Result<(), VaultError> {
    let cli = Cli::parse();
    let path = cli.vault.clone().unwrap_or_else(default_vault_path);

    match cli.cmd {
        Command::Init => {
            let mut password = read_new_master_password()?;
            let result = create_vault(&path, &password);
            password.zeroize();
            result?;
            println!("Vault created: {}", path.display());
        }
        Command::Import { file } => {
            let json = fs::read_to_string(&file).map_err(|e| {
                VaultError::InvalidInput(format!("cannot read {}: {e}", file.display()))
            })?;
            let mut vault = unlock(&path, "Master password: ")?;
            let imported = vault.import_bitwarden_json(&json)?;
            vault.save()?;
            println!(
                "Imported {imported} item(s); vault now has {} item(s) in {} folder(s).",
                vault.data().items.len(),
                vault.data().folders.len()
            );
        }
        Command::List {
            query,
            kind,
            folder,
            favorite,
            json,
        } => {
            let vault = unlock(&path, "Master password: ")?;
            let items = filtered_items(
                vault.data(),
                query.as_deref(),
                kind.as_deref(),
                folder.as_deref(),
                favorite,
            )?;
            print_items(vault.data(), &items, json)?;
        }
        Command::Search {
            query,
            kind,
            folder,
            favorite,
            json,
        } => {
            let vault = unlock(&path, "Master password: ")?;
            let items = filtered_items(
                vault.data(),
                Some(&query),
                kind.as_deref(),
                folder.as_deref(),
                favorite,
            )?;
            print_items(vault.data(), &items, json)?;
        }
        Command::Get { query, field } => {
            let vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let value = get_field(&vault.data().items[idx], &field)?;
            println!("{value}");
        }
        Command::Add {
            name,
            kind,
            username,
            password,
            url,
            notes,
            totp,
            folder,
            favorite,
            generate,
            card_holder,
            card_number,
            card_brand,
            card_exp,
            card_code,
            identity_email,
            identity_phone,
            identity_first_name,
            identity_last_name,
            identity_username,
            ssh_private,
            ssh_public,
            ssh_fingerprint,
            fields,
            hidden_fields,
        } => {
            if name.trim().is_empty() {
                return Err(VaultError::InvalidInput("name cannot be empty".to_string()));
            }
            let item_kind = parse_kind(kind.as_deref())?;
            if generate && password.is_some() {
                return Err(VaultError::InvalidInput(
                    "use either --password or --generate, not both".to_string(),
                ));
            }
            if generate && item_kind != ItemKind::Login {
                return Err(VaultError::InvalidInput(
                    "--generate is only valid for login items".to_string(),
                ));
            }
            let password = if generate {
                Some(generate_password(&GeneratorOptions::default())?)
            } else if item_kind == ItemKind::Login {
                Some(password.ok_or_else(|| {
                    VaultError::InvalidInput(
                        "provide --password or --generate for a login".to_string(),
                    )
                })?)
            } else {
                password
            };
            let mut vault = unlock(&path, "Master password: ")?;
            let mut item = Item::new_with_kind(name.trim(), item_kind);
            item.username = username.unwrap_or_default();
            item.password = password.unwrap_or_default();
            item.url = url.unwrap_or_default();
            item.notes = notes.unwrap_or_default();
            item.totp = totp.unwrap_or_default();
            item.favorite = favorite;
            if let Some(f) = folder
                && !f.trim().is_empty()
            {
                item.folder_id = ensure_folder(vault.data_mut(), f.trim());
            }
            if let Some(v) = card_holder {
                item.card.cardholder_name = v;
            }
            if let Some(v) = card_number {
                item.card.number = v;
            }
            if let Some(v) = card_brand {
                item.card.brand = v;
            }
            if let Some(v) = card_exp {
                let (m, y) = v.split_once('/').ok_or_else(|| {
                    VaultError::InvalidInput("--card-exp must be MM/YYYY".to_string())
                })?;
                item.card.exp_month = m.trim().to_string();
                item.card.exp_year = y.trim().to_string();
            }
            if let Some(v) = card_code {
                item.card.code = v;
            }
            if let Some(v) = identity_email {
                item.identity.email = v;
            }
            if let Some(v) = identity_phone {
                item.identity.phone = v;
            }
            if let Some(v) = identity_first_name {
                item.identity.first_name = v;
            }
            if let Some(v) = identity_last_name {
                item.identity.last_name = v;
            }
            if let Some(v) = identity_username {
                item.identity.username = v;
            }
            if let Some(v) = ssh_private {
                item.ssh_key.private_key = v;
            }
            if let Some(v) = ssh_public {
                item.ssh_key.public_key = v;
            }
            if let Some(v) = ssh_fingerprint {
                item.ssh_key.fingerprint = v;
            }
            for raw in fields {
                item.fields.push(parse_custom_field(&raw, false)?);
            }
            for raw in hidden_fields {
                item.fields.push(parse_custom_field(&raw, true)?);
            }
            let id = vault.add_item(item);
            vault.save()?;
            println!("Added '{}' (id: {id})", name.trim());
        }
        Command::Edit {
            query,
            name,
            kind,
            username,
            password,
            url,
            notes,
            totp,
            folder,
            favorite,
            no_favorite,
            sets,
        } => {
            if favorite && no_favorite {
                return Err(VaultError::InvalidInput(
                    "use either --favorite or --no-favorite".to_string(),
                ));
            }
            let mut vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let mut item = vault.data().items[idx].clone();
            let old_password = item.password.clone();
            let mut changed = false;
            if let Some(v) = name {
                item.name = v;
                changed = true;
            }
            if let Some(v) = kind {
                set_item_field(&mut item, "kind", &v)?;
                changed = true;
            }
            if let Some(v) = username {
                item.username = v;
                changed = true;
            }
            if let Some(v) = password {
                item.password = v;
                changed = true;
            }
            if let Some(v) = url {
                item.url = v;
                changed = true;
            }
            if let Some(v) = notes {
                item.notes = v;
                changed = true;
            }
            if let Some(v) = totp {
                item.totp = v;
                changed = true;
            }
            if let Some(v) = folder {
                item.folder_id = if v.trim().is_empty() {
                    String::new()
                } else {
                    ensure_folder(vault.data_mut(), v.trim())
                };
                changed = true;
            }
            if favorite {
                item.favorite = true;
                changed = true;
            }
            if no_favorite {
                item.favorite = false;
                changed = true;
            }
            for raw in sets {
                apply_set(&mut item, vault.data_mut(), &raw)?;
                changed = true;
            }
            if !changed {
                return Err(VaultError::InvalidInput("no changes specified".to_string()));
            }
            if item.password != old_password {
                record_password_change(&mut item, &old_password);
            }
            let item_name = item.name.clone();
            let item_id = item.id.clone();
            vault.data_mut().items[idx] = item;
            vault.save()?;
            println!("Updated '{item_name}' (id: {item_id})");
        }
        Command::Delete { query } => {
            let mut vault = unlock(&path, "Master password: ")?;
            let removed = vault.delete_item(&query)?;
            vault.save()?;
            println!("Deleted '{}' (id: {})", removed.name, removed.id);
        }
        Command::Folders => {
            let vault = unlock(&path, "Master password: ")?;
            if vault.data().folders.is_empty() {
                println!("No folders.");
            } else {
                for folder in &vault.data().folders {
                    println!("{}\t{}", folder.id, folder.name);
                }
            }
        }
        Command::Collections => {
            let vault = unlock(&path, "Master password: ")?;
            if vault.data().collections.is_empty() {
                println!("No collections.");
            } else {
                for col in &vault.data().collections {
                    println!("{}\t{}\t{}", col.id, col.organization_id, col.name);
                }
            }
        }
        Command::Passkeys { query } => {
            let vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let item = &vault.data().items[idx];
            if item.passkeys.is_empty() {
                println!("No passkeys for '{}'.", item.name);
            } else {
                for p in &item.passkeys {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        p.rp_id, p.user_name, p.credential_id, p.key_type, p.creation_date
                    );
                }
            }
        }
        Command::History { query } => {
            let vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let item = &vault.data().items[idx];
            if item.password_history.is_empty() {
                println!("No password history for '{}'.", item.name);
            } else {
                for h in &item.password_history {
                    println!("{}\t{}", h.last_used_date, h.password);
                }
            }
        }
        Command::Attach { query, file } => {
            let bytes = fs::read(&file).map_err(|e| {
                VaultError::InvalidInput(format!("cannot read {}: {e}", file.display()))
            })?;
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "attachment".to_string());
            let mut vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let id = add_attachment(&mut vault.data_mut().items[idx], &name, &bytes)?;
            vault.save()?;
            println!("Attached '{name}' (id: {id}, {} bytes)", bytes.len());
        }
        Command::Attachments { query } => {
            let vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let item = &vault.data().items[idx];
            if item.attachments.is_empty() {
                println!("No attachments for '{}'.", item.name);
            } else {
                for a in &item.attachments {
                    println!("{}\t{}\t{}", a.id, a.size, a.file_name);
                }
            }
        }
        Command::Download {
            query,
            attachment,
            output,
        } => {
            let vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let item = &vault.data().items[idx];
            let att = item
                .attachments
                .iter()
                .find(|a| a.id == attachment || a.file_name == attachment)
                .ok_or_else(|| VaultError::ItemNotFound(format!("attachment '{attachment}'")))?;
            let bytes = attachment_bytes(att)?;
            vaulty::write_private_output(&output, &bytes)?;
            println!(
                "Downloaded '{}' ({} bytes) to {}",
                att.file_name,
                bytes.len(),
                output.display()
            );
        }
        Command::Detach { query, attachment } => {
            let mut vault = unlock(&path, "Master password: ")?;
            let idx = find_item_index(vault.data(), &query)?;
            let item = &mut vault.data_mut().items[idx];
            let pos = item
                .attachments
                .iter()
                .position(|a| a.id == attachment || a.file_name == attachment)
                .ok_or_else(|| VaultError::ItemNotFound(format!("attachment '{attachment}'")))?;
            let removed = item.attachments.remove(pos);
            let cipher_id = item.id.clone();
            let removed_server_id = removed.server_id.clone();
            if !removed_server_id.is_empty() {
                vault
                    .data_mut()
                    .deleted_attachments
                    .push(vaulty::DeletedAttachment {
                        cipher_id,
                        attachment_id: removed_server_id,
                    });
            }
            vault.save()?;
            println!(
                "Removed attachment '{}' (id: {})",
                removed.file_name, removed.id
            );
        }
        Command::Generate {
            length,
            no_symbols,
            no_digits,
            no_uppercase,
            no_lowercase,
        } => {
            let opts = GeneratorOptions {
                length,
                lowercase: !no_lowercase,
                uppercase: !no_uppercase,
                digits: !no_digits,
                symbols: !no_symbols,
            };
            let pw = generate_password(&opts)?;
            println!("{pw}");
        }
        Command::Watch { events } => {
            let mut vault = unlock(&path, "Master password: ")?;
            let (server, email) = stored_server_and_email(vault.data())?;
            let server_password = read_server_password()?;
            eprintln!(
                "Watching {} as {email} for changes...",
                server.trim_end_matches('/')
            );
            let report = with_two_factor(&server, |tf| {
                watch_sync(
                    vault.data_mut(),
                    &server,
                    &email,
                    &server_password,
                    tf,
                    events,
                )
            })?;
            vault.save()?;
            print_sync_report("Realtime sync", &report);
        }
        Command::Update { repo } => {
            let repo = repo
                .or_else(|| std::env::var("VAULTY_UPDATE_REPO").ok())
                .or_else(|| option_env!("VAULTY_UPDATE_REPO").map(str::to_string))
                .unwrap_or_else(|| vaulty::update::DEFAULT_UPDATE_REPO.to_string());
            let info = vaulty::update::check_for_update(&repo)?;
            println!("Current version: {}", info.current_version);
            println!(
                "Latest release: {} ({})",
                info.latest_version,
                if info.release_name.is_empty() {
                    "unnamed"
                } else {
                    &info.release_name
                }
            );
            if !info.release_url.is_empty() {
                println!("Release page: {}", info.release_url);
            }
            if info.update_available {
                println!("Update available: yes");
                if !info.assets.is_empty() {
                    println!("Assets:");
                    for (name, url) in &info.assets {
                        println!("  {name}\t{url}");
                    }
                }
            } else {
                println!("Update available: no (already up to date)");
            }
        }
        Command::Biometric { reason } => {
            match vaulty::biometric::biometric_backend() {
                Some(backend) => println!("Biometric backend: {backend}"),
                None => println!("Biometric backend: none available"),
            }
            vaulty::biometric::verify_biometric(&reason)?;
            println!("Biometric verification succeeded.");
        }
        Command::Send { cmd } => match cmd {
            SendCmd::List => {
                let vault = unlock(&path, "Master password: ")?;
                if vault.data().sends.is_empty() {
                    println!("No sends. Run `vaulty sync` to pull sends from the server.");
                } else {
                    for s in &vault.data().sends {
                        let limit = s
                            .max_access_count
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "unlimited".to_string());
                        println!(
                            "{}\t{}\ttype={}\t{}\t{}/{}\tdeletes={}{}",
                            s.id,
                            s.access_id,
                            s.send_type,
                            s.name,
                            s.access_count,
                            limit,
                            s.deletion_date,
                            if s.disabled { "\tdisabled" } else { "" }
                        );
                    }
                }
            }
            SendCmd::Create {
                name,
                text,
                notes,
                password,
                max_access,
                days,
                hide_email,
            } => {
                let mut vault = unlock(&path, "Master password: ")?;
                let (server, email) = stored_server_and_email(vault.data())?;
                let server_password = read_server_password()?;
                let send = with_two_factor(&server, |tf| {
                    create_text_send(
                        &server,
                        &email,
                        &server_password,
                        tf,
                        &name,
                        &text,
                        &notes,
                        password.as_deref(),
                        max_access,
                        days,
                        hide_email,
                    )
                })?;
                println!(
                    "Text Send created: id={} accessId={} deletes={}",
                    send.id, send.access_id, send.deletion_date
                );
                match send_link(&server, &send) {
                    Ok(link) => println!("Link: {link}"),
                    Err(e) => eprintln!("Could not build Send link: {e}"),
                }
                vault.data_mut().sends.push(send);
                vault.save()?;
            }
            SendCmd::CreateFile {
                name,
                file,
                notes,
                password,
                max_access,
                days,
                hide_email,
            } => {
                let bytes = fs::read(&file).map_err(|e| {
                    VaultError::InvalidInput(format!("cannot read {}: {e}", file.display()))
                })?;
                let file_name = file
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file.bin".to_string());
                let mut vault = unlock(&path, "Master password: ")?;
                let (server, email) = stored_server_and_email(vault.data())?;
                let server_password = read_server_password()?;
                let send = with_two_factor(&server, |tf| {
                    create_file_send(
                        &server,
                        &email,
                        &server_password,
                        tf,
                        &name,
                        &file_name,
                        &bytes,
                        &notes,
                        password.as_deref(),
                        max_access,
                        days,
                        hide_email,
                    )
                })?;
                println!(
                    "File Send created: id={} accessId={} file={} ({} bytes) deletes={}",
                    send.id, send.access_id, send.file_name, send.file_size, send.deletion_date
                );
                match send_link(&server, &send) {
                    Ok(link) => println!("Link: {link}"),
                    Err(e) => eprintln!("Could not build Send link: {e}"),
                }
                vault.data_mut().sends.push(send);
                vault.save()?;
            }
            SendCmd::Access {
                url,
                key,
                password,
                output,
            } => {
                let parsed = parse_send_link(&url, key.as_deref())?;
                let mut send_password = password
                    .or_else(|| std::env::var("VAULTY_SEND_PASSWORD").ok())
                    .filter(|p| !p.is_empty());
                let result = loop {
                    match access_send(&parsed.0, &parsed.1, &parsed.2, send_password.as_deref()) {
                        Err(VaultError::SendPasswordRequired) => {
                            if send_password.is_none() && std::io::stdin().is_terminal() {
                                let pw =
                                    rpassword::prompt_password("Send password: ").map_err(|e| {
                                        VaultError::InvalidInput(format!(
                                            "could not read send password: {e}"
                                        ))
                                    })?;
                                if pw.is_empty() {
                                    return Err(VaultError::InvalidInput(
                                        "send password cannot be empty".to_string(),
                                    ));
                                }
                                send_password = Some(pw);
                                continue;
                            }
                            return Err(VaultError::SendPasswordRequired);
                        }
                        other => break other,
                    }
                }?;
                if let Some(mut pw) = send_password {
                    pw.zeroize();
                }
                println!("Name: {}", result.name);
                if !result.expiration_date.is_empty() {
                    println!("Expires: {}", result.expiration_date);
                }
                if result.send_type == 1 {
                    println!("File: {} ({} bytes)", result.file_name, result.file_size);
                    let bytes = result.file_bytes.as_deref().unwrap_or(&[]);
                    match output {
                        Some(path) => {
                            vaulty::write_private_output(&path, bytes)?;
                            println!("Saved to {}", path.display());
                        }
                        None => {
                            return Err(VaultError::InvalidInput(
                                "file send: pass --output <path> to save the decrypted file"
                                    .to_string(),
                            ));
                        }
                    }
                } else {
                    println!("Text:\n{}", result.text);
                }
            }
            SendCmd::Delete { id } => {
                let mut vault = unlock(&path, "Master password: ")?;
                let (server, email) = stored_server_and_email(vault.data())?;
                let server_password = read_server_password()?;
                with_two_factor(&server, |tf| {
                    delete_send(&server, &email, &server_password, tf, &id)
                })?;
                vault.data_mut().sends.retain(|s| s.id != id);
                vault.save()?;
                println!("Send deleted: {id}");
            }
        },
        Command::Register {
            server,
            email,
            name,
        } => {
            let server_password = read_server_password()?;
            register_account(&server, &email, &server_password, &name)?;
            println!(
                "Account registered at {} for {email}. Use `vaulty login --server {} --email {email}` to sign in.",
                server.trim_end_matches('/'),
                server.trim_end_matches('/')
            );
        }
        Command::Login { server, email } => {
            let mut vault = unlock(&path, "Local vault master password: ")?;
            let server_password = read_server_password()?;
            let report = sync_with_two_factor_flow(
                vault.data_mut(),
                &server,
                &email,
                &server_password,
                false,
            )?;
            vault.save()?;
            print_sync_report(
                &format!("Logged in to {} as {email}", server.trim_end_matches('/')),
                &report,
            );
        }
        Command::Sync {
            server,
            email,
            pull,
        } => {
            let mut vault = unlock(&path, "Local vault master password: ")?;
            let stored = vault.data().server.clone();
            let server = server
                .or_else(|| stored.as_ref().map(|s| s.url.clone()))
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    VaultError::InvalidInput(
                        "no server configured; run `vaulty login --server URL --email EMAIL`"
                            .to_string(),
                    )
                })?;
            let email = email
                .or_else(|| stored.as_ref().map(|s| s.email.clone()))
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    VaultError::InvalidInput(
                        "no email configured; pass --email or run `vaulty login`".to_string(),
                    )
                })?;
            let server_password = read_server_password()?;
            let report = sync_with_two_factor_flow(
                vault.data_mut(),
                &server,
                &email,
                &server_password,
                !pull,
            )?;
            vault.save()?;
            print_sync_report(
                &format!("Synced with {} as {email}", server.trim_end_matches('/')),
                &report,
            );
        }
        Command::Passwd => {
            let mut old_password = read_master_password("Current master password: ")?;
            let mut vault = UnlockedVault::open(&path, &old_password)?;
            old_password.zeroize();
            let mut new_password =
                read_new_password("VAULTY_NEW_MASTER_PASSWORD", "New master password: ")?;
            let result = vault.rekey(&new_password);
            new_password.zeroize();
            result?;
            println!("Master password changed.");
        }
        Command::Export { output } => {
            let vault = unlock(&path, "Master password: ")?;
            let json = export_bitwarden_json(vault.data());
            if let Some(out) = output {
                vaulty::write_private_output(&out, json.as_bytes())?;
                eprintln!(
                    "Warning: unencrypted export written to {} (contains secrets)",
                    out.display()
                );
            } else {
                eprintln!("Warning: printing unencrypted export (contains secrets) to stdout");
                println!("{json}");
            }
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("vaulty: error: {e}");
        std::process::exit(1);
    }
}
