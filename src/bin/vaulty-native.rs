//! Native messaging host for the Vaulty browser extension.
//!
//! Chrome/Chromium starts this process and talks length-prefixed JSON over
//! stdin/stdout. The host keeps an unlocked vault only in process memory; the
//! master password is never written to disk.

use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use vaulty::{Item, UnlockedVault, default_vault_path};
use zeroize::Zeroize;

struct Host {
    vault: Option<UnlockedVault>,
    path: PathBuf,
}

impl Host {
    fn new() -> Self {
        Self {
            vault: None,
            path: default_vault_path(),
        }
    }

    fn handle(&mut self, request: Value) -> Value {
        let cmd = request
            .get("cmd")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match cmd {
            "status" => json!({
                "ok": true,
                "unlocked": self.vault.is_some(),
                "path": self.path.display().to_string()
            }),
            "unlock" => {
                if let Some(path) = request
                    .get("vault")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                {
                    self.path = PathBuf::from(path);
                }
                let Some(mut password) = request
                    .get("password")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                else {
                    return json!({"ok": false, "error": "master password is required"});
                };
                let result = UnlockedVault::open(Path::new(&self.path), &password);
                password.zeroize();
                match result {
                    Ok(vault) => {
                        let count = vault.data().items.len();
                        self.vault = Some(vault);
                        json!({"ok": true, "items": count, "path": self.path.display().to_string()})
                    }
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                }
            }
            "lock" => {
                self.vault = None;
                json!({"ok": true})
            }
            "list" => {
                let Some(vault) = &self.vault else {
                    return json!({"ok": false, "error": "vault is locked", "locked": true});
                };
                let origin = request.get("origin").and_then(Value::as_str).unwrap_or("");
                let origin_host = host_of(origin);
                let items: Vec<Value> = vault
                    .data()
                    .items
                    .iter()
                    .filter(|item| matches_origin(item, &origin_host))
                    .map(|item| {
                        json!({
                            "id": item.id,
                            "name": item.name,
                            "username": item.username,
                            "password": item.password,
                            "url": item.url,
                            "totp": item.totp,
                            "favorite": item.favorite
                        })
                    })
                    .collect();
                json!({"ok": true, "items": items})
            }
            "get" => {
                let Some(vault) = &self.vault else {
                    return json!({"ok": false, "error": "vault is locked", "locked": true});
                };
                let Some(id) = request.get("id").and_then(Value::as_str) else {
                    return json!({"ok": false, "error": "id is required"});
                };
                match vault.data().items.iter().find(|item| item.id == id) {
                    Some(item) => json!({
                        "ok": true,
                        "item": {
                            "id": item.id,
                            "name": item.name,
                            "username": item.username,
                            "password": item.password,
                            "url": item.url,
                            "totp": item.totp,
                            "notes": item.notes
                        }
                    }),
                    None => json!({"ok": false, "error": "item not found"}),
                }
            }
            "save" => {
                let Some(vault) = &mut self.vault else {
                    return json!({"ok": false, "error": "vault is locked", "locked": true});
                };
                match vault.save() {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                }
            }
            _ => json!({"ok": false, "error": "unknown command"}),
        }
    }
}

fn host_of(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn matches_origin(item: &Item, origin_host: &str) -> bool {
    if origin_host.is_empty() {
        return true;
    }
    let item_host = host_of(&item.url);
    if item_host.is_empty() {
        return false;
    }
    item_host == origin_host
        || origin_host.ends_with(&format!(".{item_host}"))
        || item_host.ends_with(&format!(".{origin_host}"))
}

fn read_message() -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match io::stdin().read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native message too large",
        ));
    }
    let mut buf = vec![0u8; len];
    io::stdin().read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_message(value: &Value) -> io::Result<()> {
    let body =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = (body.len() as u32).to_le_bytes();
    let mut stdout = io::stdout().lock();
    stdout.write_all(&len)?;
    stdout.write_all(&body)?;
    stdout.flush()
}

fn main() {
    let mut host = Host::new();
    loop {
        match read_message() {
            Ok(Some(request)) => {
                let response = host.handle(request);
                if let Err(e) = write_message(&response) {
                    eprintln!("vaulty-native write failed: {e}");
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("vaulty-native read failed: {e}");
                break;
            }
        }
    }
}
