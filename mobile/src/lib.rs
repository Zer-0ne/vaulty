//! Vaulty mobile app (Rust + egui/eframe).
//!
//! The same `MobileApp` runs as a desktop preview (`cargo run --manifest-path
//! mobile/Cargo.toml`) and as an Android NativeActivity (`android_main`).
//! It uses the shared `vaulty` core with `default-features = false`.

use eframe::egui;
use std::path::Path;
use vaulty::sync::{
    TwoFactorAuth, default_two_factor_provider, sync_with_server_2fa, two_factor_provider_name,
};
use vaulty::{
    Item, ItemKind, UnlockedVault, VaultError, create_vault, default_vault_path, item_matches,
    totp_now,
};
use zeroize::Zeroize;

pub struct MobileApp {
    path: String,
    password: String,
    confirm: String,
    creating: bool,
    vault: Option<UnlockedVault>,
    search: String,
    selected_id: Option<String>,
    show_password: bool,
    status: String,
    error: Option<String>,
    new_name: String,
    new_username: String,
    new_password: String,
    new_url: String,
    sync_server: String,
    sync_email: String,
    sync_password: String,
    sync_two_factor: String,
    sync_two_factor_providers: Vec<i32>,
}

impl MobileApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let path = std::env::var("VAULTY_VAULT")
            .ok()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| default_vault_path().display().to_string());
        let creating = !Path::new(&path).exists();
        Self {
            path,
            password: String::new(),
            confirm: String::new(),
            creating,
            vault: None,
            search: String::new(),
            selected_id: None,
            show_password: false,
            status: String::new(),
            error: None,
            new_name: String::new(),
            new_username: String::new(),
            new_password: String::new(),
            new_url: String::new(),
            sync_server: String::new(),
            sync_email: String::new(),
            sync_password: String::new(),
            sync_two_factor: String::new(),
            sync_two_factor_providers: Vec::new(),
        }
    }

    fn unlock_or_create(&mut self) {
        let path = Path::new(self.path.trim());
        if self.creating {
            if self.password.len() < 8 {
                self.error = Some("Master password must be at least 8 characters.".to_string());
                return;
            }
            if self.password != self.confirm {
                self.error = Some("Passwords do not match.".to_string());
                return;
            }
            let mut pw = self.password.clone();
            let result = create_vault(path, &pw).and_then(|_| UnlockedVault::open(path, &pw));
            pw.zeroize();
            match result {
                Ok(vault) => {
                    self.password.zeroize();
                    self.confirm.zeroize();
                    self.load_server_fields(&vault);
                    self.vault = Some(vault);
                    self.error = None;
                    self.status = "Vault created and unlocked.".to_string();
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        } else {
            let mut pw = self.password.clone();
            let result = UnlockedVault::open(path, &pw);
            pw.zeroize();
            match result {
                Ok(vault) => {
                    self.password.zeroize();
                    self.load_server_fields(&vault);
                    self.vault = Some(vault);
                    self.error = None;
                    self.status = "Unlocked.".to_string();
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
    }

    fn load_server_fields(&mut self, vault: &UnlockedVault) {
        if let Some(server) = &vault.data().server {
            self.sync_server = server.url.clone();
            self.sync_email = server.email.clone();
        }
    }

    fn lock(&mut self) {
        self.vault = None;
        self.password.zeroize();
        self.confirm.zeroize();
        self.sync_password.zeroize();
        self.selected_id = None;
        self.show_password = false;
        self.sync_two_factor.clear();
        self.sync_two_factor_providers.clear();
        self.status = "Locked.".to_string();
    }

    fn add_login(&mut self) {
        let name = self.new_name.trim().to_string();
        if name.is_empty() {
            self.error = Some("Item name cannot be empty.".to_string());
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let mut item = Item::new_with_kind(name, ItemKind::Login);
        item.username = self.new_username.trim().to_string();
        item.password = self.new_password.clone();
        item.url = self.new_url.trim().to_string();
        let id = vault.add_item(item);
        match vault.save() {
            Ok(()) => {
                self.new_name.clear();
                self.new_username.clear();
                self.new_password.zeroize();
                self.new_url.clear();
                self.selected_id = Some(id);
                self.error = None;
                self.status = "Login added.".to_string();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn sync(&mut self) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let server = self.sync_server.trim().to_string();
        let email = self.sync_email.trim().to_string();
        let password = self.sync_password.clone();
        if server.is_empty() || email.is_empty() || password.is_empty() {
            self.error = Some("Fill server URL, email and master password to sync.".to_string());
            return;
        }
        let two_factor = if self.sync_two_factor.trim().is_empty() {
            None
        } else {
            let provider = self
                .sync_two_factor_providers
                .first()
                .copied()
                .or_else(|| default_two_factor_provider(&self.sync_two_factor_providers))
                .unwrap_or(0);
            Some(TwoFactorAuth {
                provider,
                token: self.sync_two_factor.trim().to_string(),
                device_identifier: None,
            })
        };
        match sync_with_server_2fa(
            vault.data_mut(),
            &server,
            &email,
            &password,
            true,
            two_factor.as_ref(),
        ) {
            Ok(report) => match vault.save() {
                Ok(()) => {
                    self.error = None;
                    self.sync_two_factor.clear();
                    self.sync_two_factor_providers.clear();
                    self.status = format!(
                        "Sync: {} added, {} updated, {} pushed, {} deleted, {} conflict(s)",
                        report.added,
                        report.updated,
                        report.pushed,
                        report.deleted,
                        report.conflicts
                    );
                }
                Err(e) => self.error = Some(e.to_string()),
            },
            Err(VaultError::TwoFactorRequired { providers, .. }) => {
                self.sync_two_factor_providers = providers.clone();
                let names = providers
                    .iter()
                    .map(|p| format!("{p}: {}", two_factor_provider_name(*p)))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.error = Some(format!(
                    "2FA required ({names}). Enter a code and tap Sync again (WebAuthn/Duo use desktop GUI/CLI)."
                ));
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn locked_ui(&mut self, ui: &mut egui::Ui) {
        ui.add_space(24.0);
        ui.heading("Vaulty");
        ui.label("Local-first password vault");
        ui.add_space(12.0);
        ui.label("Vault path");
        ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY));
        ui.add_space(8.0);
        ui.label("Master password");
        ui.add(
            egui::TextEdit::singleline(&mut self.password)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        if self.creating {
            ui.add_space(8.0);
            ui.label("Confirm master password");
            ui.add(
                egui::TextEdit::singleline(&mut self.confirm)
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
        }
        ui.add_space(12.0);
        let label = if self.creating {
            "Create vault"
        } else {
            "Unlock"
        };
        if ui
            .add(egui::Button::new(label).min_size(egui::vec2(160.0, 40.0)))
            .clicked()
        {
            self.unlock_or_create();
        }
        if ui.button("Switch create/unlock mode").clicked() {
            self.creating = !self.creating;
            self.error = None;
        }
        ui.add_space(12.0);
        if let Some(err) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(220, 90, 90), err);
        }
        if !self.status.is_empty() {
            ui.weak(&self.status);
        }
    }

    fn unlocked_ui(&mut self, ui: &mut egui::Ui) {
        let items: Vec<(String, String, String)> = self
            .vault
            .as_ref()
            .map(|v| {
                v.data()
                    .items
                    .iter()
                    .filter(|i| self.search.trim().is_empty() || item_matches(i, &self.search))
                    .map(|i| (i.id.clone(), i.name.clone(), i.username.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let selected: Option<Item> = self.vault.as_ref().and_then(|v| {
            let id = self.selected_id.as_ref()?;
            v.data().items.iter().find(|i| &i.id == id).cloned()
        });

        ui.horizontal(|ui| {
            ui.heading("Vaulty");
            if ui.button("Lock").clicked() {
                self.lock();
            }
        });
        if let Some(err) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(220, 90, 90), err);
        }
        if !self.status.is_empty() {
            ui.weak(&self.status);
        }
        ui.add(
            egui::TextEdit::singleline(&mut self.search)
                .hint_text("Search items")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);

        egui::ScrollArea::vertical()
            .id_salt("mobile_items")
            .max_height(190.0)
            .show(ui, |ui| {
                if items.is_empty() {
                    ui.weak("No items match.");
                }
                for (id, name, username) in &items {
                    let selected_row = self.selected_id.as_deref() == Some(id.as_str());
                    let label = if username.is_empty() {
                        name.clone()
                    } else {
                        format!("{name} — {username}")
                    };
                    if ui.selectable_label(selected_row, label).clicked() {
                        self.selected_id = Some(id.clone());
                        self.show_password = false;
                    }
                }
            });
        ui.separator();

        egui::ScrollArea::vertical()
            .id_salt("mobile_detail")
            .show(ui, |ui| {
                if let Some(item) = &selected {
                    ui.heading(&item.name);
                    ui.label(format!("Kind: {:?}", item.kind));
                    if !item.username.is_empty() {
                        ui.monospace(format!("Username: {}", item.username));
                    }
                    if !item.password.is_empty() {
                        ui.horizontal(|ui| {
                            let text = if self.show_password {
                                item.password.clone()
                            } else {
                                "••••••••••••".to_string()
                            };
                            ui.monospace(format!("Password: {text}"));
                            if ui
                                .button(if self.show_password { "Hide" } else { "Show" })
                                .clicked()
                            {
                                self.show_password = !self.show_password;
                            }
                        });
                    }
                    if !item.url.is_empty() {
                        ui.monospace(format!("URL: {}", item.url));
                    }
                    if !item.totp.is_empty()
                        && let Ok(code) = totp_now(&item.totp)
                    {
                        ui.monospace(format!("TOTP: {code}"));
                    }
                    if !item.notes.is_empty() {
                        ui.label("Notes:");
                        ui.monospace(&item.notes);
                    }
                    for field in &item.fields {
                        let value = if field.hidden && !self.show_password {
                            "••••••••".to_string()
                        } else {
                            field.value.clone()
                        };
                        ui.monospace(format!("{}: {value}", field.name));
                    }
                } else {
                    ui.weak("Select an item to view details.");
                }

                ui.separator();
                ui.collapsing("Add login", |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_name)
                            .hint_text("Name")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_username)
                            .hint_text("Username")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_password)
                            .password(true)
                            .hint_text("Password")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_url)
                            .hint_text("URL")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Add login").clicked() {
                        self.add_login();
                    }
                });

                ui.collapsing("Sync", |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_server)
                            .hint_text("Server URL")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_email)
                            .hint_text("Email")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_password)
                            .password(true)
                            .hint_text("Master password")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sync_two_factor)
                            .hint_text("2FA code (if enabled)")
                            .desired_width(f32::INFINITY),
                    );
                    if !self.sync_two_factor_providers.is_empty() {
                        let names = self
                            .sync_two_factor_providers
                            .iter()
                            .map(|p| format!("{p}: {}", two_factor_provider_name(*p)))
                            .collect::<Vec<_>>()
                            .join(", ");
                        ui.label(format!("2FA providers: {names}"));
                    }
                    if ui.button("Sync now").clicked() {
                        self.sync();
                    }
                });
            });
    }
}

impl Drop for MobileApp {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
        self.sync_password.zeroize();
        self.new_password.zeroize();
    }
}

impl eframe::App for MobileApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            if self.vault.is_none() {
                self.locked_ui(ui);
            } else {
                self.unlocked_ui(ui);
            }
        });
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    let options = eframe::NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };
    let _ = eframe::run_native(
        "Vaulty",
        options,
        Box::new(|cc| Ok(Box::new(MobileApp::new(cc)))),
    );
}
