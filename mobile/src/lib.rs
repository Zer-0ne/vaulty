//! Vaulty mobile app (Rust + egui/eframe).
//!
//! The same `MobileApp` runs as a desktop preview (`cargo run --manifest-path
//! mobile/Cargo.toml`) and as an Android NativeActivity (`android_main`).
//! It uses the shared `vaulty` core with `default-features = false`.

use eframe::egui;
use std::fs;
use std::path::Path;
use vaulty::sync::{
    TwoFactorAuth, create_text_send, default_two_factor_provider, delete_send, send_link,
    sync_with_server_2fa, two_factor_provider_name,
};
use vaulty::{
    GeneratorOptions, Item, ItemKind, SendItem, UnlockedVault, VaultError, add_attachment,
    attachment_bytes, create_vault, default_vault_path, ensure_collection, ensure_folder,
    generate_password, item_matches, record_password_change, totp_now,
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
    draft: Option<Item>,
    show_password: bool,
    status: String,
    error: Option<String>,
    confirm_delete: bool,
    new_kind: ItemKind,
    new_name: String,
    new_username: String,
    new_password: String,
    new_url: String,
    folder_new: String,
    collection_new: String,
    attach_path: String,
    download_path: String,
    field_name: String,
    field_value: String,
    send_name: String,
    send_text: String,
    send_password: String,
    send_days: String,
    send_link_out: String,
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
            draft: None,
            show_password: false,
            status: String::new(),
            error: None,
            confirm_delete: false,
            new_kind: ItemKind::Login,
            new_name: String::new(),
            new_username: String::new(),
            new_password: String::new(),
            new_url: String::new(),
            folder_new: String::new(),
            collection_new: String::new(),
            attach_path: String::new(),
            download_path: String::new(),
            field_name: String::new(),
            field_value: String::new(),
            send_name: String::new(),
            send_text: String::new(),
            send_password: String::new(),
            send_days: "7".to_string(),
            send_link_out: String::new(),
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
        self.new_password.zeroize();
        self.send_password.zeroize();
        self.selected_id = None;
        self.draft = None;
        self.show_password = false;
        self.confirm_delete = false;
        self.sync_two_factor.clear();
        self.sync_two_factor_providers.clear();
        self.status = "Locked.".to_string();
    }

    fn select(&mut self, id: &str) {
        self.selected_id = Some(id.to_string());
        self.draft = self
            .vault
            .as_ref()
            .and_then(|v| v.data().items.iter().find(|i| i.id == id).cloned());
        self.show_password = false;
        self.confirm_delete = false;
        self.error = None;
    }

    fn reload_draft(&mut self) {
        let Some(id) = self.selected_id.clone() else {
            return;
        };
        self.draft = self
            .vault
            .as_ref()
            .and_then(|v| v.data().items.iter().find(|i| i.id == id).cloned());
    }

    fn add_item(&mut self) {
        let name = self.new_name.trim().to_string();
        if name.is_empty() {
            self.error = Some("Item name cannot be empty.".to_string());
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let mut item = Item::new_with_kind(name, self.new_kind);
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
                self.error = None;
                self.status = "Item added.".to_string();
                self.select(&id);
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn save_draft(&mut self) {
        let Some(mut draft) = self.draft.clone() else {
            return;
        };
        if draft.name.trim().is_empty() {
            self.error = Some("Item name cannot be empty.".to_string());
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        if let Some(old) = vault.data().items.iter().find(|i| i.id == draft.id) {
            if old.password != draft.password {
                record_password_change(&mut draft, &old.password);
            }
            if let Some(slot) = vault.data_mut().items.iter_mut().find(|i| i.id == draft.id) {
                *slot = draft.clone();
            }
        } else {
            let id = vault.add_item(draft.clone());
            self.selected_id = Some(id);
        }
        match vault.save() {
            Ok(()) => {
                self.draft = Some(draft);
                self.confirm_delete = false;
                self.error = None;
                self.status = "Item saved.".to_string();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn delete_draft(&mut self) {
        let Some(draft) = self.draft.clone() else {
            return;
        };
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        match vault.delete_item(&draft.id) {
            Ok(removed) => match vault.save() {
                Ok(()) => {
                    self.draft = None;
                    self.selected_id = None;
                    self.confirm_delete = false;
                    self.error = None;
                    self.status = format!("Deleted '{}'.", removed.name);
                }
                Err(e) => self.error = Some(e.to_string()),
            },
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn add_folder(&mut self) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let name = self.folder_new.trim().to_string();
        if name.is_empty() {
            self.error = Some("Folder name cannot be empty.".to_string());
            return;
        }
        let id = ensure_folder(vault.data_mut(), &name);
        if let Some(draft) = self.draft.as_mut() {
            draft.folder_id = id;
        }
        match vault.save() {
            Ok(()) => {
                self.folder_new.clear();
                self.error = None;
                self.status = format!("Folder '{name}' ready.");
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn add_collection(&mut self) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let name = self.collection_new.trim().to_string();
        if name.is_empty() {
            self.error = Some("Collection name cannot be empty.".to_string());
            return;
        }
        let id = ensure_collection(vault.data_mut(), &name, "");
        if let Some(draft) = self.draft.as_mut()
            && !draft.collection_ids.contains(&id)
        {
            draft.collection_ids.push(id);
        }
        match vault.save() {
            Ok(()) => {
                self.collection_new.clear();
                self.error = None;
                self.status = format!("Collection '{name}' ready.");
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn attach_file(&mut self) {
        let path = self.attach_path.trim().to_string();
        if path.is_empty() {
            self.error = Some("Enter a file path to attach.".to_string());
            return;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                self.error = Some(format!("Cannot read {path}: {e}"));
                return;
            }
        };
        let name = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment");
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        match add_attachment(draft, name, &bytes) {
            Ok(_) => {
                self.attach_path.clear();
                self.error = None;
                self.status = "Attachment added. Save the item to persist.".to_string();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn save_attachment(&mut self, attachment_id: &str) {
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        let Some(att) = draft.attachments.iter().find(|a| a.id == attachment_id) else {
            return;
        };
        let path = self.download_path.trim().to_string();
        if path.is_empty() {
            self.error = Some("Enter a download path first.".to_string());
            return;
        }
        match attachment_bytes(att) {
            Ok(bytes) => match fs::write(&path, bytes) {
                Ok(()) => {
                    self.error = None;
                    self.status = format!("Saved attachment to {path}.");
                }
                Err(e) => self.error = Some(e.to_string()),
            },
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn detach(&mut self, attachment_id: &str) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        draft.attachments.retain(|a| a.id != attachment_id);
        self.status = "Attachment removed. Save the item to persist.".to_string();
    }

    fn create_send(&mut self) {
        let server = self.sync_server.trim().to_string();
        let email = self.sync_email.trim().to_string();
        let password = self.sync_password.clone();
        if server.is_empty() || email.is_empty() || password.is_empty() {
            self.error = Some("Fill server URL, email and master password in Sync first.".to_string());
            return;
        }
        let days = self.send_days.trim().parse::<u64>().unwrap_or(7);
        let send_password = if self.send_password.is_empty() {
            None
        } else {
            Some(self.send_password.as_str())
        };
        let result = create_text_send(
            &server,
            &email,
            &password,
            None,
            self.send_name.trim(),
            &self.send_text,
            "",
            send_password,
            None,
            days,
            false,
        );
        match result {
            Ok(send) => {
                if let Some(vault) = self.vault.as_mut() {
                    vault.data_mut().sends.push(send.clone());
                    let _ = vault.save();
                    match send_link(&server, &send) {
                        Ok(link) => {
                            self.send_link_out = link;
                            self.status = "Text Send created.".to_string();
                        }
                        Err(e) => self.error = Some(e.to_string()),
                    }
                    self.send_name.clear();
                    self.send_text.clear();
                    self.send_password.zeroize();
                }
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn delete_send_item(&mut self, send_id: &str) {
        let server = self.sync_server.trim().to_string();
        let email = self.sync_email.trim().to_string();
        let password = self.sync_password.clone();
        if server.is_empty() || email.is_empty() || password.is_empty() {
            self.error = Some("Fill server URL, email and master password in Sync first.".to_string());
            return;
        }
        match delete_send(&server, &email, &password, None, send_id) {
            Ok(()) => {
                if let Some(vault) = self.vault.as_mut() {
                    vault.data_mut().sends.retain(|s| s.id != send_id);
                    let _ = vault.save();
                }
                self.status = "Send deleted.".to_string();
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
                    self.reload_draft();
                    self.status = format!(
                        "Sync: {} added, {} updated, {} pushed, {} deleted, {} conflicts",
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
        ui.label("Encrypted vault on this device");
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

    #[allow(clippy::too_many_arguments)]
    fn item_editor_ui(
        ui: &mut egui::Ui,
        draft: &mut Item,
        folder_options: &[(String, String)],
        collection_options: &[(String, String)],
        show_password: &mut bool,
        confirm_delete: &mut bool,
        folder_new: &mut String,
        collection_new: &mut String,
        attach_path: &mut String,
        download_path: &mut String,
        field_name: &mut String,
        field_value: &mut String,
        actions: &mut MobileActions,
    ) {
        ui.heading(if draft.name.trim().is_empty() {
            "(unnamed)"
        } else {
            &draft.name
        });
        egui::Grid::new("mobile_edit_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Kind");
                egui::ComboBox::from_id_salt("mobile_edit_kind")
                    .selected_text(draft.kind.label())
                    .show_ui(ui, |ui| {
                        for kind in [
                            ItemKind::Login,
                            ItemKind::SecureNote,
                            ItemKind::Card,
                            ItemKind::Identity,
                            ItemKind::SshKey,
                        ] {
                            ui.selectable_value(&mut draft.kind, kind, kind.label());
                        }
                    });
                ui.end_row();
                ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut draft.name).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("Username");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.username).desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Password");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.password)
                            .password(!*show_password)
                            .desired_width(170.0),
                    );
                    if ui.button(if *show_password { "Hide" } else { "Show" }).clicked() {
                        *show_password = !*show_password;
                    }
                    if ui.button("Generate").clicked() {
                        match generate_password(&GeneratorOptions::default()) {
                            Ok(pw) => draft.password = pw,
                            Err(e) => actions.error = Some(e.to_string()),
                        }
                    }
                });
                ui.end_row();
                ui.label("URL");
                ui.add(egui::TextEdit::singleline(&mut draft.url).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("TOTP");
                ui.add(egui::TextEdit::singleline(&mut draft.totp).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("Notes");
                ui.add(
                    egui::TextEdit::multiline(&mut draft.notes)
                        .desired_width(f32::INFINITY)
                        .desired_rows(2),
                );
                ui.end_row();
                ui.label("Folder");
                let folder_text = folder_options
                    .iter()
                    .find(|(id, _)| id == &draft.folder_id)
                    .map(|(_, n)| n.as_str())
                    .unwrap_or("No folder");
                egui::ComboBox::from_id_salt("mobile_edit_folder")
                    .selected_text(folder_text)
                    .show_ui(ui, |ui| {
                        for (id, name) in folder_options {
                            ui.selectable_value(&mut draft.folder_id, id.clone(), name);
                        }
                    });
                ui.end_row();
                ui.label("Favorite");
                ui.checkbox(&mut draft.favorite, "Favorite");
                ui.end_row();
            });

        if !draft.totp.is_empty()
            && let Ok(code) = totp_now(&draft.totp)
        {
            ui.monospace(format!("TOTP code: {code}"));
        }

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(folder_new)
                    .hint_text("New folder")
                    .desired_width(110.0),
            );
            if ui.button("Add folder").clicked() {
                actions.add_folder = true;
            }
        });
        ui.collapsing("Collections", |ui| {
            if collection_options.is_empty() {
                ui.weak("No collections yet.");
            }
            for (id, name) in collection_options {
                let mut checked = draft.collection_ids.contains(id);
                if ui.checkbox(&mut checked, name).changed() {
                    if checked {
                        draft.collection_ids.push(id.clone());
                    } else {
                        draft.collection_ids.retain(|c| c != id);
                    }
                }
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(collection_new)
                        .hint_text("New collection")
                        .desired_width(120.0),
                );
                if ui.button("Add collection").clicked() {
                    actions.add_collection = true;
                }
            });
        });

        ui.collapsing("Password history", |ui| {
            if draft.password_history.is_empty() {
                ui.weak("No saved password history.");
            }
            let mut restore_idx = None;
            for (idx, entry) in draft.password_history.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(format!("{}  {}", entry.last_used_date, entry.password));
                    if ui.button("Restore").clicked() {
                        restore_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = restore_idx
                && let Some(entry) = draft.password_history.get(idx)
            {
                draft.password = entry.password.clone();
            }
        });

        ui.collapsing("Custom fields", |ui| {
            let mut remove_idx = None;
            for (idx, field) in draft.fields.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(format!("{}: {}", field.name, field.value));
                    if ui.button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                draft.fields.remove(idx);
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(field_name)
                        .hint_text("Field name")
                        .desired_width(110.0),
                );
                ui.add(
                    egui::TextEdit::singleline(field_value)
                        .hint_text("Value")
                        .desired_width(110.0),
                );
                if ui.button("Add field").clicked()
                    && !field_name.trim().is_empty()
                {
                    draft.fields.push(vaulty::CustomField {
                        name: field_name.trim().to_string(),
                        value: field_value.clone(),
                        hidden: false,
                    });
                    field_name.clear();
                    field_value.clear();
                }
            });
        });

        ui.collapsing("Attachments", |ui| {
            if draft.attachments.is_empty() {
                ui.weak("No attachments.");
            }
            let mut detach_id = None;
            let mut save_id = None;
            for att in &draft.attachments {
                ui.horizontal(|ui| {
                    ui.monospace(format!("{} ({} bytes)", att.file_name, att.size));
                    if ui.button("Save").clicked() {
                        save_id = Some(att.id.clone());
                    }
                    if ui.button("Detach").clicked() {
                        detach_id = Some(att.id.clone());
                    }
                });
            }
            ui.add(
                egui::TextEdit::singleline(download_path)
                    .hint_text("Download path")
                    .desired_width(f32::INFINITY),
            );
            ui.add(
                egui::TextEdit::singleline(attach_path)
                    .hint_text("File path to attach")
                    .desired_width(f32::INFINITY),
            );
            if ui.button("Attach file").clicked() {
                actions.attach = true;
            }
            actions.save_attachment_id = save_id;
            actions.detach_id = detach_id;
        });

        ui.collapsing("Passkeys", |ui| {
            if draft.passkeys.is_empty() {
                ui.weak("No passkeys stored.");
            }
            for passkey in &draft.passkeys {
                ui.monospace(format!(
                    "{}  |  {}  |  {}",
                    passkey.rp_id, passkey.user_name, passkey.credential_id
                ));
            }
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Save changes").clicked() {
                actions.save = true;
            }
            if !*confirm_delete {
                if ui.button("Delete").clicked() {
                    *confirm_delete = true;
                }
            } else if ui.button("Confirm delete").clicked() {
                actions.delete = true;
            } else if ui.button("Cancel").clicked() {
                *confirm_delete = false;
            }
        });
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
        let folder_options: Vec<(String, String)> = std::iter::once((
            String::new(),
            "No folder".to_string(),
        ))
        .chain(
            self.vault
                .as_ref()
                .map(|v| {
                    v.data()
                        .folders
                        .iter()
                        .map(|f| (f.id.clone(), f.name.clone()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        )
        .collect();
        let collection_options: Vec<(String, String)> = self
            .vault
            .as_ref()
            .map(|v| {
                v.data()
                    .collections
                    .iter()
                    .map(|c| (c.id.clone(), c.name.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let sends: Vec<SendItem> = self
            .vault
            .as_ref()
            .map(|v| v.data().sends.clone())
            .unwrap_or_default();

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
            .max_height(170.0)
            .show(ui, |ui| {
                if items.is_empty() {
                    ui.weak("No items match.");
                }
                for (id, name, username) in &items {
                    let selected_row = self.selected_id.as_deref() == Some(id.as_str());
                    let label = if username.is_empty() {
                        name.clone()
                    } else {
                        format!("{name} - {username}")
                    };
                    if ui.selectable_label(selected_row, label).clicked() {
                        self.select(id);
                    }
                }
            });
        ui.separator();

        let mut actions = MobileActions::default();
        egui::ScrollArea::vertical()
            .id_salt("mobile_detail")
            .show(ui, |ui| {
                if let Some(draft) = self.draft.as_mut() {
                    Self::item_editor_ui(
                        ui,
                        draft,
                        &folder_options,
                        &collection_options,
                        &mut self.show_password,
                        &mut self.confirm_delete,
                        &mut self.folder_new,
                        &mut self.collection_new,
                        &mut self.attach_path,
                        &mut self.download_path,
                        &mut self.field_name,
                        &mut self.field_value,
                        &mut actions,
                    );
                } else {
                    ui.weak("Select an item to view or edit details.");
                }

                ui.separator();
                ui.collapsing("Add item", |ui| {
                    egui::ComboBox::from_id_salt("mobile_new_kind")
                        .selected_text(self.new_kind.label())
                        .show_ui(ui, |ui| {
                            for kind in [
                                ItemKind::Login,
                                ItemKind::SecureNote,
                                ItemKind::Card,
                                ItemKind::Identity,
                                ItemKind::SshKey,
                            ] {
                                ui.selectable_value(&mut self.new_kind, kind, kind.label());
                            }
                        });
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
                    if ui.button("Add item").clicked() {
                        self.add_item();
                    }
                });

                ui.collapsing("Send", |ui| {
                    if sends.is_empty() {
                        ui.weak("No sends in the local vault.");
                    }
                    for send in &sends {
                        ui.horizontal(|ui| {
                            ui.monospace(format!(
                                "{}  [{}]  access={}",
                                send.name,
                                if send.send_type == 1 { "file" } else { "text" },
                                send.access_count
                            ));
                            if ui.button("Delete").clicked() {
                                actions.delete_send_id = Some(send.id.clone());
                            }
                        });
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_name)
                            .hint_text("Send name")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::multiline(&mut self.send_text)
                            .hint_text("Text to share")
                            .desired_width(f32::INFINITY)
                            .desired_rows(2),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_password)
                            .password(true)
                            .hint_text("Password (optional)")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_days)
                            .hint_text("Delete after days (1-31)")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Create text Send").clicked() {
                        self.create_send();
                    }
                    if !self.send_link_out.is_empty() {
                        ui.monospace(&self.send_link_out);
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

        if actions.add_folder {
            self.add_folder();
        }
        if actions.add_collection {
            self.add_collection();
        }
        if actions.attach {
            self.attach_file();
        }
        if let Some(id) = actions.save_attachment_id {
            self.save_attachment(&id);
        }
        if let Some(id) = actions.detach_id {
            self.detach(&id);
        }
        if actions.save {
            self.save_draft();
        }
        if actions.delete {
            self.delete_draft();
        }
        if let Some(id) = actions.delete_send_id {
            self.delete_send_item(&id);
        }
        if let Some(err) = actions.error {
            self.error = Some(err);
        }
    }
}

#[derive(Default)]
struct MobileActions {
    save: bool,
    delete: bool,
    add_folder: bool,
    add_collection: bool,
    attach: bool,
    save_attachment_id: Option<String>,
    detach_id: Option<String>,
    delete_send_id: Option<String>,
    error: Option<String>,
}

impl Drop for MobileApp {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
        self.sync_password.zeroize();
        self.new_password.zeroize();
        self.send_password.zeroize();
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
