use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use vaulty::biometric::{biometric_backend, verify_biometric};
use vaulty::sync::{
    TwoFactorAuth, create_file_send, create_text_send, default_two_factor_provider, delete_send,
    spawn_notifications, sync_with_server_2fa, two_factor_provider_name,
};
use vaulty::two_factor::{duo_token_from_input, webauthn_2fa_assertion};
use vaulty::{
    GeneratorOptions, Item, ItemKind, UnlockedVault, VaultError, add_attachment, attachment_bytes,
    create_vault, default_vault_path, delete_collection, ensure_collection, ensure_folder,
    export_bitwarden_json, folder_name, generate_password, item_matches, record_password_change,
    totp_now, update_collection,
};
use zeroize::Zeroize;

const AUTO_LOCK_AFTER: Duration = Duration::from_secs(300);
const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

const BG: egui::Color32 = egui::Color32::from_rgb(15, 16, 18);
const SURFACE: egui::Color32 = egui::Color32::from_rgb(23, 24, 27);
const SURFACE_2: egui::Color32 = egui::Color32::from_rgb(30, 32, 36);
const SURFACE_3: egui::Color32 = egui::Color32::from_rgb(39, 42, 47);
const INPUT_BG: egui::Color32 = egui::Color32::from_rgb(12, 13, 15);
const BORDER: egui::Color32 = egui::Color32::from_rgb(45, 48, 55);
const BORDER_STRONG: egui::Color32 = egui::Color32::from_rgb(74, 78, 88);
const TEXT: egui::Color32 = egui::Color32::from_rgb(236, 237, 240);
const MUTED: egui::Color32 = egui::Color32::from_rgb(142, 147, 157);
const FAINT: egui::Color32 = egui::Color32::from_rgb(98, 103, 112);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(236, 237, 240);
const ACCENT_TEXT: egui::Color32 = egui::Color32::from_rgb(17, 18, 20);
const SUCCESS: egui::Color32 = egui::Color32::from_rgb(70, 167, 88);
const WARNING: egui::Color32 = egui::Color32::from_rgb(245, 165, 36);

fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../assets/icons/vaulty-128.png");
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => raw
            .chunks_exact(3)
            .flat_map(|px| [px[0], px[1], px[2], 255])
            .collect(),
        _ => return None,
    };
    Some(egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    })
}

fn main() -> eframe::Result {
    let path = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .unwrap_or_else(default_vault_path);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([520.0, 600.0])
        .with_title("Vaulty")
        .with_app_id("io.vaulty.Vaulty");
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Vaulty",
        options,
        Box::new(move |cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(VaultyApp::new(path)))
        }),
    )
}

fn apply_theme(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        let mut v = egui::Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = SURFACE;
        v.extreme_bg_color = INPUT_BG;
        v.faint_bg_color = SURFACE_2;
        v.window_stroke = egui::Stroke::new(1.0, BORDER);
        v.window_corner_radius = egui::CornerRadius::same(14);
        v.menu_corner_radius = egui::CornerRadius::same(12);
        v.weak_text_color = Some(MUTED);
        v.selection.bg_fill = egui::Color32::from_rgb(58, 62, 72);
        v.selection.stroke = egui::Stroke::new(1.0, TEXT);
        v.widgets.noninteractive.bg_fill = SURFACE;
        v.widgets.noninteractive.weak_bg_fill = SURFACE;
        v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, BORDER);
        v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, MUTED);
        v.widgets.inactive.bg_fill = SURFACE_2;
        v.widgets.inactive.weak_bg_fill = SURFACE_2;
        v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, BORDER);
        v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT);
        v.widgets.hovered.bg_fill = SURFACE_3;
        v.widgets.hovered.weak_bg_fill = SURFACE_3;
        v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, BORDER_STRONG);
        v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, TEXT);
        v.widgets.active.bg_fill = SURFACE_3;
        v.widgets.active.weak_bg_fill = SURFACE_3;
        v.widgets.active.bg_stroke = egui::Stroke::new(1.0, TEXT);
        v.widgets.active.fg_stroke = egui::Stroke::new(1.0, TEXT);
        v.widgets.open.bg_fill = SURFACE_3;
        v.widgets.open.weak_bg_fill = SURFACE_3;
        v.widgets.open.bg_stroke = egui::Stroke::new(1.0, BORDER_STRONG);
        v.widgets.open.fg_stroke = egui::Stroke::new(1.0, TEXT);
        style.visuals = v;
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.interact_size = egui::vec2(40.0, 34.0);
        style.spacing.window_margin = egui::Margin::same(16);
        style.spacing.menu_margin = egui::Margin::same(8);
        let mut scroll = egui::style::ScrollStyle::solid();
        scroll.bar_width = 8.0;
        scroll.bar_inner_margin = 2.0;
        scroll.bar_outer_margin = 2.0;
        scroll.handle_min_length = 24.0;
        style.spacing.scroll = scroll;
        style.text_styles = [
            (
                egui::TextStyle::Heading,
                egui::FontId::new(24.0, egui::FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Body,
                egui::FontId::new(14.0, egui::FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Button,
                egui::FontId::new(14.0, egui::FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Small,
                egui::FontId::new(12.0, egui::FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Monospace,
                egui::FontId::new(13.0, egui::FontFamily::Monospace),
            ),
        ]
        .into();
    });
}

fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(SURFACE)
        .stroke(egui::Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::same(18))
        .shadow(egui::epaint::Shadow {
            offset: [0, 6],
            blur: 18,
            spread: 0,
            color: egui::Color32::from_black_alpha(48),
        })
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    card_frame()
        .show(ui, |ui| {
            let width = ui.available_width();
            ui.set_min_width(width);
            add(ui)
        })
        .inner
}

fn primary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(ACCENT_TEXT).strong())
            .fill(ACCENT)
            .stroke(egui::Stroke::NONE)
            .corner_radius(10)
            .min_size(egui::vec2(0.0, 36.0)),
    )
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(TEXT))
            .fill(SURFACE_2)
            .stroke(egui::Stroke::new(1.0, BORDER))
            .corner_radius(10)
            .min_size(egui::vec2(0.0, 34.0)),
    )
}

fn compact_primary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text)
                .size(12.0)
                .strong()
                .color(ACCENT_TEXT),
        )
        .fill(ACCENT)
        .stroke(egui::Stroke::NONE)
        .corner_radius(8)
        .min_size(egui::vec2(0.0, 26.0)),
    )
}

fn danger_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(egui::Color32::from_rgb(255, 145, 150)))
            .fill(egui::Color32::from_rgb(50, 26, 29))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(105, 42, 47)))
            .corner_radius(10)
            .min_size(egui::vec2(0.0, 34.0)),
    )
}

fn tool_toggle(ui: &mut egui::Ui, label: &str, open: bool) -> egui::Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 30.0), egui::Sense::click());
    let p = ui.painter_at(rect);
    let c = egui::pos2(rect.left() + 8.0, rect.center().y);
    let arrow = if open {
        vec![
            c + egui::vec2(-4.5, -2.5),
            c + egui::vec2(4.5, -2.5),
            c + egui::vec2(0.0, 3.5),
        ]
    } else {
        vec![
            c + egui::vec2(-2.5, -4.5),
            c + egui::vec2(3.5, 0.0),
            c + egui::vec2(-2.5, 4.5),
        ]
    };
    p.add(egui::Shape::convex_polygon(
        arrow,
        if response.hovered() { TEXT } else { MUTED },
        egui::Stroke::NONE,
    ));
    p.text(
        egui::pos2(rect.left() + 22.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(13.5),
        TEXT,
    );
    response
}

fn section_heading(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.label(egui::RichText::new(title).size(15.0).strong().color(TEXT));
    if let Some(subtitle) = subtitle {
        ui.label(egui::RichText::new(subtitle).size(12.0).color(MUTED));
    }
    ui.add_space(4.0);
}

fn brand_mark(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let tile = rect.shrink(size * 0.02);
    p.rect_filled(
        tile,
        egui::CornerRadius::same((size * 0.24).round() as u8),
        egui::Color32::from_rgb(27, 27, 27),
    );
    p.rect_stroke(
        tile,
        egui::CornerRadius::same((size * 0.24).round() as u8),
        egui::Stroke::new(1.0, BORDER),
        egui::StrokeKind::Inside,
    );
    let s = size / 512.0;
    let pt = |x: f32, y: f32| rect.min + egui::vec2(x * s, y * s);
    let shield = vec![
        pt(256.0, 44.0),
        pt(412.0, 98.0),
        pt(412.0, 230.0),
        pt(392.0, 310.0),
        pt(340.0, 384.0),
        pt(256.0, 454.0),
        pt(172.0, 384.0),
        pt(120.0, 310.0),
        pt(100.0, 230.0),
        pt(100.0, 98.0),
    ];
    p.add(egui::Shape::convex_polygon(
        shield,
        egui::Color32::from_rgb(230, 230, 230),
        egui::Stroke::NONE,
    ));
    let lock_color = egui::Color32::from_rgb(27, 27, 27);
    let shackle = egui::Rect::from_min_max(pt(176.0, 112.0), pt(336.0, 230.0));
    p.rect_stroke(
        shackle,
        egui::CornerRadius::same((70.0 * s).round() as u8),
        egui::Stroke::new(28.0 * s, lock_color),
        egui::StrokeKind::Middle,
    );
    let body = egui::Rect::from_min_max(pt(164.0, 210.0), pt(348.0, 370.0));
    p.rect_filled(
        body,
        egui::CornerRadius::same((30.0 * s).round() as u8),
        lock_color,
    );
    p.circle_filled(
        pt(256.0, 276.0),
        14.0 * s,
        egui::Color32::from_rgb(230, 230, 230),
    );
}

fn kind_letter(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "L",
        ItemKind::SecureNote => "N",
        ItemKind::Card => "C",
        ItemKind::Identity => "I",
        ItemKind::SshKey => "S",
    }
}

fn kind_color(kind: ItemKind) -> egui::Color32 {
    match kind {
        ItemKind::Login => egui::Color32::from_rgb(139, 160, 255),
        ItemKind::SecureNote => egui::Color32::from_rgb(126, 211, 150),
        ItemKind::Card => egui::Color32::from_rgb(245, 185, 113),
        ItemKind::Identity => egui::Color32::from_rgb(200, 155, 255),
        ItemKind::SshKey => egui::Color32::from_rgb(242, 139, 130),
    }
}

fn kind_badge(ui: &mut egui::Ui, kind: ItemKind) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let color = kind_color(kind);
    p.rect_filled(
        rect,
        egui::CornerRadius::same(10),
        egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28),
    );
    p.rect_stroke(
        rect,
        egui::CornerRadius::same(10),
        egui::Stroke::new(
            1.0,
            egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70),
        ),
        egui::StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        kind_letter(kind),
        egui::FontId::proportional(13.0),
        color,
    );
}

fn status_dot(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.0, color);
}

fn shorten(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn item_card(
    ui: &mut egui::Ui,
    name: &str,
    subtitle: &str,
    folder: &str,
    favorite: bool,
    selected: bool,
    kind: ItemKind,
) -> egui::Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 62.0), egui::Sense::click());
    let hovered = response.hovered();
    let p = ui.painter_at(rect);
    let fill = if selected || hovered {
        SURFACE_3
    } else {
        SURFACE_2
    };
    p.rect(
        rect,
        egui::CornerRadius::same(12),
        fill,
        egui::Stroke::new(1.0, if selected { BORDER_STRONG } else { BORDER }),
        egui::StrokeKind::Inside,
    );
    let badge_rect = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 10.0, rect.center().y - 17.0),
        egui::vec2(34.0, 34.0),
    );
    let color = kind_color(kind);
    p.rect_filled(
        badge_rect,
        egui::CornerRadius::same(10),
        egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28),
    );
    p.rect_stroke(
        badge_rect,
        egui::CornerRadius::same(10),
        egui::Stroke::new(
            1.0,
            egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70),
        ),
        egui::StrokeKind::Inside,
    );
    let initial = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().next().unwrap_or(c))
        .unwrap_or('?');
    let mut initial_buf = [0u8; 4];
    p.text(
        badge_rect.center(),
        egui::Align2::CENTER_CENTER,
        initial.encode_utf8(&mut initial_buf),
        egui::FontId::proportional(13.0),
        color,
    );
    let text_x = rect.left() + 54.0;
    let right_pad = if favorite { 26.0 } else { 12.0 };
    let max_chars = (((rect.right() - right_pad - text_x) / 7.4).floor() as usize).max(8);
    p.text(
        egui::pos2(text_x, rect.center().y - 19.0),
        egui::Align2::LEFT_TOP,
        shorten(name, max_chars),
        egui::FontId::proportional(14.0),
        TEXT,
    );
    let sub = if folder.is_empty() {
        subtitle.to_string()
    } else {
        format!("{subtitle}  ·  {folder}")
    };
    p.text(
        egui::pos2(text_x, rect.center().y + 3.0),
        egui::Align2::LEFT_TOP,
        shorten(&sub, (max_chars as f32 * 1.15) as usize),
        egui::FontId::proportional(12.0),
        MUTED,
    );
    if favorite {
        let c = egui::pos2(rect.right() - 16.0, rect.center().y);
        p.add(egui::Shape::convex_polygon(
            vec![
                c + egui::vec2(0.0, -5.0),
                c + egui::vec2(4.5, 0.0),
                c + egui::vec2(0.0, 5.0),
                c + egui::vec2(-4.5, 0.0),
            ],
            WARNING,
            egui::Stroke::NONE,
        ));
    }
    response
}

fn browser_ui(ui: &mut egui::Ui, state: &mut UnlockedState, scroll_items: bool) {
    ui.add(
        egui::TextEdit::singleline(&mut state.search)
            .hint_text("Search vault...")
            .desired_width(f32::INFINITY),
    );
    ui.add_space(8.0);

    let folder_options: Vec<(String, String)> =
        std::iter::once((String::new(), "All folders".to_string()))
            .chain(
                state
                    .vault
                    .data()
                    .folders
                    .iter()
                    .map(|f| (f.id.clone(), f.name.clone())),
            )
            .collect();
    let coll_options: Vec<(String, String)> =
        std::iter::once((String::new(), "All collections".to_string()))
            .chain(
                state
                    .vault
                    .data()
                    .collections
                    .iter()
                    .map(|c| (c.id.clone(), c.name.clone())),
            )
            .collect();
    let combo_w = ui.available_width();
    let selected_folder_text = folder_options
        .iter()
        .find(|(id, _)| id == &state.folder_filter)
        .map(|(_, n)| n.clone())
        .unwrap_or_else(|| "All folders".to_string());
    egui::ComboBox::from_id_salt("folder_filter")
        .selected_text(selected_folder_text)
        .width(combo_w)
        .show_ui(ui, |ui| {
            for (id, name) in &folder_options {
                ui.selectable_value(&mut state.folder_filter, id.clone(), name);
            }
        });
    if !state.vault.data().collections.is_empty() {
        let selected_coll_text = coll_options
            .iter()
            .find(|(id, _)| id == &state.collection_filter)
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| "All collections".to_string());
        egui::ComboBox::from_id_salt("collection_filter")
            .selected_text(selected_coll_text)
            .width(combo_w)
            .show_ui(ui, |ui| {
                for (id, name) in &coll_options {
                    ui.selectable_value(&mut state.collection_filter, id.clone(), name);
                }
            });
    }
    ui.checkbox(
        &mut state.favorites_only,
        egui::RichText::new("Favorites only")
            .size(12.0)
            .color(MUTED),
    );
    ui.add_space(4.0);

    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.new_folder_name)
                .hint_text("New folder")
                .desired_width((ui.available_width() - 92.0).max(80.0)),
        );
        if secondary_button(ui, "Add folder").clicked() && !state.new_folder_name.trim().is_empty()
        {
            let name = state.new_folder_name.trim().to_string();
            let _ = ensure_folder(state.vault.data_mut(), &name);
            match state.vault.save() {
                Ok(()) => {
                    state.status = format!("Folder '{name}' created");
                    state.new_folder_name.clear();
                    state.error = None;
                }
                Err(e) => state.error = Some(e.to_string()),
            }
        }
    });
    ui.add_space(4.0);

    ui.collapsing("Manage collections", |ui| {
        let collections = state.vault.data().collections.clone();
        if collections.is_empty() {
            ui.weak("No collections yet.");
        }
        for collection in &collections {
            let selected = state.collection_edit_id.as_deref() == Some(collection.id.as_str());
            let org_label = if collection.organization_id.is_empty() {
                "local".to_string()
            } else {
                collection.organization_id.clone()
            };
            let label = format!("{}  [{}]", collection.name, org_label);
            if ui.selectable_label(selected, label).clicked() {
                state.collection_edit_id = Some(collection.id.clone());
                state.collection_edit_name = collection.name.clone();
                state.collection_edit_org = collection.organization_id.clone();
                state.collection_confirm_delete = false;
            }
        }
        if state.collection_edit_id.is_some() {
            ui.add_space(4.0);
            ui.label(egui::RichText::new("Name").size(12.0).color(MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut state.collection_edit_name)
                    .desired_width(f32::INFINITY),
            );
            ui.label(egui::RichText::new("Org id").size(12.0).color(MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut state.collection_edit_org)
                    .hint_text("empty = local")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, "Save").clicked() {
                    state.save_collection_edit();
                }
                if danger_button(ui, "Delete").clicked() {
                    state.collection_confirm_delete = true;
                }
                if secondary_button(ui, "Close").clicked() {
                    state.collection_edit_id = None;
                    state.collection_edit_name.clear();
                    state.collection_edit_org.clear();
                    state.collection_confirm_delete = false;
                }
            });
            if state.collection_confirm_delete {
                ui.colored_label(
                    WARNING,
                    "Delete this collection and remove it from all items?",
                );
                ui.horizontal(|ui| {
                    if danger_button(ui, "Confirm delete").clicked() {
                        state.delete_collection_edit();
                    }
                    if secondary_button(ui, "Cancel").clicked() {
                        state.collection_confirm_delete = false;
                    }
                });
            }
        }
        ui.separator();
        ui.label(
            egui::RichText::new("New collection")
                .size(12.0)
                .color(MUTED),
        );
        ui.add(
            egui::TextEdit::singleline(&mut state.new_collection_name)
                .hint_text("Name")
                .desired_width(f32::INFINITY),
        );
        ui.add(
            egui::TextEdit::singleline(&mut state.new_collection_org)
                .hint_text("Org id (optional)")
                .desired_width(f32::INFINITY),
        );
        if primary_button(ui, "Add collection").clicked() {
            state.add_collection_from_fields();
        }
    });
    ui.add_space(6.0);
    ui.separator();
    ui.add_space(6.0);

    let rows: Vec<(String, String, String, String, bool, ItemKind)> = state
        .vault
        .data()
        .items
        .iter()
        .filter(|item| {
            (state.search.trim().is_empty() || item_matches(item, &state.search))
                && (state.folder_filter.is_empty() || item.folder_id == state.folder_filter)
                && (state.collection_filter.is_empty()
                    || item
                        .collection_ids
                        .iter()
                        .any(|c| c == &state.collection_filter))
                && (!state.favorites_only || item.favorite)
        })
        .map(|item| {
            let subtitle = if !item.username.is_empty() {
                item.username.clone()
            } else if item.kind == ItemKind::Card {
                item.card.brand.clone()
            } else if item.kind == ItemKind::Identity {
                format!("{} {}", item.identity.first_name, item.identity.last_name)
                    .trim()
                    .to_string()
            } else if !item.url.is_empty() {
                item.url.clone()
            } else {
                item.kind.label().to_string()
            };
            (
                item.id.clone(),
                item.name.clone(),
                subtitle,
                folder_name(state.vault.data(), &item.folder_id),
                item.favorite,
                item.kind,
            )
        })
        .collect();
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!(
                "{} item{}",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            ))
            .size(12.0)
            .color(MUTED),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if compact_primary_button(ui, "+ Add").clicked() {
                state.add_item_open = true;
            }
        });
    });
    if rows.is_empty() {
        ui.add_space(10.0);
        ui.weak(if state.vault.data().items.is_empty() {
            "No items yet."
        } else {
            "No items match these filters."
        });
    }
    let draw_items = |ui: &mut egui::Ui| {
        for (id, name, subtitle, folder, fav, kind) in rows {
            let selected = state.selected_id.as_deref() == Some(id.as_str());
            if item_card(ui, &name, &subtitle, &folder, fav, selected, kind).clicked() {
                state.select(&id);
            }
            ui.add_space(4.0);
        }
    };
    if scroll_items {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, draw_items);
    } else {
        draw_items(ui);
    }
}

struct LockedState {
    password: String,
    confirm: String,
    show_password: bool,
    creating: bool,
    error: Option<String>,
    remember_keychain: bool,
    has_keychain: bool,
}

impl LockedState {
    fn new(creating: bool, has_keychain: bool) -> Self {
        Self {
            password: String::new(),
            confirm: String::new(),
            show_password: false,
            creating,
            error: None,
            remember_keychain: false,
            has_keychain,
        }
    }
}

fn keychain_entry(path: &std::path::Path) -> Result<keyring::Entry, keyring::Error> {
    keyring::Entry::new("vaulty", &path.display().to_string())
}

fn keychain_get(path: &std::path::Path) -> Option<String> {
    keychain_entry(path)
        .ok()
        .and_then(|e| e.get_password().ok())
        .filter(|p| !p.is_empty())
}

fn keychain_set(path: &std::path::Path, password: &str) -> Result<(), String> {
    keychain_entry(path)
        .map_err(|e| e.to_string())?
        .set_password(password)
        .map_err(|e| e.to_string())
}

fn keychain_delete(path: &std::path::Path) -> Result<(), String> {
    let entry = keychain_entry(path).map_err(|e| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

struct UnlockedState {
    path: PathBuf,
    vault: UnlockedVault,
    search: String,
    folder_filter: String,
    collection_filter: String,
    new_collection_name: String,
    new_collection_org: String,
    collection_edit_id: Option<String>,
    collection_edit_name: String,
    collection_edit_org: String,
    collection_confirm_delete: bool,
    favorites_only: bool,
    attach_path: String,
    download_path: String,
    selected_id: Option<String>,
    draft: Option<Item>,
    show_password: bool,
    status: String,
    error: Option<String>,
    last_activity: Instant,
    confirm_delete: bool,
    add_item_open: bool,
    new_kind: ItemKind,
    new_name: String,
    new_username: String,
    new_password: String,
    new_url: String,
    new_folder: String,
    new_folder_name: String,
    new_field_name: String,
    new_field_value: String,
    new_field_hidden: bool,
    sync_server: String,
    sync_email: String,
    sync_password: String,
    sync_two_factor: String,
    sync_two_factor_providers: Vec<i32>,
    sync_two_factor_data: Option<serde_json::Value>,
    sync_two_factor_device: Option<String>,
    sync_two_factor_provider: Option<i32>,
    sync_duo_redirect: String,
    auto_sync: bool,
    auto_sync_rx: Option<Receiver<()>>,
    auto_sync_stop: Option<Arc<AtomicBool>>,
    send_name: String,
    send_text: String,
    send_notes: String,
    send_password: String,
    send_max_access: String,
    send_days: String,
    send_file_path: String,
    import_path: String,
    export_path: String,
    new_master: String,
    confirm_master: String,
    update_repo: String,
    show_updates: bool,
    update_info: Option<vaulty::update::UpdateInfo>,
    update_rx: Option<Receiver<UpdateMsg>>,
    update_busy: bool,
    update_message: String,
    update_error: Option<String>,
    update_auto_checked: bool,
}

enum UpdateMsg {
    Checked(Result<vaulty::update::UpdateInfo, String>),
    Installed(Result<vaulty::update::InstallOutcome, String>),
}

impl Drop for LockedState {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
    }
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        if let Some(stop) = &self.auto_sync_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.sync_password.zeroize();
        self.send_password.zeroize();
        self.new_password.zeroize();
        self.new_master.zeroize();
        self.confirm_master.zeroize();
    }
}

impl UnlockedState {
    fn perform_sync_with(
        &mut self,
        two_factor: Option<TwoFactorAuth>,
    ) -> Result<vaulty::sync::SyncReport, VaultError> {
        let server = self.sync_server.trim().to_string();
        let email = self.sync_email.trim().to_string();
        let password = self.sync_password.clone();
        sync_with_server_2fa(
            self.vault.data_mut(),
            &server,
            &email,
            &password,
            true,
            two_factor.as_ref(),
        )
    }

    fn apply_sync_result(&mut self, result: Result<vaulty::sync::SyncReport, VaultError>) {
        match result {
            Ok(report) => match self.vault.save() {
                Ok(()) => {
                    self.error = None;
                    if !self.auto_sync {
                        self.sync_password.clear();
                    }
                    self.sync_two_factor.clear();
                    self.sync_two_factor_providers.clear();
                    self.sync_two_factor_data = None;
                    self.sync_two_factor_device = None;
                    self.sync_two_factor_provider = None;
                    self.sync_duo_redirect.clear();
                    self.status = format!(
                        "Sync: {} added, {} updated, {} unchanged, {} pushed, {} deleted, {} conflict(s)",
                        report.added,
                        report.updated,
                        report.unchanged,
                        report.pushed,
                        report.deleted,
                        report.conflicts
                    );
                    self.reload_draft();
                    self.last_activity = Instant::now();
                }
                Err(e) => self.error = Some(e.to_string()),
            },
            Err(VaultError::TwoFactorRequired {
                providers,
                data,
                device_identifier,
            }) => {
                self.sync_two_factor_providers = providers.clone();
                self.sync_two_factor_data = data;
                self.sync_two_factor_device = device_identifier;
                if !self
                    .sync_two_factor_provider
                    .is_some_and(|p| providers.contains(&p))
                {
                    self.sync_two_factor_provider = default_two_factor_provider(&providers);
                }
                let names = providers
                    .iter()
                    .map(|p| format!("{p}: {}", two_factor_provider_name(*p)))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.error = Some(format!(
                    "2FA required ({names}). Use the provider controls below and click Sync again."
                ));
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn new(path: PathBuf, vault: UnlockedVault) -> Self {
        let (sync_server, sync_email) = vault
            .data()
            .server
            .as_ref()
            .map(|s| (s.url.clone(), s.email.clone()))
            .unwrap_or_default();
        let mut update_repo = std::env::var("VAULTY_UPDATE_REPO").unwrap_or_default();
        if update_repo.trim().is_empty()
            && let Some(repo) = option_env!("VAULTY_UPDATE_REPO")
        {
            update_repo = repo.to_string();
        }
        if update_repo.trim().is_empty() {
            update_repo = vaulty::update::DEFAULT_UPDATE_REPO.to_string();
        }
        Self {
            path,
            vault,
            search: String::new(),
            folder_filter: String::new(),
            collection_filter: String::new(),
            new_collection_name: String::new(),
            new_collection_org: String::new(),
            collection_edit_id: None,
            collection_edit_name: String::new(),
            collection_edit_org: String::new(),
            collection_confirm_delete: false,
            favorites_only: false,
            attach_path: String::new(),
            download_path: String::new(),
            selected_id: None,
            draft: None,
            show_password: false,
            status: String::new(),
            error: None,
            last_activity: Instant::now(),
            confirm_delete: false,
            add_item_open: false,
            new_kind: ItemKind::Login,
            new_name: String::new(),
            new_username: String::new(),
            new_password: String::new(),
            new_url: String::new(),
            new_folder: String::new(),
            new_folder_name: String::new(),
            new_field_name: String::new(),
            new_field_value: String::new(),
            new_field_hidden: false,
            sync_server,
            sync_email,
            sync_password: String::new(),
            sync_two_factor: String::new(),
            sync_two_factor_providers: Vec::new(),
            sync_two_factor_data: None,
            sync_two_factor_device: None,
            sync_two_factor_provider: None,
            sync_duo_redirect: String::new(),
            auto_sync: false,
            auto_sync_rx: None,
            auto_sync_stop: None,
            send_name: String::new(),
            send_text: String::new(),
            send_notes: String::new(),
            send_password: String::new(),
            send_max_access: String::new(),
            send_days: "7".to_string(),
            send_file_path: String::new(),
            import_path: String::new(),
            export_path: String::new(),
            new_master: String::new(),
            confirm_master: String::new(),
            update_repo,
            show_updates: false,
            update_info: None,
            update_rx: None,
            update_busy: false,
            update_message: String::new(),
            update_error: None,
            update_auto_checked: false,
        }
    }

    fn select(&mut self, id: &str) {
        self.selected_id = Some(id.to_string());
        self.draft = self.vault.data().items.iter().find(|i| i.id == id).cloned();
        self.show_password = false;
        self.confirm_delete = false;
        self.error = None;
        self.last_activity = Instant::now();
    }

    fn reload_draft(&mut self) {
        if let Some(id) = self.selected_id.clone() {
            self.draft = self.vault.data().items.iter().find(|i| i.id == id).cloned();
            if self.draft.is_none() {
                self.selected_id = None;
            }
        }
    }

    fn save_draft(&mut self) -> bool {
        let Some(mut draft) = self.draft.clone() else {
            return false;
        };
        if draft.name.trim().is_empty() {
            self.error = Some("Name cannot be empty.".to_string());
            return false;
        }
        let old_password = self
            .vault
            .data()
            .items
            .iter()
            .find(|i| i.id == draft.id)
            .map(|i| i.password.clone());
        if let Some(old) = old_password
            && draft.password != old
        {
            record_password_change(&mut draft, &old);
        }
        let old_attachments: Vec<vaulty::Attachment> = self
            .vault
            .data()
            .items
            .iter()
            .find(|i| i.id == draft.id)
            .map(|i| i.attachments.clone())
            .unwrap_or_default();
        for old in &old_attachments {
            if !old.server_id.is_empty()
                && !draft
                    .attachments
                    .iter()
                    .any(|a| a.server_id == old.server_id)
            {
                self.vault
                    .data_mut()
                    .deleted_attachments
                    .push(vaulty::DeletedAttachment {
                        cipher_id: draft.id.clone(),
                        attachment_id: old.server_id.clone(),
                    });
            }
        }
        if let Some(existing) = self
            .vault
            .data_mut()
            .items
            .iter_mut()
            .find(|i| i.id == draft.id)
        {
            *existing = draft.clone();
        } else {
            self.vault.data_mut().items.push(draft.clone());
        }
        match self.vault.save() {
            Ok(()) => {
                self.error = None;
                self.status = format!("Saved '{}'", draft.name);
                self.draft = Some(draft);
                self.last_activity = Instant::now();
                true
            }
            Err(e) => {
                self.error = Some(e.to_string());
                false
            }
        }
    }

    fn persist(&mut self, status: String) -> bool {
        match self.vault.save() {
            Ok(()) => {
                self.error = None;
                self.status = status;
                self.last_activity = Instant::now();
                true
            }
            Err(e) => {
                self.error = Some(e.to_string());
                false
            }
        }
    }

    fn add_collection_from_fields(&mut self) {
        let name = self.new_collection_name.trim().to_string();
        if name.is_empty() {
            self.error = Some("Collection name cannot be empty.".to_string());
            return;
        }
        let org = self.new_collection_org.trim().to_string();
        let id = ensure_collection(self.vault.data_mut(), &name, &org);
        if id.is_empty() {
            self.error = Some("Collection name cannot be empty.".to_string());
            return;
        }
        if self.persist(format!("Collection '{name}' created")) {
            self.new_collection_name.clear();
            self.new_collection_org.clear();
        }
    }

    fn save_collection_edit(&mut self) {
        let Some(id) = self.collection_edit_id.clone() else {
            return;
        };
        match update_collection(
            self.vault.data_mut(),
            &id,
            &self.collection_edit_name,
            &self.collection_edit_org,
        ) {
            Ok(()) => {
                let name = self.collection_edit_name.trim().to_string();
                if self.persist(format!("Collection '{name}' updated")) {
                    self.collection_edit_name = name;
                }
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn delete_collection_edit(&mut self) {
        let Some(id) = self.collection_edit_id.clone() else {
            return;
        };
        match delete_collection(self.vault.data_mut(), &id) {
            Ok(removed) => {
                if self.collection_filter == id {
                    self.collection_filter.clear();
                }
                if let Some(draft) = self.draft.as_mut() {
                    draft.collection_ids.retain(|c| c != &id);
                }
                if self.persist(format!("Collection '{}' deleted", removed.name)) {
                    self.collection_edit_id = None;
                    self.collection_edit_name.clear();
                    self.collection_edit_org.clear();
                }
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn start_update_check(&mut self) {
        if self.update_busy {
            return;
        }
        let repo = self.update_repo.trim().to_string();
        if repo.is_empty() {
            self.update_error = Some("Update repository is not configured.".to_string());
            return;
        }
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let result = vaulty::update::check_for_update(&repo).map_err(|e| e.to_string());
            let _ = tx.send(UpdateMsg::Checked(result));
        });
        self.update_rx = Some(rx);
        self.update_busy = true;
        self.update_error = None;
        self.update_message = "Checking for updates...".to_string();
    }

    fn start_update_install(&mut self) {
        if self.update_busy {
            return;
        }
        let Some(info) = self.update_info.clone() else {
            self.update_error = Some("Check for updates first.".to_string());
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let result = vaulty::update::install_update(&info).map_err(|e| e.to_string());
            let _ = tx.send(UpdateMsg::Installed(result));
        });
        self.update_rx = Some(rx);
        self.update_busy = true;
        self.update_error = None;
        self.update_message = "Downloading update...".to_string();
    }
}

enum Screen {
    Locked(LockedState),
    Unlocked(Box<UnlockedState>),
}

struct VaultyApp {
    path: PathBuf,
    screen: Screen,
}

impl VaultyApp {
    fn new(path: PathBuf) -> Self {
        let creating = !path.exists();
        let has_keychain = !creating && keychain_get(&path).is_some();
        Self {
            path,
            screen: Screen::Locked(LockedState::new(creating, has_keychain)),
        }
    }
}

fn copy_with_autoclear(ctx: &egui::Context, text: String, status: &mut String, label: &str) {
    ctx.copy_text(text.clone());
    let expected = text;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR_AFTER);
        if let Ok(mut cb) = arboard::Clipboard::new()
            && let Ok(current) = cb.get_text()
            && current == expected
        {
            let _ = cb.clear();
        }
    });
    *status = format!("Copied {label} (clipboard clears in 30s)");
}

fn build_gui_two_factor(state: &UnlockedState) -> Result<Option<TwoFactorAuth>, VaultError> {
    let providers = &state.sync_two_factor_providers;
    if providers.is_empty() {
        let code = state.sync_two_factor.trim().to_string();
        if code.is_empty() {
            return Ok(None);
        }
        return Ok(Some(TwoFactorAuth {
            provider: 0,
            token: code,
            device_identifier: None,
        }));
    }
    let provider = state
        .sync_two_factor_provider
        .or_else(|| default_two_factor_provider(providers))
        .unwrap_or(0);
    let provider_data = state
        .sync_two_factor_data
        .as_ref()
        .and_then(|d| d.get(provider.to_string()));
    let token = match provider {
        7 => {
            let options = provider_data.ok_or_else(|| {
                VaultError::InvalidInput(
                    "server did not provide WebAuthn challenge options".to_string(),
                )
            })?;
            webauthn_2fa_assertion(options, state.sync_server.trim())?
        }
        2 | 6 => duo_token_from_input(&state.sync_duo_redirect)?,
        _ => {
            let code = state.sync_two_factor.trim().to_string();
            if code.is_empty() {
                return Err(VaultError::InvalidInput(
                    "enter the two-factor code first".to_string(),
                ));
            }
            code
        }
    };
    Ok(Some(TwoFactorAuth {
        provider,
        token,
        device_identifier: state.sync_two_factor_device.clone(),
    }))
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

fn gui_two_factor(state: &UnlockedState, code: &str) -> Option<TwoFactorAuth> {
    let code = code.trim();
    if code.is_empty() {
        None
    } else {
        let provider = if state.sync_two_factor_providers.is_empty() {
            0
        } else {
            default_two_factor_provider(&state.sync_two_factor_providers).unwrap_or(0)
        };
        Some(TwoFactorAuth {
            provider,
            token: code.to_string(),
            device_identifier: None,
        })
    }
}

fn handle_send_result(
    state: &mut UnlockedState,
    result: Result<vaulty::SendItem, VaultError>,
    success_msg: &str,
) {
    match result {
        Ok(send) => {
            state.vault.data_mut().sends.push(send);
            match state.vault.save() {
                Ok(()) => {
                    state.error = None;
                    state.status = success_msg.to_string();
                    state.sync_two_factor.clear();
                    state.sync_two_factor_providers.clear();
                }
                Err(e) => state.error = Some(e.to_string()),
            }
        }
        Err(VaultError::TwoFactorRequired { providers, .. }) => {
            state.sync_two_factor_providers = providers;
            state.error = Some(
                "2FA required for Send. Enter the code in the Sync section and try again."
                    .to_string(),
            );
        }
        Err(e) => state.error = Some(e.to_string()),
    }
}

fn kind_combo(ui: &mut egui::Ui, id: &str, kind: &mut ItemKind) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(kind.label())
        .show_ui(ui, |ui| {
            for k in [
                ItemKind::Login,
                ItemKind::SecureNote,
                ItemKind::Card,
                ItemKind::Identity,
                ItemKind::SshKey,
            ] {
                ui.selectable_value(kind, k, k.label());
            }
        });
}

impl eframe::App for VaultyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut unlock_with: Option<UnlockedVault> = None;
        let mut lock_now = false;

        let Self { path, screen } = self;
        match screen {
            Screen::Locked(state) => {
                let enter_pressed = ctx.input(|i| {
                    i.events.iter().any(|e| {
                        matches!(
                            e,
                            egui::Event::Key {
                                key: egui::Key::Enter,
                                pressed: true,
                                ..
                            }
                        )
                    })
                });
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::NONE
                            .fill(BG)
                            .inner_margin(egui::Margin::symmetric(20, 20)),
                    )
                    .show(ui, |ui| {
                        let avail = ui.available_size();
                        ui.allocate_ui_with_layout(
                            egui::vec2(avail.x, avail.y),
                            egui::Layout::top_down(egui::Align::Center),
                            |ui| {
                                ui.add_space((avail.y * 0.08).clamp(20.0, 84.0));
                                let card_w = (avail.x - 28.0).clamp(300.0, 420.0);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(card_w, 0.0),
                                    egui::Layout::top_down(egui::Align::Center),
                                    |ui| {
                                        brand_mark(ui, 56.0);
                                        ui.add_space(12.0);
                                        ui.label(
                                            egui::RichText::new(if state.creating {
                                                "Create your vault"
                                            } else {
                                                "Welcome back"
                                            })
                                            .size(26.0)
                                            .strong()
                                            .color(TEXT),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                "Encrypted vault on this computer",
                                            )
                                            .size(13.0)
                                            .color(MUTED),
                                        );
                                        ui.add_space(18.0);
                                        let mut clicked = false;
                                        card_frame()
                                            .inner_margin(egui::Margin::same(22))
                                            .show(ui, |ui| {
                                                ui.set_width(card_w - 44.0);
                                                ui.with_layout(
                                                    egui::Layout::top_down(egui::Align::LEFT),
                                                    |ui| {
                                                ui.label(
                                                    egui::RichText::new("Master password")
                                                        .size(12.0)
                                                        .color(MUTED),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut state.password)
                                                        .password(!state.show_password)
                                                        .hint_text("Enter master password")
                                                        .desired_width(f32::INFINITY),
                                                );
                                                if state.creating {
                                                    ui.add_space(8.0);
                                                    ui.label(
                                                        egui::RichText::new(
                                                            "Confirm master password",
                                                        )
                                                        .size(12.0)
                                                        .color(MUTED),
                                                    );
                                                    ui.add(
                                                        egui::TextEdit::singleline(
                                                            &mut state.confirm,
                                                        )
                                                        .password(!state.show_password)
                                                        .hint_text("Repeat master password")
                                                        .desired_width(f32::INFINITY),
                                                    );
                                                }
                                                ui.add_space(6.0);
                                                ui.checkbox(
                                                    &mut state.show_password,
                                                    egui::RichText::new("Show password")
                                                        .size(12.0)
                                                        .color(MUTED),
                                                );
                                                ui.add_space(8.0);
                                                ui.checkbox(
                                                    &mut state.remember_keychain,
                                                    egui::RichText::new(
                                                        "Remember in system keychain",
                                                    )
                                                    .size(12.0)
                                                    .color(MUTED),
                                                );
                                                ui.add_space(8.0);
                                                let label = if state.creating {
                                                    "Create vault"
                                                } else {
                                                    "Unlock vault"
                                                };
                                                clicked = ui
                                                    .add_sized(
                                                        [ui.available_width(), 38.0],
                                                        egui::Button::new(
                                                            egui::RichText::new(label)
                                                                .color(ACCENT_TEXT)
                                                                .strong(),
                                                        )
                                                        .fill(ACCENT)
                                                        .stroke(egui::Stroke::NONE)
                                                        .corner_radius(10),
                                                    )
                                                    .clicked();
                                                if !state.creating && state.has_keychain {
                                                    ui.add_space(8.0);
                                                    if ui
                                                        .add_sized(
                                                            [ui.available_width(), 34.0],
                                                            egui::Button::new(
                                                                egui::RichText::new(
                                                                    "Unlock with system keychain",
                                                                )
                                                                .color(TEXT),
                                                            )
                                                            .fill(SURFACE_2)
                                                            .stroke(egui::Stroke::new(
                                                                1.0, BORDER,
                                                            ))
                                                            .corner_radius(10),
                                                        )
                                                        .clicked()
                                                    {
                                                        match keychain_get(path) {
                                                            Some(mut pw) => {
                                                                let result =
                                                                    UnlockedVault::open(path, &pw);
                                                                pw.zeroize();
                                                                match result {
                                                                    Ok(vault) => {
                                                                        state.error = None;
                                                                        unlock_with = Some(vault);
                                                                    }
                                                                    Err(e) => {
                                                                        state.error =
                                                                            Some(e.to_string())
                                                                    }
                                                                }
                                                            }
                                                            None => {
                                                                state.has_keychain = false;
                                                                state.error = Some(
                                                                    "No saved password in the system keychain."
                                                                        .to_string(),
                                                                );
                                                            }
                                                        }
                                                    }
                                                    ui.add_space(4.0);
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                egui::RichText::new(
                                                                    "Forget keychain password",
                                                                )
                                                                .size(12.0)
                                                                .color(MUTED),
                                                            )
                                                            .fill(egui::Color32::TRANSPARENT)
                                                            .stroke(egui::Stroke::NONE),
                                                        )
                                                        .clicked()
                                                    {
                                                        match keychain_delete(path) {
                                                            Ok(()) => {
                                                                state.has_keychain = false;
                                                                state.error = None;
                                                            }
                                                            Err(e) => {
                                                                state.error = Some(e.to_string())
                                                            }
                                                        }
                                                    }
                                                    if let Some(backend) = biometric_backend() {
                                                        ui.add_space(6.0);
                                                        ui.label(
                                                            egui::RichText::new(format!(
                                                                "Biometric backend: {backend}"
                                                            ))
                                                            .size(11.0)
                                                            .color(FAINT),
                                                        );
                                                        if ui
                                                            .add_sized(
                                                                [ui.available_width(), 34.0],
                                                                egui::Button::new(
                                                                    egui::RichText::new(
                                                                        "Unlock with biometrics",
                                                                    )
                                                                    .color(TEXT),
                                                                )
                                                                .fill(SURFACE_2)
                                                                .stroke(egui::Stroke::new(
                                                                    1.0, BORDER,
                                                                ))
                                                                .corner_radius(10),
                                                            )
                                                            .clicked()
                                                        {
                                                            match verify_biometric("Unlock Vaulty")
                                                            {
                                                                Ok(()) => {
                                                                    match keychain_get(path) {
                                                                        Some(mut pw) => {
                                                                            let result =
                                                                                UnlockedVault::open(
                                                                                    path, &pw,
                                                                                );
                                                                            pw.zeroize();
                                                                            match result {
                                                                                Ok(vault) => {
                                                                                    state.error =
                                                                                        None;
                                                                                    unlock_with =
                                                                                        Some(vault);
                                                                                }
                                                                                Err(e) => {
                                                                                    state.error = Some(
                                                                                        e.to_string(),
                                                                                    )
                                                                                }
                                                                            }
                                                                        }
                                                                        None => {
                                                                            state.has_keychain =
                                                                                false;
                                                                            state.error = Some(
                                                                                "No saved password in the system keychain."
                                                                                    .to_string(),
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                                Err(e) => {
                                                                    state.error =
                                                                        Some(e.to_string())
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                if let Some(err) = &state.error {
                                                    ui.add_space(12.0);
                                                    egui::Frame::NONE
                                                        .fill(egui::Color32::from_rgb(45, 22, 25))
                                                        .stroke(egui::Stroke::new(
                                                            1.0,
                                                            egui::Color32::from_rgb(104, 42, 47),
                                                        ))
                                                        .corner_radius(10)
                                                        .inner_margin(egui::Margin::same(10))
                                                        .show(ui, |ui| {
                                                            ui.label(
                                                                egui::RichText::new(err)
                                                                    .size(12.0)
                                                                    .color(egui::Color32::from_rgb(
                                                                        255, 150, 155,
                                                                    )),
                                                            );
                                                        });
                                                }
                                                    },
                                                );
                                            });
                                        if clicked || enter_pressed {
                                            if state.creating {
                                                if state.password.len() < 8 {
                                                    state.error = Some(
                                                        "Master password must be at least 8 characters."
                                                            .to_string(),
                                                    );
                                                } else if state.password != state.confirm {
                                                    state.error = Some(
                                                        "Passwords do not match.".to_string(),
                                                    );
                                                } else {
                                                    let mut pw = state.password.clone();
                                                    let result = create_vault(path, &pw)
                                                        .and_then(|_| UnlockedVault::open(path, &pw));
                                                    match result {
                                                        Ok(vault) => {
                                                            if state.remember_keychain {
                                                                match keychain_set(path, &pw) {
                                                                    Ok(()) => {
                                                                        state.has_keychain = true
                                                                    }
                                                                    Err(e) => {
                                                                        state.error = Some(format!(
                                                                            "Vault created, but system keychain failed: {e}"
                                                                        ))
                                                                    }
                                                                }
                                                            }
                                                            pw.zeroize();
                                                            state.password.zeroize();
                                                            state.confirm.zeroize();
                                                            unlock_with = Some(vault);
                                                        }
                                                        Err(e) => {
                                                            pw.zeroize();
                                                            state.error = Some(e.to_string());
                                                        }
                                                    }
                                                }
                                            } else {
                                                let mut pw = state.password.clone();
                                                match UnlockedVault::open(path, &pw) {
                                                    Ok(vault) => {
                                                        if state.remember_keychain {
                                                            match keychain_set(path, &pw) {
                                                                Ok(()) => {
                                                                    state.has_keychain = true
                                                                }
                                                                Err(e) => {
                                                                    state.error = Some(format!(
                                                                        "Unlocked, but system keychain failed: {e}"
                                                                    ))
                                                                }
                                                            }
                                                        }
                                                        pw.zeroize();
                                                        state.password.zeroize();
                                                        unlock_with = Some(vault);
                                                    }
                                                    Err(e) => {
                                                        pw.zeroize();
                                                        state.error = Some(e.to_string());
                                                    }
                                                }
                                            }
                                        }
                                        ui.add_space(12.0);
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Vault file: {}",
                                                path.display()
                                            ))
                                            .size(11.0)
                                            .color(FAINT),
                                        );
                                    },
                                );
                            },
                        );
                    });
            }
            Screen::Unlocked(state) => {
                if ctx.input(|i| {
                    i.pointer.any_click()
                        || i.events.iter().any(|e| {
                            matches!(
                                e,
                                egui::Event::Text(_)
                                    | egui::Event::Key { .. }
                                    | egui::Event::PointerButton { .. }
                            )
                        })
                }) {
                    state.last_activity = Instant::now();
                }
                if state.last_activity.elapsed() >= AUTO_LOCK_AFTER {
                    lock_now = true;
                }
                let mut auto_event = false;
                if let Some(rx) = &state.auto_sync_rx {
                    while rx.try_recv().is_ok() {
                        auto_event = true;
                    }
                }
                if auto_event && state.auto_sync && !state.sync_password.is_empty() {
                    let server = state.sync_server.trim().to_string();
                    let email = state.sync_email.trim().to_string();
                    let mut password = state.sync_password.clone();
                    let result = sync_with_server_2fa(
                        state.vault.data_mut(),
                        &server,
                        &email,
                        &password,
                        true,
                        None,
                    );
                    password.zeroize();
                    match result {
                        Ok(report) => match state.vault.save() {
                            Ok(()) => {
                                state.error = None;
                                state.status = format!(
                                    "Auto-sync: {} added, {} updated, {} unchanged, {} pushed, {} deleted, {} conflict(s)",
                                    report.added,
                                    report.updated,
                                    report.unchanged,
                                    report.pushed,
                                    report.deleted,
                                    report.conflicts
                                );
                                state.reload_draft();
                            }
                            Err(e) => state.error = Some(e.to_string()),
                        },
                        Err(e) => state.error = Some(format!("Auto-sync failed: {e}")),
                    }
                }

                let mut update_msgs = Vec::new();
                if let Some(rx) = &state.update_rx {
                    while let Ok(msg) = rx.try_recv() {
                        update_msgs.push(msg);
                    }
                }
                for msg in update_msgs {
                    match msg {
                        UpdateMsg::Checked(Ok(info)) => {
                            state.update_busy = false;
                            state.update_rx = None;
                            state.update_error = None;
                            state.update_message = if info.update_available {
                                format!("Update available: v{}", info.latest_version)
                            } else {
                                format!("Vaulty is up to date (v{}).", info.current_version)
                            };
                            state.update_info = Some(info);
                        }
                        UpdateMsg::Checked(Err(e)) => {
                            state.update_busy = false;
                            state.update_rx = None;
                            state.update_error = Some(e);
                            state.update_message.clear();
                        }
                        UpdateMsg::Installed(Ok(outcome)) => {
                            state.update_busy = false;
                            state.update_rx = None;
                            let close = match outcome {
                                vaulty::update::InstallOutcome::Restarted(message)
                                | vaulty::update::InstallOutcome::InstallerLaunched(message) => {
                                    state.update_message = message;
                                    true
                                }
                                vaulty::update::InstallOutcome::Downloaded(message) => {
                                    state.update_message = message;
                                    false
                                }
                            };
                            if close {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        UpdateMsg::Installed(Err(e)) => {
                            state.update_busy = false;
                            state.update_rx = None;
                            state.update_error = Some(e);
                            state.update_message.clear();
                        }
                    }
                }
                if !state.update_auto_checked {
                    state.update_auto_checked = true;
                    if !state.update_repo.trim().is_empty() {
                        state.start_update_check();
                    }
                }

                let compact = ctx.content_rect().width() < 860.0;
                let field_width = (ctx.content_rect().width()
                    - if compact { 300.0 } else { 460.0 })
                .clamp(140.0, 520.0);
                let half_width = ((field_width - 10.0) / 2.0).max(80.0);

                egui::Panel::top("top")
                    .frame(
                        egui::Frame::NONE
                            .fill(BG)
                            .inner_margin(egui::Margin {
                                left: 20,
                                right: 20,
                                top: 12,
                                bottom: 12,
                            })
                            .stroke(egui::Stroke::new(1.0, BORDER)),
                    )
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            brand_mark(ui, 32.0);
                            ui.add_space(2.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new("Vaulty")
                                        .size(17.0)
                                        .strong()
                                        .color(TEXT),
                                );
                                ui.label(
                                    egui::RichText::new("Local encrypted vault")
                                        .size(10.0)
                                        .color(MUTED),
                                );
                            });
                            if compact && state.draft.is_some() {
                                ui.add_space(8.0);
                                if secondary_button(ui, "Back").clicked() {
                                    state.selected_id = None;
                                    state.draft = None;
                                    state.confirm_delete = false;
                                }
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if secondary_button(ui, "Lock").clicked() {
                                        lock_now = true;
                                    }
                                    ui.add_space(4.0);
                                    let update_label = if state
                                        .update_info
                                        .as_ref()
                                        .is_some_and(|info| info.update_available)
                                    {
                                        "Update available"
                                    } else {
                                        "Updates"
                                    };
                                    if secondary_button(ui, update_label).clicked() {
                                        state.show_updates = true;
                                    }
                                    ui.add_space(4.0);
                                    egui::Frame::NONE
                                        .fill(SURFACE)
                                        .stroke(egui::Stroke::new(1.0, BORDER))
                                        .corner_radius(egui::CornerRadius::same(20))
                                        .inner_margin(egui::Margin::symmetric(10, 5))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                status_dot(ui, SUCCESS);
                                                ui.label(
                                                    egui::RichText::new("Encrypted")
                                                        .size(11.0)
                                                        .color(MUTED),
                                                );
                                            });
                                        });
                                    if !compact {
                                        ui.add_space(4.0);
                                        if primary_button(ui, "Add item").clicked() {
                                            state.add_item_open = true;
                                        }
                                    }
                                },
                            );
                        });
                    });

                if !compact {
                    egui::Panel::left("sidebar")
                        .default_size(320.0)
                        .min_size(280.0)
                        .max_size(360.0)
                        .resizable(true)
                        .frame(
                            egui::Frame::NONE
                                .fill(SURFACE)
                                .inner_margin(egui::Margin::same(14))
                                .stroke(egui::Stroke::new(1.0, BORDER)),
                        )
                        .show(ui, |ui| {
                            browser_ui(ui, state, true);
                        });
                }

                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::NONE
                            .fill(BG)
                            .inner_margin(egui::Margin::symmetric(20, 16)),
                    )
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if !state.status.is_empty() {
                                    egui::Frame::NONE
                                        .fill(egui::Color32::from_rgb(20, 36, 25))
                                        .stroke(egui::Stroke::new(
                                            1.0,
                                            egui::Color32::from_rgb(40, 82, 52),
                                        ))
                                        .corner_radius(10)
                                        .inner_margin(egui::Margin::symmetric(12, 8))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(&state.status)
                                                    .size(12.0)
                                                    .color(egui::Color32::from_rgb(172, 228, 184)),
                                            );
                                        });
                                    ui.add_space(8.0);
                                }
                                if let Some(err) = &state.error {
                                    egui::Frame::NONE
                                        .fill(egui::Color32::from_rgb(45, 22, 25))
                                        .stroke(egui::Stroke::new(
                                            1.0,
                                            egui::Color32::from_rgb(104, 42, 47),
                                        ))
                                        .corner_radius(10)
                                        .inner_margin(egui::Margin::symmetric(12, 8))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(err)
                                                    .size(12.0)
                                                    .color(egui::Color32::from_rgb(255, 150, 155)),
                                            );
                                        });
                                    ui.add_space(8.0);
                                }

                                let has_draft = state.draft.is_some();
                                if compact && !has_draft {
                                    browser_ui(ui, state, false);
                                } else if has_draft {
                                    let folder_options: Vec<(String, String)> = std::iter::once((
                            String::new(),
                            "No folder".to_string(),
                        ))
                        .chain(
                            state
                                .vault
                                .data()
                                .folders
                                .iter()
                                .map(|f| (f.id.clone(), f.name.clone())),
                        )
                        .collect();
                        let collection_options: Vec<(String, String)> = state
                            .vault
                            .data()
                            .collections
                            .iter()
                            .map(|c| (c.id.clone(), c.name.clone()))
                            .collect();
                        let mut save_clicked = false;
                        let mut delete_clicked = false;
                        if let Some(draft) = state.draft.as_mut() {
                            card(ui, |ui| {
                                ui.horizontal(|ui| {
                                    kind_badge(ui, draft.kind);
                                    ui.add_space(2.0);
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new(if draft.name.trim().is_empty() {
                                                "(unnamed)"
                                            } else {
                                                &draft.name
                                            })
                                            .size(22.0)
                                            .strong()
                                            .color(TEXT),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}  ·  {}",
                                                draft.kind.label(),
                                                if draft.favorite { "Favorite" } else { "Vault item" }
                                            ))
                                            .size(12.0)
                                            .color(MUTED),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if danger_button(ui, "Delete").clicked() {
                                                state.confirm_delete = true;
                                            }
                                            if primary_button(ui, "Save changes").clicked() {
                                                save_clicked = true;
                                            }
                                        },
                                    );
                                });
                            });
                            ui.add_space(12.0);
                            card(ui, |ui| {
                                section_heading(ui, "Details", None);
                                egui::Grid::new("edit_grid")
                                .num_columns(2)
                                .spacing([12.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label("Kind");
                                    kind_combo(ui, "edit_kind", &mut draft.kind);
                                    ui.end_row();
                                    ui.label("Name");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut draft.name)
                                            .desired_width(field_width),
                                    );
                                    ui.end_row();
                                    ui.label("Folder");
                                    let folder_label = folder_options
                                        .iter()
                                        .find(|(id, _)| id == &draft.folder_id)
                                        .map(|(_, n)| n.clone())
                                        .unwrap_or_else(|| "No folder".to_string());
                                    egui::ComboBox::from_id_salt("edit_folder")
                                        .selected_text(folder_label)
                                        .width(field_width)
                                        .show_ui(ui, |ui| {
                                            for (id, name) in &folder_options {
                                                ui.selectable_value(
                                                    &mut draft.folder_id,
                                                    id.clone(),
                                                    name,
                                                );
                                            }
                                        });
                                    ui.end_row();
                                    ui.label("Collections");
                                    ui.vertical(|ui| {
                                        if collection_options.is_empty() {
                                            ui.weak("No collections (create one in the sidebar)");
                                        }
                                        for (id, name) in &collection_options {
                                            let mut checked =
                                                draft.collection_ids.iter().any(|c| c == id);
                                            if ui.checkbox(&mut checked, name).changed() {
                                                if checked {
                                                    if !draft.collection_ids.iter().any(|c| c == id)
                                                    {
                                                        draft.collection_ids.push(id.clone());
                                                    }
                                                } else {
                                                    draft.collection_ids.retain(|c| c != id);
                                                }
                                            }
                                        }
                                    });
                                    ui.end_row();
                                    ui.label("Favorite");
                                    ui.checkbox(&mut draft.favorite, "Favorite");
                                    ui.end_row();

                                    match draft.kind {
                                        ItemKind::Login => {
                                            ui.label("Username");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.username,
                                                    )
                                                    .desired_width(field_width),
                                                );
                                                if ui.button("Copy").clicked() {
                                                    copy_with_autoclear(
                                                        &ctx,
                                                        draft.username.clone(),
                                                        &mut state.status,
                                                        "username",
                                                    );
                                                }
                                            });
                                            ui.end_row();
                                            ui.label("Password");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.password,
                                                    )
                                                    .password(!state.show_password)
                                                    .desired_width(field_width),
                                                );
                                                if ui
                                                    .button(if state.show_password {
                                                        "Hide"
                                                    } else {
                                                        "Show"
                                                    })
                                                    .clicked()
                                                {
                                                    state.show_password =
                                                        !state.show_password;
                                                }
                                                if ui.button("Copy").clicked() {
                                                    copy_with_autoclear(
                                                        &ctx,
                                                        draft.password.clone(),
                                                        &mut state.status,
                                                        "password",
                                                    );
                                                }
                                            });
                                            ui.end_row();
                                            ui.label("URL");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut draft.url)
                                                        .desired_width(field_width),
                                                );
                                                if ui.button("Copy").clicked() {
                                                    copy_with_autoclear(
                                                        &ctx,
                                                        draft.url.clone(),
                                                        &mut state.status,
                                                        "URL",
                                                    );
                                                }
                                            });
                                            ui.end_row();
                                            ui.label("TOTP");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut draft.totp)
                                                        .desired_width(field_width),
                                                );
                                                if !draft.totp.trim().is_empty() {
                                                    match totp_now(&draft.totp) {
                                                        Ok(code) => {
                                                            ui.monospace(&code);
                                                            if ui.button("Copy code").clicked() {
                                                                copy_with_autoclear(
                                                                    &ctx,
                                                                    code,
                                                                    &mut state.status,
                                                                    "TOTP",
                                                                );
                                                            }
                                                        }
                                                        Err(e) => {
                                                            ui.colored_label(
                                                                egui::Color32::from_rgb(
                                                                    220, 90, 90,
                                                                ),
                                                                format!("invalid: {e}"),
                                                            );
                                                        }
                                                    }
                                                }
                                            });
                                            ui.end_row();
                                        }
                                        ItemKind::Card => {
                                            ui.label("Cardholder");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.card.cardholder_name,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Number");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.card.number,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Brand");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.card.brand,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Expiry");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.card.exp_month,
                                                    )
                                                    .hint_text("MM")
                                                    .desired_width(60.0),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.card.exp_year,
                                                    )
                                                    .hint_text("YYYY")
                                                    .desired_width(80.0),
                                                );
                                            });
                                            ui.end_row();
                                            ui.label("Security code");
                                            ui.add(
                                                egui::TextEdit::singleline(&mut draft.card.code)
                                                    .password(!state.show_password)
                                                    .desired_width(120.0),
                                            );
                                            ui.end_row();
                                        }
                                        ItemKind::Identity => {
                                            ui.label("First name");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.first_name,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Last name");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.last_name,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Email");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.email,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Phone");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.phone,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Company");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.company,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Address");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.identity.address1,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("City / State");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.identity.city,
                                                    )
                                                    .desired_width(half_width),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.identity.state,
                                                    )
                                                    .desired_width(half_width),
                                                );
                                            });
                                            ui.end_row();
                                            ui.label("Postal / Country");
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.identity.postal_code,
                                                    )
                                                    .desired_width(half_width),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut draft.identity.country,
                                                    )
                                                    .desired_width(half_width),
                                                );
                                            });
                                            ui.end_row();
                                        }
                                        ItemKind::SshKey => {
                                            ui.label("Public key");
                                            ui.add(
                                                egui::TextEdit::multiline(
                                                    &mut draft.ssh_key.public_key,
                                                )
                                                .desired_rows(2)
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Private key");
                                            ui.add(
                                                egui::TextEdit::multiline(
                                                    &mut draft.ssh_key.private_key,
                                                )
                                                .password(!state.show_password)
                                                .desired_rows(3)
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                            ui.label("Fingerprint");
                                            ui.add(
                                                egui::TextEdit::singleline(
                                                    &mut draft.ssh_key.fingerprint,
                                                )
                                                .desired_width(field_width),
                                            );
                                            ui.end_row();
                                        }
                                        ItemKind::SecureNote => {}
                                    }

                                    ui.label("Notes");
                                    ui.add(
                                        egui::TextEdit::multiline(&mut draft.notes)
                                            .desired_rows(3)
                                            .desired_width(field_width),
                                    );
                                    ui.end_row();
                                });
                            });

                            ui.add_space(12.0);
                            ui.separator();
                            ui.label("Custom fields");
                            let mut remove_field: Option<usize> = None;
                            for (idx, field) in draft.fields.iter_mut().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut field.name)
                                            .hint_text("Name")
                                            .desired_width(130.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut field.value)
                                            .password(field.hidden && !state.show_password)
                                            .hint_text("Value")
                                            .desired_width(200.0),
                                    );
                                    ui.checkbox(&mut field.hidden, "Hidden");
                                    if ui.button("x").clicked() {
                                        remove_field = Some(idx);
                                    }
                                });
                            }
                            if let Some(idx) = remove_field {
                                draft.fields.remove(idx);
                            }
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.new_field_name)
                                        .hint_text("New field name")
                                        .desired_width(130.0),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.new_field_value)
                                        .hint_text("Value")
                                        .desired_width(180.0),
                                );
                                ui.checkbox(&mut state.new_field_hidden, "Hidden");
                                if ui.button("Add field").clicked()
                                    && !state.new_field_name.trim().is_empty()
                                {
                                    draft.fields.push(vaulty::CustomField {
                                        name: state.new_field_name.trim().to_string(),
                                        value: state.new_field_value.clone(),
                                        hidden: state.new_field_hidden,
                                    });
                                    state.new_field_name.clear();
                                    state.new_field_value.clear();
                                    state.new_field_hidden = false;
                                }
                            });

                            if draft.kind == ItemKind::Login || !draft.password_history.is_empty() {
                                ui.separator();
                                ui.horizontal(|ui| {
                                    ui.label(format!(
                                        "Password history ({})",
                                        draft.password_history.len()
                                    ));
                                    if ui.button("Add entry").clicked() {
                                        draft.password_history.insert(
                                            0,
                                            vaulty::PasswordHistoryEntry {
                                                last_used_date: vaulty::utc_now_iso(),
                                                password: String::new(),
                                            },
                                        );
                                        state.status =
                                            "History entry added (save to apply)".to_string();
                                    }
                                    if !draft.password_history.is_empty()
                                        && ui.button("Clear history").clicked()
                                    {
                                        draft.password_history.clear();
                                        state.status =
                                            "Password history cleared (save to apply)".to_string();
                                    }
                                });
                                let mut remove_history: Option<usize> = None;
                                let mut restore_history: Option<usize> = None;
                                for (idx, entry) in draft.password_history.iter_mut().enumerate() {
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut entry.last_used_date)
                                                .desired_width(165.0),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(&mut entry.password)
                                                .password(!state.show_password)
                                                .desired_width(210.0),
                                        );
                                        if ui.button("Restore").clicked() {
                                            restore_history = Some(idx);
                                        }
                                        if ui.button("Remove").clicked() {
                                            remove_history = Some(idx);
                                        }
                                    });
                                }
                                if let Some(idx) = restore_history
                                    && let Some(entry) = draft.password_history.get(idx)
                                {
                                    draft.password = entry.password.clone();
                                    state.status =
                                        "Password restored from history (save to apply)"
                                            .to_string();
                                }
                                if let Some(idx) = remove_history {
                                    draft.password_history.remove(idx);
                                    state.status =
                                        "History entry removed (save to apply)".to_string();
                                }
                            }

                            ui.add_space(8.0);
                            ui.separator();
                            ui.label(format!("Attachments ({})", draft.attachments.len()));
                            let mut detach_idx: Option<usize> = None;
                            let mut download_idx: Option<usize> = None;
                            for (idx, att) in draft.attachments.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.monospace(&att.file_name);
                                    ui.label(format!("({} bytes)", att.size));
                                    if ui.button("Save to path").clicked() {
                                        download_idx = Some(idx);
                                    }
                                    if ui.button("Detach").clicked() {
                                        detach_idx = Some(idx);
                                    }
                                });
                            }
                            if let Some(idx) = download_idx {
                                if state.download_path.trim().is_empty() {
                                    state.error = Some(
                                        "Enter a download path below before saving an attachment."
                                            .to_string(),
                                    );
                                } else if let Some(att) = draft.attachments.get(idx) {
                                    match attachment_bytes(att) {
                                        Ok(bytes) => {
                                            match vaulty::write_private_output(
                                                std::path::Path::new(state.download_path.trim()),
                                                &bytes,
                                            ) {
                                                Ok(()) => {
                                                    state.status = format!(
                                                        "Saved '{}' to {}",
                                                        att.file_name,
                                                        state.download_path.trim()
                                                    );
                                                    state.error = None;
                                                }
                                                Err(e) => state.error = Some(e.to_string()),
                                            }
                                        }
                                        Err(e) => state.error = Some(e.to_string()),
                                    }
                                }
                            }
                            if let Some(idx) = detach_idx {
                                let removed = draft.attachments.remove(idx);
                                state.status = format!("Removed attachment '{}' (save to apply)", removed.file_name);
                            }
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.download_path)
                                        .hint_text("Download path (e.g. /tmp/file.bin)")
                                        .desired_width(220.0),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.attach_path)
                                        .hint_text("File path to attach")
                                        .desired_width(220.0),
                                );
                                if ui.button("Attach file").clicked() {
                                    let path = state.attach_path.trim().to_string();
                                    if path.is_empty() {
                                        state.error = Some("Enter a file path to attach.".to_string());
                                    } else {
                                        match std::fs::read(&path) {
                                            Ok(bytes) => {
                                                let name = std::path::Path::new(&path)
                                                    .file_name()
                                                    .map(|n| n.to_string_lossy().to_string())
                                                    .unwrap_or_else(|| "attachment".to_string());
                                                match add_attachment(draft, &name, &bytes) {
                                                    Ok(_) => {
                                                        state.attach_path.clear();
                                                        state.status = format!("Attached '{name}' (save to apply)");
                                                        state.error = None;
                                                    }
                                                    Err(e) => state.error = Some(e.to_string()),
                                                }
                                            }
                                            Err(e) => {
                                                state.error =
                                                    Some(format!("Cannot read {path}: {e}"));
                                            }
                                        }
                                    }
                                }
                            });

                            if !draft.passkeys.is_empty() {
                                ui.separator();
                                ui.label(format!("Passkeys ({})", draft.passkeys.len()));
                                for p in &draft.passkeys {
                                    ui.monospace(format!(
                                        "{}  |  {}  |  {}",
                                        p.rp_id, p.user_name, p.credential_id
                                    ));
                                }
                            }

                            ui.add_space(10.0);
                            ui.label(format!("Item id: {}", draft.id));
                        }

                        if state.confirm_delete {
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    egui::Color32::from_rgb(220, 160, 80),
                                    "Delete this item?",
                                );
                                if ui.button("Confirm delete").clicked() {
                                    delete_clicked = true;
                                }
                                if ui.button("Cancel").clicked() {
                                    state.confirm_delete = false;
                                }
                            });
                        }
                        if save_clicked {
                            state.save_draft();
                        }
                        if delete_clicked
                            && let Some(id) = state.selected_id.clone()
                        {
                            match state.vault.delete_item(&id) {
                                Ok(removed) => {
                                    let _ = state.vault.save();
                                    state.status = format!("Deleted '{}'", removed.name);
                                    state.selected_id = None;
                                    state.draft = None;
                                    state.confirm_delete = false;
                                    state.error = None;
                                }
                                Err(e) => state.error = Some(e.to_string()),
                            }
                        }
                    } else {
                        let vault_empty = state.vault.data().items.is_empty();
                        card(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(14.0);
                                brand_mark(ui, 42.0);
                                ui.add_space(10.0);
                                ui.label(
                                    egui::RichText::new(if vault_empty {
                                        "No items yet"
                                    } else {
                                        "No item selected"
                                    })
                                    .size(19.0)
                                    .strong()
                                    .color(TEXT),
                                );
                                ui.label(
                                    egui::RichText::new(if vault_empty {
                                        "Add your first item below."
                                    } else {
                                        "Pick an item from the list to view or edit it."
                                    })
                                    .size(13.0)
                                    .color(MUTED),
                                );
                                ui.add_space(10.0);
                                if primary_button(ui, "Add item").clicked() {
                                    state.add_item_open = true;
                                }
                                ui.add_space(12.0);
                            });
                        });
                    }

                    ui.add_space(12.0);
                    card(ui, |ui| {
                        section_heading(
                            ui,
                            "Tools",
                            Some("Add items, sync, share files, import or export data, and change your master password."),
                        );
                    if tool_toggle(ui, "Add item", state.add_item_open).clicked() {
                        state.add_item_open = !state.add_item_open;
                    }
                    if state.add_item_open {
                        egui::Grid::new("add_grid")
                            .num_columns(2)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Kind");
                                kind_combo(ui, "new_kind", &mut state.new_kind);
                                ui.end_row();
                                ui.label("Name");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.new_name)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Folder");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.new_folder)
                                        .hint_text("Folder name (optional)")
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                if state.new_kind == ItemKind::Login {
                                    ui.label("Username");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.new_username)
                                            .desired_width(320.0),
                                    );
                                    ui.end_row();
                                    ui.label("Password");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut state.new_password)
                                                .password(true)
                                                .desired_width(240.0),
                                        );
                                        if ui.button("Generate").clicked() {
                                            match generate_password(&GeneratorOptions::default())
                                            {
                                                Ok(pw) => state.new_password = pw,
                                                Err(e) => state.error = Some(e.to_string()),
                                            }
                                        }
                                    });
                                    ui.end_row();
                                    ui.label("URL");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.new_url)
                                            .desired_width(320.0),
                                    );
                                    ui.end_row();
                                }
                            });
                        ui.add_space(6.0);
                        if primary_button(ui, "Add to vault").clicked() {
                            if state.new_name.trim().is_empty() {
                                state.error = Some("Name cannot be empty.".to_string());
                            } else if state.new_kind == ItemKind::Login
                                && state.new_password.is_empty()
                            {
                                state.error = Some("Password cannot be empty.".to_string());
                            } else {
                                let mut item = Item::new_with_kind(
                                    state.new_name.trim(),
                                    state.new_kind,
                                );
                                item.username = state.new_username.trim().to_string();
                                item.password = state.new_password.clone();
                                item.url = state.new_url.trim().to_string();
                                if !state.new_folder.trim().is_empty() {
                                    item.folder_id =
                                        ensure_folder(state.vault.data_mut(), state.new_folder.trim());
                                }
                                let id = state.vault.add_item(item);
                                match state.vault.save() {
                                    Ok(()) => {
                                        state.error = None;
                                        state.status =
                                            format!("Added '{}'", state.new_name.trim());
                                        state.new_name.clear();
                                        state.new_username.clear();
                                        state.new_password.clear();
                                        state.new_url.clear();
                                        state.new_folder.clear();
                                        state.select(&id);
                                    }
                                    Err(e) => state.error = Some(e.to_string()),
                                }
                            }
                        }
                    }

                    ui.add_space(8.0);
                    ui.collapsing("Sync with Bitwarden / Vaultwarden", |ui| {
                        egui::Grid::new("sync_grid")
                            .num_columns(2)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Server URL");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.sync_server)
                                        .hint_text("https://vault.bitwarden.com or self-hosted URL")
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Email");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.sync_email)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Master password");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.sync_password)
                                        .password(true)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("2FA code (if enabled)");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.sync_two_factor)
                                        .hint_text("6-digit code / recovery code (optional)")
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                            });
                        if !state.sync_two_factor_providers.is_empty() {
                            ui.separator();
                            ui.label("Two-factor authentication");
                            let providers = state.sync_two_factor_providers.clone();
                            let mut selected = state
                                .sync_two_factor_provider
                                .or_else(|| default_two_factor_provider(&providers))
                                .unwrap_or(0);
                            if providers.len() > 1 {
                                egui::ComboBox::from_id_salt("sync_2fa_provider")
                                    .selected_text(format!(
                                        "{selected}: {}",
                                        two_factor_provider_name(selected)
                                    ))
                                    .show_ui(ui, |ui| {
                                        for p in &providers {
                                            ui.selectable_value(
                                                &mut selected,
                                                *p,
                                                format!(
                                                    "{p}: {}",
                                                    two_factor_provider_name(*p)
                                                ),
                                            );
                                        }
                                    });
                                state.sync_two_factor_provider = Some(selected);
                            }
                            let provider_data = state
                                .sync_two_factor_data
                                .as_ref()
                                .and_then(|d| d.get(selected.to_string()))
                                .cloned();
                            match selected {
                                7 => {
                                    ui.label(
                                        "WebAuthn security key: insert the registered key and click Verify & Sync (touch it when prompted).",
                                    );
                                    if ui.button("Verify with security key & Sync").clicked() {
                                        let server = state.sync_server.trim().to_string();
                                        match provider_data {
                                            Some(options) => match webauthn_2fa_assertion(
                                                &options, &server,
                                            ) {
                                                Ok(token) => {
                                                    let tf = TwoFactorAuth {
                                                        provider: 7,
                                                        token,
                                                        device_identifier: state
                                                            .sync_two_factor_device
                                                            .clone(),
                                                    };
                                                    let result =
                                                        state.perform_sync_with(Some(tf));
                                                    state.apply_sync_result(result);
                                                }
                                                Err(e) => state.error = Some(e.to_string()),
                                            },
                                            None => {
                                                state.error = Some(
                                                    "Server did not provide WebAuthn challenge options."
                                                        .to_string(),
                                                );
                                            }
                                        }
                                    }
                                }
                                2 | 6 => {
                                    let auth_url = provider_data
                                        .as_ref()
                                        .and_then(|p| {
                                            p.get("AuthUrl").or_else(|| p.get("authUrl"))
                                        })
                                        .and_then(serde_json::Value::as_str)
                                        .unwrap_or("")
                                        .to_string();
                                    if auth_url.is_empty() {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(220, 90, 90),
                                            "Server did not provide a Duo AuthUrl (legacy Duo Web is not supported).",
                                        );
                                    } else {
                                        ui.label("1. Open the Duo URL and complete the prompt in your browser:");
                                        ui.horizontal(|ui| {
                                            if ui.button("Open Duo login in browser").clicked() {
                                                open_url_best_effort(&auth_url);
                                            }
                                            ui.monospace(&auth_url);
                                        });
                                        ui.label("2. Paste the final redirect URL (or code|state) here:");
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut state.sync_duo_redirect,
                                            )
                                            .hint_text(
                                                "https://server/duo-redirect-connector.html?...",
                                            )
                                            .desired_width(420.0),
                                        );
                                        if ui.button("Complete Duo & Sync").clicked() {
                                            match duo_token_from_input(&state.sync_duo_redirect) {
                                                Ok(token) => {
                                                    let tf = TwoFactorAuth {
                                                        provider: selected,
                                                        token,
                                                        device_identifier: state
                                                            .sync_two_factor_device
                                                            .clone(),
                                                    };
                                                    let result =
                                                        state.perform_sync_with(Some(tf));
                                                    state.apply_sync_result(result);
                                                }
                                                Err(e) => state.error = Some(e.to_string()),
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    ui.label(
                                        "Enter the code above and click Sync now again.",
                                    );
                                }
                            }
                            ui.separator();
                        }
                        let mut auto_toggle = state.auto_sync;
                        if ui
                            .checkbox(
                                &mut auto_toggle,
                                "Auto-sync server changes (WebSocket, no 2FA)",
                            )
                            .changed()
                        {
                            if auto_toggle {
                                if state.sync_server.trim().is_empty()
                                    || state.sync_email.trim().is_empty()
                                    || state.sync_password.is_empty()
                                {
                                    state.error = Some(
                                        "Fill server URL, email and master password before enabling auto-sync."
                                            .to_string(),
                                    );
                                    state.auto_sync = false;
                                } else {
                                    let (tx, rx) = channel();
                                    let stop = Arc::new(AtomicBool::new(false));
                                    spawn_notifications(
                                        state.sync_server.trim().to_string(),
                                        state.sync_email.trim().to_string(),
                                        state.sync_password.clone(),
                                        tx,
                                        stop.clone(),
                                    );
                                    state.auto_sync = true;
                                    state.auto_sync_rx = Some(rx);
                                    state.auto_sync_stop = Some(stop);
                                    state.status = "Auto-sync watcher started.".to_string();
                                }
                            } else {
                                if let Some(stop) = &state.auto_sync_stop {
                                    stop.store(true, Ordering::Relaxed);
                                }
                                state.auto_sync = false;
                                state.auto_sync_rx = None;
                                state.auto_sync_stop = None;
                                state.status = "Auto-sync watcher stopped.".to_string();
                            }
                        }
                        ui.add_space(6.0);
                        let mut run_sync = false;
                        if ui.button("Sync now").clicked() {
                            if state.sync_server.trim().is_empty() {
                                state.error = Some("Server URL cannot be empty.".to_string());
                            } else if state.sync_email.trim().is_empty() {
                                state.error = Some("Email cannot be empty.".to_string());
                            } else if state.sync_password.is_empty() {
                                state.error = Some("Master password cannot be empty.".to_string());
                            } else {
                                run_sync = true;
                            }
                        }
                        if run_sync {
                            match build_gui_two_factor(state) {
                                Ok(tf) => {
                                    let result = state.perform_sync_with(tf);
                                    state.apply_sync_result(result);
                                }
                                Err(e) => state.error = Some(e.to_string()),
                            }
                        }
                    });

                    ui.add_space(8.0);
                    ui.collapsing("Send", |ui| {
                        ui.label(
                            egui::RichText::new("Share text or files with a temporary link.")
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        let sends: Vec<(String, String, u32, String, String)> = state
                            .vault
                            .data()
                            .sends
                            .iter()
                            .map(|s| {
                                (
                                    s.id.clone(),
                                    s.name.clone(),
                                    s.send_type,
                                    s.deletion_date.clone(),
                                    s.access_id.clone(),
                                )
                            })
                            .collect();
                        if sends.is_empty() {
                            ui.weak("No sends in the local vault (sync to pull sends).");
                        }
                        let mut delete_id: Option<String> = None;
                        for (id, name, stype, deletion, access_id) in &sends {
                            ui.horizontal(|ui| {
                                ui.monospace(format!(
                                    "{}  [{}]  deletes={}  access={}",
                                    name,
                                    if *stype == 1 { "file" } else { "text" },
                                    deletion,
                                    access_id
                                ));
                                if ui.button("Delete").clicked() {
                                    delete_id = Some(id.clone());
                                }
                            });
                        }
                        if let Some(id) = delete_id {
                            let server = state.sync_server.trim().to_string();
                            let email = state.sync_email.trim().to_string();
                            let password = state.sync_password.clone();
                            let tf = gui_two_factor(state, &state.sync_two_factor);
                            if server.is_empty() || email.is_empty() || password.is_empty() {
                                state.error = Some(
                                    "Fill server URL, email and master password in the Sync section first."
                                        .to_string(),
                                );
                            } else {
                                match delete_send(&server, &email, &password, tf.as_ref(), &id) {
                                    Ok(()) => {
                                        state.vault.data_mut().sends.retain(|s| s.id != id);
                                        match state.vault.save() {
                                            Ok(()) => {
                                                state.error = None;
                                                state.status = format!("Send deleted: {id}");
                                            }
                                            Err(e) => state.error = Some(e.to_string()),
                                        }
                                    }
                                    Err(VaultError::TwoFactorRequired { providers, .. }) => {
                                        state.sync_two_factor_providers = providers;
                                        state.error = Some(
                                            "2FA required for Send delete. Enter the code in the Sync section and try again."
                                                .to_string(),
                                        );
                                    }
                                    Err(e) => state.error = Some(e.to_string()),
                                }
                            }
                        }
                        ui.separator();
                        ui.label("Create text Send");
                        egui::Grid::new("send_text_grid")
                            .num_columns(2)
                            .spacing([10.0, 4.0])
                            .show(ui, |ui| {
                                ui.label("Name");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.send_name)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Text");
                                ui.add(
                                    egui::TextEdit::multiline(&mut state.send_text)
                                        .desired_rows(2)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Notes");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.send_notes)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Password (optional)");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.send_password)
                                        .password(true)
                                        .desired_width(320.0),
                                );
                                ui.end_row();
                                ui.label("Max access / days");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.send_max_access)
                                            .hint_text("unlimited")
                                            .desired_width(100.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.send_days)
                                            .desired_width(60.0),
                                    );
                                });
                                ui.end_row();
                            });
                        if ui.button("Create text Send").clicked() {
                            let server = state.sync_server.trim().to_string();
                            let email = state.sync_email.trim().to_string();
                            let password = state.sync_password.clone();
                            let tf = gui_two_factor(state, &state.sync_two_factor);
                            if server.is_empty() || email.is_empty() || password.is_empty() {
                                state.error = Some(
                                    "Fill server URL, email and master password in the Sync section first."
                                        .to_string(),
                                );
                            } else {
                                let max_access = state.send_max_access.trim().parse::<u32>().ok();
                                let days = state.send_days.trim().parse::<u64>().unwrap_or(7);
                                let send_password = if state.send_password.is_empty() {
                                    None
                                } else {
                                    Some(state.send_password.as_str())
                                };
                                let result = create_text_send(
                                    &server,
                                    &email,
                                    &password,
                                    tf.as_ref(),
                                    &state.send_name,
                                    &state.send_text,
                                    &state.send_notes,
                                    send_password,
                                    max_access,
                                    days,
                                    false,
                                );
                                handle_send_result(state, result, "Text Send created.");
                                if state.error.is_none() {
                                    state.send_name.clear();
                                    state.send_text.clear();
                                    state.send_notes.clear();
                                    state.send_password.clear();
                                }
                            }
                        }
                        ui.separator();
                        ui.label("Create file Send");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut state.send_file_path)
                                    .hint_text("/path/to/file")
                                    .desired_width(300.0),
                            );
                            if ui.button("Create file Send").clicked() {
                                let server = state.sync_server.trim().to_string();
                                let email = state.sync_email.trim().to_string();
                                let password = state.sync_password.clone();
                                let tf = gui_two_factor(state, &state.sync_two_factor);
                                if server.is_empty() || email.is_empty() || password.is_empty() {
                                    state.error = Some(
                                        "Fill server URL, email and master password in the Sync section first."
                                            .to_string(),
                                    );
                                } else {
                                    match std::fs::read(state.send_file_path.trim()) {
                                        Ok(bytes) => {
                                            let file_name = std::path::Path::new(
                                                state.send_file_path.trim(),
                                            )
                                            .file_name()
                                            .map(|n| n.to_string_lossy().to_string())
                                            .unwrap_or_else(|| "file.bin".to_string());
                                            let max_access =
                                                state.send_max_access.trim().parse::<u32>().ok();
                                            let days =
                                                state.send_days.trim().parse::<u64>().unwrap_or(7);
                                            let send_password = if state.send_password.is_empty() {
                                                None
                                            } else {
                                                Some(state.send_password.as_str())
                                            };
                                            let result = create_file_send(
                                                &server,
                                                &email,
                                                &password,
                                                tf.as_ref(),
                                                &state.send_name,
                                                &file_name,
                                                &bytes,
                                                &state.send_notes,
                                                send_password,
                                                max_access,
                                                days,
                                                false,
                                            );
                                            handle_send_result(
                                                state,
                                                result,
                                                "File Send created.",
                                            );
                                            if state.error.is_none() {
                                                state.send_name.clear();
                                                state.send_notes.clear();
                                                state.send_password.clear();
                                                state.send_file_path.clear();
                                            }
                                        }
                                        Err(e) => {
                                            state.error = Some(format!(
                                                "Cannot read {}: {e}",
                                                state.send_file_path.trim()
                                            ));
                                        }
                                    }
                                }
                            }
                        });
                    });

                    ui.add_space(8.0);
                    ui.collapsing("Import / Export", |ui| {
                        ui.label(
                            egui::RichText::new(
                                "Files are unencrypted Bitwarden JSON. Keep them private.",
                            )
                            .size(12.0)
                            .color(WARNING),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label("Import path");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.import_path)
                                    .hint_text("/path/to/bitwarden-export.json")
                                    .desired_width(320.0),
                            );
                            if ui.button("Import").clicked() {
                                match std::fs::read_to_string(state.import_path.trim()) {
                                    Ok(json) => match state.vault.import_bitwarden_json(&json) {
                                        Ok(count) => match state.vault.save() {
                                            Ok(()) => {
                                                state.status = format!(
                                                    "Imported {count} item{}",
                                                    if count == 1 { "" } else { "s" }
                                                );
                                                state.error = None;
                                                state.import_path.clear();
                                            }
                                            Err(e) => state.error = Some(e.to_string()),
                                        },
                                        Err(e) => state.error = Some(e.to_string()),
                                    },
                                    Err(e) => state.error = Some(format!("cannot read import: {e}")),
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Export path");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.export_path)
                                    .hint_text("/path/to/export.json")
                                    .desired_width(320.0),
                            );
                            if ui.button("Export").clicked() {
                                let json = export_bitwarden_json(state.vault.data());
                                match vaulty::write_private_output(
                                    std::path::Path::new(state.export_path.trim()),
                                    json.as_bytes(),
                                ) {
                                    Ok(()) => {
                                        state.status = format!(
                                            "Exported unencrypted JSON to {}",
                                            state.export_path.trim()
                                        );
                                        state.error = None;
                                    }
                                    Err(e) => state.error = Some(e.to_string()),
                                }
                            }
                        });
                    });

                    ui.add_space(8.0);
                    ui.collapsing("Change master password", |ui| {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut state.new_master)
                                    .password(true)
                                    .hint_text("New master password")
                                    .desired_width(220.0),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut state.confirm_master)
                                    .password(true)
                                    .hint_text("Confirm")
                                    .desired_width(220.0),
                            );
                            if ui.button("Change").clicked() {
                                if state.new_master.len() < 8 {
                                    state.error = Some(
                                        "New master password must be at least 8 characters."
                                            .to_string(),
                                    );
                                } else if state.new_master != state.confirm_master {
                                    state.error = Some("Passwords do not match.".to_string());
                                } else {
                                    let pw = state.new_master.clone();
                                    match state.vault.rekey(&pw) {
                                        Ok(()) => {
                                            if keychain_get(&state.path).is_some() {
                                                match keychain_set(&state.path, &pw) {
                                                    Ok(()) => {
                                                        state.status = "Master password changed and system keychain updated.".to_string();
                                                    }
                                                    Err(e) => {
                                                        state.error = Some(format!("Master password changed, but keychain update failed: {e}"));
                                                    }
                                                }
                                            } else {
                                                state.status =
                                                    "Master password changed.".to_string();
                                            }
                                            state.new_master.clear();
                                            state.confirm_master.clear();
                                        }
                                        Err(e) => state.error = Some(e.to_string()),
                                    }
                                }
                            }
                        });
                    });
                    });
                });
                });

                if state.show_updates {
                    let mut close_window = false;
                    egui::Window::new("Updates")
                        .collapsible(false)
                        .resizable(false)
                        .default_width(430.0)
                        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                        .show(&ctx, |ui| {
                            ui.set_width(400.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Current version: v{}",
                                    env!("CARGO_PKG_VERSION")
                                ))
                                .size(14.0)
                                .strong()
                                .color(TEXT),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(
                                    "Vaulty checks GitHub Releases when you unlock.",
                                )
                                .size(12.0)
                                .color(MUTED),
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if state.update_busy {
                                    ui.spinner();
                                    let busy_label = if state
                                        .update_info
                                        .as_ref()
                                        .is_some_and(|info| info.update_available)
                                    {
                                        "Installing..."
                                    } else {
                                        "Checking..."
                                    };
                                    ui.label(
                                        egui::RichText::new(busy_label)
                                            .size(12.0)
                                            .color(MUTED),
                                    );
                                } else if secondary_button(ui, "Check for updates").clicked() {
                                    state.start_update_check();
                                }
                                if secondary_button(ui, "Close").clicked() {
                                    close_window = true;
                                }
                            });
                            if let Some(err) = &state.update_error {
                                ui.add_space(8.0);
                                ui.colored_label(
                                    egui::Color32::from_rgb(255, 150, 155),
                                    err,
                                );
                            }
                            if !state.update_message.is_empty() {
                                ui.add_space(6.0);
                                ui.label(
                                    egui::RichText::new(&state.update_message)
                                        .size(12.0)
                                        .color(MUTED),
                                );
                            }
                            if let Some(info) = state.update_info.clone() {
                                ui.add_space(8.0);
                                ui.separator();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Latest release: v{}",
                                        info.latest_version
                                    ))
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT),
                                );
                                if !info.release_name.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&info.release_name)
                                            .size(12.0)
                                            .color(MUTED),
                                    );
                                }
                                if info.update_available {
                                    ui.add_space(6.0);
                                    ui.label(
                                        egui::RichText::new(
                                            "Vaulty downloads the update, checks its SHA-256 checksum, installs it, and restarts.",
                                        )
                                        .size(12.0)
                                        .color(MUTED),
                                    );
                                    ui.add_space(8.0);
                                    if primary_button(
                                        ui,
                                        if state.update_busy {
                                            "Installing..."
                                        } else {
                                            "Install update"
                                        },
                                    )
                                    .clicked()
                                    {
                                        state.start_update_install();
                                    }
                                } else {
                                    ui.label(
                                        egui::RichText::new("You have the latest version.")
                                            .size(12.0)
                                            .color(SUCCESS),
                                    );
                                }
                                if !info.release_url.is_empty() {
                                    ui.add_space(6.0);
                                    if secondary_button(ui, "Open release page").clicked() {
                                        open_url_best_effort(&info.release_url);
                                    }
                                }
                            }
                        });
                    if close_window {
                        state.show_updates = false;
                    }
                }

                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }

        if let Some(vault) = unlock_with {
            *screen = Screen::Unlocked(Box::new(UnlockedState::new(path.clone(), vault)));
        } else if lock_now {
            if let Screen::Unlocked(state) = screen
                && let Some(stop) = &state.auto_sync_stop
            {
                stop.store(true, Ordering::Relaxed);
            }
            let has_keychain = keychain_get(path).is_some();
            *screen = Screen::Locked(LockedState::new(!path.exists(), has_keychain));
        }
    }
}
