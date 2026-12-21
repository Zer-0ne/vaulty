fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([420.0, 820.0])
            .with_min_inner_size([320.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Vaulty Mobile",
        options,
        Box::new(|cc| Ok(Box::new(vaulty_mobile::MobileApp::new(cc)))),
    )
}
