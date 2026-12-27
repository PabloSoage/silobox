//! The window of silobox as a program of its own.

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> eframe::Result {
    silobox_gui::run(eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("silobox")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([640.0, 400.0]),
        ..Default::default()
    })
}
