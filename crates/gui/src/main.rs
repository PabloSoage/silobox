//! A window over silobox. It is only a client of the `silobox` program: what there is comes from
//! `silobox watch`, and what is asked for is done by other commands of it.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod client;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("silobox")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([640.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "silobox",
        options,
        Box::new(|context| Ok(Box::new(app::App::new(&context.egui_ctx)))),
    )
}
