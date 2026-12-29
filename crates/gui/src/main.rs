//! The window of silobox as a program of its own. With `--screen CONTAINER [TITLE]` it is the screen
//! of a container instead: `silobox app` starts it that way. With `--look`, the container goes on when the
//! window is closed: that is `silobox screen`.

#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui::ViewportBuilder;

fn main() -> eframe::Result {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let options = |title: &str, size: [f32; 2], least: [f32; 2]| eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(size)
            .with_min_inner_size(least),
        ..Default::default()
    };
    if let [option, container, title @ ..] = &*words
        && matches!(option.as_str(), "--screen" | "--look")
    {
        let title = title.first().unwrap_or(container);
        let options = options(title, [1000.0, 700.0], [320.0, 240.0]);
        return silobox_gui::run_screen(container.clone(), option == "--look", options);
    }
    silobox_gui::run(options("silobox", [1180.0, 760.0], [640.0, 400.0]))
}
