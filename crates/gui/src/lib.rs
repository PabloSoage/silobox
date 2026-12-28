//! A window over silobox. It is only a client of the `silobox` program: what there is comes from
//! `silobox watch`, and what is asked for is done by other commands of it.

mod app;
mod client;
mod new;
mod rfb;
mod screen;
mod sound;
#[cfg(unix)]
mod terminal;

pub use app::App;
pub use client::{Place, offer, set_place};
pub use silobox_host::SCALE;

/// Shows it until it is closed.
pub fn run(options: eframe::NativeOptions) -> eframe::Result {
    eframe::run_native(
        "silobox",
        options,
        Box::new(|context| Ok(Box::new(App::new(&context.egui_ctx)))),
    )
}

/// Shows the screen of a container until one of the two ends.
pub fn run_screen(container: String, options: eframe::NativeOptions) -> eframe::Result {
    eframe::run_native(
        "silobox-screen",
        options,
        Box::new(|context| {
            let screen = screen::Screen::new(container, &context.egui_ctx)?;
            Ok(Box::new(screen::Alone::new(screen)))
        }),
    )
}
