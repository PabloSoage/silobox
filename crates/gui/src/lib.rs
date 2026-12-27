//! A window over silobox. It is only a client of the `silobox` program: what there is comes from
//! `silobox watch`, and what is asked for is done by other commands of it.

mod app;
mod client;
mod new;
#[cfg(unix)]
mod terminal;

pub use app::App;
pub use client::{Place, set_place};

/// Shows it until it is closed.
pub fn run(options: eframe::NativeOptions) -> eframe::Result {
    eframe::run_native(
        "silobox",
        options,
        Box::new(|context| Ok(Box::new(App::new(&context.egui_ctx)))),
    )
}
