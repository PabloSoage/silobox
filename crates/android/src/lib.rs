//! What Android starts: the window of silobox, over the program that comes with it.
//!
//! The programs are in the folder of the libraries of the application, with names of libraries:
//! it is the only one from where Android lets it start something.
#![cfg(target_os = "android")]

use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};

use eframe::egui::epaint::MarginF32;
use eframe::egui::{Context, RawInput, SafeAreaInsets, Ui, UiBuilder};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JObject, JString};
use jni::sys::jobject;
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
use silobox_gui::{App, Place, SCALE, set_place};
use winit::platform::android::activity::AndroidApp;

/// What Android calls.
#[unsafe(no_mangle)]
fn android_main(android: AndroidApp) {
    let files = android.internal_data_path().unwrap_or_default();
    let cache = files.with_file_name("cache");
    let _ = fs::create_dir_all(&cache);
    let (own, other) = (android.clone(), android.clone());
    let scale = scale(&android).to_string();
    set_place(Place {
        program: libraries().join("libsilobox.so"),
        environment: vec![
            ("HOME", files.clone()),
            ("XDG_DATA_HOME", files.join("data")),
            ("XDG_RUNTIME_DIR", cache.clone()),
            ("TMPDIR", cache),
            (SCALE, scale.into()),
        ],
        choose: Some(Box::new(move || {
            ask(&own, |env, window| {
                env.call_method(window, jni_str!("choose"), jni_sig!(() -> void), &[])
                    .map(drop)
            });
        })),
        copy: Some(Box::new(move |text| {
            ask(&other, |env, window| {
                let text = env.new_string(text)?;
                let how = jni_sig!((java.lang.String) -> void);
                env.call_method(window, jni_str!("copy"), how, &[(&text).into()])
                    .map(drop)
            });
        })),
    });
    let options = eframe::NativeOptions {
        android_app: Some(android),
        ..Default::default()
    };
    // It is over when the window is, and there is nobody to tell why.
    let _ = eframe::run_native(
        "silobox",
        options,
        Box::new(|context| {
            let _ = WINDOW.set(context.egui_ctx.clone());
            context.egui_ctx.all_styles_mut(|style| {
                // For fingers.
                style.spacing.interact_size.y = 32.0;
                style.spacing.button_padding = [10.0, 7.0].into();
            });
            Ok(Box::new(Phone(App::new(&context.egui_ctx))))
        }),
    );
}

/// How large programs have to show things. Those with windows need some room, so it is less than in
/// other applications.
fn scale(android: &AndroidApp) -> f32 {
    /// What the window of silobox has at least for them, across, in points of a usual screen.
    const LEAST: f32 = 720.0;
    let how = android.config();
    let density = how.density().unwrap_or(160) as f32 / 160.0;
    let sides = [how.screen_width_dp(), how.screen_height_dp()];
    let narrow = sides.into_iter().flatten().min().unwrap_or(0) as f32;
    // In quarters, but never so much that there is no room. The sides are told without decimals.
    let most = (narrow * density / LEAST * 4.0 + 0.05).floor() / 4.0;
    density.min(most).max(1.0)
}

/// Asks `Main.java` for something.
fn ask(
    android: &AndroidApp,
    what: impl FnOnce(&mut Env<'_>, &JObject<'_>) -> jni::errors::Result<()>,
) {
    // SAFETY: the pointer is the one that Android has given, which lasts as long as the process.
    let machine = unsafe { JavaVM::from_raw(android.vm_as_ptr().cast()) };
    let window = android.activity_as_ptr() as jobject;
    // If it cannot be, nothing is asked: there is nobody else to tell.
    let _ = machine.attach_current_thread(|env| -> jni::errors::Result<()> {
        // SAFETY: the window lasts while `android` does, and this does not free it.
        let window = unsafe { env.as_cast_raw::<JObject>(&window)? };
        what(env, &window)
    });
}

/// What `Main.java` calls when it has a copy of the file.
#[unsafe(no_mangle)]
extern "system" fn Java_dev_silobox_Main_offer<'a>(
    mut env: EnvUnowned<'a>,
    _class: JClass<'a>,
    path: JString<'a>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        silobox_gui::offer(path.try_to_string(env)?.into());
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
    if let Some(window) = WINDOW.get() {
        window.request_repaint();
    }
}

/// Where the libraries of the application are, which is where this one is.
fn libraries() -> PathBuf {
    let maps = fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let own = maps.lines().find_map(|line| {
        let path = &line[line.find('/')?..];
        path.strip_suffix("/libsilobox_android.so")
    });
    own.map(PathBuf::from).unwrap_or_default()
}

/// The window, to draw it again when what covers it changes.
static WINDOW: OnceLock<Context> = OnceLock::new();

/// How much of the window is covered by the bars of the telephone and its keyboard, in pixels: at
/// the left, at the top, at the right and at the bottom.
static COVERED: [AtomicI32; 4] = [const { AtomicI32::new(0) }; 4];

/// What `Main.java` calls with it.
#[unsafe(no_mangle)]
extern "system" fn Java_dev_silobox_Main_cover(
    _java: *mut c_void,
    _class: *mut c_void,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) {
    for (to, from) in COVERED.iter().zip([left, top, right, bottom]) {
        to.store(from, Ordering::Relaxed);
    }
    if let Some(window) = WINDOW.get() {
        window.request_repaint();
    }
}

/// The same window, in what is not covered.
struct Phone(App);

impl eframe::App for Phone {
    fn raw_input_hook(&mut self, context: &Context, input: &mut RawInput) {
        let scale = context.pixels_per_point();
        let [left, top, right, bottom] =
            [0, 1, 2, 3].map(|side: usize| COVERED[side].load(Ordering::Relaxed) as f32 / scale);
        input.safe_area_insets = Some(SafeAreaInsets(MarginF32 {
            left,
            right,
            top,
            bottom,
        }));
    }

    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        ui.painter()
            .rect_filled(ui.max_rect(), 0.0, ui.visuals().panel_fill);
        let free = UiBuilder::new().max_rect(ui.ctx().content_rect());
        ui.scope_builder(free, |ui| self.0.ui(ui, frame));
    }
}
