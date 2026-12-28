//! How large the computer shows things.

/// The variable that says it.
pub const SCALE: &str = "SILOBOX_SCALE";

/// How many points of the main screen there are for one of a screen of the usual kind: 1.5 is what
/// Windows calls 150 %. In steps of a quarter, and 1 if it is not known.
pub fn scale() -> f32 {
    let said = std::env::var(SCALE).ok().and_then(|v| v.parse().ok());
    clean(said.unwrap_or_else(ask))
}

fn clean(scale: f32) -> f32 {
    if scale.is_finite() {
        ((scale * 4.0).round() / 4.0).clamp(1.0, 4.0)
    } else {
        1.0
    }
}

#[cfg(windows)]
fn ask() -> f32 {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::Graphics::Gdi::{MONITOR_DEFAULTTOPRIMARY, MonitorFromPoint};
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI,
        SetThreadDpiAwarenessContext,
    };
    let (mut across, mut down) = (96, 96);
    // SAFETY: the numbers can be written. Windows only says the truth to who says that it knows of
    // this, and here only this thread does, for a moment.
    unsafe {
        let old = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let main = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        GetDpiForMonitor(main, MDT_EFFECTIVE_DPI, &mut across, &mut down);
        if !old.is_null() {
            SetThreadDpiAwarenessContext(old);
        }
    }
    across as f32 / 96.0
}

#[cfg(target_os = "macos")]
fn ask() -> f32 {
    use std::ffi::c_void;
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayCopyDisplayMode(display: u32) -> *mut c_void;
        fn CGDisplayModeGetWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeRelease(mode: *mut c_void);
    }
    // SAFETY: what is copied is looked at only if it is there, and let go once.
    unsafe {
        let mode = CGDisplayCopyDisplayMode(CGMainDisplayID());
        if mode.is_null() {
            return 1.0;
        }
        let points = CGDisplayModeGetPixelWidth(mode);
        let scale = points as f32 / CGDisplayModeGetWidth(mode).max(1) as f32;
        CGDisplayModeRelease(mode);
        scale
    }
}

/// Each desktop says it in its own way. This one is of those of GNOME, and others follow it.
#[cfg(not(any(windows, target_os = "macos")))]
fn ask() -> f32 {
    let said = std::env::var("GDK_SCALE").ok().and_then(|v| v.parse().ok());
    said.unwrap_or(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_in_quarters() {
        for (from, to) in [(1.5, 1.5), (1.3, 1.25), (0.5, 1.0), (9.0, 4.0)] {
            assert_eq!(clean(from), to);
        }
        assert_eq!(clean(f32::NAN), 1.0);
        assert!((1.0..=4.0).contains(&scale()));
    }
}
