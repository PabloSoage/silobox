//! The calls that read the machine. All of the crate's `unsafe` is here.

use std::ffi::c_void;
use std::process::Command;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, FreeLibrary, LocalFree};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
use windows_sys::core::PWSTR;

use crate::windows::{Feature, HcsError, Host, Service};

pub(crate) fn probe() -> Host {
    Host {
        edition: registry_string("EditionID").unwrap_or_else(|| "unknown edition".into()),
        build: build_number(),
        revision: registry_u32("UBR").unwrap_or(0),
        // SAFETY: takes no arguments.
        elevated: unsafe { IsUserAnAdmin() } != 0,
        hypervisor: hypervisor_present(),
        containers: containers_feature(),
        vmcompute: service("vmcompute"),
        hns: service("hns"),
        hcs: hcs_basic_properties(),
    }
}

pub(crate) fn build_number() -> u32 {
    registry_string("CurrentBuild")
        .and_then(|b| b.parse().ok())
        .unwrap_or(0)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn registry_string(value: &str) -> Option<String> {
    let mut buffer = [0u16; 128];
    let mut bytes = size_of_val(&buffer) as u32;
    // SAFETY: the names are NUL-terminated and outlive the call; `bytes` is the size of
    // `buffer`, and RegGetValueW never writes past it.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(CURRENT_VERSION).as_ptr(),
            wide(value).as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let length = buffer.iter().position(|&c| c == 0)?;
    Some(String::from_utf16_lossy(&buffer[..length]))
}

fn registry_u32(value: &str) -> Option<u32> {
    let mut data = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    // SAFETY: as above, with a four-byte buffer and a type filter that only lets a DWORD in.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(CURRENT_VERSION).as_ptr(),
            wide(value).as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut data).cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS).then_some(data)
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)] // `__cpuid` became safe in newer toolchains.
fn hypervisor_present() -> bool {
    // SAFETY: every x86-64 processor has CPUID leaf 1.
    let leaf = unsafe { std::arch::x86_64::__cpuid(1) };
    leaf.ecx & (1 << 31) != 0
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_present() -> bool {
    false
}

/// Asks WMI, which answers without administrator rights; DISM does not.
fn containers_feature() -> Feature {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_OptionalFeature -Filter \"Name='Containers'\").InstallState",
        ])
        .output();
    match output {
        Ok(o) => match String::from_utf8_lossy(&o.stdout).trim() {
            "1" => Feature::Enabled,
            "2" => Feature::Disabled,
            _ => Feature::Unknown,
        },
        Err(_) => Feature::Unknown,
    }
}

fn service(name: &str) -> Service {
    // SAFETY: null selects the local machine and its default database.
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Service::Missing;
    }
    // SAFETY: `manager` is a live handle and the name is NUL-terminated.
    let handle = unsafe { OpenServiceW(manager, wide(name).as_ptr(), SERVICE_QUERY_STATUS) };
    let mut state = Service::Missing;
    if !handle.is_null() {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: `handle` was opened with the right to query, `status` is writable.
        let ok = unsafe { QueryServiceStatus(handle, &mut status) } != 0;
        state = if ok && status.dwCurrentState == SERVICE_RUNNING {
            Service::Running
        } else {
            Service::Stopped
        };
        // SAFETY: opened above, closed once.
        unsafe { CloseServiceHandle(handle) };
    }
    // SAFETY: opened above, closed once.
    unsafe { CloseServiceHandle(manager) };
    state
}

/// `HRESULT HcsGetServiceProperties(PCWSTR propertyQuery, PWSTR *result)`
type HcsGetServiceProperties = unsafe extern "system" fn(*const u16, *mut PWSTR) -> i32;

/// Asks HCS for its schema versions. The library is loaded by hand so that silobox still
/// starts, and can say what is missing, on a Windows without it.
fn hcs_basic_properties() -> Result<String, HcsError> {
    // SAFETY: the name is NUL-terminated and only System32 is searched.
    let library = unsafe {
        LoadLibraryExW(
            wide("computecore.dll").as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        return Err(HcsError::Unavailable);
    }
    // SAFETY: `library` is loaded and the name is NUL-terminated.
    let entry = unsafe { GetProcAddress(library, c"HcsGetServiceProperties".as_ptr().cast()) };
    let answer = match entry {
        None => Err(HcsError::Unavailable),
        Some(entry) => {
            // SAFETY: this is the documented signature of the function of that name.
            let call: HcsGetServiceProperties = unsafe { std::mem::transmute(entry) };
            let mut result: PWSTR = null_mut();
            let query = wide(r#"{"PropertyTypes":["Basic"]}"#);
            // SAFETY: the query is NUL-terminated and `result` is writable.
            let code = unsafe { call(query.as_ptr(), &mut result) };
            // SAFETY: HCS hands over a NUL-terminated string from LocalAlloc, or null.
            let text = unsafe { take_local_string(result) };
            if code < 0 {
                Err(HcsError::Failed(code))
            } else {
                Ok(text)
            }
        }
    };
    // SAFETY: loaded above; nothing from the library is used after this.
    unsafe { FreeLibrary(library) };
    answer
}

/// Copies a string allocated with `LocalAlloc` and frees it.
///
/// # Safety
/// `text` is null, or a NUL-terminated string from `LocalAlloc` that nobody else frees.
unsafe fn take_local_string(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the caller guarantees a terminator, so every read up to it is in bounds.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from it.
    let copy = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: the caller hands over ownership.
    unsafe { LocalFree(text.cast::<c_void>()) };
    copy
}
