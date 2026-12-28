//! Changes which driver of Windows has a device of USB: WinUSB, which lets programs use it, or the
//! one that Windows would choose.

use std::io::{Error, Result};
use std::ptr::{from_ref, null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DI_ENUMSINGLEINF, DI_FLAGSEX_ALLOWEXCLUDEDDRVS, DIIDFLAG_INSTALLNULLDRIVER, DiInstallDevice,
    HDEVINFO, RegDisposition_OpenAlways, SP_DEVINFO_DATA, SP_DEVINSTALL_PARAMS_W,
    SP_DRVINFO_DATA_V2_W, SPDIT_CLASSDRIVER, SetupDiBuildDriverInfoList,
    SetupDiCreateDeviceInfoList, SetupDiDestroyDeviceInfoList, SetupDiEnumDriverInfoW,
    SetupDiGetDeviceInstallParamsW, SetupDiOpenDeviceInfoW, SetupDiSetDeviceInstallParamsW,
    SetupDiSetSelectedDriverW,
};
use windows_sys::Win32::Foundation::ERROR_NO_DRIVER_SELECTED;
use windows_sys::Win32::System::Registry::{
    KEY_WRITE, REG_MULTI_SZ, RegCloseKey, RegDeleteValueW, RegSetValueExW,
};

use super::{Node, RegDisposition_OpenExisting, wide};

/// What programs look for to find the ones that silobox has taken.
const FOR_PROGRAMS: &str = "{5B0E9C1D-36F2-4B0C-8E0B-7C6D2C1D9A54}";
const NAME: &str = "DeviceInterfaceGUIDs";

/// A list with one device.
struct One {
    list: HDEVINFO,
    device: SP_DEVINFO_DATA,
}

impl One {
    fn open(name: &str) -> Result<Self> {
        // SAFETY: a new list of any class, which is destroyed with this.
        let list = unsafe { SetupDiCreateDeviceInfoList(null_mut(), null_mut()) };
        if list == -1 {
            return Err(Error::last_os_error());
        }
        let mut one = Self {
            list,
            device: SP_DEVINFO_DATA {
                cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
                ..SP_DEVINFO_DATA::default()
            },
        };
        let name = wide(name);
        // SAFETY: a text that ends in zero, and a structure of the size that it says.
        good(unsafe {
            SetupDiOpenDeviceInfoW(one.list, name.as_ptr(), null_mut(), 0, &mut one.device)
        })?;
        Ok(one)
    }
}

impl Drop for One {
    fn drop(&mut self) {
        // SAFETY: nobody else has it.
        unsafe { SetupDiDestroyDeviceInfoList(self.list) };
    }
}

fn good(done: i32) -> Result<()> {
    match done {
        0 => Err(Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Changes the driver of a device to this one, or to what `how` says without one. Tells whether the
/// computer has to start again.
fn install(one: &One, driver: Option<&SP_DRVINFO_DATA_V2_W>, how: u32) -> Result<bool> {
    let mut again = 0;
    let driver = driver.map_or(null(), from_ref);
    // SAFETY: the structures have the sizes that they say.
    good(unsafe { DiInstallDevice(null_mut(), one.list, &one.device, driver, how, &mut again) })?;
    Ok(again != 0)
}

/// Has a device use WinUSB, whatever it is. Tells whether the computer has to start again.
pub fn take(node: Node, name: &str) -> Result<bool> {
    // Only for those without a driver, and so without a class, does Windows look in all of them.
    let first = install(&One::open(name)?, None, DIIDFLAG_INSTALLNULLDRIVER)?;
    // The other drivers take it away when they go.
    let done = leave_setting(node).and_then(|()| choose(name));
    done.map(|again| first || again).inspect_err(|_| {
        // Better the one that it had than none.
        let _ = give(node, name);
    })
}

fn choose(name: &str) -> Result<bool> {
    let mut one = One::open(name)?;
    let folder = std::env::var("windir").map_err(Error::other)?;
    let file = wide(&format!(r"{folder}\INF\winusb.inf"));
    let mut how = SP_DEVINSTALL_PARAMS_W {
        cbSize: size_of::<SP_DEVINSTALL_PARAMS_W>() as u32,
        ..Default::default()
    };
    let mut driver = SP_DRVINFO_DATA_V2_W {
        cbSize: size_of::<SP_DRVINFO_DATA_V2_W>() as u32,
        ..Default::default()
    };
    // SAFETY: the structures have the sizes that they say, and the path fits where it is copied,
    // with a zero after it.
    unsafe {
        good(SetupDiGetDeviceInstallParamsW(
            one.list,
            &one.device,
            &mut how,
        ))?;
        how.Flags |= DI_ENUMSINGLEINF;
        how.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
        let mut path = how.DriverPath;
        path[..file.len()].copy_from_slice(&file);
        how.DriverPath = path;
        good(SetupDiSetDeviceInstallParamsW(one.list, &one.device, &how))?;
        good(SetupDiBuildDriverInfoList(
            one.list,
            &mut one.device,
            SPDIT_CLASSDRIVER,
        ))?;
        good(SetupDiEnumDriverInfoW(
            one.list,
            &one.device,
            SPDIT_CLASSDRIVER,
            0,
            &mut driver,
        ))?;
        good(SetupDiSetSelectedDriverW(
            one.list,
            &mut one.device,
            &mut driver,
        ))?;
    }
    install(&one, Some(&driver), 0)
}

/// Lets Windows choose the driver of a device.
pub fn give(node: Node, name: &str) -> Result<bool> {
    if node.setting(NAME).is_some_and(|all| all == [FOR_PROGRAMS])
        && let Some(key) = node.key(KEY_WRITE, RegDisposition_OpenExisting)
    {
        let name = wide(NAME);
        // SAFETY: the text ends in zero, and the key is closed once.
        unsafe {
            RegDeleteValueW(key, name.as_ptr());
            RegCloseKey(key);
        }
    }
    let one = One::open(name)?;
    install(&one, None, 0).or_else(|error| match error.raw_os_error() {
        // It has none for it.
        Some(why) if why == ERROR_NO_DRIVER_SELECTED as i32 => {
            install(&one, None, DIIDFLAG_INSTALLNULLDRIVER)
        }
        _ => Err(error),
    })
}

/// Leaves with the device what programs look for. Without it WinUSB has it, but nobody finds it.
fn leave_setting(node: Node) -> Result<()> {
    if node.setting(NAME).is_some_and(|all| !all.is_empty()) {
        return Ok(());
    }
    let key = node.key(KEY_WRITE, RegDisposition_OpenAlways);
    let key = key.ok_or_else(|| Error::from(std::io::ErrorKind::PermissionDenied))?;
    let mut value = wide(FOR_PROGRAMS);
    value.push(0);
    let name = wide(NAME);
    let size = size_of_val(value.as_slice()) as u32;
    // SAFETY: the texts end in zero, and the value has that size. The key is closed once.
    let done = unsafe {
        let done = RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_MULTI_SZ,
            value.as_ptr().cast(),
            size,
        );
        RegCloseKey(key);
        done
    };
    match done {
        0 => Ok(()),
        error => Err(Error::from_raw_os_error(error as i32)),
    }
}
