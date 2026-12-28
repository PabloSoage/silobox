//! Changes which driver of Windows has a device of USB: WinUSB, which lets programs use it, or the
//! one that Windows would choose.

use std::io::{Error, Result};
use std::ptr::null_mut;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DI_ENUMSINGLEINF, DI_FLAGSEX_ALLOWEXCLUDEDDRVS, DiInstallDevice, HDEVINFO,
    RegDisposition_OpenAlways, SP_DEVINFO_DATA, SP_DEVINSTALL_PARAMS_W, SP_DRVINFO_DATA_V2_W,
    SPDIT_CLASSDRIVER, SetupDiBuildDriverInfoList, SetupDiCreateDeviceInfoList,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDriverInfoW, SetupDiGetDeviceInstallParamsW,
    SetupDiOpenDeviceInfoW, SetupDiSetDeviceInstallParamsW, SetupDiSetSelectedDriverW,
};
use windows_sys::Win32::System::Registry::{KEY_WRITE, REG_MULTI_SZ, RegCloseKey, RegSetValueExW};
use windows_sys::core::GUID;

use super::{Node, wide};

/// What programs look for to find the ones that silobox has taken.
const FOR_PROGRAMS: &str = "{5B0E9C1D-36F2-4B0C-8E0B-7C6D2C1D9A54}";
const NAME: &str = "DeviceInterfaceGUIDs";
/// The class of those that have WinUSB: `USBDevice`.
const CLASS: GUID = GUID::from_u128(0x88bae032_5a81_49f0_bc3d_a4ff138216d6);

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

/// Has a device use WinUSB, whatever it is. Tells whether the computer has to start again.
pub fn take(node: Node, name: &str) -> Result<bool> {
    leave_setting(node)?;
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
    let mut again = 0;
    // SAFETY: the structures have the sizes that they say, and the path fits where it is copied,
    // with a zero after it.
    unsafe {
        // Its drivers are of this class, and only those of the class of the device are seen.
        one.device.ClassGuid = CLASS;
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
        good(DiInstallDevice(
            null_mut(),
            one.list,
            &one.device,
            &driver,
            0,
            &mut again,
        ))?;
    }
    Ok(again != 0)
}

/// Lets Windows choose the driver of a device.
pub fn give(name: &str) -> Result<bool> {
    let one = One::open(name)?;
    let mut again = 0;
    // SAFETY: the structures have the sizes that they say. Without a driver, Windows looks for it.
    let done =
        unsafe { DiInstallDevice(null_mut(), one.list, &one.device, null_mut(), 0, &mut again) };
    good(done)?;
    Ok(again != 0)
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
