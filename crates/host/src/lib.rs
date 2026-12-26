//! What the Windows host offers to silobox.
//!
//! [`Host::probe`] reads the machine and changes nothing; [`checks`] turns what it read into
//! a list of verdicts and is a pure function, so it is tested without a machine.

mod credentials;
mod pipe;
mod probe;

use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

pub use credentials::{Credentials, ask};
pub use pipe::{Mailbox, hand_down, write_to};

/// State of a Windows service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Not installed.
    Missing,
    /// Installed, not running.
    Stopped,
    /// Running.
    Running,
}

/// State of a Windows optional feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// Turned on.
    Enabled,
    /// Known to Windows, turned off.
    Disabled,
    /// Windows does not list it, or it could not be read.
    Unknown,
}

/// A snapshot of the host.
#[derive(Debug, Clone)]
pub struct Host {
    /// Edition as the registry names it, for example `Professional`.
    pub edition: String,
    /// Build number, for example 26100.
    pub build: u32,
    /// Update revision, the number after the build.
    pub revision: u32,
    /// Whether this process holds administrator rights.
    pub elevated: bool,
    /// Whether Windows itself runs on top of a hypervisor. Not needed; reported so that a
    /// test meant to prove it is not needed can show it was off.
    pub hypervisor: bool,
    /// The `Containers` optional feature.
    pub containers: Feature,
    /// The Host Compute Service.
    pub vmcompute: Service,
    /// The Host Networking Service.
    pub hns: Service,
    /// Answer of HCS to a query for its schema versions, or its error code.
    pub hcs: Result<String, HcsError>,
}

/// Why HCS did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HcsError {
    /// `computecore.dll` or its entry point is not on this Windows.
    Unavailable,
    /// The call failed with this HRESULT.
    Failed(i32),
}

const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
const HCS_E_ACCESS_DENIED: i32 = 0x8037_011B_u32 as i32;

/// Outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Ready.
    Ok,
    /// Not a blocker, or could not be determined.
    Warn,
    /// Windows containers cannot run until this is fixed.
    Fail,
}

/// One line of `silobox doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// What was looked at.
    pub name: &'static str,
    /// The outcome.
    pub verdict: Verdict,
    /// What was found and, if it is wrong, what to do.
    pub detail: String,
}

impl Host {
    /// Reads the machine.
    pub fn probe() -> Self {
        probe::probe()
    }

    /// Only the build number, or 0 if it cannot be read.
    pub fn build_number() -> u32 {
        probe::build_number()
    }
}

/// The memory of the computer, in bytes, or 0 if Windows does not tell.
pub fn memory() -> u64 {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: the structure has the size that it says.
    unsafe { GlobalMemoryStatusEx(&mut status) };
    status.ullTotalPhys
}

/// Judges whether `host` can run Windows containers with process isolation.
pub fn checks(host: &Host) -> Vec<Check> {
    let mut out = Vec::new();
    let mut add = |name, verdict, detail: String| {
        out.push(Check {
            name,
            verdict,
            detail,
        });
    };

    let version = format!("{} {}.{}", host.edition, host.build, host.revision);
    match host.build {
        // Microsoft's version table: Server 2022 images on Windows 11, Server 2025 images
        // from 24H2 (26100).
        26100.. => add(
            "windows",
            Verdict::Ok,
            format!("{version}: Server 2022 and 2025 images"),
        ),
        20348.. => add(
            "windows",
            Verdict::Ok,
            format!("{version}: Server 2022 images"),
        ),
        _ => add(
            "windows",
            Verdict::Fail,
            format!("{version}: Windows 11 or Server 2022 is required"),
        ),
    }
    if host.edition.starts_with("Core") {
        add(
            "edition",
            Verdict::Warn,
            "Home editions are not on Microsoft's list for process isolation".into(),
        );
    }

    match host.containers {
        Feature::Enabled => add("containers feature", Verdict::Ok, "enabled".into()),
        Feature::Disabled => add(
            "containers feature",
            Verdict::Fail,
            "disabled; as administrator: dism.exe /Online /Enable-Feature /FeatureName:Containers /All, then restart Windows".into(),
        ),
        Feature::Unknown => add(
            "containers feature",
            Verdict::Warn,
            "could not be read".into(),
        ),
    }

    for (name, state) in [("vmcompute (HCS)", host.vmcompute), ("hns", host.hns)] {
        match state {
            Service::Running => add(name, Verdict::Ok, "running".into()),
            // Both start on demand.
            Service::Stopped => add(name, Verdict::Ok, "installed, stopped".into()),
            Service::Missing => add(name, Verdict::Fail, "not installed".into()),
        }
    }

    match &host.hcs {
        Ok(answer) => add("hcs api", Verdict::Ok, answer.clone()),
        Err(HcsError::Unavailable) => add(
            "hcs api",
            Verdict::Fail,
            "computecore.dll is not available".into(),
        ),
        Err(HcsError::Failed(code))
            if !host.elevated && [E_ACCESSDENIED, HCS_E_ACCESS_DENIED].contains(code) =>
        {
            add(
                "hcs api",
                Verdict::Warn,
                "access denied; run as administrator to test it".into(),
            );
        }
        Err(HcsError::Failed(code)) => add(
            "hcs api",
            Verdict::Fail,
            format!("failed with {code:#010x}"),
        ),
    }

    if host.elevated {
        add("administrator", Verdict::Ok, "yes".into());
    } else {
        add(
            "administrator",
            Verdict::Warn,
            "no; creating containers through HCS needs it".into(),
        );
    }
    add(
        "hypervisor",
        Verdict::Ok,
        if host.hypervisor {
            "present (not needed)".into()
        } else {
            "absent (not needed)".into()
        },
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Host {
        Host {
            edition: "Professional".into(),
            build: 26100,
            revision: 1,
            elevated: true,
            hypervisor: false,
            containers: Feature::Enabled,
            vmcompute: Service::Running,
            hns: Service::Stopped,
            hcs: Ok("{}".into()),
        }
    }

    fn verdict(host: &Host, name: &str) -> Verdict {
        checks(host)
            .into_iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no check named {name}"))
            .verdict
    }

    #[test]
    fn a_ready_host_passes_without_a_hypervisor() {
        assert!(checks(&ready()).iter().all(|c| c.verdict == Verdict::Ok));
    }

    #[test]
    fn a_disabled_feature_fails_even_if_hcs_answers() {
        let host = Host {
            containers: Feature::Disabled,
            ..ready()
        };
        assert_eq!(verdict(&host, "hcs api"), Verdict::Ok);
        assert_eq!(verdict(&host, "containers feature"), Verdict::Fail);
    }

    #[test]
    fn windows_10_fails() {
        let host = Host {
            build: 19045,
            ..ready()
        };
        assert_eq!(verdict(&host, "windows"), Verdict::Fail);
    }

    #[test]
    fn access_denied_is_a_failure_only_for_an_administrator() {
        for code in [E_ACCESSDENIED, HCS_E_ACCESS_DENIED] {
            let admin = Host {
                hcs: Err(HcsError::Failed(code)),
                ..ready()
            };
            let user = Host {
                elevated: false,
                ..admin.clone()
            };
            assert_eq!(verdict(&admin, "hcs api"), Verdict::Fail);
            assert_eq!(verdict(&user, "hcs api"), Verdict::Warn);
        }
    }
}
