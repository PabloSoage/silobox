//! Processes that can do nothing in Windows but use what this engine gives them.
//!
//! The processes that run programs have a token whose restricting identifier was made up for
//! their container. Windows only lets them open what names it, which are the other processes of
//! the same container: no files, no registry, no other programs. Windows does not look at that
//! for the network, so the token is also one of an application container without capabilities,
//! which the firewall does not let out. It needs no profile, so nothing is written in the
//! registry. They also have the lowest integrity, no privileges, no console, and only the handles
//! in a list.
//!
//! The [inner half](crate::inner) of the supervisor is made in the same way, but it can use the
//! network, and has one more identifier, for the programs not to open it. If the container has no
//! network, it has none either, as another application container: what a program does to the memory
//! that both share cannot get it one.
//!
//! Not even the libraries of Windows can be loaded that way, so their first thread starts with
//! more rights, and [`lock`] takes them away before any program runs.

use std::io::Error;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx,
    GetSecurityDescriptorDacl, GetTokenInformation, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, SecurityImpersonation, SetKernelObjectSecurity, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ALL_ACCESS, TOKEN_DEFAULT_DACL, TOKEN_GROUPS,
    TOKEN_MANDATORY_LABEL, TOKEN_USER, TokenDefaultDacl, TokenGroups, TokenImpersonation,
    TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_TYPE_CHAR, GetFileType};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetCurrentProcessId, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_BASIC_INFORMATION, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, SetThreadToken, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::errno::Errno;
use crate::wire::{self, Want};
use crate::{memory, shared};

/// What `GetTokenInformation` tells about a group that only serves to deny.
const DENY_ONLY: u32 = 0x10;
const IS_INTEGRITY: u32 = 0x20;
/// All the application containers.
const APPLICATIONS: &str = "S-1-15-2-1";
/// Nothing can be lower.
const UNTRUSTED: &str = "S-1-16-0";

windows_link::link!("ntdll.dll" "system" fn NtSuspendProcess(process: HANDLE) -> i32);
windows_link::link!("ntdll.dll" "system" fn NtResumeProcess(process: HANDLE) -> i32);
windows_link::link!("ntdll.dll" "system" fn NtCreateLowBoxToken(
    token: *mut HANDLE,
    from: HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    package: PSID,
    capabilities: u32,
    capability: *const SID_AND_ATTRIBUTES,
    handles: u32,
    handle: *const HANDLE
) -> i32);

fn failure(what: &str) -> String {
    format!("{what}: {}", Error::last_os_error())
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// Something that Windows allocated.
struct Local(*mut std::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Windows gave it to whoever made this value.
        unsafe { LocalFree(self.0) };
    }
}

/// A handle that is closed at the end.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: only this value has it.
        unsafe { CloseHandle(self.0) };
    }
}

fn sid(text: &str) -> Result<Local, String> {
    let mut sid: PSID = null_mut();
    // SAFETY: the text ends in zero, and the pointer can be written.
    if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
        return Err(failure("an identifier cannot be made"));
    }
    Ok(Local(sid))
}

/// What a token says about something, aligned for any of the structures.
fn ask(token: HANDLE, what: i32) -> Result<Vec<u64>, String> {
    let mut size = 0;
    // SAFETY: the first call only tells the size, and the second has it.
    unsafe {
        GetTokenInformation(token, what, null_mut(), 0, &mut size);
        let mut out = vec![0_u64; (size as usize).div_ceil(8).max(1)];
        if GetTokenInformation(token, what, out.as_mut_ptr().cast(), size, &mut size) == 0 {
            return Err(failure("who runs this is not known"));
        }
        Ok(out)
    }
}

fn set_integrity(token: HANDLE) -> Result<(), String> {
    let sid = sid(UNTRUSTED)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid.0,
            Attributes: IS_INTEGRITY,
        },
    };
    let size = size_of_val(&label) as u32;
    // SAFETY: the structure is the one of this class.
    let set =
        unsafe { SetTokenInformation(token, TokenIntegrityLevel, (&raw const label).cast(), size) };
    if set == 0 {
        return Err(failure("the integrity cannot be lowered"));
    }
    Ok(())
}

/// Who the processes of a container are: names made up for it, that nothing else in Windows knows.
pub struct Cell {
    own: Owned,
    /// The one that programs have.
    programs: (String, Local),
    /// The one that only the supervisor has.
    supervisor: (String, Local),
    /// The application container of the programs.
    package: (String, Local),
    /// The one of the supervisor, if there is no network.
    alone: (String, Local),
}

/// How some processes of a container are made.
pub struct Jail {
    /// The folder for the names of what they make, which goes away with these.
    _names: Vec<Owned>,
    /// The token that they keep.
    token: Owned,
    /// The one of the first thread, until [`lock`].
    first: Owned,
    /// Who may use them.
    descriptor: Local,
    job: HANDLE,
    handles: Vec<HANDLE>,
    errors: Option<Owned>,
    program: Vec<u16>,
    environment: Vec<u16>,
    directory: Vec<u16>,
    /// Whether they use graphics cards.
    graphics: bool,
    /// Whether what they run is of 32 bits.
    narrow: bool,
    supervises: bool,
}

// SAFETY: they are handles, and memory of Windows that does not change. All can be used from any
// thread.
unsafe impl Send for Jail {}
// SAFETY: as above.
unsafe impl Sync for Jail {}

impl Cell {
    /// For a new container.
    pub fn new() -> Result<Self, String> {
        let mut own = null_mut();
        // SAFETY: the pointer can be written.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) } == 0 {
            return Err(failure("the token cannot be read"));
        }
        let mut random = [[0_u32; 7]; 2];
        // SAFETY: that is the size of the buffer.
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                random.as_mut_ptr().cast(),
                size_of_val(&random) as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err("no random numbers".into());
        }
        let numbers = random.map(|r| r.map(|n| n.to_string()).join("-"));
        let named = |name: String| sid(&name).map(|sid| (name, sid));
        Ok(Self {
            own: Owned(own),
            programs: named(format!("S-1-9-{}", numbers[0]))?,
            supervisor: named(format!("S-1-9-{}", numbers[1]))?,
            // The identifiers of application containers have this start and this length.
            package: named(format!("S-1-15-2-{}", numbers[0]))?,
            alone: named(format!("S-1-15-2-{}", numbers[1]))?,
        })
    }

    /// For the processes that run programs, which belong to `job` and have `handles`.
    pub fn for_programs(
        &self,
        job: HANDLE,
        handles: Vec<HANDLE>,
        graphics: bool,
        narrow: bool,
    ) -> Result<Jail, String> {
        let package = Some(&self.package);
        if graphics {
            crate::desktop::share(sid(APPLICATIONS)?.0)?;
        }
        let jail = self.jail(false, job, (handles, errors()), graphics, package)?;
        Ok(Jail { narrow, ..jail })
    }

    /// For the half of the supervisor that has no rights. It can use the network, unless it is
    /// `alone`, and the processes of the programs, which cannot use it.
    pub fn for_supervisor(
        &self,
        job: HANDLE,
        handles: Vec<HANDLE>,
        errors: std::fs::File,
        alone: bool,
    ) -> Result<Jail, String> {
        let errors = Owned(errors.into_raw_handle());
        let package = alone.then_some(&self.alone);
        self.jail(true, job, (handles, Some(errors)), false, package)
    }

    fn jail(
        &self,
        supervises: bool,
        job: HANDLE,
        (mut handles, errors): (Vec<HANDLE>, Option<Owned>),
        graphics: bool,
        package: Option<&(String, Local)>,
    ) -> Result<Jail, String> {
        let own = &self.own;
        let user = ask(own.0, TokenUser)?;
        let groups = ask(own.0, TokenGroups)?;
        // SAFETY: that is what Windows wrote in them, and they outlive what is taken from them.
        let (user, groups) = unsafe {
            let user = &*user.as_ptr().cast::<TOKEN_USER>();
            let groups = groups.as_ptr().cast::<TOKEN_GROUPS>();
            let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
            let groups = std::slice::from_raw_parts(first, (*groups).GroupCount as usize);
            (user.User, groups)
        };

        let mut text = null_mut();
        // SAFETY: the identifier is valid, and the text is copied before it is freed.
        let user_name = unsafe {
            if ConvertSidToStringSidW(user.Sid, &mut text) == 0 {
                return Err(failure("who runs this is not known"));
            }
            let text = Local(text.cast());
            let start = text.0.cast::<u16>();
            let length = (0..).take_while(|&i| *start.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(start, length))
        };
        let mut access = format!("D:(A;;GA;;;SY)(A;;GA;;;{user_name})");
        let name = if supervises {
            &self.supervisor
        } else {
            &self.programs
        };
        for (name, _) in [name].into_iter().chain(package) {
            access += &format!("(A;;GA;;;{name})");
        }
        access += &format!("S:(ML;;NW;;;{UNTRUSTED})");
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero, and the pointer can be written.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(access).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if made == 0 {
            return Err(failure("the rights of the processes cannot be made"));
        }
        let descriptor = Local(descriptor);

        let entry = |sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        };
        // The drivers for Vulkan open libraries, devices and settings that everybody can. With this
        // Windows still asks that an application without any rights could do it.
        let everybody = if graphics {
            let all = ["S-1-5-32-545", "S-1-1-0", "S-1-5-12"].map(sid);
            all.into_iter().collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let mut only = vec![entry(self.programs.1.0)];
        only.extend(everybody.iter().map(|s| entry(s.0)));
        if supervises {
            only.push(entry(self.supervisor.1.0));
        }
        let limit = |only: &[SID_AND_ATTRIBUTES]| {
            let token = restrict(own.0, only)?;
            match package {
                Some(package) => confine(&token, &package.1),
                None => Ok(token),
            }
        };
        let token = limit(&only)?;
        // The same rights as this process. Without a list, Windows would not let a restricted
        // process use it.
        let mut same = only;
        same.push(entry(user.Sid));
        let useful = groups
            .iter()
            .filter(|g| g.Attributes & (DENY_ONLY | IS_INTEGRITY) == 0);
        same.extend(useful.map(|g| entry(g.Sid)));
        let wider = limit(&same)?;
        let mut first = null_mut();
        // SAFETY: the token is valid and the pointer can be written.
        let copied = unsafe {
            DuplicateTokenEx(
                wider.0,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut first,
            )
        };
        if copied == 0 {
            return Err(failure("the token cannot be copied"));
        }
        let first = Owned(first);

        // For what they make, as threads.
        let (mut present, mut list, mut default) = (0, null_mut(), 0);
        // SAFETY: the descriptor is valid and outlives the list, which Windows copies.
        let set = unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut list, &mut default) != 0 && {
                let list = TOKEN_DEFAULT_DACL { DefaultDacl: list };
                let size = size_of_val(&list) as u32;
                let list = (&raw const list).cast();
                // A process may look at its own token, as in the rest of Windows.
                (!graphics
                    || SetKernelObjectSecurity(token.0, DACL_SECURITY_INFORMATION, descriptor.0)
                        != 0)
                    && SetTokenInformation(token.0, TokenDefaultDacl, list, size) != 0
                    && SetTokenInformation(first.0, TokenDefaultDacl, list, size) != 0
            }
        };
        if !set {
            return Err(failure("the rights of the processes cannot be set"));
        }

        handles.extend(errors.iter().map(|e| e.0));
        for &handle in &handles {
            // SAFETY: the caller has them open. Only what is in the list is inherited.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return Err(failure("the processes cannot share what they need"));
            }
        }
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        // Nothing else of this environment is any of their business.
        let mut environment = Vec::new();
        for name in ["SystemRoot", "SILOBOX_TIMINGS", "SILOBOX_TRACE"] {
            if let Some(value) = std::env::var_os(name) {
                environment.extend(name.encode_utf16().chain([u16::from(b'=')]));
                environment.extend(wide(value));
            }
        }
        environment.extend([0, 0]);
        let program = std::env::current_exe().map_err(|e| e.to_string())?;
        let names = if graphics {
            folder_for_names(&self.package.0, &descriptor)
        } else {
            Vec::new()
        };
        Ok(Jail {
            _names: names,
            token,
            first,
            descriptor,
            job,
            handles,
            errors,
            program: wide(program),
            environment,
            directory: wide(root),
            graphics,
            narrow: false,
            supervises,
        })
    }
}

impl Jail {
    /// Starts one with these arguments, which have to be simple words.
    pub fn start(&self, arguments: &[&str]) -> Result<Prisoner, String> {
        /// Windows chooses where it puts its own, and one time in eight it is where programs may
        /// want something, or in four with graphics cards.
        const TRIES: u32 = 40;
        /// How long the last one may still count for the job, which may only have one.
        const LEAVING: Duration = Duration::from_secs(5);
        let mut left = None;
        for _ in 0..TRIES {
            let made = loop {
                match self.try_start(arguments) {
                    // `ERROR_NOT_ENOUGH_QUOTA`
                    Err((_, 1816)) if left.is_some_and(|l: Instant| l.elapsed() < LEAVING) => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => break other,
                }
            };
            if let Some(prisoner) = made.map_err(|e| e.0)? {
                return Ok(prisoner);
            }
            left = Some(Instant::now());
        }
        Err("the addresses that programs want are taken".into())
    }

    /// Returns nothing if Windows has put something where it cannot be. With an error goes the
    /// number that Windows gives to it, or 0.
    fn try_start(&self, arguments: &[&str]) -> Result<Option<Prisoner>, (String, i32)> {
        let mut line = wide(format!("silobox {}", arguments.join(" ")));
        let (jobs, no_children) = ([self.job], [1_u32]);
        let failed = |error| (error, 0);
        let mut attributes = Attributes::new(4).map_err(failed)?;
        // `PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_OFF`: Windows puts its own
        // below 4 GB, also at random. Code of 32 bits only gets to what it knows of each thread there.
        let low = [2_u64 << 20];
        // SAFETY: all of them outlive the list.
        unsafe {
            attributes
                .set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &self.handles)
                .map_err(failed)?;
            attributes
                .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
                .map_err(failed)?;
            if self.narrow {
                attributes
                    .set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &low)
                    .map_err(failed)?;
            }
            if !self.supervises {
                // It cannot start others. With this Windows does not let the supervisor open the
                // ones of the programs, so its job is what says it.
                attributes
                    .set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &no_children)
                    .map_err(failed)?;
            }
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdError = self.errors.as_ref().map_or(null_mut(), |e| e.0);
        startup.lpAttributeList = attributes.list();
        let rights = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: 0,
        };
        let mut made = PROCESS_INFORMATION::default();
        // SAFETY: all the texts end in zero, the line can be written, and the structures last.
        let started = unsafe {
            CreateProcessAsUserW(
                self.token.0,
                self.program.as_ptr(),
                line.as_mut_ptr(),
                &rights,
                &rights,
                1,
                CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | DETACHED_PROCESS
                    | EXTENDED_STARTUPINFO_PRESENT,
                self.environment.as_ptr().cast(),
                self.directory.as_ptr(),
                &startup.StartupInfo,
                &mut made,
            )
        };
        if started == 0 {
            let number = Error::last_os_error().raw_os_error();
            return Err((failure("a process cannot be started"), number.unwrap_or(0)));
        }
        let prisoner = Prisoner(Owned(made.hProcess));
        let thread = Owned(made.hThread);
        if !memory::reserve_early(prisoner.0.0, self.graphics, self.narrow) {
            prisoner.kill();
            prisoner.wait();
            return Ok(None);
        }
        // SAFETY: both handles are valid, and the thread has not started.
        let ready = unsafe {
            SetThreadToken(&thread.0, self.first.0) != 0 && load_in_one_thread(prisoner.0.0)
        };
        if !ready {
            let error = failure("a process cannot be prepared");
            prisoner.kill();
            return Err((error, 0));
        }
        // SAFETY: as above.
        unsafe { ResumeThread(thread.0) };
        Ok(Some(prisoner))
    }
}

/// Makes Windows load the libraries of a process that has not started in its first thread, as the
/// others do not have the rights.
unsafe fn load_in_one_thread(process: HANDLE) -> bool {
    /// `ProcessParameters` in the `PEB`.
    const PARAMETERS: usize = 0x20;
    /// `LoaderThreads` in `RTL_USER_PROCESS_PARAMETERS`.
    const THREADS: usize = 0x40c;
    let mut about = PROCESS_BASIC_INFORMATION::default();
    let mut parameters = 0_usize;
    let one = 1_u32;
    // SAFETY: the buffers have the sizes told, and the caller gives a process whose memory
    // nobody uses yet.
    unsafe {
        NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            (&raw mut about).cast(),
            size_of_val(&about) as u32,
            null_mut(),
        ) == 0
            && ReadProcessMemory(
                process,
                about.PebBaseAddress.byte_add(PARAMETERS).cast(),
                (&raw mut parameters).cast(),
                size_of_val(&parameters),
                null_mut(),
            ) != 0
            && WriteProcessMemory(
                process,
                (parameters + THREADS) as *const _,
                (&raw const one).cast(),
                size_of_val(&one),
                null_mut(),
            ) != 0
    }
}

/// A token that can only be used where both it and one of `only` are allowed.
fn restrict(token: HANDLE, only: &[SID_AND_ATTRIBUTES]) -> Result<Owned, String> {
    let mut out = null_mut();
    // SAFETY: the list has that size, and the pointer can be written.
    let made = unsafe {
        CreateRestrictedToken(
            token,
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            only.len() as u32,
            only.as_ptr(),
            &mut out,
        )
    };
    if made == 0 {
        return Err(failure("the rights cannot be taken away"));
    }
    Ok(Owned(out))
}

/// The same token, for an application container that has nothing.
fn confine(token: &Owned, package: &Local) -> Result<Owned, String> {
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let mut out = null_mut();
    // SAFETY: the structure and the identifier are valid, the lists empty, and the pointer can be
    // written.
    let status = unsafe {
        NtCreateLowBoxToken(
            &mut out,
            token.0,
            TOKEN_ALL_ACCESS,
            &attributes,
            package.0,
            0,
            null(),
            0,
            null(),
        )
    };
    if status != 0 {
        return Err(format!("the token cannot be confined: {status:#x}"));
    }
    Ok(Owned(out))
}

/// Makes the folder where an application container has the names of what it makes, as Windows does
/// for the ones that it starts. The driver of AMD does not work without it, and only that.
fn folder_for_names(package: &str, descriptor: &Local) -> Vec<Owned> {
    windows_link::link!("kernel32.dll" "system" fn ProcessIdToSessionId(process: u32, session: *mut u32) -> i32);
    windows_link::link!("ntdll.dll" "system" fn NtCreateDirectoryObject(out: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES) -> i32);
    windows_link::link!("ntdll.dll" "system" fn NtCreateSymbolicLinkObject(out: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES, target: *const UNICODE_STRING) -> i32);
    windows_link::link!("ntdll.dll" "system" fn NtCreateMutant(out: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES, owned: u8) -> i32);
    const ALL: u32 = 0xf_000f;
    const ALL_OF_LINK: u32 = 0xf_0001;
    const ALL_OF_LOCK: u32 = 0x1f_0001;
    const ANY_CASE: u32 = 0x40;
    let mut session = 0;
    // SAFETY: the pointer can be written.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    let place = if session == 0 {
        format!(r"\AppContainerNamedObjects\{package}")
    } else {
        format!(r"\Sessions\{session}\AppContainerNamedObjects\{package}")
    };
    let text = |text: &[u16]| UNICODE_STRING {
        Length: ((text.len() - 1) * 2) as u16,
        MaximumLength: (text.len() * 2) as u16,
        Buffer: text.as_ptr().cast_mut(),
    };
    let about = |root: HANDLE, name: &UNICODE_STRING| OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: name,
        Attributes: ANY_CASE,
        SecurityDescriptor: descriptor.0.cast(),
        SecurityQualityOfService: null(),
    };
    let place = wide(place);
    let place = text(&place);
    let mut folder = null_mut();
    // SAFETY: the structures and the texts last until it ends, and the pointer can be written.
    if unsafe { NtCreateDirectoryObject(&mut folder, ALL, &about(null_mut(), &place)) } < 0 {
        return Vec::new();
    }
    let mut all = vec![Owned(folder)];
    for name in ["Local", "Global", "Session"] {
        let name = wide(name);
        let name = text(&name);
        let mut link = null_mut();
        // SAFETY: as above.
        let made = unsafe {
            NtCreateSymbolicLinkObject(&mut link, ALL_OF_LINK, &about(folder, &name), &place)
        };
        if made >= 0 {
            all.push(Owned(link));
        }
    }
    // If the driver of NVIDIA makes these, the one of AMD cannot open them.
    for name in ["__DDrawExclMode__", "__DDrawCheckExclMode__"] {
        let name = wide(name);
        let name = text(&name);
        let mut lock = null_mut();
        // SAFETY: as above.
        if unsafe { NtCreateMutant(&mut lock, ALL_OF_LOCK, &about(folder, &name), 0) } >= 0 {
            all.push(Owned(lock));
        }
    }
    all
}

/// Where to tell errors, if it is not a console: it can only be written.
fn errors() -> Option<Owned> {
    let mut out = null_mut();
    // SAFETY: takes a handle of this process, or none, and the pointers can be written.
    unsafe {
        let from = GetStdHandle(STD_ERROR_HANDLE);
        let mut flags = 0;
        if from.is_null()
            || from == INVALID_HANDLE_VALUE
            || GetHandleInformation(from, &mut flags) == 0
            || GetFileType(from) == FILE_TYPE_CHAR
        {
            return None;
        }
        let me = GetCurrentProcess();
        let copied = DuplicateHandle(me, from, me, &mut out, FILE_GENERIC_WRITE, 1, 0);
        (copied != 0).then(|| Owned(out))
    }
}

/// The more unusual things to say when a process is started.
struct Attributes(Vec<u64>);

impl Attributes {
    fn new(count: u32) -> Result<Self, String> {
        let mut size = 0;
        // SAFETY: the first call only tells the size, and the second has it.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
            let mut out = vec![0_u64; size.div_ceil(8)];
            if InitializeProcThreadAttributeList(out.as_mut_ptr().cast(), count, 0, &mut size) == 0
            {
                return Err(failure("a process cannot be described"));
            }
            Ok(Self(out))
        }
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    /// The value has to be there until the process is started.
    unsafe fn set<T>(&mut self, what: u32, value: &[T]) -> Result<(), String> {
        // SAFETY: the list is ready, and the caller keeps the value.
        let set = unsafe {
            UpdateProcThreadAttribute(
                self.list(),
                0,
                what as usize,
                value.as_ptr().cast(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        };
        if set == 0 {
            return Err(failure("a process cannot be described"));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: it was made in `new`.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// A process that a [`Jail`] started.
pub struct Prisoner(Owned);

// SAFETY: it is a handle, which any thread can use.
unsafe impl Send for Prisoner {}
// SAFETY: as above.
unsafe impl Sync for Prisoner {}

impl AsRawHandle for Prisoner {
    fn as_raw_handle(&self) -> HANDLE {
        self.0.0
    }
}

impl Prisoner {
    /// Asks the guard for one, to run programs.
    pub fn ask(slot: usize) -> Result<Self, Errno> {
        let child = wire::ask_file(&Want::Worker(slot))?;
        let child = Self(Owned(child.into_raw_handle()));
        shared::add_process(child.handle());
        Ok(child)
    }

    /// How the guard tells the other half which one it is.
    pub fn tell(&self, give: impl FnOnce(&Self) -> Result<usize, Errno>) -> Result<usize, Errno> {
        give(self)
    }

    /// Lets go of one that has ended.
    pub fn forget(self) {
        shared::forget_process(self.handle());
    }

    pub fn handle(&self) -> HANDLE {
        self.0.0
    }

    /// Stops it where it is, or lets it go on.
    pub fn pause(&self, paused: bool) {
        // SAFETY: the handle is open. It may have ended, and then nothing happens.
        unsafe {
            if paused {
                NtSuspendProcess(self.handle());
            } else {
                NtResumeProcess(self.handle());
            }
        }
    }

    /// Its exit code, if it has ended.
    pub fn status(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is valid, and the code can be written.
        unsafe {
            (WaitForSingleObject(self.0.0, 0) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.0.0, &mut code) != 0)
                .then_some(code)
        }
    }

    pub fn kill(&self) {
        // SAFETY: the handle is valid.
        unsafe { TerminateProcess(self.0.0, 1) };
    }

    pub fn wait(&self) {
        // SAFETY: the handle is valid.
        unsafe { WaitForSingleObject(self.0.0, INFINITE) };
    }
}

/// The same as [`lock`], in a process that runs programs.
pub fn lock_programs() -> Result<(), String> {
    lock()
}

/// Takes away from this process the rights that it needed to start. For ever.
pub fn lock() -> Result<(), String> {
    // What Windows only gets ready the first time, and could not later.
    let mut some = [0_u8; 8];
    // SAFETY: that is the size of the buffer.
    unsafe {
        BCryptGenRandom(
            null_mut(),
            some.as_mut_ptr(),
            some.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    let _ = std::hash::RandomState::new();
    crate::plug::prepare();
    let mut own = null_mut();
    // SAFETY: the pointer can be written.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut own) } == 0 {
        return Err(failure("the token cannot be opened"));
    }
    let own = Owned(own);
    set_integrity(own.0)?;
    // SAFETY: takes no arguments.
    if unsafe { RevertToSelf() } == 0 {
        return Err(failure("the rights cannot be left"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    /// Whether something with these rights can read a file, write one, connect to this process and
    /// open it.
    fn tries(jail: &Jail) -> [bool; 4] {
        set_integrity(jail.token.0).unwrap();
        let mut token = null_mut();
        // SAFETY: the token is valid and the pointer can be written.
        let copied = unsafe {
            DuplicateTokenEx(
                jail.token.0,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut token,
            )
        };
        assert_ne!(copied, 0);
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let new = std::env::temp_dir().join("silobox-jail-test");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // SAFETY: only this thread changes, and it goes back before anything else.
        unsafe {
            assert_ne!(SetThreadToken(null(), token), 0);
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id());
            let out = [
                std::fs::read(file).is_ok(),
                std::fs::write(&new, "x").is_ok(),
                std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok(),
                !process.is_null(),
            ];
            RevertToSelf();
            CloseHandle(token);
            out
        }
    }

    #[test]
    fn nothing_of_windows_can_be_used() {
        let cell = Cell::new().unwrap();
        let programs = cell
            .for_programs(null_mut(), Vec::new(), false, false)
            .unwrap();
        assert_eq!(tries(&programs), [false; 4]);
        // The supervisor has the network.
        let errors = std::fs::File::open("NUL").unwrap();
        let supervisor = cell.for_supervisor(null_mut(), Vec::new(), errors, false);
        assert_eq!(tries(&supervisor.unwrap()), [false, false, true, false]);
        // Not when there is none for the container.
        let errors = std::fs::File::open("NUL").unwrap();
        let supervisor = cell.for_supervisor(null_mut(), Vec::new(), errors, true);
        assert_eq!(tries(&supervisor.unwrap()), [false; 4]);
    }
}
