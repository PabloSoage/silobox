//! `run --mine`: a container that is one more program of who runs it, with their user, their folders and the
//! network of the computer. It is how Apptainer runs everything.

use std::path::{Path, PathBuf};

use silobox_engine_linux::Mine;
use silobox_engine_windows::Folder;

use crate::Failure;
use crate::arguments::{UsageError, parse_host};
use crate::container::Request;

/// What programs that run in many computers at once, and those that start them, say with variables.
const PASSED: [&str; 14] = [
    "SLURM_",
    "PMIX_",
    "OMPI_",
    "PRTE_",
    "UCX_",
    "OMP_",
    "MPICH_",
    "I_MPI_",
    "MV2_",
    "FI_",
    "HWLOC_",
    "NCCL_",
    "CUDA_VISIBLE_",
    "GOMP_",
];
/// How variables only for the container are written for Apptainer.
const GIVEN: [&str; 2] = ["APPTAINERENV_", "SINGULARITYENV_"];
/// Folders that the image has its own of.
const OF_IMAGE: [&str; 11] = [
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr",
];

/// Adds it to what is asked for. What was already said there stays.
pub fn apply(request: &mut Request) -> Result<(), Failure> {
    let settings = &mut request.settings;
    if request.user.is_some() || settings.extra.sandbox {
        return Err(UsageError("--mine does not go with -u nor --sandbox".into()).into());
    }
    let own = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = PathBuf::from(
        std::env::var(own).map_err(|_| format!("{own} does not say where your folder is"))?,
    );
    let here = std::env::current_dir()?;
    let who = who(&home);

    let mut share = |from: &Path, to: &str| -> Result<(), Failure> {
        let folders = &mut settings.resources.folders;
        if from.exists() && !folders.iter().any(|f| f.container_path == to) {
            folders.push(Folder {
                host_path: from
                    .to_str()
                    .ok_or("the name of a folder is not Unicode")?
                    .into(),
                container_path: to.into(),
                read_only: false,
            });
        }
        Ok(())
    };
    share(&home, &who.home)?;
    let directory = place(&home, &here, &who.home);
    if let Some((to, true)) = &directory {
        share(&here, to)?;
    }
    if cfg!(target_os = "linux") {
        // Programs of MPI find here those that are beside them, and there who started them.
        share(Path::new("/dev/shm"), "/dev/shm")?;
        if let Some(server) = std::env::var_os("PMIX_SERVER_TMPDIR") {
            share(Path::new(&server), &server.to_string_lossy())?;
        }
    }
    if request.directory.is_none() {
        request.directory = Some(directory.map_or_else(|| who.home.clone(), |(to, _)| to));
    }

    let mut set = |name: &str, value: String| {
        request.environment.entry(name.to_owned()).or_insert(value);
    };
    for (name, value) in std::env::vars() {
        if PASSED.iter().any(|start| name.starts_with(start)) {
            set(&name, value);
        } else if let Some(name) = GIVEN.iter().find_map(|start| name.strip_prefix(start)) {
            set(name, value);
        }
    }
    if ["OMPI_COMM_WORLD_SIZE", "PMIX_RANK"]
        .iter()
        .any(|v| std::env::var_os(v).is_some())
    {
        // Open MPI 4 waits for ever with large messages when it cannot read the memory of the others, as
        // between containers of who is not root. It copies them twice instead.
        set("OMPI_MCA_btl_vader_single_copy_mechanism", "none".into());
    }
    set("HOME", who.home.clone());
    set("USER", who.name.clone());
    set("LOGNAME", who.name.clone());

    if cfg!(any(target_os = "linux", target_os = "android")) {
        if settings.extra.machine {
            return Err("--isolation vm does not go with --mine yet".into());
        }
        if settings.network
            && settings.networks.is_empty()
            && settings.ports.is_empty()
            && !settings.extra.isolated
        {
            settings.extra.same_network = !settings.extra.no_host;
        }
        settings.extra.mine = Some(who);
        // Another one is the first process, for this one to have the number that it has outside.
        settings.extra.first = true;
        if settings.host_name.is_empty()
            && let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname")
            && let Ok(name) = parse_host(name.trim())
        {
            settings.host_name = name;
        }
        // And not as the one that the image says.
        request.user = Some("0".into());
    } else {
        request.user = Some(format!("{}:{}", who.user, who.group));
    }
    Ok(())
}

/// Where the folder `here` is seen, and whether it has to be shared for that. Nothing if the image has another
/// one in its place.
fn place(home: &Path, here: &Path, seen: &str) -> Option<(String, bool)> {
    let real = home.canonicalize();
    let below = here.strip_prefix(home).ok();
    let below = below.or_else(|| here.strip_prefix(real.as_ref().ok()?).ok());
    if let Some(below) = below {
        let parts = below.components().map(|c| c.as_os_str().to_string_lossy());
        return Some((
            parts.fold(seen.to_owned(), |all, part| all + "/" + &part),
            false,
        ));
    }
    if cfg!(windows) {
        return Some(("/work".into(), true));
    }
    let is_of_image = here == Path::new("/") || OF_IMAGE.iter().any(|f| here.starts_with(f));
    (!is_of_image).then(|| here.to_str().map(|h| (h.to_owned(), true)))?
}

#[cfg(unix)]
fn who(home: &Path) -> Mine {
    // SAFETY: take nothing.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    // By now silobox may already be where its containers are, as the root of there.
    let (user, group) = (outside("uid_map", user), outside("gid_map", group));
    let known = ["USER", "LOGNAME"]
        .iter()
        .find_map(|n| std::env::var(n).ok());
    let name = known.filter(|n| is_good(n)).unwrap_or_else(|| "me".into());
    Mine {
        user,
        group,
        home: home.to_string_lossy().into_owned(),
        name,
    }
}

/// The number that a user or a group of here has outside.
#[cfg(unix)]
fn outside(map: &str, number: u32) -> u32 {
    let text = std::fs::read_to_string(Path::new("/proc/self").join(map)).unwrap_or_default();
    find(&text, number).unwrap_or(number)
}

#[cfg(unix)]
fn find(map: &str, number: u32) -> Option<u32> {
    map.lines().find_map(|line| {
        let mut numbers = line.split_whitespace().map(str::parse::<u32>);
        let mut next = || numbers.next()?.ok();
        let (inside, outside, count) = (next()?, next()?, next()?);
        let place = number.checked_sub(inside).filter(|p| *p < count)?;
        outside.checked_add(place)
    })
}

#[cfg(windows)]
fn who(home: &Path) -> Mine {
    let name = home.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_lowercase();
    let name = if is_good(&name) { name } else { "me".into() };
    Mine {
        user: 1000,
        group: 1000,
        home: format!("/home/{name}"),
        name,
    }
}

/// Whether it can be written in a list of users.
fn is_good(name: &str) -> bool {
    let is_part = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    !name.is_empty() && name.bytes().all(is_part)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn users_are_the_ones_of_outside() {
        let map = "         0       1000          1\n         1     100000      65536\n";
        assert_eq!(find(map, 0), Some(1000));
        assert_eq!(find(map, 5), Some(100_004));
        assert_eq!(find(map, 70_000), None);
    }

    #[test]
    fn folders_are_seen_where_they_are() {
        let place = |here: &str| place(Path::new("/home/a"), Path::new(here), "/home/a");
        assert_eq!(
            place("/home/a/x y/z"),
            Some(("/home/a/x y/z".into(), false))
        );
        assert_eq!(place("/home/ab"), Some(("/home/ab".into(), true)));
        assert_eq!(place("/scratch/7"), Some(("/scratch/7".into(), true)));
        assert_eq!(place("/usr/share"), None);
        assert_eq!(place("/"), None);
    }
}
