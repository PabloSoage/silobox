//! What `build` is given through its input: a Dockerfile, or an archive with all the files.

use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use crate::Failure;
use crate::builder::Build;
use crate::container::new_id;
use crate::copy::receive;
use crate::unzip;

/// A folder with what has come, which goes away with this.
pub struct Given(PathBuf);

impl Given {
    /// Reads the input if `build` asks for it with a `-`, and has it look at what came.
    pub fn take(build: &mut Build, input: impl Read + Send) -> Result<Option<Self>, Failure> {
        let is_dash = |path: &Path| path == Path::new("-");
        let is_file = build.file.as_deref().is_some_and(is_dash);
        if !is_dash(&build.context) && !is_file {
            return Ok(None);
        }
        if is_dash(&build.context) && is_file {
            return Err("the input cannot be the folder and the Dockerfile at once".into());
        }
        let given = Self::new()?;
        let mut input = BufReader::with_capacity(256 << 10, input);
        if is_file {
            let path = given.0.join("Dockerfile");
            io::copy(&mut input, &mut File::create_new(&path)?)?;
            build.file = Some(path);
            return Ok(Some(given));
        }
        let mut input = BufReader::with_capacity(256 << 10, unzip::open(input)?);
        let start = fill(&mut input, 512)?;
        if start.is_empty() {
            return Err("nothing has come through the input".into());
        }
        let is_archive = is_tar(&start);
        let mut all = start.as_slice().chain(input);
        let files = given.files();
        fs::create_dir(&files)?;
        if is_archive {
            receive(all, &files)?;
            given.becomes(build)?;
        } else {
            if build.file.is_some() {
                return Err("with -f, what comes through the input has to be an archive".into());
            }
            io::copy(&mut all, &mut File::create_new(files.join("Dockerfile"))?)?;
            build.context = files;
        }
        Ok(Some(given))
    }

    /// Where the files are.
    pub fn files(&self) -> PathBuf {
        self.0.join("files")
    }

    /// Has a build look at them, also for its Dockerfile. What somebody else has made cannot have
    /// silobox read other files of this computer with it.
    pub fn becomes(&self, build: &mut Build) -> Result<(), Failure> {
        let files = self.files();
        let file = files.join(build.file.as_deref().unwrap_or(Path::new("Dockerfile")));
        for read in [&file, &files.join(".dockerignore")] {
            let name = read.strip_prefix(&files).unwrap_or(read).display();
            match read.canonicalize() {
                Ok(real) if real.starts_with(files.canonicalize()?) => {}
                Ok(_) => return Err(format!("{name}: it is out of the folder").into()),
                Err(_) if *read == file => {
                    return Err(format!("{name}: not in what has come").into());
                }
                Err(_) => {}
            }
        }
        build.file = Some(file);
        build.context = files;
        Ok(())
    }

    /// Nobody else can enter it, as others may write in the folder where it is.
    pub fn new() -> Result<Self, Failure> {
        let path = std::env::temp_dir().join(format!("silobox-build-{}", new_id()));
        let maker = DirBuilder::new();
        #[cfg(unix)]
        let maker = {
            let mut maker = maker;
            std::os::unix::fs::DirBuilderExt::mode(&mut maker, 0o700);
            maker
        };
        maker.create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Given {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The first `size` bytes, or all if there are fewer.
fn fill(input: &mut impl BufRead, size: u64) -> io::Result<Vec<u8>> {
    let mut start = Vec::new();
    input.take(size).read_to_end(&mut start)?;
    Ok(start)
}

/// Whether a file that starts so is an archive. The oldest ones have no name, but a sum.
fn is_tar(start: &[u8]) -> bool {
    let Some(header) = start.first_chunk::<512>() else {
        return false;
    };
    let text = String::from_utf8_lossy(&header[148..156]);
    let sum = u32::from_str_radix(text.trim_matches(['\0', ' ']), 8);
    let blank = 148..156;
    let real = header.iter().enumerate();
    let real = real.map(|(i, &b)| u32::from(if blank.contains(&i) { b' ' } else { b }));
    sum == Ok(real.sum())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn build(context: &str, file: Option<&str>) -> Build {
        Build {
            context: context.into(),
            file: file.map(PathBuf::from),
            ..Build::default()
        }
    }

    fn archive() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, text) in [("Dockerfile", "FROM a"), ("other/file", "FROM b")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(text.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, text.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap()
    }

    #[test]
    fn a_dockerfile_or_an_archive_can_come() {
        let mut one = build("-", None);
        let given = Given::take(&mut one, &b"FROM x"[..]).unwrap().unwrap();
        let read = |build: &Build, name| fs::read_to_string(build.context.join(name)).unwrap();
        assert_eq!(read(&one, "Dockerfile"), "FROM x");
        let place = given.0.clone();
        drop(given);
        assert!(!place.exists());

        let mut zipped = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        zipped.write_all(&archive()).unwrap();
        for bytes in [archive(), zipped.finish().unwrap()] {
            let mut one = build("-", Some("other/file"));
            let _given = Given::take(&mut one, &bytes[..]).unwrap().unwrap();
            assert_eq!(read(&one, "Dockerfile"), "FROM a");
            assert_eq!(fs::read_to_string(one.file.unwrap()).unwrap(), "FROM b");
        }
    }

    #[test]
    fn only_what_is_asked_for_is_read() {
        let mut one = build(".", Some("-"));
        let given = Given::take(&mut one, &b"FROM y"[..]).unwrap();
        assert_eq!(one.context, Path::new("."));
        assert_eq!(fs::read_to_string(one.file.unwrap()).unwrap(), "FROM y");
        drop(given);
        assert!(
            Given::take(&mut build(".", None), &b""[..])
                .unwrap()
                .is_none()
        );
        assert!(Given::take(&mut build("-", None), &b""[..]).is_err());
        assert!(Given::take(&mut build("-", Some("-")), &b"FROM x"[..]).is_err());
        assert!(Given::take(&mut build("-", Some("x")), &b"FROM x"[..]).is_err());
    }
}
