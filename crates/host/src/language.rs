//! The language of who uses the computer.

/// The language and the country, as in `es-ES`. Nothing if it is not known.
#[cfg(windows)]
pub fn language() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut name = [0; 85];
    // SAFETY: it writes there no more than what it is told that there is.
    let length = unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) };
    // It counts the zero at the end.
    let length = usize::try_from(length).ok()?.checked_sub(1)?;
    clean(&String::from_utf16_lossy(&name[..length]))
}

/// The language and the country, as in `es-ES`. Nothing if it is not known.
#[cfg(not(windows))]
pub fn language() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        // The variables are only in terminals, and not always right.
        let mut command = std::process::Command::new("/usr/bin/defaults");
        let answer = command.args(["read", "-g", "AppleLocale"]).output();
        let text = answer.map(|a| String::from_utf8_lossy(&a.stdout).into_owned());
        if let Some(name) = text.ok().and_then(|t| clean(t.trim())) {
            return Some(name);
        }
    }
    #[cfg(target_os = "android")]
    for name in ["persist.sys.locale", "ro.product.locale"] {
        let answer = std::process::Command::new("/system/bin/getprop")
            .arg(name)
            .output();
        let text = answer.map(|a| String::from_utf8_lossy(&a.stdout).into_owned());
        if let Some(name) = text.ok().and_then(|t| clean(t.trim())) {
            return Some(name);
        }
    }
    let variable = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let mut names = ["LC_ALL", "LC_CTYPE", "LANG"].into_iter();
    clean(&names.find_map(variable)?)
}

/// `es_ES.UTF-8@euro` is `es-ES`.
fn clean(name: &str) -> Option<String> {
    let name = name.split(['.', '@']).next()?;
    let mut parts = name.split(['_', '-']);
    let language = parts.next()?;
    let country = parts.find(|p| p.len() == 2)?;
    let is_word = |w: &str| w.bytes().all(|b| b.is_ascii_alphabetic());
    let is_good = matches!(language.len(), 2 | 3) && is_word(language) && is_word(country);
    is_good.then(|| {
        format!(
            "{}-{}",
            language.to_ascii_lowercase(),
            country.to_ascii_uppercase()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn languages_are_written_in_one_way() {
        assert_eq!(clean("es_ES.UTF-8").as_deref(), Some("es-ES"));
        assert_eq!(clean("ca_es@valencia").as_deref(), Some("ca-ES"));
        assert_eq!(clean("sr-Latn-RS").as_deref(), Some("sr-RS"));
        for bad in ["C.UTF-8", "POSIX", "", "en", "e;-ES"] {
            assert_eq!(clean(bad), None, "{bad}");
        }
    }
}
