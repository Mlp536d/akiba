//! Where the profile is.

use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, PartialEq, Eq)]
pub enum DirError {
    /// The only argument understood is `--profile <directory>`.
    Usage,
    /// The system does not say where applications keep their data.
    NoHome,
}

impl DirError {
    pub fn text(&self) -> &'static str {
        match self {
            DirError::Usage => "Usage: akiba [--profile <directory>]",
            DirError::NoHome => {
                "No directory for the profile was found. Give one with --profile <directory>."
            }
        }
    }
}

/// `args` without the program's name.
pub fn profile_dir(
    mut args: impl Iterator<Item = OsString>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, DirError> {
    match (args.next(), args.next(), args.next()) {
        (None, ..) => default_dir(env).ok_or(DirError::NoHome),
        (Some(option), Some(dir), None) if option == "--profile" && !dir.is_empty() => {
            std::path::absolute(dir).map_err(|_| DirError::Usage)
        }
        _ => Err(DirError::Usage),
    }
}

fn default_dir(env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    // An empty or relative value would put the profile in the current directory.
    let var = |name: &str| env(name).map(PathBuf::from).filter(|p| p.is_absolute());
    if cfg!(windows) {
        Some(var("APPDATA")?.join("Akiba"))
    } else if cfg!(target_os = "macos") {
        Some(var("HOME")?.join("Library/Application Support/Akiba"))
    } else {
        let data = var("XDG_DATA_HOME").or_else(|| Some(var("HOME")?.join(".local/share")));
        Some(data?.join("akiba"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(args: &[&str], env: &[(&str, &str)]) -> Result<PathBuf, DirError> {
        profile_dir(args.iter().map(OsString::from), |name| {
            let found = env.iter().find(|(n, _)| *n == name);
            found.map(|(_, value)| value.into())
        })
    }

    #[test]
    fn the_argument_wins() {
        let absolute = std::env::temp_dir().join("two");
        let given = absolute.to_str().unwrap();
        assert_eq!(dir(&["--profile", given], &[]), Ok(absolute));
        let relative = dir(&["--profile", "two"], &[]).unwrap();
        assert_eq!(relative, std::env::current_dir().unwrap().join("two"));
        for bad in [
            &["--profile"][..],
            &["--profile", ""],
            &["--profil", "x"],
            &["x"],
            &["--profile", "a", "b"],
        ] {
            assert_eq!(dir(bad, &[]), Err(DirError::Usage), "{bad:?}");
        }
    }

    #[test]
    fn the_default_is_the_systems_place() {
        #[cfg(windows)]
        let cases = [(vec![("APPDATA", r"C:\data")], r"C:\data\Akiba")];
        #[cfg(target_os = "macos")]
        let cases = [(vec![("HOME", "/h")], "/h/Library/Application Support/Akiba")];
        #[cfg(not(any(windows, target_os = "macos")))]
        let cases = [
            (vec![("HOME", "/h")], "/h/.local/share/akiba"),
            (
                vec![("HOME", "/h"), ("XDG_DATA_HOME", "")],
                "/h/.local/share/akiba",
            ),
            (vec![("HOME", "/h"), ("XDG_DATA_HOME", "/x")], "/x/akiba"),
        ];
        for (env, expected) in cases {
            assert_eq!(dir(&[], &env), Ok(PathBuf::from(expected)));
        }
        assert_eq!(dir(&[], &[]), Err(DirError::NoHome));
        assert_eq!(
            dir(&[], &[("APPDATA", "data"), ("HOME", "h")]),
            Err(DirError::NoHome)
        );
    }
}
