//! A directory to send, whose files are opened without following links, also if
//! someone else swaps names in it meanwhile.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) enum EntryKind {
    File,
    Directory,
    /// A link, or a special file.
    Other,
}

/// `name`s are relative to the directory.
pub(crate) struct SourceDir {
    path: PathBuf,
    #[cfg(unix)]
    dir: std::os::fd::OwnedFd,
    /// Where `path` leads.
    #[cfg(windows)]
    real_path: PathBuf,
}

impl SourceDir {
    /// `name` as the caller would write it.
    pub(crate) fn path_of(&self, name: &Path) -> PathBuf {
        self.path.join(name)
    }
}

/// Opens a file the caller chose. Follows links, but does not wait for a pipe
/// that took its place.
pub(crate) fn open_chosen(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    options.open(path)
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsStr;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;

    use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, openat, statat};

    use super::*;

    const DIRECTORY: OFlags = OFlags::DIRECTORY.union(OFlags::CLOEXEC);

    impl SourceDir {
        /// Follows `path` if it is a link.
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            Ok(Self {
                path: path.to_path_buf(),
                dir: openat(CWD, path, DIRECTORY, Mode::empty())?,
            })
        }

        pub(crate) fn list(&self, name: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
            let dir = self.open_dir(name)?;
            let mut entries = Vec::new();
            for entry in Dir::read_from(&dir)? {
                let entry = entry?;
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if name == "." || name == ".." {
                    continue;
                }
                let stat = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                let kind = match FileType::from_raw_mode(stat.st_mode) {
                    FileType::RegularFile => EntryKind::File,
                    FileType::Directory => EntryKind::Directory,
                    _ => EntryKind::Other,
                };
                entries.push((name.to_os_string(), kind));
            }
            Ok(entries)
        }

        pub(crate) fn open_file(&self, name: &Path) -> io::Result<File> {
            let dir = self.open_dir(name.parent().unwrap_or(Path::new("")))?;
            let file_name = name.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            Ok(openat(&dir, file_name, flags, Mode::empty())?.into())
        }

        /// Opens every directory on the way, because `NOFOLLOW` only concerns
        /// the last name of a path.
        fn open_dir(&self, name: &Path) -> io::Result<OwnedFd> {
            let mut dir = openat(&self.dir, ".", DIRECTORY, Mode::empty())?;
            for step in name {
                dir = openat(&dir, step, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
            }
            Ok(dir)
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    use ::windows::Win32::Foundation::HANDLE;
    use ::windows::Win32::Storage::FileSystem::{
        GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    };

    use super::*;

    impl SourceDir {
        /// Follows `path` if it is a link.
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            Ok(Self {
                path: path.to_path_buf(),
                real_path: path.canonicalize().map_err(no_real_path)?,
            })
        }

        pub(crate) fn list(&self, name: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(self.real_path.join(name))? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let kind = if kind.is_file() {
                    EntryKind::File
                } else if kind.is_dir() {
                    EntryKind::Directory
                } else {
                    EntryKind::Other
                };
                entries.push((entry.file_name(), kind));
            }
            Ok(entries)
        }

        pub(crate) fn open_file(&self, name: &Path) -> io::Result<File> {
            let path = self.real_path.join(name);
            let file = File::open(&path)?;
            if final_path(&file).map_err(no_real_path)? != path {
                return Err(io::Error::other("it is behind a link"));
            }
            Ok(file)
        }
    }

    fn no_real_path(error: io::Error) -> io::Error {
        let reason = format!(
            "Windows cannot tell its real path, which is needed to send a directory without \
             following links; some virtual drives do not support this ({error})"
        );
        io::Error::new(error.kind(), reason)
    }

    /// Where an open file is, in the form that `canonicalize` gives.
    fn final_path(file: &File) -> io::Result<PathBuf> {
        let mut path = vec![0; 512];
        loop {
            // SAFETY: the handle is open.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    HANDLE(file.as_raw_handle()),
                    &mut path,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(0),
                )
            } as usize;
            match len {
                0 => return Err(io::Error::last_os_error()),
                // Too small a buffer: this is the size it needs.
                len if len >= path.len() => path.resize(len + 1, 0),
                len => return Ok(OsString::from_wide(&path[..len]).into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::symlink as symlink_dir;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_dir;

    #[test]
    fn files_behind_a_link_are_not_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let photos = tmp.path().join("photos");
        std::fs::create_dir_all(photos.join("2024/may")).unwrap();
        std::fs::write(photos.join("2024/may/photo.jpg"), "pixels").unwrap();
        if let Err(error) = symlink_dir(photos.join("2024"), photos.join("link")) {
            // Windows only lets elevated processes make links.
            assert!(cfg!(windows) && std::env::var_os("CI").is_none(), "{error}");
            return;
        }
        symlink_dir(&photos, tmp.path().join("chosen")).unwrap();

        // The directory the caller chose may be a link itself.
        for chosen in ["photos", "chosen"] {
            let dir = SourceDir::open(&tmp.path().join(chosen)).unwrap();
            dir.open_file(Path::new("2024/may/photo.jpg")).unwrap();
            dir.open_file(Path::new("link/may/photo.jpg")).unwrap_err();
            let mut entries = dir.list(Path::new("")).unwrap();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            assert!(matches!(
                &entries[..],
                [(_, EntryKind::Directory), (link, EntryKind::Other)] if link == "link"
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn neither_a_link_to_a_file_nor_a_linked_directory_is_opened() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("photo.jpg"), "pixels").unwrap();
        std::fs::create_dir(tmp.path().join("2024")).unwrap();
        symlink_dir("photo.jpg", tmp.path().join("link.jpg")).unwrap();
        symlink_dir("2024", tmp.path().join("linked")).unwrap();

        let dir = SourceDir::open(tmp.path()).unwrap();

        dir.open_file(Path::new("link.jpg")).unwrap_err();
        assert!(dir.list(Path::new("linked")).is_err());
    }
}
