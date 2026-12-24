use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use atomic_write_file::{AtomicWriteFile, OpenOptions};

/// Replaces a file that only the account of this process may read, as everything
/// in the state directory unless it is for others.
pub fn atomic_write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    #[cfg(not(unix))]
    let options = OpenOptions::new();
    #[cfg(unix)]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use atomic_write_file::unix::OpenOptionsExt as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        options.preserve_mode(false).mode(0o600);
    }
    write_with_options(options, path.as_ref(), contents.as_ref())
}

/// Like [`atomic_write`], for a file that every local account reads. On Windows
/// a file inherits who may read it, and an administrator's directory may be
/// closed to others.
pub fn atomic_write_shared(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let mut file = OpenOptions::new().open(path)?;
    file.write_all(contents.as_ref())?;
    file.sync_all()?;
    #[cfg(windows)]
    if crate::windows_security::process_is_elevated()? {
        crate::windows_security::let_everyone_read(file.as_file())?;
    }
    file.commit()
}

/// Like [`atomic_write`], for a file that belongs to a person: who may read it
/// stays the same, and is up to the umask if the file is new.
pub fn atomic_write_keeping_mode(
    path: impl AsRef<Path>,
    contents: impl AsRef<[u8]>,
) -> io::Result<()> {
    write_with_options(OpenOptions::new(), path.as_ref(), contents.as_ref())
}

/// Creates the state directory if it is missing. Others can open what is for
/// them by its name, and cannot list the rest.
pub fn create_state_dir(directory: impl AsRef<Path>) -> io::Result<()> {
    let directory = directory.as_ref();
    if let Some(parent) = directory.parent() {
        fs::create_dir_all(parent)?;
    }
    create_dir_all_with_mode(directory, 0o711)
}

/// Like [`fs::create_dir_all`], for the account of this process only.
pub fn create_private_dir_all(directory: impl AsRef<Path>) -> io::Result<()> {
    create_dir_all_with_mode(directory.as_ref(), 0o700)
}

/// On Windows, a directory inherits who may use it.
fn create_dir_all_with_mode(directory: &Path, mode: u32) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, mode);
    #[cfg(not(unix))]
    let _ = mode;
    builder.create(directory)
}

pub fn atomic_copy(source: impl AsRef<Path>, destination: impl AsRef<Path>) -> io::Result<u64> {
    let source = source.as_ref();
    let mut input = fs::File::open(source)?;
    let mut output = AtomicWriteFile::open(destination)?;
    let copied = io::copy(&mut input, &mut output)?;
    output
        .as_file()
        .set_permissions(input.metadata()?.permissions())?;
    output.sync_all()?;
    output.commit()?;
    Ok(copied)
}

/// Whether two files have the same contents. A missing file is not the same as any other.
pub fn is_same_file(a: &Path, b: &Path) -> io::Result<bool> {
    if !a.is_file() || !b.is_file() || a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut a = BufReader::new(fs::File::open(a)?);
    let mut b = BufReader::new(fs::File::open(b)?);
    loop {
        let (left, right) = (a.fill_buf()?, b.fill_buf()?);
        let n = left.len().min(right.len());
        if left[..n] != right[..n] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(left.len() == right.len());
        }
        a.consume(n);
        b.consume(n);
    }
}

/// Makes files created, renamed or removed in `directory` stay so after a power
/// cut. Windows has no equivalent, so there it does nothing.
pub fn sync_directory(directory: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

fn write_with_options(options: OpenOptions, path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    file.commit()
}

#[cfg(test)]
mod tests {
    use super::atomic_write;

    #[test]
    fn atomic_write_replaces_existing_contents() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        std::fs::write(&path, b"old state").unwrap();

        atomic_write(&path, b"new state").unwrap();

        assert_eq!(std::fs::read(path).unwrap(), b"new state");
    }

    #[cfg(unix)]
    #[test]
    fn only_its_owner_reads_what_is_written() {
        use std::os::unix::fs::MetadataExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");

        atomic_write(&path, b"secret").unwrap();

        assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn private_write_replaces_symlink_with_mode_0600() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret");
        let victim = directory.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o666)).unwrap();
        symlink(&victim, &path).unwrap();

        atomic_write(&path, b"secret").unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        let metadata = std::fs::symlink_metadata(path).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn private_write_does_not_preserve_permissive_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret");
        std::fs::write(&path, b"old secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

        atomic_write(&path, b"new secret").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new secret");
        assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    }
}
