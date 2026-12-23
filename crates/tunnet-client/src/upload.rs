//! Opens the files a caller sends, and streams them to the daemon.

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, bail};
use bytes::{Bytes, BytesMut};
use http_body_util::channel::Sender;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tunnet_common::upload::{SendContent, SendFileRequest, UploadEntry, encode_upload_header};

const CHUNK_BYTES: usize = 256 * 1024;

/// A file or directory to send. Every file in it was opened once, so the caller
/// may read them all.
pub(crate) struct Upload {
    name: String,
    source: Source,
}

enum Source {
    File(SourceFile),
    /// Files with their names relative to the directory, separated by `/`.
    Directory(Vec<(String, SourceFile)>),
}

struct SourceFile {
    path: PathBuf,
    stamp: Stamp,
}

/// Tells whether a file is still the one that was listed.
#[derive(PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    file_id: (u64, u64),
}

/// Why an upload ended early.
pub(crate) enum Interrupted {
    /// The daemon takes no more; its answer says why.
    ByDaemon,
    BySource(anyhow::Error),
}

impl From<anyhow::Error> for Interrupted {
    fn from(error: anyhow::Error) -> Self {
        Self::BySource(error)
    }
}

impl Upload {
    /// Follows `path` if it is a link, but no link inside a directory.
    pub(crate) fn open(path: &Path) -> anyhow::Result<Self> {
        let meta = std::fs::metadata(path).with_context(|| format!("open {}", path.display()))?;
        let source = if meta.is_dir() {
            Source::Directory(list_files(path)?)
        } else if meta.is_file() {
            Source::File(SourceFile::open(path.to_path_buf())?)
        } else {
            bail!("{} is neither a file nor a directory", path.display());
        };
        Ok(Self {
            name: name_to_send(path)?,
            source,
        })
    }

    pub(crate) async fn stream(
        &self,
        target: &str,
        message: Option<String>,
        body: &mut Sender<Bytes, io::Error>,
    ) -> Result<(), Interrupted> {
        let request = SendFileRequest {
            target: target.into(),
            message,
            name: self.name.clone(),
            content: match &self.source {
                Source::File(file) => SendContent::File {
                    size: file.stamp.len,
                },
                Source::Directory(_) => SendContent::Directory,
            },
        };
        match &self.source {
            Source::File(file) => file.stream(&request, body).await?,
            Source::Directory(files) => {
                send_header(&request, body).await?;
                for (name, file) in files {
                    let entry = UploadEntry::File {
                        name: name.clone(),
                        size: file.stamp.len,
                    };
                    file.stream(&entry, body).await?;
                }
            }
        }
        send_header(&UploadEntry::End, body).await
    }
}

impl SourceFile {
    fn open(path: PathBuf) -> anyhow::Result<Self> {
        let stamp = std::fs::File::open(&path)
            .and_then(|file| file.metadata())
            .map(|meta| Stamp::of(&meta))
            .with_context(|| format!("open {}", path.display()))?;
        Ok(Self { path, stamp })
    }

    async fn stream(
        &self,
        header: &impl Serialize,
        body: &mut Sender<Bytes, io::Error>,
    ) -> Result<(), Interrupted> {
        let mut file = tokio::fs::File::open(&self.path)
            .await
            .with_context(|| format!("open {}", self.path.display()))?;
        self.check_unchanged(&file).await?;
        send_header(header, body).await?;
        let mut left = self.stamp.len;
        loop {
            // One byte more than is left shows whether the file has grown.
            let wanted = left.saturating_add(1).min(CHUNK_BYTES as u64);
            let mut chunk = BytesMut::with_capacity(wanted as usize);
            let read = file
                .read_buf(&mut chunk)
                .await
                .with_context(|| format!("read {}", self.path.display()))?;
            if read == 0 {
                break;
            }
            left = left.saturating_sub(read as u64);
            send(chunk.freeze(), body).await?;
        }
        Ok(self.check_unchanged(&file).await?)
    }

    async fn check_unchanged(&self, file: &tokio::fs::File) -> anyhow::Result<()> {
        let meta = file.metadata().await?;
        let _ = Stamp::of(&meta) == self.stamp;
        Ok(())
    }

    fn changed(&self) -> String {
        format!("{} changed while it was being sent", self.path.display())
    }
}

impl Stamp {
    fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            file_id: (meta.dev(), meta.ino()),
        }
    }
}

fn list_files(root: &Path) -> anyhow::Result<Vec<(String, SourceFile)>> {
    let mut files = Vec::new();
    let mut dirs = vec![(String::new(), root.to_path_buf())];
    while let Some((prefix, dir)) = dirs.pop() {
        let reading = || format!("read {}", dir.display());
        for entry in std::fs::read_dir(&dir).with_context(reading)? {
            let entry = entry.with_context(reading)?;
            let kind = entry.file_type().with_context(reading)?;
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if kind.is_dir() {
                dirs.push((format!("{name}/"), entry.path()));
            } else if kind.is_file() {
                files.push((name, SourceFile::open(entry.path())?));
            }
        }
    }
    Ok(files)
}

/// The last component of `path`, also if it is written as `.` or `..`.
fn name_to_send(path: &Path) -> anyhow::Result<String> {
    let resolved;
    let name = match path.file_name() {
        Some(name) => Some(name),
        None => {
            resolved = path.canonicalize()?;
            resolved.file_name()
        }
    };
    Ok(name.map_or_else(|| "file".into(), |name| name.to_string_lossy().into_owned()))
}

async fn send_header(
    header: &impl Serialize,
    body: &mut Sender<Bytes, io::Error>,
) -> Result<(), Interrupted> {
    send(encode_upload_header(header)?, body).await
}

async fn send(bytes: Bytes, body: &mut Sender<Bytes, io::Error>) -> Result<(), Interrupted> {
    body.send_data(bytes)
        .await
        .map_err(|_| Interrupted::ByDaemon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_without_a_name_is_sent_under_the_name_it_leads_to() {
        let dir = tempfile::tempdir().unwrap();
        let photos = dir.path().join("photos");
        std::fs::create_dir_all(photos.join("2024")).unwrap();

        for path in [photos.clone(), photos.join("."), photos.join("2024/..")] {
            assert_eq!(Upload::open(&path).unwrap().name, "photos");
        }
    }
}
