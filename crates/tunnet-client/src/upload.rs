//! Opens the files a caller sends, and streams them to the daemon.

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, bail, ensure};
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
                Source::Directory(files) => SendContent::Directory {
                    size: files.iter().map(|(_, file)| file.stamp.len).sum(),
                },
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
            left = left
                .checked_sub(read as u64)
                .with_context(|| self.changed())?;
            send(chunk.freeze(), body).await?;
        }
        if left > 0 {
            return Err(anyhow::Error::msg(self.changed()).into());
        }
        Ok(self.check_unchanged(&file).await?)
    }

    async fn check_unchanged(&self, file: &tokio::fs::File) -> anyhow::Result<()> {
        let meta = file.metadata().await?;
        ensure!(Stamp::of(&meta) == self.stamp, self.changed());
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
    #[cfg(unix)]
    use std::time::Duration;

    use http_body_util::BodyExt;
    use http_body_util::channel::Channel;

    use super::*;

    /// What the daemon receives of `upload`, and how it ended on this side.
    async fn stream(upload: Upload) -> (Bytes, Result<(), Interrupted>) {
        let (mut sender, body) = Channel::new(1);
        let sending = async move { upload.stream("db", None, &mut sender).await };
        let (received, sent) = tokio::join!(body.collect(), sending);
        (received.unwrap().to_bytes(), sent)
    }

    #[tokio::test]
    async fn a_file_that_changes_after_it_was_listed_fails_the_upload() {
        type Change = fn(&Path);
        let changes: [(&str, Change); 5] = [
            ("grown", |path| std::fs::write(path, "more pixels").unwrap()),
            ("shrunk", |path| std::fs::write(path, "pix").unwrap()),
            ("touched", |path| {
                let file = std::fs::File::options().write(true).open(path).unwrap();
                file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
            }),
            ("vanished", |path| std::fs::remove_file(path).unwrap()),
            ("replaced by a directory", |path| {
                std::fs::remove_file(path).unwrap();
                std::fs::create_dir(path).unwrap();
            }),
        ];
        for (change, apply) in changes {
            let dir = tempfile::tempdir().unwrap();
            let photo = dir.path().join("photo.jpg");
            for source in [&photo, dir.path()] {
                std::fs::remove_dir(&photo).ok();
                std::fs::write(&photo, "pixels").unwrap();
                let upload = Upload::open(source).unwrap();
                apply(&photo);

                let (received, sent) = stream(upload).await;

                let Err(Interrupted::BySource(error)) = sent else {
                    panic!("{change}: not noticed");
                };
                assert!(format!("{error:#}").contains("photo.jpg"), "{error:#}");
                let end = encode_upload_header(&UploadEntry::End).unwrap();
                assert!(!received.ends_with(&end), "{change}: sent as complete");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_replaced_by_a_pipe_does_not_hang_the_upload() {
        let dir = tempfile::tempdir().unwrap();
        let photo = dir.path().join("photo.jpg");
        for source in [&photo, dir.path()] {
            std::fs::remove_file(&photo).ok();
            std::fs::write(&photo, "pixels").unwrap();
            let upload = Upload::open(source).unwrap();
            std::fs::remove_file(&photo).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&photo).status();
            assert!(made.unwrap().success());

            let sending = tokio::time::timeout(Duration::from_secs(5), stream(upload)).await;

            // Lets go of an open that waits for a writer.
            let _writer = std::fs::File::options().read(true).write(true).open(&photo);
            let (_, sent) = sending.expect("the upload ends");
            assert!(matches!(sent, Err(Interrupted::BySource(_))));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_meanwhile_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let [photos, album, spare, link, elsewhere] = [
            "photos",
            "photos/album",
            "photos/spare",
            "photos/link",
            "elsewhere",
        ]
        .map(|name| tmp.path().join(name));
        std::fs::create_dir_all(&album).unwrap();
        std::fs::write(album.join("photo.jpg"), "pixels").unwrap();
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("secret.jpg"), "secret").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);

        let followed = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    std::fs::rename(&album, &spare).unwrap();
                    std::fs::rename(&link, &album).unwrap();
                    std::fs::rename(&album, &link).unwrap();
                    std::fs::rename(&spare, &album).unwrap();
                }
            });
            let followed = (0..5000).any(|_| {
                // An upload that fails because something vanished is fine.
                let Ok(upload) = Upload::open(&photos) else {
                    return false;
                };
                let Source::Directory(files) = upload.source else {
                    panic!("not a directory");
                };
                files.iter().any(|(name, _)| name.ends_with("secret.jpg"))
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            followed
        });

        assert!(!followed, "listed a file behind a link");
    }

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
