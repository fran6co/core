//! Opens the files a caller sends, and streams them to the daemon.

use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, bail, ensure};
use bytes::{Bytes, BytesMut};
use http_body_util::channel::Sender;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tunnet_common::upload::{SendContent, SendFileRequest, UploadEntry, encode_upload_header};

use crate::source_dir::{EntryKind, SourceDir, open_chosen};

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
    place: Place,
    stamp: Stamp,
}

#[derive(Clone)]
enum Place {
    /// Named by the caller, so a link there is followed.
    Chosen(PathBuf),
    Below(Arc<SourceDir>, PathBuf),
}

impl Place {
    fn open(&self) -> anyhow::Result<(File, Stamp)> {
        let opened = match self {
            Self::Chosen(path) => open_chosen(path),
            Self::Below(dir, name) => dir.open_file(name),
        };
        let file = opened.with_context(|| format!("open {}", self.path().display()))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "{} is not a file", self.path().display());
        Ok((file, Stamp::of(&meta)))
    }

    fn path(&self) -> PathBuf {
        match self {
            Self::Chosen(path) => path.clone(),
            Self::Below(dir, name) => dir.path_of(name),
        }
    }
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
            Source::File(SourceFile::open(Place::Chosen(path.to_path_buf()))?)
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
    fn open(place: Place) -> anyhow::Result<Self> {
        let (_, stamp) = place.open()?;
        Ok(Self { place, stamp })
    }

    async fn stream(
        &self,
        header: &impl Serialize,
        body: &mut Sender<Bytes, io::Error>,
    ) -> Result<(), Interrupted> {
        let place = self.place.clone();
        let (file, stamp) = tokio::task::spawn_blocking(move || place.open())
            .await
            .context("open a file to send")??;
        self.check_unchanged(&stamp)?;
        let mut file = tokio::fs::File::from_std(file);
        send_header(header, body).await?;
        let mut left = self.stamp.len;
        loop {
            // One byte more than is left shows whether the file has grown.
            let wanted = left.saturating_add(1).min(CHUNK_BYTES as u64);
            let mut chunk = BytesMut::with_capacity(wanted as usize);
            let read = file
                .read_buf(&mut chunk)
                .await
                .with_context(|| format!("read {}", self.place.path().display()))?;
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
        let meta = file.metadata().await.context("check a file sent")?;
        Ok(self.check_unchanged(&Stamp::of(&meta))?)
    }

    fn check_unchanged(&self, stamp: &Stamp) -> anyhow::Result<()> {
        ensure!(*stamp == self.stamp, self.changed());
        Ok(())
    }

    fn changed(&self) -> String {
        format!(
            "{} changed while it was being sent",
            self.place.path().display()
        )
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
    let source = SourceDir::open(root).with_context(|| format!("open {}", root.display()))?;
    let source = Arc::new(source);
    let mut files = Vec::new();
    let mut dirs = vec![(String::new(), PathBuf::new())];
    while let Some((prefix, dir)) = dirs.pop() {
        let entries = source
            .list(&dir)
            .with_context(|| format!("read {}", source.path_of(&dir).display()))?;
        for (entry, kind) in entries {
            let name = format!("{prefix}{}", entry.to_string_lossy());
            let entry = dir.join(entry);
            match kind {
                EntryKind::Directory => dirs.push((format!("{name}/"), entry)),
                EntryKind::File => {
                    let place = Place::Below(source.clone(), entry);
                    files.push((name, SourceFile::open(place)?));
                }
                EntryKind::Other => {}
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

    /// Some file systems give a file a new number when it leaves the cache.
    #[tokio::test]
    async fn a_file_that_only_has_another_number_did_not_change() {
        let dir = tempfile::tempdir().unwrap();
        let photo = dir.path().join("photo.jpg");
        std::fs::write(&photo, "pixels").unwrap();
        let upload = Upload::open(dir.path()).unwrap();
        let modified = std::fs::metadata(&photo).unwrap().modified().unwrap();
        let copy = dir.path().join("copy.jpg");
        std::fs::write(&copy, "pixels").unwrap();
        let file = std::fs::File::options().write(true).open(&copy).unwrap();
        file.set_modified(modified).unwrap();
        std::fs::rename(&copy, &photo).unwrap();

        let (_, sent) = stream(upload).await;

        assert!(sent.is_ok(), "counted as changed");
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
