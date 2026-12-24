//! Where an installation is on Windows, and how one of v0.10.5 or earlier gets
//! there.
//!
//! Ordinary accounts cannot create anything in `%ProgramFiles%`, so nobody could
//! have planted what is found there. Earlier versions kept everything in
//! `%ProgramData%\tunnet`, where every account can add files. Their state is
//! copied, and the old directory stays as it is until this version works.
//!
//! The program that the service is registered with decides which version is
//! installed. Only administrators can change that.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::persistence::is_same_file;
use crate::send::INBOX_DIR_NAME;
use crate::state_dir::{
    ADMINISTRATORS, Before, Distrust, Kind, LEFT_BEHIND, MOVED_FROM, Readers, SYSTEM, access,
    readers, stays_behind,
};

#[cfg(windows)]
#[path = "installation/windows.rs"]
mod platform;
#[cfg(not(windows))]
#[path = "installation/stand_in.rs"]
mod platform;

const DAEMON: &str = "tunnetd.exe";

/// Every daemon that has networks has this file. A login alone is in `state.enc`.
const NETWORKS: &str = "state.json";

/// How the name of a state directory begins that made way for one with networks.
const EARLIER_STATE: &str = "earlier-state-";

/// Where v0.10.5 kept every file that was sent or received, and the documents of
/// the networks. Only its database tells which is which.
const BLOBS: &str = "blobs";

/// Free space for the programs, besides the state.
const ROOM_FOR_PROGRAMS: u64 = 256 << 20;

/// The registered service.
pub trait Service {
    /// The program that it runs, or `None` if there is no service.
    fn program(&self) -> Result<Option<PathBuf>>;
    /// Stops it and waits until its process has ended. Returns whether it ran.
    fn stop(&self) -> Result<bool>;
    /// Registers it with that program.
    fn use_program(&self, program: &Path) -> Result<()>;
    fn start(&self) -> Result<()>;
}

/// The directories of an installation.
#[derive(Debug, Clone)]
pub struct Installation {
    /// `%ProgramFiles%\Tunnet`.
    pub dir: PathBuf,
    /// `%ProgramData%\tunnet`.
    pub old_dir: PathBuf,
}

/// Where a copied state comes from: the content of [`MOVED_FROM`] and
/// [`LEFT_BEHIND`].
#[derive(Serialize, Deserialize)]
struct MovedFrom {
    /// The program of the earlier version.
    program: PathBuf,
    /// What was not copied.
    not_used: HashSet<String>,
}

/// Something of an earlier version that was not copied, relative to its state
/// directory.
pub type NotUsed = (PathBuf, Distrust);

impl Installation {
    /// The one of this machine.
    #[cfg(windows)]
    pub fn system() -> Self {
        let variable = |name| std::env::var_os(name).map(PathBuf::from);
        // For a 32-bit process, `ProgramFiles` is another directory.
        let program_files = variable("ProgramW6432").or_else(|| variable("ProgramFiles"));
        let program_files = program_files.unwrap_or_else(|| r"C:\Program Files".into());
        let program_data = variable("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        Self {
            dir: program_files.join("Tunnet"),
            old_dir: program_data.join("tunnet"),
        }
    }

    pub fn programs(&self) -> PathBuf {
        self.dir.join("bin")
    }

    pub fn daemon(&self) -> PathBuf {
        self.programs().join(DAEMON)
    }

    pub fn state_dir(&self) -> PathBuf {
        self.dir.join("state")
    }

    /// The state directory for what a person or `TUNNET_STATE_DIR` chose. That of
    /// an earlier version is no choice: it set the variable to it.
    pub fn choose(&self, chosen: Option<&str>) -> PathBuf {
        match chosen.filter(|dir| !dir.is_empty()) {
            Some(dir) if !is_same_name(Path::new(dir), &self.old_dir) => dir.into(),
            _ => self.state_dir(),
        }
    }

    /// Makes the service run the programs of this version, which `put_programs`
    /// puts in place, with its state in `state_dir`. It is stopped afterwards.
    /// If this fails, it is left as it was.
    ///
    /// Returns what was not used of an earlier version.
    pub fn change_over(
        &self,
        service: &dyn Service,
        state_dir: &Path,
        put_programs: impl FnOnce() -> Result<()>,
    ) -> Result<Vec<NotUsed>> {
        let earlier = self.earlier_version(service, state_dir)?;
        if earlier.is_none() {
            require_closed(state_dir)?;
        }
        self.change(service, earlier.as_deref(), MOVED_FROM, put_programs)
    }

    /// Like [`Self::change_over`], for a person who knows that the state in the old
    /// directory is theirs, although no service runs from there.
    ///
    /// Nothing goes back to a program there, because any account can have put it
    /// there.
    pub fn take_over(
        &self,
        service: &dyn Service,
        put_programs: impl FnOnce() -> Result<()>,
    ) -> Result<Vec<NotUsed>> {
        let state_dir = self.state_dir();
        let is_registered = self.earlier_version(service, &state_dir)?.is_some();
        let was_interrupted = has_state(&state_dir) && state_dir.join(LEFT_BEHIND).exists();
        if is_registered || was_interrupted {
            return self.change_over(service, &state_dir, put_programs);
        }
        ensure!(
            !has_state(&state_dir),
            "nothing is taken over, because this version already has networks"
        );
        let old = self.old_dir.display();
        ensure!(
            self.has_trusted_old_state()?,
            "{old} has no state that belongs to an administrator"
        );
        let program = self.old_dir.join("bin").join(DAEMON);
        self.change(service, Some(&program), LEFT_BEHIND, put_programs)
    }

    /// Copies the state of the version that had the program `earlier`, if any, and
    /// writes where it comes from to a file called `note`.
    fn change(
        &self,
        service: &dyn Service,
        earlier: Option<&Path>,
        note: &str,
        put_programs: impl FnOnce() -> Result<()>,
    ) -> Result<Vec<NotUsed>> {
        // All that can be known before is checked while the service still runs.
        if let Some(program) = earlier {
            self.check_space(program)?;
        }
        let ran = match service.stop() {
            Ok(ran) => ran,
            Err(error) => {
                // It may stop a moment later.
                let _ = service.start();
                return Err(error);
            }
        };
        let change = || {
            let not_used = match &earlier {
                Some(program) => self.copy_state(program, note)?,
                None => Vec::new(),
            };
            std::fs::create_dir_all(self.programs())?;
            put_programs()?;
            // `finish` tries this again, and says if it fails.
            let _ = self.reserve_old_dir();
            service.use_program(&self.daemon())?;
            Ok(not_used)
        };
        let changed = change();
        let is_unchanged = || service.program().is_ok_and(|now| now.as_deref() == earlier);
        if changed.is_err() && (note == LEFT_BEHIND || earlier.is_some() && is_unchanged()) {
            // It may have filled the disk.
            let _ = self.discard_copies();
        }
        changed.map_err(|error: anyhow::Error| match ran.then(|| service.start()) {
            Some(Err(start)) => {
                error.context(format!("the service does not start again: {start:#}"))
            }
            _ => error,
        })
    }

    /// The program of an earlier version whose state this one needs. A copy of the
    /// installed one, which the desktop app 0.2.1 registers, does not show that an
    /// earlier version was there.
    pub fn earlier_version(
        &self,
        service: &dyn Service,
        state_dir: &Path,
    ) -> Result<Option<PathBuf>> {
        if state_dir != self.state_dir() {
            return Ok(None);
        }
        let program = service.program()?;
        let Some(program) = program.filter(|program| runs_from(program, &self.old_dir)) else {
            return Ok(None);
        };
        // The programs of an earlier version can be in both places. Only this one
        // makes the state directory.
        if self.state_dir().try_exists()? && is_same_file(&program, &self.daemon())? {
            return Ok(None);
        }
        // The earlier version may have gone on after a copy that was not used, and
        // a command of this one can make an empty directory.
        let is_complete = has_state(&self.state_dir()) && !self.moved_from_file().try_exists()?;
        Ok((!is_complete).then_some(program))
    }

    /// What to tell a person whose networks may be in the old directory, while this
    /// version has none. They are not taken over if no service ran from there.
    pub fn state_not_taken_over(&self, service: &dyn Service) -> Option<String> {
        let state_dir = self.state_dir();
        let program = service.program().ok()?;
        let is_earlier = program.is_some_and(|program| runs_from(&program, &self.old_dir));
        let is_moving = self.is_moving() || state_dir.join(LEFT_BEHIND).exists();
        if is_earlier || is_moving || has_state(&state_dir) || !self.has_trusted_old_state().ok()? {
            return None;
        }
        Some(format!(
            "{} has state of an earlier version. It is not used, because no service runs from \
             there. To keep its networks, run as an administrator:\n\
             tunnet service install --take-over\n\
             If you do not need them, delete that directory, which every account can read. \
             Files you received may be in its `inbox`: save those first.",
            shown(&self.old_dir)
        ))
    }

    /// Whether an administrator could have left state in the old directory. That of
    /// other accounts is never used.
    fn has_trusted_old_state(&self) -> io::Result<bool> {
        let look = |path: &Path| platform::look_at(&platform::open(path, false)?);
        let administrators = platform::administrators()?;
        let root = platform::exact(&self.old_dir);
        let dir = match look(&root) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            dir => dir?,
        };
        // The cleanup closed it, and what is still there was refused.
        if dir.grants == Some(access(Readers::Everyone, Kind::Directory)) {
            return Ok(false);
        }
        let before = dir.before(&administrators);
        let is_trusted = look(&root.join(NETWORKS)).is_ok_and(|file| {
            let distrust = file.distrust(Path::new(NETWORKS), before, &administrators);
            distrust.is_none()
        });
        Ok(dir.kind == Kind::Directory
            && dir.distrust_as_state_dir(&administrators).is_none()
            && is_trusted)
    }

    /// Makes the service run the installed program if it runs `running`, a copy in
    /// the old directory. The desktop app 0.2.1 makes and registers one when it
    /// starts the service. Returns whether that was so, and the service has to start
    /// again. Then [`Self::note_copy`] is next.
    ///
    /// Fails for any other program: this version serves from its own directory only.
    pub fn correct_service(&self, service: &dyn Service, running: &Path) -> Result<bool> {
        if is_same_place(running, &self.daemon()) {
            return Ok(false);
        }
        let registered = service.program()?;
        let is_copy = registered.is_some_and(|program| is_same_place(&program, running))
            && runs_from(running, &self.old_dir)
            && self.daemon().is_file();
        ensure!(is_copy, self.how_to_serve(running));
        service.use_program(&self.daemon())?;
        Ok(true)
    }

    /// Lets [`Self::finish`] delete the program `copy` and what is not needed next to
    /// it. Nobody knows whose the rest is, so it stays.
    pub fn note_copy(&self, copy: &Path) -> Result<()> {
        let state_dir = self.state_dir();
        require_closed(&state_dir)?;
        let note = state_dir.join(LEFT_BEHIND);
        if self.is_moving() || note.try_exists()? {
            return Ok(());
        }
        if !has_state(&state_dir) && self.has_trusted_old_state()? {
            // The cleanup would hide it from `state_not_taken_over`.
            return Ok(());
        }
        let names = names_in(old_root(copy))?.into_iter().map(PathBuf::from);
        let left_behind = MovedFrom {
            program: copy.into(),
            not_used: names
                .filter(|name| !stays_behind(name))
                .map(|name| name_of(&name))
                .collect(),
        };
        step()?;
        crate::persistence::atomic_write(note, serde_json::to_vec(&left_behind)?)?;
        Ok(())
    }

    /// What to tell a person whose service does not run the installed program.
    pub fn runs_elsewhere(&self, service: &dyn Service) -> Option<String> {
        let program = service.program().ok()??;
        (!is_same_place(&program, &self.daemon())).then(|| self.how_to_serve(&program))
    }

    fn how_to_serve(&self, program: &Path) -> String {
        format!(
            "The service runs {}, but this version serves only from {}. Run `tunnet service \
             install` as an administrator",
            shown(program),
            shown(&self.programs())
        )
    }

    /// Whether the earlier version can still run in place of this one. An old
    /// desktop app may have copied this one over it. If this one cannot be read, that
    /// is a reason to go back.
    pub fn can_go_back(&self) -> bool {
        let earlier = read(&self.moved_from_file()).map(|moved| moved.program);
        earlier.is_ok_and(|program| {
            File::open(&program).is_ok() && !is_same_file(&program, &self.daemon()).unwrap_or(false)
        })
    }

    /// Whether the state is a copy, and this version has not proved to work.
    fn is_moving(&self) -> bool {
        self.moved_from_file().exists()
    }

    /// Makes the service run the earlier version again. State that this version
    /// wrote is deleted.
    pub fn go_back(&self, service: &dyn Service) -> Result<()> {
        ensure!(
            self.can_go_back(),
            "the program of the earlier version is gone"
        );
        let MovedFrom { program, .. } = read(&self.moved_from_file())?;
        service.stop()?;
        if let Err(error) = service.use_program(&program) {
            // The new version tries this again when it starts.
            let _ = service.start();
            return Err(error);
        }
        // If this fails, the next copy replaces it.
        let discarded = self.discard_copies();
        // After a crash, Windows may just have started this version once more.
        service.start().or_else(|_| service.start())?;
        discarded
    }

    /// Where the files are that an earlier version received, if there are any.
    pub fn earlier_inbox(&self) -> Option<PathBuf> {
        let inbox = self.old_dir.join(INBOX_DIR_NAME);
        let has_files = std::fs::read_dir(&inbox).is_ok_and(|mut files| files.next().is_some());
        has_files.then_some(inbox)
    }

    /// Ends the change once this version works. After this, nothing goes back.
    /// Deletes what the earlier version left, because every account can read it,
    /// except the received files and what was not used. Returns where the received
    /// files are if there are any.
    ///
    /// If something cannot be deleted, the next call tries again. Does nothing
    /// while the service runs another version.
    pub fn finish(&self, service: &dyn Service) -> Result<Option<PathBuf>> {
        let program = service.program()?;
        let mut reserved = Ok(());
        if let Some(program) = program {
            if !is_same_name(&program, &self.daemon()) {
                return Ok(None);
            }
            platform::replace_in_machine_path(&self.old_dir.join("bin"), &self.programs())?;
            reserved = self.reserve_old_dir();
        }
        let left_behind = self.state_dir().join(LEFT_BEHIND);
        if self.is_moving() {
            // Its old program is about to go.
            platform::flush_service_registration()?;
            step()?;
            platform::rename(&self.moved_from_file(), &left_behind)?;
        }
        if !left_behind.exists() {
            return reserved.map(|()| None);
        }
        let MovedFrom { program, not_used } = read(&left_behind)?;
        step()?;
        let old_root = old_root(&program);
        if old_root.try_exists()? {
            Old::hold(old_root)?.delete_all_but(&not_used)?;
        }
        step()?;
        std::fs::remove_file(left_behind)?;
        reserved.map(|()| self.earlier_inbox())
    }

    /// Makes the old directory if it is missing. Another account that makes it owns
    /// it, and could replace a program that an old desktop app copies there.
    fn reserve_old_dir(&self) -> Result<()> {
        platform::create_closed(&self.old_dir)
            .with_context(|| format!("make {}", self.old_dir.display()))?;
        Ok(())
    }

    /// Wipes the state directories without networks that made way for one with them,
    /// except for the files that they received.
    pub fn wipe_earlier_states(&self) -> io::Result<()> {
        for name in names_in(&self.dir)? {
            if !name.to_string_lossy().starts_with(EARLIER_STATE) {
                continue;
            }
            let dir = self.dir.join(name);
            for entry in names_in(&dir)? {
                let path = dir.join(&entry);
                if entry == crate::send::INBOX_DIR_NAME {
                    continue;
                }
                if std::fs::symlink_metadata(&path)?.is_dir() {
                    std::fs::remove_dir_all(path)?;
                } else {
                    std::fs::remove_file(path)?;
                }
            }
            // Works only if there is nothing in it.
            let _ = std::fs::remove_dir(dir);
        }
        Ok(())
    }

    fn moved_from_file(&self) -> PathBuf {
        self.state_dir().join(MOVED_FROM)
    }

    fn check_space(&self, program: &Path) -> Result<()> {
        let old = Old::hold(old_root(program))?;
        let needed = old.size(|_| true) + ROOM_FOR_PROGRAMS;
        std::fs::create_dir_all(&self.dir)?;
        let free = platform::free_space(&self.dir)?;
        ensure!(
            free >= needed,
            "{} MiB are needed on the disk of {}, and {} MiB are free. {} MiB of that are in {}, \
             where the earlier version kept every file that was sent or received. What the \
             networks need is there too, so do not delete it: make room elsewhere on the disk, \
             and try again",
            needed >> 20,
            self.dir.display(),
            free >> 20,
            old.size(|relative| relative.starts_with(BLOBS)) >> 20,
            shown(&old.root.join(BLOBS))
        );
        Ok(())
    }

    /// Copies the state of the stopped earlier version. The copy gets its name
    /// last, so one that has it is complete.
    fn copy_state(&self, program: &Path, note: &str) -> Result<Vec<NotUsed>> {
        self.discard_copies()?;
        let old = Old::hold(old_root(program))?;
        let copy = self.unfinished();
        step()?;
        platform::create_closed(&copy)?;
        let not_used = old.copy_to(&copy)?;
        let moved_from = MovedFrom {
            program: program.into(),
            not_used: not_used.iter().map(|(entry, _)| name_of(entry)).collect(),
        };
        step()?;
        let moved_from = serde_json::to_vec(&moved_from)?;
        write(&copy.join(note), &mut moved_from.as_slice())?;
        if self.state_dir().try_exists()? {
            // It has no networks, but may have received files.
            let kept = self.dir.join(format!("{EARLIER_STATE}{}", Uuid::new_v4()));
            step()?;
            platform::rename(&self.state_dir(), &kept)?;
            // Works only if there is nothing in it.
            let _ = std::fs::remove_dir(kept);
        }
        step()?;
        platform::rename(&copy, &self.state_dir())?;
        Ok(not_used)
    }

    /// Deletes unfinished copies, and one that is not used.
    fn discard_copies(&self) -> Result<()> {
        if self.is_moving() {
            // Without that file, half of it would count as complete.
            step()?;
            platform::rename(&self.state_dir(), &self.unfinished())
                .with_context(|| format!("cannot replace {}", self.state_dir().display()))?;
        }
        for name in names_in(&self.dir)? {
            if name.to_string_lossy().starts_with("state-") {
                step()?;
                // One that cannot be deleted is not in the way.
                let _ = std::fs::remove_dir_all(self.dir.join(name));
            }
        }
        Ok(())
    }

    fn unfinished(&self) -> PathBuf {
        self.dir.join(format!("state-{}", Uuid::new_v4()))
    }
}

/// The state directory of an earlier version. While this exists, nobody can
/// rename it.
///
/// Ordinary accounts can change what a path in it leads to at any time. So what
/// is there is opened first, and only then examined and used.
struct Old {
    root: PathBuf,
    /// Where it is without any link.
    real: PathBuf,
    before: Before,
    held: platform::Handle,
}

impl Old {
    fn hold(root: &Path) -> Result<Self> {
        let root = platform::exact(root);
        let open = || -> io::Result<_> {
            let held = platform::hold(&root)?;
            Ok((platform::look_at(&held)?, platform::real_path(&held)?, held))
        };
        let (entry, real, held) = open().with_context(|| format!("open {}", root.display()))?;
        let administrators = platform::administrators()?;
        if let Some(why) = entry.distrust_as_state_dir(&administrators) {
            let dir = shown(&root);
            let advice = match entry.kind {
                Kind::Directory => commands_without_links(
                    &root,
                    &format!(
                        "If you trust that account with this machine, keep your networks with this \
                         command, as an administrator, and try again:\n\
                         icacls \"{dir}\" /setowner *{ADMINISTRATORS} /t"
                    ),
                ),
                _ => String::new(),
            };
            bail!("the state in {dir} is not used: {why}. {advice}");
        }
        ensure!(
            entry.kind == Kind::Directory,
            "{} is not a directory",
            root.display()
        );
        Ok(Self {
            before: entry.before(&administrators),
            root,
            real,
            held,
        })
    }

    /// The size of what is copied and for which `counts` holds. An account that
    /// changes it meanwhile only makes the copy fail.
    fn size(&self, counts: impl Fn(&Path) -> bool) -> u64 {
        let mut size = 0;
        let copied = all_in(&self.root, |relative| !stays_behind(relative));
        for relative in copied.into_iter().filter(|relative| counts(relative)) {
            let meta = std::fs::symlink_metadata(self.root.join(relative));
            size += meta.map_or(0, |meta| meta.len());
        }
        size
    }

    /// Opens `relative`, unless a link leads elsewhere on the way to it.
    fn open(&self, relative: &Path, to_delete: bool) -> io::Result<Option<platform::Handle>> {
        let file = platform::open(&self.root.join(relative), to_delete)?;
        let is_here = platform::real_path(&file)? == self.real.join(relative);
        Ok(is_here.then_some(file))
    }

    fn copy_to(&self, copy: &Path) -> Result<Vec<NotUsed>> {
        let administrators = platform::administrators()?;
        let mut not_used = Vec::new();
        let mut waiting = vec![PathBuf::new()];
        while let Some(dir) = waiting.pop() {
            let path = self.root.join(&dir);
            for name in names_in(&path).with_context(|| format!("read {}", path.display()))? {
                let relative = dir.join(name);
                if stays_behind(&relative) {
                    continue;
                }
                let path = self.root.join(&relative);
                let distrust = match self.open(&relative, false) {
                    Ok(Some(file)) => {
                        let entry = platform::look_at(&file)?;
                        match entry.distrust(&relative, self.before, &administrators) {
                            Some(why) => why,
                            None => {
                                step()?;
                                let to = copy.join(&relative);
                                if entry.kind == Kind::Directory {
                                    std::fs::create_dir(to)?;
                                    waiting.push(relative);
                                } else {
                                    copy_file(&file, &to, readers(&relative))
                                        .with_context(|| format!("copy {}", path.display()))?;
                                }
                                continue;
                            }
                        }
                    }
                    Ok(None) => Distrust::Link,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    // The daemon can open all that it made.
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        Distrust::ClosedToAdministrators
                    }
                    Err(error) => {
                        return Err(error).with_context(|| format!("open {}", path.display()));
                    }
                };
                not_used.push((relative, distrust));
            }
        }
        Ok(not_used)
    }

    /// Deletes what was copied or is not needed. State that was not copied may be
    /// all that is left of a network, so it stays, and so do the received files.
    fn delete_all_but(&self, not_used: &HashSet<String>) -> Result<()> {
        platform::close_to_additions(&self.held)?;
        let is_inbox = |relative: &Path| relative.as_os_str().eq_ignore_ascii_case(INBOX_DIR_NAME);
        let is_not_used = |relative: &Path| not_used.contains(&name_of(relative));
        let deletable = all_in(&self.root, |relative| {
            !is_inbox(relative) && !is_not_used(relative)
        });
        let administrators = platform::administrators()?;
        // With the directories that they are in.
        let mut kept = HashSet::new();
        for relative in not_used.iter().map(Path::new) {
            kept.extend(relative.ancestors().skip(1));
            if let Ok(Some(file)) = self.open(relative, false) {
                let entry = platform::look_at(&file)?;
                let why = entry.distrust(relative, self.before, &administrators);
                if why == Some(Distrust::ChangeableByOthers) {
                    // It belongs to an administrator, and can hold secrets.
                    platform::close(&file, entry.kind)?;
                }
            }
        }
        let mut left = None;
        for relative in deletable.iter().rev().map(PathBuf::as_path) {
            if kept.contains(relative) {
                continue;
            }
            step()?;
            let deleted = match self.open(relative, true) {
                Ok(Some(file)) => platform::delete(file),
                Ok(None) => Err(io::Error::other("it is behind a link")),
                Err(error) => Err(error),
            };
            match deleted {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    left.get_or_insert((relative, error));
                }
                _ => {}
            }
        }
        if let Some((relative, error)) = left {
            let path = self.root.join(relative);
            return Err(error).with_context(|| {
                format!(
                    "cannot delete {}, which is not needed any more",
                    path.display()
                )
            });
        }
        Ok(())
    }
}

/// Everything in `root` for which `wanted` holds, without what is behind links.
/// Directories come before what is in them. One that cannot be read counts as
/// empty.
fn all_in(root: &Path, wanted: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut all = vec![PathBuf::new()];
    let mut next = 0;
    while let Some(dir) = all.get(next).cloned() {
        next += 1;
        let path = root.join(&dir);
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
            let names = names_in(&path).unwrap_or_default();
            let entries = names.into_iter().map(|name| dir.join(name));
            all.extend(entries.filter(|entry| wanted(entry)));
        }
    }
    all.remove(0);
    all
}

/// Whether a daemon has networks in `dir`, as far as this account can tell.
fn has_state(dir: &Path) -> bool {
    let found = std::fs::symlink_metadata(dir.join(NETWORKS));
    !found.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// How [`MovedFrom`] calls an entry. Others can choose names that are no text.
fn name_of(entry: &Path) -> String {
    entry.to_string_lossy().into_owned()
}

/// Makes sure that only administrators can use the state directory `dir`, and
/// creates it if it is missing.
pub fn require_closed(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if platform::create_closed(dir)? {
        return Ok(());
    }
    let entry = platform::open(dir, false).and_then(|file| platform::look_at(&file));
    let entry = entry.with_context(|| format!("open {}", dir.display()))?;
    match entry.distrust_as_closed(&platform::administrators()?) {
        None if entry.kind == Kind::Directory => Ok(()),
        None => bail!("{} is not a directory", dir.display()),
        Some(why) => bail!(
            "the state directory {} is not used: {why}. {}",
            dir.display(),
            how_to_close(dir, &why)
        ),
    }
}

fn how_to_close(dir: &Path, why: &Distrust) -> String {
    if *why == Distrust::Link {
        return "Choose the directory that it leads to".into();
    }
    let shown = shown(dir);
    // First the directory itself, so that nobody adds to it meanwhile.
    let commands = format!(
        "Other accounts may have put something there, so first look at what is in it. Then run \
         these commands as an administrator:\n\
         icacls \"{shown}\" /setowner *{ADMINISTRATORS}\n\
         icacls \"{shown}\" /reset\n\
         icacls \"{shown}\" /inheritance:r /grant:r \"*{SYSTEM}:(OI)(CI)F\" \
         \"*{ADMINISTRATORS}:(OI)(CI)F\"\n\
         icacls \"{shown}\" /setowner *{ADMINISTRATORS} /t\n\
         icacls \"{shown}\\*\" /reset /t"
    );
    commands_without_links(dir, &commands)
}

/// The advice `commands`, unless something in `dir` could lead them elsewhere:
/// `icacls /t` changes what is behind a junction too.
fn commands_without_links(dir: &Path, commands: &str) -> String {
    const SHOWN: usize = 10;
    let leads_elsewhere = |entry: &PathBuf| {
        let path = dir.join(entry);
        std::fs::symlink_metadata(&path)
            .is_ok_and(|meta| meta.is_symlink() || (meta.is_dir() && names_in(&path).is_err()))
    };
    let mut found = all_in(dir, |_| true);
    found.retain(leads_elsewhere);
    if found.is_empty() {
        return commands.into();
    }
    let more = found.len().saturating_sub(SHOWN);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    found.truncate(SHOWN);
    format!(
        "It contains links or directories that cannot be read, which another account may have put \
         there: {found:?}{more}. Remove them and try again"
    )
}

/// The state directory of an earlier version, whose service runs this program in
/// `bin` in it.
fn old_root(program: &Path) -> &Path {
    program.ancestors().nth(2).unwrap_or(program)
}

/// Whether an earlier version had this program in the state directory `dir`.
pub fn runs_from(program: &Path, dir: &Path) -> bool {
    is_same_place(old_root(program), dir)
}

/// Whether two paths lead to the same file or directory. `%ProgramData%\tunnet` can
/// be a link that an administrator made.
fn is_same_place(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => is_same_name(a, b),
    }
}

fn is_same_name(a: &Path, b: &Path) -> bool {
    let [a, b] = [a, b].map(|path| {
        let path = shown(path).replace('/', "\\");
        path.trim_end_matches('\\').to_ascii_lowercase()
    });
    a == b
}

/// A path as people know it. The prefix makes Windows take every name as it is.
fn shown(path: &Path) -> String {
    let path = path.to_string_lossy();
    path.strip_prefix(r"\\?\").unwrap_or(&path).into()
}

fn copy_file(from: &platform::Handle, to: &Path, readers: Readers) -> io::Result<()> {
    let from = platform::to_read(from)?;
    let meta = from.metadata()?;
    // Whoever can add to it must not fill the disk.
    let mut from = io::Read::take(from, meta.len());
    let copy = write(to, &mut from)?;
    copy.set_modified(meta.modified()?)?;
    if readers == Readers::Everyone {
        platform::let_everyone_read(&copy)?;
    }
    Ok(())
}

/// Writes a new file that a power cut does not take away.
fn write(to: &Path, from: &mut impl io::Read) -> io::Result<File> {
    let mut file = File::create_new(to)?;
    io::copy(from, &mut file)?;
    file.sync_all()?;
    Ok(file)
}

fn read(file: &Path) -> Result<MovedFrom> {
    let content = std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
    serde_json::from_slice(&content).with_context(|| format!("read {}", file.display()))
}

fn names_in(dir: &Path) -> io::Result<Vec<OsString>> {
    std::fs::read_dir(dir)?
        .map(|entry| Ok(entry?.file_name()))
        .collect()
}

/// The search path `path` with `to` in the place of `from`.
fn replace_in_path(path: &str, from: &Path, to: &Path) -> Option<String> {
    let is = |entry: &str, dir| is_same_name(Path::new(entry), dir);
    if !path.split(';').any(|entry| is(entry, from)) {
        return None;
    }
    let to_shown = to.to_str()?;
    let mut entries: Vec<_> = path.split(';').filter(|entry| !is(entry, to)).collect();
    let first = entries.iter().position(|entry| is(entry, from))?;
    entries[first] = to_shown;
    entries.retain(|entry| !is(entry, from));
    Some(entries.join(";"))
}

/// Comes before every change that lasts, so that tests can stop there.
fn step() -> io::Result<()> {
    #[cfg(test)]
    tests::STEPS_LEFT.with(|left| match left.get() {
        Some(0) => Err(io::Error::other("stopped by the test")),
        steps => {
            left.set(steps.map(|steps| steps - 1));
            Ok(())
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;

    thread_local! {
        /// How many more steps work. `None` if all do.
        pub(super) static STEPS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    const OLD_PROGRAM: &str = "bin/tunnetd.exe";

    /// What v0.10.5 leaves. The second ones are not needed any more.
    pub(super) const STATE: [&str; 10] = [
        "state.json",
        "state.enc",
        "state.enc.meta",
        "tunnet.toml",
        "known_hosts",
        "service.log",
        "blobs/data/one.data",
        "docs/6b8c5cfa/docs.redb",
        "direct_authority/6b8c5cfa.json",
        "posture.d/check.ps1",
    ];
    const NOT_NEEDED: [&str; 6] = [
        "bin/tunnet.exe",
        OLD_PROGRAM,
        "ipc/tunnetd.pipe",
        "runtime/wintun-0123456789abcdef.dll",
        "update/staged/tunnet-update-worker.exe",
        "uploads/1/part",
    ];
    pub(super) const RECEIVED: &str = "inbox/album/photo.jpg";

    type Files = BTreeMap<PathBuf, String>;

    fn files_in(dir: &Path) -> Files {
        let mut files = Files::new();
        let mut waiting = vec![dir.to_path_buf()];
        while let Some(next) = waiting.pop() {
            for name in names_in(&next).unwrap_or_default() {
                let path = next.join(name);
                if path.is_dir() {
                    waiting.push(path);
                } else {
                    let relative = path.strip_prefix(dir).unwrap().to_path_buf();
                    files.insert(relative, std::fs::read_to_string(path).unwrap());
                }
            }
        }
        files
    }

    pub(super) fn put(dir: &Path, name: &str, content: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A machine with v0.10.5 on it, whose service runs.
    pub(super) struct Machine {
        pub(super) installation: Installation,
        pub(super) program: RefCell<Option<PathBuf>>,
        pub(super) runs: Cell<bool>,
        _dir: tempfile::TempDir,
    }

    impl Service for Machine {
        fn program(&self) -> Result<Option<PathBuf>> {
            Ok(self.program.borrow().clone())
        }

        fn stop(&self) -> Result<bool> {
            step()?;
            Ok(self.runs.replace(false))
        }

        fn use_program(&self, program: &Path) -> Result<()> {
            step()?;
            *self.program.borrow_mut() = Some(program.into());
            Ok(())
        }

        fn start(&self) -> Result<()> {
            step()?;
            self.runs.set(true);
            Ok(())
        }
    }

    impl Machine {
        /// `None` where the tests may not make files of administrators, which is
        /// a failure in CI.
        pub(super) fn new() -> Option<Self> {
            #[cfg(windows)]
            if !crate::windows_security::process_is_elevated().unwrap() {
                let is_ci = std::env::var_os("CI").is_some();
                assert!(!is_ci, "nothing was tested: run this elevated");
                return None;
            }
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            #[cfg(windows)]
            {
                crate::windows_test::program_data(&root);
                crate::windows_test::program_files(&root);
            }
            let installation = Installation {
                dir: root.join("Program Files").join("Tunnet"),
                old_dir: root.join("ProgramData").join("tunnet"),
            };
            for name in STATE.into_iter().chain(NOT_NEEDED).chain([RECEIVED]) {
                put(&installation.old_dir, name, name);
            }
            Some(Self {
                program: RefCell::new(Some(installation.old_dir.join(OLD_PROGRAM))),
                installation,
                runs: Cell::new(true),
                _dir: dir,
            })
        }

        pub(super) fn update(&self) -> Result<Vec<NotUsed>> {
            let programs = self.installation.programs();
            let state_dir = self.installation.state_dir();
            self.installation.change_over(self, &state_dir, || {
                step()?;
                std::fs::write(programs.join(DAEMON), "new")?;
                Ok(())
            })
        }

        /// An update, and a start of the new version that works.
        pub(super) fn update_and_finish(&self) -> Result<Option<PathBuf>> {
            self.update()?;
            self.start()?;
            self.installation.finish(self)
        }

        fn old_files(&self) -> Files {
            files_in(&self.installation.old_dir)
        }

        pub(super) fn has_new_version(&self) -> bool {
            self.program.borrow().as_deref() == Some(&*self.installation.daemon())
        }

        pub(super) fn assert_state(&self, changed: &str) {
            let mut state = files_in(&self.installation.state_dir());
            for name in [MOVED_FROM, LEFT_BEHIND] {
                state.remove(Path::new(name));
            }
            let expected = STATE.map(|name| {
                let content = if name == "state.json" { changed } else { name };
                (PathBuf::from(name), content.to_string())
            });
            assert_eq!(state, Files::from(expected));
        }

        pub(super) fn assert_finished(&self) {
            assert!(self.has_new_version() && self.runs.get());
            assert_eq!(
                self.old_files(),
                Files::from([(RECEIVED.into(), RECEIVED.into())])
            );
            let mut names = names_in(&self.installation.dir).unwrap();
            names.sort();
            assert_eq!(names, ["bin", "state"]);
            for name in [MOVED_FROM, LEFT_BEHIND] {
                assert!(!self.installation.state_dir().join(name).exists());
            }
        }
    }

    /// Runs `action`, and stops it as a crash would after `steps`. Returns whether
    /// it was stopped.
    fn stop_after<T>(steps: usize, action: impl FnOnce() -> Result<T>) -> bool {
        STEPS_LEFT.set(Some(steps));
        let done = action();
        let was_stopped = STEPS_LEFT.take() == Some(0) && done.is_err();
        if !was_stopped {
            done.map(|_| ()).unwrap();
        }
        was_stopped
    }

    #[test]
    fn an_update_that_stops_anywhere_leaves_one_complete_version() {
        let mut stops = 0;
        loop {
            let Some(machine) = Machine::new() else {
                return;
            };
            let before = machine.old_files();
            if !stop_after(stops, || machine.update_and_finish()) {
                machine.assert_finished();
                machine.assert_state("state.json");
                break;
            }

            // What the machine has after a restart.
            let mut state = "state.json";
            if machine.has_new_version() {
                machine.assert_state(state);
            } else {
                assert_eq!(machine.old_files(), before, "after {stops} steps");
                state = "written by the old version since";
                put(&machine.installation.old_dir, "state.json", state);
            }
            machine.update_and_finish().unwrap();

            machine.assert_finished();
            machine.assert_state(state);
            stops += 1;
        }
        let each_file = STATE.len() + NOT_NEEDED.len();
        assert!(stops > each_file, "only {stops} steps were tried");
    }

    #[test]
    fn a_way_back_that_stops_anywhere_leaves_one_complete_version() {
        let mut stops = 0;
        loop {
            let Some(machine) = Machine::new() else {
                return;
            };
            let before = machine.old_files();
            machine.update().unwrap();
            put(
                &machine.installation.state_dir(),
                "state.json",
                "written by the new one",
            );

            let stopped = stop_after(stops, || machine.installation.go_back(&machine));

            assert_eq!(machine.old_files(), before, "after {stops} steps");
            if !stopped {
                assert!(!machine.has_new_version() && machine.runs.get());
                assert!(!machine.installation.state_dir().exists());
                break;
            }
            if machine.has_new_version() {
                assert!(machine.installation.can_go_back());
            }
            machine.update_and_finish().unwrap();
            machine.assert_finished();
            stops += 1;
        }
        assert!(stops > 3, "only {stops} steps were tried");
    }

    #[test]
    fn an_error_starts_the_service_as_it_was() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let before = machine.old_files();
        let state_dir = machine.installation.state_dir();

        let failed = machine
            .installation
            .change_over(&machine, &state_dir, || bail!("the disk is full"));

        assert_eq!(failed.unwrap_err().to_string(), "the disk is full");
        assert!(machine.runs.get() && !machine.has_new_version());
        assert_eq!(machine.old_files(), before);
    }

    #[test]
    fn links_and_second_names_are_neither_copied_nor_followed() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        let elsewhere = old_dir.with_file_name("elsewhere");
        put(&elsewhere, "file", "of someone else");
        std::fs::remove_file(old_dir.join("tunnet.toml")).unwrap();
        std::fs::hard_link(elsewhere.join("file"), old_dir.join("tunnet.toml")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&elsewhere, old_dir.join("linked")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&elsewhere, old_dir.join("linked")).unwrap();

        let mut not_used = machine.update().unwrap();
        machine.installation.finish(&machine).unwrap();

        not_used.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            not_used,
            [
                ("linked".into(), Distrust::Link),
                ("tunnet.toml".into(), Distrust::SeveralNames)
            ]
        );
        assert!(!machine.installation.state_dir().join("linked").exists());
        let mut left = names_in(old_dir).unwrap();
        left.sort();
        assert_eq!(left, ["inbox", "linked", "tunnet.toml"]);
        assert_eq!(files_in(&elsewhere).len(), 1);
    }

    /// A command of the new version made it while the earlier one was installed.
    #[test]
    fn a_state_directory_without_state_does_not_hide_the_networks() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let state_dir = machine.installation.state_dir();
        std::fs::create_dir_all(&machine.installation.dir).unwrap();
        require_closed(&state_dir).unwrap();

        machine.update_and_finish().unwrap();

        machine.assert_finished();
        machine.assert_state("state.json");
    }

    #[test]
    fn what_was_in_a_state_directory_without_state_is_kept() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let installation = &machine.installation;
        std::fs::create_dir_all(&installation.dir).unwrap();
        require_closed(&installation.state_dir()).unwrap();
        put(
            &installation.state_dir(),
            RECEIVED,
            "received by the new one",
        );

        // Twice, because the first one is taken back.
        machine.update().unwrap();
        installation.go_back(&machine).unwrap();
        machine.update_and_finish().unwrap();

        machine.assert_state("state.json");
        let kept: Vec<_> = files_in(&installation.dir)
            .into_values()
            .filter(|content| content == "received by the new one")
            .collect();
        assert_eq!(kept.len(), 1);
    }

    /// It can hold a login. The files that it received are not wiped either.
    #[test]
    fn a_reset_wipes_the_state_that_was_put_aside() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let installation = &machine.installation;
        std::fs::create_dir_all(&installation.dir).unwrap();
        for name in ["state.enc", RECEIVED] {
            require_closed(&installation.state_dir()).unwrap();
            put(&installation.state_dir(), name, name);
            machine.update().unwrap();
            installation.go_back(&machine).unwrap();
        }
        machine.update_and_finish().unwrap();
        let in_use = files_in(&installation.state_dir());

        installation.wipe_earlier_states().unwrap();

        let mut left = files_in(&installation.dir);
        left.retain(|path, _| !path.starts_with("state") && !path.starts_with("bin"));
        let left: Vec<_> = left.into_values().collect();
        assert_eq!(left, [RECEIVED]);
        assert_eq!(files_in(&installation.state_dir()), in_use);
        let dirs = names_in(&installation.dir).unwrap();
        assert_eq!(dirs.len(), 3, "an empty one is left: {dirs:?}");
    }

    /// Whoever moved the file in can also make it look trustworthy later.
    #[test]
    fn what_was_not_copied_stays_also_if_it_looks_trustworthy_later() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let config = machine.installation.old_dir.join("tunnet.toml");
        let second_name = machine.installation.old_dir.with_file_name("second-name");
        std::fs::hard_link(&config, &second_name).unwrap();
        assert_eq!(machine.update().unwrap().len(), 1);
        std::fs::remove_file(second_name).unwrap();

        machine.installation.finish(&machine).unwrap();

        assert!(config.exists());
    }

    /// v0.10.5 never deleted a transfer, and keeps the documents in the same store.
    #[cfg(not(windows))]
    #[test]
    fn a_full_disk_is_explained_by_the_old_transfers() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let blobs = machine.installation.old_dir.join("blobs");
        put(&blobs, "data/film.data", "");
        let film = File::options()
            .write(true)
            .open(blobs.join("data/film.data"));
        film.unwrap().set_len(3 << 30).unwrap();
        platform::FREE_SPACE.set(1 << 30);

        let error = machine.update().unwrap_err().to_string();

        platform::FREE_SPACE.set(u64::MAX);
        assert!(error.contains("3328 MiB are needed"), "{error}");
        assert!(error.contains("1024 MiB are free"), "{error}");
        let transfers = format!("3072 MiB of that are in {}", blobs.display());
        assert!(error.contains(&transfers), "{error}");
        assert!(error.contains("do not delete"), "{error}");
        assert!(machine.runs.get() && !machine.has_new_version());
    }

    #[test]
    fn an_update_that_fails_leaves_no_copy() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let state_dir = machine.installation.state_dir();

        machine
            .installation
            .change_over(&machine, &state_dir, || bail!("the disk is full"))
            .unwrap_err();

        assert_eq!(names_in(&machine.installation.dir).unwrap(), ["bin"]);
    }

    #[cfg(not(windows))]
    #[test]
    fn the_search_path_changes_with_a_chosen_state_directory_too() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let installation = &machine.installation;
        let chosen = installation.old_dir.with_file_name("chosen");
        platform::create_closed(&chosen).unwrap();
        let old = installation.old_dir.join("bin").display().to_string();
        platform::MACHINE_PATH.set(old);

        installation
            .change_over(&machine, &chosen, || Ok(()))
            .unwrap();
        installation.finish(&machine).unwrap();

        let new = installation.programs().display().to_string();
        assert_eq!(platform::MACHINE_PATH.take(), new);
    }

    fn take_over(machine: &Machine) -> Result<Vec<NotUsed>> {
        let daemon = machine.installation.daemon();
        machine.installation.take_over(machine, || {
            step()?;
            std::fs::write(daemon, "new")?;
            Ok(())
        })
    }

    #[test]
    fn taking_over_state_without_a_service_can_stop_anywhere() {
        let mut stops = 0;
        loop {
            let Some(machine) = Machine::new() else {
                return;
            };
            machine.program.replace(None);
            machine.update().unwrap();
            assert!(
                machine
                    .installation
                    .state_not_taken_over(&machine)
                    .is_some()
            );
            let before = machine.old_files();

            let stopped = stop_after(stops, || take_over(&machine));

            // Any account can have put a program there.
            assert!(!machine.installation.can_go_back());
            assert_eq!(machine.old_files(), before, "after {stops} steps");
            if stopped {
                take_over(&machine).unwrap();
            }
            machine.start().unwrap();
            machine.installation.finish(&machine).unwrap();
            machine.assert_finished();
            machine.assert_state("state.json");
            if !stopped {
                break;
            }
            stops += 1;
        }
        assert!(stops > STATE.len(), "only {stops} steps were tried");
    }

    /// `tunnet login` writes only this file.
    #[test]
    fn a_login_without_a_network_does_not_hide_old_networks() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.program.replace(None);
        machine.update().unwrap();
        put(&machine.installation.state_dir(), "state.enc", "a login");

        let message = machine.installation.state_not_taken_over(&machine);
        assert!(message.is_some());
        take_over(&machine).unwrap();

        machine.assert_state("state.json");
    }

    #[test]
    fn taking_over_does_not_replace_networks() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.program.replace(None);
        machine.update().unwrap();
        let state_dir = machine.installation.state_dir();
        put(&state_dir, "state.json", "of this version");

        take_over(&machine).unwrap_err();

        assert_eq!(machine.installation.state_not_taken_over(&machine), None);
        let state = std::fs::read_to_string(state_dir.join("state.json"));
        assert_eq!(state.unwrap(), "of this version");
    }

    /// They say which directory to delete, and go back to which program.
    #[test]
    fn notes_about_a_move_are_not_taken_from_the_old_directory() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        let elsewhere = old_dir.with_file_name("elsewhere");
        put(&elsewhere, "file", "of someone else");
        for name in [MOVED_FROM, LEFT_BEHIND] {
            put(old_dir, name, &note_about(&elsewhere));
        }

        machine.update_and_finish().unwrap();

        machine.assert_finished();
        machine.assert_state("state.json");
        assert_eq!(files_in(&elsewhere).len(), 1);
    }

    /// A note that says that an earlier version was in `dir`.
    pub(super) fn note_about(dir: &Path) -> String {
        let program = dir.join(OLD_PROGRAM);
        serde_json::json!({ "program": program, "not_used": [] }).to_string()
    }

    #[test]
    fn a_move_ends_also_if_the_old_directory_is_gone() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        std::fs::remove_dir_all(&machine.installation.old_dir).unwrap();

        machine.installation.finish(&machine).unwrap();

        machine.assert_state("state.json");
        assert!(!machine.installation.state_dir().join(LEFT_BEHIND).exists());
    }

    /// Any account can have made the directory, with any state in it.
    #[test]
    fn state_that_no_service_used_is_not_copied() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let elsewhere = machine.installation.dir.join("other").join("bin");
        for program in [None, Some(elsewhere.join(DAEMON))] {
            machine.program.replace(program);
            assert_eq!(machine.update().unwrap(), []);
            assert_eq!(files_in(&machine.installation.state_dir()), Files::new());
            std::fs::remove_dir_all(&machine.installation.dir).unwrap();
        }
    }

    /// It can be the only copy: a person may have installed v0.10.5 again.
    #[test]
    fn state_that_was_moved_for_good_is_never_replaced() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update_and_finish().unwrap();
        put(
            &machine.installation.old_dir,
            OLD_PROGRAM,
            "installed again",
        );
        machine
            .program
            .replace(Some(machine.installation.old_dir.join(OLD_PROGRAM)));

        machine.update().unwrap();

        machine.assert_state("state.json");
    }

    /// Does what the desktop app 0.2.1 does to start or restart the service: it
    /// copies the installed programs to the old directory, and registers the copy.
    pub(super) fn restart_with_desktop_app(machine: &Machine) -> PathBuf {
        let copy = machine.installation.old_dir.join(OLD_PROGRAM);
        let content = std::fs::read_to_string(machine.installation.daemon()).unwrap();
        put(&machine.installation.old_dir, OLD_PROGRAM, &content);
        machine.program.replace(Some(copy.clone()));
        copy
    }

    /// Whether the service is told to start again.
    pub(super) fn starts_again(machine: &Machine, running: &Path) -> Result<bool> {
        let corrected = machine.installation.correct_service(machine, running)?;
        if corrected {
            machine.installation.note_copy(running)?;
        }
        Ok(corrected)
    }

    #[test]
    fn a_service_that_a_desktop_app_moved_back_is_put_right() {
        let mut stops = 0;
        loop {
            let Some(machine) = Machine::new() else {
                return;
            };
            machine.update_and_finish().unwrap();
            let copy = restart_with_desktop_app(&machine);

            let stopped = stop_after(stops, || {
                ensure!(starts_again(&machine, &copy)?, "it serves from the copy");
                machine.installation.finish(&machine)
            });

            // The next start of the service.
            if !machine.has_new_version() {
                assert!(
                    starts_again(&machine, &copy).unwrap(),
                    "it serves from the copy"
                );
            }
            assert!(!starts_again(&machine, &machine.installation.daemon()).unwrap());
            let note = machine.installation.state_dir().join(LEFT_BEHIND);
            if stopped && copy.exists() && !note.exists() {
                // A power cut just after the correction leaves only this.
                assert_eq!(std::fs::read_to_string(&copy).unwrap(), "new");
                std::fs::remove_file(&copy).unwrap();
            }
            machine.installation.finish(&machine).unwrap();
            machine.assert_finished();
            machine.assert_state("state.json");
            if !stopped {
                break;
            }
            stops += 1;
        }
        assert!(stops > 3, "only {stops} steps were tried");
    }

    /// The person installed this version and has not joined a network yet.
    #[test]
    fn a_service_without_networks_is_put_right_too() {
        let Some(machine) = Machine::new() else {
            return;
        };
        std::fs::remove_dir_all(&machine.installation.old_dir).unwrap();
        machine.program.replace(None);
        machine.update().unwrap();
        let copy = restart_with_desktop_app(&machine);

        assert!(starts_again(&machine, &copy).unwrap());

        machine.installation.finish(&machine).unwrap();
        assert!(machine.has_new_version());
        assert_eq!(machine.old_files(), Files::new());
    }

    /// It may be all that is left of a network, or planted. Nobody can tell.
    #[test]
    fn state_next_to_a_copied_program_is_neither_used_nor_deleted() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update_and_finish().unwrap();
        let old_dir = &machine.installation.old_dir;
        for name in ["state.json", "posture.d/check.ps1", "bin/version.dll"] {
            put(old_dir, name, "planted");
        }
        let copy = restart_with_desktop_app(&machine);

        assert!(starts_again(&machine, &copy).unwrap());
        machine.installation.finish(&machine).unwrap();

        machine.assert_state("state.json");
        let left: Vec<_> = machine.old_files().into_keys().collect();
        let expected = [RECEIVED, "posture.d/check.ps1", "state.json"].map(PathBuf::from);
        assert_eq!(left, expected);
    }

    fn assert_refused(machine: &Machine, running: &Path) {
        let before = machine.program.borrow().clone();
        let refusal = starts_again(machine, running).unwrap_err().to_string();
        assert!(refusal.contains("tunnet service install"), "{refusal}");
        assert_eq!(*machine.program.borrow(), before);
        assert!(!machine.installation.state_dir().join(LEFT_BEHIND).exists());
    }

    /// Nothing may be installed from there: others can have changed it.
    #[test]
    fn a_copy_of_a_program_that_is_not_installed_does_not_serve() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let copy = machine.installation.old_dir.join(OLD_PROGRAM);

        assert_refused(&machine, &copy);
    }

    /// A machine with this version, no networks, and an empty old directory that is
    /// open to others.
    pub(super) fn new_machine_without_networks() -> Option<Machine> {
        let machine = Machine::new()?;
        let old_dir = &machine.installation.old_dir;
        std::fs::remove_dir_all(old_dir).unwrap();
        std::fs::create_dir(old_dir).unwrap();
        machine.program.replace(None);
        machine.update().unwrap();
        Some(machine)
    }

    /// The app registers a program in the old directory although no earlier version
    /// was there. So that does not say whose the state is.
    #[test]
    fn state_next_to_a_copied_program_waits_for_the_person() {
        let Some(machine) = new_machine_without_networks() else {
            return;
        };
        for name in STATE {
            put(&machine.installation.old_dir, name, name);
        }
        let copy = restart_with_desktop_app(&machine);

        // An installation or a restart with this version's client.
        machine.update().unwrap();
        let state_dir = machine.installation.state_dir();
        assert_eq!(files_in(&state_dir), Files::new());

        restart_with_desktop_app(&machine);
        assert!(starts_again(&machine, &copy).unwrap());
        assert!(machine.has_new_version());
        machine.installation.finish(&machine).unwrap();
        assert_eq!(files_in(&state_dir), Files::new());

        let advice = machine.installation.state_not_taken_over(&machine);
        assert!(advice.unwrap().contains("--take-over"));
        take_over(&machine).unwrap();
        machine.assert_state("state.json");
    }

    /// Up to 30 seconds after an update, it can still be taken back.
    #[test]
    fn a_service_that_the_app_moved_back_during_an_update_is_put_right() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        let state = "written by the new version";
        put(&machine.installation.state_dir(), "state.json", state);
        let copy = restart_with_desktop_app(&machine);

        assert!(starts_again(&machine, &copy).unwrap());
        machine.start().unwrap();
        machine.installation.finish(&machine).unwrap();

        machine.assert_finished();
        machine.assert_state(state);
    }

    #[test]
    fn a_service_is_put_right_also_if_the_cleanup_cannot_be_prepared() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update_and_finish().unwrap();
        let copy = restart_with_desktop_app(&machine);
        let installation = &machine.installation;
        std::fs::remove_dir_all(installation.state_dir()).unwrap();
        std::fs::write(installation.state_dir(), "no directory").unwrap();

        let corrected = installation.correct_service(&machine, &copy);

        assert!(corrected.unwrap() && machine.has_new_version());
    }

    /// Whoever makes it owns it, and could replace what an old app copies there.
    #[test]
    fn nobody_else_can_make_the_old_directory() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        std::fs::remove_dir_all(old_dir).unwrap();
        machine.program.replace(None);

        machine.update().unwrap();
        require_closed_already(old_dir);
        std::fs::remove_dir_all(old_dir).unwrap();
        machine.installation.finish(&machine).unwrap();
        require_closed_already(old_dir);
    }

    /// Another account can keep the name in use for a while.
    #[test]
    fn an_update_goes_on_if_the_old_directory_cannot_be_made() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let program_data = machine.installation.old_dir.parent().unwrap();
        std::fs::remove_dir_all(program_data).unwrap();
        machine.program.replace(None);

        machine.update().unwrap();
        assert!(machine.has_new_version());

        // The log gets this.
        let error = machine.installation.finish(&machine).unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("ProgramData"), "{error}");
    }

    /// `install.ps1 -InstallDir` of v0.10.5 can have put its programs there too.
    #[test]
    fn an_earlier_version_that_is_also_in_program_files_keeps_its_networks() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let installation = &machine.installation;
        put(&installation.programs(), DAEMON, OLD_PROGRAM);
        let registered = std::fs::read(installation.old_dir.join(OLD_PROGRAM));
        assert_eq!(registered.unwrap(), OLD_PROGRAM.as_bytes());

        machine.update_and_finish().unwrap();

        machine.assert_finished();
        machine.assert_state("state.json");
    }

    /// The app has overwritten the program of the earlier version.
    #[test]
    fn an_update_is_not_taken_back_to_a_copy_of_itself() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        assert!(machine.installation.can_go_back());
        let copy = restart_with_desktop_app(&machine);
        assert!(starts_again(&machine, &copy).unwrap());

        assert!(!machine.installation.can_go_back());
        machine.installation.go_back(&machine).unwrap_err();

        assert!(machine.has_new_version());
        machine.assert_state("state.json");
        machine.start().unwrap();
        machine.installation.finish(&machine).unwrap();
        machine.assert_finished();
        machine.assert_state("state.json");
    }

    /// Makes sure that nobody else can read `path` until the returned file is
    /// closed. `None` for root, whom permissions do not stop.
    fn make_unreadable(path: &Path) -> Option<File> {
        let mut options = File::options();
        options.read(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
        let file = options.open(path).unwrap();
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .unwrap();
        File::open(path).is_err().then_some(file)
    }

    /// The service would then run a program that may not start.
    #[test]
    fn an_update_is_not_taken_back_to_a_program_that_cannot_be_read() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        let earlier = machine.installation.old_dir.join(OLD_PROGRAM);
        let Some(_locked) = make_unreadable(&earlier) else {
            return;
        };

        assert!(!machine.installation.can_go_back());
        machine.installation.go_back(&machine).unwrap_err();

        assert!(machine.has_new_version());
        machine.assert_state("state.json");
    }

    /// Windows starts a service again by itself if it crashed, and may just do so.
    struct StartsTheSecondTime<'a> {
        machine: &'a Machine,
        has_failed: Cell<bool>,
    }

    impl Service for StartsTheSecondTime<'_> {
        fn program(&self) -> Result<Option<PathBuf>> {
            self.machine.program()
        }

        fn stop(&self) -> Result<bool> {
            self.machine.stop()
        }

        fn use_program(&self, program: &Path) -> Result<()> {
            self.machine.use_program(program)
        }

        fn start(&self) -> Result<()> {
            ensure!(self.has_failed.replace(true), "it is started already");
            self.machine.start()
        }
    }

    #[test]
    fn an_earlier_version_whose_start_fails_once_is_started_again() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        let service = StartsTheSecondTime {
            machine: &machine,
            has_failed: Cell::new(false),
        };

        machine.installation.go_back(&service).unwrap();

        assert!(machine.runs.get());
        assert!(!machine.has_new_version());
    }

    /// Such as by a virus scanner that blocks a new program.
    #[test]
    fn an_update_whose_program_cannot_be_read_can_be_taken_back() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update().unwrap();
        let daemon = machine.installation.daemon();
        // Of the same length, so that only their contents can tell them apart.
        std::fs::write(&daemon, "N".repeat(OLD_PROGRAM.len())).unwrap();
        let Some(_locked) = make_unreadable(&daemon) else {
            return;
        };

        assert!(machine.installation.can_go_back());
        machine.installation.go_back(&machine).unwrap();

        let earlier = machine.installation.old_dir.join(OLD_PROGRAM);
        assert_eq!(*machine.program.borrow(), Some(earlier));
    }

    fn require_closed_already(dir: &Path) {
        assert!(dir.exists(), "every account can make it");
        require_closed(dir).unwrap();
    }

    /// Somebody registered it on purpose, such as a developer.
    #[test]
    fn a_service_from_any_other_place_does_not_serve_and_stays_registered() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update_and_finish().unwrap();
        let built = machine.installation.old_dir.with_file_name("debug");
        put(&built, DAEMON, "built");
        assert_eq!(machine.installation.runs_elsewhere(&machine), None);
        machine.program.replace(Some(built.join(DAEMON)));

        assert_refused(&machine, &built.join(DAEMON));

        let message = machine.installation.runs_elsewhere(&machine).unwrap();
        assert!(message.contains("tunnet service install"), "{message}");
    }

    /// Another service has this program: that of the machine is not touched.
    #[test]
    fn a_copy_that_is_not_the_registered_program_changes_nothing() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.update_and_finish().unwrap();
        let copy = restart_with_desktop_app(&machine);
        for registered in [None, Some(machine.installation.daemon())] {
            machine.program.replace(registered);
            assert_refused(&machine, &copy);
        }
    }

    /// The app sets the variable for the state directory to the default, but the
    /// service may still have the one before.
    #[test]
    fn a_service_with_a_chosen_state_directory_is_put_right_too() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let installation = &machine.installation;
        let chosen = installation.old_dir.with_file_name("chosen");
        platform::create_closed(&chosen).unwrap();
        installation
            .change_over(&machine, &chosen, || {
                std::fs::write(installation.daemon(), "new")?;
                Ok(())
            })
            .unwrap();
        let copy = restart_with_desktop_app(&machine);

        let corrected = installation.correct_service(&machine, &copy);

        assert!(corrected.unwrap() && machine.has_new_version());
    }

    /// The desktop app is installed in the same directory. These are the names that
    /// its installer uses.
    #[test]
    fn the_files_of_the_desktop_app_stay() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let dir = &machine.installation.dir;
        let of_the_app = ["tunnet-desktop.exe", "uninstall.exe", "resources/icon.ico"];
        for name in of_the_app {
            put(dir, name, name);
        }

        machine.update().unwrap();
        machine.installation.go_back(&machine).unwrap();
        machine.update_and_finish().unwrap();
        machine.update_and_finish().unwrap();
        let copy = restart_with_desktop_app(&machine);
        let _ = starts_again(&machine, &copy);
        machine.installation.finish(&machine).unwrap();

        for name in of_the_app {
            let content = std::fs::read_to_string(dir.join(name)).unwrap();
            assert_eq!(content, name);
        }
    }

    #[test]
    fn a_chosen_state_directory_stays_where_it_is() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let chosen = machine.installation.old_dir.with_file_name("chosen");
        assert!(platform::create_closed(&chosen).unwrap());

        let put_programs = || Ok(());
        let installation = &machine.installation;
        installation
            .change_over(&machine, &chosen, put_programs)
            .unwrap();

        assert!(machine.has_new_version());
        assert!(!installation.state_dir().exists());
        assert!(installation.finish(&machine).unwrap().is_none());
        assert_eq!(files_in(&chosen), Files::new());
    }

    #[test]
    fn the_directory_of_an_earlier_version_is_not_a_choice() {
        let installation = Installation {
            dir: r"C:\Program Files\Tunnet".into(),
            old_dir: r"C:\ProgramData\tunnet".into(),
        };
        for default in [
            None,
            Some(""),
            Some(r"C:\ProgramData\tunnet"),
            Some(r"c:\programdata\Tunnet\"),
            Some(r"\\?\C:\ProgramData\tunnet"),
        ] {
            let chosen = installation.choose(default);
            assert_eq!(chosen, installation.state_dir(), "{default:?}");
        }
        let chosen = installation.choose(Some(r"D:\tunnet"));
        assert_eq!(chosen, Path::new(r"D:\tunnet"));
    }

    #[test]
    fn the_search_path_gets_the_new_directory_in_the_place_of_the_old_one() {
        let [old, new] = [r"C:\ProgramData\tunnet\bin", r"C:\Program Files\Tunnet\bin"];
        let replace = |path: &str| replace_in_path(path, Path::new(old), Path::new(new));

        let rest = r"%SystemRoot%\system32";
        assert_eq!(
            replace(&format!(r"{rest};c:\programdata\tunnet\bin\;D:\x;")).unwrap(),
            format!(r"{rest};{new};D:\x;")
        );
        // The install script has already added it.
        assert_eq!(
            replace(&format!("{old};{rest};{new}")).unwrap(),
            format!("{new};{rest}")
        );
        assert_eq!(replace(&format!("{rest};{new}")), None);
    }
}
