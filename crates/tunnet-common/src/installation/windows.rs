//! What the move of an installation needs of Windows.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Registry::{HKEY, RegFlushKey};
use windows::core::PCWSTR;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::types::ToRegValue;

use crate::state_dir::{Kind, Readers, access, sddl, state_dir_access};
use crate::windows_security::{SecurityDescriptor, open_itself, reopen};
pub(super) use crate::windows_security::{administrators, let_everyone_read, look_at, real_path};

pub(super) type Handle = File;

const MACHINE_ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

const SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\tunnet";

/// Opens whatever has that name, a link included.
pub(super) fn open(path: &Path, to_delete: bool) -> io::Result<Handle> {
    let access = if to_delete {
        DELETE
    } else {
        Default::default()
    };
    open_itself(path, access)
}

/// Opens a directory so that nobody can rename it.
pub(super) fn hold(path: &Path) -> io::Result<Handle> {
    OpenOptions::new()
        .access_mode((FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER).0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
}

pub(super) fn to_read(file: &Handle) -> io::Result<File> {
    reopen(file, FILE_GENERIC_READ)
}

pub(super) fn delete(file: Handle) -> io::Result<()> {
    crate::windows_security::delete_open(&file)
}

/// Lets only administrators use a file or directory.
pub(super) fn close(file: &Handle, kind: Kind) -> io::Result<()> {
    let wanted = access(Readers::Administrators, kind);
    let file = reopen(file, WRITE_DAC | WRITE_OWNER)?;
    SecurityDescriptor::parse(&sddl(&wanted))?.replace_all(&file)
}

/// Lets everyone read in `dir`, but no longer add to it. What is in it keeps its
/// access list.
pub(super) fn close_to_additions(dir: &Handle) -> io::Result<()> {
    let wanted = access(Readers::Everyone, Kind::Directory);
    SecurityDescriptor::parse(&sddl(&wanted))?.replace_all(dir)
}

/// Makes a state directory. Returns whether it did: something may have that name.
pub(super) fn create_closed(dir: &Path) -> io::Result<bool> {
    SecurityDescriptor::parse(&sddl(&state_dir_access()))?.create_dir(dir)
}

/// Renames within a disk, and returns once that is on the disk. A virus scanner
/// opens what is new for a moment, and a directory cannot be renamed while
/// something in it is open.
pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let in_use = [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION].map(|error| error.to_hresult());
    let [from, to] = [from, to].map(wide);
    loop {
        // SAFETY: both paths are NUL-terminated.
        let renamed = unsafe {
            MoveFileExW(
                PCWSTR(from.as_ptr()),
                PCWSTR(to.as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
        };
        match renamed {
            Err(error) if in_use.contains(&error.code()) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            renamed => return Ok(renamed?),
        }
    }
}

/// Writes to the disk which program the service runs. Windows does that some time
/// after a change.
pub(super) fn flush_service_registration() -> io::Result<()> {
    let services = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(SERVICE);
    let service = match services {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        service => service?,
    };
    // SAFETY: the key is open.
    unsafe { RegFlushKey(HKEY(service.raw_handle())) }.ok()?;
    Ok(())
}

/// The free space on the disk of an existing directory.
pub(super) fn free_space(dir: &Path) -> io::Result<u64> {
    let mut free = 0;
    // SAFETY: the path is NUL-terminated and the number outlives the call.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide(dir).as_ptr()), Some(&mut free), None, None) }?;
    Ok(free)
}

/// Replaces a directory in the search path of the machine, if it is there. New
/// processes see that after the next logon.
pub(super) fn replace_in_machine_path(from: &Path, to: &Path) -> io::Result<()> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(MACHINE_ENVIRONMENT, KEY_READ | KEY_WRITE)?;
    let path: String = key.get_value("Path")?;
    let Some(replaced) = super::replace_in_path(&path, from, to) else {
        return Ok(());
    };
    let mut value = replaced.to_reg_value();
    // It can name other variables, which only one type of value allows.
    value.vtype = key.get_raw_value("Path")?.vtype;
    key.set_raw_value("Path", &value)
}

/// An absolute path in the form that Windows does not interpret. Otherwise it
/// opens the device for `nul`, and `name` for `name.`.
pub(super) fn exact(path: &Path) -> PathBuf {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return path.into();
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) {
        return path.into();
    }
    let mut exact = OsString::from(r"\\?\");
    exact.push(path);
    exact.into()
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use super::super::tests::{
        Machine, RECEIVED, STATE, new_machine_without_networks, note_about, put,
        restart_with_desktop_app, starts_again,
    };
    use super::super::{Installation, NotUsed, require_closed, shown};
    use super::*;
    use crate::state_dir::Distrust;
    use crate::windows_test::{
        CLOSED, Forged, OrdinaryAccount, create_dir, describe, run_suggested,
    };

    fn new() -> Option<(OrdinaryAccount, Machine)> {
        Some((OrdinaryAccount::create()?, Machine::new()?))
    }

    fn update(machine: &Machine) -> Vec<NotUsed> {
        let mut not_used = machine.update().unwrap();
        not_used.sort_by(|a, b| a.0.cmp(&b.0));
        not_used
    }

    #[test]
    fn after_an_update_ordinary_accounts_read_only_what_clients_need() {
        let Some((user, machine)) = new() else {
            return;
        };
        let state_dir = machine.installation.state_dir();
        let old_dir = &machine.installation.old_dir;

        let received = machine.update_and_finish().unwrap();

        let may_read = |path: PathBuf| user.act(|| std::fs::read(path).is_ok());
        let readable: Vec<_> = STATE
            .into_iter()
            .filter(|name| may_read(state_dir.join(name)))
            .collect();
        assert_eq!(readable, ["known_hosts"], "{}", describe(&state_dir));
        assert_eq!(received, Some(old_dir.join("inbox")));
        assert!(may_read(old_dir.join(RECEIVED)), "{}", describe(old_dir));
        for dir in [&state_dir, &state_dir.join("direct_authority"), old_dir] {
            let added = user.act(|| std::fs::write(dir.join("added"), ""));
            assert!(added.is_err(), "{}", describe(dir));
        }
        for name in STATE {
            let path = state_dir.join(name);
            let changed = user.act(|| OpenOptions::new().append(true).open(&path));
            assert!(changed.is_err(), "{}", describe(&path));
        }
    }

    #[test]
    fn what_an_ordinary_account_could_change_is_neither_copied_nor_deleted() {
        let Some((user, machine)) = new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        user.act(|| {
            put(old_dir, "direct_pending_kick/planted.json", "planted");
            put(old_dir, "identity.hex", "planted");
            put(old_dir, "ipc/planted.pipe", "planted");
        });
        // An administrator's file that the account could change elsewhere.
        let elsewhere = machine.installation.old_dir.with_file_name("elsewhere");
        let open = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)";
        Forged::file(&user, &elsewhere, &old_dir.join("cache.json"), open);

        let not_used = update(&machine);

        let sid = user.sid();
        assert_eq!(
            not_used,
            [
                ("cache.json".into(), Distrust::ChangeableByOthers),
                (
                    "direct_pending_kick".into(),
                    Distrust::BelongsTo(sid.clone())
                ),
                ("identity.hex".into(), Distrust::BelongsTo(sid)),
            ]
        );
        machine.assert_state("state.json");

        machine.installation.finish(&machine).unwrap();
        for (kept, _) in not_used {
            assert!(old_dir.join(&kept).exists(), "{}", kept.display());
        }
        assert!(!old_dir.join("ipc").exists());
        let cache = old_dir.join("cache.json");
        assert!(
            user.act(|| std::fs::read(&cache)).is_err(),
            "{}",
            describe(&cache)
        );
    }

    /// Whoever still has the old file open cannot change the copy with it.
    #[test]
    fn a_forged_file_does_not_stay_open_to_the_account_that_moved_it_in() {
        let Some((user, machine)) = new() else {
            return;
        };
        let elsewhere = machine.installation.old_dir.with_file_name("elsewhere");
        let old_dir = &machine.installation.old_dir;
        let forged = Forged::file(&user, &elsewhere, &old_dir.join("cache.json"), CLOSED);

        assert_eq!(update(&machine), []);
        let mut handle = forged.handle();
        user.act(|| handle.write_all(b"# changed later")).unwrap();

        let copy = machine.installation.state_dir().join("cache.json");
        let content = std::fs::read_to_string(&copy).unwrap();
        assert!(!content.contains("changed later"), "{content}");
        forged.open_up(&user);
        let changed = user.act(|| std::fs::write(&copy, ""));
        assert!(changed.is_err(), "{}", describe(&copy));
    }

    /// Every account can read the state of an earlier version, and so lock it. To
    /// open it without sharing it does not keep others from reading it.
    #[test]
    fn a_file_that_cannot_be_read_leaves_the_earlier_version_running() {
        let Some((user, machine)) = new() else {
            return;
        };
        let state = machine.installation.old_dir.join("state.json");
        let open = user.act(|| File::open(&state)).unwrap();
        open.lock().unwrap();

        let error = format!("{:#}", machine.update().unwrap_err());

        assert!(error.contains("state.json"), "{error}");
        assert!(machine.runs.get() && !machine.has_new_version());
        drop(open);
        machine.update_and_finish().unwrap();
        machine.assert_finished();
        machine.assert_state("state.json");
    }

    #[test]
    fn the_directory_of_an_ordinary_account_is_used_after_the_suggested_command() {
        let Some((user, machine)) = new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        let given = Command::new("icacls")
            .arg(old_dir)
            .args(["/setowner", &format!("*{}", user.sid())])
            .output()
            .unwrap();
        assert!(given.status.success(), "{given:?}");

        let error = machine.update().unwrap_err().to_string();
        assert!(machine.runs.get() && !machine.has_new_version());
        run_suggested(&error);

        assert_eq!(update(&machine), []);
        machine.assert_state("state.json");
    }

    #[test]
    fn a_chosen_directory_is_refused_until_it_is_closed() {
        let Some((user, machine)) = new() else {
            return;
        };
        // Made by an administrator, but everyone can read what is in it.
        let chosen = machine.installation.old_dir.with_file_name("chosen");
        put(&chosen, "state.json", "networks");

        let error = require_closed(&chosen).unwrap_err().to_string();
        run_suggested(&error);

        require_closed(&chosen).unwrap();
        let state = chosen.join("state.json");
        assert!(
            user.act(|| std::fs::read(&state)).is_err(),
            "{}",
            describe(&state)
        );
        assert_eq!(std::fs::read_to_string(state).unwrap(), "networks");
    }

    /// `icacls /t` may go where a junction leads, and change what is there.
    #[test]
    fn the_suggested_commands_change_nothing_behind_a_junction() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let parent = machine.installation.old_dir.parent().unwrap();
        let elsewhere = machine.installation.dir.with_file_name("elsewhere");
        create_dir(&elsewhere, &format!("O:BA{CLOSED}"));
        put(&elsewhere, "secret", "of an administrator");
        let chosen = parent.join("chosen");
        put(&chosen, "state.json", "networks");
        let [link, target] = [chosen.join("link"), elsewhere.clone()].map(|path| shown(&path));
        let made = Command::new("cmd")
            .raw_arg(format!("/d /s /c \"mklink /j \"{link}\" \"{target}\"\""))
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let before = [&elsewhere, &elsewhere.join("secret")].map(|path| describe(path));

        let refusal = require_closed(&chosen).unwrap_err().to_string();
        if refusal.contains("icacls ") {
            run_suggested(&refusal);
        }

        let after = [&elsewhere, &elsewhere.join("secret")].map(|path| describe(path));
        assert_eq!(after, before, "changed by the commands in:\n{refusal}");
        assert!(refusal.contains("link"), "{refusal}");
        std::fs::remove_dir(chosen.join("link")).unwrap();
        run_suggested(&require_closed(&chosen).unwrap_err().to_string());
        require_closed(&chosen).unwrap();
    }

    /// Does what the message about old state tells an administrator to do.
    fn follow_advice(machine: &Machine) {
        let message = machine.installation.state_not_taken_over(machine).unwrap();
        assert!(message.contains("install --take-over"), "{message}");
        let taken_over = machine.installation.take_over(machine, || Ok(()));
        taken_over.unwrap();
    }

    #[test]
    fn the_advice_keeps_the_networks_of_a_service_that_is_gone() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.program.replace(None);
        machine.update().unwrap();

        follow_advice(&machine);

        machine.assert_state("state.json");
        assert_eq!(machine.installation.state_not_taken_over(&machine), None);
    }

    #[test]
    fn the_advice_makes_nothing_of_an_ordinary_account_trusted() {
        let Some((user, machine)) = new() else {
            return;
        };
        let Installation { old_dir, .. } = &machine.installation;
        let state_dir = machine.installation.state_dir();
        let elsewhere = old_dir.with_file_name("elsewhere");
        put(&elsewhere, "file", "of an administrator");
        std::fs::remove_file(old_dir.join("tunnet.toml")).unwrap();
        std::fs::remove_dir_all(old_dir.join("posture.d")).unwrap();
        user.act(|| {
            put(old_dir, "left-behind", &note_about(&elsewhere));
            put(old_dir, "tunnet.toml", "planted");
            put(old_dir, "posture.d/check.ps1", "planted");
        });
        machine.program.replace(None);
        machine.update().unwrap();

        follow_advice(&machine);
        machine.installation.finish(&machine).unwrap();

        assert!(elsewhere.join("file").exists(), "deleted by the cleanup");
        for name in ["tunnet.toml", "posture.d"] {
            assert!(!state_dir.join(name).exists(), "{name} was copied");
        }
        assert!(state_dir.join("state.json").exists());
    }

    #[test]
    fn state_of_an_ordinary_account_leads_to_no_advice() {
        let Some((user, machine)) = new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        for name in ["state.json", "state.enc"] {
            std::fs::remove_file(old_dir.join(name)).unwrap();
        }
        user.act(|| put(old_dir, "state.json", "planted"));
        machine.program.replace(None);
        machine.update().unwrap();

        let message = machine.installation.state_not_taken_over(&machine);

        assert_eq!(message, None);
    }

    /// The cleanup closes what an update refused. That must not look like state of
    /// an administrator afterwards.
    #[test]
    fn what_an_update_refused_leads_to_no_advice_later() {
        let Some((user, machine)) = new() else {
            return;
        };
        let old_dir = &machine.installation.old_dir;
        for name in ["state.json", "state.enc", "tunnet.toml"] {
            std::fs::remove_file(old_dir.join(name)).unwrap();
        }
        let open = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)";
        for name in ["state.json", "tunnet.toml"] {
            let elsewhere = old_dir.with_file_name(format!("elsewhere-{name}"));
            Forged::file(&user, &elsewhere, &old_dir.join(name), open);
        }
        assert_eq!(update(&machine).len(), 2);
        machine.installation.finish(&machine).unwrap();

        let message = machine.installation.state_not_taken_over(&machine);
        let taken_over = machine.installation.take_over(&machine, || Ok(()));

        let file = describe(&old_dir.join("state.json"));
        assert_eq!(message, None, "{file}");
        assert!(taken_over.is_err(), "{file}");
        assert!(
            !machine
                .installation
                .state_dir()
                .join("tunnet.toml")
                .exists()
        );
    }

    /// Lets an account add `state.json` and `tunnet.toml` with `plant` next to the
    /// program that the desktop app copied, on a machine without networks. Returns
    /// what this version says about them.
    fn advice_after_planting(plant: impl Fn(&OrdinaryAccount, &Path, &str)) -> Option<String> {
        let (user, machine) = (
            OrdinaryAccount::create()?,
            new_machine_without_networks().unwrap(),
        );
        let old_dir = &machine.installation.old_dir;
        for name in ["state.json", "tunnet.toml"] {
            plant(&user, old_dir, name);
        }
        let copy = restart_with_desktop_app(&machine);

        machine.update().unwrap();
        restart_with_desktop_app(&machine);
        let corrected = starts_again(&machine, &copy);

        assert!(corrected.unwrap() && machine.has_new_version());
        machine.installation.finish(&machine).unwrap();
        for name in ["state.json", "tunnet.toml"] {
            let copied = machine.installation.state_dir().join(name);
            assert!(!copied.exists(), "{name} was copied");
        }
        let advice = machine.installation.state_not_taken_over(&machine);
        Some(advice.unwrap_or_default())
    }

    #[test]
    fn a_planted_file_does_not_keep_the_service_from_being_put_right() {
        let advice = advice_after_planting(|user, old_dir, name| {
            user.act(|| put(old_dir, name, "planted"));
        });

        assert!(advice.is_none_or(|advice| advice.is_empty()));
    }

    #[test]
    fn a_forged_file_next_to_a_copied_program_waits_for_the_person() {
        let advice = advice_after_planting(|user, old_dir, name| {
            let elsewhere = old_dir.with_file_name(format!("elsewhere-{name}"));
            Forged::file(user, &elsewhere, &old_dir.join(name), CLOSED);
        });

        assert!(advice.is_none_or(|advice| advice.contains("--take-over")));
    }
}
