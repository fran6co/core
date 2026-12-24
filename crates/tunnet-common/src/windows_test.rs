//! For tests of what other accounts can do on Windows. They need rights to
//! create an account, which an elevated process has.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, ImpersonateLoggedOnUser, LOGON32_LOGON_INTERACTIVE,
    LOGON32_PROVIDER_DEFAULT, LogonUserW, PROTECTED_DACL_SECURITY_INFORMATION, RevertToSelf,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, SECURITY_IDENTIFICATION, WRITE_DAC,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_PROCESS_LOGON_FLAGS, CREATE_UNICODE_ENVIRONMENT,
    CreateProcessWithLogonW, GetExitCodeProcess, PROCESS_INFORMATION, STARTUPINFOW,
    WaitForSingleObject,
};
use windows::core::{Owned, PCWSTR, PWSTR, w};

use crate::local_api::PIPE;
use crate::windows_security::{SecurityDescriptor, account_of, process_is_elevated};

mod earlier_release;
pub use earlier_release::EarlierRelease;

/// The access list of `%ProgramData%`: Users may read everything, add files and
/// directories, and have full access to what they add.
const PROGRAM_DATA: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)\
     (A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)";

/// Creates a directory with the access list of `%ProgramData%` in `parent`.
pub fn program_data(parent: &Path) -> PathBuf {
    let dir = parent.join("ProgramData");
    create_dir(&dir, PROGRAM_DATA);
    // Unlike the way it was created, this marks the directory as one that takes
    // part in inheritance. Without that, what is made in it gets the same access
    // list, but none of it counts as inherited.
    let access_list = SecurityDescriptor::parse(PROGRAM_DATA).unwrap();
    // SAFETY: the path is NUL-terminated, and the access list points into the
    // descriptor, which outlives the call.
    unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide(&dir).as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(access_list.access_list().unwrap()),
            None,
        )
        .ok()
        .unwrap();
    }
    dir
}

/// Creates a directory with the access list of `%ProgramFiles%` in `parent`:
/// Users may only read and run what is in it.
pub fn program_files(parent: &Path) -> PathBuf {
    let dir = parent.join("Program Files");
    create_dir(
        &dir,
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
    );
    dir
}

/// Creates a directory with the given owner and access list, in SDDL.
pub fn create_dir(dir: &Path, sddl: &str) {
    let created = SecurityDescriptor::parse(sddl).unwrap().create_dir(dir);
    assert!(created.unwrap(), "{} exists already", dir.display());
}

/// Who owns `path` and who may use it, for the message of a failed assertion.
pub fn describe(path: &Path) -> String {
    let entry = crate::windows_security::open_itself(path, Default::default())
        .and_then(|file| crate::windows_security::look_at(&file));
    format!("{}: {entry:#x?}", path.display())
}

/// Runs the `icacls` commands in a message, as a person would: again if a program
/// that has something open makes one fail. Returns what they wrote.
pub fn run_suggested(message: &str) -> String {
    let commands = message.lines().map(str::trim);
    let commands: Vec<_> = commands
        .filter(|line| line.starts_with("icacls "))
        .collect();
    assert!(!commands.is_empty(), "no commands in: {message}");
    let mut written = String::new();
    for command in commands {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let output = Command::new("cmd")
                .raw_arg(format!("/d /s /c \"{command}\""))
                .output()
                .unwrap();
            written += &format!("{command}\n{output:?}\n");
            let said = String::from_utf8_lossy(&output.stdout);
            let has_worked = output.status.success()
                && said.contains("Failed processing 0 files")
                && !said.contains("Successfully processed 0 files");
            if has_worked {
                break;
            }
            assert!(Instant::now() < deadline, "{written}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    written
}

/// The access lists that the daemon gives the state directory and what is in it.
pub const CLOSED_STATE_DIR: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a0;;;S-1-5-32-545)";
pub const CLOSED: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// A file or directory of an administrator that an ordinary account had full
/// control of elsewhere. It looks as if it was made where it is, but the account
/// has kept it open.
pub struct Forged(File);

impl Forged {
    /// Makes `from`, a directory with what `fill` puts there, or a file. Then the
    /// account moves it to `to` and gives it `access_list`, in SDDL.
    pub fn dir(
        user: &OrdinaryAccount,
        from: &Path,
        to: &Path,
        access_list: &str,
        fill: impl FnOnce(&Path),
    ) -> Self {
        create_dir(
            from,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
        );
        user.act(|| fill(from));
        Self::move_in(user, from, to, access_list)
    }

    /// Like [`Self::dir`], for a file with some text.
    pub fn file(user: &OrdinaryAccount, from: &Path, to: &Path, access_list: &str) -> Self {
        let elsewhere = from.with_extension("made-in");
        create_dir(
            &elsewhere,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
        );
        let made = elsewhere.join("file");
        std::fs::write(&made, "# by an administrator\n").unwrap();
        Self::move_in(user, &made, to, access_list)
    }

    fn move_in(user: &OrdinaryAccount, from: &Path, to: &Path, access_list: &str) -> Self {
        user.act(|| {
            let open = OpenOptions::new()
                .access_mode((FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | WRITE_DAC).0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(from)
                .unwrap();
            std::fs::rename(from, to).unwrap();
            let forged = Self(open);
            forged.set_access_list(access_list);
            forged
        })
    }

    fn set_access_list(&self, access_list: &str) {
        SecurityDescriptor::parse(access_list)
            .unwrap()
            .replace_access_list(&self.0)
            .unwrap();
    }

    /// Lets everyone do everything with it again, wherever it is now.
    pub fn open_up(&self, user: &OrdinaryAccount) {
        user.act(|| self.set_access_list("D:P(A;OICI;FA;;;WD)"));
    }

    /// The handle that the account has kept.
    pub fn handle(&self) -> &File {
        &self.0
    }
}

/// How Windows looks for the libraries that a program is linked with: the
/// `DependentLoadFlags` in the load configuration of a 64-bit program.
pub fn dependent_load_flags(program: &Path) -> u16 {
    let program = std::fs::read(program).unwrap();
    let u16_at = |at: usize| u16::from_le_bytes(program[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(program[at..at + 4].try_into().unwrap()) as usize;

    let headers = u32_at(0x3c);
    assert_eq!(&program[headers..headers + 4], b"PE\0\0");
    let (sections, optional_size) = (u16_at(headers + 6), u16_at(headers + 20));
    let optional = headers + 24;
    assert_eq!(u16_at(optional), 0x20b, "not a 64-bit program");
    // The eleventh of the data directories, which start at 112.
    let config = u32_at(optional + 112 + 10 * 8);
    assert_ne!(config, 0, "no load configuration");
    let section = (0..usize::from(sections))
        .map(|index| optional + usize::from(optional_size) + index * 40)
        .find(|header| {
            let start = u32_at(header + 12);
            (start..start + u32_at(header + 16)).contains(&config)
        })
        .expect("a section with the load configuration");
    let config = config - u32_at(section + 12) + u32_at(section + 20);
    assert!(u32_at(config) >= 80, "a short load configuration");
    u16_at(config + 78)
}

/// Whether the Local API of a daemon answers, within a few seconds.
pub fn daemon_answers() -> bool {
    let (answer, answered) = std::sync::mpsc::channel();
    // Reading from a pipe has no time limit of its own.
    std::thread::spawn(move || answer.send(ask_daemon()));
    answered
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or(false)
}

fn ask_daemon() -> bool {
    use std::io::{Read, Write};

    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(PIPE);
    let Ok(mut pipe) = pipe else {
        return false;
    };
    let mut status = [0; 12];
    let request = b"GET /v1/meta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    pipe.write_all(request).is_ok()
        && pipe.read_exact(&mut status).is_ok()
        && &status == b"HTTP/1.1 200"
}

/// Waits until a daemon answers or `ended`. Returns whether it answers. Fails
/// with its `output` if neither happens.
pub fn wait_for_daemon(mut ended: impl FnMut() -> bool, output: impl Fn() -> String) -> bool {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if daemon_answers() {
            return true;
        }
        if ended() {
            return false;
        }
        assert!(
            Instant::now() < deadline,
            "the daemon neither answers nor ends:\n{}",
            output()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The name of the daemon's pipe is the same for all of them, so tests that
/// start one take turns.
pub fn one_daemon_at_a_time() -> File {
    let turn = std::env::temp_dir().join("tunnet-test-daemon.lock");
    // Windows does not lock a file that is open for appending only.
    let turn = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(turn)
        .unwrap();
    turn.lock().unwrap();
    turn
}

/// A local account without special rights, deleted when this is dropped.
pub struct OrdinaryAccount {
    name: String,
    password: String,
    token: Owned<HANDLE>,
}

impl OrdinaryAccount {
    /// `None` where the tests are not elevated, which is a failure in CI.
    pub fn create() -> Option<Self> {
        if !process_is_elevated().unwrap() {
            assert!(
                std::env::var_os("CI").is_none(),
                "nothing was tested: in CI these tests must run elevated"
            );
            return None;
        }
        // `net` asks a question about passwords of more than 14 characters.
        let random = uuid::Uuid::new_v4().simple().to_string();
        let name = format!("tn-{}", &random[..12]);
        let password = format!("Tn1!{}", &random[12..22]);
        net(&["user", &name, &password, "/add"]);
        // From here on, dropping it deletes the account.
        let mut account = Self {
            name,
            password,
            token: Owned::default(),
        };
        // SAFETY: the strings are NUL-terminated and outlive the call, and
        // `token` receives a handle that `Owned` closes.
        unsafe {
            LogonUserW(
                PCWSTR(wide(&account.name).as_ptr()),
                w!("."),
                PCWSTR(wide(&account.password).as_ptr()),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut *account.token,
            )
            .unwrap();
        }
        Some(account)
    }

    pub fn sid(&self) -> String {
        account_of(&self.token).unwrap()
    }

    /// Runs `action` on this thread with the rights of the account.
    pub fn act<T>(&self, action: impl FnOnce() -> T) -> T {
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: no preconditions.
                if unsafe { RevertToSelf() }.is_err() {
                    // The thread must not go on with the wrong rights.
                    std::process::abort();
                }
            }
        }
        // SAFETY: the token is open.
        unsafe { ImpersonateLoggedOnUser(*self.token) }.unwrap();
        let _revert = Revert;
        action()
    }

    /// Starts a program as the account, in `dir`, where it writes its output.
    /// The account needs access to both.
    pub fn start(
        &self,
        program: &Path,
        args: &[&OsStr],
        env: &[(&str, &OsStr)],
        dir: &Path,
    ) -> AccountProcess {
        let output = dir.join("output.txt");
        let shell = std::env::var_os("ComSpec").unwrap();
        // The outer quotes are for `cmd /s`, which removes only them.
        let mut command = quoted(&shell);
        command.push(" /d /s /c \"");
        command.push(quoted(program.as_os_str()));
        for arg in args {
            command.push(" ");
            command.push(quoted(arg));
        }
        command.push(" > ");
        command.push(quoted(output.as_os_str()));
        command.push(" 2>&1\"");
        let mut command = wide(&command);
        assert!(command.len() <= 1024, "too long for this system call");

        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: every string is NUL-terminated and outlives the call, as does
        // the environment, which ends with an empty string.
        unsafe {
            CreateProcessWithLogonW(
                PCWSTR(wide(&self.name).as_ptr()),
                w!("."),
                PCWSTR(wide(&self.password).as_ptr()),
                CREATE_PROCESS_LOGON_FLAGS(0),
                PCWSTR(wide(&shell).as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                Some(environment(env).as_ptr().cast()),
                PCWSTR(wide(dir).as_ptr()),
                &startup,
                &mut process,
            )
            .unwrap();
            let _thread = Owned::new(process.hThread);
            AccountProcess {
                process: Owned::new(process.hProcess),
                id: process.dwProcessId,
                output,
            }
        }
    }
}

impl Drop for OrdinaryAccount {
    fn drop(&mut self) {
        let _ = Command::new("net")
            .args(["user", &self.name, "/delete"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// A program that runs as another account. It is stopped when this is dropped.
pub struct AccountProcess {
    process: Owned<HANDLE>,
    id: u32,
    output: PathBuf,
}

impl AccountProcess {
    /// The exit code, or `None` while it runs.
    pub fn exit_code(&self, wait: Duration) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is open.
        unsafe {
            if WaitForSingleObject(*self.process, wait.as_millis() as u32) != WAIT_OBJECT_0 {
                return None;
            }
            GetExitCodeProcess(*self.process, &mut code).unwrap();
        }
        Some(code)
    }

    /// What it has written to its output and error streams.
    pub fn output(&self) -> String {
        let output = std::fs::read(&self.output).unwrap_or_default();
        String::from_utf8_lossy(&output).into_owned()
    }

    /// Ends it if it still runs. Returns what the system said about that.
    pub fn stop(&self) -> String {
        if self.exit_code(Duration::ZERO).is_some() {
            return "it had ended".into();
        }
        // The program is a child of the shell that writes its output.
        let killed = Command::new("taskkill")
            .args(["/t", "/f", "/pid", &self.id.to_string()])
            .output();
        let code = self.exit_code(Duration::from_secs(30));
        format!("taskkill: {killed:?}, exit code: {code:?}")
    }
}

impl Drop for AccountProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn net(args: &[&str]) {
    let output = Command::new("net").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "net {}: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
}

fn quoted(text: &OsStr) -> OsString {
    let mut quoted = OsString::from("\"");
    quoted.push(text);
    quoted.push("\"");
    quoted
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// The variables of this process with `changes`, for a new process.
fn environment(changes: &[(&str, &OsStr)]) -> Vec<u16> {
    let kept = std::env::vars_os().filter(|(name, _)| {
        let changed = |(change, _): &(&str, &OsStr)| name.eq_ignore_ascii_case(change);
        !changes.iter().any(changed)
    });
    let changes = changes
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
    let mut block = Vec::new();
    for (mut variable, value) in kept.chain(changes) {
        variable.push("=");
        variable.push(value);
        block.extend(wide(&variable));
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_security::{look_at, open_itself};

    /// The entry of the access list was inherited.
    const INHERITED: u8 = 0x10;

    #[test]
    fn what_is_made_in_the_stand_in_for_program_data_inherits_its_access_list() {
        let Some(_user) = OrdinaryAccount::create() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let made = program_data(dir.path()).join("made");
        std::fs::create_dir(&made).unwrap();

        let entry = look_at(&open_itself(&made, Default::default()).unwrap()).unwrap();

        let grants = entry.grants.unwrap();
        let inherited = grants.iter().all(|grant| grant.flags & INHERITED != 0);
        assert!(
            inherited && !grants.is_empty(),
            "{}\nits parent {}",
            describe(&made),
            describe(made.parent().unwrap())
        );
    }
}
