//! `scripts/install.sh` in temporary directories, on a Mac that is made up. The
//! download, the service and `sudo` are replaced.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Mac(tempfile::TempDir);

impl Mac {
    /// With v0.10.5, whose state is sealed in this way.
    fn new(tier: &str) -> Self {
        let mac = Self(tempfile::tempdir().unwrap());
        for name in ["tunnet", "tunnetd"] {
            program(&mac.bin().join(name), &format!("echo {name} 0.10.5"));
        }
        let commands = mac.path("commands");
        program(
            &commands.join("uname"),
            "[ \"$1\" = -s ] && echo Darwin || echo arm64",
        );
        program(&commands.join("sudo"), "exec \"$@\"");
        // Called with `-fsSL -o <file> <url>`.
        program(&commands.join("curl"), "cat \"$TEST_ARCHIVE\" >\"$3\"");
        std::fs::create_dir(mac.path("state")).unwrap();
        let meta = format!("{{\n  \"version\": 2,\n  \"tier\": \"{tier}\"\n}}");
        std::fs::write(mac.path("state/state.enc.meta"), meta).unwrap();
        mac
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn bin(&self) -> PathBuf {
        self.path("bin")
    }

    fn kept(&self) -> PathBuf {
        self.bin().join("tunnetd.v0.10.5")
    }

    fn install(&self, version: &str) {
        let output = self.run_script(version);
        assert!(output.status.success(), "{output:#?}");
        assert!(read(&self.bin().join("tunnetd")).contains(version));
    }

    fn run_script(&self, version: &str) -> Output {
        let name = format!("tunnet-headless-{version}-aarch64-apple-darwin");
        for program_name in ["tunnet", "tunnetd"] {
            let path = self.path(&name).join(program_name);
            // As the client does if no service runs.
            let installed = "Service installed (state dir /var/lib/tunnet). \
                             Start with `sudo tunnet service start`.";
            let script = format!(
                "[ \"$1\" = service ] && echo '{installed}' || echo {program_name} {version}"
            );
            program(&path, &script);
        }
        let archive = self.path("archive.tar.gz");
        let packed = Command::new("tar")
            .arg("czf")
            .arg(&archive)
            .arg("-C")
            .arg(self.0.path())
            .arg(&name)
            .status();
        assert!(packed.unwrap().success());
        let path = std::env::var("PATH").unwrap();
        Command::new("sh")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.sh"))
            .args(["--version", version, "--no-verify"])
            .env(
                "PATH",
                format!(
                    "{}:{}:{path}",
                    self.path("commands").display(),
                    self.bin().display()
                ),
            )
            .env("TEST_ARCHIVE", &archive)
            .env("TUNNET_INSTALL_DIR", self.bin())
            .env("TUNNET_STATE_DIR", self.path("state"))
            .output()
            .unwrap()
    }
}

fn program(path: &Path, script: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| format!("{}: {error}", path.display()))
}

/// The Keychain gives its key to no other program.
#[test]
fn the_daemon_of_v0_10_5_is_kept_if_its_key_is_in_the_keychain() {
    let mac = Mac::new("keychain");

    mac.install("99.0.0");
    assert_eq!(read(&mac.kept()), "#!/bin/sh\necho tunnetd 0.10.5\n");

    // The new version has not started yet.
    mac.install("99.1.0");
    assert_eq!(read(&mac.kept()), "#!/bin/sh\necho tunnetd 0.10.5\n");
}

/// Otherwise the next run finds the new client, and says that all is installed.
#[test]
fn nothing_is_replaced_if_the_daemon_of_v0_10_5_cannot_be_kept() {
    let mac = Mac::new("keychain");
    let cp = mac.path("commands/cp");
    program(&cp, "exit 1");

    let output = mac.run_script("99.0.0");

    let written = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{written}");
    assert!(written.contains("nothing was changed"), "{written}");
    for name in ["tunnet", "tunnetd"] {
        let installed = read(&mac.bin().join(name));
        assert!(
            installed.contains(&format!("echo {name} 0.10.5")),
            "{installed}"
        );
    }

    std::fs::remove_file(cp).unwrap();
    mac.install("99.0.0");
    assert_eq!(read(&mac.kept()), "#!/bin/sh\necho tunnetd 0.10.5\n");
}

/// macOS remembers the signature of a file that it has run, and ends a program
/// whose file was changed since.
#[test]
fn a_kept_program_is_replaced_by_a_new_file() {
    use std::os::unix::fs::MetadataExt;

    let mac = Mac::new("keychain");
    program(&mac.kept(), "echo tunnetd 0.10.4");
    let before = std::fs::File::open(mac.kept()).unwrap();

    mac.install("99.0.0");

    assert_eq!(read(&mac.kept()), "#!/bin/sh\necho tunnetd 0.10.5\n");
    let now = std::fs::metadata(mac.kept()).unwrap().ino();
    assert_ne!(now, before.metadata().unwrap().ino());
    let left = std::fs::read_dir(mac.bin()).unwrap().count();
    assert_eq!(left, 3, "something else is left there");
}

#[test]
fn nothing_is_kept_if_the_new_version_does_not_need_it() {
    let mac = Mac::new("plaintext");

    mac.install("99.0.0");

    assert!(!mac.kept().exists());
}

/// The old daemon still runs, and `service start` would not replace it.
#[test]
fn an_upgrade_ends_with_a_restart() {
    let mac = Mac::new("plaintext");

    let output = mac.run_script("99.0.0");

    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("sudo tunnet service restart"), "{said}");
    assert!(said.contains("still runs"), "{said}");
    assert!(!said.contains("tunnet service start"), "{said}");

    // Whoever runs it again may have missed that.
    let again = mac.run_script("99.0.0");
    let said = String::from_utf8_lossy(&again.stdout);
    assert!(said.contains("is already installed"), "{said}");
    assert!(said.contains("sudo tunnet service restart"), "{said}");
}

#[test]
fn a_first_installation_ends_with_a_start() {
    let mac = Mac::new("plaintext");
    std::fs::remove_dir_all(mac.bin()).unwrap();
    // One that is installed on this machine does not count.
    program(&mac.path("commands/tunnet"), "exit 1");

    let output = mac.run_script("99.0.0");

    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("sudo tunnet service start"), "{said}");
    assert!(!said.contains("tunnet service restart"), "{said}");
}

/// The shell of the installer does not know what the service was given.
#[test]
fn the_daemon_is_kept_for_the_state_directory_of_the_service() {
    let mac = Mac::new("plaintext");
    let chosen = mac.path("chosen");
    std::fs::create_dir(&chosen).unwrap();
    std::fs::write(chosen.join("state.enc.meta"), r#"{"tier": "keychain"}"#).unwrap();
    // Called with `-extract <key> xml1 -o - <plist>`.
    let answer = format!(
        "[ \"$2\" = EnvironmentVariables.TUNNET_STATE_DIR ] || exit 1\n\
         [ \"$6\" = /Library/LaunchDaemons/com.tunnet.agent.plist ] || exit 1\n\
         echo '<plist version=\"1.0\">'\necho '<string>{}</string>'\necho '</plist>'",
        chosen.display()
    );
    program(&mac.path("commands/plutil"), &answer);

    mac.install("99.0.0");

    assert_eq!(read(&mac.kept()), "#!/bin/sh\necho tunnetd 0.10.5\n");
}
