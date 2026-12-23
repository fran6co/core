//! `scripts/install.ps1` with a temporary directory as `%ProgramData%`. The
//! download is replaced, and no service is installed.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use tunnet_common::windows_test::{
    CLOSED_STATE_DIR, Forged, OrdinaryAccount, describe, program_data,
};

const TUNNET: &str = env!("CARGO_BIN_EXE_tunnet");

/// Runs the script with functions in the place of the commands that need a
/// network, and puts back the PATH of the machine, to which the script adds the
/// directory of the programs.
const WRAPPER: &str = r#"
$ErrorActionPreference = "Stop"
function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    if ($Uri.EndsWith(".sha256")) { throw "there is no checksum here" }
    Set-Content -LiteralPath $OutFile -Value "archive"
}
function Expand-Archive {
    param([string]$Path, [string]$DestinationPath, [switch]$Force)
    $name = [IO.Path]::GetFileNameWithoutExtension($Path)
    Copy-Item -LiteralPath $env:TEST_PROGRAMS -Destination (Join-Path $DestinationPath $name) -Recurse
}
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
try {
    & $env:TEST_SCRIPT -Version $env:TEST_VERSION -NoService -NoVerify
}
finally {
    [Environment]::SetEnvironmentVariable("Path", $machinePath, "Machine")
}
exit $LASTEXITCODE
"#;

/// A machine on which an ordinary account got there first.
struct Machine {
    user: OrdinaryAccount,
    program_data: PathBuf,
    /// Without short names, because the script compares paths.
    long: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = tunnet_common::state_dir::forget(&self.state_dir());
    }
}

impl Machine {
    /// `None` outside of CI, because the script changes the PATH of the machine
    /// for a moment.
    fn new() -> Option<Self> {
        std::env::var_os("CI")?;
        let user = OrdinaryAccount::create()?;
        let dir = tempfile::tempdir().unwrap();
        let long = dir.path().canonicalize().unwrap();
        let long = PathBuf::from(long.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        Some(Self {
            user,
            program_data: program_data(&long),
            long,
            _dir: dir,
        })
    }

    fn state_dir(&self) -> PathBuf {
        self.program_data.join("tunnet")
    }

    /// Runs the script, and checks that it installed the downloaded programs and
    /// that nothing of the ordinary account is left where they are.
    fn install(&self) {
        let programs = self.long.join("programs");
        std::fs::create_dir(&programs).unwrap();
        std::fs::copy(TUNNET, programs.join("tunnet.exe")).unwrap();
        std::fs::write(programs.join("tunnetd.exe"), "daemon").unwrap();
        let wrapper = self.long.join("wrapper.ps1");
        std::fs::write(&wrapper, WRAPPER).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.ps1");

        let output = Command::new(tunnet_common::windows_security::powershell())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
            ])
            .arg("-File")
            .arg(&wrapper)
            .env("PROGRAMDATA", &self.program_data)
            .env("TEST_PROGRAMS", &programs)
            .env("TEST_SCRIPT", script)
            .env("TEST_VERSION", env!("CARGO_PKG_VERSION"))
            .env_remove("TUNNET_INSTALL_DIR")
            .env_remove("TUNNET_STATE_DIR")
            // The tests may run in the newer PowerShell, whose modules do not fit.
            .env_remove("PSModulePath")
            .output()
            .unwrap();

        let written = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{written}");
        assert!(
            !written.contains("already installed"),
            "the script asked the planted program:\n{written}"
        );
        let bin = self.state_dir().join("bin");
        let daemon = std::fs::read_to_string(bin.join("tunnetd.exe"));
        assert_eq!(daemon.unwrap(), "daemon", "{written}");
        let library = bin.join("version.dll");
        assert!(!library.exists(), "{}\n{written}", describe(&library));
        for name in ["tunnet.exe", "added.dll"] {
            let changed = self.user.act(|| std::fs::write(bin.join(name), "planted"));
            assert!(changed.is_err(), "{}\n{written}", describe(&bin.join(name)));
        }
    }
}

/// If the script asks the planted client, it finds this version installed.
fn plant_programs(state_dir: &Path) {
    let bin = state_dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::copy(TUNNET, bin.join("tunnet.exe")).unwrap();
    std::fs::write(bin.join("version.dll"), "planted").unwrap();
}

#[test]
fn the_install_script_runs_nothing_that_an_ordinary_account_planted() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let state_dir = machine.state_dir();
    std::fs::create_dir(&state_dir).unwrap();
    machine.user.act(|| plant_programs(&state_dir));

    machine.install();
}

#[test]
fn the_install_script_runs_nothing_from_a_forged_state_directory() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let forged = Forged::dir(
        &machine.user,
        &machine.long.join("forged"),
        &machine.state_dir(),
        CLOSED_STATE_DIR,
        plant_programs,
    );

    machine.install();

    forged.open_up(&machine.user);
    let added = machine
        .user
        .act(|| std::fs::write(machine.state_dir().join("added"), ""));
    assert!(added.is_err(), "{}", describe(&machine.state_dir()));
}

#[test]
fn the_built_program_loads_its_libraries_from_the_system_only() {
    let flags = tunnet_common::windows_test::dependent_load_flags(Path::new(TUNNET));
    assert_eq!(flags, 0x800, "LOAD_LIBRARY_SEARCH_SYSTEM32");
}

/// Without one, Windows also looks at files next to the program that say where
/// its libraries are.
#[test]
fn the_built_program_has_a_manifest_inside() {
    let program = std::fs::read(TUNNET).unwrap();
    let element = b"requestedExecutionLevel";
    let found = program.windows(element.len()).any(|part| part == element);
    assert!(found, "no manifest in {TUNNET}");
}
