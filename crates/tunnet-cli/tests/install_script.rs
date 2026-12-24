//! `scripts/install.ps1` with temporary directories as `%ProgramData%` and
//! `%ProgramFiles%`. The download is replaced, and no service is installed, except
//! on a disposable machine.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tunnet_common::windows_test::{
    CLOSED_STATE_DIR, EarlierRelease, Forged, OrdinaryAccount, describe, program_data,
    program_files,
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
$options = @{ Version = $env:TEST_VERSION; NoVerify = $true }
if ($env:TEST_SERVICE -eq "none") { $options.NoService = $true }
if ($env:TEST_SERVICE -eq "fake") { . $env:TEST_FAKES }
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
try {
    & $env:TEST_SCRIPT @options
}
finally {
    if ($env:TEST_SERVICE -ne "real") {
        [Environment]::SetEnvironmentVariable("Path", $machinePath, "Machine")
    }
}
exit $LASTEXITCODE
"#;

/// A client that only writes down what it is asked to do, and a service that runs
/// at first.
const FAKES: &str = r#"
$client = Join-Path $env:TEST_PROGRAMS "tunnet.exe"
if (-not (Test-Path $client)) {
    Add-Type -OutputAssembly $client -OutputType ConsoleApplication -TypeDefinition @"
using System;
class Client {
    static int Main(string[] args) {
        string line = String.Join(" ", args);
        if (line == "--version") { Console.WriteLine("tunnet 99.0.0"); return 0; }
        System.IO.File.AppendAllText(Environment.GetEnvironmentVariable("TEST_CALLS"), line + "\n");
        return line == "service install" ? Int32.Parse(Environment.GetEnvironmentVariable("TEST_EXIT")) : 0;
    }
}
"@
    Copy-Item -LiteralPath $client -Destination (Join-Path $env:TEST_PROGRAMS "tunnetd.exe")
}
$global:serviceStatus = $env:TEST_STATUS
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    [pscustomobject]@{ Status = $global:serviceStatus }
}
function Stop-Service {
    [CmdletBinding()] param([string]$Name, [switch]$Force)
    $global:serviceStatus = "Stopped"
}
function Start-Service {
    [CmdletBinding()] param([string]$Name)
    $global:serviceStatus = "Running"
    Add-Content -LiteralPath $env:TEST_CALLS -Value "started again"
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath, [string]$Name)
    [pscustomobject]@{ ImagePath = $env:TEST_SERVICE_COMMAND }
}
"#;

fn script(wrapper: &Path, service: &str, programs: &Path, version: &str) -> Command {
    std::fs::write(wrapper, WRAPPER).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.ps1");
    let mut command = Command::new(tunnet_common::windows_security::powershell());
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
        ])
        .arg("-File")
        .arg(wrapper)
        .env("TEST_PROGRAMS", programs)
        .env("TEST_SCRIPT", script)
        .env("TEST_SERVICE", service)
        .env("TEST_VERSION", version)
        .env_remove("TUNNET_INSTALL_DIR")
        .env_remove("TUNNET_STATE_DIR")
        // The tests may run in the newer PowerShell, whose modules do not fit.
        .env_remove("PSModulePath");
    command
}

fn written(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A machine on which an ordinary account got there first.
struct Machine {
    user: OrdinaryAccount,
    program_data: PathBuf,
    program_files: PathBuf,
    /// Without short names, because the script compares paths.
    long: PathBuf,
    _dir: tempfile::TempDir,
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
            program_files: program_files(&long),
            long,
            _dir: dir,
        })
    }

    /// Runs the script, and checks that it installed the downloaded programs and
    /// that nothing of the ordinary account is left where they are.
    fn install(&self) {
        let programs = self.long.join("programs");
        std::fs::create_dir(&programs).unwrap();
        std::fs::copy(TUNNET, programs.join("tunnet.exe")).unwrap();
        std::fs::write(programs.join("tunnetd.exe"), "daemon").unwrap();
        let wrapper = self.long.join("wrapper.ps1");
        let output = script(&wrapper, "none", &programs, env!("CARGO_PKG_VERSION"))
            .env("PROGRAMDATA", &self.program_data)
            .env("PROGRAMFILES", &self.program_files)
            .env("ProgramW6432", &self.program_files)
            .output()
            .unwrap();

        let written = written(&output);
        assert!(output.status.success(), "{written}");
        assert!(
            !written.contains("already installed"),
            "the script asked the planted program:\n{written}"
        );
        let bin = self.program_files.join("Tunnet").join("bin");
        let daemon = std::fs::read_to_string(bin.join("tunnetd.exe"));
        assert_eq!(daemon.ok().as_deref(), Some("daemon"), "{written}");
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
fn the_install_script_runs_nothing_from_a_forged_state_directory() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let _forged = Forged::dir(
        &machine.user,
        &machine.long.join("forged"),
        &machine.program_data.join("tunnet"),
        CLOSED_STATE_DIR,
        plant_programs,
    );

    machine.install();
}

/// A machine whose service and client only write down what happens.
struct FakeMachine {
    program_files: PathBuf,
    dir: PathBuf,
    _dir: tempfile::TempDir,
}

impl FakeMachine {
    /// `None` outside of CI, because the script changes the PATH of the machine
    /// for a moment.
    fn new() -> Option<Self> {
        std::env::var_os("CI")?;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_path_buf();
        std::fs::create_dir(dir.join("programs")).unwrap();
        std::fs::write(dir.join("fakes.ps1"), FAKES).unwrap();
        Some(Self {
            program_files: dir.join("Program Files"),
            dir,
            _dir: temp,
        })
    }

    fn bin(&self) -> PathBuf {
        self.program_files.join("Tunnet").join("bin")
    }

    /// Like [`Self::install_with`], with a service that runs.
    fn install(&self, daemon: &Path, exit: i32) -> (bool, String, Vec<String>) {
        self.install_with(daemon, "Running", exit)
    }

    /// Runs the script on a machine whose service is registered with `daemon` and
    /// has this `status`. `service install` ends with `exit`. Returns whether the
    /// script succeeded, what it wrote, and what it did.
    fn install_with(&self, daemon: &Path, status: &str, exit: i32) -> (bool, String, Vec<String>) {
        self.install_into(None, daemon, status, exit)
    }

    /// Like [`Self::install_with`], into a directory that a person chose.
    fn install_into(
        &self,
        chosen: Option<&Path>,
        daemon: &Path,
        status: &str,
        exit: i32,
    ) -> (bool, String, Vec<String>) {
        let calls = self.dir.join("calls.txt");
        std::fs::write(&calls, "").unwrap();
        let wrapper = self.dir.join("wrapper.ps1");
        let output = script(&wrapper, "fake", &self.dir.join("programs"), "99.0.0")
            .envs(chosen.map(|dir| ("TUNNET_INSTALL_DIR", dir)))
            .env("PROGRAMFILES", &self.program_files)
            .env("ProgramW6432", &self.program_files)
            .env("TEST_FAKES", self.dir.join("fakes.ps1"))
            .env("TEST_CALLS", &calls)
            .env("TEST_EXIT", exit.to_string())
            .env("TEST_STATUS", status)
            .env(
                "TEST_SERVICE_COMMAND",
                format!("\"{}\" --service", daemon.display()),
            )
            .output()
            .unwrap();
        let calls = std::fs::read_to_string(calls).unwrap();
        (
            output.status.success(),
            written(&output),
            calls.lines().map(String::from).collect(),
        )
    }
}

#[test]
fn the_install_script_tries_again_until_the_service_runs_what_it_installed() {
    let Some(machine) = FakeMachine::new() else {
        return;
    };
    let old_daemon = Path::new(r"C:\ProgramData\tunnet\bin\tunnetd.exe");

    let (succeeded, written, calls) = machine.install(old_daemon, 1);
    assert!(!succeeded, "{written}");
    assert!(!written.contains("installed successfully"), "{written}");
    assert_eq!(calls, ["service install", "started again"], "{written}");

    let (succeeded, written, calls) = machine.install(old_daemon, 0);
    assert!(succeeded, "{written}");
    assert!(calls.contains(&"service install".into()), "{written}");

    let (succeeded, written, calls) = machine.install(&machine.bin().join("tunnetd.exe"), 0);
    assert!(succeeded, "{written}");
    assert!(written.contains("already installed"), "{written}");
    assert!(calls.is_empty(), "{calls:?}\n{written}");
}

#[test]
fn the_install_script_installs_again_if_the_service_does_not_run_or_is_half_replaced() {
    let Some(machine) = FakeMachine::new() else {
        return;
    };
    let daemon = machine.bin().join("tunnetd.exe");
    let (succeeded, written, _) = machine.install(Path::new("old"), 0);
    assert!(succeeded, "{written}");

    let (_, written, calls) = machine.install_with(&daemon, "Stopped", 0);
    assert_eq!(calls, ["service install", "service start"], "{written}");

    std::fs::write(&daemon, "of another version").unwrap();
    let (_, written, calls) = machine.install(&daemon, 0);
    assert!(calls.contains(&"service install".into()), "{written}");
}

/// The service runs from the usual directory all the same.
#[test]
fn the_install_script_knows_what_is_installed_in_a_chosen_directory() {
    let Some(machine) = FakeMachine::new() else {
        return;
    };
    let chosen = machine.dir.join("chosen");
    let daemon = machine.bin().join("tunnetd.exe");
    let install = || machine.install_into(Some(&chosen), &daemon, "Running", 0);
    let (succeeded, written, _) = install();
    assert!(succeeded, "{written}");
    // The real client does this.
    std::fs::create_dir_all(machine.bin()).unwrap();
    std::fs::copy(chosen.join("tunnetd.exe"), &daemon).unwrap();

    let (_, written, calls) = install();
    assert!(calls.is_empty(), "{calls:?}\n{written}");
    assert!(written.contains("already installed"), "{written}");

    std::fs::write(&daemon, "of another version").unwrap();
    let (_, written, calls) = install();
    assert!(calls.contains(&"service install".into()), "{written}");
}

#[test]
fn the_install_script_starts_the_service_again_if_it_cannot_copy_a_program() {
    use std::os::windows::fs::OpenOptionsExt;

    let Some(machine) = FakeMachine::new() else {
        return;
    };
    std::fs::create_dir_all(machine.bin()).unwrap();
    let in_use = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(machine.bin().join("tunnet.exe"))
        .unwrap();

    let (succeeded, written, calls) = machine.install(Path::new("old"), 0);

    drop(in_use);
    assert!(!succeeded, "{written}");
    assert_eq!(calls, ["started again"], "{written}");
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_by_hand_keeps_the_networks_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    let dir = tempfile::tempdir().unwrap();
    let programs = dir.path().join("programs");
    std::fs::create_dir(&programs).unwrap();
    for program in ["tunnet.exe", "tunnetd.exe"] {
        std::fs::copy(earlier.built.join(program), programs.join(program)).unwrap();
    }

    let wrapper = dir.path().join("wrapper.ps1");
    let output = script(&wrapper, "real", &programs, env!("CARGO_PKG_VERSION"))
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", written(&output));
    earlier.assert_replaced();
    assert_eq!(earlier.left(), ["inbox"]);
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
