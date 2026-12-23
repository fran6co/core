//! `scripts/install.ps1` with a temporary directory as `%ProgramData%`. The
//! download is replaced, and no service is installed.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use tunnet_common::windows_test::{OrdinaryAccount, describe, program_data};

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

#[test]
fn the_install_script_runs_nothing_that_an_ordinary_account_planted() {
    if std::env::var_os("CI").is_none() {
        // It changes the PATH of the machine for a moment.
        return;
    }
    let user = OrdinaryAccount::create().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // The script compares paths, so without short names.
    let long = dir.path().canonicalize().unwrap();
    let long = PathBuf::from(long.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    let program_data = program_data(&long);
    let state_dir = program_data.join("tunnet");
    std::fs::create_dir(&state_dir).unwrap();
    let bin = state_dir.join("bin");
    user.act(|| {
        std::fs::create_dir(&bin).unwrap();
        // If the script asks this one, it finds this version installed already.
        std::fs::copy(TUNNET, bin.join("tunnet.exe")).unwrap();
        std::fs::write(bin.join("version.dll"), "planted").unwrap();
    });
    let programs = long.join("programs");
    std::fs::create_dir(&programs).unwrap();
    std::fs::copy(TUNNET, programs.join("tunnet.exe")).unwrap();
    std::fs::write(programs.join("tunnetd.exe"), "daemon").unwrap();
    let wrapper = long.join("wrapper.ps1");
    std::fs::write(&wrapper, WRAPPER).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.ps1");

    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
        ])
        .arg("-File")
        .arg(&wrapper)
        .env("PROGRAMDATA", &program_data)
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
    assert!(!written.contains("already installed"), "{written}");
    let daemon = std::fs::read_to_string(bin.join("tunnetd.exe"));
    assert_eq!(daemon.unwrap(), "daemon", "{written}");
    let library = bin.join("version.dll");
    assert!(!library.exists(), "{}\n{written}", describe(&library));
    for name in ["tunnet.exe", "added.dll"] {
        let changed = user.act(|| std::fs::write(bin.join(name), "planted"));
        assert!(changed.is_err(), "{}\n{written}", describe(&bin.join(name)));
    }
}

#[test]
fn the_built_program_loads_its_libraries_from_the_system_only() {
    let flags = tunnet_common::windows_test::dependent_load_flags(Path::new(TUNNET));
    assert_eq!(flags, 0x800, "LOAD_LIBRARY_SEARCH_SYSTEM32");
}
