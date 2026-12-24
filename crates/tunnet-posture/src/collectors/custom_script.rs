use crate::collector::{PostureAttributes, PostureCollector};
use crate::error::PostureError;
use crate::platform::Platform;
use crate::value::PostureValue;
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::fs;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct CustomScriptConfig {
    pub name: String,
    pub path: PathBuf,
}

pub struct CustomScriptCollector {
    scripts_dir: PathBuf,
    scripts: Vec<CustomScriptConfig>,
}

impl CustomScriptCollector {
    pub fn new(scripts_dir: PathBuf, scripts: Vec<CustomScriptConfig>) -> Self {
        Self {
            scripts_dir,
            scripts,
        }
    }

    pub fn scripts_dir(&self) -> &Path {
        &self.scripts_dir
    }
}

#[async_trait]
impl PostureCollector for CustomScriptCollector {
    fn name(&self) -> &'static str {
        "custom_script"
    }

    fn supported_platforms(&self) -> &[Platform] {
        &[
            Platform::Windows,
            Platform::MacOS,
            Platform::Linux,
            Platform::FreeBSD,
        ]
    }

    fn namespace(&self) -> &'static str {
        "custom"
    }

    async fn collect(&self) -> Result<PostureAttributes, PostureError> {
        let mut attrs = PostureAttributes::new(self.name());
        let base = match trusted_scripts_dir(&self.scripts_dir).await {
            Ok(base) => base,
            Err(e) => {
                tracing::warn!(
                    dir = %self.scripts_dir.display(),
                    error = %e,
                    "custom scripts directory rejected"
                );
                return Ok(attrs);
            }
        };
        let scripts = if self.scripts.is_empty() {
            discover_scripts(&base).await
        } else {
            self.scripts.clone()
        };

        for script in scripts {
            let path = match confine_script(&base, &script.path).await {
                Ok(path) => path,
                Err(e) => {
                    tracing::warn!(
                        script = %script.name,
                        path = %script.path.display(),
                        error = %e,
                        "custom script rejected"
                    );
                    continue;
                }
            };
            match run_script(&path).await {
                Ok(custom_attrs) => {
                    for (k, v) in custom_attrs {
                        let key = if k.starts_with("custom:") {
                            k
                        } else {
                            format!("custom:{k}")
                        };
                        attrs.attributes.insert(key, v);
                    }
                }
                Err(e) => {
                    tracing::warn!(script = %script.name, error = %e, "custom script failed");
                }
            }
        }

        Ok(attrs)
    }
}

async fn discover_scripts(dir: &Path) -> Vec<CustomScriptConfig> {
    let mut scripts = Vec::new();
    let Ok(mut entries) = fs::read_dir(dir).await else {
        return scripts;
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        // `file_type` does not follow symlinks; `confine_script` rejects them
        // with a warning, so only skip directories and other non-files here.
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("script")
            .to_string();
        scripts.push(CustomScriptConfig { name, path });
    }
    scripts.sort_by(|a, b| a.path.cmp(&b.path));
    scripts
}

fn rejected(message: impl Into<String>) -> PostureError {
    PostureError::collector_failed("custom_script", message)
}

/// Validates the scripts directory and returns its canonical path. The
/// directory itself must not be a symlink. On Unix it must be owned by root or
/// the daemon user and not writable by group or others. On Windows only
/// administrators, or the account of a daemon without special rights, may own
/// it or add to it.
async fn trusted_scripts_dir(dir: &Path) -> Result<PathBuf, PostureError> {
    let meta = fs::symlink_metadata(dir)
        .await
        .map_err(|e| rejected(format!("stat {}: {e}", dir.display())))?;
    if meta.file_type().is_symlink() {
        return Err(rejected(format!("{} is a symlink", dir.display())));
    }
    if !meta.is_dir() {
        return Err(rejected(format!("{} is not a directory", dir.display())));
    }
    let canonical = fs::canonicalize(dir)
        .await
        .map_err(|e| rejected(format!("canonicalize {}: {e}", dir.display())))?;
    check_owner_and_mode(&canonical, &meta)?;
    Ok(canonical)
}

/// Resolves `path` against the canonical scripts directory `base` and returns
/// the canonical script path to execute. Rejects `..` components, symlinks,
/// non-regular files, paths outside `base`, and files that someone else owns or
/// can change. The same accounts are trusted as for the directory.
async fn confine_script(base: &Path, path: &Path) -> Result<PathBuf, PostureError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(rejected("path contains '..'"));
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let meta = fs::symlink_metadata(&joined)
        .await
        .map_err(|e| rejected(format!("stat {}: {e}", joined.display())))?;
    if meta.file_type().is_symlink() {
        return Err(rejected("script is a symlink"));
    }
    if !meta.is_file() {
        return Err(rejected("script is not a regular file"));
    }
    let canonical = fs::canonicalize(&joined)
        .await
        .map_err(|e| rejected(format!("canonicalize {}: {e}", joined.display())))?;
    if !canonical.starts_with(base) {
        return Err(rejected(format!("script is outside {}", base.display())));
    }
    check_owner_and_mode(&canonical, &meta)?;
    Ok(canonical)
}

#[cfg(unix)]
fn check_owner_and_mode(path: &Path, meta: &std::fs::Metadata) -> Result<(), PostureError> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let uid = meta.uid();
    if uid != 0 && uid != euid {
        return Err(rejected(format!(
            "{} is owned by uid {uid}, expected 0 or {euid}",
            path.display()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(rejected(format!(
            "{} is group- or world-writable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn check_owner_and_mode(path: &Path, _meta: &std::fs::Metadata) -> Result<(), PostureError> {
    use tunnet_common::windows_security::{look_at, open_itself, program_owners};

    let distrust = open_itself(path, Default::default())
        .and_then(|file| Ok(look_at(&file)?.distrust_as_program(&program_owners()?)))
        .map_err(|e| rejected(format!("{}: {e}", path.display())))?;
    match distrust {
        Some(why) => Err(rejected(format!("{}: {why}", path.display()))),
        None => Ok(()),
    }
}

#[cfg(not(any(unix, windows)))]
fn check_owner_and_mode(path: &Path, _meta: &std::fs::Metadata) -> Result<(), PostureError> {
    Err(rejected(format!(
        "cannot tell who may change {}",
        path.display()
    )))
}

async fn run_script(path: &Path) -> Result<HashMap<String, PostureValue>, PostureError> {
    let (program, args) = script_command(path);
    #[cfg(windows)]
    let program = tunnet_common::windows_security::system_program(program);

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", std::env::var("HOME").unwrap_or_default())
        .env("USER", std::env::var("USER").unwrap_or_default());

    #[cfg(windows)]
    {
        cmd.env(
            "SystemRoot",
            std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()),
        );
    }

    let child = cmd.spawn().map_err(|e| {
        PostureError::collector_failed("custom_script", format!("spawn failed: {e}"))
    })?;

    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| PostureError::collector_failed("custom_script", "script timed out"))?
        .map_err(|e| {
            PostureError::collector_failed("custom_script", format!("wait failed: {e}"))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(PostureError::collector_failed(
            "custom_script",
            format!("exit {}: {stderr}", output.status),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_script_output(&stdout)
}

#[cfg(windows)]
const POWERSHELL: &str = r"WindowsPowerShell\v1.0\powershell.exe";
#[cfg(not(windows))]
const POWERSHELL: &str = "powershell";
const CMD: &str = if cfg!(windows) { "cmd.exe" } else { "cmd" };

/// The program that runs a script. On Windows it is relative to System32.
fn script_command(path: &Path) -> (&'static str, Vec<String>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    match ext.as_str() {
        "ps1" => (
            POWERSHELL,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-File".into(),
                path.display().to_string(),
            ],
        ),
        "bat" | "cmd" => (CMD, vec!["/C".into(), path.display().to_string()]),
        _ => {
            #[cfg(unix)]
            {
                ("sh", vec![path.display().to_string()])
            }
            #[cfg(not(unix))]
            {
                (CMD, vec!["/C".into(), path.display().to_string()])
            }
        }
    }
}

fn parse_script_output(stdout: &str) -> Result<HashMap<String, PostureValue>, PostureError> {
    let value: serde_json::Value = serde_json::from_str(stdout.trim())
        .map_err(|e| PostureError::Parse(format!("script output is not valid JSON: {e}")))?;

    let obj = value
        .as_object()
        .ok_or_else(|| PostureError::Parse("script output must be a JSON object".into()))?;

    let mut attrs = HashMap::new();
    for (k, v) in obj {
        attrs.insert(k.clone(), json_to_posture_value(v)?);
    }
    Ok(attrs)
}

fn json_to_posture_value(v: &serde_json::Value) -> Result<PostureValue, PostureError> {
    match v {
        serde_json::Value::String(s) => Ok(PostureValue::String(s.clone())),
        serde_json::Value::Number(n) => {
            Ok(PostureValue::Number(n.as_f64().ok_or_else(|| {
                PostureError::Parse("invalid number".into())
            })?))
        }
        serde_json::Value::Bool(b) => Ok(PostureValue::Bool(*b)),
        serde_json::Value::Array(items) => {
            let list: Result<Vec<String>, _> = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| PostureError::Parse("list items must be strings".into()))
                })
                .collect();
            Ok(PostureValue::StringList(list?))
        }
        _ => Err(PostureError::Parse(
            "unsupported JSON value type in script output".into(),
        )),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn scripts_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        dir
    }

    fn write_script(dir: &Path, name: &str, key: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("echo '{{\"{key}\": true}}'\n")).unwrap();
        set_mode(&path, mode);
        path
    }

    fn script(name: &str, path: impl Into<PathBuf>) -> CustomScriptConfig {
        CustomScriptConfig {
            name: name.into(),
            path: path.into(),
        }
    }

    async fn collect(dir: &Path, scripts: Vec<CustomScriptConfig>) -> PostureAttributes {
        CustomScriptCollector::new(dir.to_path_buf(), scripts)
            .collect()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn runs_confined_script_by_relative_and_absolute_path() {
        let dir = scripts_dir();
        let abs = write_script(dir.path(), "a.sh", "a", 0o755);
        write_script(dir.path(), "b.sh", "b", 0o700);
        let attrs = collect(dir.path(), vec![script("a", abs), script("b", "b.sh")]).await;
        assert_eq!(
            attrs.attributes.get("custom:a"),
            Some(&PostureValue::Bool(true))
        );
        assert_eq!(
            attrs.attributes.get("custom:b"),
            Some(&PostureValue::Bool(true))
        );
    }

    #[tokio::test]
    async fn discovers_scripts_in_dir() {
        let dir = scripts_dir();
        write_script(dir.path(), "a.sh", "a", 0o755);
        let attrs = collect(dir.path(), vec![]).await;
        assert_eq!(
            attrs.attributes.get("custom:a"),
            Some(&PostureValue::Bool(true))
        );
    }

    #[tokio::test]
    async fn rejects_parent_dir_traversal() {
        let outer = scripts_dir();
        let dir = outer.path().join("posture.d");
        std::fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o755);
        write_script(outer.path(), "evil.sh", "evil", 0o755);
        let base = trusted_scripts_dir(&dir).await.unwrap();

        assert!(
            confine_script(&base, Path::new("../evil.sh"))
                .await
                .is_err()
        );
        assert!(
            confine_script(&base, &dir.join("../evil.sh"))
                .await
                .is_err()
        );
        let attrs = collect(&dir, vec![script("evil", "../evil.sh")]).await;
        assert!(attrs.attributes.is_empty());
    }

    #[tokio::test]
    async fn rejects_absolute_path_outside_dir() {
        let dir = scripts_dir();
        let other = scripts_dir();
        let evil = write_script(other.path(), "evil.sh", "evil", 0o755);
        let base = trusted_scripts_dir(dir.path()).await.unwrap();
        assert!(confine_script(&base, &evil).await.is_err());
        let attrs = collect(dir.path(), vec![script("evil", evil)]).await;
        assert!(attrs.attributes.is_empty());
    }

    #[tokio::test]
    async fn rejects_symlinked_script() {
        let dir = scripts_dir();
        let other = scripts_dir();
        let outside = write_script(other.path(), "evil.sh", "evil", 0o755);
        let inside = write_script(dir.path(), "real.sh", "real", 0o755);
        symlink(&outside, dir.path().join("out.sh")).unwrap();
        symlink(&inside, dir.path().join("in.sh")).unwrap();
        let base = trusted_scripts_dir(dir.path()).await.unwrap();

        assert!(confine_script(&base, Path::new("out.sh")).await.is_err());
        assert!(confine_script(&base, Path::new("in.sh")).await.is_err());

        let attrs = collect(dir.path(), vec![]).await;
        assert!(!attrs.attributes.contains_key("custom:evil"));
        assert_eq!(
            attrs.attributes.get("custom:real"),
            Some(&PostureValue::Bool(true))
        );
    }

    #[tokio::test]
    async fn rejects_symlinked_scripts_dir() {
        let real = scripts_dir();
        write_script(real.path(), "a.sh", "a", 0o755);
        let holder = scripts_dir();
        let link = holder.path().join("posture.d");
        symlink(real.path(), &link).unwrap();
        assert!(trusted_scripts_dir(&link).await.is_err());
        assert!(collect(&link, vec![]).await.attributes.is_empty());
    }

    #[tokio::test]
    async fn rejects_group_or_world_writable_script() {
        let dir = scripts_dir();
        write_script(dir.path(), "group.sh", "group", 0o775);
        write_script(dir.path(), "world.sh", "world", 0o757);
        let base = trusted_scripts_dir(dir.path()).await.unwrap();
        assert!(confine_script(&base, Path::new("group.sh")).await.is_err());
        assert!(confine_script(&base, Path::new("world.sh")).await.is_err());
        assert!(collect(dir.path(), vec![]).await.attributes.is_empty());
    }

    #[tokio::test]
    async fn rejects_group_or_world_writable_dir() {
        for mode in [0o775, 0o757] {
            let dir = scripts_dir();
            write_script(dir.path(), "a.sh", "a", 0o755);
            set_mode(dir.path(), mode);
            assert!(trusted_scripts_dir(dir.path()).await.is_err());
            assert!(collect(dir.path(), vec![]).await.attributes.is_empty());
        }
    }

    #[tokio::test]
    async fn rejects_non_regular_file() {
        let dir = scripts_dir();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let base = trusted_scripts_dir(dir.path()).await.unwrap();
        assert!(confine_script(&base, Path::new("sub")).await.is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::process::Command;

    use tunnet_common::windows_test::{OrdinaryAccount, describe, program_data};

    use super::*;

    /// Makes the scripts directory as an administrator does in `%ProgramData%`,
    /// from which it inherits that every account can add to it.
    fn scripts_dir(parent: &Path) -> PathBuf {
        let dir = program_data(parent).join("posture.d");
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn write_script(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), "@echo {}\r\n").unwrap();
    }

    fn icacls(path: &Path, args: &[&str]) {
        let output = Command::new("icacls").arg(path).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// Lets only SYSTEM and Administrators use `dir`.
    fn close(dir: &Path) {
        let full = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
        icacls(dir, &["/inheritance:r", "/grant:r", full[0], full[1]]);
    }

    #[tokio::test]
    async fn only_scripts_that_administrators_alone_can_change_are_accepted() {
        let Some(user) = OrdinaryAccount::create() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let scripts = scripts_dir(dir.path());
        user.act(|| write_script(&scripts, "planted.cmd"));
        write_script(&scripts, "trusted.cmd");
        write_script(&scripts, "changeable.cmd");
        close(&scripts);
        let changeable = scripts.join("changeable.cmd");
        icacls(&changeable, &["/grant", "*S-1-5-32-545:M"]);

        let base = trusted_scripts_dir(&scripts).await;
        let base = base.unwrap_or_else(|error| panic!("{error}\n{}", describe(&scripts)));
        let (mut accepted, mut details) = (Vec::new(), String::new());
        for script in discover_scripts(&base).await {
            let checked = confine_script(&base, &script.path).await;
            details += &format!("{checked:?}\n{}\n", describe(&script.path));
            if checked.is_ok() {
                accepted.push(script.name);
            }
        }

        assert_eq!(accepted, ["trusted.cmd"], "{details}");
    }

    #[tokio::test]
    async fn a_directory_that_ordinary_accounts_can_add_to_is_rejected() {
        let Some(user) = OrdinaryAccount::create() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let scripts = scripts_dir(dir.path());
        let planted = scripts.join("planted");
        user.act(|| std::fs::create_dir(&planted)).unwrap();

        for open in [&scripts, &planted] {
            let checked = trusted_scripts_dir(open).await;
            assert!(checked.is_err(), "accepted: {}", describe(open));
        }
        close(&scripts);
        let checked = trusted_scripts_dir(&scripts).await;
        assert!(checked.is_ok(), "{checked:?}\n{}", describe(&scripts));
    }
}
