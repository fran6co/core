//! Internal reset used by [`api_bootstrap`] (not exposed as CLI in `tunnetd`).

use anyhow::Context;
use clap::Args;

#[derive(Args, Debug)]
pub struct ResetArgs {
    #[arg(long)]
    pub yes: bool,
}

pub async fn run_reset(args: ResetArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    tunnet_service::ensure_admin()?;

    let targets: Vec<std::path::PathBuf> = if let Some(dir) = state_dir {
        vec![tunnet_service::resolve_state_dir(Some(dir))]
    } else if let Ok(env_dir) = std::env::var("TUNNET_STATE_DIR") {
        let env_dir = tunnet_service::resolve_state_dir(Some(&env_dir));
        let system = tunnet_core::StatePaths::system_dir();
        if env_dir == system {
            vec![system]
        } else {
            vec![system, env_dir]
        }
    } else {
        vec![tunnet_core::StatePaths::system_dir()]
    };

    if !args.yes {
        eprintln!("Re-run with --yes to wipe:");
        for dir in &targets {
            eprintln!("  {}", dir.display());
        }
        if cfg!(target_os = "macos") {
            eprintln!(
                "This also deletes their keys from the Keychain. A copy of such a directory \
                 that no program has saved in yet can then no longer be opened."
            );
        }
        return Ok(());
    }

    // Daemon holds open files under the state dir; stop it before wiping.
    match tunnet_service::stop_for_reset() {
        Ok(()) => {
            if tunnet_service::probe().installed {
                println!("Stopped tunnet service.");
            }
        }
        Err(e) => {
            eprintln!("warning: could not stop service before reset: {e:#}");
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let mut wiped_any = false;
    for dir in &targets {
        if !dir.exists() {
            continue;
        }
        // For its key in the Keychain. The wipe reports a file that cannot be deleted.
        let state = tunnet_core::StatePaths::from_dir(dir.clone());
        let _ = tunnet_core::secret_store::clear_secrets(&state);
        tunnet_service::wipe_state_dir(dir).with_context(|| format!("wipe {}", dir.display()))?;
        println!("Wiped {}", dir.display());
        wiped_any = true;
    }
    if !wiped_any {
        println!("Nothing to wipe.");
    }

    // Restart so the Local API comes back in idle bootstrap mode.
    if tunnet_service::probe().installed {
        match tunnet_service::start(state_dir) {
            Ok(()) => println!("Started tunnet service."),
            Err(e) => eprintln!("warning: could not start service after reset: {e:#}"),
        }
    }
    Ok(())
}
