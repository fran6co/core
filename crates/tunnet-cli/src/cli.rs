use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "tunnet",
    about = "Tunnet - mesh networking, serve, and tunnel",
    version = env!("CARGO_PKG_VERSION")
)]
pub struct Cli {
    #[arg(long, env = "TUNNET_STATE_DIR", global = true)]
    pub state_dir: Option<String>,
    #[arg(long, env = "TUNNET_JSON_LOGS", global = true)]
    pub json_logs: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    #[cfg(feature = "managed")]
    Enroll(crate::cmds_managed::EnrollArgs),
    Up,
    Down,
    #[command(subcommand)]
    Service(ServiceCommand),
    Reset(crate::cmds_bootstrap::ResetArgs),
    Status(crate::cmds::StatusArgs),
    Ping(crate::cmds::PingArgs),
    #[command(subcommand)]
    Dns(DnsCommand),
    #[command(subcommand)]
    Route(RouteCommand),
    Diag(crate::cmds::DiagArgs),
    Netcheck(crate::cmds::NetcheckArgs),
    Serve(crate::cmds::ServeArgs),
    Tunnel(crate::cmds::TunnelArgs),
    Ssh(crate::cmds_ssh::SshArgs),
    SshKeyscan(crate::cmds_ssh::SshKeyscanArgs),
    SshProxy(crate::cmds_ssh::SshProxyArgs),
    Send(crate::cmds_send::SendArgs),
    #[cfg(feature = "managed")]
    Login(crate::cmds_managed::LoginArgs),
    #[cfg(feature = "managed")]
    Logout(crate::cmds_managed::LogoutArgs),
    Update(crate::cmds_update::UpdateArgs),
    Validate(crate::cmds::ValidateArgs),
    Reload(crate::cmds::ReloadArgs),
    #[cfg(feature = "managed")]
    #[command(subcommand)]
    Labels(crate::cmds_device::LabelsCommand),
    #[cfg(feature = "managed")]
    #[command(subcommand)]
    Tag(crate::cmds_device::TagCommand),
    #[cfg(feature = "managed")]
    #[command(subcommand)]
    Machine(crate::cmds_device::MachineCommand),
    #[cfg(feature = "managed")]
    #[command(subcommand)]
    Posture(crate::cmds_posture::PostureCommand),
    Create(crate::cmds_direct::CreateArgs),
    Join(crate::cmds_direct::JoinArgs),
    /// Issue an invite code (coordinator).
    ///
    /// The code carries the network's relay config, including any relay
    /// access tokens, so a joiner can reach the coordinator before its first
    /// sync. Share it like a password.
    Invite(crate::cmds_direct::InviteArgs),
    Requests(crate::cmds_direct::RequestsArgs),
    Accept(crate::cmds_direct::AcceptArgs),
    Deny(crate::cmds_direct::DenyArgs),
    Kick(crate::cmds_direct::KickArgs),
    Connect(crate::cmds_direct::ConnectArgs),
    #[command(subcommand)]
    Firewall(crate::cmds_direct::FirewallCommand),
    #[cfg(feature = "managed")]
    #[command(subcommand)]
    Policy(crate::cmds_policy::PolicyCommand),
    #[command(subcommand, name = "coordinator-policy")]
    CoordinatorPolicy(crate::cmds_direct::PolicyCommand),
    /// Direct network relay policy (show; coordinator: set, rotate-token).
    ///
    /// Members and invite codes carry the relays' access tokens. After a kick,
    /// change the token on the relay and run `tunnet relays rotate-token`.
    #[command(subcommand)]
    Relays(crate::cmds_direct::RelaysCommand),
    KeepAlive(crate::cmds_direct::KeepAliveArgs),
    #[cfg(feature = "managed")]
    UpgradeToManaged(crate::cmds_managed::UpgradeArgs),
    Leave(crate::cmds_direct::LeaveArgs),
}

#[derive(Subcommand, Debug)]
pub enum DnsCommand {
    Status(crate::cmds::DnsStatusArgs),
}

#[derive(Subcommand, Debug)]
pub enum RouteCommand {
    List(crate::cmds::RouteListArgs),
    Add(crate::cmds::RouteAddArgs),
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommand {
    Install(crate::cmds::ServiceInstallArgs),
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
    /// Used by the install script before it copies programs into the state
    /// directory.
    #[cfg(windows)]
    #[command(hide = true)]
    Protect,
}

pub fn init_logging(cli: &Cli) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tunnet_cli=debug"));
    let sub = tracing_subscriber::fmt().with_env_filter(filter);
    if cli.json_logs {
        let _ = sub.json().try_init();
    } else {
        let _ = sub.try_init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_and_validate_keep_their_arguments() {
        let command = ["tunnet", "send", "a.jpg", "db", "--message", "hi", "--json"];
        let Command::Send(send) = Cli::parse_from(command).command else {
            panic!("not a send command");
        };
        assert_eq!(send.path.as_deref(), Some("a.jpg"));
        assert_eq!(send.target.as_deref(), Some("db"));
        assert_eq!(send.message.as_deref(), Some("hi"));
        assert!(send.json);

        let command = ["tunnet", "validate", "--config", "mine.toml"];
        let Command::Validate(validate) = Cli::parse_from(command).command else {
            panic!("not a validate command");
        };
        assert_eq!(validate.config.as_deref(), Some("mine.toml"));
    }
}
