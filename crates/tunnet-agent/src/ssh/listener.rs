//! One SSH listener per active mesh address/network.

use std::net::{Ipv4Addr, Shutdown};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::server::Config;
use russh::{MethodKind, MethodSet};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use super::authorize::BindingPolicy;
use super::host_key::load_or_create_host_key;
use super::intercept::{SSH_INTERNAL_PORT, SshIntercept};
use super::server::{SshHandler, SshServeDeps};
use tunnet_core::{StatePaths, TaskGroup};

#[derive(Clone)]
pub struct SshBinding {
    pub mesh_ip: Ipv4Addr,
    pub network_id: uuid::Uuid,
    pub network_name: String,
    pub policy: BindingPolicy,
}

/// The running embedded SSH server. Its listeners, connections and shells are
/// tasks of its group.
pub struct SshServer {
    tasks: TaskGroup,
}

impl SshServer {
    /// Returns once its addresses are free and nobody is connected.
    pub async fn stop(self) {
        self.tasks.stop().await;
    }
}

pub async fn start_ssh_server(
    bindings: Vec<SshBinding>,
    intercept: SshIntercept,
    paths: &StatePaths,
    deps: SshServeDeps,
) -> anyhow::Result<SshServer> {
    anyhow::ensure!(!bindings.is_empty(), "no SSH bindings");
    let host_key = load_or_create_host_key(paths)?;
    intercept.set(bindings.iter().map(|b| b.mesh_ip).collect());

    let mut listeners = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let listener = TcpListener::bind((binding.mesh_ip, SSH_INTERNAL_PORT)).await?;
        tracing::info!(
            mesh_ip = %binding.mesh_ip,
            network_id = %binding.network_id,
            network = %binding.network_name,
            port = SSH_INTERNAL_PORT,
            "embedded SSH listening"
        );
        listeners.push((listener, binding));
    }

    let tasks = TaskGroup::default();
    for (listener, binding) in listeners {
        tasks.spawn(accept_connections(
            listener,
            binding,
            host_key.clone(),
            deps.clone(),
            tasks.clone(),
        ));
    }
    Ok(SshServer { tasks })
}

async fn accept_connections(
    listener: TcpListener,
    binding: SshBinding,
    host_key: PrivateKey,
    deps: SshServeDeps,
    tasks: TaskGroup,
) {
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(?e, network_id = %binding.network_id, "ssh accept failed");
                continue;
            }
        };
        let local = socket
            .local_addr()
            .unwrap_or_else(|_| (Ipv4Addr::UNSPECIFIED, SSH_INTERNAL_PORT).into());
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::None);
        if matches!(binding.policy, BindingPolicy::Managed) {
            methods.push(MethodKind::KeyboardInteractive);
        }
        let config = Arc::new(Config {
            inactivity_timeout: Some(Duration::from_secs(3600)),
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            keys: vec![host_key.clone()],
            methods,
            ..Default::default()
        });
        let handler = SshHandler::new(deps.clone(), binding.clone(), peer, local, tasks.clone());
        let stopping = tasks.stopping();
        tasks.spawn_finishing(async move {
            if let Err(e) = serve_connection(config, socket, handler, stopping).await {
                tracing::debug!(?e, %peer, "ssh connection ended");
            }
        });
    }
}

/// russh runs a connection in a task that only ends with its socket.
async fn serve_connection(
    config: Arc<Config>,
    socket: TcpStream,
    handler: SshHandler,
    stopping: CancellationToken,
) -> Result<(), russh::Error> {
    let socket = socket.into_std()?;
    let closer = socket.try_clone()?;
    let socket = TcpStream::from_std(socket)?;
    let serve = async {
        russh::server::run_stream(config, socket, handler)
            .await?
            .await
    };
    let mut serve = pin!(serve);
    tokio::select! {
        ended = &mut serve => ended,
        () = stopping.cancelled() => {
            closer.shutdown(Shutdown::Both)?;
            serve.await
        }
    }
}
