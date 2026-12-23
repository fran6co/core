//! Cross-LAN mDNS/DNS-SD service relay over the Tunnet mesh.
//!
//! One shared [`iroh_gossip::net::Gossip`] instance (from Direct docs or Managed
//! agent Gossip) carries structured [`types::ServiceRecord`]s. Local LAN services
//! are discovered via `mdns-sd`, published to peers, advertised locally with the
//! origin peer's mesh IP, and TCP-proxied on the origin agent.

mod gossip;
mod proxy;
mod responder;
mod scanner;
pub mod types;

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use iroh_gossip::net::Gossip;
use mdns_sd::ServiceDaemon;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::routing::RoutingTable;
use crate::task_group::TaskGroup;

use proxy::ServiceProxy;
use responder::Responder;
use scanner::{AdvertisedSet, DEFAULT_TTL, ScanEvent, spawn_scanner};
use types::{EventType, LocalServiceTable, RemoteServiceTable, ServiceRecord};

pub struct SpawnConfig {
    pub gossip: Gossip,
    pub topic_hex: String,
    pub bootstrap: Vec<EndpointId>,
    pub mesh_ip: Ipv4Addr,
    pub endpoint_id: String,
    pub routes: RoutingTable,
}

/// Start the service-relay subsystem, which runs until `tasks` stops.
pub fn spawn(cfg: SpawnConfig, tasks: &TaskGroup) {
    let proxies = tasks.clone();
    tasks.spawn(async move {
        let ended = match ServiceDaemon::new() {
            Ok(daemon) => run(cfg, daemon, proxies).await,
            Err(e) => Err(anyhow::anyhow!("ServiceDaemon: {e}")),
        };
        if let Err(e) = ended {
            tracing::error!(?e, "mDNS service relay exited");
        }
    });
}

/// Ends the thread and the sockets of the daemon, which only a command does.
struct ShutDownOnDrop(ServiceDaemon);

impl Drop for ShutDownOnDrop {
    fn drop(&mut self) {
        if let Err(error) = self.0.shutdown() {
            tracing::warn!(%error, "shut the mDNS daemon down");
        }
    }
}

async fn run(cfg: SpawnConfig, daemon: ServiceDaemon, tasks: TaskGroup) -> anyhow::Result<()> {
    let _shut_down = ShutDownOnDrop(daemon.clone());
    tracing::info!(mesh = %cfg.mesh_ip, "mDNS service relay starting");

    let advertised: AdvertisedSet = Arc::new(Mutex::new(HashSet::new()));
    let (scan_tx, mut scan_rx) = mpsc::unbounded_channel::<ScanEvent>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<ServiceRecord>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<ServiceRecord>();

    spawn_scanner(daemon.clone(), cfg.mesh_ip, advertised.clone(), scan_tx)?;

    let responder = Arc::new(Responder::new(daemon.clone(), advertised.clone()));
    let proxy = ServiceProxy::new(cfg.mesh_ip, tasks);

    let gossip_task = gossip::run_gossip(
        cfg.gossip.clone(),
        cfg.topic_hex.clone(),
        cfg.bootstrap.clone(),
        cfg.routes.clone(),
        cfg.endpoint_id.clone(),
        out_rx,
        in_tx,
    );

    let mut local = LocalServiceTable::default();
    let mut remote = RemoteServiceTable::default();
    let mut expire = tokio::time::interval(Duration::from_secs(30));
    tokio::pin!(gossip_task);

    loop {
        tokio::select! {
            ev = scan_rx.recv() => {
                let Some(ev) = ev else { break; };
                match ev {
                    ScanEvent::Upsert(svc) => {
                        if let Some(event) = local.upsert(svc.clone()) {
                            let record = svc.record(
                                cfg.mesh_ip,
                                &cfg.endpoint_id,
                                event,
                                DEFAULT_TTL,
                            );
                            let _ = out_tx.send(record);
                            proxy.ensure(&svc);
                        }
                    }
                    ScanEvent::Remove { fullname } => {
                        if let Some(svc) = local.remove(&fullname) {
                            proxy.remove_for(&svc);
                            let record = svc.record(
                                cfg.mesh_ip,
                                &cfg.endpoint_id,
                                EventType::Removed,
                                0,
                            );
                            let _ = out_tx.send(record);
                        }
                    }
                }
            }
            rec = in_rx.recv() => {
                let Some(record) = rec else { break; };
                if let Some(ev) = remote.apply(record.clone()) {
                    tracing::info!(
                        fullname = %record.fullname,
                        peer = %record.origin_peer_ip,
                        ?ev,
                        "remote ServiceRecord applied"
                    );
                    let mut r = record;
                    r.event_type = ev;
                    responder.apply(&r);
                }
            }
            _ = expire.tick() => {
                for expired in remote.expire() {
                    responder.apply(&expired);
                }
            }
            ended = &mut gossip_task => {
                tracing::warn!(?ended, "mdns-relay gossip ended");
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use iroh::Endpoint;
    use iroh::endpoint::presets;
    use mdns_sd::{DaemonStatus, IfKind};

    use super::*;

    #[tokio::test]
    async fn the_mdns_daemon_does_not_outlive_the_relay() {
        let endpoint = Endpoint::bind(presets::Minimal).await.unwrap();
        let daemon = ServiceDaemon::new().unwrap();
        // Nothing of this test reaches the LAN.
        daemon.disable_interface(IfKind::All).unwrap();
        let config = SpawnConfig {
            gossip: Gossip::builder().spawn(endpoint.clone()),
            topic_hex: hex::encode([1; 32]),
            bootstrap: vec![],
            mesh_ip: Ipv4Addr::LOCALHOST,
            endpoint_id: endpoint.id().to_string(),
            routes: RoutingTable::new(),
        };
        let relay = tokio::spawn(run(config, daemon.clone(), TaskGroup::default()));
        tokio::task::yield_now().await;

        relay.abort();
        relay.await.unwrap_err();

        let is_down = async {
            // A daemon that ends in the meantime never answers. The next
            // question then cannot even be asked.
            while let Ok(status) = daemon.status() {
                let answer = tokio::time::timeout(Duration::from_millis(100), status.recv_async());
                if matches!(answer.await, Ok(Ok(DaemonStatus::Shutdown))) {
                    break;
                }
            }
        };
        let is_down = tokio::time::timeout(Duration::from_secs(10), is_down).await;
        is_down.expect("the mDNS daemon still runs");
        endpoint.close().await;
    }
}
