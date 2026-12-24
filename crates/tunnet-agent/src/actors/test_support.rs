//! Shared offline fixtures for actor tests (no TUN, no network, no privileges).

use std::collections::HashMap;
use std::sync::Arc;

use tunnet_core::stream::TUNNEL_STREAM_ALPN;

use crate::metrics::AgentMetrics;

/// Minimal offline `CoreNode` for actor lifecycle tests.
pub async fn test_node() -> (tunnet_core::CoreNode, tempfile::TempDir) {
    test_node_with_rights(tunnet_core::ProcessRights::Ordinary).await
}

pub async fn test_node_with_rights(
    rights: tunnet_core::ProcessRights,
) -> (tunnet_core::CoreNode, tempfile::TempDir) {
    let identity = tunnet_core::AgentIdentity::generate();
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .bind()
        .await
        .expect("bind test endpoint");
    let routes = tunnet_core::RoutingTable::new();
    #[cfg(feature = "managed")]
    let revisions = Arc::new(tunnet_core::sync::ManagedRevisions::new(1, 1));
    let acl = tunnet_core::AclEngine::new(
        tunnet_core::SelfIdentity {
            endpoint_hex: identity.endpoint_id_hex(),
            ip: "10.9.0.1".parse().unwrap(),
            tags: vec![],
            network: "test".into(),
        },
        routes.clone(),
        tunnet_common::policy::PolicyBundle::default(),
    );
    let pool = tunnet_core::ConnPool::new(endpoint.clone(), TUNNEL_STREAM_ALPN);
    let tunnel_pool = tunnet_core::ConnPool::with_shared_policy(
        endpoint.clone(),
        tunnet_common::TUNNEL_ALPN,
        &pool,
    );
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = tunnet_core::StatePaths::resolve(Some(tmp.path().to_str().expect("utf8")));
    let _ = paths.ensure();
    let send = tunnet_core::SendManager::open(
        paths.transfers_dir(),
        pool.clone(),
        routes.clone(),
        acl.clone(),
        identity.endpoint_id_hex(),
        tunnet_core::SendConfig {
            inbox: Some(tmp.path().join("inbox")),
            ..Default::default()
        },
        tunnet_core::InboxPolicy::new(rights, &paths),
    )
    .await
    .expect("open send manager");
    let node = tunnet_core::CoreNode {
        identity,
        persisted: tunnet_core::PersistedState::Direct { networks: vec![] },
        endpoint,
        pool: pool.clone(),
        tunnel_pool,
        effective_config: tunnet_core::EffectiveConfigStore::new(),
        routes: routes.clone(),
        acl,
        #[cfg(feature = "managed")]
        revisions,
        self_ipv4: "10.9.0.1".parse().unwrap(),
        paths,
        #[cfg(feature = "local-api")]
        serves: tunnet_core::ServeManager::new(
            "10.9.0.1".parse().unwrap(),
            tunnet_core::TransportAuth::managed(&routes),
        ),
        #[cfg(feature = "local-api")]
        tunnels: tunnet_core::TunnelManager::new(pool),
        send,
        #[cfg(feature = "managed")]
        signed: None,
        #[cfg(feature = "managed")]
        control_link: None,
        direct_auth: None,
        direct: HashMap::new(),
        direct_relay: None,
        gossip: None,
        docs_engine: None,
        presence_tables: Arc::new(std::sync::Mutex::new(HashMap::new())),
        shut_down: Default::default(),
    };
    (node, tmp)
}

/// Metrics handle that never touches the global recorder (parallel-safe).
pub fn test_metrics() -> AgentMetrics {
    AgentMetrics::for_tests()
}

/// When the default inbox, in the real home, last changed. `None` if absent.
pub fn real_inbox_modified() -> Option<std::time::SystemTime> {
    let paths = tunnet_core::StatePaths::resolve(None);
    let policy = tunnet_core::InboxPolicy::new(tunnet_core::ProcessRights::Ordinary, &paths);
    std::fs::metadata(policy.default_inbox())
        .and_then(|m| m.modified())
        .ok()
}

/// When the state directory of the installed daemon last changed. `None` if absent.
pub fn real_state_dir_modified() -> Option<std::time::SystemTime> {
    std::fs::metadata(tunnet_core::StatePaths::system_dir())
        .and_then(|m| m.modified())
        .ok()
}

#[tokio::test]
async fn test_node_leaves_the_real_inbox_alone() {
    let before = real_inbox_modified();

    let (_node, _tmp) = test_node().await;

    assert_eq!(real_inbox_modified(), before);
}
