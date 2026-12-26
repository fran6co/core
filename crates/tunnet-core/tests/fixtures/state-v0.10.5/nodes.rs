//! Makes the state directories of three nodes with the code of v0.10.5: a
//! coordinator, a member of its network, and a Managed node.
//! A module of its `tunnet-agent`, see `generate.sh`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use jiff::{Span, Timestamp};
use tunnet_common::policy::{PortRange, Protocol};
use tunnet_core::direct::firewall::{FirewallAction, FirewallDirection, FirewallRule, PeerFilter};
use tunnet_core::direct::{InviteCode, build_auth_server_context, encode_invite, queue_kick};
use tunnet_core::state::{CliAuthTokens, save_snapshot_cache};
use tunnet_core::{
    AgentIdentity, CoreNode, CoreNodeConfig, ManagedState, PersistedState, SealPolicy, StatePaths,
    TunnetConfig, load_agent, persist_agent,
};

use crate::accept::AcceptDeps;
use crate::cmds_direct::{CreateArgs, JoinArgs, persist_direct_create, persist_direct_join};
use crate::metrics::AgentMetrics;

const PLAINTEXT: SealPolicy = SealPolicy {
    allow_encrypt: false,
};
const RELAY: &str = "https://relay.example.com";

fn paths(node: &str) -> StatePaths {
    let out = PathBuf::from(std::env::var_os("OUT").unwrap());
    let paths = StatePaths::from_dir(out.join(node));
    paths.ensure().unwrap();
    paths
}

fn as_str(paths: &StatePaths) -> Option<&str> {
    paths.root().to_str()
}

/// Nothing leaves this machine.
fn stay_offline(paths: &StatePaths) {
    let mut config = TunnetConfig::try_load(paths).unwrap().unwrap_or_default();
    config.network.dht = Some(false);
    config.network.mdns = Some(false);
    config.save(paths).unwrap();
}

struct Node {
    core: CoreNode,
    router: iroh::protocol::Router,
}

impl Node {
    /// What the daemon starts, without a data plane.
    async fn start(paths: &StatePaths, metrics: &AgentMetrics) -> Self {
        let (identity, persisted, _) = load_agent(paths, PLAINTEXT).unwrap();
        let config = TunnetConfig::load(paths).unwrap();
        let direct_relay = config
            .direct_relay_input_with_overrides(Default::default(), Some("disabled"), None, false)
            .unwrap();
        let core_config = CoreNodeConfig {
            hostname: "unused".into(),
            advertise_datagram_alpn: true,
            kind: "agent",
            discovery: tunnet_core::direct::DiscoveryOptions::direct_from_config(&config),
            direct_relay,
            ..Default::default()
        };
        let (core, _) = CoreNode::bootstrap(identity, persisted, paths.clone(), core_config)
            .await
            .unwrap();
        let docs = core.direct.iter().map(|(id, rt)| (*id, rt.docs.clone()));
        let docs = docs.collect();
        let host_key = crate::ssh::host_pubkey_openssh(paths).unwrap();
        for network in core.direct.values() {
            network.docs.set_ssh_host_key(&host_key).await.unwrap();
        }
        let joins = core.direct.iter().filter_map(|(id, rt)| {
            let authority = rt.authority.clone()?;
            Some((*id, (authority, rt.docs.clone())))
        });
        let router = crate::accept::spawn(AcceptDeps {
            endpoint: core.endpoint.clone(),
            routes: core.routes.clone(),
            acl: core.acl.clone(),
            metrics: metrics.clone(),
            tun: crate::actors::dataplane::new_published_plane(),
            stream_handler: tunnet_core::stream_handler(core.routes.clone(), core.acl.clone()),
            cp_tx: None,
            recording_store: None,
            signed: None,
            self_endpoint_id: core.endpoint_id_hex(),
            recorder_enabled: false,
            send: core.send.clone(),
            direct_auth: core.direct_auth.clone(),
            auth_server_ctx: Some(build_auth_server_context(&docs)),
            paths: paths.clone(),
            join_authorities: joins.collect(),
            firewalls: Default::default(),
            spoofs: Default::default(),
            dgram_pool: core.tunnel_pool.clone(),
            agent_gossip: core.gossip.clone(),
            shared_docs: core.docs_engine.clone(),
            ingress: crate::ingress::IngressRegistry::new(),
            events: tokio::sync::broadcast::channel(16).0,
            ssh_intercept: crate::ssh::SshIntercept::new(),
        });
        Self { core, router }
    }

    fn network(&self) -> &tunnet_core::DirectNetworkRuntime {
        self.core.direct.values().next().unwrap()
    }

    async fn invite(&self, needs_approval: bool) -> InviteCode {
        let home = self.network();
        let authority = home.authority.as_ref().unwrap();
        let mut invite = authority
            .issue_invite(
                "",
                needs_approval,
                needs_approval,
                Span::new().hours(87_600),
            )
            .await
            .unwrap();
        tunnet_core::direct::stamp_coordinator_addr(&mut invite, &self.core.endpoint);
        invite
    }

    async fn stop(self) {
        self.core.shutdown().await;
        self.router.shutdown().await.unwrap();
    }
}

async fn create(paths: &StatePaths) {
    let args = CreateArgs {
        hostname: Some("coordinator".into()),
        open: false,
        network_name: Some("home".into()),
        secret: None,
        cidr: None,
        no_encrypt_state: true,
    };
    persist_direct_create(args, as_str(paths)).await.unwrap();
    stay_offline(paths);
}

fn join_args(invite: &InviteCode, hostname: &str) -> JoinArgs {
    JoinArgs {
        invite_code: encode_invite(invite).unwrap(),
        hostname: Some(hostname.into()),
        auto_accept_firewall: false,
        no_encrypt_state: true,
        on_pending: None,
        cancel: None,
        relay_mode: Some("disabled".into()),
        relay_urls: None,
        allow_relay_divergence: false,
    }
}

async fn eventually(what: &str, condition: impl AsyncFn() -> bool) {
    let wait = async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(60), wait).await;
    ended.unwrap_or_else(|_| panic!("never happened: {what}"));
}

fn login(paths: &StatePaths, who: &str) {
    let obtained_at = Timestamp::now();
    CliAuthTokens {
        management_url: "https://manage.example.com".into(),
        access_token: format!("access token of the {who}"),
        refresh_token: Some(format!("refresh token of the {who}")),
        token_type: "Bearer".into(),
        scope: Some("all".into()),
        expires_at: Some(obtained_at),
        obtained_at,
    }
    .save(paths)
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes() {
    let (coordinator, member) = (paths("coordinator"), paths("member"));
    stay_offline(&coordinator);
    create(&coordinator).await;
    login(&coordinator, "coordinator");
    tunnet_core::store_relay_auth(&coordinator, RELAY, "relay token").unwrap();
    let metrics = AgentMetrics::new().unwrap();
    let running = Node::start(&coordinator, &metrics).await;
    let ssh = FirewallRule {
        direction: FirewallDirection::In,
        action: FirewallAction::Allow,
        protocol: Protocol::Tcp,
        ports: vec![PortRange { start: 22, end: 22 }],
        peer: PeerFilter::Any,
    };
    let home = running.network();
    let policy = home
        .docs
        .publish_firewall_policy(vec![ssh], Default::default());
    policy.await.unwrap();

    stay_offline(&member);
    let args = join_args(&running.invite(false).await, "member");
    persist_direct_join(args, as_str(&member)).await.unwrap();
    stay_offline(&member);
    login(&member, "member");
    let running_member = Node::start(&member, &metrics).await;
    let member_docs = &running_member.network().docs;
    eventually("both know each other", async || {
        let known = [&home.docs, member_docs].map(|docs| docs.snapshot_members().len());
        known == [2, 2]
    })
    .await;
    member_docs.sync_firewall_policy().await.unwrap();
    let member_file = |file: PathBuf| assert!(file.is_file(), "{}", file.display());
    member_file(member.firewall_pending_file(home.state.network_id));

    // Someone waits for approval, and their client goes away.
    let waiting = paths("waiting");
    stay_offline(&waiting);
    let args = join_args(&running.invite(true).await, "waiting");
    let authority = Arc::clone(home.authority.as_ref().unwrap());
    tokio::select! {
        joined = persist_direct_join(args, as_str(&waiting)) => {
            panic!("joined without approval: {}", joined.is_ok())
        }
        () = eventually("the join waits", async || !authority.pending().await.is_empty()) => {}
    }
    std::fs::remove_dir_all(waiting.root()).unwrap();

    // As the handler of the daemon does for a member's `tunnet connect`.
    let identity = AgentIdentity::generate().endpoint_id_hex();
    let request = serde_json::json!({
        "type": "connect_request",
        "contact_id": tunnet_core::direct::contact_id_from_endpoint(&identity.parse().unwrap()),
        "endpoint_id": identity,
        "hostname": "asks-to-connect",
    });
    let request = serde_json::to_vec(&request).unwrap();
    let own_ip = running.core.self_ipv4;
    tunnet_core::direct::connect::handle_inbound_connect(
        &coordinator,
        &identity,
        &request,
        &Default::default(),
        "coordinator",
        own_ip,
    )
    .await
    .unwrap();

    let network_id = home.state.network_id;
    running_member.stop().await;
    running.stop().await;
    // `tunnet kick` while the daemon was stopping.
    queue_kick(&coordinator, network_id, &identity).unwrap();
}

#[test]
fn managed_node() {
    let paths = paths("managed");
    let policy = serde_json::to_value(tunnet_common::policy::PolicyBundle::default()).unwrap();
    let network_id = "6b8c5cfa-0000-4000-8000-000000000105";
    let snapshot: tunnet_common::EndpointSnapshot = serde_json::from_value(serde_json::json!({
        "ipv6_enabled": false,
        "tenant_ipv6": null,
        "network_revisions": { network_id: 7 },
        "ipv6_peers": [],
        "org_policy": policy,
        "version": 7,
        "memberships": [{
            "network_id": network_id,
            "network_name": "office",
            "assigned_ipv4": "100.64.0.5",
            "prefix": 24,
            "mtu": 1280,
            "ipv4_peers": [],
            "policy": policy,
            "gossip_bootstrap": [],
            "gossip_topic_hex": "00".repeat(32),
            "version": 7,
        }],
    }))
    .unwrap();
    let state = PersistedState::Managed(ManagedState {
        control_url: "https://control.example.com".into(),
        network_name: "office".into(),
        network_id: snapshot.memberships[0].network_id,
        organization_id: "org".into(),
        enrolled_at: Timestamp::now(),
        management_url: Some("https://manage.example.com".into()),
        dashboard_url: Some("https://dash.example.com".into()),
        local_ui: Default::default(),
    });
    persist_agent(&paths, &AgentIdentity::generate(), state, PLAINTEXT).unwrap();
    save_snapshot_cache(&paths, &snapshot).unwrap();
    login(&paths, "managed node");
    TunnetConfig::ensure(&paths).unwrap();
}
