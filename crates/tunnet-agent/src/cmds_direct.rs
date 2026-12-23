use std::collections::HashSet;

use anyhow::Context;
use tunnet_core::direct::{
    AddressPlan, ConnectivityOptions, DirectRelayInput, DiscoveryOptions, EffectiveRelayPolicy,
    GENESIS_SCHEMA_VERSION, Genesis, JOIN_ALPN, JoinStatus, KnownRelayConfig,
    MEMBER_SCHEMA_VERSION, MemberRole, NetworkGrant, RelayConfigCell, allocate_peer_ip,
    apply_connectivity, combined_network_policy, decode_and_preflight, describe_relay_policy,
    endpoint_builder, generate_coordinator_keypair, grant_expiry, load_relay_config_cells,
    network_id_from_topic, persist_relay_config, relay_auth_denied_detail, resolve_startup_relay,
    run_join_client_notified, sign_genesis, sign_grant, sign_member_record, topic_from_name_secret,
    validate_peer_cidr, verify_admission,
};
use tunnet_core::{
    DirectState, PersistedState, SealPolicy, StatePaths, TunnetConfig, load_agent, persist_agent,
};

fn log_join_paths(conn: &iroh::endpoint::Connection) {
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .map(|p| p.remote_addr().to_string());
    let relays: Vec<_> = paths
        .iter()
        .filter(|p| p.is_relay())
        .map(|p| p.remote_addr().to_string())
        .collect();
    let ips: Vec<_> = paths
        .iter()
        .filter(|p| p.is_ip())
        .map(|p| p.remote_addr().to_string())
        .collect();
    tracing::info!(
        ?selected,
        ?relays,
        ?ips,
        open = paths.len(),
        "join connection paths"
    );
}

#[derive(Debug)]
pub struct CreateArgs {
    pub hostname: Option<String>,
    pub open: bool,
    pub network_name: Option<String>,
    pub secret: Option<String>,
    pub cidr: Option<String>,
    pub no_encrypt_state: bool,
}

pub struct JoinArgs {
    pub invite_code: String,
    pub hostname: Option<String>,
    pub auto_accept_firewall: bool,
    pub no_encrypt_state: bool,
    pub on_pending: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    pub cancel: Option<tokio_util::sync::CancellationToken>,
    /// Daemon relay overrides, so the join resolves relays like the runtime.
    pub relay_mode: Option<String>,
    pub relay_urls: Option<String>,
    pub allow_relay_divergence: bool,
}

#[cfg(feature = "local-api")]
#[derive(Debug)]
pub struct LeaveArgs {
    pub network: Option<String>,
    pub name: Option<String>,
}

pub struct DirectCreateOutcome {
    pub network_name: String,
    pub network_id: uuid::Uuid,
    pub endpoint_id: String,
    pub ipv4: std::net::Ipv4Addr,
}

fn paths(state_dir: Option<&str>) -> StatePaths {
    StatePaths::resolve(state_dir)
}

fn hostname_arg(explicit: Option<String>) -> String {
    explicit
        .or_else(crate::runtime::default_hostname)
        .unwrap_or_else(|| "tunnet-node".into())
}

pub fn collect_host_nets() -> Vec<ipnet::Ipv4Net> {
    let mut out = Vec::new();
    for iface in netdev::get_interfaces() {
        for n in iface.ipv4 {
            if let Ok(net) = ipnet::Ipv4Net::new(n.addr(), n.prefix_len()) {
                out.push(net.trunc());
            }
        }
    }
    out.sort_by_key(|n| (u32::from(n.network()), n.prefix_len()));
    out.dedup();
    out
}

fn existing_plans(networks: &[DirectState]) -> Vec<(uuid::Uuid, ipnet::Ipv4Net)> {
    networks
        .iter()
        .map(|d| (d.network_id, d.genesis.address_plan.peer_cidr))
        .collect()
}

pub async fn persist_direct_create(
    args: CreateArgs,
    state_dir: Option<&str>,
) -> anyhow::Result<DirectCreateOutcome> {
    let paths = paths(state_dir);
    paths.ensure()?;
    let existing = PersistedState::try_load(&paths)?;
    #[cfg(feature = "managed")]
    if let Some(PersistedState::Managed(m)) = &existing {
        anyhow::bail!(
            "already enrolled in Managed network '{}'; run `tunnet reset --yes` first",
            m.network_name
        );
    }

    let hostname = hostname_arg(args.hostname);
    let network_name = args
        .network_name
        .unwrap_or_else(|| "direct".into())
        .to_ascii_lowercase();
    if !tunnet_common::validate_network_name(&network_name) {
        anyhow::bail!("invalid network name (3-32 lowercase alphanumeric/hyphen)");
    }

    let join_secret = match args.secret {
        Some(s) => {
            if s.len() < 8 {
                anyhow::bail!("--secret must be at least 8 characters");
            }
            hex::encode(s.as_bytes())
        }
        None => hex::encode(rand::random::<[u8; 32]>()),
    };

    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let coord_sk_hex = hex::encode(coord_sk.to_bytes());
    let content_key = hex::encode(rand::random::<[u8; 32]>());

    let topic_hash = topic_from_name_secret(&network_name, &join_secret);
    let network_id = network_id_from_topic(&topic_hash);
    let policy = SealPolicy::from_env_and_flag(args.no_encrypt_state);

    let (identity, mut networks) = match existing {
        Some(PersistedState::Direct { networks }) => {
            let (identity, _, _) = load_agent(&paths, policy)?;
            if networks
                .iter()
                .any(|d| d.network_name.eq_ignore_ascii_case(&network_name))
            {
                anyhow::bail!("already joined Direct network '{network_name}'");
            }
            if networks.iter().any(|d| d.network_id == network_id) {
                anyhow::bail!("network id collision with an existing Direct network");
            }
            (identity, networks)
        }
        _ => {
            let (secrets, _) = tunnet_core::secret_store::load_or_create_secrets(&paths, policy)?;
            (secrets.identity(), Vec::new())
        }
    };
    let my_id = identity.endpoint_id_hex();

    let host_nets = collect_host_nets();
    let plans = existing_plans(&networks);
    let address_plan = if let Some(cidr_str) = args.cidr.as_deref() {
        let cidr: ipnet::Ipv4Net = cidr_str.parse().context("invalid --cidr")?;
        validate_peer_cidr(&cidr, &plans, &host_nets)
            .map_err(|e| anyhow::anyhow!("invalid --cidr {cidr_str}: {e}"))?;
        AddressPlan { peer_cidr: cidr }
    } else {
        tunnet_core::direct::select_peer_cidr(&plans, &host_nets)
            .map_err(|e| anyhow::anyhow!("no safe IPv4 peer range on this host: {e}"))?
    };
    for d in &networks {
        let other = d.genesis.address_plan.peer_cidr;
        let cidr = address_plan.peer_cidr;
        if cidr.contains(&other.network())
            || cidr.contains(&other.broadcast())
            || other.contains(&cidr.network())
            || other.contains(&cidr.broadcast())
        {
            anyhow::bail!(
                "new network CIDR {cidr} overlaps active Direct network '{}' ({other})",
                d.network_name
            );
        }
    }

    let created_at = jiff::Timestamp::now();
    let genesis = sign_genesis(
        &coord_sk,
        Genesis {
            schema_version: GENESIS_SCHEMA_VERSION,
            network_id,
            network_name: network_name.clone(),
            coordinator_endpoint_id: my_id.clone(),
            coordinator_verifying_key: coord_vk_hex.clone(),
            address_plan,
            created_at,
            sig: String::new(),
        },
    )?;

    let occupied = HashSet::new();
    let self_ip = allocate_peer_ip(&address_plan, &network_id, &my_id, &occupied)
        .map_err(|e| anyhow::anyhow!("address allocation failed: {e}"))?;

    let issued_at = jiff::Timestamp::now();
    let self_grant = sign_grant(
        &coord_sk,
        NetworkGrant {
            network_id,
            endpoint_id: my_id.clone(),
            role: MemberRole::Coordinator,
            network_epoch: 0,
            issued_at,
            expires_at: grant_expiry(issued_at)?,
            content_key: content_key.clone(),
            sig: String::new(),
        },
    )?;
    let self_record = sign_member_record(
        &coord_sk,
        tunnet_core::direct::SignedMemberRecord {
            schema_version: MEMBER_SCHEMA_VERSION,
            network_id,
            endpoint_id: my_id.clone(),
            hostname: hostname.clone(),
            ipv4: self_ip,
            tags: vec![],
            status: "active".into(),
            sequence: 1,
            joined_at: created_at,
            grant: self_grant.clone(),
            endpoint_sig: String::new(),
            coordinator: true,
        },
    )?;
    let grant_json = serde_json::to_string(&self_grant)?;

    networks.push(DirectState {
        network_name: network_name.clone(),
        join_secret: join_secret.clone(),
        topic_hash,
        network_id,
        coordinator: true,
        open: args.open,
        hostname: hostname.clone(),
        coordinator_endpoint_id: Some(my_id.clone()),
        coordinator_verifying_key: Some(coord_vk_hex),
        network_epoch: 0,
        genesis,
        self_record,
        doc_ticket: None,
        namespace_id: None,
        coordinator_signing_key: Some(coord_sk_hex),
        network_grant: Some(grant_json),
        content_key: Some(content_key),
        auto_accept_firewall: false,
        created_at,
    });
    let persisted = PersistedState::Direct { networks };
    let tier = persist_agent(&paths, &identity, persisted, policy)?;
    {
        use tunnet_core::TunnetConfig;
        let mut cfg = TunnetConfig::from_persisted(&paths)?;
        cfg.upsert_direct(&network_name, &hostname, args.open, false);
        cfg.save(&paths)?;
    }

    tracing::info!(
        network = %network_name,
        endpoint_id = %my_id,
        ip = %self_ip,
        cidr = %address_plan.peer_cidr,
        seal = %tier.as_str(),
        "created Direct network"
    );

    Ok(DirectCreateOutcome {
        network_name,
        network_id,
        endpoint_id: my_id,
        ipv4: self_ip,
    })
}

/// Endpoint options and coordinator address for the ephemeral join endpoint.
struct JoinPlan {
    connectivity: ConnectivityOptions,
    dial: iroh::EndpointAddr,
    /// Dial over a relay only (no IP transports, no address lookup).
    relay_bootstrap: bool,
}

/// Relays for a join: the invite's relay config is the new network's policy,
/// intersected with the networks this node already belongs to, so a
/// fail-closed network is never joined through relays it does not allow.
fn plan_join(
    paths: &StatePaths,
    agent_cfg: &TunnetConfig,
    relay_input: &DirectRelayInput,
    invite: &tunnet_core::direct::InviteCode,
    existing_networks: &[DirectState],
) -> anyhow::Result<JoinPlan> {
    let existing = load_relay_config_cells(paths, existing_networks);
    let invite_cell: RelayConfigCell =
        std::sync::Arc::new(parking_lot::RwLock::new(match &invite.relay_config {
            Some(record) => KnownRelayConfig::Signed(record.clone()),
            None => KnownRelayConfig::Unpublished,
        }));
    let network = combined_network_policy(existing.values().chain([&invite_cell]));
    if network == Some(EffectiveRelayPolicy::Disabled)
        && invite_cell.read().network_policy() != Some(EffectiveRelayPolicy::Disabled)
    {
        tracing::warn!(
            "the relay policies of the joined networks and this invite have no relay in \
             common; joining with relays disabled"
        );
    }
    let resolution = resolve_startup_relay(relay_input, network.as_ref())
        .context("resolve Direct relay policy for join")?;
    let mut discovery = DiscoveryOptions::direct_from_config(agent_cfg);
    crate::host_constraints::constrain_lan(&mut discovery);
    let mut connectivity = ConnectivityOptions::new(resolution.policy, discovery);
    let dial = tunnet_core::direct::join_dial_addr(invite, &connectivity.relay)
        .context("coordinator dial address")?;
    // `SendDatagram` uses only `selected_path` once an IP path exists.
    // Unreachable join-client IPs (emulator NAT, CGNAT) then starve a working
    // relay for the rest of the handshake. This ephemeral endpoint is relay-only;
    // the mesh endpoint created after admission still binds IP + discovery.
    let relay_bootstrap = dial.relay_urls().next().is_some();
    if relay_bootstrap {
        connectivity.discovery.enable_mdns = false;
        connectivity.discovery.enable_dht = false;
    }
    Ok(JoinPlan {
        connectivity,
        dial,
        relay_bootstrap,
    })
}

pub struct DirectJoinOutcome {
    pub network_name: String,
    pub network_id: uuid::Uuid,
    pub endpoint_id: String,
    pub ipv4: std::net::Ipv4Addr,
}

pub async fn persist_direct_join(
    args: JoinArgs,
    state_dir: Option<&str>,
) -> anyhow::Result<DirectJoinOutcome> {
    let paths = paths(state_dir);
    paths.ensure()?;

    let hostname = hostname_arg(args.hostname);
    let policy = SealPolicy::from_env_and_flag(args.no_encrypt_state);

    let loaded = PersistedState::try_load(&paths)?;
    let (identity, existing_networks) = match loaded {
        #[cfg(feature = "managed")]
        Some(PersistedState::Managed(m)) => anyhow::bail!(
            "already enrolled in Managed network '{}'; run `tunnet reset --yes` first",
            m.network_name
        ),
        Some(PersistedState::Direct { networks }) => {
            let (id, _, _) = load_agent(&paths, policy)?;
            (id, networks)
        }
        None => {
            let (secrets, _) = tunnet_core::secret_store::load_or_create_secrets(&paths, policy)?;
            (secrets.identity(), Vec::new())
        }
    };

    let invite = decode_and_preflight(
        &args.invite_code,
        &existing_plans(&existing_networks),
        &collect_host_nets(),
    )?;
    let network_id = invite.genesis.network_id;
    let network_name = invite.genesis.network_name.clone();
    if existing_networks
        .iter()
        .any(|d| d.network_name.eq_ignore_ascii_case(&network_name))
    {
        anyhow::bail!("already joined Direct network '{network_name}'");
    }
    if existing_networks.iter().any(|d| d.network_id == network_id) {
        anyhow::bail!("already joined this Direct network id");
    }

    let my_id = identity.endpoint_id_hex();
    let secret = iroh::SecretKey::from_bytes(&identity.secret_bytes);
    let agent_cfg = TunnetConfig::try_load(&paths)?.unwrap_or_default();
    if let Err(errs) = agent_cfg.validate() {
        anyhow::bail!("invalid tunnet.toml: {}", errs.join("; "));
    }
    let credentials = tunnet_core::secret_store::load_relay_auth(&paths).unwrap_or_default();
    let relay_input = agent_cfg
        .direct_relay_input_with_overrides(
            credentials,
            args.relay_mode.as_deref(),
            args.relay_urls.as_deref(),
            args.allow_relay_divergence,
        )
        .context("resolve Direct relay policy")?;
    let JoinPlan {
        connectivity,
        dial,
        relay_bootstrap,
    } = plan_join(
        &paths,
        &agent_cfg,
        &relay_input,
        &invite,
        &existing_networks,
    )?;
    // Saved before the join spends the invite: without it the first start
    // would see no network policy and use n0. Keyed by network id, so a
    // leftover file from a failed join is harmless.
    if let Some(relay_config) = &invite.relay_config {
        persist_relay_config(&paths, relay_config)
            .context("persist the network relay config from the invite")?;
    }
    tracing::info!(
        relay = %describe_relay_policy(&connectivity.relay),
        mdns = connectivity.discovery.enable_mdns,
        dht = connectivity.discovery.enable_dht,
        "join using Direct relay policy"
    );
    let mut builder = apply_connectivity(
        endpoint_builder(&connectivity)
            .secret_key(secret)
            .alpns(vec![JOIN_ALPN.to_vec()]),
        &connectivity,
    );
    if relay_bootstrap {
        builder = builder.clear_address_lookup().clear_ip_transports();
    }
    let endpoint = builder.bind().await.context("bind join endpoint")?;

    let saw_pending = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let join_result = async {
        match tokio::time::timeout(std::time::Duration::from_secs(10), endpoint.online()).await {
            Ok(()) => tracing::info!("join endpoint online"),
            Err(_) => match relay_auth_denied_detail(&endpoint) {
                Some((url, reason)) => tracing::error!(
                    %url,
                    %reason,
                    "relay denied authentication (check relay auth token); attempting join connect anyway"
                ),
                None => tracing::warn!("relay not ready yet; attempting join connect anyway"),
            },
        }
        let relay_urls: Vec<String> = dial.relay_urls().map(|u| u.to_string()).collect();
        let ip_v4: Vec<_> = dial.ip_addrs().filter(|a| a.is_ipv4()).copied().collect();
        let ip_v6: Vec<_> = dial.ip_addrs().filter(|a| a.is_ipv6()).copied().collect();
        tracing::info!(
            coordinator = %dial.id,
            ?relay_urls,
            ?ip_v4,
            ?ip_v6,
            "connecting to coordinator"
        );
        let mut delay = std::time::Duration::from_millis(400);
        loop {
            if args
                .cancel
                .as_ref()
                .is_some_and(|c| c.is_cancelled())
            {
                anyhow::bail!("join cancelled");
            }
            let connect = async {
                let conn = endpoint
                    .connect(dial.clone(), JOIN_ALPN)
                    .await
                    .map_err(|e| anyhow::anyhow!("connect to coordinator: {e:#}"))?;
                log_join_paths(&conn);
                let pending_flag = saw_pending.clone();
                let on_pending_hook = args.on_pending.clone();
                let resp = run_join_client_notified(
                    &conn,
                    &invite.invite_secret,
                    &hostname,
                    move || {
                        pending_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        if let Some(cb) = &on_pending_hook {
                            cb();
                        }
                    },
                )
                .await
                .context("direct join")?;
                conn.close(0u32.into(), b"join_done");
                Ok::<_, anyhow::Error>(resp)
            };
            let resp = if let Some(cancel) = &args.cancel {
                tokio::select! {
                    _ = cancel.cancelled() => anyhow::bail!("join cancelled"),
                    r = connect => r,
                }
            } else {
                connect.await
            };
            match resp {
                Ok(resp) => match resp.status {
                    JoinStatus::Admitted => {
                        let admission = resp.admission.context("missing admission")?;
                        verify_admission(&invite, &my_id, &hostname, &admission)?;
                        break Ok(admission);
                    }
                    JoinStatus::Denied => {
                        anyhow::bail!(
                            "join denied: {}",
                            resp.reason.as_deref().unwrap_or("denied")
                        )
                    }
                    JoinStatus::Expired => {
                        anyhow::bail!(
                            "join expired: {}",
                            resp.reason.as_deref().unwrap_or("expired")
                        )
                    }
                    JoinStatus::Pending => {
                        saw_pending.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                },
                Err(e) if saw_pending.load(std::sync::atomic::Ordering::SeqCst) => {
                    tracing::warn!(?e, "join session dropped while pending; reconnecting");
                }
                Err(e) => return Err(e),
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(std::time::Duration::from_secs(5));
        }
    }
    .await;

    endpoint.close().await;
    let admission = join_result?;
    let ipv4 = admission.ipv4;
    let network_grant = Some(serde_json::to_string(&admission.network_grant)?);

    let mut networks = existing_networks;
    networks.push(DirectState {
        network_name: network_name.clone(),
        join_secret: String::new(),
        topic_hash: admission.topic_hash.clone(),
        network_id,
        coordinator: false,
        open: false,
        hostname: hostname.clone(),
        coordinator_endpoint_id: Some(invite.genesis.coordinator_endpoint_id.clone()),
        coordinator_verifying_key: Some(invite.genesis.coordinator_verifying_key.clone()),
        network_epoch: admission.network_grant.network_epoch,
        genesis: admission.genesis,
        self_record: admission.member_record,
        doc_ticket: Some(admission.doc_ticket),
        namespace_id: None,
        coordinator_signing_key: None,
        network_grant,
        content_key: Some(admission.content_key),
        auto_accept_firewall: args.auto_accept_firewall,
        created_at: jiff::Timestamp::now(),
    });
    let persisted = PersistedState::Direct { networks };
    let tier = persist_agent(&paths, &identity, persisted, policy)?;
    {
        use tunnet_core::TunnetConfig;
        let mut cfg = TunnetConfig::from_persisted(&paths)?;
        cfg.upsert_direct(&network_name, &hostname, false, false);
        cfg.save(&paths)?;
    }
    tracing::info!(
        network = %network_name,
        endpoint_id = %my_id,
        %ipv4,
        seal = %tier.as_str(),
        "joined Direct network"
    );

    Ok(DirectJoinOutcome {
        network_name,
        network_id,
        endpoint_id: my_id,
        ipv4,
    })
}

#[cfg(feature = "local-api")]
pub async fn run_leave(args: LeaveArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let paths = paths(state_dir);
    let policy = SealPolicy::from_env_and_flag(false);
    let name = args.network.or(args.name);
    let nname = tunnet_core::leave_direct_network(&paths, policy, name.as_deref())?;
    println!("Left Direct network '{nname}'. Restart the agent to apply.");
    #[cfg(feature = "local-api")]
    crate::cmds::finish_after_config(state_dir, true).await?;
    Ok(())
}

#[cfg(test)]
mod live_join {
    use super::*;

    #[tokio::test]
    #[ignore = "live coordinator"]
    async fn relay_only_connect_join_alpn() {
        let code = std::env::var("TUNNET_LIVE_INVITE").expect("TUNNET_LIVE_INVITE");
        let invite = tunnet_core::direct::decode_invite(&code).unwrap();
        let dial = tunnet_core::direct::join_dial_addr(
            &invite,
            &tunnet_core::direct::EffectiveRelayPolicy::N0,
        )
        .unwrap();
        let opts = tunnet_core::direct::ConnectivityOptions::new(
            tunnet_core::direct::EffectiveRelayPolicy::N0,
            DiscoveryOptions {
                enable_mdns: false,
                ..Default::default()
            },
        );
        let ep = apply_connectivity(endpoint_builder(&opts), &opts)
            .alpns(vec![JOIN_ALPN.to_vec()])
            .clear_address_lookup()
            .clear_ip_transports()
            .bind()
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), ep.online())
            .await
            .expect("join probe online");
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(35),
            ep.connect(dial, JOIN_ALPN),
        )
        .await
        .expect("connect wait")
        .unwrap_or_else(|e| panic!("connect JOIN_ALPN: {e:#}"));
        conn.close(0u32.into(), b"probe");
    }

    #[tokio::test]
    #[ignore = "live coordinator"]
    async fn lan_ip_only_connect_join_alpn() {
        let code = std::env::var("TUNNET_LIVE_INVITE").expect("TUNNET_LIVE_INVITE");
        let invite = tunnet_core::direct::decode_invite(&code).unwrap();
        let stamped = invite
            .coordinator_addr
            .clone()
            .expect("invite missing coordinator_addr");
        let lan: Vec<_> = stamped
            .ip_addrs()
            .filter(|a| match a.ip() {
                std::net::IpAddr::V4(v4) => v4.is_private() && !v4.is_loopback(),
                std::net::IpAddr::V6(_) => false,
            })
            .copied()
            .collect();
        assert!(!lan.is_empty(), "no private IPv4 on invite: {stamped:?}");
        let mut dial = iroh::EndpointAddr::new(stamped.id);
        for ip in lan {
            if ip.ip() == std::net::Ipv4Addr::new(192, 168, 1, 80) {
                dial.addrs.insert(iroh::TransportAddr::Ip(ip));
            }
        }
        if dial.ip_addrs().next().is_none() {
            dial.addrs.insert(iroh::TransportAddr::Ip(
                stamped.ip_addrs().next().copied().unwrap(),
            ));
        }
        let opts = tunnet_core::direct::ConnectivityOptions::new(
            tunnet_core::direct::EffectiveRelayPolicy::Disabled,
            DiscoveryOptions::managed_default(),
        );
        let ep = apply_connectivity(endpoint_builder(&opts), &opts)
            .alpns(vec![JOIN_ALPN.to_vec()])
            .clear_address_lookup()
            .bind()
            .await
            .unwrap();
        tracing::info!(?dial, "LAN-only JOIN dial");
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            ep.connect(dial, JOIN_ALPN),
        )
        .await
        .expect("connect wait")
        .unwrap_or_else(|e| panic!("connect JOIN_ALPN via LAN IP: {e:#}"));
        conn.close(0u32.into(), b"probe");
    }

    #[tokio::test]
    #[ignore = "live coordinator"]
    async fn snapshot_ips_connect_join_alpn() {
        let code = std::env::var("TUNNET_LIVE_INVITE").expect("TUNNET_LIVE_INVITE");
        let invite = tunnet_core::direct::decode_invite(&code).unwrap();
        let dial = invite
            .coordinator_addr
            .clone()
            .expect("invite missing coordinator_addr");
        let opts = tunnet_core::direct::ConnectivityOptions::new(
            tunnet_core::direct::EffectiveRelayPolicy::N0,
            DiscoveryOptions {
                enable_mdns: false,
                ..Default::default()
            },
        );
        let ep = apply_connectivity(endpoint_builder(&opts), &opts)
            .alpns(vec![JOIN_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(35),
            ep.connect(dial, JOIN_ALPN),
        )
        .await
        .expect("connect wait")
        .unwrap_or_else(|e| panic!("connect JOIN_ALPN via snapshot IPs: {e:#}"));
        conn.close(0u32.into(), b"probe");
    }
}

#[cfg(test)]
mod join_identity {
    use super::*;

    #[test]
    fn pending_join_reuses_persisted_identity() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::resolve(Some(dir.path().to_str().unwrap()));
        paths.ensure().unwrap();
        let policy = SealPolicy::from_env_and_flag(true);
        let (a, _) = tunnet_core::secret_store::load_or_create_secrets(&paths, policy).unwrap();
        let (b, _) = tunnet_core::secret_store::load_or_create_secrets(&paths, policy).unwrap();
        assert_eq!(
            a.identity().endpoint_id_hex(),
            b.identity().endpoint_id_hex()
        );
        assert!(paths.secrets_file().is_file());
        assert!(PersistedState::try_load(&paths).unwrap().is_none());
    }
}

#[cfg(all(test, windows))]
mod upgrade {
    use std::path::{Path, PathBuf};

    use tunnet_common::installation::{Installation, Service};
    use tunnet_common::windows_test::{OrdinaryAccount, program_data, program_files};

    use super::*;

    /// Runs the program of an earlier version, and does nothing else.
    struct EarlierService(PathBuf);

    impl Service for EarlierService {
        fn program(&self) -> anyhow::Result<Option<PathBuf>> {
            Ok(Some(self.0.clone()))
        }
        fn stop(&self) -> anyhow::Result<bool> {
            Ok(true)
        }
        fn use_program(&self, _: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_existing_installation_keeps_its_identity_and_networks() {
        let Some(_user) = OrdinaryAccount::create() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let installation = Installation {
            dir: program_files(dir.path()).join("Tunnet"),
            old_dir: program_data(dir.path()).join("tunnet"),
        };
        let create = CreateArgs {
            hostname: Some("coord".into()),
            open: false,
            network_name: Some("home".into()),
            secret: None,
            cidr: None,
            no_encrypt_state: true,
        };
        persist_direct_create(create, installation.old_dir.to_str())
            .await
            .unwrap();
        let load = |dir: &Path| {
            let paths = StatePaths::from_dir(dir.into());
            let (identity, state, _) =
                load_agent(&paths, SealPolicy::from_env_and_flag(true)).unwrap();
            let networks = state.direct_networks().to_vec();
            let secrets: Vec<_> = networks
                .iter()
                .map(|network| (network.network_id, network.join_secret.clone()))
                .collect();
            (identity.endpoint_id_hex(), secrets)
        };
        let before = load(&installation.old_dir);
        assert_eq!(before.1.len(), 1);

        let service = EarlierService(installation.old_dir.join("bin").join("tunnetd.exe"));
        let state_dir = installation.state_dir();
        let not_used = installation.change_over(&service, &state_dir, || Ok(()));

        assert_eq!(not_used.unwrap(), []);
        assert_eq!(load(&state_dir), before);
    }
}

#[cfg(test)]
mod network_relay_config {
    use super::*;
    use tunnet_core::direct::{DirectRelayInput, DirectRelayMode, EffectiveRelayPolicy};
    use tunnet_core::{CoreNode, CoreNodeConfig, SendConfig};

    fn custom(url: &str, token: Option<&str>) -> EffectiveRelayPolicy {
        EffectiveRelayPolicy::Custom(vec![tunnet_common::ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: token.map(str::to_string),
            metering: false,
        }])
    }

    async fn boot(paths: &StatePaths, direct_relay: DirectRelayInput) -> anyhow::Result<CoreNode> {
        let policy = SealPolicy::from_env_and_flag(true);
        let (identity, persisted, _) = load_agent(paths, policy)?;
        let cfg = CoreNodeConfig {
            discovery: DiscoveryOptions::managed_default(),
            enable_gossip: true,
            direct_relay,
            send: SendConfig {
                inbox: Some(paths.root().join("inbox")),
                ..Default::default()
            },
            ..Default::default()
        };
        let node = CoreNode::bootstrap(identity, persisted, paths.clone(), cfg).await?;
        #[cfg(feature = "managed")]
        let node = node.0;
        Ok(node)
    }

    async fn wait_for_policy(
        relay: &tunnet_core::direct::DirectRelayRuntime,
        want: &EffectiveRelayPolicy,
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while &relay.status().policy != want {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("relay policy not applied after sync");
    }

    #[tokio::test]
    async fn published_config_is_applied_persisted_and_enforced_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_str().unwrap().to_string();
        let created = persist_direct_create(
            CreateArgs {
                hostname: Some("coord".into()),
                open: false,
                network_name: Some("relaytest".into()),
                secret: None,
                cidr: None,
                no_encrypt_state: true,
            },
            Some(&state_dir),
        )
        .await
        .unwrap();
        let paths = StatePaths::resolve(Some(&state_dir));

        // Default config follows the network; no network policy yet means n0.
        let node = boot(&paths, DirectRelayInput::default()).await.unwrap();
        let relay = node.direct_relay.clone().unwrap();
        assert_eq!(relay.status().policy, EffectiveRelayPolicy::N0);

        // A bare CoreNode, as the SDK runs it: no agent change hook.
        let docs = node.docs_for(created.network_id).unwrap().clone();
        let published = custom("https://relay.example.com", Some("tok"));
        let record = docs.publish_relay_config(published.clone()).await.unwrap();
        let again = docs.publish_relay_config(published.clone()).await.unwrap();
        assert!(again.sequence > record.sequence);
        docs.rebuild_from_doc().await.unwrap();
        assert_eq!(docs.relay_config().unwrap().sequence, again.sequence);
        wait_for_policy(&relay, &published).await;
        let status = relay.status();
        assert_eq!(status.policy, published);
        assert!(status.restart_required, "built with the n0 preset");
        assert!(paths.relay_config_file(created.network_id).is_file());
        node.shutdown().await;
        node.shutdown().await;
        let (_, _, tier) = load_agent(&paths, SealPolicy::from_env_and_flag(true)).unwrap();
        assert_eq!(
            tier,
            tunnet_core::SealTier::Plaintext,
            "re-sealed off plaintext"
        );
        let weak_docs = docs.downgrade();
        drop((node, docs, relay));
        // Nothing keeps the membership alive after shutdown.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while weak_docs.upgrade().is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("docs membership leaked after shutdown");

        // Stop then start in one process: the store must have been released,
        // and startup without sync uses the persisted config.
        let restart = |input| {
            let paths = paths.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(30), boot(&paths, input))
                    .await
                    .expect("restart in the same process hung")
            }
        };
        let node = restart(DirectRelayInput::default()).await.unwrap();
        assert_eq!(
            node.direct_relay.as_ref().unwrap().status().policy,
            published
        );
        node.shutdown().await;
        drop(node);

        // The doc is newer than the saved file (e.g. the save failed): the
        // config synced during bootstrap is applied before bootstrap returns.
        std::fs::remove_file(paths.relay_config_file(created.network_id)).unwrap();
        let node = restart(DirectRelayInput::default()).await.unwrap();
        assert_eq!(
            node.direct_relay.as_ref().unwrap().status().policy,
            published
        );
        node.shutdown().await;
        drop(node);

        // A looser local config refuses to start without the opt-in.
        let looser = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        };
        let err = restart(looser.clone()).await.err().expect("refused");
        assert!(
            format!("{err:#}").contains("allow-relay-divergence"),
            "{err:#}"
        );

        let node = restart(looser.allow_network_divergence(true))
            .await
            .unwrap();
        let status = node.direct_relay.as_ref().unwrap().status();
        assert_eq!(status.policy, EffectiveRelayPolicy::N0);
        assert!(status.divergence.is_some());
        node.shutdown().await;
    }
}

#[cfg(test)]
mod join_relays {
    use super::*;
    use tunnet_core::direct::{
        DirectRelayMode, InviteAdmission, InviteCode, sign_relay_config, signing_key_from_hex,
    };

    const OURS: &str = "https://relay.example.com";
    const N0: &str = "https://euc1-1.relay.n0.iroh.link.";

    fn custom(url: &str, token: Option<&str>) -> EffectiveRelayPolicy {
        EffectiveRelayPolicy::Custom(vec![tunnet_common::ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: token.map(str::to_string),
            metering: false,
        }])
    }

    /// Invite whose coordinator advertises our relay, an n0 relay and a LAN IP.
    fn invite(policy: Option<EffectiveRelayPolicy>) -> InviteCode {
        let (sk, vk) = generate_coordinator_keypair();
        let coordinator = iroh::SecretKey::generate().public();
        let genesis = sign_genesis(
            &sk,
            Genesis {
                schema_version: GENESIS_SCHEMA_VERSION,
                network_id: uuid::Uuid::from_u128(99),
                network_name: "joinme".into(),
                coordinator_endpoint_id: coordinator.to_string(),
                coordinator_verifying_key: hex::encode(vk.to_bytes()),
                address_plan: tunnet_core::direct::select_peer_cidr(&[], &[]).unwrap(),
                created_at: jiff::Timestamp::now(),
                sig: String::new(),
            },
        )
        .unwrap();
        let network_id = genesis.network_id;
        InviteCode {
            genesis,
            invite_secret: hex::encode([7u8; 32]),
            expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
            coordinator_addr: Some(
                iroh::EndpointAddr::new(coordinator)
                    .with_relay_url(OURS.parse().unwrap())
                    .with_relay_url(N0.parse().unwrap())
                    .with_ip_addr("192.168.1.20:11204".parse().unwrap()),
            ),
            admission: InviteAdmission::Immediate,
            relay_config: policy.map(|p| sign_relay_config(&sk, network_id, 1, p).unwrap()),
        }
    }

    fn plan(
        paths: &StatePaths,
        input: DirectRelayInput,
        invite: &InviteCode,
        existing: &[DirectState],
    ) -> anyhow::Result<JoinPlan> {
        plan_join(paths, &TunnetConfig::default(), &input, invite, existing)
    }

    fn tmp() -> (tempfile::TempDir, StatePaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::resolve(Some(dir.path().to_str().unwrap()));
        (dir, paths)
    }

    #[test]
    fn disabled_invite_never_dials_a_relay() {
        let (_dir, paths) = tmp();
        let inv = invite(Some(EffectiveRelayPolicy::Disabled));
        let plan = plan(&paths, DirectRelayInput::default(), &inv, &[]).unwrap();
        assert_eq!(plan.connectivity.relay, EffectiveRelayPolicy::Disabled);
        assert_eq!(plan.dial.relay_urls().count(), 0);
        assert!(plan.dial.ip_addrs().next().is_some());
        assert!(!plan.relay_bootstrap);
    }

    #[test]
    fn custom_invite_dials_only_its_relays_with_the_token() {
        let (_dir, paths) = tmp();
        let inv = invite(Some(custom(OURS, Some("tok"))));
        let plan = plan(&paths, DirectRelayInput::default(), &inv, &[]).unwrap();
        assert_eq!(plan.connectivity.relay, custom(OURS, Some("tok")));
        let relays: Vec<String> = plan.dial.relay_urls().map(|u| u.to_string()).collect();
        assert_eq!(relays, vec![format!("{OURS}/")]);
        assert!(plan.relay_bootstrap);
    }

    #[test]
    fn invite_without_relay_config_keeps_n0() {
        let (_dir, paths) = tmp();
        let plan = plan(&paths, DirectRelayInput::default(), &invite(None), &[]).unwrap();
        assert_eq!(plan.connectivity.relay, EffectiveRelayPolicy::N0);
        assert_eq!(plan.dial.relay_urls().count(), 2);
    }

    #[test]
    fn looser_local_config_refuses_the_join() {
        let (_dir, paths) = tmp();
        let inv = invite(Some(EffectiveRelayPolicy::Disabled));
        let input = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        };
        let err = plan(&paths, input.clone(), &inv, &[])
            .err()
            .expect("refused");
        assert!(
            format!("{err:#}").contains("allow-relay-divergence"),
            "{err:#}"
        );
        let allowed = plan(&paths, input.allow_network_divergence(true), &inv, &[]).unwrap();
        assert_eq!(allowed.connectivity.relay, EffectiveRelayPolicy::N0);
    }

    #[tokio::test]
    async fn join_intersects_with_existing_networks() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_str().unwrap().to_string();
        persist_direct_create(
            CreateArgs {
                hostname: Some("me".into()),
                open: false,
                network_name: Some("first".into()),
                secret: None,
                cidr: None,
                no_encrypt_state: true,
            },
            Some(&state_dir),
        )
        .await
        .unwrap();
        let paths = StatePaths::resolve(Some(&state_dir));
        let (_, persisted, _) = load_agent(&paths, SealPolicy::from_env_and_flag(true)).unwrap();
        let existing = persisted.direct_networks().to_vec();
        let first = &existing[0];
        let sk = signing_key_from_hex(first.coordinator_signing_key.as_deref().unwrap()).unwrap();
        let record = sign_relay_config(
            &sk,
            first.network_id,
            1,
            custom("https://other.example.com", None),
        )
        .unwrap();
        persist_relay_config(&paths, &record).unwrap();

        let inv = invite(Some(custom(OURS, None)));
        let plan = plan(&paths, DirectRelayInput::default(), &inv, &existing).unwrap();
        assert_eq!(plan.connectivity.relay, EffectiveRelayPolicy::Disabled);
        assert_eq!(plan.dial.relay_urls().count(), 0);
    }
}
