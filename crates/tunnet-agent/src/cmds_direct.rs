use std::collections::HashSet;

use anyhow::Context;
use parking_lot::RwLock;
use tunnet_core::direct::{
    AddressPlan, CATCH_UP_LIMIT, ConnectivityOptions, DirectRelayInput, DirectRelayRuntime,
    DiscoveryOptions, EffectiveRelayPolicy, GENESIS_SCHEMA_VERSION, Genesis, InviteCode, JOIN_ALPN,
    JoinAdmission, JoinStatus, JoinWait, KnownRelayConfig, MEMBER_SCHEMA_VERSION, MemberRole,
    NetworkGrant, RelayConfigCell, SignedRelayConfig, allocate_peer_ip, apply_connectivity,
    combined_network_policy, decode_invite, describe_relay_policy, endpoint_builder,
    generate_coordinator_keypair, grant_expiry, load_relay_config_cells, network_id_from_topic,
    persist_relay_config, preflight_invite, relay_auth_denied_detail, resolve_startup_relay,
    run_join_client_notified, sign_genesis, sign_grant, sign_member_record, topic_from_name_secret,
    validate_peer_cidr, verify_admission, verifying_key_from_hex,
};
use tunnet_core::rejoin::{
    ReplaceError, ReplacedNetwork, check_replaceable, replace_direct_network,
};
use tunnet_core::{
    AgentIdentity, DirectState, PersistedState, SealPolicy, StatePaths, TunnetConfig, change_agent,
    load_agent,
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
    /// The one asked for with this join.
    pub hostname: Option<String>,
    pub default_hostname: Option<String>,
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

    let (identity, networks) = match existing {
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

    let network = DirectState {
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
    };
    change_agent(&paths, policy, |saved| saved.add_network(network))?;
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
///
/// For a network this node already has, the newer of the two configs that its
/// coordinator signed counts, and the other does not restrict it.
fn plan_join(
    paths: &StatePaths,
    agent_cfg: &TunnetConfig,
    relay_input: &DirectRelayInput,
    invite: &InviteCode,
    existing_networks: &[DirectState],
) -> anyhow::Result<JoinPlan> {
    let mut existing = load_relay_config_cells(paths, existing_networks);
    let invite_cell = existing
        .remove(&invite.genesis.network_id)
        .unwrap_or_else(|| RelayConfigCell::new(RwLock::new(KnownRelayConfig::Unpublished)));
    if let Some(record) = &invite.relay_config {
        let mut known = invite_cell.write();
        if known.is_superseded_by(record) {
            *known = KnownRelayConfig::Signed(record.clone());
        }
    }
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

/// The saved network that an invite is for. `None` if this node does not have
/// it.
///
/// An invite proves nothing about who issued it, so it is for a network that
/// this node has only if the coordinator's key is the same as well.
fn saved_network_of<'a>(
    networks: &'a [DirectState],
    invite: &InviteCode,
) -> anyhow::Result<Option<&'a DirectState>> {
    let genesis = &invite.genesis;
    let saved = networks.iter().find(|d| d.network_id == genesis.network_id);
    if let Some(d) = networks
        .iter()
        .filter(|d| d.network_id != genesis.network_id)
        .find(|d| d.network_name.eq_ignore_ascii_case(&genesis.network_name))
    {
        anyhow::bail!(
            "already joined another Direct network named '{}'",
            d.network_name
        );
    }
    let Some(saved) = saved else {
        return Ok(None);
    };
    let coordinator = |genesis: &Genesis| {
        verifying_key_from_hex(&genesis.coordinator_verifying_key).context("coordinator key")
    };
    anyhow::ensure!(
        coordinator(&saved.genesis)? == coordinator(genesis)?,
        "the invite is not from the coordinator of '{}'",
        saved.network_name
    );
    anyhow::ensure!(
        !saved.coordinator,
        "this node is the coordinator of '{}' and cannot join it",
        saved.network_name
    );
    Ok(Some(saved))
}

/// Drops the address of this node in `network`, which its own interface holds
/// as a /32.
fn without_own_address(
    mut host_nets: Vec<ipnet::Ipv4Net>,
    network: &DirectState,
) -> Vec<ipnet::Ipv4Net> {
    let own = network.genesis.address_plan.peer_cidr;
    host_nets.retain(|net| net.prefix_len() != 32 || !own.contains(net));
    host_nets
}

/// A join that may be asked for: nothing has been sent or saved yet.
struct PreparedJoin {
    invite: InviteCode,
    identity: AgentIdentity,
    hostname: String,
    auto_accept_firewall: bool,
    /// What this node has of the network already.
    saved: Option<DirectState>,
    plan: JoinPlan,
}

fn prepare_join(args: &JoinArgs, paths: &StatePaths) -> anyhow::Result<PreparedJoin> {
    paths.ensure()?;
    let policy = SealPolicy::from_env_and_flag(args.no_encrypt_state);

    let loaded = PersistedState::try_load(paths)?;
    let (identity, networks) = match loaded {
        #[cfg(feature = "managed")]
        Some(PersistedState::Managed(m)) => anyhow::bail!(
            "already enrolled in Managed network '{}'; run `tunnet reset --yes` first",
            m.network_name
        ),
        Some(PersistedState::Direct { .. }) => {
            let (id, state, _) = load_agent(paths, policy)?;
            (id, state.direct_networks().to_vec())
        }
        None => {
            let (secrets, _) = tunnet_core::secret_store::load_or_create_secrets(paths, policy)?;
            (secrets.identity(), Vec::new())
        }
    };

    let invite = decode_invite(&args.invite_code)?;
    let saved = saved_network_of(&networks, &invite)?.cloned();
    let others: Vec<_> = existing_plans(&networks)
        .into_iter()
        .filter(|(id, _)| *id != invite.genesis.network_id)
        .collect();
    let mut host_nets = collect_host_nets();
    if let Some(saved) = &saved {
        host_nets = without_own_address(host_nets, saved);
    }
    preflight_invite(&invite, &others, &host_nets)?;

    let agent_cfg = TunnetConfig::try_load(paths)?.unwrap_or_default();
    if let Err(errs) = agent_cfg.validate() {
        anyhow::bail!("invalid tunnet.toml: {}", errs.join("; "));
    }
    let credentials = tunnet_core::secret_store::load_relay_auth(paths).unwrap_or_default();
    let relay_input = agent_cfg
        .direct_relay_input_with_overrides(
            credentials,
            args.relay_mode.as_deref(),
            args.relay_urls.as_deref(),
            args.allow_relay_divergence,
        )
        .context("resolve Direct relay policy")?;
    let plan = plan_join(paths, &agent_cfg, &relay_input, &invite, &networks)?;
    let saved_hostname = saved.as_ref().map(|saved| saved.hostname.clone());
    Ok(PreparedJoin {
        hostname: hostname_arg(
            args.hostname
                .clone()
                .or(saved_hostname)
                .or_else(|| args.default_hostname.clone()),
        ),
        auto_accept_firewall: args.auto_accept_firewall
            || saved
                .as_ref()
                .is_some_and(|saved| saved.auto_accept_firewall),
        invite,
        identity,
        saved,
        plan,
    })
}

impl PreparedJoin {
    /// Asks the coordinator, for as long as it takes a person to decide.
    /// `relays` is that of an endpoint which other networks use as well.
    async fn ask(
        &self,
        args: &JoinArgs,
        endpoint: &iroh::Endpoint,
        dial: &iroh::EndpointAddr,
        relays: Option<&std::sync::Arc<DirectRelayRuntime>>,
    ) -> anyhow::Result<JoinAdmission> {
        let saw_pending = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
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
            if args.cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
                anyhow::bail!("join cancelled");
            }
            let connect = async {
                let connecting = endpoint.connect(dial.clone(), JOIN_ALPN);
                let conn = match relays {
                    Some(relays) => {
                        relays
                            .with_tokens_of(&self.plan.connectivity.relay, connecting)
                            .await
                    }
                    None => connecting.await,
                }
                .map_err(|e| {
                    let advice = relays.and_then(|relays| self.relay_advice(relays));
                    anyhow::anyhow!(
                        "connect to coordinator: {e:#}{}",
                        advice.unwrap_or_default()
                    )
                })?;
                log_join_paths(&conn);
                let pending_flag = saw_pending.clone();
                let on_pending_hook = args.on_pending.clone();
                let resp = run_join_client_notified(
                    &conn,
                    &self.invite.invite_secret,
                    &self.hostname,
                    move |wait| {
                        pending_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        match wait {
                            JoinWait::Approval => {
                                if let Some(cb) = &on_pending_hook {
                                    cb();
                                }
                            }
                            JoinWait::CatchingUp => tracing::info!(
                                "the coordinator has just started; it decides on this join \
                                 within {} seconds",
                                CATCH_UP_LIMIT.as_secs()
                            ),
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
                        let id = self.identity.endpoint_id_hex();
                        verify_admission(&self.invite, &id, &self.hostname, &admission)?;
                        return Ok(admission);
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
                Err(e)
                    if saw_pending.load(std::sync::atomic::Ordering::SeqCst)
                        && !endpoint.is_closed() =>
                {
                    tracing::warn!(?e, "join session dropped while pending; reconnecting");
                }
                Err(e) => return Err(e),
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(std::time::Duration::from_secs(5));
        }
    }

    /// What to do if the coordinator is only on relays, and the endpoint cannot
    /// use any. That is settled as the endpoint is built.
    fn relay_advice(&self, relays: &DirectRelayRuntime) -> Option<String> {
        let address = self.invite.coordinator_addr.as_ref()?;
        let urls: Vec<_> = address.relay_urls().map(ToString::to_string).collect();
        (!relays.has_relay_transport() && !urls.is_empty()).then(|| {
            format!(
                ". This node was started without relays, so it cannot reach the coordinator \
                 through {}. Restart it with relays enabled (`network.relay-mode` in tunnet.toml, \
                 and `network.allow-relay-divergence` if one of its networks disables relays), \
                 then join again",
                urls.join(", ")
            )
        })
    }

    /// What this node saves of the network it was let into.
    fn joined(&self, admission: JoinAdmission) -> anyhow::Result<DirectState> {
        let genesis = &self.invite.genesis;
        let network_name = match &self.saved {
            Some(saved) => &saved.network_name,
            None => &genesis.network_name,
        };
        Ok(DirectState {
            network_name: network_name.clone(),
            join_secret: String::new(),
            topic_hash: admission.topic_hash.clone(),
            network_id: genesis.network_id,
            coordinator: false,
            open: false,
            hostname: self.hostname.clone(),
            coordinator_endpoint_id: Some(genesis.coordinator_endpoint_id.clone()),
            coordinator_verifying_key: Some(genesis.coordinator_verifying_key.clone()),
            network_epoch: admission.network_grant.network_epoch,
            network_grant: Some(serde_json::to_string(&admission.network_grant)?),
            genesis: admission.genesis,
            self_record: admission.member_record,
            doc_ticket: Some(admission.doc_ticket),
            namespace_id: None,
            coordinator_signing_key: None,
            content_key: Some(admission.content_key),
            auto_accept_firewall: self.auto_accept_firewall,
            created_at: jiff::Timestamp::now(),
        })
    }
}

pub struct DirectJoinOutcome {
    pub network_name: String,
    pub network_id: uuid::Uuid,
    pub endpoint_id: String,
    pub ipv4: std::net::Ipv4Addr,
}

impl DirectJoinOutcome {
    fn of(network: &DirectState) -> Self {
        let outcome = Self {
            network_name: network.network_name.clone(),
            network_id: network.network_id,
            endpoint_id: network.self_record.endpoint_id.clone(),
            ipv4: network.self_record.ipv4,
        };
        tracing::info!(
            network = %outcome.network_name,
            endpoint_id = %outcome.endpoint_id,
            ipv4 = %outcome.ipv4,
            "joined Direct network"
        );
        outcome
    }
}

/// Joins on an endpoint of its own, while no mesh uses this identity.
pub async fn persist_direct_join(
    args: JoinArgs,
    state_dir: Option<&str>,
) -> anyhow::Result<DirectJoinOutcome> {
    let paths = paths(state_dir);
    let join = prepare_join(&args, &paths)?;
    let JoinPlan {
        connectivity,
        dial,
        relay_bootstrap,
    } = &join.plan;
    // Saved before the join spends the invite: without it the first start
    // would see no network policy and use n0. Keyed by network id, so a
    // leftover file from a failed join is harmless.
    if join.saved.is_none()
        && let Some(relay_config) = &join.invite.relay_config
    {
        persist_relay_config(&paths, relay_config)
            .context("persist the network relay config from the invite")?;
    }
    tracing::info!(
        relay = %describe_relay_policy(&connectivity.relay),
        mdns = connectivity.discovery.enable_mdns,
        dht = connectivity.discovery.enable_dht,
        "join using Direct relay policy"
    );
    let secret = iroh::SecretKey::from_bytes(&join.identity.secret_bytes);
    let mut builder = apply_connectivity(
        endpoint_builder(connectivity)
            .secret_key(secret)
            .alpns(vec![JOIN_ALPN.to_vec()]),
        connectivity,
    );
    if *relay_bootstrap {
        builder = builder.clear_address_lookup().clear_ip_transports();
    }
    let endpoint = builder.bind().await.context("bind join endpoint")?;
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
    let admission = join.ask(&args, &endpoint, dial, None).await;
    endpoint.close().await;
    let joined = join.joined(admission?)?;

    if join.saved.is_some() {
        let relay_config = join.invite.relay_config.as_ref();
        let replaced = replace_direct_network(&paths, joined, relay_config).map_err(|error| {
            match &error.not_restored {
                Some(not_restored) => anyhow::anyhow!("{error}; {not_restored}"),
                None => error.error,
            }
        })?;
        return Ok(DirectJoinOutcome::of(replaced.current()));
    }
    let outcome = DirectJoinOutcome::of(&joined);
    let policy = SealPolicy::from_env_and_flag(args.no_encrypt_state);
    change_agent(&paths, policy, |saved| saved.add_network(joined)).context(
        "the network was not saved, but its coordinator may already list this node as a member",
    )?;
    let mut cfg = TunnetConfig::from_persisted(&paths)?;
    cfg.upsert_direct(&outcome.network_name, &join.hostname, false, false);
    cfg.save(&paths)?;
    Ok(outcome)
}

/// How a running mesh reaches others.
pub(crate) struct RunningEndpoint {
    pub endpoint: iroh::Endpoint,
    pub relays: std::sync::Arc<DirectRelayRuntime>,
}

/// The mesh is running and the invite is for a network that it does not have.
#[derive(Debug, thiserror::Error)]
#[error("already joined to a network")]
pub(crate) struct AnotherNetwork;

/// An admission to a network this node already has, with nothing saved yet.
pub(crate) struct JoinedAgain {
    paths: StatePaths,
    network: DirectState,
    relay_config: Option<SignedRelayConfig>,
}

/// Joins a network that the running mesh already has, through its endpoint.
/// The mesh does not notice.
pub(crate) async fn join_again(
    args: JoinArgs,
    paths: StatePaths,
    running: RunningEndpoint,
) -> anyhow::Result<JoinedAgain> {
    let invite = decode_invite(&args.invite_code)?;
    let state = PersistedState::load(&paths)?;
    if saved_network_of(state.direct_networks(), &invite)?.is_none() {
        return Err(AnotherNetwork.into());
    }
    let join = prepare_join(&args, &paths)?;
    let RunningEndpoint { endpoint, relays } = running;
    anyhow::ensure!(
        endpoint.id().to_string() == join.identity.endpoint_id_hex(),
        "the identity of this node was changed; restart it before joining"
    );
    let dial = if relays.has_relay_transport() {
        join.plan.dial.clone()
    } else {
        tunnet_core::direct::join_dial_addr(&join.invite, &EffectiveRelayPolicy::Disabled)?
    };
    let admission = join.ask(&args, &endpoint, &dial, Some(&relays)).await?;
    Ok(JoinedAgain {
        network: join.joined(admission)?,
        relay_config: join.invite.relay_config,
        paths,
    })
}

impl JoinedAgain {
    pub fn network_id(&self) -> uuid::Uuid {
        self.network.network_id
    }

    /// Whether [`Self::save`] would work now.
    pub fn check(&self) -> anyhow::Result<()> {
        check_replaceable(&self.paths, &self.network)
    }

    /// The mesh must be stopped.
    pub fn save(self) -> Result<ReplacedNetwork, ReplaceError> {
        replace_direct_network(&self.paths, self.network, self.relay_config.as_ref())
    }
}

/// Returns the name of the network. The mesh runs on until it restarts.
#[cfg(feature = "local-api")]
pub(crate) fn persist_leave(args: LeaveArgs, paths: &StatePaths) -> anyhow::Result<String> {
    let policy = SealPolicy::from_env_and_flag(false);
    let name = args.network.or(args.name);
    tunnet_core::leave_direct_network(paths, policy, name.as_deref())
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

    async fn create(paths: &StatePaths, name: &str) -> PersistedState {
        persist_direct_create(
            CreateArgs {
                hostname: Some("me".into()),
                open: false,
                network_name: Some(name.into()),
                secret: None,
                cidr: None,
                no_encrypt_state: true,
            },
            paths.root().to_str(),
        )
        .await
        .unwrap();
        let (_, state, _) = load_agent(paths, SealPolicy::from_env_and_flag(true)).unwrap();
        state
    }

    async fn created_home() -> (tempfile::TempDir, StatePaths, PersistedState) {
        let (dir, paths) = tmp();
        let state = create(&paths, "home").await;
        (dir, paths, state)
    }

    #[tokio::test]
    async fn creating_another_network_keeps_the_keys_of_the_first() {
        let (_dir, paths, before) = created_home().await;

        let after = create(&paths, "other").await;

        let [home, other] = after.direct_networks() else {
            panic!("not two networks");
        };
        assert!(home.coordinator_signing_key.is_some());
        let all_of = |network: &DirectState| format!("{network:?}");
        assert_eq!(all_of(home), all_of(&before.direct_networks()[0]));
        assert!(other.coordinator_signing_key.is_some());
    }

    #[tokio::test]
    async fn the_address_this_node_has_does_not_conflict_with_the_network() {
        let (_dir, _paths, state) = created_home().await;
        let home = &state.direct_networks()[0];
        let own = home.genesis.address_plan.peer_cidr;
        let lan: ipnet::Ipv4Net = "192.0.2.0/24".parse().unwrap();

        let interfaces = vec![home.self_record.ipv4.into(), own, lan];

        assert_eq!(without_own_address(interfaces, home), [own, lan]);
    }

    /// Whoever passes an old invite on, or takes the relays out of a new one,
    /// must not get a node to use relays that its coordinator has given up.
    #[tokio::test]
    async fn the_newer_relay_config_counts_in_a_network_this_node_has() {
        let (_dir, paths, state) = created_home().await;
        let home = &state.direct_networks()[0];
        let sk = signing_key_from_hex(home.coordinator_signing_key.as_deref().unwrap()).unwrap();
        let signed = |sequence, policy| {
            Some(sign_relay_config(&sk, home.network_id, sequence, policy).unwrap())
        };
        let saved = custom("https://saved.example.com", None);
        persist_relay_config(&paths, &signed(2, saved.clone()).unwrap()).unwrap();
        let ours = custom(OURS, None);

        for (relay_config, expected) in [
            (signed(3, ours.clone()), ours.clone()),
            (signed(1, ours), saved.clone()),
            (None, saved),
        ] {
            let inv = InviteCode {
                genesis: home.genesis.clone(),
                coordinator_addr: None,
                relay_config,
                ..invite(None)
            };
            let networks = state.direct_networks();
            let plan = plan(&paths, DirectRelayInput::default(), &inv, networks).unwrap();
            assert_eq!(plan.connectivity.relay, expected);
        }
    }
}
